#include "kerlico/server/port_forward.hpp"
#include "kerlico/server/forward/common.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <iterator>
#include <unistd.h>

namespace kerlico {

using forward_detail::steady_now_ns;

namespace {

void add_counter_triple(const std::shared_ptr<std::atomic<uint64_t>> (&arr)[3], size_t bytes) {
    for (const auto& c : arr) {
        if (c) c->fetch_add(bytes, std::memory_order_relaxed);
    }
}

}  // namespace

bool PortForwardManager::UdpSessionKey::operator==(const UdpSessionKey& o) const noexcept {
    return binding_index == o.binding_index &&
           family == o.family &&
           port == o.port &&
           scope_id == o.scope_id &&
           std::memcmp(addr, o.addr, sizeof(addr)) == 0;
}

size_t PortForwardManager::UdpSessionKeyHash::operator()(const UdpSessionKey& k) const noexcept {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        for (size_t i = 0; i < n; ++i) {
            h ^= static_cast<uint64_t>(b[i]);
            h *= 1099511628211ULL;
        }
    };
    mix(&k.binding_index, sizeof(k.binding_index));
    mix(&k.family, sizeof(k.family));
    mix(&k.port, sizeof(k.port));
    mix(&k.scope_id, sizeof(k.scope_id));
    mix(k.addr, k.family == AF_INET ? 4 : 16);
    return static_cast<size_t>(h);
}

void PortForwardManager::retire_udp_session(UdpSession& sess) noexcept {
    sess.active.store(false, std::memory_order_release);
    if (sess.tunnel) {
        sess.tunnel->set_datagram_sink(nullptr);
        sess.tunnel->abort();
    }
    {
        std::lock_guard<std::mutex> lock(sess.send_mu);
        sess.listen_fd = -1;
    }
}

void PortForwardManager::evict_one_udp_session_lru(int64_t now_ns) {
    // Replies can refresh last_active_ns without moving the LRU entry.
    // Cap promotions at eight so a full table still makes space in bounded time.
    for (int step = 0; step < 8 && !udp_lru_.empty(); ++step) {
        const UdpSessionKey front_key = udp_lru_.front();
        auto it = udp_sessions_.find(front_key);
        if (it == udp_sessions_.end()) {
            udp_lru_.pop_front();
            return;
        }
        auto& entry = it->second;
        if (!entry.session || !entry.session->active.load(std::memory_order_acquire)) {
            if (entry.session) retire_udp_session(*entry.session);
            udp_lru_.erase(entry.lru_it);
            udp_sessions_.erase(it);
            return;
        }
        const int64_t last_ns = entry.session->last_active_ns.load(std::memory_order_relaxed);
        if (now_ns - last_ns >= kUdpIdleTimeoutNs) {
            retire_udp_session(*entry.session);
            udp_lru_.erase(entry.lru_it);
            udp_sessions_.erase(it);
            return;
        }
        if (last_ns > entry.lru_ns && udp_lru_.size() > 1) {
            entry.lru_ns = last_ns;
            udp_lru_.splice(udp_lru_.end(), udp_lru_, entry.lru_it);
            continue;
        }
        retire_udp_session(*entry.session);
        udp_lru_.erase(entry.lru_it);
        udp_sessions_.erase(it);
        return;
    }
    if (!udp_lru_.empty()) {
        const UdpSessionKey front_key = udp_lru_.front();
        auto it = udp_sessions_.find(front_key);
        if (it != udp_sessions_.end()) {
            if (it->second.session) retire_udp_session(*it->second.session);
            udp_sessions_.erase(it);
        }
        udp_lru_.pop_front();
    }
}

void PortForwardManager::process_udp_datagram(uint32_t binding_index,
                                              const sockaddr_storage& peer_ss,
                                              socklen_t peer_len,
                                              const uint8_t* data,
                                              size_t len,
                                              bool allow_async_dns) {
    if (len == 0 || binding_index >= bindings_.size()) return;
    const Binding& b = bindings_[binding_index];
    if (b.fd < 0 || b.rule_index >= rules_.size()) return;
    RuleState& rule = *rules_[b.rule_index];

    UdpSessionKey key{};
    key.binding_index = binding_index;
    key.family = static_cast<uint8_t>(peer_ss.ss_family);
    if (peer_ss.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&peer_ss);
        key.port = sin->sin_port;
        std::memcpy(key.addr, &sin->sin_addr, 4);
    } else if (peer_ss.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&peer_ss);
        key.port = sin6->sin6_port;
        key.scope_id = sin6->sin6_scope_id;
        std::memcpy(key.addr, &sin6->sin6_addr, 16);
    } else {
        return;
    }

    auto try_send_on_session = [&](const std::shared_ptr<UdpSession>& s) -> size_t {
        if (!s || !s->tunnel) return 0;
        try {
            return s->tunnel->write(data, len);
        } catch (...) {
            return 0;
        }
    };

    const int64_t now_ns = steady_now_ns();
    auto it = udp_sessions_.find(key);
    if (it != udp_sessions_.end()) {
        auto& entry = it->second;
        const bool alive =
            entry.session &&
            entry.session->active.load(std::memory_order_acquire) &&
            now_ns - entry.session->last_active_ns.load(std::memory_order_relaxed) <
                kUdpIdleTimeoutNs;
        if (alive) {
            const size_t sent = try_send_on_session(entry.session);
            if (sent > 0) {
                entry.session->last_active_ns.store(now_ns, std::memory_order_relaxed);
                entry.lru_ns = now_ns;
                udp_lru_.splice(udp_lru_.end(), udp_lru_, entry.lru_it);
                add_counter_triple(rule.normal_counters.uplink, sent);
                return;
            }
        }
        // A zero-byte result or write exception also retires the cached flow.
        if (entry.session) retire_udp_session(*entry.session);
        udp_lru_.erase(entry.lru_it);
        udp_sessions_.erase(it);
    }

    std::vector<std::string> v4;
    std::vector<std::string> v6;
    bool should_refresh = false;
    bool negative_cached = false;
    if (!try_get_cached_rule_target(rule, now_ns, v4, v6, should_refresh, negative_cached)) {
        if (!negative_cached && allow_async_dns) {
            PendingUdpDatagram pending;
            pending.binding_index = binding_index;
            pending.peer_addr = peer_ss;
            pending.peer_len = peer_len;
            pending.payload.assign(data, data + len);
            schedule_async_dns_refresh(b.rule_index, std::move(pending));
        }
        return;
    }
    if (should_refresh) {
        schedule_async_dns_refresh(b.rule_index, std::nullopt);
    }
    if (v4.empty() && v6.empty()) return;

    while (udp_sessions_.size() >= kMaxUdpSessions) {
        evict_one_udp_session_lru(now_ns);
    }

    auto tunnel = router_.dial_overlay_candidates(v4, v6, b.dst_port, Transport::Udp);
    if (!tunnel) return;

    auto sess = std::make_shared<UdpSession>();
    sess->listen_fd = b.fd;
    sess->client_addr = peer_ss;
    sess->client_len = peer_len;
    sess->counters = rule.normal_counters;
    sess->tunnel = tunnel;
    sess->last_active_ns.store(now_ns, std::memory_order_relaxed);

    std::weak_ptr<UdpSession> weak_sess = sess;
    if (!tunnel->set_datagram_sink([weak_sess](const uint8_t* pkt, size_t pkt_len) {
            auto s = weak_sess.lock();
            if (!s || !s->active.load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> lock(s->send_mu);
            if (!s->active.load(std::memory_order_relaxed) || s->listen_fd < 0) {
                return;
            }
            s->last_active_ns.store(steady_now_ns(), std::memory_order_relaxed);
            ssize_t w = 0;
            do {
                w = ::sendto(s->listen_fd, pkt, pkt_len, MSG_DONTWAIT,
                             reinterpret_cast<const sockaddr*>(&s->client_addr),
                             s->client_len);
            } while (w < 0 && errno == EINTR);
            if (w > 0) {
                add_counter_triple(s->counters.downlink, static_cast<size_t>(w));
            }
        })) {
        retire_udp_session(*sess);
        return;
    }

    const size_t sent = try_send_on_session(sess);
    if (sent == 0) {
        retire_udp_session(*sess);
        return;
    }

    udp_lru_.push_back(key);
    auto lru_it = std::prev(udp_lru_.end());
    udp_sessions_.emplace(key, UdpSessionEntry{std::move(sess), lru_it, now_ns});
    add_counter_triple(rule.normal_counters.uplink, sent);
}

void PortForwardManager::handle_udp_readable(uint32_t binding_index,
                                             uint8_t* scratch,
                                             size_t scratch_cap) {
    if (binding_index >= bindings_.size()) return;
    const Binding& b = bindings_[binding_index];
    if (b.fd < 0 || b.rule_index >= rules_.size()) return;

    for (int iter = 0; iter < 64 && !stopping_.load(std::memory_order_acquire); ++iter) {
        sockaddr_storage peer_ss{};
        socklen_t peer_len = sizeof(peer_ss);
        const ssize_t n = ::recvfrom(b.fd, scratch, scratch_cap, MSG_DONTWAIT,
                                     reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                int so_err = 0;
                socklen_t err_len = sizeof(so_err);
                (void)::getsockopt(b.fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len);
            }
            break;
        }
        if (n == 0) continue;
        process_udp_datagram(binding_index, peer_ss, peer_len,
                             scratch, static_cast<size_t>(n), /*allow_async_dns=*/true);
    }
}

void PortForwardManager::drain_ready_udp_packets() {
    std::vector<PendingUdpDatagram> batch;
    {
        std::lock_guard<std::mutex> lock(ready_udp_mu_);
        if (ready_udp_packets_.empty()) return;
        batch.swap(ready_udp_packets_);
    }
    for (const auto& pkt : batch) {
        if (stopping_.load(std::memory_order_acquire)) break;
        process_udp_datagram(pkt.binding_index, pkt.peer_addr, pkt.peer_len,
                             pkt.payload.data(), pkt.payload.size(),
                             /*allow_async_dns=*/false);
    }
}

void PortForwardManager::sweep_expired_udp_sessions(int64_t now_ns) {
    // Limit promotions of asynchronously refreshed entries to 16 per sweep.
    // The remaining work scales with the number of expired sessions.
    size_t promotions = 0;
    while (!udp_lru_.empty()) {
        const UdpSessionKey front_key = udp_lru_.front();
        auto it = udp_sessions_.find(front_key);
        if (it == udp_sessions_.end()) {
            udp_lru_.pop_front();
            continue;
        }
        auto& entry = it->second;
        if (!entry.session || !entry.session->active.load(std::memory_order_acquire)) {
            if (entry.session) retire_udp_session(*entry.session);
            udp_lru_.erase(entry.lru_it);
            udp_sessions_.erase(it);
            continue;
        }
        const int64_t last_ns = entry.session->last_active_ns.load(std::memory_order_relaxed);
        if (now_ns - last_ns >= kUdpIdleTimeoutNs) {
            retire_udp_session(*entry.session);
            udp_lru_.erase(entry.lru_it);
            udp_sessions_.erase(it);
            continue;
        }
        if (last_ns > entry.lru_ns && promotions < 16 && udp_lru_.size() > 1) {
            entry.lru_ns = last_ns;
            udp_lru_.splice(udp_lru_.end(), udp_lru_, entry.lru_it);
            ++promotions;
            continue;
        }
        break;
    }
}

}  // namespace kerlico
