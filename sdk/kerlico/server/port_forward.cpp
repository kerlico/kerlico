#include "port_forward.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif

namespace kerlico {

namespace {

constexpr uint32_t kWakeToken = 0xFFFFFFFFu;
constexpr int kRelayIdleTimeoutSec = 300;

int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

bool set_nonblock_cloexec(int fd) noexcept {
    const int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return false;
    const int fdfl = ::fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
    return true;
}

[[maybe_unused]] void set_cloexec_only(int fd) noexcept {
    const int fdfl = ::fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
}

void tune_udp_socket(int fd) noexcept {
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    for (int sz : {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) break;
    }
}

void ensure_nofile_headroom(size_t socket_count) noexcept {
    rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) != 0) return;
    const rlim_t desired = static_cast<rlim_t>(
        std::min<size_t>(65536u, std::max<size_t>(4096u, socket_count * 4u + 1024u)));
    if (rl.rlim_cur >= desired) return;

    const rlim_t candidates[] = {desired, 32768, 10240, 8192, 4096, 2048};
    for (rlim_t cand : candidates) {
        if (cand <= rl.rlim_cur) break;
        rlimit attempt = rl;
        attempt.rlim_cur = (rl.rlim_max == RLIM_INFINITY)
                               ? cand
                               : std::min<rlim_t>(cand, rl.rlim_max);
        if (attempt.rlim_cur > rl.rlim_cur && ::setrlimit(RLIMIT_NOFILE, &attempt) == 0) {
            break;
        }
    }
}

TrafficCounters make_adopted_client_counters(const TrafficCounters& normal) {
    // `TcpConn` was written from the tunnel's perspective (`adopted_fd_ -> tunnel` = add_down,
    // `tunnel -> adopted_fd_` = add_up). When `adopted_fd_` is the accepted inbound client socket
    // on a port forwarder, `client -> tunnel` is uplink and `tunnel -> client` is downlink.
    TrafficCounters swapped;
    for (size_t i = 0; i < 3; ++i) {
        swapped.uplink[i] = normal.downlink[i];
        swapped.downlink[i] = normal.uplink[i];
    }
    swapped.endpoint_uplink = normal.endpoint_downlink;
    swapped.endpoint_downlink = normal.endpoint_uplink;
    return swapped;
}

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

PortForwardManager::PortForwardManager(bgp::OverlayRouter& router,
                                       std::shared_ptr<DnsResolver> dns,
                                       Stats& stats)
    : router_(router), dns_(std::move(dns)), stats_(stats) {}

PortForwardManager::~PortForwardManager() {
    stop();
}

bool PortForwardManager::register_poll_read(int fd, uint32_t token) {
#ifdef __linux__
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u32 = token;
    int rc = 0;
    do {
        rc = ::epoll_ctl(poll_fd_, EPOLL_CTL_ADD, fd, &ev);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#else
    struct kevent kev{};
    EV_SET(&kev, fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0,
           reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
    int rc = 0;
    do {
        rc = ::kevent(poll_fd_, &kev, 1, nullptr, 0, nullptr);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#endif
}

void PortForwardManager::close_all_fds() noexcept {
    for (auto& b : bindings_) {
        if (b.fd >= 0) {
            ::close(b.fd);
            b.fd = -1;
        }
    }
    bindings_.clear();
    for (int& pfd : wake_pipe_) {
        if (pfd >= 0) {
            ::close(pfd);
            pfd = -1;
        }
    }
    if (poll_fd_ >= 0) {
        ::close(poll_fd_);
        poll_fd_ = -1;
    }
}

void PortForwardManager::wake_loop() noexcept {
    if (wake_pipe_[1] >= 0) {
        const char ch = '!';
        while (::write(wake_pipe_[1], &ch, 1) < 0 && errno == EINTR) {}
    }
}

bool PortForwardManager::start(const std::vector<ForwardConfig>& rules, std::string& error) {
    if (started_.load(std::memory_order_acquire)) return true;
    if (rules.empty()) return true;

    size_t total_sockets = 0;
    for (const auto& r : rules) {
        const size_t mult = (r.transport == ForwardTransport::Both) ? 2u : 1u;
        for (const auto& pr : r.port_ranges) {
            total_sockets += (static_cast<size_t>(pr.end - pr.start) + 1u) * mult;
        }
    }
    ensure_nofile_headroom(total_sockets);

#ifdef __linux__
    poll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
#else
    poll_fd_ = ::kqueue();
    if (poll_fd_ >= 0) set_cloexec_only(poll_fd_);
#endif
    if (poll_fd_ < 0) {
        error = "port forwarder failed to create poll descriptor";
        return false;
    }

    if (::pipe(wake_pipe_) != 0 ||
        !set_nonblock_cloexec(wake_pipe_[0]) ||
        !set_nonblock_cloexec(wake_pipe_[1]) ||
        !register_poll_read(wake_pipe_[0], kWakeToken)) {
        error = "port forwarder failed to initialize wakeup pipe";
        close_all_fds();
        return false;
    }

    rules_.clear();
    rules_.reserve(rules.size());
    bindings_.clear();
    bindings_.reserve(total_sockets);

    auto bind_one_socket = [&](int family,
                               const sockaddr_storage& template_ss,
                               socklen_t ss_len,
                               uint16_t local_port,
                               uint16_t dst_port,
                               bool is_tcp,
                               uint32_t rule_idx,
                               const std::string& tag,
                               const std::string& listen_ip) -> bool {
        const int socktype = is_tcp ? SOCK_STREAM : SOCK_DGRAM;
        const int fd = ::socket(family, socktype, 0);
        if (fd < 0) {
            error = "forward " + tag + " failed to open socket for " + listen_ip + ":" +
                    std::to_string(local_port) + " (errno " + std::to_string(errno) + ")";
            return false;
        }
        if (!set_nonblock_cloexec(fd)) {
            ::close(fd);
            error = "forward " + tag + " failed to configure nonblocking socket";
            return false;
        }
        int one = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (family == AF_INET6) {
            (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
        }
        if (!is_tcp) {
            tune_udp_socket(fd);
        }

        sockaddr_storage ss = template_ss;
        if (family == AF_INET) {
            reinterpret_cast<sockaddr_in*>(&ss)->sin_port = htons(local_port);
        } else {
            reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = htons(local_port);
        }

        if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) != 0) {
            ::close(fd);
            error = "forward " + tag + " failed to bind " + (is_tcp ? "TCP " : "UDP ") +
                    listen_ip + ":" + std::to_string(local_port);
            return false;
        }
        if (is_tcp && ::listen(fd, 256) != 0) {
            ::close(fd);
            error = "forward " + tag + " failed to listen on TCP " +
                    listen_ip + ":" + std::to_string(local_port);
            return false;
        }

        const uint32_t token = static_cast<uint32_t>(bindings_.size());
        if (!register_poll_read(fd, token)) {
            ::close(fd);
            error = "forward " + tag + " failed to register poll watch on port " +
                    std::to_string(local_port);
            return false;
        }
        bindings_.push_back(Binding{fd, is_tcp, rule_idx, local_port, dst_port});
        return true;
    };

    for (size_t ridx = 0; ridx < rules.size(); ++ridx) {
        const auto& cfg = rules[ridx];
        RuleState rs;
        rs.tag = cfg.tag;
        rs.target = cfg.target;
        const int tfam = dns_wire::ip_literal_family(cfg.target);
        if (tfam == 4) {
            rs.literal_v4.push_back(cfg.target);
            rs.target_is_literal = true;
        } else if (tfam == 6) {
            rs.literal_v6.push_back(cfg.target);
            rs.target_is_literal = true;
        }
        rs.normal_counters = stats_.bind("", cfg.tag, "forward");
        rs.adopted_tcp_counters = make_adopted_client_counters(rs.normal_counters);

        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        int family = 0;
        if (dns_wire::ip_literal_family(cfg.listen) == 4) {
            family = AF_INET;
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            if (::inet_pton(AF_INET, cfg.listen.c_str(), &sin->sin_addr) != 1) {
                error = "forward " + cfg.tag + " has bad IPv4 listen address";
                close_all_fds();
                return false;
            }
            ss_len = sizeof(sockaddr_in);
        } else {
            family = AF_INET6;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            if (::inet_pton(AF_INET6, cfg.listen.c_str(), &sin6->sin6_addr) != 1) {
                error = "forward " + cfg.tag + " has bad IPv6 listen address";
                close_all_fds();
                return false;
            }
            ss_len = sizeof(sockaddr_in6);
        }

        const bool want_tcp = (cfg.transport == ForwardTransport::Tcp ||
                               cfg.transport == ForwardTransport::Both);
        const bool want_udp = (cfg.transport == ForwardTransport::Udp ||
                               cfg.transport == ForwardTransport::Both);

        const uint32_t rule_index = static_cast<uint32_t>(rules_.size());
        rules_.push_back(std::move(rs));

        for (const auto& pr : cfg.port_ranges) {
            for (uint32_t p = pr.start; p <= pr.end; ++p) {
                const uint16_t local_port = static_cast<uint16_t>(p);
                const uint16_t dst_port = cfg.map_target_port(local_port);
                if (want_tcp &&
                    !bind_one_socket(family, ss, ss_len, local_port, dst_port,
                                     /*is_tcp=*/true, rule_index, cfg.tag, cfg.listen)) {
                    close_all_fds();
                    return false;
                }
                if (want_udp &&
                    !bind_one_socket(family, ss, ss_len, local_port, dst_port,
                                     /*is_tcp=*/false, rule_index, cfg.tag, cfg.listen)) {
                    close_all_fds();
                    return false;
                }
            }
        }
    }

    stopping_.store(false, std::memory_order_release);
    try {
        loop_thread_ = CompactThread([this]() { this->event_loop(); });
    } catch (const std::system_error&) {
        error = "port forwarder failed to start reactor thread";
        close_all_fds();
        return false;
    }

    started_.store(true, std::memory_order_release);
    return true;
}

void PortForwardManager::stop() {
    if (!started_.load(std::memory_order_acquire)) return;
    if (stopping_.exchange(true, std::memory_order_acq_rel)) return;

    worker_reaper_.begin_shutdown();
    wake_loop();
    if (loop_thread_.joinable()) {
        loop_thread_.join();
    }

    for (auto& [key, sess] : udp_sessions_) {
        (void)key;
        if (!sess) continue;
        sess->active.store(false, std::memory_order_release);
        if (sess->tunnel) {
            sess->tunnel->set_datagram_sink({});
            sess->tunnel->abort();
        }
    }
    udp_sessions_.clear();

    worker_reaper_.join_all();
    close_all_fds();
    rules_.clear();
    started_.store(false, std::memory_order_release);
}

void PortForwardManager::resolve_rule_target(const RuleState& rule,
                                             std::vector<std::string>& v4,
                                             std::vector<std::string>& v6) const {
    if (rule.target_is_literal) {
        v4 = rule.literal_v4;
        v6 = rule.literal_v6;
        return;
    }
    if (dns_) {
        ResolvedAddresses res = dns_->resolve(rule.target);
        v4 = std::move(res.v4);
        v6 = std::move(res.v6);
    }
}

void PortForwardManager::handle_tcp_accept(uint32_t binding_index) {
    if (binding_index >= bindings_.size()) return;
    const Binding& b = bindings_[binding_index];
    if (b.fd < 0 || b.rule_index >= rules_.size()) return;

    for (int iter = 0; iter < 64 && !stopping_.load(std::memory_order_acquire); ++iter) {
#ifdef __linux__
        const int client_fd = ::accept4(b.fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
#else
        const int client_fd = ::accept(b.fd, nullptr, nullptr);
#endif
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
#ifndef __linux__
        if (!set_nonblock_cloexec(client_fd)) {
            ::close(client_fd);
            continue;
        }
#endif
        tune_tcp_socket(client_fd);

        const size_t prev = in_flight_tcp_dials_.fetch_add(1, std::memory_order_acq_rel);
        if (prev >= kMaxConcurrentTcpHandshakes) {
            in_flight_tcp_dials_.fetch_sub(1, std::memory_order_acq_rel);
            ::close(client_fd);
            continue;
        }

        const uint32_t rule_idx = b.rule_index;
        const uint16_t dst_port = b.dst_port;
        const bool spawned = worker_reaper_.spawn([this, client_fd, rule_idx, dst_port]() {
            struct DialGuard {
                std::atomic<size_t>& cnt;
                ~DialGuard() { cnt.fetch_sub(1, std::memory_order_acq_rel); }
            } guard{in_flight_tcp_dials_};

            if (stopping_.load(std::memory_order_acquire) || rule_idx >= rules_.size()) {
                ::close(client_fd);
                return;
            }
            const RuleState& rule = rules_[rule_idx];
            std::vector<std::string> v4;
            std::vector<std::string> v6;
            resolve_rule_target(rule, v4, v6);
            if ((v4.empty() && v6.empty()) || stopping_.load(std::memory_order_acquire)) {
                ::close(client_fd);
                return;
            }

            auto remote = router_.dial_overlay_candidates(
                v4, v6, dst_port, Transport::Tcp, 5000);
            if (!remote || stopping_.load(std::memory_order_acquire)) {
                if (remote) remote->abort();
                ::close(client_fd);
                return;
            }

            if (remote->try_adopt_native_tcp_fd(
                    client_fd, rule.adopted_tcp_counters, kRelayIdleTimeoutSec)) {
                return;
            }
            remote->abort();
            ::close(client_fd);
        });
        if (!spawned) {
            in_flight_tcp_dials_.fetch_sub(1, std::memory_order_acq_rel);
            ::close(client_fd);
        }
    }
}

void PortForwardManager::handle_udp_readable(uint32_t binding_index,
                                             uint8_t* scratch,
                                             size_t scratch_cap) {
    if (binding_index >= bindings_.size()) return;
    const Binding& b = bindings_[binding_index];
    if (b.fd < 0 || b.rule_index >= rules_.size()) return;
    const RuleState& rule = rules_[b.rule_index];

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
            continue;
        }

        const int64_t now_ns = steady_now_ns();
        std::shared_ptr<UdpSession> sess;
        auto it = udp_sessions_.find(key);
        if (it != udp_sessions_.end() && it->second &&
            it->second->active.load(std::memory_order_acquire) &&
            now_ns - it->second->last_active_ns.load(std::memory_order_relaxed) <
                kUdpIdleTimeoutNs) {
            sess = it->second;
        } else {
            if (it != udp_sessions_.end()) {
                if (it->second && it->second->tunnel) {
                    it->second->active.store(false, std::memory_order_release);
                    it->second->tunnel->set_datagram_sink({});
                    it->second->tunnel->abort();
                }
                udp_sessions_.erase(it);
            }

            if (udp_sessions_.size() >= kMaxUdpSessions) {
                sweep_expired_udp_sessions(now_ns);
                if (udp_sessions_.size() >= kMaxUdpSessions) {
                    auto victim = udp_sessions_.begin();
                    if (victim->second && victim->second->tunnel) {
                        victim->second->active.store(false, std::memory_order_release);
                        victim->second->tunnel->set_datagram_sink({});
                        victim->second->tunnel->abort();
                    }
                    udp_sessions_.erase(victim);
                }
            }

            std::vector<std::string> v4;
            std::vector<std::string> v6;
            resolve_rule_target(rule, v4, v6);
            if (v4.empty() && v6.empty()) continue;

            auto tunnel = router_.dial_overlay_candidates(v4, v6, b.dst_port, Transport::Udp);
            if (!tunnel) continue;

            sess = std::make_shared<UdpSession>();
            sess->listen_fd = b.fd;
            sess->client_addr = peer_ss;
            sess->client_len = peer_len;
            sess->counters = rule.normal_counters;
            sess->tunnel = tunnel;
            sess->last_active_ns.store(now_ns, std::memory_order_relaxed);

            std::weak_ptr<UdpSession> weak_sess = sess;
            if (!tunnel->set_datagram_sink([weak_sess](const uint8_t* data, size_t len) {
                    auto s = weak_sess.lock();
                    if (!s || !s->active.load(std::memory_order_acquire) || s->listen_fd < 0) {
                        return;
                    }
                    s->last_active_ns.store(steady_now_ns(), std::memory_order_relaxed);
                    ssize_t w = 0;
                    do {
                        w = ::sendto(s->listen_fd, data, len, MSG_DONTWAIT,
                                     reinterpret_cast<const sockaddr*>(&s->client_addr),
                                     s->client_len);
                    } while (w < 0 && errno == EINTR);
                    if (w > 0) {
                        add_counter_triple(s->counters.downlink, static_cast<size_t>(w));
                    }
                })) {
                tunnel->abort();
                continue;
            }
            udp_sessions_.emplace(key, sess);
        }

        sess->last_active_ns.store(now_ns, std::memory_order_relaxed);
        try {
            const size_t sent = sess->tunnel->write(scratch, static_cast<size_t>(n));
            if (sent > 0) {
                add_counter_triple(rule.normal_counters.uplink, sent);
            }
        } catch (...) {
            sess->active.store(false, std::memory_order_release);
            if (sess->tunnel) {
                sess->tunnel->set_datagram_sink({});
                sess->tunnel->abort();
            }
            udp_sessions_.erase(key);
        }
    }
}

void PortForwardManager::sweep_expired_udp_sessions(int64_t now_ns) {
    for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
        if (!it->second || !it->second->active.load(std::memory_order_acquire) ||
            now_ns - it->second->last_active_ns.load(std::memory_order_relaxed) >=
                kUdpIdleTimeoutNs) {
            if (it->second && it->second->tunnel) {
                it->second->active.store(false, std::memory_order_release);
                it->second->tunnel->set_datagram_sink({});
                it->second->tunnel->abort();
            }
            it = udp_sessions_.erase(it);
        } else {
            ++it;
        }
    }
}

void PortForwardManager::event_loop() {
    std::vector<uint8_t> udp_scratch(65536);
    int64_t next_housekeeping_ns = steady_now_ns() + 5'000'000'000LL;

    while (!stopping_.load(std::memory_order_acquire)) {
#ifdef __linux__
        epoll_event events[128];
        const int n = ::epoll_wait(poll_fd_, events, 128, 1000);
#else
        struct kevent events[128];
        timespec ts{1, 0};
        const int n = ::kevent(poll_fd_, nullptr, 0, events, 128, &ts);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; ++i) {
#ifdef __linux__
            const uint32_t token = events[i].data.u32;
#else
            const uint32_t token = static_cast<uint32_t>(
                reinterpret_cast<uintptr_t>(events[i].udata));
#endif
            if (token == kWakeToken) {
                char drain[64];
                while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {}
                continue;
            }
            if (token >= bindings_.size()) continue;
            if (bindings_[token].is_tcp) {
                handle_tcp_accept(token);
            } else {
                handle_udp_readable(token, udp_scratch.data(), udp_scratch.size());
            }
        }

        const int64_t now_ns = steady_now_ns();
        if (now_ns >= next_housekeeping_ns) {
            sweep_expired_udp_sessions(now_ns);
            worker_reaper_.reap_finished();
            next_housekeeping_ns = now_ns + 5'000'000'000LL;
        }
    }
}

}  // namespace kerlico
