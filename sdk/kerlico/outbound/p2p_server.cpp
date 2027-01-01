#include "kerlico/outbound/p2p_internal.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>
#include <unordered_set>

namespace kerlico {

using namespace p2p_detail;

namespace {

constexpr uint64_t kMaxClockSkewSec = 120;
constexpr size_t kMaxAssistClients = 256;
constexpr size_t kMaxAssistWaiters = 512;
constexpr size_t kMaxAssistReplies = 512;
constexpr int64_t kPreAuthTimeoutMs = 1500;
constexpr int64_t kReplyTimeoutMs = 1500;
constexpr uint64_t kReplayBucketSpanSec = 64;
constexpr size_t kReplayBucketCount = 8;
constexpr size_t kMaxReplayEntriesPerBucket = 16384;

}  // namespace

struct P2pAssistServer::Impl {
    struct PendingClient {
        int fd{-1};
        WireIpEndpoint observed;
        std::chrono::steady_clock::time_point accept_deadline;
        std::array<uint8_t, kRegisterWireBytes> rx_buf{};
        size_t rx_off{0};
    };

    struct RegisteredWaiter {
        int fd{-1};
        uint8_t side{0};
        std::array<uint8_t, 16> rendezvous_id{};
        std::array<uint8_t, 16> client_nonce{};
        WireIpEndpoint observed;
        std::vector<WireIpEndpoint> ip_candidates;
        std::vector<std::string> mapped_endpoints;
        std::chrono::steady_clock::time_point expires_at;
    };

    struct OutgoingReply {
        int fd{-1};
        std::array<uint8_t, kResponseWireBytes> tx_buf{};
        size_t tx_off{0};
        std::chrono::steady_clock::time_point deadline;
    };

    struct NonceKey {
        std::array<uint8_t, 16> bytes{};
        bool operator==(const NonceKey& o) const noexcept { return bytes == o.bytes; }
    };

    struct NonceKeyHash {
        size_t operator()(const NonceKey& k) const noexcept {
            uint64_t w0 = 0;
            uint64_t w1 = 0;
            std::memcpy(&w0, k.bytes.data(), 8);
            std::memcpy(&w1, k.bytes.data() + 8, 8);
            return static_cast<size_t>(w0 ^ (w1 * 0x9E3779B97F4A7C15ULL));
        }
    };

    struct ReplayBucket {
        uint64_t bucket_id{0};
        bool valid{false};
        std::unordered_set<NonceKey, NonceKeyHash> nonces;
    };

    std::mutex start_stop_mu;
    int listen_fd{-1};
    int stop_rfd{-1};
    int stop_wfd{-1};
    std::atomic<bool> running{false};
    std::atomic<bool> stop_flag{false};
    CompactThread thread;

    std::atomic<uint64_t> registrations_total{0};
    std::atomic<uint64_t> pairs_matched{0};
    std::atomic<uint64_t> probes_served{0};
    std::atomic<uint64_t> auth_failures{0};
    std::atomic<uint64_t> replay_rejects{0};
    std::atomic<uint64_t> wait_timeouts{0};
    std::atomic<size_t> active_waiters{0};

    std::array<ReplayBucket, kReplayBucketCount> replay_buckets{};
};

P2pAssistServer::P2pAssistServer(P2pAssistConfig config)
    : config_(std::move(config)), impl_(std::make_unique<Impl>()) {}

P2pAssistServer::~P2pAssistServer() {
    stop();
    OPENSSL_cleanse(secret_.data(), secret_.size());
}

bool P2pAssistServer::start(std::string& error) {
    error.clear();
    if (!config_.enabled) return true;
    std::lock_guard<std::mutex> lock(impl_->start_stop_mu);
    if (impl_->running.load(std::memory_order_acquire)) return true;

    if (!load_p2p_secret_file(config_.secret_file, secret_, error)) {
        return false;
    }

    sockaddr_storage bind_ss{};
    socklen_t bind_len = 0;
    int af = 0;
    if (!parse_ip_port_to_sockaddr(config_.listen, config_.port, bind_ss, bind_len, af)) {
        OPENSSL_cleanse(secret_.data(), secret_.size());
        error = "p2pAssist has invalid listen address";
        return false;
    }

    int pfd[2]{-1, -1};
    if (::pipe(pfd) != 0 || !set_cloexec(pfd[0]) || !set_cloexec(pfd[1]) ||
        !set_nonblocking(pfd[0], true) || !set_nonblocking(pfd[1], true)) {
        if (pfd[0] >= 0) ::close(pfd[0]);
        if (pfd[1] >= 0) ::close(pfd[1]);
        OPENSSL_cleanse(secret_.data(), secret_.size());
        error = "p2pAssist failed to create wakeup pipe";
        return false;
    }

    int lfd = ::socket(af, SOCK_STREAM, 0);
    if (lfd < 0 || !set_cloexec(lfd) || !set_nonblocking(lfd, true)) {
        if (lfd >= 0) ::close(lfd);
        ::close(pfd[0]);
        ::close(pfd[1]);
        OPENSSL_cleanse(secret_.data(), secret_.size());
        error = "p2pAssist failed to create listen socket";
        return false;
    }
    int one = 1;
    (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (af == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&bind_ss);
        const bool is_wildcard_v6 = IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr);
        // Dual-stack `::` listener (`IPV6_V6ONLY = 0`) accepts both IPv6 and IPv4 peers on one port.
        int v6only = (is_wildcard_v6 && config_.dual_stack) ? 0 : 1;
        (void)::setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }

    if (::bind(lfd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) != 0 ||
        ::listen(lfd, 64) != 0) {
        error = std::string("p2pAssist bind/listen failed: ") + std::strerror(errno);
        ::close(lfd);
        ::close(pfd[0]);
        ::close(pfd[1]);
        OPENSSL_cleanse(secret_.data(), secret_.size());
        return false;
    }

    sockaddr_storage actual{};
    socklen_t alen = sizeof(actual);
    if (::getsockname(lfd, reinterpret_cast<sockaddr*>(&actual), &alen) == 0) {
        if (actual.ss_family == AF_INET) {
            bound_port_.store(ntohs(reinterpret_cast<sockaddr_in*>(&actual)->sin_port),
                              std::memory_order_release);
        } else if (actual.ss_family == AF_INET6) {
            bound_port_.store(ntohs(reinterpret_cast<sockaddr_in6*>(&actual)->sin6_port),
                              std::memory_order_release);
        }
    }

    for (auto& b : impl_->replay_buckets) {
        b.nonces.clear();
        b.bucket_id = 0;
        b.valid = false;
    }

    impl_->listen_fd = lfd;
    impl_->stop_rfd = pfd[0];
    impl_->stop_wfd = pfd[1];
    impl_->stop_flag.store(false, std::memory_order_release);
    impl_->running.store(true, std::memory_order_release);

    const uint32_t lease_ms = std::clamp<uint32_t>(config_.wait_lease_ms, 500, 60000);
    try {
    impl_->thread = CompactThread([this, lease_ms]() {
        std::deque<Impl::PendingClient> pending;
        std::map<std::pair<std::array<uint8_t, 16>, uint8_t>, Impl::RegisteredWaiter> waiters;
        std::deque<Impl::OutgoingReply> replies;
        std::vector<pollfd> pfds;
        std::chrono::steady_clock::time_point accept_backoff_until{};

        const std::vector<WireIpEndpoint> empty_ips;
        const std::vector<std::string> empty_mapped;

        auto push_bounded_reply = [&](const Impl::OutgoingReply& r) {
            if (replies.size() >= kMaxAssistReplies) {
                ::close(replies.front().fd);
                replies.pop_front();
            }
            replies.push_back(r);
        };

        auto queue_reply = [&](int fd, const std::array<uint8_t, kResponseWireBytes>& wire) {
            Impl::OutgoingReply r;
            r.fd = fd;
            r.tx_buf = wire;
            r.tx_off = 0;
            r.deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(kReplyTimeoutMs);
            const int n = send_no_sigpipe(fd, r.tx_buf.data(), r.tx_buf.size());
            if (n == static_cast<int>(r.tx_buf.size())) {
                ::close(fd);
                return;
            }
            if (n > 0) {
                r.tx_off = static_cast<size_t>(n);
                push_bounded_reply(r);
            } else if (n == 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
                push_bounded_reply(r);
            } else {
                ::close(fd);
            }
        };

        auto check_and_record_nonce = [&](uint64_t now_s,
                                          uint64_t msg_ts,
                                          const std::array<uint8_t, 16>& cnonce) -> bool {
            const uint64_t cur_bucket = now_s / kReplayBucketSpanSec;
            for (auto& b : impl_->replay_buckets) {
                if (!b.valid) continue;
                const uint64_t dist = (cur_bucket >= b.bucket_id) ? (cur_bucket - b.bucket_id)
                                                                  : (b.bucket_id - cur_bucket);
                if (dist > 5) {
                    b.nonces.clear();
                    b.bucket_id = 0;
                    b.valid = false;
                }
            }

            const Impl::NonceKey key{cnonce};
            for (const auto& b : impl_->replay_buckets) {
                if (b.valid && b.nonces.find(key) != b.nonces.end()) {
                    return false;
                }
            }

            const uint64_t target_id = msg_ts / kReplayBucketSpanSec;
            auto& dst = impl_->replay_buckets[target_id % kReplayBucketCount];
            if (!dst.valid || dst.bucket_id != target_id) {
                dst.nonces.clear();
                dst.bucket_id = target_id;
                dst.valid = true;
            }
            if (dst.nonces.size() >= kMaxReplayEntriesPerBucket) {
                dst.nonces.erase(dst.nonces.begin());
            }
            dst.nonces.insert(key);
            return true;
        };

        while (!impl_->stop_flag.load(std::memory_order_acquire)) {
            const auto now = std::chrono::steady_clock::now();

            // 1. Accept new connections (with EMFILE backoff and FIFO eviction of idle unauth slots).
            size_t accepted_this_tick = 0;
            while (impl_->listen_fd >= 0 && now >= accept_backoff_until &&
                   accepted_this_tick < kMaxAssistClients) {
                sockaddr_storage peer_ss{};
                socklen_t plen = sizeof(peer_ss);
                int cfd = ::accept(impl_->listen_fd,
                                   reinterpret_cast<sockaddr*>(&peer_ss), &plen);
                if (cfd < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EMFILE || errno == ENFILE ||
                        errno == ENOBUFS || errno == ENOMEM) {
                        if (!pending.empty()) {
                            ::close(pending.front().fd);
                            pending.pop_front();
                        } else if (!replies.empty()) {
                            ::close(replies.front().fd);
                            replies.pop_front();
                        }
                        accept_backoff_until =
                            now + std::chrono::milliseconds(kEmfileBackoffMs);
                    }
                    break;
                }
                ++accepted_this_tick;
                if (!set_cloexec(cfd) || !set_nonblocking(cfd, true)) {
                    ::close(cfd);
                    continue;
                }
                if (pending.size() >= kMaxAssistClients) {
                    ::close(pending.front().fd);
                    pending.pop_front();
                }
                tune_tcp_socket(cfd);
                Impl::PendingClient pc;
                pc.fd = cfd;
                pc.observed = WireIpEndpoint::from_sockaddr(peer_ss);
                pc.accept_deadline = now + std::chrono::milliseconds(kPreAuthTimeoutMs);
                pending.push_back(pc);
            }

            // 2. Expire stale pending handshakes, waiters, and partial replies.
            for (auto it = pending.begin(); it != pending.end();) {
                if (now >= it->accept_deadline) {
                    ::close(it->fd);
                    it = pending.erase(it);
                } else {
                    ++it;
                }
            }

            for (auto it = waiters.begin(); it != waiters.end();) {
                uint8_t probe_byte = 0;
                const ssize_t pr = ::recv(it->second.fd, &probe_byte, 1, MSG_DONTWAIT);
                if (pr == 0 ||
                    (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
                    pr > 0) {
                    ::close(it->second.fd);
                    it = waiters.erase(it);
                    continue;
                }
                if (now >= it->second.expires_at) {
                    impl_->wait_timeouts.fetch_add(1, std::memory_order_relaxed);
                    std::array<uint8_t, 16> zero_pair{};
                    WireIpEndpoint empty_ep{};
                    const auto wire = encode_assist_response(
                        secret_, kStatusWaitTimeout, it->second.rendezvous_id,
                        it->second.client_nonce, zero_pair, it->second.observed,
                        empty_ep, empty_ips, empty_mapped);
                    queue_reply(it->second.fd, wire);
                    it = waiters.erase(it);
                } else {
                    ++it;
                }
            }

            for (auto it = replies.begin(); it != replies.end();) {
                if (now >= it->deadline) {
                    ::close(it->fd);
                    it = replies.erase(it);
                } else {
                    const int n = send_no_sigpipe(it->fd, it->tx_buf.data() + it->tx_off,
                                                  it->tx_buf.size() - it->tx_off);
                    if (n > 0) {
                        it->tx_off += static_cast<size_t>(n);
                        if (it->tx_off >= it->tx_buf.size()) {
                            ::close(it->fd);
                            it = replies.erase(it);
                            continue;
                        }
                    } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        ::close(it->fd);
                        it = replies.erase(it);
                        continue;
                    }
                    ++it;
                }
            }

            // 3. Drive pending `REGISTER` reads.
            for (auto it = pending.begin(); it != pending.end();) {
                const ssize_t n = ::recv(it->fd, it->rx_buf.data() + it->rx_off,
                                         kRegisterWireBytes - it->rx_off, 0);
                if (n == 0 ||
                    (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    ::close(it->fd);
                    it = pending.erase(it);
                    continue;
                }
                if (n > 0) {
                    it->rx_off += static_cast<size_t>(n);
                }
                if (it->rx_off < kRegisterWireBytes) {
                    ++it;
                    continue;
                }

                // Full 752-byte REGISTER received.
                const std::array<uint8_t, kRegisterWireBytes> frame = it->rx_buf;
                const uint8_t* b = frame.data();
                int cfd = it->fd;
                const WireIpEndpoint obs = it->observed;
                it = pending.erase(it);

                if (b[0] != 'K' || b[1] != 'P' || b[2] != '2' || b[3] != 'R' ||
                    b[4] != kProtocolVersion || b[5] > kOpProbeOnly) {
                    impl_->auth_failures.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                uint8_t expected_hmac[32]{};
                compute_hmac_sha256(secret_, b, kRegisterBodyBytes, expected_hmac);
                const bool mac_ok = CRYPTO_memcmp(expected_hmac, b + kRegisterBodyBytes, 32) == 0;
                OPENSSL_cleanse(expected_hmac, sizeof(expected_hmac));
                if (!mac_ok) {
                    impl_->auth_failures.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                const uint8_t ip_cnt = b[46];
                const uint8_t map_cnt = b[47];
                std::vector<std::string> mapped_eps;
                if (ip_cnt > kMaxWireIpCandidates ||
                    !decode_mapped_slots(b + 208, map_cnt, mapped_eps)) {
                    impl_->auth_failures.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                const uint64_t now_s = unix_now_sec();
                const uint64_t msg_ts = read_be64(b + 22);
                const uint64_t skew = (now_s >= msg_ts) ? (now_s - msg_ts) : (msg_ts - now_s);
                if (skew > kMaxClockSkewSec) {
                    impl_->replay_rejects.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                std::array<uint8_t, 16> cnonce{};
                std::memcpy(cnonce.data(), b + 30, 16);
                if (!check_and_record_nonce(now_s, msg_ts, cnonce)) {
                    impl_->replay_rejects.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                const uint8_t op = b[5];
                std::array<uint8_t, 16> rid{};
                std::memcpy(rid.data(), b + 6, 16);

                std::vector<WireIpEndpoint> ip_cands;
                ip_cands.reserve(ip_cnt);
                for (uint8_t i = 0; i < ip_cnt; ++i) {
                    const WireIpEndpoint ep = read_wire_ep(b + 48 + static_cast<size_t>(i) * 20);
                    if ((ep.family == 4 || ep.family == 6) && ep.port != 0 &&
                        !ep.is_unspecified()) {
                        ip_cands.push_back(ep);
                    }
                }

                impl_->registrations_total.fetch_add(1, std::memory_order_relaxed);

                if (op == kOpProbeOnly) {
                    impl_->probes_served.fetch_add(1, std::memory_order_relaxed);
                    std::array<uint8_t, 16> zero_pair{};
                    WireIpEndpoint empty_ep{};
                    const auto wire = encode_assist_response(
                        secret_, kStatusProbeOk, rid, cnonce, zero_pair,
                        obs, empty_ep, empty_ips, empty_mapped);
                    queue_reply(cfd, wire);
                    continue;
                }

                const uint8_t peer_side = (op == kOpDial) ? kOpListen : kOpDial;
                const auto peer_key = std::make_pair(rid, peer_side);
                auto wit = waiters.find(peer_key);
                if (wit != waiters.end()) {
                    uint8_t dummy = 0;
                    const ssize_t pr = ::recv(wit->second.fd, &dummy, 1, MSG_DONTWAIT);
                    if (pr == 0 ||
                        (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
                        pr > 0) {
                        ::close(wit->second.fd);
                        waiters.erase(wit);
                        wit = waiters.end();
                    }
                }

                if (wit != waiters.end()) {
                    Impl::RegisteredWaiter peer = std::move(wit->second);
                    waiters.erase(wit);

                    std::array<uint8_t, 16> pair_nonce{};
                    (void)RAND_bytes(pair_nonce.data(), pair_nonce.size());

                    const auto wire_self = encode_assist_response(
                        secret_, kStatusPunchGo, rid, cnonce, pair_nonce,
                        obs, peer.observed, peer.ip_candidates, peer.mapped_endpoints);
                    const auto wire_peer = encode_assist_response(
                        secret_, kStatusPunchGo, rid, peer.client_nonce, pair_nonce,
                        peer.observed, obs, ip_cands, mapped_eps);

                    impl_->pairs_matched.fetch_add(1, std::memory_order_relaxed);
                    queue_reply(cfd, wire_self);
                    queue_reply(peer.fd, wire_peer);
                } else {
                    const auto self_key = std::make_pair(rid, op);
                    auto prev = waiters.find(self_key);
                    if (prev != waiters.end()) {
                        ::close(prev->second.fd);
                        waiters.erase(prev);
                    } else if (waiters.size() >= kMaxAssistWaiters) {
                        ::close(cfd);
                        continue;
                    }
                    Impl::RegisteredWaiter w;
                    w.fd = cfd;
                    w.side = op;
                    w.rendezvous_id = rid;
                    w.client_nonce = cnonce;
                    w.observed = obs;
                    w.ip_candidates = std::move(ip_cands);
                    w.mapped_endpoints = std::move(mapped_eps);
                    w.expires_at = now + std::chrono::milliseconds(lease_ms);
                    waiters.emplace(self_key, std::move(w));
                }
            }

            impl_->active_waiters.store(waiters.size(), std::memory_order_relaxed);

            // 4. Poll until readable/writable event or next expiry.
            const auto poll_tp = std::chrono::steady_clock::now();
            const bool can_accept = (impl_->listen_fd >= 0 && poll_tp >= accept_backoff_until);
            pfds.clear();
            pfds.push_back(pollfd{impl_->stop_rfd, POLLIN, 0});
            if (can_accept) {
                pfds.push_back(pollfd{impl_->listen_fd, POLLIN, 0});
            }
            for (const auto& pc : pending) {
                pfds.push_back(pollfd{pc.fd, POLLIN, 0});
            }
            for (const auto& [k, w] : waiters) {
                (void)k;
                pfds.push_back(pollfd{w.fd, POLLIN, 0});
            }
            for (const auto& r : replies) {
                pfds.push_back(pollfd{r.fd, POLLOUT, 0});
            }

            int poll_ms = 100;
            if (!can_accept && poll_tp < accept_backoff_until) {
                const int64_t rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        accept_backoff_until - poll_tp)
                                        .count();
                poll_ms = static_cast<int>(std::clamp<int64_t>(rem, 1, 100));
            }

            if (impl_->stop_flag.load(std::memory_order_acquire)) break;
            const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), poll_ms);
            if (rc > 0 && (pfds[0].revents & POLLIN) != 0) {
                uint8_t drain[32];
                while (::read(impl_->stop_rfd, drain, sizeof(drain)) > 0) {
                }
            }
        }

        for (const auto& pc : pending) ::close(pc.fd);
        for (const auto& [k, w] : waiters) {
            (void)k;
            ::close(w.fd);
        }
        for (const auto& r : replies) ::close(r.fd);
        impl_->active_waiters.store(0, std::memory_order_relaxed);
    });
    } catch (...) {
        impl_->running.store(false, std::memory_order_release);
        bound_port_.store(0, std::memory_order_release);
        ::close(impl_->listen_fd);
        impl_->listen_fd = -1;
        ::close(impl_->stop_rfd);
        impl_->stop_rfd = -1;
        ::close(impl_->stop_wfd);
        impl_->stop_wfd = -1;
        OPENSSL_cleanse(secret_.data(), secret_.size());
        error = "p2pAssist failed to start worker thread";
        return false;
    }

    return true;
}

void P2pAssistServer::stop() {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->start_stop_mu);
    if (!impl_->running.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    impl_->stop_flag.store(true, std::memory_order_release);
    if (impl_->stop_wfd >= 0) {
        const uint8_t b = 1;
        if (::write(impl_->stop_wfd, &b, 1) < 0) {}
    }
    if (impl_->thread.joinable()) {
        impl_->thread.join();
    }
    if (impl_->listen_fd >= 0) {
        ::close(impl_->listen_fd);
        impl_->listen_fd = -1;
    }
    if (impl_->stop_rfd >= 0) {
        ::close(impl_->stop_rfd);
        impl_->stop_rfd = -1;
    }
    if (impl_->stop_wfd >= 0) {
        ::close(impl_->stop_wfd);
        impl_->stop_wfd = -1;
    }
    OPENSSL_cleanse(secret_.data(), secret_.size());
    bound_port_.store(0, std::memory_order_release);
}

P2pAssistStatsSnapshot P2pAssistServer::stats() const noexcept {
    P2pAssistStatsSnapshot s;
    if (!impl_) return s;
    s.registrations_total = impl_->registrations_total.load(std::memory_order_relaxed);
    s.pairs_matched = impl_->pairs_matched.load(std::memory_order_relaxed);
    s.probes_served = impl_->probes_served.load(std::memory_order_relaxed);
    s.auth_failures = impl_->auth_failures.load(std::memory_order_relaxed);
    s.replay_rejects = impl_->replay_rejects.load(std::memory_order_relaxed);
    s.wait_timeouts = impl_->wait_timeouts.load(std::memory_order_relaxed);
    s.active_waiters = impl_->active_waiters.load(std::memory_order_relaxed);
    return s;
}

}  // namespace kerlico
