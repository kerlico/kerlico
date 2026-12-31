#include "port_forward.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif

namespace kerlico {

namespace {

constexpr uint32_t kWakeToken = 0xFFFFFFFFu;
constexpr int kRelayIdleTimeoutSec = 300;
constexpr int64_t kAcceptBackoffNs = 100LL * 1'000'000LL;
constexpr int64_t kDnsPositiveCacheNs = 30LL * 1'000'000'000LL;
constexpr int64_t kDnsRefreshAheadNs = 24LL * 1'000'000'000LL;
constexpr int64_t kDnsNegativeCacheNs = 1LL * 1'000'000'000LL;
constexpr size_t kMaxPendingDnsUdpPerRule = 32;
constexpr size_t kMaxReadyDnsUdpQueue = 256;
constexpr size_t kMaxConcurrentDnsJobs = 16;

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

    rlim_t os_max = rl.rlim_max;
#ifdef __APPLE__
    int max_per_proc = 0;
    size_t mlen = sizeof(max_per_proc);
    if (::sysctlbyname("kern.maxfilesperproc", &max_per_proc, &mlen, nullptr, 0) == 0 &&
        max_per_proc > 0) {
        const rlim_t sysctl_cap = static_cast<rlim_t>(max_per_proc);
        os_max = (os_max == RLIM_INFINITY) ? sysctl_cap : std::min<rlim_t>(os_max, sysctl_cap);
    } else if (os_max == RLIM_INFINITY) {
#ifdef OPEN_MAX
        os_max = static_cast<rlim_t>(OPEN_MAX);
#else
        os_max = 10240;
#endif
    }
#endif

    const rlim_t desired = static_cast<rlim_t>(
        std::min<size_t>(65536u, std::max<size_t>(4096u, socket_count * 4u + 1024u)));
    const rlim_t target = (os_max == RLIM_INFINITY) ? desired : std::min<rlim_t>(desired, os_max);
    if (rl.rlim_cur >= target) return;

    std::vector<rlim_t> candidates = {target};
    if (os_max != RLIM_INFINITY && os_max > rl.rlim_cur) {
        candidates.push_back(os_max);
    }
#ifdef OPEN_MAX
    if (static_cast<rlim_t>(OPEN_MAX) > rl.rlim_cur) {
        candidates.push_back(static_cast<rlim_t>(OPEN_MAX));
    }
#endif
    for (rlim_t fallback : {rlim_t(32768), rlim_t(16384), rlim_t(10240),
                            rlim_t(8192), rlim_t(4096), rlim_t(2048)}) {
        if (fallback > rl.rlim_cur) candidates.push_back(fallback);
    }

    for (rlim_t cand : candidates) {
        if (cand <= rl.rlim_cur) continue;
        rlimit attempt = rl;
        attempt.rlim_cur = (rl.rlim_max == RLIM_INFINITY)
                               ? cand
                               : std::min<rlim_t>(cand, rl.rlim_max);
        if (attempt.rlim_cur > rl.rlim_cur && ::setrlimit(RLIMIT_NOFILE, &attempt) == 0) {
            return;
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

void PortForwardManager::begin_workers_shutdown() {
    std::lock_guard<std::mutex> lock(workers_mu_);
    workers_shutdown_ = true;
}

void PortForwardManager::reap_finished_workers() {
    std::vector<std::shared_ptr<WorkerEntry>> finished;
    {
        std::lock_guard<std::mutex> lock(workers_mu_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                finished.push_back(std::move(*it));
                it = workers_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& e : finished) {
        if (e->thread.joinable()) e->thread.join();
    }
}

bool PortForwardManager::spawn_worker(std::function<void()> fn) {
    reap_finished_workers();
    std::lock_guard<std::mutex> lock(workers_mu_);
    if (workers_shutdown_) return false;
    try {
        auto entry = std::make_shared<WorkerEntry>();
        entry->thread = CompactThread([entry, task = std::move(fn)]() mutable {
            try {
                task();
            } catch (...) {
            }
            entry->done.store(true, std::memory_order_release);
        });
        workers_.push_back(std::move(entry));
        return true;
    } catch (...) {
        return false;
    }
}

void PortForwardManager::join_all_workers() {
    std::vector<std::shared_ptr<WorkerEntry>> remaining;
    {
        std::lock_guard<std::mutex> lock(workers_mu_);
        workers_shutdown_ = true;
        remaining.swap(workers_);
    }
    for (auto& e : remaining) {
        if (e->thread.joinable()) e->thread.join();
    }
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

bool PortForwardManager::set_poll_read_enabled(int fd, uint32_t token, bool enabled) noexcept {
    if (poll_fd_ < 0 || fd < 0) return false;
#ifdef __linux__
    epoll_event ev{};
    ev.events = enabled ? EPOLLIN : 0u;
    ev.data.u32 = token;
    int rc = 0;
    do {
        rc = ::epoll_ctl(poll_fd_, EPOLL_CTL_MOD, fd, &ev);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#else
    struct kevent kev{};
    EV_SET(&kev, fd, EVFILT_READ, enabled ? EV_ENABLE : EV_DISABLE, 0, 0,
           reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
    int rc = 0;
    do {
        rc = ::kevent(poll_fd_, &kev, 1, nullptr, 0, nullptr);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#endif
}

void PortForwardManager::pause_tcp_accepts(int64_t resume_ns) noexcept {
    const int64_t now_ns = steady_now_ns();
    sweep_expired_udp_sessions(now_ns);
    reap_finished_workers();
    accept_resume_ns_ = std::max(accept_resume_ns_, resume_ns);
    if (tcp_accept_paused_) return;
    tcp_accept_paused_ = true;
    for (size_t i = 0; i < bindings_.size(); ++i) {
        if (bindings_[i].is_tcp && bindings_[i].fd >= 0) {
            (void)set_poll_read_enabled(bindings_[i].fd, static_cast<uint32_t>(i), false);
        }
    }
}

void PortForwardManager::resume_tcp_accepts() noexcept {
    if (!tcp_accept_paused_) return;
    tcp_accept_paused_ = false;
    accept_resume_ns_ = 0;
    for (size_t i = 0; i < bindings_.size(); ++i) {
        if (bindings_[i].is_tcp && bindings_[i].fd >= 0) {
            (void)set_poll_read_enabled(bindings_[i].fd, static_cast<uint32_t>(i), true);
        }
    }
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

    {
        std::lock_guard<std::mutex> lock(workers_mu_);
        workers_shutdown_ = false;
        workers_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(ready_udp_mu_);
        ready_udp_packets_.clear();
    }
    udp_sessions_.clear();
    udp_lru_.clear();
    tcp_accept_paused_ = false;
    accept_resume_ns_ = 0;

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
        if (is_tcp) {
            (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        }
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

    const int64_t start_ns = steady_now_ns();
    for (size_t ridx = 0; ridx < rules.size(); ++ridx) {
        const auto& cfg = rules[ridx];
        auto rs = std::make_unique<RuleState>();
        rs->tag = cfg.tag;
        rs->target = cfg.target;

        in_addr target_v4{};
        in6_addr target_v6{};
        if (::inet_pton(AF_INET, cfg.target.c_str(), &target_v4) == 1) {
            rs->literal_v4.push_back(cfg.target);
            rs->target_is_literal = true;
        } else if (::inet_pton(AF_INET6, cfg.target.c_str(), &target_v6) == 1) {
            rs->literal_v6.push_back(cfg.target);
            rs->target_is_literal = true;
        } else if (dns_) {
            // Seed static `dns.hosts` matches immediately in memory without network I/O.
            const std::string norm = dns_wire::normalize_host(cfg.target);
            const auto& hosts = dns_->config().hosts;
            if (hosts.find(norm) != hosts.end()) {
                ResolvedAddresses seeded = dns_->resolve(cfg.target);
                if (!seeded.empty()) {
                    rs->cached_v4 = std::move(seeded.v4);
                    rs->cached_v6 = std::move(seeded.v6);
                    rs->cache_expires_ns = start_ns + kDnsPositiveCacheNs;
                    rs->cache_refresh_ns = start_ns + kDnsRefreshAheadNs;
                }
            }
        }
        rs->normal_counters = stats_.bind("", cfg.tag, "forward");
        rs->adopted_tcp_counters = make_adopted_client_counters(rs->normal_counters);

        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        int family = 0;
        in_addr listen_v4{};
        in6_addr listen_v6{};
        if (::inet_pton(AF_INET, cfg.listen.c_str(), &listen_v4) == 1) {
            family = AF_INET;
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = listen_v4;
            ss_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, cfg.listen.c_str(), &listen_v6) == 1) {
            family = AF_INET6;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = listen_v6;
            ss_len = sizeof(sockaddr_in6);
        } else {
            error = "forward " + cfg.tag + " has bad listen address";
            close_all_fds();
            rules_.clear();
            return false;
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
                    rules_.clear();
                    return false;
                }
                if (want_udp &&
                    !bind_one_socket(family, ss, ss_len, local_port, dst_port,
                                     /*is_tcp=*/false, rule_index, cfg.tag, cfg.listen)) {
                    close_all_fds();
                    rules_.clear();
                    return false;
                }
            }
        }
    }

    stopping_.store(false, std::memory_order_release);
    try {
        loop_thread_ = CompactThread([this]() { this->event_loop(); });
    } catch (...) {
        error = "port forwarder failed to start reactor thread";
        close_all_fds();
        rules_.clear();
        return false;
    }

    started_.store(true, std::memory_order_release);
    return true;
}

void PortForwardManager::stop() {
    if (!started_.load(std::memory_order_acquire)) return;
    if (stopping_.exchange(true, std::memory_order_acq_rel)) return;

    begin_workers_shutdown();
    wake_loop();
    if (loop_thread_.joinable()) {
        loop_thread_.join();
    }

    // Clear all datagram sinks and synchronize any in-flight `::sendto` calls on `listen_fd`
    // BEFORE closing the bound UDP sockets.
    for (auto& [key, entry] : udp_sessions_) {
        (void)key;
        if (entry.session) {
            retire_udp_session(*entry.session);
        }
    }
    udp_sessions_.clear();
    udp_lru_.clear();

    join_all_workers();
    {
        std::lock_guard<std::mutex> lock(ready_udp_mu_);
        ready_udp_packets_.clear();
    }
    close_all_fds();
    rules_.clear();
    tcp_accept_paused_ = false;
    accept_resume_ns_ = 0;
    started_.store(false, std::memory_order_release);
}

bool PortForwardManager::try_get_cached_rule_target(RuleState& rule,
                                                    int64_t now_ns,
                                                    std::vector<std::string>& v4,
                                                    std::vector<std::string>& v6,
                                                    bool& should_refresh,
                                                    bool& negative_cached) const {
    should_refresh = false;
    negative_cached = false;
    if (rule.target_is_literal) {
        v4 = rule.literal_v4;
        v6 = rule.literal_v6;
        return true;
    }
    std::lock_guard<std::mutex> lock(rule.dns_mu);
    if (now_ns < rule.cache_expires_ns) {
        if (rule.cached_v4.empty() && rule.cached_v6.empty()) {
            negative_cached = true;
            return false;
        }
        v4 = rule.cached_v4;
        v6 = rule.cached_v6;
        if (now_ns >= rule.cache_refresh_ns && !rule.dns_resolving) {
            should_refresh = true;
        }
        return true;
    }
    if (!rule.cached_v4.empty() || !rule.cached_v6.empty()) {
        // Serve stale-while-revalidate while an async refresh runs off-reactor.
        v4 = rule.cached_v4;
        v6 = rule.cached_v6;
        if (!rule.dns_resolving) should_refresh = true;
        return true;
    }
    return false;
}

void PortForwardManager::resolve_rule_target_blocking(RuleState& rule,
                                                      std::vector<std::string>& v4,
                                                      std::vector<std::string>& v6) const {
    if (rule.target_is_literal) {
        v4 = rule.literal_v4;
        v6 = rule.literal_v6;
        return;
    }
    const int64_t now_ns = steady_now_ns();
    {
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        if (now_ns < rule.cache_expires_ns) {
            v4 = rule.cached_v4;
            v6 = rule.cached_v6;
            return;
        }
    }
    if (!dns_) return;
    ResolvedAddresses res = dns_->resolve(rule.target);
    const int64_t done_ns = steady_now_ns();
    {
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        rule.cached_v4 = res.v4;
        rule.cached_v6 = res.v6;
        if (res.empty()) {
            rule.cache_expires_ns = done_ns + kDnsNegativeCacheNs;
            rule.cache_refresh_ns = rule.cache_expires_ns;
        } else {
            rule.cache_expires_ns = done_ns + kDnsPositiveCacheNs;
            rule.cache_refresh_ns = done_ns + kDnsRefreshAheadNs;
        }
    }
    v4 = std::move(res.v4);
    v6 = std::move(res.v6);
}

void PortForwardManager::schedule_async_dns_refresh(
    uint32_t rule_index,
    std::optional<PendingUdpDatagram> waiting_pkt) {
    if (!dns_ || rule_index >= rules_.size() || stopping_.load(std::memory_order_acquire)) {
        return;
    }
    RuleState& rule = *rules_[rule_index];
    {
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        if (waiting_pkt.has_value() && rule.waiting_udp.size() < kMaxPendingDnsUdpPerRule) {
            rule.waiting_udp.push_back(std::move(*waiting_pkt));
        }
        if (rule.dns_resolving) return;
        const size_t prev = in_flight_dns_jobs_.fetch_add(1, std::memory_order_acq_rel);
        if (prev >= kMaxConcurrentDnsJobs) {
            in_flight_dns_jobs_.fetch_sub(1, std::memory_order_acq_rel);
            rule.waiting_udp.clear();
            return;
        }
        rule.dns_resolving = true;
    }

    const bool spawned = spawn_worker([this, rule_index]() {
        struct DnsJobGuard {
            std::atomic<size_t>& cnt;
            ~DnsJobGuard() { cnt.fetch_sub(1, std::memory_order_acq_rel); }
        } guard{in_flight_dns_jobs_};

        if (stopping_.load(std::memory_order_acquire) || rule_index >= rules_.size() || !dns_) {
            return;
        }
        RuleState& r = *rules_[rule_index];
        ResolvedAddresses res = dns_->resolve(r.target);
        const int64_t done_ns = steady_now_ns();

        std::vector<PendingUdpDatagram> released;
        {
            std::lock_guard<std::mutex> lock(r.dns_mu);
            r.dns_resolving = false;
            if (!res.empty()) {
                r.cached_v4 = std::move(res.v4);
                r.cached_v6 = std::move(res.v6);
                r.cache_expires_ns = done_ns + kDnsPositiveCacheNs;
                r.cache_refresh_ns = done_ns + kDnsRefreshAheadNs;
                released.swap(r.waiting_udp);
            } else {
                if (r.cached_v4.empty() && r.cached_v6.empty()) {
                    r.cache_expires_ns = done_ns + kDnsNegativeCacheNs;
                    r.cache_refresh_ns = r.cache_expires_ns;
                } else {
                    r.cache_refresh_ns = done_ns + kDnsNegativeCacheNs;
                }
                r.waiting_udp.clear();
            }
        }

        if (!released.empty() && !stopping_.load(std::memory_order_acquire)) {
            bool queued_any = false;
            {
                std::lock_guard<std::mutex> qlock(ready_udp_mu_);
                for (auto& pkt : released) {
                    if (ready_udp_packets_.size() >= kMaxReadyDnsUdpQueue) break;
                    ready_udp_packets_.push_back(std::move(pkt));
                    queued_any = true;
                }
            }
            if (queued_any) wake_loop();
        }
    });

    if (!spawned) {
        in_flight_dns_jobs_.fetch_sub(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        rule.dns_resolving = false;
        rule.waiting_udp.clear();
    }
}

void PortForwardManager::handle_tcp_accept(uint32_t binding_index) {
    if (tcp_accept_paused_ || binding_index >= bindings_.size()) return;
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
            if (errno == EMFILE || errno == ENFILE) {
                pause_tcp_accepts(steady_now_ns() + kAcceptBackoffNs);
            }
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
        const bool spawned = spawn_worker([this, client_fd, rule_idx, dst_port]() {
            struct DialGuard {
                std::atomic<size_t>& cnt;
                ~DialGuard() { cnt.fetch_sub(1, std::memory_order_acq_rel); }
            } guard{in_flight_tcp_dials_};

            if (stopping_.load(std::memory_order_acquire) || rule_idx >= rules_.size()) {
                ::close(client_fd);
                return;
            }
            RuleState& rule = *rules_[rule_idx];
            std::vector<std::string> v4;
            std::vector<std::string> v6;
            resolve_rule_target_blocking(rule, v4, v6);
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

void PortForwardManager::evict_one_udp_session_lru(int64_t now_ns) {
    // O(1) doubly-linked LRU eviction: promote at most 8 front entries whose `last_active_ns`
    // was refreshed asynchronously by return downlink traffic, then evict `udp_lru_.front()`.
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
        // Cached UdpFlow expired or was closed/aborted by UserSpaceStack (`write()` returned 0
        // or threw): retire it and transparently open a fresh UdpFlow below.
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
    // Walk from `udp_lru_.front()` (oldest) while entries are expired; promote at most 16
    // downlink-refreshed entries so housekeeping remains O(1) + O(expired).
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

void PortForwardManager::event_loop() {
    std::vector<uint8_t> udp_scratch(65536);
    int64_t next_housekeeping_ns = steady_now_ns() + 5'000'000'000LL;

    while (!stopping_.load(std::memory_order_acquire)) {
        int wait_ms = 1000;
        if (tcp_accept_paused_) {
            const int64_t now_ns = steady_now_ns();
            if (now_ns >= accept_resume_ns_) {
                resume_tcp_accepts();
            } else {
                const int64_t rem_ms = (accept_resume_ns_ - now_ns + 999'999LL) / 1'000'000LL;
                wait_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, 1000));
            }
        }

#ifdef __linux__
        epoll_event events[128];
        const int n = ::epoll_wait(poll_fd_, events, 128, wait_ms);
#else
        struct kevent events[128];
        timespec ts{wait_ms / 1000, static_cast<long>((wait_ms % 1000) * 1'000'000L)};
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
                drain_ready_udp_packets();
                continue;
            }
            if (token >= bindings_.size()) continue;
            if (bindings_[token].is_tcp) {
                handle_tcp_accept(token);
            } else {
                handle_udp_readable(token, udp_scratch.data(), udp_scratch.size());
            }
        }

        drain_ready_udp_packets();

        const int64_t now_ns = steady_now_ns();
        if (tcp_accept_paused_ && now_ns >= accept_resume_ns_) {
            resume_tcp_accepts();
        }
        if (now_ns >= next_housekeeping_ns) {
            sweep_expired_udp_sessions(now_ns);
            reap_finished_workers();
            next_housekeeping_ns = now_ns + 5'000'000'000LL;
        }
    }
}

}  // namespace kerlico
