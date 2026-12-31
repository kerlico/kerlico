#include "kerlico/server/port_forward.hpp"
#include "kerlico/server/forward/common.hpp"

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

using forward_detail::steady_now_ns;

namespace {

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

void ensure_nofile_headroom(size_t socket_count) {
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
    // TcpConn counts reads from an adopted target as downlink. A forwarder
    // adopts the client socket instead, so those reads count as uplink.
    TrafficCounters swapped;
    for (size_t i = 0; i < 3; ++i) {
        swapped.uplink[i] = normal.downlink[i];
        swapped.downlink[i] = normal.uplink[i];
    }
    swapped.endpoint_uplink = normal.endpoint_downlink;
    swapped.endpoint_downlink = normal.endpoint_uplink;
    return swapped;
}

}  // namespace

PortForwardManager::PortForwardManager(bgp::OverlayRouter& router,
                                       std::shared_ptr<DnsResolver> dns,
                                       Stats& stats)
    : router_(router), dns_(std::move(dns)), stats_(stats) {}

PortForwardManager::~PortForwardManager() {
    stop();
}

bool PortForwardManager::bind_listener(const ForwardConfig& rule, const sockaddr_storage& addr,
                                       socklen_t len, Binding binding, std::string& error) {
    const auto& tag = rule.tag;
    const auto& listen_ip = rule.listen;
    const int family = addr.ss_family;
    const bool is_tcp = binding.is_tcp;
    const uint16_t local_port = binding.local_port;
    const int socktype = is_tcp ? SOCK_STREAM : SOCK_DGRAM;
    const int fd = ::socket(family, socktype, 0);
    forward_detail::PendingSocket socket(fd);
    if (fd < 0) {
        error = "forward " + tag + " failed to open socket for " + listen_ip + ":" +
                std::to_string(local_port) + " (errno " + std::to_string(errno) + ")";
        return false;
    }
    if (!forward_detail::set_nonblock_cloexec(fd)) {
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

    sockaddr_storage ss = addr;
    if (family == AF_INET) {
        reinterpret_cast<sockaddr_in*>(&ss)->sin_port = htons(local_port);
    } else {
        reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = htons(local_port);
    }

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), len) != 0) {
        error = "forward " + tag + " failed to bind " + (is_tcp ? "TCP " : "UDP ") +
                listen_ip + ":" + std::to_string(local_port);
        return false;
    }
    if (is_tcp && ::listen(fd, 256) != 0) {
        error = "forward " + tag + " failed to listen on TCP " +
                listen_ip + ":" + std::to_string(local_port);
        return false;
    }

    const uint32_t token = static_cast<uint32_t>(bindings_.size());
    if (!register_poll_read(fd, token)) {
        error = "forward " + tag + " failed to register poll watch on port " +
                std::to_string(local_port);
        return false;
    }
    binding.fd = fd;
    bindings_.push_back(binding);
    socket.release();
    return true;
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

bool PortForwardManager::start(const std::vector<ForwardConfig>& rules, std::string& error) {
    if (started_.load(std::memory_order_acquire)) return true;
    if (rules.empty()) return true;

    try {
        if (prepare_bindings(rules, error)) {
            stopping_.store(false, std::memory_order_release);
            loop_thread_ = CompactThread([this] { event_loop(); });
            started_.store(true, std::memory_order_release);
            return true;
        }
    } catch (...) {
        error = "port forwarder failed to initialize listeners or reactor";
    }
    // No worker is running. Roll back every earlier binding, including the
    // TCP half of a combined rule whose UDP bind failed.
    close_all_fds();
    rules_.clear();
    return false;
}

bool PortForwardManager::prepare_bindings(const std::vector<ForwardConfig>& rules,
                                           std::string& error) {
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
        !forward_detail::set_nonblock_cloexec(wake_pipe_[0]) ||
        !forward_detail::set_nonblock_cloexec(wake_pipe_[1]) ||
        !register_poll_read(wake_pipe_[0], forward_detail::kWakeToken)) {
        error = "port forwarder failed to initialize wakeup pipe";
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

    const int64_t start_ns = steady_now_ns();
    for (const auto& cfg : rules) {
        auto rs = std::make_unique<RuleState>();
        rs->tag = cfg.tag;
        rs->target = cfg.target;
        initialize_target(*rs, start_ns);
        rs->normal_counters = stats_.bind("", cfg.tag, "forward");
        rs->adopted_tcp_counters = make_adopted_client_counters(rs->normal_counters);

        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        in_addr listen_v4{};
        in6_addr listen_v6{};
        if (::inet_pton(AF_INET, cfg.listen.c_str(), &listen_v4) == 1) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = listen_v4;
            ss_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, cfg.listen.c_str(), &listen_v6) == 1) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = listen_v6;
            ss_len = sizeof(sockaddr_in6);
        } else {
            error = "forward " + cfg.tag + " has bad listen address";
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
                Binding binding{-1, true, rule_index, local_port, dst_port};
                if (want_tcp && !bind_listener(cfg, ss, ss_len, binding, error)) return false;
                binding.is_tcp = false;
                if (want_udp && !bind_listener(cfg, ss, ss_len, binding, error)) return false;
            }
        }
    }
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

    // Datagram sinks borrow the bound sockets. Wait for active sendto calls
    // before closing any descriptor that a reply callback could still use.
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

}  // namespace kerlico
