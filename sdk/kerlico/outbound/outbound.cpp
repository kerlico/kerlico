#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kerlico/outbound/outbound.hpp"
#include "kerlico/outbound/destination.hpp"
#include "kerlico/outbound/landing_guard.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __linux__
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#endif

namespace kerlico {

namespace {

#ifdef SIGPIPE
struct IgnoreSigpipeInit {
    IgnoreSigpipeInit() noexcept { std::signal(SIGPIPE, SIG_IGN); }
} const g_ignore_sigpipe_init{};
#endif

using outbound_detail::is_imds_ip_text;
using outbound_detail::is_imds_target;
using outbound_detail::LandingRecursionGuard;

constexpr int kConnectTimeoutMs = 10'000;
constexpr int64_t kRelayIdleTimeoutSec = 300;
constexpr int kUdpPollSliceMs = 100;
constexpr int kTcpPollSliceMs = 250;

int64_t now_steady_sec() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

int64_t steady_tp_to_ns(std::chrono::steady_clock::time_point tp) noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
}

std::chrono::steady_clock::time_point ns_to_steady_tp(int64_t ns) noexcept {
    return std::chrono::steady_clock::time_point(
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
            std::chrono::nanoseconds(ns)));
}

void set_socket_defaults(int fd, Transport transport) {
    if (transport == Transport::Tcp) {
        tune_tcp_socket(fd);
    } else {
#ifdef SO_NOSIGPIPE
        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    }
}

bool connect_tcp_nonblocking(int fd, const sockaddr* addr, socklen_t addr_len, int timeout_ms) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }

    int rc = ::connect(fd, addr, addr_len);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            return false;
        }
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) rem_ms = 1;
            pollfd pfd{fd, POLLOUT, 0};
            int pr = ::poll(&pfd, 1, rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (pr == 0) return false;
            break;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            return false;
        }
    }

    return ::fcntl(fd, F_SETFL, flags) == 0;
}

// Polls `fd` for readability in slices until ready, stopped, or idle timeout expires.
// Returns 1 when ready to read, 0 on stop/idle-timeout, -1 on poll error.
int wait_fd_readable(int fd, int slice_ms, const std::atomic<bool>* stop_flag,
                     const std::atomic<int64_t>& last_activity_sec, int64_t idle_timeout_sec) {
    for (;;) {
        if (stop_flag && stop_flag->load(std::memory_order_relaxed)) return 0;
        if (now_steady_sec() - last_activity_sec.load(std::memory_order_relaxed) >=
            idle_timeout_sec) {
            return 0;
        }
        pollfd pfd{fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, slice_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) continue;
        if ((pfd.revents & POLLNVAL) != 0) return -1;
        return 1;
    }
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

// Reusable 128 KiB user-space relay buffer: halves user/kernel copy & stream
// call transitions on high-throughput flows while staying TLS-pooled (1 slab
// per active worker thread; touches zero memory on Linux zero-copy splice()).
constexpr size_t kRelayBufferSize = 128 * 1024;
thread_local std::unique_ptr<uint8_t[]> g_tls_relay_slab;
thread_local bool g_tls_relay_busy = false;

struct RelayBuffer {
    uint8_t* data{nullptr};
    std::unique_ptr<uint8_t[]> fallback;
    bool borrowed_tls{false};

    RelayBuffer() {
        if (!g_tls_relay_busy) {
            if (!g_tls_relay_slab) {
                g_tls_relay_slab.reset(new uint8_t[kRelayBufferSize]);
            }
            g_tls_relay_busy = true;
            borrowed_tls = true;
            data = g_tls_relay_slab.get();
        } else {
            fallback.reset(new uint8_t[kRelayBufferSize]);
            data = fallback.get();
        }
    }

    ~RelayBuffer() {
        if (borrowed_tls) {
            g_tls_relay_busy = false;
        }
    }

    RelayBuffer(const RelayBuffer&) = delete;
    RelayBuffer& operator=(const RelayBuffer&) = delete;
};

#ifdef __linux__
enum class SpliceResult {
    Eof,
    Unsupported,
    Error,
};

bool write_fd_all_blocking(int dst_fd, const uint8_t* buf, size_t len, size_t& written_out) {
    written_out = 0;
    while (written_out < len) {
        ssize_t w = ::send(dst_fd, buf + written_out, len - written_out, send_flags());
        if (w < 0 && errno == ENOTSOCK) {
            w = ::write(dst_fd, buf + written_out, len - written_out);
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pollfd pfd{dst_fd, POLLOUT, 0};
                int pr = ::poll(&pfd, 1, -1);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return false;
                }
                if ((pfd.revents & POLLNVAL) != 0) return false;
                continue;
            }
            return false;
        }
        if (w == 0) return false;
        written_out += static_cast<size_t>(w);
    }
    return true;
}

SpliceResult splice_stream_loop(
    int src_fd, int dst_fd,
    const std::shared_ptr<std::atomic<uint64_t>> (&dir_counters)[3],
    const std::shared_ptr<std::atomic<uint64_t>>& endpoint_counter,
    const std::atomic<bool>* stop_flag,
    std::atomic<int64_t>* last_activity_sec,
    int64_t idle_timeout_sec) {
    int p[2] = {-1, -1};
    if (::pipe2(p, O_CLOEXEC) != 0) {
        return SpliceResult::Unsupported;
    }
    (void)::fcntl(p[0], F_SETPIPE_SZ, 262144);

    struct PipeGuard {
        int fds[2];
        ~PipeGuard() {
            if (fds[0] >= 0) ::close(fds[0]);
            if (fds[1] >= 0) ::close(fds[1]);
        }
    } guard{{p[0], p[1]}};

    auto add_traffic = [&](size_t bytes) {
        if (bytes == 0) return;
        dir_counters[0]->fetch_add(bytes, std::memory_order_relaxed);
        dir_counters[1]->fetch_add(bytes, std::memory_order_relaxed);
        dir_counters[2]->fetch_add(bytes, std::memory_order_relaxed);
        if (endpoint_counter) {
            endpoint_counter->fetch_add(bytes, std::memory_order_relaxed);
        }
    };

    auto sub_traffic = [&](size_t bytes) {
        if (bytes == 0) return;
        dir_counters[0]->fetch_sub(bytes, std::memory_order_relaxed);
        dir_counters[1]->fetch_sub(bytes, std::memory_order_relaxed);
        dir_counters[2]->fetch_sub(bytes, std::memory_order_relaxed);
        if (endpoint_counter) {
            endpoint_counter->fetch_sub(bytes, std::memory_order_relaxed);
        }
    };

    constexpr size_t kSpliceChunk = 65536;
    bool any_read_spliced = false;
    bool any_write_spliced = false;

    while (!stop_flag || !stop_flag->load(std::memory_order_relaxed)) {
        if (last_activity_sec) {
            int ready = wait_fd_readable(src_fd, stop_flag ? 200 : kTcpPollSliceMs, stop_flag,
                                         *last_activity_sec, idle_timeout_sec);
            if (ready == 0) {
                return (stop_flag && stop_flag->load(std::memory_order_relaxed))
                           ? SpliceResult::Eof
                           : SpliceResult::Error;
            }
            if (ready < 0) return SpliceResult::Error;
        }
        ssize_t r = ::splice(src_fd, nullptr, p[1], nullptr, kSpliceChunk,
                             SPLICE_F_MOVE | SPLICE_F_MORE);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pollfd pfd{src_fd, POLLIN, 0};
                int pr = ::poll(&pfd, 1, stop_flag ? 200 : kTcpPollSliceMs);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return SpliceResult::Error;
                }
                if (pr == 0) continue;
                if ((pfd.revents & POLLNVAL) != 0) return SpliceResult::Error;
                continue;
            }
            if (!any_read_spliced && (errno == EINVAL || errno == ENOSYS)) {
                return SpliceResult::Unsupported;
            }
            return SpliceResult::Error;
        }
        if (r == 0) {
            return SpliceResult::Eof;
        }
        any_read_spliced = true;
        if (last_activity_sec) {
            last_activity_sec->store(now_steady_sec(), std::memory_order_relaxed);
        }

        const size_t total_chunk = static_cast<size_t>(r);
        add_traffic(total_chunk);

        size_t remaining = total_chunk;
        size_t sent = 0;
        bool write_err = false;
        while (remaining > 0) {
            ssize_t w = ::splice(p[0], nullptr, dst_fd, nullptr, remaining, SPLICE_F_MOVE);
            if (w < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    pollfd pfd{dst_fd, POLLOUT, 0};
                    int pr = ::poll(&pfd, 1, kTcpPollSliceMs);
                    if (pr < 0) {
                        if (errno == EINTR) continue;
                        write_err = true;
                        break;
                    }
                    if (pr == 0) {
                        if (last_activity_sec &&
                            now_steady_sec() - last_activity_sec->load(std::memory_order_relaxed) >=
                                idle_timeout_sec) {
                            write_err = true;
                            break;
                        }
                        continue;
                    }
                    if ((pfd.revents & POLLNVAL) != 0) {
                        write_err = true;
                        break;
                    }
                    continue;
                }
                if (!any_write_spliced && (errno == EINVAL || errno == ENOSYS)) {
                    // Drain bytes already pulled into p[0] via user-space fallback
                    // so no data is lost before switching back to portable relay.
                    RelayBuffer fallback_buf;
                    while (remaining > 0) {
                        ssize_t pr = ::read(
                            p[0], fallback_buf.data,
                            std::min(remaining, kRelayBufferSize));
                        if (pr < 0) {
                            if (errno == EINTR) continue;
                            write_err = true;
                            break;
                        }
                        if (pr == 0) {
                            write_err = true;
                            break;
                        }
                        size_t fw = 0;
                        bool ok = write_fd_all_blocking(dst_fd, fallback_buf.data,
                                                        static_cast<size_t>(pr), fw);
                        sent += fw;
                        remaining -= static_cast<size_t>(pr);
                        if (!ok) {
                            write_err = true;
                            break;
                        }
                    }
                    if (sent < total_chunk) sub_traffic(total_chunk - sent);
                    return write_err ? SpliceResult::Error : SpliceResult::Unsupported;
                }
                write_err = true;
                break;
            }
            if (w == 0) {
                write_err = true;
                break;
            }
            any_write_spliced = true;
            sent += static_cast<size_t>(w);
            remaining -= static_cast<size_t>(w);
            if (last_activity_sec) {
                last_activity_sec->store(now_steady_sec(), std::memory_order_relaxed);
            }
        }

        if (sent < total_chunk) {
            sub_traffic(total_chunk - sent);
        }
        if (write_err) {
            return SpliceResult::Error;
        }
    }
    return SpliceResult::Eof;
}
#endif

}  // namespace

std::optional<std::vector<uint8_t>> Outbound::exchange_dns_upstream(
    const DnsUpstream& upstream, Transport transport, const uint8_t* query, size_t length) const {
    if (upstream.outbound == "default" || upstream.outbound == "native-v4" ||
        upstream.outbound == "native-v6") {
        int fam = dns_wire::ip_literal_family(upstream.address);
        if (upstream.outbound == "native-v4" && fam != 4) return std::nullopt;
        if (upstream.outbound == "native-v6" && fam != 6) return std::nullopt;
        return dns_wire::native_exchange(upstream.address, upstream.port, transport, query, length);
    }

    if (upstream.outbound == "landing" || upstream.outbound.rfind("landing:", 0) == 0) {
        if (LandingRecursionGuard::in_progress()) return std::nullopt;
        LandingRecursionGuard guard;
        std::optional<std::string> lname;
        if (upstream.outbound.size() > 8) lname = upstream.outbound.substr(8);
        auto endpoints = resolve_landing_endpoints(lname);
        if (!endpoints.has_value()) return std::nullopt;

        Destination dst{upstream.address, upstream.port, transport};
        for (const LandingEndpoint& endpoint : *endpoints) {
            if (!endpoint.dial) continue;
            std::shared_ptr<InboundStream> remote;
            try {
                remote = endpoint.dial(dst);
            } catch (...) {
                continue;
            }
            if (!remote) continue;

            try {
                if (transport == Transport::Udp) {
                    if (remote->write(query, length) != length) continue;
                    std::vector<uint8_t> resp(4096);
                    size_t n = remote->read(resp.data(), resp.size());
                    if (n < 12) continue;
                    resp.resize(n);
                    return resp;
                } else {
                    std::vector<uint8_t> framed(2 + length);
                    framed[0] = static_cast<uint8_t>((length >> 8) & 0xFF);
                    framed[1] = static_cast<uint8_t>(length & 0xFF);
                    std::memcpy(framed.data() + 2, query, length);
                    size_t sent = 0;
                    while (sent < framed.size()) {
                        size_t w = remote->write(framed.data() + sent, framed.size() - sent);
                        if (w == 0) break;
                        sent += w;
                    }
                    if (sent != framed.size()) continue;
                    uint8_t hdr[2];
                    size_t hgot = 0;
                    while (hgot < 2) {
                        size_t r = remote->read(hdr + hgot, 2 - hgot);
                        if (r == 0) break;
                        hgot += r;
                    }
                    if (hgot < 2) continue;
                    uint16_t rlen =
                        static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | uint16_t(hdr[1]));
                    if (rlen < 12) continue;
                    std::vector<uint8_t> resp(rlen);
                    size_t rgot = 0;
                    while (rgot < rlen) {
                        size_t r = remote->read(resp.data() + rgot, rlen - rgot);
                        if (r == 0) break;
                        rgot += r;
                    }
                    if (rgot == rlen) return resp;
                }
            } catch (...) {
                continue;
            }
        }
        return std::nullopt;
    }

    // warp-v4 / warp-v6 not yet active.
    return std::nullopt;
}

void Outbound::add_landing_endpoint(LandingEndpoint endpoint) {
    auto ptr = std::make_unique<LandingEndpoint>(std::move(endpoint));
    std::lock_guard<std::mutex> lock(landing_mutex_);
    auto it = endpoints_.find(ptr->name);
    if (it != endpoints_.end()) {
        retired_endpoints_.push_back(std::move(it->second));
        it->second = std::move(ptr);
    } else {
        std::string key = ptr->name;
        endpoints_.emplace(std::move(key), std::move(ptr));
    }
}

void Outbound::add_landing_policy(LandingPolicy policy) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    policies_[policy.name] = std::move(policy);
}

void Outbound::set_default_landing_policy(const std::string& name) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    default_policy_ = name;
}

std::optional<LandingSelection> Outbound::resolve_landing(
    const std::optional<std::string>& name) const {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    LandingSelection selection;
    if (name.has_value()) {
        if (auto policy = policies_.find(*name); policy != policies_.end()) {
            for (const auto& endpoint : policy->second.endpoints) {
                auto it = endpoints_.find(endpoint);
                if (it == endpoints_.end() || !it->second) return std::nullopt;
                selection.endpoints.push_back(it->second.get());
            }
            return selection.endpoints.empty() ? std::nullopt
                                               : std::optional{std::move(selection)};
        }
        if (auto endpoint = endpoints_.find(*name);
            endpoint != endpoints_.end() && endpoint->second) {
            selection.endpoints.push_back(endpoint->second.get());
            return selection;
        }
        return std::nullopt;
    }
    if (!default_policy_.has_value()) return std::nullopt;
    auto policy = policies_.find(*default_policy_);
    if (policy == policies_.end()) return std::nullopt;
    for (const auto& endpoint : policy->second.endpoints) {
        auto it = endpoints_.find(endpoint);
        if (it == endpoints_.end() || !it->second) return std::nullopt;
        selection.endpoints.push_back(it->second.get());
    }
    return selection.endpoints.empty() ? std::nullopt : std::optional{std::move(selection)};
}

std::optional<std::vector<LandingEndpoint>> Outbound::resolve_landing_endpoints(
    const std::optional<std::string>& name) const {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    std::vector<LandingEndpoint> out;
    if (name.has_value()) {
        if (auto policy = policies_.find(*name); policy != policies_.end()) {
            out.reserve(policy->second.endpoints.size());
            for (const auto& endpoint : policy->second.endpoints) {
                auto it = endpoints_.find(endpoint);
                if (it == endpoints_.end() || !it->second) return std::nullopt;
                out.push_back(*it->second);
            }
            return out.empty() ? std::nullopt : std::optional{std::move(out)};
        }
        if (auto endpoint = endpoints_.find(*name);
            endpoint != endpoints_.end() && endpoint->second) {
            out.push_back(*endpoint->second);
            return out;
        }
        return std::nullopt;
    }
    if (!default_policy_.has_value()) return std::nullopt;
    auto policy = policies_.find(*default_policy_);
    if (policy == policies_.end()) return std::nullopt;
    out.reserve(policy->second.endpoints.size());
    for (const auto& endpoint : policy->second.endpoints) {
        auto it = endpoints_.find(endpoint);
        if (it == endpoints_.end() || !it->second) return std::nullopt;
        out.push_back(*it->second);
    }
    return out.empty() ? std::nullopt : std::optional{std::move(out)};
}

void Outbound::set_bypass_private_ip(bool enabled) {
    bypass_private_ip_.store(enabled, std::memory_order_relaxed);
}

bool Outbound::bypass_private_ip() const {
    return bypass_private_ip_.load(std::memory_order_relaxed);
}

void Outbound::set_udp_session_ttl(std::chrono::milliseconds ttl) {
    int64_t ms = ttl.count();
    if (ms < 1) ms = 1;
    udp_session_ttl_ms_.store(ms, std::memory_order_relaxed);
}

bool Outbound::dial_native(const Destination& destination, Handoff& flow, Exit exit,
                           TrafficCounters& counters, const DnsResolver& resolver,
                           std::optional<ResolvedAddresses>& resolved_cache,
                           bool connect_already_reported,
                           const std::function<void()>& on_dial_succeeded,
                           bool* relay_failed_out,
                           std::chrono::steady_clock::time_point* last_activity_out) const {
    if (relay_failed_out != nullptr) *relay_failed_out = false;
    if (!resolved_cache.has_value()) {
        QueryStrategy strat =
            (exit == Exit::NativeV4) ? QueryStrategy::UseIPv4 : QueryStrategy::UseIPv6;
        resolved_cache = resolver.resolve(destination.host, strat);
    }
    // Block DNS-rebound cloud metadata IMDS targets even when no IP rule ran earlier.
    if (is_imds_target(destination, resolved_cache)) {
        if (!connect_already_reported) {
            flow.stream->report_connect(false);
        } else {
            flow.stream->abort();
        }
        return false;
    }
    const auto& candidates =
        (exit == Exit::NativeV4) ? resolved_cache->v4 : resolved_cache->v6;
    if (candidates.empty()) {
        if (!connect_already_reported) {
            flow.stream->report_connect(false);
        } else {
            flow.stream->abort();
        }
        return false;
    }

    int family = (exit == Exit::NativeV4) ? AF_INET : AF_INET6;
    int socktype = (destination.transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
    int fd = -1;

    for (const auto& ip : candidates) {
        if (is_imds_ip_text(ip)) continue;
        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        if (family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(destination.port);
            if (::inet_pton(AF_INET, ip.c_str(), &sin->sin_addr) != 1) continue;
            ss_len = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(destination.port);
            if (::inet_pton(AF_INET6, ip.c_str(), &sin6->sin6_addr) != 1) continue;
            ss_len = sizeof(sockaddr_in6);
        }

        int candidate_fd = ::socket(family, socktype, 0);
        if (candidate_fd < 0) continue;
        set_socket_defaults(candidate_fd, destination.transport);
        bool connected = false;
        if (destination.transport == Transport::Tcp) {
            connected = connect_tcp_nonblocking(candidate_fd,
                                                reinterpret_cast<const sockaddr*>(&ss), ss_len,
                                                kConnectTimeoutMs);
        } else {
            connected =
                (::connect(candidate_fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) == 0);
        }
        if (connected) {
            fd = candidate_fd;
            break;
        }
        ::close(candidate_fd);
    }

    if (fd < 0) {
        if (!connect_already_reported) {
            flow.stream->report_connect(false);
        } else {
            flow.stream->abort();
        }
        return false;
    }

    const auto dial_tp = std::chrono::steady_clock::now();
    if (last_activity_out != nullptr) *last_activity_out = dial_tp;
    if (on_dial_succeeded) on_dial_succeeded();

    if (!connect_already_reported) {
        flow.stream->report_connect(true);
    }

    if (destination.transport == Transport::Tcp &&
        flow.stream->splice_read_fd() < 0 &&
        flow.stream->splice_write_fd() < 0) {
        if (flow.stream->try_adopt_native_tcp_fd(fd, counters, kRelayIdleTimeoutSec)) {
            return true;
        }
    } else if (destination.transport == Transport::Udp) {
        if (flow.stream->try_adopt_native_udp_fd(fd, counters, kRelayIdleTimeoutSec)) {
            return true;
        }
    }

    std::atomic<bool> down_done{false};
    std::atomic<bool> down_clean_eof{false};
    std::atomic<bool> down_remote_error{false};
    std::atomic<int64_t> last_activity_sec{now_steady_sec()};
    std::atomic<int64_t> last_activity_ns{steady_tp_to_ns(dial_tp)};
    const int down_poll_slice =
        (destination.transport == Transport::Udp) ? kUdpPollSliceMs : kTcpPollSliceMs;

    CompactThread down;
    try {
        down = CompactThread([&]() {
        std::optional<RelayBuffer> down_buf;
        // This thread owns reads on the native socket. A receive
        // timeout preserves idle checks without a poll before every read.
        const timeval slice{down_poll_slice / 1000, (down_poll_slice % 1000) * 1000};
        auto enable_timeout = [&] {
            return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &slice, sizeof(slice)) == 0;
        };
        bool timed_recv = destination.transport == Transport::Tcp && enable_timeout();
#ifdef __linux__
        bool splice_disabled = false;
#endif
        for (;;) {
#ifdef __linux__
            if (!splice_disabled && destination.transport == Transport::Tcp) {
                int dst_fd = flow.stream->splice_write_fd();
                if (dst_fd >= 0) {
                    SpliceResult sr = splice_stream_loop(
                        fd, dst_fd, counters.downlink, counters.endpoint_downlink, &down_done,
                        &last_activity_sec, kRelayIdleTimeoutSec);
                    if (sr == SpliceResult::Unsupported) {
                        splice_disabled = true;
                        continue;
                    }
                    if (sr == SpliceResult::Eof) {
                        down_clean_eof.store(true, std::memory_order_relaxed);
                    } else if (!down_done.load(std::memory_order_acquire)) {
                        down_remote_error.store(true, std::memory_order_relaxed);
                    }
                    break;
                }
            }
#endif
            if (!timed_recv && wait_fd_readable(fd, down_poll_slice, &down_done,
                                                last_activity_sec, kRelayIdleTimeoutSec) <= 0) {
                break;
            }

            if (!down_buf.has_value()) {
                // Keep the first UDP wait lazy for flows that never receive a reply.
                // On timeout setup failure, keep polling for the whole flow.
                if (destination.transport == Transport::Udp) {
                    // A declined adoption may have changed the descriptor flags.
                    // SO_RCVTIMEO does not block a nonblocking recv.
                    const int flags = ::fcntl(fd, F_GETFL, 0);
                    timed_recv = flags >= 0 && !(flags & O_NONBLOCK) && enable_timeout();
                }
                down_buf.emplace();
            }
            ssize_t n = ::recv(fd, down_buf->data, kRelayBufferSize, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (timed_recv && (errno == EAGAIN || errno == EWOULDBLOCK) &&
                    !down_done.load(std::memory_order_relaxed) &&
                    now_steady_sec() - last_activity_sec.load(std::memory_order_relaxed) <
                        kRelayIdleTimeoutSec) {
                    continue;
                }
                if (errno != EAGAIN && errno != EWOULDBLOCK &&
                    !down_done.load(std::memory_order_acquire)) {
                    down_remote_error.store(true, std::memory_order_relaxed);
                }
                break;
            }
            if (n == 0 && destination.transport == Transport::Udp) {
                // Zero denotes EOF in the stream contract. Drop an empty datagram
                // without extending the idle deadline. Shutdown also returns zero.
                if (down_done.load(std::memory_order_relaxed) ||
                    now_steady_sec() - last_activity_sec.load(std::memory_order_relaxed) >=
                        kRelayIdleTimeoutSec) break;
                continue;
            }
            if (n == 0) {
                down_clean_eof.store(true, std::memory_order_relaxed);
                break;
            }
            last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
            last_activity_ns.store(steady_tp_to_ns(std::chrono::steady_clock::now()),
                                   std::memory_order_relaxed);
            size_t written = 0;
            try {
                written = flow.stream->write(down_buf->data, static_cast<size_t>(n));
            } catch (...) {
                break;
            }
            counters.downlink[0]->fetch_add(written, std::memory_order_relaxed);
            counters.downlink[1]->fetch_add(written, std::memory_order_relaxed);
            counters.downlink[2]->fetch_add(written, std::memory_order_relaxed);
            if (written < static_cast<size_t>(n)) break;
            if (down_done.load(std::memory_order_relaxed)) break;
        }
        down_done.store(true, std::memory_order_release);
        if (destination.transport == Transport::Tcp) {
            if (down_clean_eof.load(std::memory_order_relaxed)) {
                flow.stream->close_write();
            } else {
                flow.stream->abort();
            }
        } else {
            flow.stream->abort();
        }
        });
    } catch (const std::system_error&) {
        if (relay_failed_out != nullptr) *relay_failed_out = true;
        ::close(fd);
        flow.stream->abort();
        return false;
    }

    std::optional<RelayBuffer> up_buf;
    bool up_error = false;
#ifdef __linux__
    bool up_splice_disabled = false;
#endif
    while (!down_done.load(std::memory_order_relaxed)) {
#ifdef __linux__
        if (!up_splice_disabled && destination.transport == Transport::Tcp) {
            int src_fd = flow.stream->splice_read_fd();
            if (src_fd >= 0) {
                SpliceResult sr = splice_stream_loop(
                    src_fd, fd, counters.uplink, counters.endpoint_uplink, &down_done,
                    &last_activity_sec, kRelayIdleTimeoutSec);
                if (sr == SpliceResult::Unsupported) {
                    up_splice_disabled = true;
                    continue;
                }
                if (sr == SpliceResult::Error) {
                    up_error = true;
                }
                break;
            }
        }
#endif
        if (destination.transport == Transport::Tcp) {
            int src_fd = flow.stream->splice_read_fd();
            if (src_fd >= 0) {
                int ready = wait_fd_readable(src_fd, kTcpPollSliceMs, &down_done,
                                             last_activity_sec, kRelayIdleTimeoutSec);
                if (ready <= 0) {
                    if (!down_done.load(std::memory_order_relaxed)) {
                        up_error = true;
                        down_done.store(true, std::memory_order_release);
                    }
                    break;
                }
            }
        }
        if (!up_buf.has_value()) up_buf.emplace();
        size_t n = 0;
        try {
            n = flow.stream->read(up_buf->data, kRelayBufferSize);
        } catch (...) {
            up_error = true;
            break;
        }
        if (n == 0) break;
        last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
        last_activity_ns.store(steady_tp_to_ns(std::chrono::steady_clock::now()),
                               std::memory_order_relaxed);
        counters.uplink[0]->fetch_add(n, std::memory_order_relaxed);
        counters.uplink[1]->fetch_add(n, std::memory_order_relaxed);
        counters.uplink[2]->fetch_add(n, std::memory_order_relaxed);
        size_t sent = 0;
        while (sent < n) {
            ssize_t w = ::send(fd, up_buf->data + sent, n - sent, send_flags());
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                up_error = true;
                down_done.store(true, std::memory_order_release);
                break;
            }
            sent += static_cast<size_t>(w);
        }
        if (sent < n) {
            const size_t unsent = n - sent;
            counters.uplink[0]->fetch_sub(unsent, std::memory_order_relaxed);
            counters.uplink[1]->fetch_sub(unsent, std::memory_order_relaxed);
            counters.uplink[2]->fetch_sub(unsent, std::memory_order_relaxed);
        }
        if (up_error) break;
    }
    if (destination.transport == Transport::Tcp && !up_error) {
        ::shutdown(fd, SHUT_WR);
    } else {
        down_done.store(true, std::memory_order_release);
        ::shutdown(fd, SHUT_RDWR);
    }
    down.join();
    ::close(fd);
    if (relay_failed_out != nullptr) {
        *relay_failed_out = (up_error || down_remote_error.load(std::memory_order_relaxed));
    }
    if (last_activity_out != nullptr) {
        *last_activity_out = ns_to_steady_tp(last_activity_ns.load(std::memory_order_relaxed));
    }
    return true;
}

bool Outbound::dial_landing(const std::vector<LandingEndpoint>& endpoints, Handoff& flow,
                            TrafficCounters& counters, Stats& stats,
                            const Destination& destination, bool connect_already_reported,
                            std::string* chosen_endpoint_out,
                            const std::function<void(const std::string&)>& on_dial_succeeded,
                            bool* relay_failed_out,
                            std::chrono::steady_clock::time_point* last_activity_out) const {
    if (relay_failed_out != nullptr) *relay_failed_out = false;
    LandingRecursionGuard guard;
    if (!guard.active) {
        if (!connect_already_reported) {
            flow.stream->report_connect(false);
        } else {
            flow.stream->abort();
        }
        return false;
    }

    for (const LandingEndpoint& endpoint : endpoints) {
        if (!endpoint.dial) continue;
        std::shared_ptr<InboundStream> remote;
        try {
            remote = endpoint.dial(destination);
        } catch (...) {
            continue;
        }
        if (!remote) continue;

        const std::string chosen_name = endpoint.name;
        if (chosen_endpoint_out != nullptr) {
            *chosen_endpoint_out = chosen_name;
        }
        const auto dial_tp = std::chrono::steady_clock::now();
        if (last_activity_out != nullptr) *last_activity_out = dial_tp;
        if (on_dial_succeeded) on_dial_succeeded(chosen_name);

        stats.bind_endpoint(chosen_name, counters);

        if (!connect_already_reported) {
            flow.stream->report_connect(true);
        }

        std::atomic<bool> down_done{false};
        std::atomic<bool> down_clean_eof{false};
        std::atomic<bool> down_remote_error{false};
        std::atomic<int64_t> last_activity_sec{now_steady_sec()};
        std::atomic<int64_t> last_activity_ns{steady_tp_to_ns(dial_tp)};
        CompactThread down;
        try {
            down = CompactThread([&]() {
            std::optional<RelayBuffer> down_buf;
#ifdef __linux__
            bool splice_disabled = false;
#endif
            for (;;) {
#ifdef __linux__
                if (!splice_disabled && destination.transport == Transport::Tcp) {
                    int src_fd = remote->splice_read_fd();
                    int dst_fd = flow.stream->splice_write_fd();
                    if (src_fd >= 0 && dst_fd >= 0) {
                        SpliceResult sr = splice_stream_loop(
                            src_fd, dst_fd, counters.downlink, counters.endpoint_downlink,
                            &down_done, &last_activity_sec, kRelayIdleTimeoutSec);
                        if (sr == SpliceResult::Unsupported) {
                            splice_disabled = true;
                            continue;
                        }
                        if (sr == SpliceResult::Eof) {
                            down_clean_eof.store(true, std::memory_order_relaxed);
                        } else if (!down_done.load(std::memory_order_acquire)) {
                            down_remote_error.store(true, std::memory_order_relaxed);
                        }
                        break;
                    }
                }
#endif
                if (destination.transport == Transport::Tcp) {
                    int src_fd = remote->splice_read_fd();
                    if (src_fd >= 0) {
                        int ready = wait_fd_readable(src_fd, kTcpPollSliceMs, &down_done,
                                                     last_activity_sec, kRelayIdleTimeoutSec);
                        if (ready <= 0) {
                            if (ready < 0 && !down_done.load(std::memory_order_acquire)) {
                                down_remote_error.store(true, std::memory_order_relaxed);
                            }
                            break;
                        }
                    }
                }
                if (!down_buf.has_value()) down_buf.emplace();
                size_t n = 0;
                try {
                    n = remote->read(down_buf->data, kRelayBufferSize);
                } catch (...) {
                    if (!down_done.load(std::memory_order_acquire)) {
                        down_remote_error.store(true, std::memory_order_relaxed);
                    }
                    break;
                }
                if (n == 0) {
                    down_clean_eof.store(true, std::memory_order_relaxed);
                    break;
                }
                last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
                last_activity_ns.store(steady_tp_to_ns(std::chrono::steady_clock::now()),
                                       std::memory_order_relaxed);
                size_t written = 0;
                try {
                    written = flow.stream->write(down_buf->data, n);
                } catch (...) {
                    break;
                }
                counters.downlink[0]->fetch_add(written, std::memory_order_relaxed);
                counters.downlink[1]->fetch_add(written, std::memory_order_relaxed);
                counters.downlink[2]->fetch_add(written, std::memory_order_relaxed);
                if (counters.endpoint_downlink) {
                    counters.endpoint_downlink->fetch_add(written, std::memory_order_relaxed);
                }
                if (written < n) break;
                if (down_done.load(std::memory_order_relaxed)) break;
            }
            down_done.store(true, std::memory_order_release);
            if (destination.transport == Transport::Tcp) {
                if (down_clean_eof.load(std::memory_order_relaxed)) {
                    flow.stream->close_write();
                } else {
                    flow.stream->abort();
                }
            } else {
                flow.stream->abort();
            }
            });
        } catch (const std::system_error&) {
            if (relay_failed_out != nullptr) *relay_failed_out = true;
            remote->abort();
            flow.stream->abort();
            return false;
        }

        std::optional<RelayBuffer> up_buf;
        bool up_error = false;
#ifdef __linux__
        bool up_splice_disabled = false;
#endif
        while (!down_done.load(std::memory_order_relaxed)) {
#ifdef __linux__
            if (!up_splice_disabled && destination.transport == Transport::Tcp) {
                int src_fd = flow.stream->splice_read_fd();
                int dst_fd = remote->splice_write_fd();
                if (src_fd >= 0 && dst_fd >= 0) {
                    SpliceResult sr = splice_stream_loop(
                        src_fd, dst_fd, counters.uplink, counters.endpoint_uplink, &down_done,
                        &last_activity_sec, kRelayIdleTimeoutSec);
                    if (sr == SpliceResult::Unsupported) {
                        up_splice_disabled = true;
                        continue;
                    }
                    if (sr == SpliceResult::Error) {
                        up_error = true;
                    }
                    break;
                }
            }
#endif
            if (destination.transport == Transport::Tcp) {
                int src_fd = flow.stream->splice_read_fd();
                if (src_fd >= 0) {
                    int ready = wait_fd_readable(src_fd, kTcpPollSliceMs, &down_done,
                                                 last_activity_sec, kRelayIdleTimeoutSec);
                    if (ready <= 0) {
                        if (!down_done.load(std::memory_order_relaxed)) {
                            up_error = true;
                            down_done.store(true, std::memory_order_release);
                        }
                        break;
                    }
                }
            }
            if (!up_buf.has_value()) up_buf.emplace();
            size_t n = 0;
            try {
                n = flow.stream->read(up_buf->data, kRelayBufferSize);
            } catch (...) {
                up_error = true;
                down_done.store(true, std::memory_order_release);
                break;
            }
            if (n == 0) break;
            last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
            last_activity_ns.store(steady_tp_to_ns(std::chrono::steady_clock::now()),
                                   std::memory_order_relaxed);
            counters.uplink[0]->fetch_add(n, std::memory_order_relaxed);
            counters.uplink[1]->fetch_add(n, std::memory_order_relaxed);
            counters.uplink[2]->fetch_add(n, std::memory_order_relaxed);
            if (counters.endpoint_uplink) {
                counters.endpoint_uplink->fetch_add(n, std::memory_order_relaxed);
            }
            size_t sent = 0;
            while (sent < n) {
                size_t w = 0;
                try {
                    w = remote->write(up_buf->data + sent, n - sent);
                } catch (...) {
                    up_error = true;
                    down_done.store(true, std::memory_order_release);
                    break;
                }
                if (w == 0) {
                    up_error = true;
                    down_done.store(true, std::memory_order_release);
                    break;
                }
                sent += w;
            }
            if (sent < n) {
                const size_t unsent = n - sent;
                counters.uplink[0]->fetch_sub(unsent, std::memory_order_relaxed);
                counters.uplink[1]->fetch_sub(unsent, std::memory_order_relaxed);
                counters.uplink[2]->fetch_sub(unsent, std::memory_order_relaxed);
                if (counters.endpoint_uplink) {
                    counters.endpoint_uplink->fetch_sub(unsent, std::memory_order_relaxed);
                }
            }
            if (up_error) break;
        }
        if (destination.transport == Transport::Tcp) {
            if (up_error || (down_done.load(std::memory_order_relaxed) &&
                             !down_clean_eof.load(std::memory_order_relaxed))) {
                down_done.store(true, std::memory_order_release);
                remote->abort();
            } else {
                remote->close_write();
            }
        } else {
            down_done.store(true, std::memory_order_release);
            remote->abort();
        }
        down.join();
        if (relay_failed_out != nullptr) {
            *relay_failed_out = (up_error || down_remote_error.load(std::memory_order_relaxed));
        }
        if (last_activity_out != nullptr) {
            *last_activity_out = ns_to_steady_tp(last_activity_ns.load(std::memory_order_relaxed));
        }
        return true;
    }
    if (relay_failed_out != nullptr) *relay_failed_out = true;
    if (!connect_already_reported) {
        flow.stream->report_connect(false);
    } else {
        flow.stream->abort();
    }
    return false;
}

RawTcpStream::RawTcpStream(int fd) noexcept : fd_(fd) {
#ifdef SO_NOSIGPIPE
    if (fd >= 0) {
        int one = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif
}

RawTcpStream::~RawTcpStream() {
    int f = fd_.exchange(-1, std::memory_order_acq_rel);
    if (f >= 0) {
        ::close(f);
    }
}

size_t RawTcpStream::read(uint8_t* buffer, size_t capacity) {
    int initial_fd = fd_.load(std::memory_order_acquire);
    if (initial_fd < 0) {
        throw OpenError(OpenError::Kind::Transport);
    }
    if (capacity == 0) {
        return 0;
    }

    for (;;) {
        int f = fd_.load(std::memory_order_acquire);
        if (f < 0) {
            throw OpenError(OpenError::Kind::Transport);
        }
        ssize_t n = ::recv(f, buffer, capacity, 0);
        if (n < 0 && errno == ENOTSOCK) {
            n = ::read(f, buffer, capacity);
        }
        if (n > 0) {
            return static_cast<size_t>(n);
        }
        if (n == 0) {
            return 0;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int flags = ::fcntl(f, F_GETFL, 0);
            if (flags >= 0 && (flags & O_NONBLOCK) != 0) {
                pollfd pfd{f, POLLIN, 0};
                int pr = ::poll(&pfd, 1, kTcpPollSliceMs);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    throw OpenError(OpenError::Kind::Transport);
                }
                if (pr == 0) {
                    continue;
                }
                if ((pfd.revents & POLLNVAL) != 0) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                continue;
            }
        }
        throw OpenError(OpenError::Kind::Transport);
    }
}

size_t RawTcpStream::write(const uint8_t* data, size_t length) {
    int initial_fd = fd_.load(std::memory_order_acquire);
    if (initial_fd < 0) {
        throw OpenError(OpenError::Kind::Transport);
    }
    if (length == 0) {
        return 0;
    }

    size_t sent = 0;
    while (sent < length) {
        int f = fd_.load(std::memory_order_acquire);
        if (f < 0) {
            throw OpenError(OpenError::Kind::Transport);
        }
        ssize_t w = ::send(f, data + sent, length - sent, send_flags());
        if (w < 0 && errno == ENOTSOCK) {
            w = ::write(f, data + sent, length - sent);
        }
        if (w > 0) {
            sent += static_cast<size_t>(w);
            continue;
        }
        if (w == 0) {
            throw OpenError(OpenError::Kind::Transport);
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int flags = ::fcntl(f, F_GETFL, 0);
            if (flags >= 0 && (flags & O_NONBLOCK) != 0) {
                pollfd pfd{f, POLLOUT, 0};
                int pr = ::poll(&pfd, 1, kTcpPollSliceMs);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    throw OpenError(OpenError::Kind::Transport);
                }
                if (pr == 0) {
                    continue;
                }
                if ((pfd.revents & POLLNVAL) != 0) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                continue;
            }
        }
        throw OpenError(OpenError::Kind::Transport);
    }
    return length;
}

void RawTcpStream::close_write() {
    int f = fd_.load(std::memory_order_acquire);
    if (f >= 0) {
        (void)::shutdown(f, SHUT_WR);
    }
}

void RawTcpStream::abort() {
    int f = fd_.load(std::memory_order_acquire);
    if (f >= 0) {
        (void)::shutdown(f, SHUT_RDWR);
    }
}

int RawTcpStream::splice_read_fd() const {
    return fd_.load(std::memory_order_acquire);
}

int RawTcpStream::splice_write_fd() const {
    return fd_.load(std::memory_order_acquire);
}

int RawTcpStream::raw_fd() const noexcept {
    return fd_.load(std::memory_order_acquire);
}

int RawTcpStream::release_fd() noexcept {
    return fd_.exchange(-1, std::memory_order_acq_rel);
}

DialedLinkStream Outbound::dial_direct_tcp_stream(const std::string& host, uint16_t port,
                                                  bool low_notsent_lowat,
                                                  std::string& error) const {
    error.clear();
    if (host.empty() || port == 0) {
        error = "direct link dial failed";
        return {};
    }

    std::string target = host;
    if (target.size() >= 2 && target.front() == '[' && target.back() == ']') {
        std::string stripped = target.substr(1, target.size() - 2);
        if (dns_wire::ip_literal_family(stripped) == 6) {
            target = std::move(stripped);
        }
    }

    std::vector<std::string> candidates;
    size_t v6_prefix_count = 0;
    auto resolver = dns();
    int literal_fam = dns_wire::ip_literal_family(target);
    if (literal_fam == 4 || literal_fam == 6) {
        candidates.push_back(target);
    } else {
        ResolvedAddresses resolved =
            resolver ? resolver->resolve(target) : DnsResolver{}.resolve(target);
        // Prefer IPv6 before IPv4 for direct router PeerLink dials (e.g. dual-stack DDNS where
        // IPv6 is Global Unicast and IPv4 is behind CGNAT), with fast fallback if IPv6 fails.
        candidates.reserve(resolved.v6.size() + resolved.v4.size());
        candidates.insert(candidates.end(), resolved.v6.begin(), resolved.v6.end());
        v6_prefix_count = (!resolved.v6.empty() && !resolved.v4.empty()) ? resolved.v6.size() : 0;
        candidates.insert(candidates.end(), resolved.v4.begin(), resolved.v4.end());
    }

    for (size_t idx = 0; idx < candidates.size(); ++idx) {
        const auto& ip = candidates[idx];
        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        int family = 0;
        in_addr a4{};
        in6_addr a6{};
        if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
            family = AF_INET;
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(port);
            sin->sin_addr = a4;
            ss_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
            family = AF_INET6;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(port);
            sin6->sin6_addr = a6;
            ss_len = sizeof(sockaddr_in6);
        } else {
            continue;
        }

        int fd = ::socket(family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        tune_tcp_socket(fd);
#ifdef TCP_NOTSENT_LOWAT
        if (low_notsent_lowat) {
            int lowat = 65536;  // 64 KiB
            (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
        }
#endif
        const int attempt_timeout_ms = (idx < v6_prefix_count) ? 2500 : kConnectTimeoutMs;
        if (!connect_tcp_nonblocking(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len,
                                     attempt_timeout_ms)) {
            ::close(fd);
            continue;
        }
#ifdef TCP_NOTSENT_LOWAT
        if (low_notsent_lowat) {
            int lowat = 65536;  // 64 KiB
            (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
        }
#endif
        return DialedLinkStream{std::make_shared<RawTcpStream>(fd), std::string(),
                                CarrierSharing::Dedicated};
    }

    if (literal_fam == 0 && resolver) {
        resolver->invalidate(target);
    }
    error = "direct link dial failed";
    return {};
}

std::vector<std::string> Outbound::list_landing_endpoints(const std::string& via_ref) const {
    std::optional<std::vector<LandingEndpoint>> endpoints;
    if (via_ref == "landing") {
        endpoints = resolve_landing_endpoints(std::nullopt);
    } else if (via_ref.rfind("landing:", 0) == 0 && via_ref.size() > 8) {
        endpoints = resolve_landing_endpoints(via_ref.substr(8));
    }
    std::vector<std::string> names;
    if (!endpoints.has_value()) return names;
    names.reserve(endpoints->size());
    for (const LandingEndpoint& ep : *endpoints) {
        if (!ep.name.empty()) {
            names.push_back(ep.name);
        }
    }
    return names;
}

DialedLinkStream Outbound::dial_landing_stream(const std::string& via_ref,
                                               const Destination& destination,
                                               const std::string& pinned_endpoint,
                                               std::string& error) const {
    error.clear();
    LandingRecursionGuard guard;
    if (!guard.active) {
        error = "recursive landing dial rejected";
        return {};
    }

    if (destination.host.empty() || destination.port == 0) {
        error = "link via landing dial failed";
        return {};
    }

    std::optional<std::vector<LandingEndpoint>> endpoints;
    if (via_ref == "landing") {
        endpoints = resolve_landing_endpoints(std::nullopt);
    } else if (via_ref.rfind("landing:", 0) == 0 && via_ref.size() > 8) {
        endpoints = resolve_landing_endpoints(via_ref.substr(8));
    } else {
        error = "link via landing dial failed";
        return {};
    }

    if (!endpoints.has_value() || endpoints->empty()) {
        error = "link via landing dial failed";
        return {};
    }

    if (!pinned_endpoint.empty()) {
        const LandingEndpoint* matched = nullptr;
        for (const LandingEndpoint& endpoint : *endpoints) {
            if (endpoint.name == pinned_endpoint) {
                matched = &endpoint;
                break;
            }
        }
        if (matched == nullptr || !matched->dial) {
            error = "pinned landing endpoint dial failed";
            return {};
        }
        std::shared_ptr<InboundStream> stream;
        try {
            stream = matched->dial(destination);
        } catch (...) {
            error = "pinned landing endpoint dial failed";
            return {};
        }
        if (!stream) {
            error = "pinned landing endpoint dial failed";
            return {};
        }
        CarrierSharing sharing =
            (stream->splice_read_fd() >= 0) ? CarrierSharing::Dedicated : CarrierSharing::Unknown;
        return DialedLinkStream{std::move(stream), matched->name, sharing};
    }

    for (const LandingEndpoint& endpoint : *endpoints) {
        if (!endpoint.dial) continue;
        std::shared_ptr<InboundStream> stream;
        try {
            stream = endpoint.dial(destination);
        } catch (...) {
            continue;
        }
        if (!stream) continue;
        CarrierSharing sharing =
            (stream->splice_read_fd() >= 0) ? CarrierSharing::Dedicated : CarrierSharing::Unknown;
        return DialedLinkStream{std::move(stream), endpoint.name, sharing};
    }

    error = "link via landing dial failed";
    return {};
}

}  // namespace kerlico
