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
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>

namespace kerlico {

using namespace p2p_detail;

namespace {

constexpr size_t kMaxPunchCandidateConns = 24;
constexpr int64_t kHappyEyeballsV6GraceMs = 40;

}  // namespace

P2pPunchCoordinator::P2pPunchCoordinator(LinkP2pConfig config,
                                         P2pPunchRole role,
                                         std::shared_ptr<DnsResolver> dns,
                                         bool single_stream_lowat,
                                         FallbackDialFn fallback_dial)
    : config_(std::move(config)),
      role_(role),
      dns_(std::move(dns)),
      single_stream_lowat_(single_stream_lowat),
      fallback_dial_(std::move(fallback_dial)) {}

P2pPunchCoordinator::~P2pPunchCoordinator() {
    stop();
    {
        std::unique_lock<std::mutex> lock(lifecycle_mu_);
        lifecycle_cv_.wait(lock, [this] { return active_ops_ == 0; });
        if (stop_read_fd_ >= 0) {
            ::close(stop_read_fd_);
            stop_read_fd_ = -1;
        }
        if (stop_write_fd_ >= 0) {
            ::close(stop_write_fd_);
            stop_write_fd_ = -1;
        }
    }
    OPENSSL_cleanse(secret_.data(), secret_.size());
}

bool P2pPunchCoordinator::init(std::string& error) {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    return init_locked(error);
}

bool P2pPunchCoordinator::init_locked(std::string& error) {
    error.clear();
    if (initialized_) return true;
    if (config_.assist_address.empty() || config_.assist_port == 0) {
        error = "p2p requires non-empty assistAddress and nonzero assistPort";
        return false;
    }
    if (!parse_p2p_rendezvous_id_hex(config_.rendezvous_id_hex, rendezvous_id_)) {
        error = "p2p rendezvousId must be a 32-character hex string";
        return false;
    }
    if (!config_.bind_address.empty()) {
        sockaddr_storage bss{};
        socklen_t blen = 0;
        int baf = 0;
        if (!parse_ip_port_to_sockaddr(config_.bind_address, 0, bss, blen, baf)) {
            error = "p2p bindAddress must be a valid IPv4 or IPv6 literal";
            return false;
        }
        if (baf == AF_INET6 && !config_.enable_ipv6) {
            error = "p2p IPv6 bindAddress requires enableIpv6";
            return false;
        }
    }
    if (!config_.bind_address_v6.empty()) {
        sockaddr_storage bss6{};
        socklen_t blen6 = 0;
        int baf6 = 0;
        if (!parse_ip_port_to_sockaddr(config_.bind_address_v6, 0, bss6, blen6, baf6) ||
            baf6 != AF_INET6) {
            error = "p2p bindAddressV6 must be a valid IPv6 literal";
            return false;
        }
    }
    if (config_.mapped_endpoints.size() > kMaxP2pMappedEndpoints) {
        error = "p2p mappedEndpoints exceeds maximum of 4 entries";
        return false;
    }
    for (const auto& mep : config_.mapped_endpoints) {
        std::string mhost;
        uint16_t mport = 0;
        if (!split_p2p_endpoint_host_port(mep, mhost, mport)) {
            error = "p2p mappedEndpoints contains invalid host:port entry";
            return false;
        }
    }
    if (!load_p2p_secret_file(config_.secret_file, secret_, error)) {
        return false;
    }

    int pfd[2]{-1, -1};
    if (::pipe(pfd) != 0 || !set_cloexec(pfd[0]) || !set_cloexec(pfd[1]) ||
        !set_nonblocking(pfd[0], true) || !set_nonblocking(pfd[1], true)) {
        if (pfd[0] >= 0) ::close(pfd[0]);
        if (pfd[1] >= 0) ::close(pfd[1]);
        error = "p2p failed to create wakeup pipe";
        return false;
    }
    stop_read_fd_ = pfd[0];
    stop_write_fd_ = pfd[1];
    if (stopped_.load(std::memory_order_acquire)) {
        const uint8_t b = 1;
        if (::write(stop_write_fd_, &b, 1) < 0) {}
    }
    initialized_ = true;
    return true;
}

void P2pPunchCoordinator::stop() {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    const bool already = stopped_.exchange(true, std::memory_order_acq_rel);
    if (!already && stop_write_fd_ >= 0) {
        const uint8_t b = 1;
        if (::write(stop_write_fd_, &b, 1) < 0) {}
    }
    lifecycle_cv_.notify_all();
}

namespace {

struct ActiveOpScope {
    std::mutex& mu;
    std::condition_variable& cv;
    uint32_t& count;
    bool active{false};

    ActiveOpScope(std::mutex& m, std::condition_variable& c, uint32_t& cnt,
                  const std::atomic<bool>& stopped)
        : mu(m), cv(c), count(cnt) {
        std::lock_guard<std::mutex> lock(mu);
        if (!stopped.load(std::memory_order_acquire)) {
            ++count;
            active = true;
        }
    }

    ~ActiveOpScope() {
        if (!active) return;
        std::lock_guard<std::mutex> lock(mu);
        if (--count == 0) {
            cv.notify_all();
        }
    }
};

bool resolve_host_targets(const std::string& raw_host,
                          const std::shared_ptr<DnsResolver>& dns,
                          bool enable_ipv6,
                          std::vector<std::string>& v6_out,
                          std::vector<std::string>& v4_out,
                          bool& is_domain_out) {
    v6_out.clear();
    v4_out.clear();
    is_domain_out = false;

    const std::string target = strip_brackets_if_v6(raw_host);
    if (target.find('%') != std::string::npos) {
        return false;
    }
    const int fam = dns_wire::ip_literal_family(target);
    if (fam == 6) {
        in6_addr a6{};
        if (::inet_pton(AF_INET6, target.c_str(), &a6) != 1 || is_v4_mapped_v6(a6.s6_addr)) {
            return false;
        }
        if (enable_ipv6) v6_out.push_back(target);
        return !v6_out.empty();
    }
    if (fam == 4) {
        v4_out.push_back(target);
        return true;
    }

    is_domain_out = true;
    const QueryStrategy strat = enable_ipv6 ? QueryStrategy::UseIP : QueryStrategy::UseIPv4;
    ResolvedAddresses resolved =
        dns ? dns->resolve(target, strat) : DnsResolver{}.resolve(target, strat);
    if (enable_ipv6) {
        for (auto& ip6 : resolved.v6) {
            in6_addr a6{};
            if (::inet_pton(AF_INET6, ip6.c_str(), &a6) == 1 && !is_v4_mapped_v6(a6.s6_addr)) {
                v6_out.push_back(std::move(ip6));
            }
        }
    }
    v4_out = std::move(resolved.v4);
    return !v6_out.empty() || !v4_out.empty();
}

bool connect_with_stop(int fd,
                       const sockaddr* addr,
                       socklen_t alen,
                       int stop_rfd,
                       const std::atomic<bool>& stopped,
                       int timeout_ms) {
    if (stopped.load(std::memory_order_acquire)) return false;
    const int rc = ::connect(fd, addr, alen);
    if (rc == 0) return true;
    if (errno != EINPROGRESS && errno != EINTR) return false;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!stopped.load(std::memory_order_acquire)) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int rem = std::max<int>(
            1, static_cast<int>(
                   std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
        pollfd pfds[2] = {
            pollfd{stop_rfd, POLLIN, 0},
            pollfd{fd, POLLOUT, 0},
        };
        const int pr = ::poll(pfds, 2, rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        if ((pfds[0].revents & POLLIN) != 0) return false;
        if ((pfds[1].revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
            int so_err = 0;
            socklen_t elen = sizeof(so_err);
            return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) == 0 && so_err == 0;
        }
    }
    return false;
}

bool send_all_with_stop(int fd,
                        const uint8_t* buf,
                        size_t len,
                        int stop_rfd,
                        const std::atomic<bool>& stopped,
                        int timeout_ms,
                        bool* timed_out_out = nullptr) {
    if (timed_out_out != nullptr) *timed_out_out = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    size_t off = 0;
    while (off < len && !stopped.load(std::memory_order_acquire)) {
        const int n = send_no_sigpipe(fd, buf + off, len - off);
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            if (timed_out_out != nullptr) *timed_out_out = true;
            return false;
        }
        const int rem = std::max<int>(
            1, static_cast<int>(
                   std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
        pollfd pfds[2] = {
            pollfd{stop_rfd, POLLIN, 0},
            pollfd{fd, POLLOUT, 0},
        };
        const int pr = ::poll(pfds, 2, rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            if (pr == 0 && timed_out_out != nullptr) *timed_out_out = true;
            return false;
        }
        if ((pfds[0].revents & POLLIN) != 0) return false;
    }
    return off == len;
}

bool recv_all_with_stop(int fd,
                        uint8_t* buf,
                        size_t len,
                        int stop_rfd,
                        const std::atomic<bool>& stopped,
                        int timeout_ms,
                        bool* timed_out_out = nullptr) {
    if (timed_out_out != nullptr) *timed_out_out = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    size_t off = 0;
    while (off < len && !stopped.load(std::memory_order_acquire)) {
        const ssize_t n = ::recv(fd, buf + off, len - off, 0);
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) return false;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            if (timed_out_out != nullptr) *timed_out_out = true;
            return false;
        }
        const int rem = std::max<int>(
            1, static_cast<int>(
                   std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
        pollfd pfds[2] = {
            pollfd{stop_rfd, POLLIN, 0},
            pollfd{fd, POLLIN, 0},
        };
        const int pr = ::poll(pfds, 2, rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            if (pr == 0 && timed_out_out != nullptr) *timed_out_out = true;
            return false;
        }
        if ((pfds[0].revents & POLLIN) != 0) return false;
    }
    return off == len;
}

int bind_shared_tcp_socket(int af,
                           const std::string& bind_address,
                           uint16_t preferred_port,
                           bool allow_ephemeral_fallback) {
    int fd = ::socket(af, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (!set_cloexec(fd) || !set_nonblocking(fd, true)) {
        ::close(fd);
        return -1;
    }
    if (af == AF_INET6) {
        // Keep peer-side AF_INET6 sockets strictly IPv6-only so `listen_fd_v4` (`0.0.0.0:P`)
        // and `listen_fd_v6` (`[::]:P`) can bind the exact same port number simultaneously.
        int one = 1;
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    set_reuse_addr_port(fd);
    tune_tcp_socket(fd);

    const std::string eff_ip =
        bind_address.empty() ? (af == AF_INET ? "0.0.0.0" : "::") : bind_address;
    sockaddr_storage ss{};
    socklen_t slen = 0;
    int parsed_af = 0;
    if (!parse_ip_port_to_sockaddr(eff_ip, preferred_port, ss, slen, parsed_af) ||
        parsed_af != af) {
        ::close(fd);
        return -1;
    }

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) {
        return fd;
    }
    if (allow_ephemeral_fallback && preferred_port != 0) {
        if (af == AF_INET) {
            reinterpret_cast<sockaddr_in*>(&ss)->sin_port = 0;
        } else {
            reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = 0;
        }
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) {
            return fd;
        }
    }
    ::close(fd);
    return -1;
}

uint16_t query_bound_port(int fd) noexcept {
    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &slen) != 0) return 0;
    if (ss.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
    }
    return 0;
}

/// Uses a connected UDP socket (`SOCK_DGRAM` `connect()` + `getsockname()`, no wire packets)
/// so the OS kernel's RFC 6724 source-address selection table chooses the preferred routable
/// non-deprecated outbound Global Unicast IPv6 or IPv4 source address.
std::string probe_kernel_preferred_source_ip(int af) noexcept {
    const char* target_ip = (af == AF_INET6) ? "2606:4700:4700::1111" : "1.1.1.1";
    sockaddr_storage dst{};
    socklen_t dlen = 0;
    int parsed_af = 0;
    if (!parse_ip_port_to_sockaddr(target_ip, 80, dst, dlen, parsed_af) || parsed_af != af) {
        return {};
    }
    int ufd = ::socket(af, SOCK_DGRAM, 0);
    if (ufd < 0) return {};
    (void)set_cloexec(ufd);
    std::string out;
    if (::connect(ufd, reinterpret_cast<const sockaddr*>(&dst), dlen) == 0) {
        sockaddr_storage local{};
        socklen_t llen = sizeof(local);
        if (::getsockname(ufd, reinterpret_cast<sockaddr*>(&local), &llen) == 0) {
            WireIpEndpoint ep = WireIpEndpoint::from_sockaddr(local);
            ep.port = 1;
            const P2pEndpoint pub = ep.to_public();
            out = pub.address;
        }
    }
    ::close(ufd);
    return out;
}

bool is_overlay_tun_ifname(const char* ifa_name) noexcept {
    if (ifa_name == nullptr) return false;
    std::string_view sv(ifa_name);
    return sv.rfind("kerlico", 0) == 0 || sv.rfind("utun", 0) == 0;
}

std::vector<WireIpEndpoint> discover_local_ip_candidates(
    uint16_t port_v4,
    uint16_t port_v6,
    bool enable_ipv6,
    bool allow_loopback,
    const std::vector<std::string>& excluded_ips,
    const WireIpEndpoint& reg_local_ep,
    const std::optional<WireIpEndpoint>& secondary_obs_ep) {
    struct ScoredEp {
        int score{0};
        WireIpEndpoint ep;
    };
    std::vector<ScoredEp> scored;

    auto push_candidate = [&](int score, const WireIpEndpoint& ep) {
        if ((ep.family != 4 && ep.family != 6) || ep.port == 0 || ep.is_unspecified()) return;
        for (const auto& existing : scored) {
            if (existing.ep == ep) return;
        }
        scored.push_back(ScoredEp{score, ep});
    };

    if (secondary_obs_ep.has_value()) {
        const P2pEndpoint pub = secondary_obs_ep->to_public();
        if (pub.valid() &&
            classify_p2p_local_ip_candidate(pub.address, allow_loopback, excluded_ips) > 0) {
            const int bonus = (secondary_obs_ep->family == 6) ? 100 : 80;
            push_candidate(bonus, *secondary_obs_ep);
        }
    }

    if (allow_loopback) {
        // Local loopback test topology: stay strictly on loopback without scraping host WAN NICs.
        if (enable_ipv6 && port_v6 != 0 && reg_local_ep.family == 6 &&
            !reg_local_ep.is_unspecified()) {
            const P2pEndpoint pub = reg_local_ep.to_public();
            if (classify_p2p_local_ip_candidate(pub.address, true, excluded_ips) > 0) {
                push_candidate(65, reg_local_ep);
            }
        }
        if (enable_ipv6 && port_v6 != 0 &&
            classify_p2p_local_ip_candidate("::1", /*allow_loopback=*/true, excluded_ips) > 0) {
            push_candidate(60, WireIpEndpoint::from_ip_port("::1", port_v6));
        }
        if (reg_local_ep.family == 4 && port_v4 != 0 && !reg_local_ep.is_unspecified()) {
            const P2pEndpoint pub = reg_local_ep.to_public();
            if (classify_p2p_local_ip_candidate(pub.address, true, excluded_ips) > 0) {
                push_candidate(40, reg_local_ep);
            }
        }
        if (port_v4 != 0 &&
            classify_p2p_local_ip_candidate("127.0.0.1", /*allow_loopback=*/true, excluded_ips) > 0) {
            push_candidate(35, WireIpEndpoint::from_ip_port("127.0.0.1", port_v4));
        }
    } else {
        if (enable_ipv6 && port_v6 != 0) {
            if (reg_local_ep.family == 6 && !reg_local_ep.is_unspecified()) {
                const P2pEndpoint pub = reg_local_ep.to_public();
                const int rank = classify_p2p_local_ip_candidate(pub.address, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 6, reg_local_ep);
                }
            }
            const std::string pref_v6 = probe_kernel_preferred_source_ip(AF_INET6);
            if (!pref_v6.empty()) {
                const int rank = classify_p2p_local_ip_candidate(pref_v6, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 5, WireIpEndpoint::from_ip_port(pref_v6, port_v6));
                }
            }
        }

        if (port_v4 != 0) {
            if (reg_local_ep.family == 4 && !reg_local_ep.is_unspecified()) {
                const P2pEndpoint pub = reg_local_ep.to_public();
                const int rank = classify_p2p_local_ip_candidate(pub.address, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 4, reg_local_ep);
                }
            }
            const std::string pref_v4 = probe_kernel_preferred_source_ip(AF_INET);
            if (!pref_v4.empty()) {
                const int rank = classify_p2p_local_ip_candidate(pref_v4, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 3, WireIpEndpoint::from_ip_port(pref_v4, port_v4));
                }
            }
        }

        ifaddrs* ifap = nullptr;
        if (::getifaddrs(&ifap) == 0 && ifap != nullptr) {
            for (ifaddrs* ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
                if (ifa->ifa_addr == nullptr) continue;
                if ((ifa->ifa_flags & IFF_UP) == 0) continue;
                if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
                if (is_overlay_tun_ifname(ifa->ifa_name)) continue;

                const int fam = ifa->ifa_addr->sa_family;
                if (fam == AF_INET6 && enable_ipv6 && port_v6 != 0) {
                    char buf[INET6_ADDRSTRLEN]{};
                    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr);
                    if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr) {
                        const int rank =
                            classify_p2p_local_ip_candidate(buf, false, excluded_ips);
                        if (rank > 0) {
                            push_candidate(rank * 20, WireIpEndpoint::from_ip_port(buf, port_v6));
                        }
                    }
                } else if (fam == AF_INET && port_v4 != 0) {
                    char buf[INET_ADDRSTRLEN]{};
                    const auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
                    if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr) {
                        const int rank =
                            classify_p2p_local_ip_candidate(buf, false, excluded_ips);
                        if (rank > 0) {
                            push_candidate(rank * 20, WireIpEndpoint::from_ip_port(buf, port_v4));
                        }
                    }
                }
            }
            ::freeifaddrs(ifap);
        }
    }

    std::stable_sort(scored.begin(), scored.end(),
                     [](const ScoredEp& a, const ScoredEp& b) { return a.score > b.score; });

    std::vector<WireIpEndpoint> out;
    out.reserve(std::min(scored.size(), kMaxWireIpCandidates));
    for (const auto& item : scored) {
        if (out.size() >= kMaxWireIpCandidates) break;
        out.push_back(item.ep);
    }
    return out;
}

std::optional<WireIpEndpoint> run_single_probe_exchange(
    const std::string& assist_ip,
    uint16_t assist_port,
    const std::string& bind_addr,
    uint16_t bind_port,
    bool allow_ephemeral_fallback,
    const std::array<uint8_t, 32>& secret,
    const std::array<uint8_t, 16>& rendezvous_id,
    int stop_rfd,
    const std::atomic<bool>& stopped,
    int timeout_ms,
    std::atomic<uint64_t>& auth_errors) {
    sockaddr_storage assist_ss{};
    socklen_t assist_len = 0;
    int af = 0;
    if (!parse_ip_port_to_sockaddr(assist_ip, assist_port, assist_ss, assist_len, af)) {
        return std::nullopt;
    }

    int reg_fd = bind_shared_tcp_socket(af, bind_addr, bind_port, allow_ephemeral_fallback);
    if (reg_fd < 0) return std::nullopt;

    if (!connect_with_stop(reg_fd, reinterpret_cast<const sockaddr*>(&assist_ss), assist_len,
                           stop_rfd, stopped, timeout_ms)) {
        ::close(reg_fd);
        return std::nullopt;
    }

    std::vector<WireIpEndpoint> local_cands;
    sockaddr_storage local_ss{};
    socklen_t local_len = sizeof(local_ss);
    if (::getsockname(reg_fd, reinterpret_cast<sockaddr*>(&local_ss), &local_len) == 0) {
        const WireIpEndpoint lep = WireIpEndpoint::from_sockaddr(local_ss);
        if (!allow_ephemeral_fallback && bind_port != 0 && lep.port != bind_port) {
            ::close(reg_fd);
            return std::nullopt;
        }
        if (!lep.is_unspecified() && lep.port != 0) {
            local_cands.push_back(lep);
        }
    }

    std::array<uint8_t, 16> cnonce{};
    (void)RAND_bytes(cnonce.data(), cnonce.size());

    std::array<uint8_t, kRegisterWireBytes> req{};
    const std::vector<std::string> no_mapped;
    encode_register_frame(secret, kOpProbeOnly, rendezvous_id, unix_now_sec(),
                          cnonce, local_cands, no_mapped, req);

    std::array<uint8_t, kResponseWireBytes> resp{};
    const bool io_ok = send_all_with_stop(reg_fd, req.data(), req.size(),
                                          stop_rfd, stopped, timeout_ms) &&
                       recv_all_with_stop(reg_fd, resp.data(), resp.size(),
                                          stop_rfd, stopped, timeout_ms);
    ::close(reg_fd);
    if (!io_ok) return std::nullopt;

    uint8_t expected_mac[32]{};
    compute_hmac_sha256(secret, resp.data(), kResponseBodyBytes, expected_mac);
    const bool mac_ok =
        resp[0] == 'K' && resp[1] == 'P' && resp[2] == '2' && resp[3] == 'A' &&
        resp[4] == kProtocolVersion && resp[5] == kStatusProbeOk &&
        CRYPTO_memcmp(resp.data() + 6, rendezvous_id.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + 22, cnonce.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + kResponseBodyBytes, expected_mac, 32) == 0;
    OPENSSL_cleanse(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        auth_errors.fetch_add(1, std::memory_order_relaxed);
        return std::nullopt;
    }

    const WireIpEndpoint obs = read_wire_ep(resp.data() + 54);
    if ((obs.family != 4 && obs.family != 6) || obs.port == 0 || obs.is_unspecified()) {
        return std::nullopt;
    }
    return obs;
}

struct EffectiveBinds {
    bool enable_v4{true};
    std::string bind_v4{"0.0.0.0"};
    uint16_t port_v4{0};
    bool enable_v6{true};
    std::string bind_v6{"::"};
    uint16_t port_v6{0};
};

EffectiveBinds resolve_effective_binds(const LinkP2pConfig& cfg) {
    EffectiveBinds out;
    out.port_v4 = cfg.bind_port;
    out.port_v6 = (cfg.bind_port_v6 != 0) ? cfg.bind_port_v6 : cfg.bind_port;
    out.enable_v6 = cfg.enable_ipv6;

    const std::string clean_v6_override = strip_brackets_if_v6(cfg.bind_address_v6);
    if (cfg.bind_address.empty()) {
        out.enable_v4 = true;
        out.bind_v4 = "0.0.0.0";
        out.bind_v6 = clean_v6_override.empty() ? std::string("::") : clean_v6_override;
        return out;
    }

    sockaddr_storage ss{};
    socklen_t slen = 0;
    int baf = 0;
    if (!parse_ip_port_to_sockaddr(cfg.bind_address, 0, ss, slen, baf)) {
        out.enable_v4 = false;
        out.enable_v6 = false;
        out.bind_v4.clear();
        out.bind_v6.clear();
        return out;
    }

    const std::string clean_bind = strip_brackets_if_v6(cfg.bind_address);
    if (baf == AF_INET) {
        out.enable_v4 = true;
        out.bind_v4 = clean_bind;
        if (!clean_v6_override.empty()) {
            out.bind_v6 = clean_v6_override;
        } else if (WireIpEndpoint::from_ip_port(clean_bind, 1).is_loopback()) {
            out.bind_v6 = "::1";
        } else {
            out.bind_v6 = "::";
        }
    } else {
        // An explicit IPv6 bind must never fall back to the IPv4 wildcard.
        out.bind_v6 = clean_v6_override.empty() ? clean_bind : clean_v6_override;
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
            out.enable_v4 = true;
            out.bind_v4 = "0.0.0.0";
        } else {
            out.enable_v4 = false;
            out.bind_v4.clear();
        }
    }
    return out;
}

void prepare_stream_fd_for_handoff(int fd, bool single_stream_lowat) noexcept {
    (void)set_nonblocking(fd, false);
    tune_tcp_socket(fd);
#ifdef TCP_NOTSENT_LOWAT
    if (single_stream_lowat) {
        int lowat = 65536;
        (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
    }
#endif
}

}  // namespace

std::vector<P2pEndpoint> P2pPunchCoordinator::probe_external_endpoints(std::string& error) {
    error.clear();
    std::vector<P2pEndpoint> out;
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p coordinator stopped";
        return out;
    }
    if (!init(error)) return out;
    int local_stop_rfd = -1;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        if (stopped_.load(std::memory_order_acquire)) {
            error = "p2p coordinator stopped";
            return out;
        }
        local_stop_rfd = stop_read_fd_;
    }

    const EffectiveBinds binds = resolve_effective_binds(config_);
    if (!binds.enable_v4 && !binds.enable_v6) {
        error = "p2p bindAddress configuration leaves no usable address family";
        return out;
    }

    std::vector<std::string> assist_v6;
    std::vector<std::string> assist_v4;
    bool assist_is_domain = false;
    if (!resolve_host_targets(config_.assist_address, dns_, binds.enable_v6,
                              assist_v6, assist_v4, assist_is_domain)) {
        error = "p2p assistAddress resolution failed";
        return out;
    }

    if (binds.enable_v6) {
        for (const auto& ip6 : assist_v6) {
            if (auto obs6 = run_single_probe_exchange(
                    ip6, config_.assist_port, binds.bind_v6, binds.port_v6,
                    /*allow_ephemeral_fallback=*/true, secret_,
                    rendezvous_id_, local_stop_rfd, stopped_, 3000, auth_errors_)) {
                if (P2pEndpoint pub = obs6->to_public(); pub.valid()) {
                    out.push_back(std::move(pub));
                    break;
                }
            }
        }
    }
    if (binds.enable_v4) {
        for (const auto& ip4 : assist_v4) {
            if (auto obs4 = run_single_probe_exchange(
                    ip4, config_.assist_port, binds.bind_v4, binds.port_v4,
                    /*allow_ephemeral_fallback=*/true, secret_,
                    rendezvous_id_, local_stop_rfd, stopped_, 3000, auth_errors_)) {
                if (P2pEndpoint pub = obs4->to_public(); pub.valid()) {
                    if (std::find(out.begin(), out.end(), pub) == out.end()) {
                        out.push_back(std::move(pub));
                    }
                    break;
                }
            }
        }
    }

    if (out.empty()) {
        if (assist_is_domain && dns_) {
            dns_->invalidate(config_.assist_address);
        }
        error = "p2p probe exchange failed";
        return out;
    }

    {
        std::lock_guard<std::mutex> lock(ep_mu_);
        last_observed_ = out.front();
    }
    return out;
}

std::optional<P2pEndpoint> P2pPunchCoordinator::probe_external_endpoint(std::string& error) {
    auto all = probe_external_endpoints(error);
    if (all.empty()) return std::nullopt;
    return all.front();
}

std::shared_ptr<RawTcpStream> P2pPunchCoordinator::run_one_punch_round(
    bool& timed_out_waiting,
    std::string& error) {
    timed_out_waiting = false;
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p coordinator stopped";
        return nullptr;
    }
    if (!init(error)) return nullptr;
    int local_stop_rfd = -1;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        if (stopped_.load(std::memory_order_acquire)) {
            error = "p2p coordinator stopped";
            return nullptr;
        }
        local_stop_rfd = stop_read_fd_;
    }

    attempts_.fetch_add(1, std::memory_order_relaxed);

    const EffectiveBinds binds = resolve_effective_binds(config_);
    if (!binds.enable_v4 && !binds.enable_v6) {
        error = "p2p bindAddress configuration leaves no usable address family";
        return nullptr;
    }

    std::vector<std::string> assist_v6;
    std::vector<std::string> assist_v4;
    bool assist_is_domain = false;
    if (!resolve_host_targets(config_.assist_address, dns_, binds.enable_v6,
                              assist_v6, assist_v4, assist_is_domain)) {
        error = "p2p assistAddress resolution failed";
        return nullptr;
    }
    if (!binds.enable_v6) assist_v6.clear();
    if (!binds.enable_v4) assist_v4.clear();
    if (assist_v6.empty() && assist_v4.empty()) {
        error = "p2p assistAddress incompatible with configured bindAddress family";
        return nullptr;
    }

    const std::string& eff_bind_v4 = binds.bind_v4;
    const uint16_t pref_port_v4 = binds.port_v4;
    const std::string& eff_bind_v6 = binds.bind_v6;
    const uint16_t pref_port_v6 = binds.port_v6;

    std::vector<std::string> ordered_assist;
    ordered_assist.reserve(assist_v6.size() + assist_v4.size());
    ordered_assist.insert(ordered_assist.end(), assist_v6.begin(), assist_v6.end());
    ordered_assist.insert(ordered_assist.end(), assist_v4.begin(), assist_v4.end());

    sockaddr_storage assist_ss{};
    socklen_t assist_len = 0;
    int reg_af = 0;
    int reg_fd = -1;
    WireIpEndpoint assist_wire_ep;
    for (const auto& ip : ordered_assist) {
        if (!parse_ip_port_to_sockaddr(ip, config_.assist_port, assist_ss, assist_len, reg_af)) {
            continue;
        }
        const std::string& b_addr = (reg_af == AF_INET6) ? eff_bind_v6 : eff_bind_v4;
        const uint16_t b_port = (reg_af == AF_INET6) ? pref_port_v6 : pref_port_v4;
        reg_fd = bind_shared_tcp_socket(reg_af, b_addr, b_port,
                                        /*allow_ephemeral_fallback=*/true);
        if (reg_fd < 0) continue;
        if (connect_with_stop(reg_fd, reinterpret_cast<const sockaddr*>(&assist_ss), assist_len,
                              local_stop_rfd, stopped_, 3000)) {
            assist_wire_ep = WireIpEndpoint::from_sockaddr(assist_ss);
            break;
        }
        ::close(reg_fd);
        reg_fd = -1;
    }
    if (reg_fd < 0) {
        if (assist_is_domain && dns_) {
            dns_->invalidate(config_.assist_address);
        }
        error = "p2p failed to connect to assist server";
        return nullptr;
    }

    sockaddr_storage local_ss{};
    socklen_t local_len = sizeof(local_ss);
    if (::getsockname(reg_fd, reinterpret_cast<sockaddr*>(&local_ss), &local_len) != 0) {
        ::close(reg_fd);
        error = "p2p getsockname failed";
        return nullptr;
    }
    const WireIpEndpoint reg_local_ep = WireIpEndpoint::from_sockaddr(local_ss);
    const P2pEndpoint reg_local_pub = reg_local_ep.to_public();

    const bool allow_loopback =
        assist_wire_ep.is_loopback() ||
        (!eff_bind_v4.empty() && WireIpEndpoint::from_ip_port(eff_bind_v4, 1).is_loopback()) ||
        (!eff_bind_v6.empty() && WireIpEndpoint::from_ip_port(eff_bind_v6, 1).is_loopback());

    // Both address families must be listening when the broker publishes
    // the shared ports, even if registration itself uses only IPv4.
    int listen_fd_v4 = -1;
    int listen_fd_v6 = -1;
    uint16_t port_v4 = 0;
    uint16_t port_v6 = 0;
    std::string probe_bind_v4 = eff_bind_v4;
    std::string probe_bind_v6 = eff_bind_v6;

    if (reg_af == AF_INET) {
        port_v4 = reg_local_ep.port;
        listen_fd_v4 = bind_shared_tcp_socket(AF_INET, eff_bind_v4, port_v4,
                                              /*allow_ephemeral_fallback=*/false);
        if (listen_fd_v4 < 0 && eff_bind_v4 == "0.0.0.0" && !reg_local_pub.address.empty()) {
            listen_fd_v4 = bind_shared_tcp_socket(AF_INET, reg_local_pub.address, port_v4,
                                                  /*allow_ephemeral_fallback=*/false);
            if (listen_fd_v4 >= 0) probe_bind_v4 = reg_local_pub.address;
        }
        if (listen_fd_v4 >= 0 && ::listen(listen_fd_v4, 16) != 0) {
            ::close(listen_fd_v4);
            listen_fd_v4 = -1;
        }

        if (binds.enable_v6) {
            listen_fd_v6 = bind_shared_tcp_socket(AF_INET6, eff_bind_v6, pref_port_v6,
                                                  /*allow_ephemeral_fallback=*/true);
            if (listen_fd_v6 >= 0) {
                if (::listen(listen_fd_v6, 16) == 0) {
                    port_v6 = query_bound_port(listen_fd_v6);
                }
                if (port_v6 == 0) {
                    ::close(listen_fd_v6);
                    listen_fd_v6 = -1;
                }
            }
        }
    } else {
        port_v6 = reg_local_ep.port;
        listen_fd_v6 = bind_shared_tcp_socket(AF_INET6, eff_bind_v6, port_v6,
                                              /*allow_ephemeral_fallback=*/false);
        if (listen_fd_v6 < 0 && eff_bind_v6 == "::" && !reg_local_pub.address.empty()) {
            listen_fd_v6 = bind_shared_tcp_socket(AF_INET6, reg_local_pub.address, port_v6,
                                                  /*allow_ephemeral_fallback=*/false);
            if (listen_fd_v6 >= 0) probe_bind_v6 = reg_local_pub.address;
        }
        if (listen_fd_v6 >= 0 && ::listen(listen_fd_v6, 16) != 0) {
            ::close(listen_fd_v6);
            listen_fd_v6 = -1;
        }

        if (binds.enable_v4) {
            listen_fd_v4 = bind_shared_tcp_socket(AF_INET, eff_bind_v4, pref_port_v4,
                                                  /*allow_ephemeral_fallback=*/true);
            if (listen_fd_v4 >= 0) {
                if (::listen(listen_fd_v4, 16) == 0) {
                    port_v4 = query_bound_port(listen_fd_v4);
                }
                if (port_v4 == 0) {
                    ::close(listen_fd_v4);
                    listen_fd_v4 = -1;
                }
            }
        }
    }

    auto cleanup_fds = [&](int keep_fd) {
        if (reg_fd >= 0 && reg_fd != keep_fd) {
            ::close(reg_fd);
            reg_fd = -1;
        }
        if (listen_fd_v4 >= 0 && listen_fd_v4 != keep_fd) {
            ::close(listen_fd_v4);
            listen_fd_v4 = -1;
        }
        if (listen_fd_v6 >= 0 && listen_fd_v6 != keep_fd) {
            ::close(listen_fd_v6);
            listen_fd_v6 = -1;
        }
    };

    // If `assistAddress` resolved to BOTH IPv6 and IPv4, run a fast secondary-family probe bound
    // to the secondary listener's port so we also advertise our NAT-mapped external endpoint on
    // the second address family.
    std::optional<WireIpEndpoint> secondary_obs;
    if (reg_af == AF_INET6 && binds.enable_v4 && !assist_v4.empty() && port_v4 != 0) {
        secondary_obs = run_single_probe_exchange(assist_v4.front(), config_.assist_port,
                                                  probe_bind_v4, port_v4,
                                                  /*allow_ephemeral_fallback=*/false,
                                                  secret_, rendezvous_id_,
                                                  local_stop_rfd, stopped_, 600, auth_errors_);
    } else if (reg_af == AF_INET && binds.enable_v6 && !assist_v6.empty() && port_v6 != 0) {
        secondary_obs = run_single_probe_exchange(assist_v6.front(), config_.assist_port,
                                                  probe_bind_v6, port_v6,
                                                  /*allow_ephemeral_fallback=*/false,
                                                  secret_, rendezvous_id_,
                                                  local_stop_rfd, stopped_, 600, auth_errors_);
    }

    const std::vector<WireIpEndpoint> our_ip_cands = discover_local_ip_candidates(
        port_v4, port_v6, binds.enable_v6, allow_loopback,
        config_.excluded_local_addresses, reg_local_ep, secondary_obs);

    const uint8_t self_side = (role_ == P2pPunchRole::Dial) ? kOpDial : kOpListen;
    const uint8_t expected_peer_side = (role_ == P2pPunchRole::Dial) ? kOpListen : kOpDial;

    std::array<uint8_t, 16> cnonce{};
    (void)RAND_bytes(cnonce.data(), cnonce.size());

    std::array<uint8_t, kRegisterWireBytes> req{};
    encode_register_frame(secret_, self_side, rendezvous_id_, unix_now_sec(),
                          cnonce, our_ip_cands, config_.mapped_endpoints, req);

    const int wait_ms =
        (role_ == P2pPunchRole::Listen)
            ? 65000
            : static_cast<int>(std::clamp<uint32_t>(config_.punch_timeout_ms, 500, 30000));

    std::array<uint8_t, kResponseWireBytes> resp{};
    bool send_timed_out = false;
    bool recv_timed_out = false;
    if (!send_all_with_stop(reg_fd, req.data(), req.size(), local_stop_rfd, stopped_, 3000,
                            &send_timed_out) ||
        !recv_all_with_stop(reg_fd, resp.data(), resp.size(), local_stop_rfd, stopped_, wait_ms,
                            &recv_timed_out)) {
        cleanup_fds(-1);
        const bool stopped_now = stopped_.load(std::memory_order_acquire);
        const bool io_timed_out = !stopped_now && (send_timed_out || recv_timed_out);
        timed_out_waiting = io_timed_out;
        if (io_timed_out) {
            timeouts_.fetch_add(1, std::memory_order_relaxed);
            error = "p2p rendezvous wait timed out";
        } else if (stopped_now) {
            error = "p2p coordinator stopped";
        } else {
            error = "p2p assist connection closed before response";
        }
        return nullptr;
    }

    uint8_t expected_mac[32]{};
    compute_hmac_sha256(secret_, resp.data(), kResponseBodyBytes, expected_mac);
    const bool mac_ok =
        resp[0] == 'K' && resp[1] == 'P' && resp[2] == '2' && resp[3] == 'A' &&
        resp[4] == kProtocolVersion &&
        CRYPTO_memcmp(resp.data() + 6, rendezvous_id_.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + 22, cnonce.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + kResponseBodyBytes, expected_mac, 32) == 0;
    OPENSSL_cleanse(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        cleanup_fds(-1);
        auth_errors_.fetch_add(1, std::memory_order_relaxed);
        error = "p2p assist response authentication failed";
        return nullptr;
    }

    const uint8_t status = resp[5];
    const WireIpEndpoint self_obs = read_wire_ep(resp.data() + 54);
    if (const P2pEndpoint pub_self = self_obs.to_public(); pub_self.valid()) {
        std::lock_guard<std::mutex> lock(ep_mu_);
        last_observed_ = pub_self;
    }

    if (status == kStatusWaitTimeout) {
        cleanup_fds(-1);
        timed_out_waiting = true;
        if (role_ == P2pPunchRole::Dial) {
            timeouts_.fetch_add(1, std::memory_order_relaxed);
        }
        error = "p2p assist wait lease expired without peer";
        return nullptr;
    }
    if (status != kStatusPunchGo) {
        cleanup_fds(-1);
        error = "p2p assist rejected punch request";
        return nullptr;
    }

    std::array<uint8_t, 16> pair_nonce{};
    std::memcpy(pair_nonce.data(), resp.data() + 38, 16);
    const WireIpEndpoint peer_obs = read_wire_ep(resp.data() + 74);
    const uint8_t peer_ip_cnt = resp[94];
    const uint8_t peer_map_cnt = resp[95];

    std::vector<std::string> peer_mapped;
    if (peer_ip_cnt > kMaxWireIpCandidates ||
        !decode_mapped_slots(resp.data() + 256, peer_map_cnt, peer_mapped)) {
        cleanup_fds(-1);
        auth_errors_.fetch_add(1, std::memory_order_relaxed);
        error = "p2p assist returned malformed peer candidate list";
        return nullptr;
    }

    if (const P2pEndpoint pub_peer = peer_obs.to_public(); pub_peer.valid()) {
        std::lock_guard<std::mutex> lock(ep_mu_);
        last_peer_ = pub_peer;
    }

    // Keep mapped, broker-observed and local candidates in that order
    // within each address family.
    std::vector<WireIpEndpoint> targets_v6;
    std::vector<WireIpEndpoint> targets_v4;
    std::vector<std::string> peer_ddns_hosts;

    auto add_target = [&](const WireIpEndpoint& ep, bool allow_loopback_target) {
        if (ep.port == 0 || ep.is_unspecified()) return;
        const P2pEndpoint pub = ep.to_public();
        if (!pub.valid()) return;
        if (classify_p2p_local_ip_candidate(pub.address, allow_loopback_target,
                                            config_.excluded_local_addresses) == 0) {
            return;
        }
        if (ep.family == 6) {
            if (!binds.enable_v6) return;
            if (std::find(targets_v6.begin(), targets_v6.end(), ep) == targets_v6.end()) {
                targets_v6.push_back(ep);
            }
        } else if (ep.family == 4) {
            if (!binds.enable_v4) return;
            if (std::find(targets_v4.begin(), targets_v4.end(), ep) == targets_v4.end()) {
                targets_v4.push_back(ep);
            }
        }
    };

    for (const auto& mep : peer_mapped) {
        std::string mhost;
        uint16_t mport = 0;
        if (!split_p2p_endpoint_host_port(mep, mhost, mport)) continue;
        std::vector<std::string> mv6;
        std::vector<std::string> mv4;
        bool is_dom = false;
        if (resolve_host_targets(mhost, dns_, binds.enable_v6, mv6, mv4, is_dom)) {
            if (is_dom) {
                peer_ddns_hosts.push_back(mhost);
            }
            for (const auto& ip6 : mv6) {
                add_target(WireIpEndpoint::from_ip_port(ip6, mport),
                           /*allow_loopback_target=*/allow_loopback);
            }
            for (const auto& ip4 : mv4) {
                add_target(WireIpEndpoint::from_ip_port(ip4, mport),
                           /*allow_loopback_target=*/allow_loopback);
            }
        } else if (is_dom) {
            peer_ddns_hosts.push_back(mhost);
        }
    }

    add_target(peer_obs, allow_loopback);
    for (uint8_t i = 0; i < peer_ip_cnt; ++i) {
        add_target(read_wire_ep(resp.data() + 96 + static_cast<size_t>(i) * 20), allow_loopback);
    }

    if (targets_v6.empty() && targets_v4.empty() && listen_fd_v6 < 0 && listen_fd_v4 < 0) {
        cleanup_fds(-1);
        error = "p2p received no compatible peer candidate endpoints";
        return nullptr;
    }

    struct CandidateConn {
        int fd{-1};
        int family{AF_INET};
        bool connecting{false};
        bool via_connect{false};
        bool used_shared_port{false};
        WireIpEndpoint local_ep{};
        WireIpEndpoint remote_ep{};
        std::array<uint8_t, kPeerGreetingBytes> tx_greeting{};
        size_t tx_off{0};
        std::array<uint8_t, kPeerGreetingBytes + 1> rx_buf{};
        size_t rx_off{0};
        bool greeting_verified{false};
    };

    std::vector<CandidateConn> cands;
    auto close_all_cands_except = [&](int keep_fd) {
        for (auto& c : cands) {
            if (c.fd >= 0 && c.fd != keep_fd) {
                ::close(c.fd);
                c.fd = -1;
            }
        }
    };

    auto has_duplicate_4tuple = [&](const WireIpEndpoint& lep, const WireIpEndpoint& rep) {
        if (lep.port == 0 || rep.port == 0) return false;
        for (const auto& c : cands) {
            if (c.fd >= 0 && c.local_ep == lep && c.remote_ep == rep) {
                return true;
            }
        }
        return false;
    };

    auto query_local_ep = [](int sfd) noexcept -> WireIpEndpoint {
        sockaddr_storage lss{};
        socklen_t llen = sizeof(lss);
        if (::getsockname(sfd, reinterpret_cast<sockaddr*>(&lss), &llen) == 0) {
            return WireIpEndpoint::from_sockaddr(lss);
        }
        return {};
    };

    auto launch_outbound_probe = [&](const WireIpEndpoint& target, bool bind_shared_port) {
        cands.erase(
            std::remove_if(cands.begin(), cands.end(),
                           [](const CandidateConn& c) { return c.fd < 0; }),
            cands.end());
        if (cands.size() >= kMaxPunchCandidateConns) return;

        const int af = (target.family == 6) ? AF_INET6 : AF_INET;
        const std::string& b_ip = (af == AF_INET6) ? probe_bind_v6 : probe_bind_v4;
        const uint16_t b_port = (af == AF_INET6) ? port_v6 : port_v4;
        const bool want_shared = (bind_shared_port && b_port != 0);

        // Deduplicate retries targeting a peer endpoint that already has an active probe
        // of the same binding mode (or any active unbound fallback when shared bind is unavailable).
        for (const auto& c : cands) {
            if (c.fd >= 0 && c.via_connect && c.remote_ep == target &&
                c.used_shared_port == want_shared) {
                return;
            }
        }

        sockaddr_storage dst_ss{};
        socklen_t dst_len = 0;
        if (!target.to_sockaddr(dst_ss, dst_len)) return;

        auto open_unbound = [&]() -> int {
            for (const auto& c : cands) {
                if (c.fd >= 0 && c.via_connect && !c.used_shared_port && c.remote_ep == target) {
                    return -1;
                }
            }
            int sfd = ::socket(af, SOCK_STREAM, 0);
            if (sfd < 0) return -1;
            if (!set_cloexec(sfd) || !set_nonblocking(sfd, true)) {
                ::close(sfd);
                return -1;
            }
            if (af == AF_INET6) {
                int one = 1;
                (void)::setsockopt(sfd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
            }
            set_reuse_addr_port(sfd);
            tune_tcp_socket(sfd);
            return sfd;
        };

        int pfd = -1;
        bool used_shared_port = false;
        if (want_shared) {
            pfd = bind_shared_tcp_socket(af, b_ip, b_port, /*allow_ephemeral_fallback=*/false);
            used_shared_port = (pfd >= 0);
        }
        if (pfd < 0) {
            pfd = open_unbound();
        }
        if (pfd < 0) return;

        const int rc = ::connect(pfd, reinterpret_cast<const sockaddr*>(&dst_ss), dst_len);
        if (rc < 0 && errno != EINPROGRESS && errno != EINTR) {
            const int saved_err = errno;
            ::close(pfd);
            // If kernel rejected connecting from the active listener port (e.g. BSD loopback),
            // launch at most one unbound probe per target so direct / mapped connect succeeds.
            if (used_shared_port &&
                (saved_err == EADDRINUSE || saved_err == EADDRNOTAVAIL || saved_err == EINVAL)) {
                pfd = open_unbound();
                if (pfd < 0) return;
                const int rc2 = ::connect(pfd, reinterpret_cast<const sockaddr*>(&dst_ss), dst_len);
                if (rc2 < 0 && errno != EINPROGRESS && errno != EINTR) {
                    ::close(pfd);
                    return;
                }
                const WireIpEndpoint lep2 = query_local_ep(pfd);
                if (has_duplicate_4tuple(lep2, target)) {
                    ::close(pfd);
                    return;
                }
                CandidateConn cc;
                cc.fd = pfd;
                cc.family = af;
                cc.connecting = (rc2 < 0);
                cc.via_connect = true;
                cc.used_shared_port = false;
                cc.local_ep = lep2;
                cc.remote_ep = target;
                build_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                                    self_side, /*via_connect=*/true, cc.tx_greeting);
                cands.push_back(cc);
            }
            return;
        }

        const WireIpEndpoint lep = query_local_ep(pfd);
        if (has_duplicate_4tuple(lep, target)) {
            ::close(pfd);
            return;
        }
        CandidateConn cc;
        cc.fd = pfd;
        cc.family = af;
        cc.connecting = (rc < 0);
        cc.via_connect = true;
        cc.used_shared_port = used_shared_port;
        cc.local_ep = lep;
        cc.remote_ep = target;
        build_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                            self_side, /*via_connect=*/true, cc.tx_greeting);
        cands.push_back(cc);
    };

    // Hold the registration socket until all shared-port attempts have started.
    for (const auto& t6 : targets_v6) {
        launch_outbound_probe(t6, /*bind_shared_port=*/true);
    }
    for (const auto& t4 : targets_v4) {
        launch_outbound_probe(t4, /*bind_shared_port=*/true);
    }
    if (reg_fd >= 0) {
        ::close(reg_fd);
        reg_fd = -1;
    }

    auto finalize_winner = [&](CandidateConn& winner) -> std::shared_ptr<RawTcpStream> {
        const int win_fd = winner.fd;
        winner.fd = -1;
        close_all_cands_except(win_fd);
        cleanup_fds(win_fd);

        sockaddr_storage peer_ss{};
        socklen_t plen = sizeof(peer_ss);
        if (::getpeername(win_fd, reinterpret_cast<sockaddr*>(&peer_ss), &plen) == 0) {
            const WireIpEndpoint actual_peer = WireIpEndpoint::from_sockaddr(peer_ss);
            if (actual_peer.family == 6) {
                ipv6_succeeded_.fetch_add(1, std::memory_order_relaxed);
            }
            if (const P2pEndpoint pub_peer = actual_peer.to_public(); pub_peer.valid()) {
                std::lock_guard<std::mutex> lock(ep_mu_);
                last_peer_ = pub_peer;
            }
        } else if (winner.family == AF_INET6) {
            ipv6_succeeded_.fetch_add(1, std::memory_order_relaxed);
        }

        prepare_stream_fd_for_handoff(win_fd, single_stream_lowat_);
        succeeded_.fetch_add(1, std::memory_order_relaxed);
        return std::make_shared<RawTcpStream>(win_fd);
    };

    std::chrono::steady_clock::time_point listener_backoff_until{};
    auto accept_from_listener = [&](int lfd, int af,
                                    std::chrono::steady_clock::time_point now_tp) {
        if (lfd < 0 || now_tp < listener_backoff_until) return;
        while (cands.size() < kMaxPunchCandidateConns) {
            sockaddr_storage peer_ss{};
            socklen_t plen = sizeof(peer_ss);
            int afd = ::accept(lfd, reinterpret_cast<sockaddr*>(&peer_ss), &plen);
            if (afd < 0) {
                if (errno == EINTR) continue;
                if (errno == EMFILE || errno == ENFILE ||
                    errno == ENOBUFS || errno == ENOMEM) {
                    listener_backoff_until =
                        now_tp + std::chrono::milliseconds(kEmfileBackoffMs);
                }
                break;
            }
            if (!set_cloexec(afd) || !set_nonblocking(afd, true)) {
                ::close(afd);
                continue;
            }
            const WireIpEndpoint lep = query_local_ep(afd);
            const WireIpEndpoint rep = WireIpEndpoint::from_sockaddr(peer_ss);
            bool already_established = false;
            if (lep.port != 0 && rep.port != 0) {
                for (auto& existing : cands) {
                    if (existing.fd >= 0 && existing.local_ep == lep && existing.remote_ep == rep) {
                        if (!existing.connecting) {
                            already_established = true;
                            break;
                        }
                        ::close(existing.fd);
                        existing.fd = -1;
                    }
                }
            }
            if (already_established) {
                ::close(afd);
                continue;
            }
            tune_tcp_socket(afd);
            CandidateConn cc;
            cc.fd = afd;
            cc.family = af;
            cc.connecting = false;
            cc.via_connect = false;
            cc.used_shared_port = false;
            cc.local_ep = lep;
            cc.remote_ep = rep;
            build_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                                self_side, /*via_connect=*/false, cc.tx_greeting);
            cands.push_back(cc);
        }
    };

    const uint32_t punch_ms = std::clamp<uint32_t>(config_.punch_timeout_ms, 500, 30000);
    const auto punch_start = std::chrono::steady_clock::now();
    const auto deadline = punch_start + std::chrono::milliseconds(punch_ms);
    const auto v6_grace_until = punch_start + std::chrono::milliseconds(kHappyEyeballsV6GraceMs);
    auto next_retry_at = punch_start + std::chrono::milliseconds(80);
    bool launched_unbound_wave = false;

    std::vector<pollfd> pfds;
    while (!stopped_.load(std::memory_order_acquire)) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;

        if (now >= next_retry_at) {
            if (!launched_unbound_wave) {
                launched_unbound_wave = true;
                for (const auto& t6 : targets_v6) {
                    launch_outbound_probe(t6, /*bind_shared_port=*/false);
                }
                for (const auto& t4 : targets_v4) {
                    launch_outbound_probe(t4, /*bind_shared_port=*/false);
                }
            } else {
                bool any_verified = false;
                for (const auto& c : cands) {
                    if (c.fd >= 0 && c.greeting_verified) {
                        any_verified = true;
                        break;
                    }
                }
                if (!any_verified) {
                    for (const auto& t6 : targets_v6) {
                        launch_outbound_probe(t6, /*bind_shared_port=*/true);
                    }
                    for (const auto& t4 : targets_v4) {
                        launch_outbound_probe(t4, /*bind_shared_port=*/true);
                    }
                }
            }
            next_retry_at = now + std::chrono::milliseconds(150);
        }

        // Accept incoming TCP peers on both IPv6 and IPv4 listeners (IPv6 checked first).
        accept_from_listener(listen_fd_v6, AF_INET6, now);
        accept_from_listener(listen_fd_v4, AF_INET, now);

        const size_t wanted_rx =
            (role_ == P2pPunchRole::Dial) ? kPeerGreetingBytes : (kPeerGreetingBytes + 1);

        // Drive I/O and greeting verification on all active candidate sockets.
        for (auto& c : cands) {
            if (c.fd < 0) continue;

            if (c.connecting) {
                pollfd cp{c.fd, POLLOUT, 0};
                if (::poll(&cp, 1, 0) > 0 && (cp.revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
                    int so_err = 0;
                    socklen_t elen = sizeof(so_err);
                    if (::getsockopt(c.fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 ||
                        so_err != 0) {
                        ::close(c.fd);
                        c.fd = -1;
                        continue;
                    }
                    c.connecting = false;
                }
            }

            if (!c.connecting && c.tx_off < kPeerGreetingBytes) {
                const int n = send_no_sigpipe(c.fd, c.tx_greeting.data() + c.tx_off,
                                              kPeerGreetingBytes - c.tx_off);
                if (n > 0) {
                    c.tx_off += static_cast<size_t>(n);
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
            }

            if (!c.connecting && c.rx_off < wanted_rx) {
                const ssize_t n = ::recv(c.fd, c.rx_buf.data() + c.rx_off,
                                         wanted_rx - c.rx_off, 0);
                if (n > 0) {
                    c.rx_off += static_cast<size_t>(n);
                } else if (n == 0 ||
                           (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
            }

            if (!c.greeting_verified && c.rx_off >= kPeerGreetingBytes) {
                if (!verify_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                                          expected_peer_side, c.rx_buf.data())) {
                    auth_errors_.fetch_add(1, std::memory_order_relaxed);
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
                c.greeting_verified = true;
            }

            if (role_ == P2pPunchRole::Listen &&
                c.greeting_verified && c.tx_off == kPeerGreetingBytes &&
                c.rx_off == kPeerGreetingBytes + 1) {
                if (c.rx_buf[kPeerGreetingBytes] != kCommitByte) {
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
                return finalize_winner(c);
            }
        }

        // A verified IPv4 candidate waits only while IPv6 attempts remain
        // active and the initial 40 ms preference window is still open.
        bool holding_v4_for_v6_grace = false;
        if (role_ == P2pPunchRole::Dial) {
            for (auto& c : cands) {
                if (c.fd >= 0 && c.family == AF_INET6 &&
                    c.greeting_verified && c.tx_off == kPeerGreetingBytes) {
                    const uint8_t commit = kCommitByte;
                    if (!send_all_with_stop(c.fd, &commit, 1, local_stop_rfd, stopped_, 1000)) {
                        ::close(c.fd);
                        c.fd = -1;
                        continue;
                    }
                    return finalize_winner(c);
                }
            }

            bool any_v6_in_flight = false;
            if (binds.enable_v6 && !targets_v6.empty()) {
                for (const auto& c : cands) {
                    if (c.fd >= 0 && c.family == AF_INET6) {
                        any_v6_in_flight = true;
                        break;
                    }
                }
            }

            const auto check_now = std::chrono::steady_clock::now();
            const bool v6_grace_active = any_v6_in_flight && (check_now < v6_grace_until);
            for (auto& c : cands) {
                if (c.fd >= 0 && c.family == AF_INET &&
                    c.greeting_verified && c.tx_off == kPeerGreetingBytes) {
                    if (v6_grace_active) {
                        holding_v4_for_v6_grace = true;
                        break;
                    }
                    const uint8_t commit = kCommitByte;
                    if (!send_all_with_stop(c.fd, &commit, 1, local_stop_rfd, stopped_, 1000)) {
                        ::close(c.fd);
                        c.fd = -1;
                        continue;
                    }
                    return finalize_winner(c);
                }
            }
        }

        cands.erase(
            std::remove_if(cands.begin(), cands.end(),
                           [](const CandidateConn& c) { return c.fd < 0; }),
            cands.end());

        const auto poll_now = std::chrono::steady_clock::now();
        // Mask out listener POLLIN when candidate table is full or backing off on EMFILE
        // so poll() never spins at 100% CPU on an unaccepted backlog socket.
        const bool can_accept_more =
            (cands.size() < kMaxPunchCandidateConns) && (poll_now >= listener_backoff_until);
        pfds.clear();
        pfds.push_back(pollfd{local_stop_rfd, POLLIN, 0});
        if (can_accept_more && listen_fd_v6 >= 0) {
            pfds.push_back(pollfd{listen_fd_v6, POLLIN, 0});
        }
        if (can_accept_more && listen_fd_v4 >= 0) {
            pfds.push_back(pollfd{listen_fd_v4, POLLIN, 0});
        }
        for (const auto& c : cands) {
            short ev = POLLIN;
            if (c.connecting || c.tx_off < kPeerGreetingBytes) {
                ev = static_cast<short>(ev | POLLOUT);
            }
            pfds.push_back(pollfd{c.fd, ev, 0});
        }

        int64_t next_wake_ms = std::min<int64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - poll_now).count(),
            std::max<int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(next_retry_at - poll_now)
                       .count()));
        if (holding_v4_for_v6_grace && poll_now < v6_grace_until) {
            const int64_t rem_grace = std::max<int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(v6_grace_until - poll_now)
                       .count());
            next_wake_ms = std::min(next_wake_ms, rem_grace);
        }
        if (poll_now < listener_backoff_until) {
            const int64_t rem_backoff = std::max<int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(
                       listener_backoff_until - poll_now)
                       .count());
            next_wake_ms = std::min(next_wake_ms, rem_backoff);
        }
        const int slice_ms = static_cast<int>(std::clamp<int64_t>(next_wake_ms, 1, 50));

        const int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), slice_ms);
        if (pr > 0 && (pfds[0].revents & POLLIN) != 0) {
            break;
        }
    }

    close_all_cands_except(-1);
    cleanup_fds(-1);
    if (stopped_.load(std::memory_order_acquire)) {
        error = "p2p coordinator stopped";
        return nullptr;
    }
    if (dns_) {
        for (const auto& dhost : peer_ddns_hosts) {
            dns_->invalidate(dhost);
        }
    }
    timeouts_.fetch_add(1, std::memory_order_relaxed);
    error = "p2p hole punch timed out";
    return nullptr;
}

DialedLinkStream P2pPunchCoordinator::dial_stream(std::string& error) {
    error.clear();
    if (role_ != P2pPunchRole::Dial) {
        error = "p2p coordinator is not configured for dial mode";
        return {};
    }
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p coordinator stopped";
        return {};
    }

    if (config_.max_consecutive_failures > 0) {
        bool in_cooldown = false;
        {
            std::lock_guard<std::mutex> lock(ep_mu_);
            in_cooldown = (std::chrono::steady_clock::now() < cooldown_until_);
        }
        if (in_cooldown) {
            cooldown_skips_.fetch_add(1, std::memory_order_relaxed);
            if (config_.direct_fallback && fallback_dial_ &&
                !stopped_.load(std::memory_order_acquire)) {
                fallback_dials_.fetch_add(1, std::memory_order_relaxed);
                error.clear();
                return fallback_dial_(error);
            }
            error = stopped_.load(std::memory_order_acquire)
                        ? "p2p coordinator stopped"
                        : "p2p hole punch in failure cooldown";
            return {};
        }
    }

    bool timed_out_waiting = false;
    auto stream = run_one_punch_round(timed_out_waiting, error);
    if (stream) {
        if (config_.max_consecutive_failures > 0) {
            std::lock_guard<std::mutex> lock(ep_mu_);
            consecutive_failures_ = 0;
            cooldown_until_ = {};
        }
        error.clear();
        return DialedLinkStream{std::move(stream), std::string("p2p"), CarrierSharing::Dedicated};
    }

    if (config_.max_consecutive_failures > 0 && !stopped_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lock(ep_mu_);
        ++consecutive_failures_;
        if (consecutive_failures_ >= config_.max_consecutive_failures) {
            const uint32_t cd_ms = std::clamp<uint32_t>(config_.cooldown_ms, 500, 3600000);
            cooldown_until_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(cd_ms);
            consecutive_failures_ = 0;
        }
    }

    if (config_.direct_fallback && fallback_dial_ &&
        !stopped_.load(std::memory_order_acquire)) {
        fallback_dials_.fetch_add(1, std::memory_order_relaxed);
        error.clear();
        return fallback_dial_(error);
    }
    return {};
}

std::shared_ptr<InboundStream> P2pPunchCoordinator::accept_stream(std::string& error) {
    error.clear();
    if (role_ != P2pPunchRole::Listen) {
        error = "p2p coordinator is not configured for listen mode";
        return nullptr;
    }
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p listener stopped";
        return nullptr;
    }
    if (!init(error)) return nullptr;
    while (!stopped_.load(std::memory_order_acquire)) {
        bool timed_out_waiting = false;
        std::string round_err;
        auto stream = run_one_punch_round(timed_out_waiting, round_err);
        if (stream) {
            return stream;
        }
        if (stopped_.load(std::memory_order_acquire)) {
            error = "p2p listener stopped";
            return nullptr;
        }
        if (!timed_out_waiting) {
            std::unique_lock<std::mutex> lock(lifecycle_mu_);
            lifecycle_cv_.wait_for(
                lock, std::chrono::milliseconds(200),
                [this] { return stopped_.load(std::memory_order_acquire); });
        }
    }
    error = "p2p listener stopped";
    return nullptr;
}

std::optional<P2pEndpoint> P2pPunchCoordinator::last_observed_endpoint() const {
    std::lock_guard<std::mutex> lock(ep_mu_);
    return last_observed_;
}

std::optional<P2pEndpoint> P2pPunchCoordinator::last_peer_endpoint() const {
    std::lock_guard<std::mutex> lock(ep_mu_);
    return last_peer_;
}

P2pPunchStatsSnapshot P2pPunchCoordinator::stats() const noexcept {
    P2pPunchStatsSnapshot s;
    s.attempts = attempts_.load(std::memory_order_relaxed);
    s.succeeded = succeeded_.load(std::memory_order_relaxed);
    s.ipv6_succeeded = ipv6_succeeded_.load(std::memory_order_relaxed);
    s.timeouts = timeouts_.load(std::memory_order_relaxed);
    s.auth_errors = auth_errors_.load(std::memory_order_relaxed);
    s.cooldown_skips = cooldown_skips_.load(std::memory_order_relaxed);
    s.fallback_dials = fallback_dials_.load(std::memory_order_relaxed);
    return s;
}

}  // namespace kerlico
