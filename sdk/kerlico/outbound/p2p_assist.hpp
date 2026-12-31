#pragma once

/// Opt-in upstream-assisted TCP P2P hole-punching broker (`P2pAssistServer`) and
/// peer-side dual-stack IPv6 / NAT1 / DDNS Simultaneous-Open coordinator (`P2pPunchCoordinator`).
///
/// Protocol-agnostic: operates strictly at the authenticated TCP stream establishment
/// layer (`RawTcpStream`) inside `kerlico-outbound` so any link protocol (`PeerLink`)
/// can establish direct P2P TCP carriers when explicitly configured by the operator.

#include "kerlico/core/domain.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace kerlico {

inline constexpr size_t kMaxP2pMappedEndpoints = 4;
inline constexpr size_t kMaxP2pMappedEndpointLen = 127;

struct P2pEndpoint {
    std::string address;
    uint16_t port{0};

    bool valid() const noexcept { return !address.empty() && port != 0; }
    std::string to_string() const;
    bool operator==(const P2pEndpoint& o) const noexcept {
        return address == o.address && port == o.port;
    }
};

/// Parses a 32-character hexadecimal string into a 16-byte rendezvous identifier.
bool parse_p2p_rendezvous_id_hex(const std::string& hex,
                                 std::array<uint8_t, 16>& out) noexcept;

/// Splits `"host:port"` or `"[ipv6]:port"` into a validated host (IP literal or DNS name,
/// without surrounding brackets) and nonzero port (`1..65535`).
bool split_p2p_endpoint_host_port(const std::string& text,
                                  std::string& host_out,
                                  uint16_t& port_out) noexcept;

/// Classifies whether a local interface address is eligible to be advertised as an underlay
/// P2P candidate (`allow_loopback` is true only on loopback test topologies).
/// Returns:
///   3 - IPv6 Global Unicast (`2000::/3`)
///   2 - IPv6 ULA (`fc00::/7`) or IPv6 loopback (`::1` when `allow_loopback`)
///   1 - Unicast IPv4 (or `127.0.0.0/8` when `allow_loopback`)
///   0 - Ineligible (link-local `fe80::/10`, `169.254.0.0/16`, multicast, unspecified,
///       IPv4-mapped `::ffff:0:0/96`, FakeDNS `198.18.0.0/15` / `fc00::/18` when excluded,
///       or listed in `excluded_ips`).
int classify_p2p_local_ip_candidate(const std::string& ip_literal,
                                    bool allow_loopback,
                                    const std::vector<std::string>& excluded_ips = {}) noexcept;

/// Loads a canonical 32-byte Base64 shared secret from a `0600` regular file.
/// Never includes secret contents or `path` in `error`.
bool load_p2p_secret_file(const std::string& path,
                          std::array<uint8_t, 32>& secret_out,
                          std::string& error);

// ------------------------------------------------------- P2pAssistServer ---

struct P2pAssistConfig {
    bool enabled{false};
    std::string listen{"0.0.0.0"};
    uint16_t port{0};
    std::string secret_file;
    uint32_t wait_lease_ms{15000};
    bool dual_stack{true};  // When listen == "::", sets IPV6_V6ONLY = 0 to serve IPv6 + IPv4
};

struct P2pAssistStatsSnapshot {
    uint64_t registrations_total{0};
    uint64_t pairs_matched{0};
    uint64_t probes_served{0};
    uint64_t auth_failures{0};
    uint64_t replay_rejects{0};
    uint64_t wait_timeouts{0};
    size_t active_waiters{0};
};

/// Public-server rendezvous broker that authenticates peers with `HMAC-SHA256`,
/// observes their external NAT-mapped `(IP, port)` via `getpeername()`, pairs
/// matching `(rendezvous_id, Dial)` and `(rendezvous_id, Listen)` waiters, and
/// exchanges multi-candidate IPv6/IPv4 + DDNS `mappedEndpoints` `PUNCH_GO` tickets.
/// Disabled unless explicitly started.
class P2pAssistServer {
public:
    explicit P2pAssistServer(P2pAssistConfig config);
    ~P2pAssistServer();

    P2pAssistServer(const P2pAssistServer&) = delete;
    P2pAssistServer& operator=(const P2pAssistServer&) = delete;

    bool start(std::string& error);
    void stop();

    uint16_t bound_port() const noexcept {
        return bound_port_.load(std::memory_order_acquire);
    }

    P2pAssistStatsSnapshot stats() const noexcept;

private:
    struct Impl;
    P2pAssistConfig config_;
    std::array<uint8_t, 32> secret_{};
    std::atomic<uint16_t> bound_port_{0};
    std::unique_ptr<Impl> impl_;
};

// --------------------------------------------------- P2pPunchCoordinator ---

enum class P2pPunchRole : uint8_t {
    Dial = 0,
    Listen = 1,
};

struct LinkP2pConfig {
    bool enabled{false};
    std::string assist_address;
    uint16_t assist_port{0};
    std::string secret_file;
    std::string rendezvous_id_hex;
    std::string bind_address;
    uint16_t bind_port{0};
    bool enable_ipv6{true};
    std::string bind_address_v6;
    uint16_t bind_port_v6{0};
    std::vector<std::string> mapped_endpoints;          // Up to 4 "host:port" or "[ipv6]:port" (DDNS / port-forward)
    std::vector<std::string> excluded_local_addresses;  // Local overlay TUN IPs excluded from underlay discovery
    uint32_t punch_timeout_ms{4000};
    uint32_t max_consecutive_failures{0};               // 0 = disabled; >0 enters cooldown_ms after N failed dials
    uint32_t cooldown_ms{60000};
    bool direct_fallback{true};
};

struct P2pPunchStatsSnapshot {
    uint64_t attempts{0};
    uint64_t succeeded{0};
    uint64_t ipv6_succeeded{0};
    uint64_t timeouts{0};
    uint64_t auth_errors{0};
    uint64_t cooldown_skips{0};
    uint64_t fallback_dials{0};
};

/// Peer-side dual-stack hole-punch coordinator for one `PeerLink`.
/// Binds shared local IPv4 and IPv6 TCP ports (`SO_REUSEADDR` + `SO_REUSEPORT`),
/// discovers local Global Unicast / ULA IPv6 and LAN IPv4 interface candidates
/// (allowing native IPv6 P2P stateful-firewall traversal even across an IPv4-only
/// `P2pAssistServer`), exchanges `mappedEndpoints` (including dynamic DDNS hostnames),
/// races passive `accept()` and simultaneous-open `connect()` probes with Happy-Eyeballs
/// IPv6 preference, and completes a 22-byte HMAC tie-breaker so both peers select the
/// exact same connected `RawTcpStream`.
class P2pPunchCoordinator {
public:
    using FallbackDialFn = std::function<DialedLinkStream(std::string& error)>;

    P2pPunchCoordinator(LinkP2pConfig config,
                        P2pPunchRole role,
                        std::shared_ptr<DnsResolver> dns = nullptr,
                        bool single_stream_lowat = false,
                        FallbackDialFn fallback_dial = {});
    ~P2pPunchCoordinator();

    P2pPunchCoordinator(const P2pPunchCoordinator&) = delete;
    P2pPunchCoordinator& operator=(const P2pPunchCoordinator&) = delete;

    /// Validates `secret_file`, `rendezvous_id_hex`, and `mapped_endpoints`, and opens wakeup pipe.
    bool init(std::string& error);

    /// Interrupts any in-flight wait or punch attempt immediately.
    void stop();

    /// Queries `P2pAssistServer` (`ProbeOnly`) and returns our primary observed external `(IP, port)`.
    std::optional<P2pEndpoint> probe_external_endpoint(std::string& error);

    /// Queries `P2pAssistServer` across all reachable address families (IPv6 and IPv4 when
    /// `assistAddress` is dual-stack) and returns all observed external `(IP, port)` endpoints.
    std::vector<P2pEndpoint> probe_external_endpoints(std::string& error);

    /// Establishes one P2P TCP stream for `LinkMode::Dial` (honoring optional failure cooldown
    /// and falling back to `fallback_dial` if configured and hole punching fails).
    DialedLinkStream dial_stream(std::string& error);

    /// Establishes one P2P TCP stream for `LinkMode::Listen` (blocking until the remote
    /// `Dial` peer initiates a punch round or `stop()` is called).
    std::shared_ptr<InboundStream> accept_stream(std::string& error);

    std::optional<P2pEndpoint> last_observed_endpoint() const;
    std::optional<P2pEndpoint> last_peer_endpoint() const;
    P2pPunchStatsSnapshot stats() const noexcept;

private:
    bool init_locked(std::string& error);
    std::shared_ptr<RawTcpStream> run_one_punch_round(bool& timed_out_waiting,
                                                      std::string& error);

    LinkP2pConfig config_;
    P2pPunchRole role_;
    std::shared_ptr<DnsResolver> dns_;
    bool single_stream_lowat_{false};
    FallbackDialFn fallback_dial_;

    mutable std::mutex lifecycle_mu_;
    std::condition_variable lifecycle_cv_;
    uint32_t active_ops_{0};
    std::array<uint8_t, 32> secret_{};
    std::array<uint8_t, 16> rendezvous_id_{};
    bool initialized_{false};
    std::atomic<bool> stopped_{false};
    int stop_read_fd_{-1};
    int stop_write_fd_{-1};

    mutable std::mutex ep_mu_;
    std::optional<P2pEndpoint> last_observed_;
    std::optional<P2pEndpoint> last_peer_;
    uint32_t consecutive_failures_{0};
    std::chrono::steady_clock::time_point cooldown_until_{};

    std::atomic<uint64_t> attempts_{0};
    std::atomic<uint64_t> succeeded_{0};
    std::atomic<uint64_t> ipv6_succeeded_{0};
    std::atomic<uint64_t> timeouts_{0};
    std::atomic<uint64_t> auth_errors_{0};
    std::atomic<uint64_t> cooldown_skips_{0};
    std::atomic<uint64_t> fallback_dials_{0};
};

}  // namespace kerlico
