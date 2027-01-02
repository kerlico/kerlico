#pragma once

/// MP-BGP (`RFC 4271`, `RFC 4760`, `RFC 5492`, `RFC 6793`, `RFC 8950`, `RFC 8654`,
/// `RFC 4456`, `RFC 7311`, `RFC 7606`, `RFC 7911`, `RFC 8092`, `RFC 9234`, `RFC 1997`,
/// `RFC 3765`, Capability `71`) speaker and `OverlayRouter`.

#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/bgp/fib.hpp"
#include "kerlico/bgp/route_sync.hpp"
#include "kerlico/bgp/transit_pep.hpp"
#include "kerlico/bgp/tun.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/module/module.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kerlico::bgp {

inline constexpr uint8_t kBgpVersion = 4;
inline constexpr uint16_t kBgpStandardMaxMessage = 4096;
inline constexpr uint16_t kBgpExtendedMaxMessage = 65535;
inline constexpr uint16_t kBgpHeaderSize = 19;
inline constexpr uint16_t kBgpAsTrans = 23456;

inline constexpr uint16_t kAfiIpv4 = 1;
inline constexpr uint16_t kAfiIpv6 = 2;
inline constexpr uint8_t kSafiUnicast = 1;

// RFC 9234 §4.2 / §7: OPEN Message Error subcode for Role Mismatch.
inline constexpr uint8_t kBgpOpenSubcodeRoleMismatch = 11;

struct BgpNlriEntry {
    uint32_t path_id{0};
    ip_stack::IpCidr prefix{};

    bool operator==(const BgpNlriEntry& o) const noexcept {
        return path_id == o.path_id && prefix == o.prefix;
    }
};

enum class BgpMessageType : uint8_t {
    Open = 1,
    Update = 2,
    Notification = 3,
    Keepalive = 4,
};

enum class BgpErrorCode : uint8_t {
    MessageHeaderError = 1,
    OpenMessageError = 2,
    UpdateMessageError = 3,
    HoldTimerExpired = 4,
    FiniteStateMachineError = 5,
    Cease = 6,
};

enum class BgpFsmState : uint8_t {
    Idle = 0,
    Connect = 1,
    OpenSent = 2,
    OpenConfirm = 3,
    Established = 4,
};

struct BgpCapabilities {
    bool mp_ipv4_unicast{true};                          // Code 1: AFI=1, SAFI=1
    bool mp_ipv6_unicast{true};                          // Code 1: AFI=2, SAFI=1
    bool ext_nexthop_ipv4_via_ipv6{true};                // Code 5: RFC 8950 (1, 1, 2)
    bool extended_message{true};                         // Code 6: RFC 8654
    std::optional<BgpRole> bgp_role;                     // Code 9: RFC 9234 (known 0..4)
    std::optional<uint8_t> bgp_role_raw;                 // Code 9: raw wire octet in OPEN
    std::optional<uint32_t> four_octet_asn;              // Code 65: RFC 6793
    BgpAddPathMode add_path_ipv4{BgpAddPathMode::None};  // Code 69: RFC 7911 AFI=1, SAFI=1
    BgpAddPathMode add_path_ipv6{BgpAddPathMode::None};  // Code 69: RFC 7911 AFI=2, SAFI=1
    bool link_local_nexthop{true};                       // Code 71: Link-Local Next Hop
};

struct BgpOpenMessage {
    uint8_t version{kBgpVersion};
    uint16_t my_as_2byte{0};
    uint16_t hold_time_sec{180};
    ip_stack::IpAddr bgp_identifier{};
    BgpCapabilities capabilities{};

    uint32_t effective_asn() const noexcept {
        return capabilities.four_octet_asn.value_or(static_cast<uint32_t>(my_as_2byte));
    }
};

uint32_t compute_as_path_length(const std::vector<BgpAsPathSegment>& segments) noexcept;
bool as_path_contains(const std::vector<BgpAsPathSegment>& segments, uint32_t target_asn) noexcept;
std::optional<uint32_t> first_neighbor_as(const std::vector<BgpAsPathSegment>& segments) noexcept;

struct BgpSessionEncodeParams {
    bool is_ebgp{true};
    bool four_byte_asn{true};
    bool extended_message{false};
    bool add_path_ipv4{false};  // RFC 7911 4-octet Path Identifier active for AFI=1, SAFI=1
    bool add_path_ipv6{false};  // RFC 7911 4-octet Path Identifier active for AFI=2, SAFI=1
};

struct BgpUpdateAttributes {
    uint8_t origin{0};  // 0 = IGP, 1 = EGP, 2 = INCOMPLETE
    std::vector<BgpAsPathSegment> as_path;
    std::optional<ip_stack::IpAddr> next_hop_v4;
    std::optional<uint32_t> med;
    std::optional<uint32_t> local_pref;
    bool atomic_aggregate{false};
    std::optional<std::pair<uint32_t, ip_stack::IpAddr>> aggregator;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;  // Code 32: RFC 8092
    std::optional<uint32_t> otc;                       // Code 35: RFC 9234 Only to Customer
    std::optional<ip_stack::IpAddr> originator_id;
    std::vector<ip_stack::IpAddr> cluster_list;
    std::optional<uint64_t> aigp_metric;

    // RFC 7911 Path Identifier prepended when encoding reachable NLRIs with ADD-PATH active.
    uint32_t nlri_path_id{0};

    // MP_REACH_NLRI next hop + prefixes (supports IPv4 via IPv4/IPv6 NH and IPv6 via IPv6 NH).
    std::optional<ip_stack::IpAddr> mp_next_hop;
    std::optional<ip_stack::IpAddr> mp_link_local_next_hop;
    uint16_t mp_reach_afi{0};
    std::vector<ip_stack::IpCidr> mp_reach_nlri;
    std::vector<BgpNlriEntry> mp_reach_paths;
};

enum class UpdateErrorAction : uint8_t {
    None = 0,
    TreatAsWithdraw = 1,
    SessionReset = 2,
};

struct DecodedBgpUpdate {
    UpdateErrorAction action{UpdateErrorAction::None};
    BgpErrorCode notify_code{BgpErrorCode::UpdateMessageError};
    uint8_t notify_subcode{1};
    std::vector<uint8_t> notify_data;
    std::string diagnostic;

    uint32_t discarded_attributes{0};
    std::vector<ip_stack::IpCidr> withdrawn;
    std::vector<BgpNlriEntry> withdrawn_paths;
    std::vector<ip_stack::IpCidr> classic_nlri_v4;
    std::vector<BgpNlriEntry> classic_nlri_v4_paths;
    BgpUpdateAttributes attrs;
};

struct BgpFrameHeader {
    uint16_t length{0};
    BgpMessageType type{BgpMessageType::Keepalive};
};

/// Inspects the first 19 bytes of `buf` to extract and validate a BGP frame header.
/// Populates `err_code` / `err_subcode` and returns `std::nullopt` on framing violation.
std::optional<BgpFrameHeader> peek_bgp_frame_header(std::span<const uint8_t> buf,
                                                    bool extended_message_enabled,
                                                    BgpErrorCode& err_code,
                                                    uint8_t& err_subcode,
                                                    std::vector<uint8_t>& err_data);

std::vector<uint8_t> encode_bgp_open(const BgpOpenMessage& open);
std::optional<BgpOpenMessage> decode_bgp_open(std::span<const uint8_t> frame,
                                              BgpErrorCode& err_code,
                                              uint8_t& err_subcode,
                                              std::vector<uint8_t>& err_data,
                                              std::string* diag = nullptr);

std::vector<uint8_t> encode_bgp_keepalive();

std::vector<uint8_t> encode_bgp_notification(BgpErrorCode code,
                                             uint8_t subcode,
                                             std::span<const uint8_t> data = {});

std::vector<uint8_t> encode_bgp_update(const std::vector<ip_stack::IpCidr>& classic_withdrawn_v4,
                                       const std::vector<ip_stack::IpCidr>& mp_unreach,
                                       uint16_t mp_unreach_afi,
                                       const BgpUpdateAttributes& attrs,
                                       const std::vector<ip_stack::IpCidr>& classic_nlri_v4,
                                       const BgpSessionEncodeParams& params);

std::vector<uint8_t> encode_bgp_withdraw_paths(
    const std::vector<BgpNlriEntry>& classic_withdrawn_v4,
    const std::vector<BgpNlriEntry>& mp_unreach,
    uint16_t mp_unreach_afi,
    const BgpSessionEncodeParams& params);

DecodedBgpUpdate decode_bgp_update(std::span<const uint8_t> frame,
                                   const BgpSessionEncodeParams& params);

enum class RouteMapDirection : uint8_t {
    Import = 0,
    Export = 1,
};

struct RouteMapMutableRoute {
    uint32_t local_pref{100};
    std::optional<uint32_t> med;
    bool med_explicitly_set{false};
    uint8_t origin{0};
    std::vector<BgpAsPathSegment> as_path;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;
    std::optional<uint64_t> aigp_metric;
    std::optional<uint32_t> otc;
};

/// Evaluates ordered `rules` against `(prefix, route)`, mutating `route` in place on `Permit`
/// clauses. Returns `true` if permitted and `false` if denied (including implicit end-of-map deny).
bool apply_route_map(const std::vector<RouteMapRule>& rules,
                     RouteMapDirection direction,
                     uint32_t local_asn,
                     uint32_t remote_asn,
                     const ip_stack::IpCidr& prefix,
                     RouteMapMutableRoute& route);

struct NeighborStatusSnapshot {
    std::string id;
    std::string link_name;
    std::string remote_address;
    uint32_t remote_asn{0};
    BgpFsmState fsm_state{BgpFsmState::Idle};
    bool is_link_neighbor{true};
    bool link_data_ready{false};
    std::optional<BgpRole> local_role;
    std::optional<BgpRole> negotiated_remote_role;
    bool strict_role{false};
    bool add_path_rx_v4{false};
    bool add_path_tx_v4{false};
    bool add_path_rx_v6{false};
    bool add_path_tx_v6{false};
    uint64_t channel_epoch{0};
    uint64_t effective_hop_cost_us{0};
    size_t accepted_prefixes_v4{0};
    size_t accepted_prefixes_v6{0};
    size_t exported_prefixes{0};
    uint64_t updates_received{0};
    uint64_t updates_sent{0};
    uint64_t notifications_sent{0};
    uint64_t notifications_received{0};
    uint64_t treat_as_withdraw_count{0};
    uint64_t attribute_discard_count{0};
    uint64_t route_leaks_rejected{0};
    uint64_t policy_rejects_in{0};
    uint64_t policy_rejects_out{0};
};

struct LocRibEntrySnapshot {
    ip_stack::IpCidr prefix{};
    FibDisposition disposition{FibDisposition::Drop};
    std::string source_neighbor;  // empty for locally originated routes
    std::string egress_link;
    std::vector<std::string> ecmp_links;
    std::optional<ip_stack::IpAddr> next_hop;
    uint32_t local_pref{0};
    std::optional<uint64_t> total_aigp;
    uint32_t as_path_len{0};
    uint8_t origin{0};
    std::optional<uint32_t> med;
    std::optional<uint32_t> otc;
    bool from_ebgp{false};
};

class BgpEngine {
public:
    static constexpr auto kDefaultTelemetryHysteresisHold = std::chrono::milliseconds(10000);

    BgpEngine(RouterConfig config,
              std::shared_ptr<FibRouter> fib_router,
              KernelRouteSync* route_sync = nullptr,
              RouteBackend* route_backend = nullptr);
    ~BgpEngine();

    BgpEngine(const BgpEngine&) = delete;
    BgpEngine& operator=(const BgpEngine&) = delete;

    /// Attaches an authenticated `PeerLink` for a configured `LinkNeighborConfig`.
    /// Must be called before `start()`.
    bool attach_peer_link(const std::string& link_name,
                          std::shared_ptr<PeerLink> link,
                          std::string& error);

    /// Overrides the 10-second telemetry hysteresis hold window (useful for deterministic tests).
    void set_telemetry_hysteresis_hold(std::chrono::milliseconds hold);

    /// Starts the single deterministic BGP event loop thread (and optional TCP 179 listener).
    bool start(std::string& error);

    /// Withdraws exports / sends Cease notifications and stops the BGP event loop thread.
    void stop();

    /// Asynchronous wakeup hooks invoked by `PeerLink` state and `BgpByteChannel` callbacks.
    void on_link_state_change(const std::string& link_name, const LinkMetrics& snapshot);
    void notify_channel_event(const std::string& link_name);

    uint16_t bound_listen_port() const noexcept {
        return bound_listen_port_.load(std::memory_order_acquire);
    }

    size_t local_path_id_count() const;

    /// Hot-reloads BGP networks, route maps, and neighbor policies/memberships
    /// without resetting unchanged Established sessions. Sets `requires_restart`
    /// and returns false without mutating live state if immutable identity
    /// fields (ASN, router ID, TUN settings, listen socket) changed.
    bool reload_config(const RouterConfig& next,
                       const std::map<std::string, std::shared_ptr<PeerLink>>& links,
                       bool& requires_restart,
                       std::string& error);

    std::vector<NeighborStatusSnapshot> neighbor_snapshots() const;
    std::vector<LocRibEntrySnapshot> loc_rib_snapshot() const;

private:
    struct LearnedRoute;
    struct NeighborSession;
    struct PendingChannelReset;
    struct ResolvedCandidate;

    uint32_t allocate_local_path_id_locked(const std::string& source_neighbor_id,
                                           uint32_t remote_path_id);

    void event_loop();
    void wake_loop() noexcept;
    void drain_wakeup_pipe() noexcept;

    bool setup_tcp_listener(std::string& error);
    void accept_pending_tcp_peers(std::chrono::steady_clock::time_point now);
    void drive_external_tcp_session(NeighborSession& sess,
                                    std::chrono::steady_clock::time_point now);
    void drive_collision_tcp_conn(NeighborSession& sess,
                                  std::chrono::steady_clock::time_point now);
    void close_collision_tcp_conn(NeighborSession& sess, bool send_collision_cease) noexcept;
    bool promote_collision_tcp_conn(NeighborSession& sess,
                                    std::chrono::steady_clock::time_point now);
    void drive_link_channel_session(NeighborSession& sess,
                                    std::chrono::steady_clock::time_point now);

    void flush_session_tx(NeighborSession& sess, bool allow_teardown = true);
    void process_session_rx(NeighborSession& sess, std::chrono::steady_clock::time_point now);
    void check_session_timers(NeighborSession& sess, std::chrono::steady_clock::time_point now);

    void start_bgp_open(NeighborSession& sess, std::chrono::steady_clock::time_point now);
    void handle_open_frame(NeighborSession& sess,
                           std::span<const uint8_t> frame,
                           std::chrono::steady_clock::time_point now);
    void handle_update_frame(NeighborSession& sess,
                             std::span<const uint8_t> frame,
                             std::chrono::steady_clock::time_point now);
    void send_notification_and_reset(NeighborSession& sess,
                                     BgpErrorCode code,
                                     uint8_t subcode,
                                     std::span<const uint8_t> data,
                                     std::chrono::steady_clock::time_point now);
    void teardown_session(NeighborSession& sess,
                          bool reset_transport,
                          std::chrono::steady_clock::time_point now);
    static void execute_pending_channel_resets(
        const std::vector<PendingChannelReset>& resets) noexcept;

    bool update_telemetry_locked(NeighborSession& sess,
                                 const LinkMetrics& metrics,
                                 std::chrono::steady_clock::time_point now);

    bool validate_import_route_locked(const NeighborSession& sess,
                                      const ip_stack::IpCidr& prefix,
                                      const LearnedRoute& route) const;
    std::optional<ResolvedCandidate> resolve_candidate_locked(
        const NeighborSession& sess,
        const ip_stack::IpCidr& prefix,
        const LearnedRoute& route,
        const std::map<ip_stack::IpCidr, ResolvedCandidate, IpCidrLess>* direct_nh_rib =
            nullptr) const;

    void recompute_routing_locked();
    void sync_all_exports_locked();
    void sync_neighbor_exports_locked(NeighborSession& target);

    RouterConfig config_;
    ip_stack::IpAddr local_vll_{};
    std::shared_ptr<FibRouter> fib_router_;
    KernelRouteSync* route_sync_{nullptr};
    RouteBackend* route_backend_{nullptr};

    std::chrono::milliseconds telemetry_hold_{kDefaultTelemetryHysteresisHold};

    std::atomic<int> wake_read_fd_{-1};
    std::atomic<int> wake_write_fd_{-1};
    std::atomic<bool> wake_pending_{false};

    int listen_fd_{-1};
    std::atomic<uint16_t> bound_listen_port_{0};
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    CompactThread loop_thread_;

    mutable std::mutex mutex_;
    std::vector< std::unique_ptr<NeighborSession> > sessions_;
    std::map<std::string, NeighborSession*> link_sessions_;
    std::map<ip_stack::IpCidr, ResolvedCandidate, IpCidrLess> loc_rib_;
    std::map<ip_stack::IpCidr, std::vector<ResolvedCandidate>, IpCidrLess> ranked_rib_;
    std::map<ip_stack::IpCidr, std::vector<std::string>, IpCidrLess> ecmp_links_rib_;
    std::map<std::pair<std::string, uint32_t>, uint32_t> local_path_ids_;
    uint32_t next_local_path_id_{2};
    bool local_path_id_wrapped_{false};
    std::vector<PendingChannelReset> pending_channel_resets_;
    bool routing_dirty_{false};
};

/// Top-level MP-BGP + L3 user-space router coordinator owning `BgpEngine`, `FibRouter`,
/// optional `TunDevice` (`MemoryTunDevice`, OS TUN, and optional TUN-bypassing client stack
/// for built-in port forwarding), and optional `KernelRouteSync`.
class OverlayRouter {
public:
    struct Options {
        std::shared_ptr<TunDevice> custom_tun{nullptr};
        std::shared_ptr<RouteBackend> custom_route_backend{nullptr};
        std::vector<ip_stack::IpAddr> protected_endpoints{};
        double icmp_rate_per_sec{100.0};
        double icmp_burst{100.0};
    };

    explicit OverlayRouter(RouterConfig config);
    OverlayRouter(RouterConfig config, Options options);
    ~OverlayRouter();

    OverlayRouter(const OverlayRouter&) = delete;
    OverlayRouter& operator=(const OverlayRouter&) = delete;

    bool add_peer_link(const std::string& link_name,
                       std::shared_ptr<PeerLink> link,
                       std::string& error);

    bool start(std::string& error);
    void stop();

    /// Hot-reloads BGP networks, route maps, neighbors, and peer link attachments
    /// without disturbing unchanged PeerLinks or Established BGP sessions.
    bool reload(const RouterConfig& next,
                const std::map<std::string, std::shared_ptr<PeerLink>>& next_links,
                const std::vector<ip_stack::IpAddr>& protected_endpoints,
                bool& requires_restart,
                std::string& error);

    bool set_protected_endpoints(const std::vector<ip_stack::IpAddr>& endpoints);

    bool has_forward_client_stack() const noexcept { return forward_tun_ != nullptr; }
    std::optional<ip_stack::IpAddr> local_overlay_ipv4() const noexcept { return local_v4_; }
    std::optional<ip_stack::IpAddr> local_overlay_ipv6() const noexcept { return local_v6_; }

    /// Originates a user-space TCP connection directly into `FibRouter` (bypassing host OS TUN)
    /// from this router's local BGP address of matching family.
    std::shared_ptr<ip_stack::TunnelStream> dial_overlay_tcp(
        const ip_stack::IpAddr& target_ip,
        uint16_t target_port,
        int connect_timeout_ms = 5000);

    /// Opens a user-space UDP flow directly into `FibRouter` (bypassing host OS TUN)
    /// from this router's local BGP address of matching family.
    std::shared_ptr<ip_stack::TunnelStream> open_overlay_udp(
        const ip_stack::IpAddr& target_ip,
        uint16_t target_port);

    /// Selects the first BGP-routable IPv4 or IPv6 peer address (`FibDisposition::PeerLink`)
    /// with a matching local BGP source family and opens a TCP or UDP `TunnelStream`.
    std::shared_ptr<ip_stack::TunnelStream> dial_overlay_candidates(
        const std::vector<std::string>& v4_ips,
        const std::vector<std::string>& v6_ips,
        uint16_t target_port,
        Transport transport,
        int connect_timeout_ms = 5000);

    FibRouter& fib_router() noexcept { return *fib_router_; }
    const FibRouter& fib_router() const noexcept { return *fib_router_; }
    std::shared_ptr<const FibSnapshot> current_fib() const noexcept {
        return fib_router_->current_snapshot();
    }

    BgpEngine* engine() noexcept { return engine_.get(); }
    const BgpEngine* engine() const noexcept { return engine_.get(); }

    TunDevice* tun() noexcept { return tun_.get(); }
    const TunDevice* tun() const noexcept { return tun_.get(); }
    std::shared_ptr<MemoryTunDevice> memory_tun() const noexcept { return memory_tun_; }

    KernelRouteSync* route_sync() noexcept { return route_sync_.get(); }
    const KernelRouteSync* route_sync() const noexcept { return route_sync_.get(); }

    TransitTcpPepStats transit_pep_stats() const noexcept {
        return transit_pep_ ? transit_pep_->stats() : TransitTcpPepStats{};
    }

    uint16_t bound_listen_port() const noexcept {
        return engine_ ? engine_->bound_listen_port() : 0;
    }

private:
    struct CallbackGate;
    class OverlayForwardClientTun;

    RouterConfig config_;
    Options options_;
    std::shared_ptr<FibRouter> fib_router_;
    std::shared_ptr<TunDevice> tun_;
    std::shared_ptr<MemoryTunDevice> memory_tun_;
    std::shared_ptr<OverlayForwardClientTun> forward_tun_;
    std::optional<ip_stack::IpAddr> local_v4_;
    std::optional<ip_stack::IpAddr> local_v6_;
    std::shared_ptr<RouteBackend> route_backend_;
    std::shared_ptr<KernelRouteSync> route_sync_;
    std::shared_ptr<TransitTcpPep> transit_pep_;
    std::shared_ptr<BgpEngine> engine_;
    std::shared_ptr<CallbackGate> callback_gate_;
    std::map<std::string, std::shared_ptr<PeerLink>> attached_links_;
    std::atomic<bool> started_{false};
    std::atomic<bool> stopped_{false};
};

}  // namespace kerlico::bgp
