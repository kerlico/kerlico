#pragma once

/// Host kernel routing table synchronization with strict route ownership and underlay reservation.

#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace kerlico::bgp {

enum class RouteKind : uint8_t {
    UnderlayBypass = 0,
    OverlayPeer = 1,
};

struct OwnedRouteKey {
    uint32_t table{254};
    ip_stack::IpCidr prefix{};
    std::string interface_name;
    std::optional<ip_stack::IpAddr> gateway;
    uint32_t priority{0};
    // Optional kernel TCP metrics applied on `RTM_NEWROUTE` for overlay routes
    // (excluded from ownership identity equality/ordering).
    uint32_t initcwnd{0};
    uint32_t initrwnd{0};

    bool operator==(const OwnedRouteKey& o) const {
        return table == o.table && prefix == o.prefix &&
               interface_name == o.interface_name &&
               gateway == o.gateway && priority == o.priority;
    }

    bool operator<(const OwnedRouteKey& o) const {
        if (table != o.table) return table < o.table;
        if (prefix.network != o.prefix.network) return prefix.network < o.prefix.network;
        if (prefix.prefix != o.prefix.prefix) return prefix.prefix < o.prefix.prefix;
        if (interface_name != o.interface_name) return interface_name < o.interface_name;
        if (gateway != o.gateway) return gateway < o.gateway;
        return priority < o.priority;
    }
};

struct UnderlayPath {
    std::string interface_name;
    std::optional<ip_stack::IpAddr> gateway;
};

struct RouteSyncFailure {
    ip_stack::IpCidr prefix{};
    std::string reason;
};

/// Injectable OS routing table backend (`NetlinkRouteBackend` on Linux, `PfRouteBackend` on macOS,
/// `MockRouteBackend` in unit tests).
class RouteBackend {
public:
    virtual ~RouteBackend() = default;

    /// Resolves the non-tunnel underlay interface and optional gateway for `endpoint`.
    /// Must never return a path pointing into `tun_interface`.
    virtual std::optional<UnderlayPath> resolve_underlay_path(
        const ip_stack::IpAddr& endpoint,
        const std::string& tun_interface,
        std::string& error) = 0;

    /// Installs `route` without overwriting pre-existing routes.
    virtual bool add_route(const OwnedRouteKey& route, RouteKind kind, std::string& error) = 0;

    /// Remove this exact route. An already absent route counts as success.
    virtual bool delete_route(const OwnedRouteKey& route, std::string& error) = 0;
};

/// Deterministic in-memory `RouteBackend` for unit testing route ownership, ordering,
/// underlay endpoint reservation, and non-interference with unrelated `RTPROT_BGP` routes.
class MockRouteBackend final : public RouteBackend {
public:
    enum class OpType : uint8_t {
        Add = 0,
        Delete = 1,
    };

    struct RecordedOp {
        OpType op{OpType::Add};
        RouteKind kind{RouteKind::OverlayPeer};
        OwnedRouteKey key{};
    };

    struct InstalledEntry {
        OwnedRouteKey key{};
        bool owned_by_sync{false};
        uint8_t protocol_tag{0};
    };

    MockRouteBackend();

    void set_default_underlay_v4(std::string interface_name,
                                 std::optional<ip_stack::IpAddr> gateway);
    void set_default_underlay_v6(std::string interface_name,
                                 std::optional<ip_stack::IpAddr> gateway);
    void set_custom_underlay_for(const ip_stack::IpAddr& endpoint, UnderlayPath path);
    void set_fail_underlay_for(const ip_stack::IpAddr& endpoint, bool fail = true);
    void set_fail_add_for_prefix(const ip_stack::IpCidr& prefix, bool fail = true);
    void set_fail_delete_for_prefix(const ip_stack::IpCidr& prefix, bool fail = true);

    /// Seeds a pre-existing unrelated route (default `RTPROT_BGP = 186`) that `KernelRouteSync`
    /// must never overwrite, sweep, or delete.
    void seed_unrelated_route(const OwnedRouteKey& key, uint8_t protocol_tag = 186);

    std::optional<UnderlayPath> resolve_underlay_path(
        const ip_stack::IpAddr& endpoint,
        const std::string& tun_interface,
        std::string& error) override;
    bool add_route(const OwnedRouteKey& route, RouteKind kind, std::string& error) override;
    bool delete_route(const OwnedRouteKey& route, std::string& error) override;

    bool has_route(const OwnedRouteKey& key) const;
    bool has_prefix(const ip_stack::IpCidr& prefix) const;
    std::vector<InstalledEntry> all_routes() const;
    std::vector<RecordedOp> recorded_ops() const;
    void clear_recorded_ops();

private:
    mutable std::mutex mutex_;
    std::optional<UnderlayPath> default_v4_;
    std::optional<UnderlayPath> default_v6_;
    std::map<ip_stack::IpAddr, UnderlayPath> custom_underlay_;
    std::set<ip_stack::IpAddr> fail_underlay_;
    std::set<ip_stack::IpCidr, IpCidrLess> fail_add_prefixes_;
    std::set<ip_stack::IpCidr, IpCidrLess> fail_delete_prefixes_;
    std::vector<InstalledEntry> table_;
    std::vector<RecordedOp> ops_;
};

/// Creates the native OS `RouteBackend` (`NetlinkRouteBackend` on Linux, `PfRouteBackend` on macOS).
std::shared_ptr<RouteBackend> create_os_route_backend(std::string& error);

/// Desired route candidate fed from `Loc-RIB` into `KernelRouteSync`.
struct DesiredOverlayRoute {
    ip_stack::IpCidr prefix{};
    bool resolves_to_peer{false};
    std::optional<ip_stack::IpAddr> gateway;
    std::string egress_interface;
};

/// Publish peer-resolved prefixes only after reserving more-specific underlay
/// routes for all covered endpoints. Host gateways and underlay routes stay
/// outside the TUN. Ownership includes table, prefix, interface, gateway and
/// priority, so cleanup never sweeps other applications' BGP routes.
class KernelRouteSync {
public:
    KernelRouteSync(std::shared_ptr<RouteBackend> backend,
                    std::string tun_interface,
                    uint32_t table = 254,
                    uint32_t overlay_priority = 100,
                    uint32_t underlay_priority = 10);
    ~KernelRouteSync() { stop(); }

    KernelRouteSync(const KernelRouteSync&) = delete;
    KernelRouteSync& operator=(const KernelRouteSync&) = delete;

    /// Configures optional Linux `RTA_METRICS` (`RTAX_INITCWND` / `RTAX_INITRWND`)
    /// applied when installing overlay TUN routes.
    void set_overlay_route_metrics(uint32_t initcwnd, uint32_t initrwnd);

    /// Replaces the set of protected underlay endpoints (direct dial targets, landing servers,
    /// bootstrap DNS servers, external BGP peers) and immediately re-reconciles active routes.
    bool set_protected_endpoints(const std::vector<ip_stack::IpAddr>& endpoints);

    /// Reconciles `desired_routes` against the owned route table. Returns true if every
    /// eligible overlay route succeeded with zero conflicts/failures.
    bool reconcile(const std::vector<DesiredOverlayRoute>& desired_routes);

    /// Convenience overload accepting already-filtered peer-resolved overlay prefixes.
    bool reconcile_peer_prefixes(const std::vector<ip_stack::IpCidr>& peer_prefixes);

    /// Stop accepting updates and withdraw owned routes before underlay reservations.
    /// While the TUN is live, call stop() again to retry outstanding removals.
    void stop();

    /// Make up to two attempts per outstanding route before releasing the TUN.
    /// Preserve unresolved keys and last_failures() for inspection. No later
    /// stop or destructor may act on a reused interface name.
    void stop_before_tun_close();

    std::set<OwnedRouteKey> owned_overlay_routes() const;
    std::set<OwnedRouteKey> owned_underlay_routes() const;
    std::vector<RouteSyncFailure> last_failures() const;

private:
    enum class State { Running, Stopped, Finalized };
    void stop_impl(State target);
    bool remove_owned_locked(const OwnedRouteKey& route);
    bool withdraw_overlay_locked(const std::set<OwnedRouteKey>& keep);
    void release_underlay_locked(const std::set<ip_stack::IpAddr>& keep);
    bool reconcile_locked(const std::vector<DesiredOverlayRoute>& desired_routes);
    bool ensure_underlay_reserved_locked(const ip_stack::IpAddr& ep, std::string& reason);

    std::shared_ptr<RouteBackend> backend_;
    const std::string tun_interface_;
    const uint32_t table_;
    const uint32_t overlay_priority_;
    const uint32_t underlay_priority_;
    uint32_t overlay_initcwnd_{0};
    uint32_t overlay_initrwnd_{0};

    mutable std::mutex mutex_;
    State state_{State::Running};
    std::vector<ip_stack::IpAddr> protected_endpoints_;
    std::vector<DesiredOverlayRoute> last_desired_;
    std::map<ip_stack::IpAddr, UnderlayPath> cached_underlay_paths_;
    std::map<ip_stack::IpAddr, OwnedRouteKey> owned_underlay_by_ep_;
    std::set<OwnedRouteKey> owned_overlay_;
    std::vector<RouteSyncFailure> failures_;
};

}  // namespace kerlico::bgp
