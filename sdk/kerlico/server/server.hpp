#pragma once

/// Server owns the configured listeners, protocol nodes, peer links, optional
/// MP-BGP router and management API. It borrows the module registry.

#include "api.hpp"
#include "config.hpp"
#include "port_forward.hpp"
#include "kerlico/bgp/bgp.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/module/module.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "kerlico/outbound/p2p_assist.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace kerlico {

/// Set the current thread name on Linux or macOS. With a writable argv[0],
/// also replace it in place, truncated to the existing length. Empty names do nothing.
void apply_process_name(std::string_view name, int argc = 0, char** argv = nullptr) noexcept;

class Server {
public:
    /// Uses every protocol module linked into this binary.
    Server();
    /// The supplied registry must outlive the server.
    explicit Server(const ModuleRegistry& modules);
    ~Server();

    /// Optional overrides (such as `MemoryTunDevice` and `MockRouteBackend`) for
    /// unprivileged multi-router integration testing. Must be set before `start()`.
    void set_overlay_options(bgp::OverlayRouter::Options options);

    // Callbacks can borrow a running node. They execute outside user_ops_mutex_.
    void register_user_ops(
        const std::string& node_tag,
        std::function<bool(const std::string& email, const Settings& settings)> add_fn,
        std::function<bool(const std::string& email)> remove_fn);

    bool add_user(const std::string& node_tag, const std::string& email, const Settings& settings);
    bool remove_user(const std::string& node_tag, const std::string& email);

    // Install DNS and landing dialers before start() when configuring a server
    // without run(). Check error before starting listeners.
    void install_landings(const ServerConfig& config, std::string& error);

    // Validate peer links and routing, then start the configured services.
    // A reported startup failure after validation calls stop() to unwind services.
    bool start(const ServerConfig& config, std::string& error);

    // Drain management callbacks before releasing nodes. Stop the overlay while
    // links are available, and retain the router until link workers have stopped.
    void stop();

    // Checks shared configuration, link validators, BGP rules, and compiled roles
    // without invoking runtime factories.
    static std::optional<ServerConfig> check_config(const std::string& text,
                                                     const ModuleRegistry& modules,
                                                     std::string& error);

    // Check the configuration, apply the optional process name, install landings
    // and start configured services. On failure, return false with an error.
    bool run(const std::string& config_text, std::string& error);

    // Record the configuration file path used by SIGHUP and empty Config/Reload.
    void set_config_path(std::string path);

    // Hot-reload configuration in place without interrupting untouched listeners,
    // active user connections, PeerLinks, Established BGP sessions, or forwards.
    ReloadOutcome reload(const std::string& config_text);
    ReloadOutcome reload_from_file(const std::string& path = "");

    // Return a credential-free JSON snapshot of runtime status (optional section
    // filter: "", "nodes", "links", "bgp", "forwards", "stats").
    std::string status_json(const std::string& section = "") const;

    uint64_t reload_generation() const noexcept {
        return reload_generation_.load(std::memory_order_acquire);
    }

    // Prune expired outbound state and refresh protected underlay addresses
    // when the overlay depends on resolved hostnames.
    void maintenance_tick();

    Stats& stats() { return stats_; }
    Outbound& outbound() { return outbound_; }
    std::shared_ptr<DnsResolver> dns() const { return outbound_.dns(); }
    bgp::OverlayRouter* overlay_router() noexcept { return overlay_router_.get(); }
    const bgp::OverlayRouter* overlay_router() const noexcept { return overlay_router_.get(); }
    std::shared_ptr<PeerLink> peer_link(const std::string& name) const;
    P2pAssistServer* p2p_assist_server() noexcept { return p2p_assist_server_.get(); }
    const P2pAssistServer* p2p_assist_server() const noexcept { return p2p_assist_server_.get(); }
    uint16_t p2p_assist_bound_port() const noexcept {
        return p2p_assist_server_ ? p2p_assist_server_->bound_port() : 0;
    }
    std::shared_ptr<P2pPunchCoordinator> p2p_coordinator(const std::string& link_name) const;
    uint16_t api_bound_port() const { return api_server_ ? api_server_->bound_port() : 0; }

private:
    bool has_active_services() const noexcept;
    std::vector<ip_stack::IpAddr> resolve_protected_underlay_endpoints(
        const std::vector<ip_stack::IpAddr>& base,
        const std::vector<std::string>& hosts,
        const std::vector<std::shared_ptr<P2pPunchCoordinator>>& coords) const;
    std::vector<ip_stack::IpAddr> collect_protected_underlay_endpoints() const;

    struct NodeUserOps {
        std::function<bool(const std::string& email, const Settings& settings)> add;
        std::function<bool(const std::string& email)> remove;
    };

    struct ActiveNode {
        NodeConfig config;
        std::unique_ptr<InboundNode> node;
    };

    struct ActiveForward {
        ForwardConfig config;
        std::unique_ptr<PortForwardManager> manager;
    };

    Outbound outbound_;
    Stats stats_;
    std::vector<std::unique_ptr<DnsListener>> dns_listeners_;
    std::unique_ptr<GrpcApiServer> api_server_;
    const ModuleRegistry& modules_;
    bgp::OverlayRouter::Options overlay_options_{};
    mutable std::mutex reload_mutex_;
    std::optional<ServerConfig> active_config_;
    std::string config_path_;
    std::atomic<uint64_t> reload_generation_{0};
    mutable std::mutex overlay_state_mutex_;
    bool overlay_active_{false};
    std::vector<std::string> underlay_endpoint_hosts_;
    std::mutex user_ops_mutex_;
    std::map<std::string, NodeUserOps> user_ops_;
    std::map<std::string, ActiveNode> nodes_;
    std::unique_ptr<P2pAssistServer> p2p_assist_server_;
    std::map<std::string, std::shared_ptr<P2pPunchCoordinator>> p2p_coordinators_;
    std::map<std::string, LinkConfig> link_configs_;
    std::map<std::string, std::shared_ptr<PeerLink>> links_;
    std::unique_ptr<bgp::OverlayRouter> overlay_router_;
    std::map<std::string, ActiveForward> port_forwards_;
};

}  // namespace kerlico
