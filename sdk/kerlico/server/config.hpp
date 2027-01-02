#pragma once

/// Server JSON configuration: DNS, nodes, landings, policies, peer links, and
/// MP-BGP routing. See docs/architecture.md §3 for the multi-landing model and
/// §4.0 for node granularity.

#include "api.hpp"
#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/core/domain.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/module/module.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "kerlico/outbound/p2p_assist.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace kerlico {

struct NodeConfig {
    std::string tag;
    std::string protocol;
    std::string listen;      // IPv4 or IPv6 wildcard or loopback address
    uint16_t port{};
    std::string outbound;    // textual OutboundChoice or "landing:<name>"
    OutboundChoice outbound_choice{OutboundChoice::Default};
    std::optional<std::string> landing_policy;
    std::optional<std::vector<std::string>> landing_access;
    bool sniff{false};
    std::optional<DnsConfig> dns;  // optional per-node DNS override; defaults to server DNS
    std::vector<Rule> rules;
    // Settings and accounts are protocol-specific; kept as JSON text.
    std::string settings_json;
    std::string accounts_json;  // array of {email, ...protocol fields}
};

struct LandingEndpointConfig {
    std::string name;
    std::string protocol;
    std::string address;
    uint16_t port{};
    std::string settings_json;
};

struct LandingPolicyConfig {
    std::string name;
    std::vector<std::string> targets;
};

struct LinkConfig {
    std::string name;
    std::string protocol;
    LinkMode mode{LinkMode::Dial};
    uint16_t port{};
    uint16_t listen_port{};
    std::string address;
    std::string listen;
    std::optional<std::string> via;
    uint8_t streams{0};
    bool streams_explicit{false};
    uint16_t mtu{1360};
    uint32_t probe_interval_ms{0};
    uint32_t probe_timeout_ms{0};
    uint32_t fast_failover_ms{0};
    bool fast_failover_explicit{false};
    std::optional<LinkP2pConfig> p2p;
    std::optional<LinkReliabilityConfig> reliability;
    std::vector<std::string> allow_from;
    std::string settings_json{"{}"};
};

struct BgpPrefixRuleConfig {
    std::string cidr;
    uint8_t max_length{0};
};

struct BgpTunServerConfig {
    bool enabled{false};
    std::string name;
    std::vector<std::string> addresses;
    uint16_t mtu{1360};
    uint32_t initcwnd{0};
    uint32_t initrwnd{0};
};

struct BgpNeighborServerConfig {
    std::string link;
    uint32_t remote_asn{};
    std::vector<BgpPrefixRuleConfig> allow_in_prefixes;
    std::vector<BgpPrefixRuleConfig> allow_out_prefixes;
    uint16_t keepalive_sec{0};  // 0 when omitted (filled from LinkDefaults)
    uint16_t hold_time_sec{0};  // 0 when omitted (filled from LinkDefaults)
    uint32_t max_prefixes{2000};
    uint32_t local_pref{100};
    bool local_pref_explicit{false};
    std::optional<std::string> local_role;
    bool strict_role{false};
    bool route_reflector_client{false};
    bgp::BgpAddPathMode add_path{bgp::BgpAddPathMode::None};
    uint32_t add_path_max{4};
    std::optional<std::vector<bgp::RouteMapRule>> import_policy;
    std::optional<std::vector<bgp::RouteMapRule>> export_policy;
    bool aigp{false};
    bool telemetry_routing{false};
    bool strict_rpf{false};
    uint32_t link_cost_us{1000};
    std::optional<std::string> next_hop_v4;
    std::optional<std::string> next_hop_v6;
};

struct BgpExternalNeighborServerConfig {
    std::string address;
    uint16_t port{179};
    bool passive{false};
    uint32_t remote_asn{};
    std::vector<BgpPrefixRuleConfig> allow_in_prefixes;
    std::vector<BgpPrefixRuleConfig> allow_out_prefixes;
    uint16_t keepalive_sec{60};
    uint16_t hold_time_sec{180};
    uint32_t max_prefixes{2000};
    uint32_t local_pref{100};
    bool local_pref_explicit{false};
    std::optional<std::string> local_role;
    bool strict_role{false};
    bool route_reflector_client{false};
    bgp::BgpAddPathMode add_path{bgp::BgpAddPathMode::None};
    uint32_t add_path_max{4};
    std::optional<std::vector<bgp::RouteMapRule>> import_policy;
    std::optional<std::vector<bgp::RouteMapRule>> export_policy;
    bool aigp{false};
    bool telemetry_routing{false};
    bool strict_rpf{false};
    uint32_t link_cost_us{1000};
    std::optional<std::string> next_hop_v4;
    std::optional<std::string> next_hop_v6;
};

struct BgpServerConfig {
    uint32_t asn{};
    std::string router_id;
    uint32_t max_paths{1};
    BgpTunServerConfig tun;
    bgp::TransitTcpPepConfig transit_tcp_pep;
    std::vector<std::string> networks;
    std::map<std::string, std::vector<bgp::RouteMapRule>> route_maps;
    std::vector<BgpNeighborServerConfig> neighbors;
    std::optional<std::string> listen;
    uint16_t listen_port{179};
    std::vector<BgpExternalNeighborServerConfig> external_neighbors;
};

enum class ForwardTransport : uint8_t {
    Tcp = 1,
    Udp = 2,
    Both = 3,
};

enum class ForwardTargetPortMode : uint8_t {
    Same = 0,    // targetPort == 0: local port P -> target:P
    Offset = 1,  // targetPort > 0: P_start + k -> targetPort + k
    Fixed = 2,   // targetPort > 0: every P -> targetPort
};

struct PortRange {
    uint16_t start{0};
    uint16_t end{0};
};

struct ForwardConfig {
    std::string tag;
    std::string listen{"0.0.0.0"};
    std::vector<PortRange> port_ranges;
    ForwardTransport transport{ForwardTransport::Both};
    std::string target;
    uint16_t target_port{0};
    ForwardTargetPortMode target_port_mode{ForwardTargetPortMode::Same};

    uint16_t map_target_port(uint16_t local_port) const noexcept {
        if (target_port == 0 || target_port_mode == ForwardTargetPortMode::Same) {
            return local_port;
        }
        if (target_port_mode == ForwardTargetPortMode::Fixed || port_ranges.empty()) {
            return target_port;
        }
        return static_cast<uint16_t>(
            target_port + (local_port - port_ranges.front().start));
    }
};

struct ServerConfig {
    std::optional<std::string> process_name;
    DnsConfig dns;  // standalone DNS config; default-initialized so nodes always invoke DNS
    std::optional<ApiConfig> api;
    std::vector<NodeConfig> nodes;
    std::vector<ForwardConfig> forwards;
    std::vector<LandingEndpointConfig> landing_endpoints;
    std::vector<LandingPolicyConfig> landing_policies;
    std::optional<std::string> default_landing_policy;
    std::optional<P2pAssistConfig> p2p_assist;
    std::vector<LinkConfig> links;
    std::optional<BgpServerConfig> bgp;

    // Parses and validates. Returns nullopt with `error` filled on failure:
    // unknown names, duplicate names, empty policy targets, invalid link/BGP
    // definitions, and nodes whose landing references are not in their
    // landing_access are all rejected at startup (never silently falling back).
    static std::optional<ServerConfig> parse(const std::string& text,
                                              std::string& error);
};

}  // namespace kerlico
