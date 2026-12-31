#include "kerlico/bgp/bgp.hpp"

#include <algorithm>
#include <limits>
#include <set>

namespace kerlico::bgp {

namespace {

// Common JSON helper for LinkNeighborConfig & ExternalNeighborConfig policy keys.
template <typename NeighborCfg>
bool parse_common_neighbor_policy_json(
    const nlohmann::json& j,
    const std::map<std::string, std::vector<RouteMapRule>>& route_maps,
    NeighborCfg& out,
    std::string& error) {
    if (!j.contains("remoteAsn") || !j["remoteAsn"].is_number_unsigned()) {
        error = "neighbor requires unsigned 'remoteAsn'";
        return false;
    }
    const uint64_t rasn = j["remoteAsn"].get<uint64_t>();
    if (rasn == 0 || rasn > 0xFFFFFFFFULL) {
        error = "neighbor 'remoteAsn' must be in 1..4294967295";
        return false;
    }
    out.remote_asn = static_cast<uint32_t>(rasn);

    const bool has_ka = j.contains("keepaliveSec");
    const bool has_ht = j.contains("holdTimeSec");
    if (has_ka || has_ht) {
        out.timers_explicit = true;
        if (has_ka) {
            if (!j["keepaliveSec"].is_number_unsigned() ||
                j["keepaliveSec"].get<uint64_t>() > 65535) {
                error = "invalid neighbor 'keepaliveSec'";
                return false;
            }
            out.keepalive_sec = static_cast<uint16_t>(j["keepaliveSec"].get<uint64_t>());
        }
        if (has_ht) {
            if (!j["holdTimeSec"].is_number_unsigned() ||
                j["holdTimeSec"].get<uint64_t>() > 65535) {
                error = "invalid neighbor 'holdTimeSec'";
                return false;
            }
            out.hold_time_sec = static_cast<uint16_t>(j["holdTimeSec"].get<uint64_t>());
        }
    }

    if (!j.contains("allowInPrefixes") || !j["allowInPrefixes"].is_array()) {
        error = "neighbor requires array 'allowInPrefixes'";
        return false;
    }
    for (const auto& item : j["allowInPrefixes"]) {
        auto rule = PrefixRule::parse(item, &error);
        if (!rule.has_value()) return false;
        out.allow_in_prefixes.push_back(*rule);
    }

    if (!j.contains("allowOutPrefixes") || !j["allowOutPrefixes"].is_array()) {
        error = "neighbor requires array 'allowOutPrefixes'";
        return false;
    }
    for (const auto& item : j["allowOutPrefixes"]) {
        auto rule = PrefixRule::parse(item, &error);
        if (!rule.has_value()) return false;
        out.allow_out_prefixes.push_back(*rule);
    }

    if (j.contains("maxPrefixes")) {
        if (!j["maxPrefixes"].is_number_unsigned()) {
            error = "invalid 'maxPrefixes'";
            return false;
        }
        const uint64_t mp = j["maxPrefixes"].get<uint64_t>();
        if (mp > 0xFFFFFFFFULL) {
            error = "'maxPrefixes' exceeds uint32 range";
            return false;
        }
        out.max_prefixes = static_cast<uint32_t>(mp);
    }
    if (j.contains("localPref")) {
        if (!j["localPref"].is_number_unsigned()) {
            error = "invalid 'localPref'";
            return false;
        }
        const uint64_t lp = j["localPref"].get<uint64_t>();
        if (lp > 0xFFFFFFFFULL) {
            error = "'localPref' exceeds uint32 range";
            return false;
        }
        out.local_pref = static_cast<uint32_t>(lp);
        out.local_pref_explicit = true;
    }
    if (j.contains("localRole")) {
        if (!j["localRole"].is_string()) {
            error = "'localRole' must be a string";
            return false;
        }
        auto role = parse_bgp_role(j["localRole"].get<std::string>());
        if (!role.has_value()) {
            error = "invalid 'localRole' (expected provider, rs, rs-client, customer, or peer)";
            return false;
        }
        out.local_role = *role;
        if (!out.local_pref_explicit) {
            out.local_pref = default_local_pref_for_role(*role);
        }
    }
    if (j.contains("strictRole")) {
        if (!j["strictRole"].is_boolean()) {
            error = "invalid 'strictRole'";
            return false;
        }
        out.strict_role = j["strictRole"].get<bool>();
    }
    if (j.contains("routeReflectorClient")) {
        if (!j["routeReflectorClient"].is_boolean()) {
            error = "invalid 'routeReflectorClient'";
            return false;
        }
        out.route_reflector_client = j["routeReflectorClient"].get<bool>();
    }
    if (j.contains("addPath")) {
        if (!j["addPath"].is_string()) {
            error = "'addPath' must be a string";
            return false;
        }
        auto ap = parse_bgp_add_path_mode(j["addPath"].get<std::string>());
        if (!ap.has_value()) {
            error = "invalid 'addPath' (expected none, receive, send, or both)";
            return false;
        }
        out.add_path = *ap;
    }
    if (j.contains("addPathMax")) {
        if (!j["addPathMax"].is_number_unsigned()) {
            error = "invalid 'addPathMax'";
            return false;
        }
        const uint64_t apm = j["addPathMax"].get<uint64_t>();
        if (apm < 1 || apm > 64) {
            error = "'addPathMax' must be in 1..64";
            return false;
        }
        out.add_path_max = static_cast<uint32_t>(apm);
    }
    if (j.contains("importPolicy")) {
        if (!resolve_neighbor_policy_json(j["importPolicy"], route_maps,
                                          out.import_policy, error)) {
            return false;
        }
    }
    if (j.contains("exportPolicy")) {
        if (!resolve_neighbor_policy_json(j["exportPolicy"], route_maps,
                                          out.export_policy, error)) {
            return false;
        }
    }
    if (j.contains("aigp")) {
        if (!j["aigp"].is_boolean()) {
            error = "invalid 'aigp'";
            return false;
        }
        out.aigp = j["aigp"].get<bool>();
    }
    if (j.contains("telemetryRouting")) {
        if (!j["telemetryRouting"].is_boolean()) {
            error = "invalid 'telemetryRouting'";
            return false;
        }
        out.telemetry_routing = j["telemetryRouting"].get<bool>();
    }
    if (j.contains("strictRpf")) {
        if (!j["strictRpf"].is_boolean()) {
            error = "invalid 'strictRpf'";
            return false;
        }
        out.strict_rpf = j["strictRpf"].get<bool>();
    }
    if (j.contains("linkCostUs")) {
        if (!j["linkCostUs"].is_number_unsigned()) {
            error = "invalid 'linkCostUs'";
            return false;
        }
        out.link_cost_us = j["linkCostUs"].get<uint64_t>();
    }
    if (j.contains("nextHopV4")) {
        if (!j["nextHopV4"].is_string()) {
            error = "'nextHopV4' must be a string";
            return false;
        }
        auto ip = ip_stack::IpAddr::parse(j["nextHopV4"].get<std::string>());
        if (!ip.has_value() || !ip->is_v4()) {
            error = "invalid IPv4 address in 'nextHopV4'";
            return false;
        }
        out.next_hop_v4 = *ip;
    }
    if (j.contains("nextHopV6")) {
        if (!j["nextHopV6"].is_string()) {
            error = "'nextHopV6' must be a string";
            return false;
        }
        auto ip = ip_stack::IpAddr::parse(j["nextHopV6"].get<std::string>());
        if (!ip.has_value() || !ip->is_v6()) {
            error = "invalid IPv6 address in 'nextHopV6'";
            return false;
        }
        out.next_hop_v6 = *ip;
    }
    return true;
}

}  // namespace

std::optional<RouterConfig> RouterConfig::from_json(const nlohmann::json& j, std::string& error) {
    if (!j.is_object()) {
        error = "'bgp' configuration must be a JSON object";
        return std::nullopt;
    }
    static const std::set<std::string> kAllowedTopKeys = {
        "asn", "routerId", "maxPaths", "tun", "networks", "routeMaps",
        "listen", "listenPort", "neighbors", "externalNeighbors",
    };
    for (auto it = j.begin(); it != j.end(); ++it) {
        if (kAllowedTopKeys.count(it.key()) == 0) {
            error = "unknown key in 'bgp': " + it.key();
            return std::nullopt;
        }
    }

    RouterConfig cfg;
    if (!j.contains("asn") || !j["asn"].is_number_unsigned()) {
        error = "'bgp.asn' is required and must be an unsigned integer";
        return std::nullopt;
    }
    const uint64_t asn64 = j["asn"].get<uint64_t>();
    if (asn64 == 0 || asn64 > 0xFFFFFFFFULL) {
        error = "'bgp.asn' out of range";
        return std::nullopt;
    }
    cfg.asn = static_cast<uint32_t>(asn64);

    if (!j.contains("routerId") || !j["routerId"].is_string()) {
        error = "'bgp.routerId' is required and must be an IPv4 string";
        return std::nullopt;
    }
    auto rid = ip_stack::IpAddr::parse(j["routerId"].get<std::string>());
    if (!rid.has_value() || !rid->is_v4()) {
        error = "'bgp.routerId' must be a valid IPv4 address";
        return std::nullopt;
    }
    cfg.router_id = *rid;

    if (j.contains("maxPaths")) {
        if (!j["maxPaths"].is_number_unsigned()) {
            error = "'bgp.maxPaths' must be an unsigned integer";
            return std::nullopt;
        }
        const uint64_t mp = j["maxPaths"].get<uint64_t>();
        if (mp < 1 || mp > 64) {
            error = "'bgp.maxPaths' must be in 1..64";
            return std::nullopt;
        }
        cfg.max_paths = static_cast<uint32_t>(mp);
    }

    if (j.contains("routeMaps")) {
        if (!j["routeMaps"].is_object()) {
            error = "'bgp.routeMaps' must be a JSON object";
            return std::nullopt;
        }
        for (auto it = j["routeMaps"].begin(); it != j["routeMaps"].end(); ++it) {
            if (it.key().empty()) {
                error = "'bgp.routeMaps' name must not be empty";
                return std::nullopt;
            }
            std::vector<RouteMapRule> rules;
            if (!parse_route_map_rule_array(it.value(), rules, error)) {
                return std::nullopt;
            }
            cfg.route_maps[it.key()] = std::move(rules);
        }
    }

    if (j.contains("tun")) {
        const auto& jt = j["tun"];
        if (!jt.is_object()) {
            error = "'bgp.tun' must be a JSON object";
            return std::nullopt;
        }
        static const std::set<std::string> kAllowedTunKeys = {"enabled", "name", "addresses", "mtu"};
        for (auto it = jt.begin(); it != jt.end(); ++it) {
            if (kAllowedTunKeys.count(it.key()) == 0) {
                error = "unknown key in 'bgp.tun': " + it.key();
                return std::nullopt;
            }
        }
        if (jt.contains("enabled")) {
            if (!jt["enabled"].is_boolean()) {
                error = "'bgp.tun.enabled' must be a boolean";
                return std::nullopt;
            }
            cfg.tun.enabled = jt["enabled"].get<bool>();
        }
        if (jt.contains("name")) {
            if (!jt["name"].is_string()) {
                error = "'bgp.tun.name' must be a string";
                return std::nullopt;
            }
            cfg.tun.name = jt["name"].get<std::string>();
        }
        if (jt.contains("mtu")) {
            if (!jt["mtu"].is_number_unsigned()) {
                error = "'bgp.tun.mtu' must be an integer";
                return std::nullopt;
            }
            const uint64_t m = jt["mtu"].get<uint64_t>();
            if (m < 1280 || m > 9000) {
                error = "'bgp.tun.mtu' must be in 1280..9000";
                return std::nullopt;
            }
            cfg.tun.mtu = static_cast<uint16_t>(m);
        }
        if (jt.contains("addresses")) {
            if (!jt["addresses"].is_array()) {
                error = "'bgp.tun.addresses' must be an array";
                return std::nullopt;
            }
            for (const auto& item : jt["addresses"]) {
                if (!item.is_string()) {
                    error = "'bgp.tun.addresses' items must be CIDR strings";
                    return std::nullopt;
                }
                auto ic = parse_interface_cidr(item.get<std::string>(), &error);
                if (!ic.has_value()) return std::nullopt;
                cfg.tun.addresses.push_back(*ic);
            }
        }
    }

    if (j.contains("networks")) {
        if (!j["networks"].is_array()) {
            error = "'bgp.networks' must be an array";
            return std::nullopt;
        }
        for (const auto& item : j["networks"]) {
            if (!item.is_string()) {
                error = "'bgp.networks' items must be CIDR strings";
                return std::nullopt;
            }
            auto net = parse_strict_cidr(item.get<std::string>(), &error);
            if (!net.has_value()) return std::nullopt;
            cfg.networks.push_back(*net);
        }
    }

    if (j.contains("listen")) {
        if (!j["listen"].is_string() || j["listen"].get<std::string>().empty()) {
            error = "'bgp.listen' must be a non-empty IP literal string";
            return std::nullopt;
        }
        cfg.listen = j["listen"].get<std::string>();
    }
    if (j.contains("listenPort")) {
        if (!j["listenPort"].is_number_unsigned() ||
            j["listenPort"].get<uint64_t>() > 65535) {
            error = "invalid 'bgp.listenPort'";
            return std::nullopt;
        }
        cfg.listen_port = static_cast<uint16_t>(j["listenPort"].get<uint64_t>());
    }

    static const std::set<std::string> kCommonNeighborKeys = {
        "remoteAsn", "keepaliveSec", "holdTimeSec", "allowInPrefixes", "allowOutPrefixes",
        "maxPrefixes", "localPref", "localRole", "strictRole", "routeReflectorClient",
        "addPath", "addPathMax", "importPolicy", "exportPolicy",
        "aigp", "telemetryRouting", "strictRpf", "linkCostUs", "nextHopV4", "nextHopV6",
    };

    if (j.contains("neighbors")) {
        if (!j["neighbors"].is_array()) {
            error = "'bgp.neighbors' must be an array";
            return std::nullopt;
        }
        for (const auto& jn : j["neighbors"]) {
            if (!jn.is_object()) {
                error = "'bgp.neighbors' entry must be an object";
                return std::nullopt;
            }
            for (auto it = jn.begin(); it != jn.end(); ++it) {
                if (it.key() != "link" && kCommonNeighborKeys.count(it.key()) == 0) {
                    error = "unknown key in 'bgp.neighbors': " + it.key();
                    return std::nullopt;
                }
            }
            if (!jn.contains("link") || !jn["link"].is_string() ||
                jn["link"].get<std::string>().empty()) {
                error = "neighbor entry requires non-empty string 'link'";
                return std::nullopt;
            }
            LinkNeighborConfig lnc;
            lnc.link = jn["link"].get<std::string>();
            if (!parse_common_neighbor_policy_json(jn, cfg.route_maps, lnc, error)) {
                return std::nullopt;
            }
            cfg.neighbors.push_back(std::move(lnc));
        }
    }

    if (j.contains("externalNeighbors")) {
        if (!j["externalNeighbors"].is_array()) {
            error = "'bgp.externalNeighbors' must be an array";
            return std::nullopt;
        }
        for (const auto& je : j["externalNeighbors"]) {
            if (!je.is_object()) {
                error = "'bgp.externalNeighbors' entry must be an object";
                return std::nullopt;
            }
            for (auto it = je.begin(); it != je.end(); ++it) {
                if (it.key() != "address" && it.key() != "port" &&
                    it.key() != "passive" && kCommonNeighborKeys.count(it.key()) == 0) {
                    error = "unknown key in 'bgp.externalNeighbors': " + it.key();
                    return std::nullopt;
                }
            }
            if (!je.contains("address") || !je["address"].is_string()) {
                error = "external neighbor requires string 'address'";
                return std::nullopt;
            }
            ExternalNeighborConfig enc;
            enc.address = je["address"].get<std::string>();
            if (je.contains("port")) {
                if (!je["port"].is_number_unsigned() ||
                    je["port"].get<uint64_t>() == 0 ||
                    je["port"].get<uint64_t>() > 65535) {
                    error = "external neighbor 'port' must be in 1..65535";
                    return std::nullopt;
                }
                enc.port = static_cast<uint16_t>(je["port"].get<uint64_t>());
            }
            if (je.contains("passive")) {
                if (!je["passive"].is_boolean()) {
                    error = "external neighbor 'passive' must be a boolean";
                    return std::nullopt;
                }
                enc.passive = je["passive"].get<bool>();
            }
            if (!parse_common_neighbor_policy_json(je, cfg.route_maps, enc, error)) {
                return std::nullopt;
            }
            cfg.external_neighbors.push_back(std::move(enc));
        }
    }

    if (!validate_router_config(cfg, error)) return std::nullopt;
    return cfg;
}

bool validate_router_config(const RouterConfig& cfg, std::string& error) {
    if (cfg.asn == 0) {
        error = "BGP 'asn' must be nonzero";
        return false;
    }
    if (!cfg.router_id.is_v4() ||
        cfg.router_id.to_v4_host_u32() == 0 ||
        is_multicast_or_broadcast_addr(cfg.router_id)) {
        error = "BGP 'routerId' must be a valid nonzero unicast IPv4 identifier";
        return false;
    }
    if (cfg.max_paths < 1 || cfg.max_paths > 64) {
        error = "BGP 'maxPaths' must be in 1..64";
        return false;
    }
    if (cfg.tun.mtu < 1280 || cfg.tun.mtu > 9000) {
        error = "BGP 'tun.mtu' must be in 1280..9000";
        return false;
    }
    for (const auto& addr : cfg.tun.addresses) {
        if (!addr.network.valid() || is_unspecified_addr(addr.network) ||
            is_multicast_or_broadcast_addr(addr.network) ||
            is_loopback_addr(addr.network)) {
            error = "invalid TUN interface address";
            return false;
        }
    }
    for (const auto& net : cfg.networks) {
        if (!net.network.valid() || is_bogon_or_reserved_nlri(net)) {
            error = "BGP 'networks' contains invalid or reserved bogon CIDR";
            return false;
        }
    }
    if (cfg.listen.has_value()) {
        auto lip = ip_stack::IpAddr::parse(*cfg.listen);
        if (!lip.has_value()) {
            error = "BGP 'listen' must be a literal IPv4 or IPv6 address";
            return false;
        }
    }

    auto check_neighbor_common = [&](const auto& n, const std::string& label) -> bool {
        if (n.remote_asn == 0) {
            error = label + ": 'remoteAsn' must be nonzero";
            return false;
        }
        if (n.hold_time_sec != 0 && n.hold_time_sec < 3) {
            error = label + ": 'holdTimeSec' must be 0 or >= 3";
            return false;
        }
        if (n.hold_time_sec > 0 && (n.keepalive_sec == 0 || n.keepalive_sec >= n.hold_time_sec)) {
            error = label + ": 'keepaliveSec' must be > 0 and < 'holdTimeSec'";
            return false;
        }
        if (n.telemetry_routing && !n.aigp) {
            error = label + ": 'telemetryRouting' requires 'aigp' to be enabled";
            return false;
        }
        if (n.route_reflector_client && n.remote_asn != cfg.asn) {
            error = label + ": 'routeReflectorClient' requires an iBGP neighbor (same ASN)";
            return false;
        }
        if (n.local_role.has_value()) {
            if (!bgp_role_from_wire(static_cast<uint8_t>(*n.local_role)).has_value()) {
                error = label + ": invalid 'localRole'";
                return false;
            }
            if (n.remote_asn == cfg.asn) {
                error = label + ": 'localRole' requires an eBGP neighbor (remoteAsn != asn)";
                return false;
            }
        }
        if (n.strict_role && !n.local_role.has_value()) {
            error = label + ": 'strictRole' requires 'localRole'";
            return false;
        }
        if (static_cast<uint8_t>(n.add_path) > 3) {
            error = label + ": invalid 'addPath' mode";
            return false;
        }
        if (n.add_path_max < 1 || n.add_path_max > 64) {
            error = label + ": 'addPathMax' must be in 1..64";
            return false;
        }
        if (n.next_hop_v4.has_value() &&
            (!n.next_hop_v4->is_v4() || is_invalid_bgp_next_hop_addr(*n.next_hop_v4))) {
            error = label + ": invalid 'nextHopV4'";
            return false;
        }
        if (n.next_hop_v6.has_value() &&
            (!n.next_hop_v6->is_v6() || is_invalid_bgp_next_hop_addr(*n.next_hop_v6))) {
            error = label + ": invalid 'nextHopV6'";
            return false;
        }
        return true;
    };

    std::set<std::string> seen_links;
    for (const auto& n : cfg.neighbors) {
        if (n.link.empty()) {
            error = "link neighbor requires non-empty 'link' name";
            return false;
        }
        if (!seen_links.insert(n.link).second) {
            error = "duplicate BGP neighbor for link '" + n.link + "'";
            return false;
        }
        if (!check_neighbor_common(n, "link neighbor '" + n.link + "'")) return false;
    }

    std::set<ip_stack::IpAddr> seen_ext_ips;
    for (const auto& ext : cfg.external_neighbors) {
        auto ip = ip_stack::IpAddr::parse(ext.address);
        if (!ip.has_value() || is_unspecified_addr(*ip) || is_multicast_or_broadcast_addr(*ip)) {
            error = "external neighbor requires literal unicast IP address: " + ext.address;
            return false;
        }
        if (ext.port == 0) {
            error = "external neighbor 'port' must be nonzero";
            return false;
        }
        if (!seen_ext_ips.insert(*ip).second) {
            error = "duplicate external BGP neighbor address: " + ext.address;
            return false;
        }
        if (ext.passive && !cfg.listen.has_value()) {
            error = "passive external BGP neighbor requires 'bgp.listen' address";
            return false;
        }
        if (!check_neighbor_common(ext, "external neighbor '" + ext.address + "'")) return false;
    }
    return true;
}

}  // namespace kerlico::bgp
