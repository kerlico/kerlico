#include "kerlico/server/config/parser.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <utility>

namespace kerlico::config_detail {

namespace {

bool parse_cidr(const std::string& text, bool allow_zero_prefix, uint8_t& prefix_len_out,
                uint8_t& family_bits_out) {
    auto slash = text.find('/');
    if (slash == std::string::npos || slash == 0 || slash + 1 >= text.size()) {
        return false;
    }
    if (text.find('/', slash + 1) != std::string::npos) {
        return false;
    }

    std::string ip_part = text.substr(0, slash);
    std::string_view len_part(text.data() + slash + 1, text.size() - slash - 1);
    if (len_part.size() > 3) return false;
    if (len_part.size() > 1 && len_part.front() == '0') return false;

    uint32_t plen = 0;
    for (char c : len_part) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        plen = plen * 10u + static_cast<uint32_t>(c - '0');
    }

    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, ip_part.c_str(), &a4) == 1) {
        family_bits_out = 32;
    } else if (::inet_pton(AF_INET6, ip_part.c_str(), &a6) == 1) {
        static constexpr uint8_t kV4MappedPrefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (std::memcmp(a6.s6_addr, kV4MappedPrefix, 12) == 0) return false;
        family_bits_out = 128;
    } else {
        return false;
    }

    if (!allow_zero_prefix && plen == 0) return false;
    if (plen > family_bits_out) return false;
    prefix_len_out = static_cast<uint8_t>(plen);
    return true;
}

bool is_nonzero_ipv4_literal(const std::string& ip) {
    auto p = parse_normalized_ip_literal(ip, /*allow_brackets=*/false);
    return p.has_value() && !p->was_v4_mapped && p->family == 4 &&
           p->is_valid_peer_ip(/*allow_loopback=*/true);
}

bool is_nonzero_ipv6_literal(const std::string& ip) {
    auto p = parse_normalized_ip_literal(ip, /*allow_brackets=*/false);
    return p.has_value() && !p->was_v4_mapped && p->family == 6 &&
           p->is_valid_peer_ip(/*allow_loopback=*/true);
}

bool parse_bgp_prefix_list(const json& arr, std::vector<BgpPrefixRuleConfig>& out,
                           const std::string& ctx, std::string& error) {
    if (!arr.is_array()) {
        error = ctx + " must be an array";
        return false;
    }
    out.clear();
    out.reserve(arr.size());
    for (const auto& entry : arr) {
        if (entry.is_string()) {
            const std::string cidr = entry.get<std::string>();
            uint8_t plen = 0;
            uint8_t fbits = 0;
            if (!parse_cidr(cidr, /*allow_zero_prefix=*/true, plen, fbits)) {
                error = "bad prefix " + cidr + " in " + ctx;
                return false;
            }
            out.push_back(BgpPrefixRuleConfig{cidr, plen});
        } else if (entry.is_object()) {
            if (!entry.contains("prefix") || !entry["prefix"].is_string() ||
                !entry.contains("maxLength")) {
                error = "bad prefix rule object in " + ctx;
                return false;
            }
            const std::string cidr = entry["prefix"].get<std::string>();
            uint8_t plen = 0;
            uint8_t fbits = 0;
            if (!parse_cidr(cidr, /*allow_zero_prefix=*/true, plen, fbits)) {
                error = "bad prefix " + cidr + " in " + ctx;
                return false;
            }
            uint64_t max_len = 0;
            if (!read_u64_strict(entry["maxLength"], max_len) || max_len < plen ||
                max_len > fbits) {
                error = "bad maxLength on prefix " + cidr + " in " + ctx;
                return false;
            }
            out.push_back(BgpPrefixRuleConfig{cidr, static_cast<uint8_t>(max_len)});
        } else {
            error = "bad prefix entry in " + ctx;
            return false;
        }
    }
    return true;
}

struct CommonNeighborFields {
    uint32_t remote_asn{};
    std::vector<BgpPrefixRuleConfig> allow_in_prefixes;
    std::vector<BgpPrefixRuleConfig> allow_out_prefixes;
    uint16_t keepalive_sec{0};
    uint16_t hold_time_sec{0};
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

bool parse_common_bgp_neighbor(
    const json& obj, uint32_t local_asn,
    const std::map<std::string, std::vector<bgp::RouteMapRule>>& named_maps,
    uint16_t default_keepalive, uint16_t default_hold,
    const std::string& label, CommonNeighborFields& out,
    std::string& error) {
    if (!obj.contains("remoteAsn")) {
        error = label + " missing remoteAsn";
        return false;
    }
    uint64_t rasn = 0;
    if (!read_u64_strict(obj["remoteAsn"], rasn) || rasn == 0 ||
        rasn > std::numeric_limits<uint32_t>::max()) {
        error = label + " has bad remoteAsn";
        return false;
    }
    out.remote_asn = static_cast<uint32_t>(rasn);

    if (!obj.contains("allowInPrefixes") ||
        !parse_bgp_prefix_list(obj["allowInPrefixes"], out.allow_in_prefixes,
                               label + " allowInPrefixes", error)) {
        if (error.empty()) error = label + " missing allowInPrefixes";
        return false;
    }
    if (!obj.contains("allowOutPrefixes") ||
        !parse_bgp_prefix_list(obj["allowOutPrefixes"], out.allow_out_prefixes,
                               label + " allowOutPrefixes", error)) {
        if (error.empty()) error = label + " missing allowOutPrefixes";
        return false;
    }

    const bool has_ka = obj.contains("keepaliveSec");
    const bool has_ht = obj.contains("holdTimeSec");
    if (!has_ka && !has_ht) {
        out.keepalive_sec = default_keepalive;
        out.hold_time_sec = default_hold;
    } else {
        uint64_t ka = 0;
        uint64_t ht = 0;
        if (has_ka) {
            if (!read_u64_strict(obj["keepaliveSec"], ka) || ka == 0 || ka > 65535) {
                error = label + " has bad keepaliveSec";
                return false;
            }
        }
        if (has_ht) {
            if (!read_u64_strict(obj["holdTimeSec"], ht) || ht < 3 || ht > 65535) {
                error = label + " has bad holdTimeSec";
                return false;
            }
        }
        if (has_ka && !has_ht) {
            ht = 3 * ka;
            if (ht > 65535) {
                error = label + " keepaliveSec overflows holdTimeSec";
                return false;
            }
        } else if (!has_ka && has_ht) {
            ka = ht / 3;
        }
        if (ka == 0 || ht < 3 || ht <= ka) {
            error = label + " requires holdTimeSec > keepaliveSec >= 1 and holdTimeSec >= 3";
            return false;
        }
        out.keepalive_sec = static_cast<uint16_t>(ka);
        out.hold_time_sec = static_cast<uint16_t>(ht);
    }

    if (obj.contains("maxPrefixes")) {
        uint64_t mp = 0;
        if (!read_u64_strict(obj["maxPrefixes"], mp) || mp == 0 ||
            mp > std::numeric_limits<uint32_t>::max()) {
            error = label + " has bad maxPrefixes";
            return false;
        }
        out.max_prefixes = static_cast<uint32_t>(mp);
    }

    if (obj.contains("localPref")) {
        uint64_t lp = 0;
        if (!read_u64_strict(obj["localPref"], lp) ||
            lp > std::numeric_limits<uint32_t>::max()) {
            error = label + " has bad localPref";
            return false;
        }
        out.local_pref = static_cast<uint32_t>(lp);
        out.local_pref_explicit = true;
    }

    if (obj.contains("localRole")) {
        if (!obj["localRole"].is_string()) {
            error = label + " has non-string localRole";
            return false;
        }
        const std::string role = obj["localRole"].get<std::string>();
        uint32_t role_default_lp = 100;
        if (role == "provider" || role == "rs") {
            role_default_lp = 150;
        } else if (role == "peer" || role == "rs-client") {
            role_default_lp = 100;
        } else if (role == "customer") {
            role_default_lp = 50;
        } else {
            error = label + " has unknown localRole " + role;
            return false;
        }
        if (out.remote_asn == local_asn) {
            error = label + " localRole requires an eBGP neighbor (remoteAsn != asn)";
            return false;
        }
        out.local_role = role;
        if (!out.local_pref_explicit) {
            out.local_pref = role_default_lp;
        }
    }

    auto read_bool_opt = [&](const char* key, bool& dst) -> bool {
        if (!obj.contains(key)) return true;
        if (!obj[key].is_boolean()) {
            error = label + " has non-boolean " + key;
            return false;
        }
        dst = obj[key].get<bool>();
        return true;
    };
    if (!read_bool_opt("strictRole", out.strict_role)) return false;
    if (out.strict_role && !out.local_role.has_value()) {
        error = label + " strictRole requires localRole";
        return false;
    }
    if (!read_bool_opt("routeReflectorClient", out.route_reflector_client)) return false;
    if (out.route_reflector_client && out.remote_asn != local_asn) {
        error = label + " routeReflectorClient requires an iBGP neighbor (remoteAsn == asn)";
        return false;
    }
    if (obj.contains("addPath")) {
        if (!obj["addPath"].is_string()) {
            error = label + " has non-string addPath";
            return false;
        }
        auto ap = bgp::parse_bgp_add_path_mode(obj["addPath"].get<std::string>());
        if (!ap.has_value()) {
            error = label + " has bad addPath";
            return false;
        }
        out.add_path = *ap;
    }
    if (obj.contains("addPathMax")) {
        uint64_t apm = 0;
        if (!read_u64_strict(obj["addPathMax"], apm) || apm < 1 || apm > 64) {
            error = label + " has bad addPathMax (expected 1..64)";
            return false;
        }
        out.add_path_max = static_cast<uint32_t>(apm);
    }
    if (obj.contains("importPolicy")) {
        std::string perr;
        if (!bgp::resolve_neighbor_policy_json(obj["importPolicy"], named_maps,
                                               out.import_policy, perr)) {
            error = label + " importPolicy: " + perr;
            return false;
        }
    }
    if (obj.contains("exportPolicy")) {
        std::string perr;
        if (!bgp::resolve_neighbor_policy_json(obj["exportPolicy"], named_maps,
                                               out.export_policy, perr)) {
            error = label + " exportPolicy: " + perr;
            return false;
        }
    }
    if (!read_bool_opt("aigp", out.aigp)) return false;
    if (!read_bool_opt("telemetryRouting", out.telemetry_routing)) return false;
    if (!read_bool_opt("strictRpf", out.strict_rpf)) return false;

    if (out.telemetry_routing && !out.aigp) {
        error = label + " telemetryRouting requires aigp";
        return false;
    }

    if (obj.contains("linkCostUs")) {
        uint64_t lc = 0;
        if (!read_u64_strict(obj["linkCostUs"], lc) ||
            lc > std::numeric_limits<uint32_t>::max()) {
            error = label + " has bad linkCostUs";
            return false;
        }
        out.link_cost_us = static_cast<uint32_t>(lc);
    }

    if (obj.contains("nextHopV4")) {
        if (!obj["nextHopV4"].is_string() ||
            !is_nonzero_ipv4_literal(obj["nextHopV4"].get<std::string>())) {
            error = label + " has bad nextHopV4";
            return false;
        }
        out.next_hop_v4 = obj["nextHopV4"].get<std::string>();
    }

    if (obj.contains("nextHopV6")) {
        if (!obj["nextHopV6"].is_string() ||
            !is_nonzero_ipv6_literal(obj["nextHopV6"].get<std::string>())) {
            error = label + " has bad nextHopV6";
            return false;
        }
        out.next_hop_v6 = obj["nextHopV6"].get<std::string>();
    }

    return true;
}

}  // namespace

bool Parser::parse_bgp() {
    if (root.contains("bgp")) {
        if (!root["bgp"].is_object()) {
            error = "bgp is not a JSON object";
            return false;
        }
        const json& bgp_obj = root["bgp"];
        BgpServerConfig bgp;

        uint64_t asn = 0;
        if (!bgp_obj.contains("asn") || !read_u64_strict(bgp_obj["asn"], asn) || asn == 0 ||
            asn > std::numeric_limits<uint32_t>::max()) {
            error = "bad bgp asn";
            return false;
        }
        bgp.asn = static_cast<uint32_t>(asn);

        if (!bgp_obj.contains("routerId") || !bgp_obj["routerId"].is_string() ||
            !is_nonzero_ipv4_literal(bgp_obj["routerId"].get<std::string>())) {
            error = "bad bgp routerId";
            return false;
        }
        bgp.router_id = bgp_obj["routerId"].get<std::string>();

        if (bgp_obj.contains("maxPaths")) {
            uint64_t mp = 0;
            if (!read_u64_strict(bgp_obj["maxPaths"], mp) || mp < 1 || mp > 64) {
                error = "bad bgp maxPaths (expected 1..64)";
                return false;
            }
            bgp.max_paths = static_cast<uint32_t>(mp);
        }

        if (bgp_obj.contains("routeMaps")) {
            if (!bgp_obj["routeMaps"].is_object()) {
                error = "bgp routeMaps must be a JSON object";
                return false;
            }
            for (auto it = bgp_obj["routeMaps"].begin(); it != bgp_obj["routeMaps"].end(); ++it) {
                if (it.key().empty()) {
                    error = "bgp routeMaps name cannot be empty";
                    return false;
                }
                std::vector<bgp::RouteMapRule> rules;
                std::string rerr;
                if (!bgp::parse_route_map_rule_array(it.value(), rules, rerr)) {
                    error = "bgp routeMaps." + it.key() + ": " + rerr;
                    return false;
                }
                bgp.route_maps.emplace(it.key(), std::move(rules));
            }
        }

        if (bgp_obj.contains("tun")) {
            if (!bgp_obj["tun"].is_object()) {
                error = "bgp tun is not a JSON object";
                return false;
            }
            const json& tun_obj = bgp_obj["tun"];
            if (tun_obj.contains("enabled")) {
                if (!tun_obj["enabled"].is_boolean()) {
                    error = "bgp tun enabled must be boolean";
                    return false;
                }
                bgp.tun.enabled = tun_obj["enabled"].get<bool>();
            }
            if (tun_obj.contains("name")) {
                if (!tun_obj["name"].is_string()) {
                    error = "bgp tun name must be string";
                    return false;
                }
                bgp.tun.name = tun_obj["name"].get<std::string>();
            }
            if (tun_obj.contains("addresses")) {
                if (!tun_obj["addresses"].is_array()) {
                    error = "bgp tun addresses must be an array";
                    return false;
                }
                for (const auto& addr_item : tun_obj["addresses"]) {
                    if (!addr_item.is_string()) {
                        error = "bgp tun address must be string";
                        return false;
                    }
                    const std::string cidr = addr_item.get<std::string>();
                    uint8_t plen = 0;
                    uint8_t fbits = 0;
                    if (!parse_cidr(cidr, /*allow_zero_prefix=*/false, plen, fbits)) {
                        error = "bad bgp tun address " + cidr;
                        return false;
                    }
                    bgp.tun.addresses.push_back(cidr);
                }
            }
            if (tun_obj.contains("mtu")) {
                uint64_t tmtu = 0;
                if (!read_u64_strict(tun_obj["mtu"], tmtu) || tmtu < 1280 || tmtu > 9000) {
                    error = "bad bgp tun mtu";
                    return false;
                }
                bgp.tun.mtu = static_cast<uint16_t>(tmtu);
            }
            if (tun_obj.contains("initcwnd")) {
                uint64_t v = 0;
                if (!read_u64_strict(tun_obj["initcwnd"], v) || v > 1000) {
                    error = "bad bgp tun initcwnd (expected 0..1000)";
                    return false;
                }
                bgp.tun.initcwnd = static_cast<uint32_t>(v);
            }
            if (tun_obj.contains("initrwnd")) {
                uint64_t v = 0;
                if (!read_u64_strict(tun_obj["initrwnd"], v) || v > 1000) {
                    error = "bad bgp tun initrwnd (expected 0..1000)";
                    return false;
                }
                bgp.tun.initrwnd = static_cast<uint32_t>(v);
            }
        }

        if (bgp_obj.contains("transitTcpPep")) {
            if (!bgp_obj["transitTcpPep"].is_object()) {
                error = "bgp transitTcpPep must be a JSON object";
                return false;
            }
            const json& jp = bgp_obj["transitTcpPep"];
            static const std::set<std::string> kAllowedPepKeys = {
                "enabled", "onlyOnTransportMismatch", "prefixes", "excludePorts",
                "maxSessions", "idleTimeoutSec",
            };
            for (auto it = jp.begin(); it != jp.end(); ++it) {
                if (kAllowedPepKeys.count(it.key()) == 0) {
                    error = "unknown key in bgp transitTcpPep: " + it.key();
                    return false;
                }
            }
            bgp.transit_tcp_pep.enabled = true;
            if (jp.contains("enabled")) {
                if (!jp["enabled"].is_boolean()) {
                    error = "bgp transitTcpPep enabled must be boolean";
                    return false;
                }
                bgp.transit_tcp_pep.enabled = jp["enabled"].get<bool>();
            }
            if (jp.contains("onlyOnTransportMismatch")) {
                if (!jp["onlyOnTransportMismatch"].is_boolean()) {
                    error = "bgp transitTcpPep onlyOnTransportMismatch must be boolean";
                    return false;
                }
                bgp.transit_tcp_pep.only_on_transport_mismatch =
                    jp["onlyOnTransportMismatch"].get<bool>();
            }
            if (jp.contains("prefixes")) {
                if (!jp["prefixes"].is_array()) {
                    error = "bgp transitTcpPep prefixes must be an array";
                    return false;
                }
                for (const auto& item : jp["prefixes"]) {
                    std::string perr;
                    auto rule = bgp::PrefixRule::parse(item, &perr);
                    if (!rule.has_value()) {
                        error = "bad bgp transitTcpPep prefix: " + perr;
                        return false;
                    }
                    bgp.transit_tcp_pep.prefixes.push_back(*rule);
                }
            }
            if (jp.contains("excludePorts")) {
                if (!jp["excludePorts"].is_array()) {
                    error = "bgp transitTcpPep excludePorts must be an array";
                    return false;
                }
                bgp.transit_tcp_pep.exclude_ports.clear();
                for (const auto& item : jp["excludePorts"]) {
                    uint64_t p = 0;
                    if (!read_u64_strict(item, p) || p == 0 || p > 65535) {
                        error = "bad bgp transitTcpPep excludePorts entry";
                        return false;
                    }
                    bgp.transit_tcp_pep.exclude_ports.push_back(static_cast<uint16_t>(p));
                }
            }
            if (jp.contains("maxSessions")) {
                uint64_t ms = 0;
                if (!read_u64_strict(jp["maxSessions"], ms) || ms < 1 || ms > 2048) {
                    error = "bad bgp transitTcpPep maxSessions (expected 1..2048)";
                    return false;
                }
                bgp.transit_tcp_pep.max_sessions = static_cast<uint32_t>(ms);
            }
            if (jp.contains("idleTimeoutSec")) {
                uint64_t it = 0;
                if (!read_u64_strict(jp["idleTimeoutSec"], it) || it < 10 || it > 3600) {
                    error = "bad bgp transitTcpPep idleTimeoutSec (expected 10..3600)";
                    return false;
                }
                bgp.transit_tcp_pep.idle_timeout_sec = static_cast<uint32_t>(it);
            }
        }

        if (bgp.tun.enabled) {
            for (const auto& link : config.links) {
                if (link.mtu > bgp.tun.mtu) {
                    error = "link " + link.name + " mtu exceeds bgp tun mtu";
                    return false;
                }
            }
        }

        if (bgp_obj.contains("networks")) {
            if (!bgp_obj["networks"].is_array()) {
                error = "bgp networks must be an array";
                return false;
            }
            for (const auto& net_item : bgp_obj["networks"]) {
                if (!net_item.is_string()) {
                    error = "bgp network must be string";
                    return false;
                }
                const std::string cidr = net_item.get<std::string>();
                uint8_t plen = 0;
                uint8_t fbits = 0;
                if (!parse_cidr(cidr, /*allow_zero_prefix=*/true, plen, fbits)) {
                    error = "bad bgp network " + cidr;
                    return false;
                }
                bgp.networks.push_back(cidr);
            }
        }

        if (bgp_obj.contains("neighbors")) {
            if (!bgp_obj["neighbors"].is_array()) {
                error = "bgp neighbors must be an array";
                return false;
            }
            std::set<std::string> neighbor_links;
            for (const auto& nbr_item : bgp_obj["neighbors"]) {
                if (!nbr_item.is_object()) {
                    error = "bgp neighbor is not a JSON object";
                    return false;
                }
                if (!nbr_item.contains("link") || !nbr_item["link"].is_string() ||
                    nbr_item["link"].get<std::string>().empty()) {
                    error = "bgp neighbor needs link";
                    return false;
                }
                const std::string link_ref = nbr_item["link"].get<std::string>();
                if (link_names.count(link_ref) == 0) {
                    error = "bgp neighbor names unknown link " + link_ref;
                    return false;
                }
                if (!neighbor_links.insert(link_ref).second) {
                    error = "duplicate bgp neighbor for link " + link_ref;
                    return false;
                }

                CommonNeighborFields common;
                if (!parse_common_bgp_neighbor(nbr_item, bgp.asn, bgp.route_maps,
                                               /*default_keepalive=*/0,
                                               /*default_hold=*/0,
                                               "bgp neighbor " + link_ref, common, error)) {
                    return false;
                }

                BgpNeighborServerConfig nbr;
                nbr.link = link_ref;
                nbr.remote_asn = common.remote_asn;
                nbr.allow_in_prefixes = std::move(common.allow_in_prefixes);
                nbr.allow_out_prefixes = std::move(common.allow_out_prefixes);
                nbr.keepalive_sec = common.keepalive_sec;
                nbr.hold_time_sec = common.hold_time_sec;
                nbr.max_prefixes = common.max_prefixes;
                nbr.local_pref = common.local_pref;
                nbr.local_pref_explicit = common.local_pref_explicit;
                nbr.local_role = std::move(common.local_role);
                nbr.strict_role = common.strict_role;
                nbr.route_reflector_client = common.route_reflector_client;
                nbr.add_path = common.add_path;
                nbr.add_path_max = common.add_path_max;
                nbr.import_policy = std::move(common.import_policy);
                nbr.export_policy = std::move(common.export_policy);
                nbr.aigp = common.aigp;
                nbr.telemetry_routing = common.telemetry_routing;
                nbr.strict_rpf = common.strict_rpf;
                nbr.link_cost_us = common.link_cost_us;
                nbr.next_hop_v4 = std::move(common.next_hop_v4);
                nbr.next_hop_v6 = std::move(common.next_hop_v6);
                bgp.neighbors.push_back(std::move(nbr));
            }
        }

        if (bgp_obj.contains("listen")) {
            if (!bgp_obj["listen"].is_string()) {
                error = "bad bgp listen";
                return false;
            }
            const std::string blisten = bgp_obj["listen"].get<std::string>();
            if (bgp_obj.contains("listenPort") || bgp_obj.contains("port")) {
                const json& pval =
                    bgp_obj.contains("listenPort") ? bgp_obj["listenPort"] : bgp_obj["port"];
                uint64_t bp = 0;
                if (!read_u64_strict(pval, bp) || bp == 0 || bp > 65535) {
                    error = "bad bgp listenPort";
                    return false;
                }
                bgp.listen_port = static_cast<uint16_t>(bp);
            }
            auto bbind = make_canonical_bind(blisten, bgp.listen_port);
            if (!bbind.has_value()) {
                error = "bad bgp listen address " + blisten;
                return false;
            }
            if (!bind_tracker.add_tcp(*bbind, "bgp listen", error)) {
                return false;
            }
            bgp.listen = bbind->canonical;
        } else if (bgp_obj.contains("listenPort") || bgp_obj.contains("port")) {
            error = "bgp listenPort requires listen";
            return false;
        }

        if (bgp_obj.contains("externalNeighbors")) {
            if (!bgp_obj["externalNeighbors"].is_array()) {
                error = "bgp externalNeighbors must be an array";
                return false;
            }
            std::set<std::pair<std::string, uint16_t>> seen_ext;
            for (const auto& ext_item : bgp_obj["externalNeighbors"]) {
                if (!ext_item.is_object()) {
                    error = "bgp externalNeighbor is not a JSON object";
                    return false;
                }
                if (!ext_item.contains("address") || !ext_item["address"].is_string()) {
                    error = "bgp externalNeighbor needs address";
                    return false;
                }
                const std::string addr = ext_item["address"].get<std::string>();
                uint16_t eport = 179;
                if (ext_item.contains("port")) {
                    uint64_t ep = 0;
                    if (!read_u64_strict(ext_item["port"], ep) || ep == 0 || ep > 65535) {
                        error = "bgp externalNeighbor has bad port";
                        return false;
                    }
                    eport = static_cast<uint16_t>(ep);
                }
                auto eparsed = parse_normalized_ip_literal(addr, /*allow_brackets=*/false);
                if (!eparsed.has_value() || !eparsed->is_valid_peer_ip(/*allow_loopback=*/true)) {
                    error = "bgp externalNeighbor has bad address " + addr;
                    return false;
                }
                if (!seen_ext.insert({eparsed->canonical, eport}).second) {
                    error = "duplicate bgp externalNeighbor " + addr + ":" +
                            std::to_string(eport);
                    return false;
                }

                bool passive = false;
                if (ext_item.contains("passive")) {
                    if (!ext_item["passive"].is_boolean()) {
                        error = "bgp externalNeighbor has non-boolean passive";
                        return false;
                    }
                    passive = ext_item["passive"].get<bool>();
                }
                if (passive && !bgp.listen.has_value()) {
                    error = "passive bgp externalNeighbor requires bgp listen";
                    return false;
                }

                CommonNeighborFields common;
                if (!parse_common_bgp_neighbor(ext_item, bgp.asn, bgp.route_maps,
                                               /*default_keepalive=*/60,
                                               /*default_hold=*/180,
                                               "bgp externalNeighbor " + eparsed->canonical,
                                               common, error)) {
                    return false;
                }

                BgpExternalNeighborServerConfig ext;
                ext.address = eparsed->canonical;
                ext.port = eport;
                ext.passive = passive;
                ext.remote_asn = common.remote_asn;
                ext.allow_in_prefixes = std::move(common.allow_in_prefixes);
                ext.allow_out_prefixes = std::move(common.allow_out_prefixes);
                ext.keepalive_sec = common.keepalive_sec;
                ext.hold_time_sec = common.hold_time_sec;
                ext.max_prefixes = common.max_prefixes;
                ext.local_pref = common.local_pref;
                ext.local_pref_explicit = common.local_pref_explicit;
                ext.local_role = std::move(common.local_role);
                ext.strict_role = common.strict_role;
                ext.route_reflector_client = common.route_reflector_client;
                ext.add_path = common.add_path;
                ext.add_path_max = common.add_path_max;
                ext.import_policy = std::move(common.import_policy);
                ext.export_policy = std::move(common.export_policy);
                ext.aigp = common.aigp;
                ext.telemetry_routing = common.telemetry_routing;
                ext.strict_rpf = common.strict_rpf;
                ext.link_cost_us = common.link_cost_us;
                ext.next_hop_v4 = std::move(common.next_hop_v4);
                ext.next_hop_v6 = std::move(common.next_hop_v6);
                bgp.external_neighbors.push_back(std::move(ext));
            }
        }

        config.bgp = std::move(bgp);
    }
    return true;
}

}  // namespace kerlico::config_detail
