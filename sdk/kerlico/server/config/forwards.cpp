#include "kerlico/server/config/parser.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace kerlico::config_detail {

namespace {

constexpr size_t kMaxForwardSocketBindings = 16384;

bool parse_strict_port_u16(std::string_view s, uint16_t& out) {
    if (s.empty() || s.size() > 5) return false;
    if (s.size() > 1 && s.front() == '0') return false;
    uint32_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10u + static_cast<uint32_t>(c - '0');
    }
    if (v == 0 || v > 65535u) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool parse_port_range_item(const json& item, PortRange& out, std::string& error) {
    if (item.is_number_integer() || item.is_number_unsigned()) {
        uint64_t p = 0;
        if (!read_u64_strict(item, p) || p == 0 || p > 65535) {
            error = "forward port out of range 1..65535";
            return false;
        }
        out.start = static_cast<uint16_t>(p);
        out.end = static_cast<uint16_t>(p);
        return true;
    }
    if (!item.is_string()) {
        error = "forward port entry must be an integer or 'start-end' string";
        return false;
    }
    const std::string s = item.get<std::string>();
    const auto dash = s.find('-');
    if (dash == std::string::npos) {
        uint16_t p = 0;
        if (!parse_strict_port_u16(s, p)) {
            error = "bad forward port '" + s + "'";
            return false;
        }
        out.start = p;
        out.end = p;
        return true;
    }
    if (s.find('-', dash + 1) != std::string::npos) {
        error = "bad forward port range '" + s + "'";
        return false;
    }
    uint16_t p0 = 0;
    uint16_t p1 = 0;
    if (!parse_strict_port_u16(std::string_view(s).substr(0, dash), p0) ||
        !parse_strict_port_u16(std::string_view(s).substr(dash + 1), p1) ||
        p0 > p1) {
        error = "bad forward port range '" + s + "'";
        return false;
    }
    out.start = p0;
    out.end = p1;
    return true;
}

bool parse_forward_ports(const json& val, std::vector<PortRange>& out, std::string& error) {
    out.clear();
    if (val.is_array()) {
        if (val.empty()) {
            error = "forward ports array cannot be empty";
            return false;
        }
        out.reserve(val.size());
        for (const auto& item : val) {
            PortRange r{};
            if (!parse_port_range_item(item, r, error)) return false;
            out.push_back(r);
        }
    } else {
        PortRange r{};
        if (!parse_port_range_item(val, r, error)) return false;
        out.push_back(r);
    }
    // Reject overlapping or duplicate ports within the same forward rule.
    for (size_t i = 0; i < out.size(); ++i) {
        for (size_t j = i + 1; j < out.size(); ++j) {
            if (out[i].start <= out[j].end && out[j].start <= out[i].end) {
                error = "forward ports contain overlapping or duplicate ranges";
                return false;
            }
        }
    }
    return true;
}

void compute_bgp_local_forward_families(const BgpServerConfig& bgp,
                                        bool forward_client_enabled,
                                        bool& has_v4,
                                        bool& has_v6) {
    has_v4 = false;
    has_v6 = false;
    auto scan_cidrs = [&](const std::vector<std::string>& cidrs) {
        for (const auto& text : cidrs) {
            auto ic = bgp::parse_interface_cidr(text);
            if (!ic.has_value() || !ic->network.valid()) continue;
            if (ic->network.is_v4()) has_v4 = true;
            if (ic->network.is_v6() && !bgp::is_link_local_v6(ic->network)) has_v6 = true;
        }
    };
    if (!bgp.tun.addresses.empty()) {
        scan_cidrs(bgp.tun.addresses);
        return;
    }
    if (bgp.tun.enabled || !forward_client_enabled) return;

    const auto rid = ip_stack::IpAddr::parse(bgp.router_id);
    for (const auto& text : bgp.networks) {
        auto net = bgp::parse_strict_cidr(text);
        if (!net.has_value() || !net->network.valid() || bgp::is_bogon_or_reserved_nlri(*net)) {
            continue;
        }
        if (!has_v4 && rid.has_value() && rid->is_v4() &&
            net->network.is_v4() && net->contains(*rid)) {
            has_v4 = true;
        }
        if (!has_v4 && net->network.is_v4() && net->prefix == 32 &&
            !bgp::is_unspecified_addr(net->network) &&
            !bgp::is_loopback_addr(net->network) &&
            !bgp::is_multicast_or_broadcast_addr(net->network)) {
            has_v4 = true;
        }
        if (!has_v6 && net->network.is_v6() && net->prefix == 128 &&
            !bgp::is_unspecified_addr(net->network) &&
            !bgp::is_loopback_addr(net->network) &&
            !bgp::is_link_local_v6(net->network) &&
            !bgp::is_multicast_or_broadcast_addr(net->network)) {
            has_v6 = true;
        }
    }
}

}  // namespace

bool Parser::parse_forwards() {
    if (root.contains("forwards")) {
        if (!root["forwards"].is_array()) {
            error = "forwards is not a JSON array";
            return false;
        }
        std::set<std::string> forward_tags;
        size_t total_forward_bindings = 0;

        static const std::set<std::string> kAllowedForwardKeys = {
            "tag", "listen", "ports", "transport",
            "target", "targetPort", "targetPortMode",
        };

        for (const auto& item : root["forwards"]) {
            if (!item.is_object()) {
                error = "bad forward entry";
                return false;
            }
            for (auto it = item.begin(); it != item.end(); ++it) {
                if (kAllowedForwardKeys.count(it.key()) == 0) {
                    error = "forward has unknown key " + it.key();
                    return false;
                }
            }

            ForwardConfig fwd;
            if (!item.contains("tag") || !item["tag"].is_string()) {
                error = "forward entry needs string tag";
                return false;
            }
            fwd.tag = item["tag"].get<std::string>();
            if (fwd.tag.empty() || fwd.tag.find('>') != std::string::npos) {
                error = "bad forward tag " + fwd.tag;
                return false;
            }
            if (!forward_tags.insert(fwd.tag).second || node_tags.count(fwd.tag) != 0) {
                error = "duplicate forward tag " + fwd.tag;
                return false;
            }

            if (item.contains("listen")) {
                if (!item["listen"].is_string()) {
                    error = "forward " + fwd.tag + " listen must be string";
                    return false;
                }
                fwd.listen = item["listen"].get<std::string>();
            }
            auto host_bind = make_canonical_bind(fwd.listen, 1);
            if (!host_bind.has_value()) {
                error = "forward " + fwd.tag + " has bad listen address " + fwd.listen;
                return false;
            }
            fwd.listen = host_bind->canonical;

            if (!item.contains("ports") ||
                !parse_forward_ports(item["ports"], fwd.port_ranges, error)) {
                if (error.empty()) error = "forward " + fwd.tag + " needs ports";
                return false;
            }

            if (item.contains("transport")) {
                if (!item["transport"].is_string()) {
                    error = "forward " + fwd.tag + " transport must be string";
                    return false;
                }
                const std::string tr = item["transport"].get<std::string>();
                if (tr == "tcp") {
                    fwd.transport = ForwardTransport::Tcp;
                } else if (tr == "udp") {
                    fwd.transport = ForwardTransport::Udp;
                } else if (tr == "both") {
                    fwd.transport = ForwardTransport::Both;
                } else {
                    error = "forward " + fwd.tag + " has bad transport " + tr;
                    return false;
                }
            }

            if (!item.contains("target") || !item["target"].is_string()) {
                error = "forward " + fwd.tag + " needs string target";
                return false;
            }
            const std::string raw_target = item["target"].get<std::string>();
            const bool target_has_bracket =
                raw_target.find('[') != std::string::npos ||
                raw_target.find(']') != std::string::npos;
            std::string clean_target = raw_target;
            if (auto tip = parse_normalized_ip_literal(raw_target, /*allow_brackets=*/true)) {
                if (tip->was_v4_mapped || !tip->is_valid_peer_ip(/*allow_loopback=*/false)) {
                    error = "forward " + fwd.tag +
                            " target cannot be loopback, unspecified, link-local, mapped, or multicast";
                    return false;
                }
                clean_target = tip->canonical;
            } else if (target_has_bracket) {
                error = "forward " + fwd.tag + " has invalid bracketed target";
                return false;
            }
            const std::string norm_target = dns_wire::normalize_host(clean_target);
            if (clean_target.empty() || clean_target.find('\0') != std::string::npos ||
                norm_target == "localhost" ||
                (norm_target.size() > 10 &&
                 norm_target.compare(norm_target.size() - 10, 10, ".localhost") == 0)) {
                error = "forward " + fwd.tag + " has invalid target";
                return false;
            }
            fwd.target = std::move(clean_target);

            if (item.contains("targetPort")) {
                uint64_t tp = 0;
                if (!read_u64_strict(item["targetPort"], tp) || tp > 65535) {
                    error = "forward " + fwd.tag + " has bad targetPort";
                    return false;
                }
                fwd.target_port = static_cast<uint16_t>(tp);
            }

            std::optional<std::string> mode_text;
            if (item.contains("targetPortMode")) {
                if (!item["targetPortMode"].is_string()) {
                    error = "forward " + fwd.tag + " targetPortMode must be string";
                    return false;
                }
                mode_text = item["targetPortMode"].get<std::string>();
            }

            if (fwd.target_port == 0) {
                if (mode_text.has_value() && *mode_text != "same") {
                    error = "forward " + fwd.tag + " targetPortMode requires nonzero targetPort";
                    return false;
                }
                fwd.target_port_mode = ForwardTargetPortMode::Same;
            } else {
                if (!mode_text.has_value() || *mode_text == "offset") {
                    if (fwd.port_ranges.size() != 1) {
                        error = "forward " + fwd.tag +
                                " with multiple port ranges and targetPort requires targetPortMode 'fixed'";
                        return false;
                    }
                    const uint32_t span =
                        uint32_t(fwd.port_ranges.front().end) - fwd.port_ranges.front().start;
                    if (uint32_t(fwd.target_port) + span > 65535u) {
                        error = "forward " + fwd.tag + " targetPort range overflows 65535";
                        return false;
                    }
                    fwd.target_port_mode = ForwardTargetPortMode::Offset;
                } else if (*mode_text == "fixed") {
                    fwd.target_port_mode = ForwardTargetPortMode::Fixed;
                } else {
                    error = "forward " + fwd.tag + " has bad targetPortMode " + *mode_text;
                    return false;
                }
            }

            const bool use_tcp = (fwd.transport == ForwardTransport::Tcp ||
                                  fwd.transport == ForwardTransport::Both);
            const bool use_udp = (fwd.transport == ForwardTransport::Udp ||
                                  fwd.transport == ForwardTransport::Both);
            const size_t proto_mult = (use_tcp && use_udp) ? 2u : 1u;

            for (const auto& pr : fwd.port_ranges) {
                const size_t count = static_cast<size_t>(pr.end - pr.start) + 1u;
                total_forward_bindings += count * proto_mult;
                if (total_forward_bindings > kMaxForwardSocketBindings) {
                    error = "forwards exceed maximum " +
                            std::to_string(kMaxForwardSocketBindings) + " bound sockets";
                    return false;
                }

                CanonicalIpRangeBind rb{host_bind->family, host_bind->canonical,
                                        host_bind->wildcard, pr.start, pr.end};
                if (use_tcp && !bind_tracker.add_tcp_range(rb, fwd.tag, error)) {
                    return false;
                }
                if (use_udp && !bind_tracker.add_udp_range(rb, fwd.tag, error)) {
                    return false;
                }
            }

            config.forwards.push_back(std::move(fwd));
        }
    }
    return true;
}

bool Parser::validate_forwarding() {
    const bool forward_client_used = !config.forwards.empty();
    if (forward_client_used) {
        if (!config.bgp.has_value()) {
            error = "forwards require bgp configuration";
            return false;
        }
        bool has_local_v4 = false;
        bool has_local_v6 = false;
        compute_bgp_local_forward_families(*config.bgp, /*forward_client_enabled=*/true,
                                           has_local_v4, has_local_v6);
        if (!has_local_v4 && !has_local_v6) {
            error = "forwards require a local BGP address in bgp.tun.addresses or bgp.networks";
            return false;
        }
        for (const auto& fwd : config.forwards) {
            if (auto tip = ip_stack::IpAddr::parse(fwd.target); tip.has_value()) {
                if (tip->is_v4() && !has_local_v4) {
                    error = "forward " + fwd.tag + " targets IPv4 without a local IPv4 BGP address";
                    return false;
                }
                if (tip->is_v6() && !has_local_v6) {
                    error = "forward " + fwd.tag + " targets IPv6 without a local IPv6 BGP address";
                    return false;
                }
            }
        }
    }

    if (config.bgp.has_value()) {
        const auto& bgp = *config.bgp;
        if (!bgp.tun.enabled && !forward_client_used && !bgp.networks.empty()) {
            error = "bgp transit-only node cannot originate networks when tun is disabled";
            return false;
        }
    }
    return true;
}

}  // namespace kerlico::config_detail
