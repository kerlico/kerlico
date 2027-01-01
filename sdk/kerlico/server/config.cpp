#include "kerlico/server/config/parser.hpp"

#include <utility>

namespace kerlico::config_detail {

bool read_u64_strict(const json& val, uint64_t& out) {
    if (val.is_number_unsigned()) {
        out = val.get<uint64_t>();
        return true;
    }
    if (val.is_number_integer()) {
        int64_t s = val.get<int64_t>();
        if (s < 0) return false;
        out = static_cast<uint64_t>(s);
        return true;
    }
    return false;
}

bool Parser::parse_process_name() {
    if (root.contains("processName")) {
        if (!root["processName"].is_string()) {
            error = "processName must be a string";
            return false;
        }
        const std::string pname = root["processName"].get<std::string>();
        if (pname.empty() || pname.size() > 63) {
            error = "processName length must be in 1..63";
            return false;
        }
        for (unsigned char ch : pname) {
            if (ch < 0x21u || ch > 0x7Eu || ch == '/') {
                error = "processName must contain only non-slash printable ASCII characters";
                return false;
            }
        }
        config.process_name = pname;
    }
    return true;
}

bool Parser::parse_services() {
    // Optional top-level standalone DNS configuration.
    if (root.contains("dns")) {
        auto parsed_dns = DnsConfig::parse(root["dns"].dump(), error);
        if (!parsed_dns.has_value()) return false;
        if (!validate_dns_landings(*parsed_dns)) return false;
        if (parsed_dns->listen.has_value()) {
            const uint16_t dport = parsed_dns->listen_port.value_or(53);
            auto dbind = make_canonical_bind(*parsed_dns->listen, dport);
            if (!dbind.has_value()) {
                error = "bad dns listen address";
                return false;
            }
            parsed_dns->listen = dbind->canonical;
            if (!bind_tracker.add_tcp(*dbind, "dns", error) ||
                !bind_tracker.add_udp(*dbind, "dns", error)) {
                return false;
            }
        }
        config.dns = std::move(*parsed_dns);
    }

    // Optional gRPC management API configuration.
    if (root.contains("api")) {
        if (!root["api"].is_object()) {
            error = "api is not a JSON object";
            return false;
        }
        const auto& api_obj = root["api"];
        ApiConfig api;
        if (api_obj.contains("listen") && !api_obj["listen"].is_string()) {
            error = "bad api listen address";
            return false;
        }
        api.listen = api_obj.value("listen", std::string("127.0.0.1"));
        uint64_t p = 0;
        if (!api_obj.contains("port") || !read_u64_strict(api_obj["port"], p) ||
            p == 0 || p > 65535) {
            error = "bad api port";
            return false;
        }
        api.port = static_cast<uint16_t>(p);
        auto abind = make_canonical_bind(api.listen, api.port);
        if (!abind.has_value()) {
            error = "bad api listen address";
            return false;
        }
        api.listen = abind->canonical;
        if (api_obj.contains("tokenFile")) {
            if (!api_obj["tokenFile"].is_string()) {
                error = "api tokenFile must be a string";
                return false;
            }
            api.token_file = api_obj["tokenFile"].get<std::string>();
            if (api.token_file.empty() || api.token_file.find('\0') != std::string::npos) {
                error = "bad api tokenFile";
                return false;
            }
        }
        if (api_obj.contains("token")) {
            if (!api_obj["token"].is_string()) {
                error = "api token must be a string";
                return false;
            }
            api.token = api_obj["token"].get<std::string>();
            if (api.token.size() < 16 || api.token.size() > 512) {
                error = "api token length must be in 16..512 bytes";
                return false;
            }
            for (char ch : api.token) {
                const unsigned char c = static_cast<unsigned char>(ch);
                if (c <= 0x20 || c >= 0x7F) {
                    error = "api token must contain printable ASCII characters";
                    return false;
                }
            }
        }
        if (!api.token_file.empty() && !api.token.empty()) {
            error = "api cannot set both tokenFile and token";
            return false;
        }
        auto parsed_api_ip = parse_normalized_ip_literal(api.listen, /*allow_brackets=*/false);
        bool is_local_or_private = false;
        if (parsed_api_ip.has_value() && !parsed_api_ip->is_unspecified()) {
            if (parsed_api_ip->family == 4) {
                const uint32_t h = ntohl(parsed_api_ip->v4.s_addr);
                const uint8_t b0 = static_cast<uint8_t>(h >> 24);
                const uint8_t b1 = static_cast<uint8_t>((h >> 16) & 0xFFu);
                is_local_or_private =
                    (b0 == 127u) ||
                    (b0 == 10u) ||
                    (b0 == 172u && b1 >= 16u && b1 <= 31u) ||
                    (b0 == 192u && b1 == 168u) ||
                    (b0 == 100u && b1 >= 64u && b1 <= 127u) ||
                    (b0 == 169u && b1 == 254u);
            } else if (parsed_api_ip->family == 6) {
                const auto& b = parsed_api_ip->v6.s6_addr;
                const bool is_v6_loopback =
                    b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
                    b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                    b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 &&
                    b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1;
                const bool is_ula = (b[0] & 0xFEu) == 0xFCu;
                const bool is_ll = b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u;
                is_local_or_private = is_v6_loopback || is_ula || is_ll;
            }
        }
        if (!is_local_or_private) {
            error = "api listen address must be loopback or private";
            return false;
        }
        if (api_obj.contains("allowCidrs")) {
            if (!api_obj["allowCidrs"].is_array()) {
                error = "api allowCidrs must be an array";
                return false;
            }
            for (const auto& entry : api_obj["allowCidrs"]) {
                if (!entry.is_string()) {
                    error = "api allowCidrs entries must be strings";
                    return false;
                }
                const std::string cidr_str = entry.get<std::string>();
                std::string why;
                auto parsed = bgp::parse_strict_cidr(cidr_str, &why);
                if (!parsed.has_value() || parsed->prefix == 0) {
                    error = "bad api allowCidrs entry";
                    return false;
                }
                api.allow_cidrs.push_back(cidr_str);
            }
        }
        if (!bind_tracker.add_tcp(*abind, "api", error)) {
            return false;
        }
        config.api = std::move(api);
    }

    // Optional opt-in upstream P2P hole-punch rendezvous broker (`p2pAssist`).
    if (root.contains("p2pAssist")) {
        if (!root["p2pAssist"].is_object()) {
            error = "p2pAssist is not a JSON object";
            return false;
        }
        const auto& pa = root["p2pAssist"];
        static const std::set<std::string> kAllowedAssistKeys = {
            "enabled", "listen", "port", "secretFile", "waitLeaseMs", "dualStack",
        };
        for (auto it = pa.begin(); it != pa.end(); ++it) {
            if (kAllowedAssistKeys.count(it.key()) == 0) {
                error = "unknown key in p2pAssist: " + it.key();
                return false;
            }
        }
        P2pAssistConfig acfg;
        if (pa.contains("enabled")) {
            if (!pa["enabled"].is_boolean()) {
                error = "p2pAssist enabled must be boolean";
                return false;
            }
            acfg.enabled = pa["enabled"].get<bool>();
        }
        if (pa.contains("listen")) {
            if (!pa["listen"].is_string()) {
                error = "bad p2pAssist listen address";
                return false;
            }
            auto lparsed = parse_normalized_ip_literal(pa["listen"].get<std::string>(), false);
            if (!lparsed.has_value() || !lparsed->is_valid_listener_ip()) {
                error = "bad p2pAssist listen address";
                return false;
            }
            acfg.listen = lparsed->canonical;
        }
        if (pa.contains("port")) {
            uint64_t p = 0;
            if (!read_u64_strict(pa["port"], p) || p == 0 || p > 65535) {
                error = "bad p2pAssist port";
                return false;
            }
            acfg.port = static_cast<uint16_t>(p);
        }
        if (pa.contains("secretFile")) {
            if (!pa["secretFile"].is_string() || pa["secretFile"].get<std::string>().empty()) {
                error = "bad p2pAssist secretFile";
                return false;
            }
            acfg.secret_file = pa["secretFile"].get<std::string>();
        }
        if (pa.contains("waitLeaseMs")) {
            uint64_t wl = 0;
            if (!read_u64_strict(pa["waitLeaseMs"], wl) || wl < 500 || wl > 60000) {
                error = "bad p2pAssist waitLeaseMs (expected 500..60000)";
                return false;
            }
            acfg.wait_lease_ms = static_cast<uint32_t>(wl);
        }
        if (pa.contains("dualStack")) {
            if (!pa["dualStack"].is_boolean()) {
                error = "p2pAssist dualStack must be boolean";
                return false;
            }
            acfg.dual_stack = pa["dualStack"].get<bool>();
        }
        if (acfg.enabled) {
            if (!pa.contains("listen") || acfg.port == 0 || acfg.secret_file.empty()) {
                error = "enabled p2pAssist requires listen, port, and secretFile";
                return false;
            }
            auto ab = make_canonical_bind(acfg.listen, acfg.port);
            if (!ab.has_value() || !bind_tracker.add_tcp(*ab, "p2pAssist", error)) {
                if (error.empty()) error = "bad p2pAssist listen address";
                return false;
            }
            if (acfg.listen == "::" && acfg.dual_stack) {
                auto ab4 = make_canonical_bind("0.0.0.0", acfg.port);
                if (!ab4.has_value() || !bind_tracker.add_tcp(*ab4, "p2pAssist", error)) {
                    return false;
                }
            }
        }
        config.p2p_assist = std::move(acfg);
    }
    return true;
}

std::optional<ServerConfig> Parser::parse() {
    // DNS and nodes refer to landings. BGP refers to links. Forwarding needs
    // both the final address families and every earlier listener reservation.
    if (!parse_process_name() || !parse_landings() || !parse_services() ||
        !parse_inbounds() || !parse_links() || !parse_bgp() || !parse_forwards() ||
        !validate_forwarding()) {
        return std::nullopt;
    }

    // By default the management API cannot bind an address inside the virtual
    // BGP overlay (`bgp.tun.addresses` or `bgp.networks`) unless `api.allowCidrs`
    // explicitly authorizes that subnet.
    if (config.api.has_value() && config.bgp.has_value()) {
        auto api_ip = ip_stack::IpAddr::parse(config.api->listen);
        if (api_ip.has_value()) {
            bool in_virtual_overlay = false;
            for (const auto& net_str : config.bgp->networks) {
                std::string why;
                if (auto cidr = bgp::parse_strict_cidr(net_str, &why);
                    cidr.has_value() && cidr->contains(*api_ip)) {
                    in_virtual_overlay = true;
                    break;
                }
            }
            if (!in_virtual_overlay) {
                for (const auto& tun_str : config.bgp->tun.addresses) {
                    std::string why;
                    if (auto cidr = bgp::parse_interface_cidr(tun_str, &why);
                        cidr.has_value() && cidr->contains(*api_ip)) {
                        in_virtual_overlay = true;
                        break;
                    }
                }
            }
            if (in_virtual_overlay) {
                bool explicitly_allowed = false;
                for (const auto& allow_str : config.api->allow_cidrs) {
                    std::string why;
                    if (auto cidr = bgp::parse_strict_cidr(allow_str, &why);
                        cidr.has_value() && cidr->contains(*api_ip)) {
                        explicitly_allowed = true;
                        break;
                    }
                }
                if (!explicitly_allowed) {
                    error = "api listen address is inside virtual overlay network; set api.allowCidrs explicitly";
                    return std::nullopt;
                }
            }
        }
    }
    return std::move(config);
}

}  // namespace kerlico::config_detail

namespace kerlico {

std::optional<ServerConfig> ServerConfig::parse(const std::string& text, std::string& error) {
    error.clear();
    using config_detail::json;
    const auto root = json::parse(text, nullptr, /*allow_exceptions=*/false, /*ignore_comments=*/true);
    if (root.is_discarded() || !root.is_object()) {
        error = "config is not a JSON object";
        return std::nullopt;
    }
    return config_detail::Parser(root, error).parse();
}

}  // namespace kerlico
