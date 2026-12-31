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
    return std::move(config);
}

}  // namespace kerlico::config_detail

namespace kerlico {

std::optional<ServerConfig> ServerConfig::parse(const std::string& text, std::string& error) {
    using config_detail::json;
    const auto root = json::parse(text, nullptr, /*allow_exceptions=*/false, /*ignore_comments=*/true);
    if (root.is_discarded() || !root.is_object()) {
        error = "config is not a JSON object";
        return std::nullopt;
    }
    return config_detail::Parser(root, error).parse();
}

}  // namespace kerlico
