#include "kerlico/server/config/parser.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace kerlico::config_detail {

bool Parser::parse_landings() {
    // Named landing endpoints. Names are unique and never collide with a
    // policy name (docs/architecture.md §3.2).
    if (root.contains("landings")) {
        if (!root["landings"].is_object()) {
            error = "landings is not a JSON object";
            return false;
        }
        for (auto it = root["landings"].begin(); it != root["landings"].end(); ++it) {
            const json& item = it.value();
            if (it.key().empty() || it.key().find('>') != std::string::npos) {
                error = "bad landing name";
                return false;
            }
            if (endpoint_names.insert(it.key()).second == false) {
                error = "duplicate landing name " + it.key();
                return false;
            }
            if (!item.is_object()) {
                error = "bad landing " + it.key();
                return false;
            }
            if ((item.contains("protocol") && !item["protocol"].is_string()) ||
                (item.contains("address") && !item["address"].is_string())) {
                error = "bad landing " + it.key();
                return false;
            }
            LandingEndpointConfig endpoint;
            endpoint.name = it.key();
            endpoint.protocol = item.value("protocol", std::string());
            endpoint.address = item.value("address", std::string());
            uint64_t lport = 0;
            if (!item.contains("port") || !read_u64_strict(item["port"], lport) ||
                lport == 0 || lport > 65535) {
                error = "bad landing " + endpoint.name;
                return false;
            }
            endpoint.port = static_cast<uint16_t>(lport);
            if (endpoint.protocol.empty() ||
                !validate_host_or_peer_ip(endpoint.address, /*allow_loopback=*/true)) {
                error = "bad landing " + endpoint.name;
                return false;
            }
            if (item.contains("settings") && !item["settings"].is_object()) {
                error = "bad landing settings " + endpoint.name;
                return false;
            }
            endpoint.settings_json = item.contains("settings") ? item["settings"].dump() : "{}";
            config.landing_endpoints.push_back(std::move(endpoint));
        }
    }

    // Policies: ordered, non-empty, every target exists.
    if (root.contains("landingPolicies")) {
        if (!root["landingPolicies"].is_object()) {
            error = "landingPolicies is not a JSON object";
            return false;
        }
        for (auto it = root["landingPolicies"].begin(); it != root["landingPolicies"].end(); ++it) {
            if (it.key().empty() || it.key().find('>') != std::string::npos) {
                error = "bad policy name";
                return false;
            }
            if (!policy_names.insert(it.key()).second) {
                error = "duplicate policy name " + it.key();
                return false;
            }
            if (endpoint_names.count(it.key()) != 0) {
                error = "policy name collides with landing name " + it.key();
                return false;
            }
            LandingPolicyConfig policy;
            policy.name = it.key();
            if (!it.value().is_object() || !it.value().contains("targets") ||
                !it.value()["targets"].is_array()) {
                error = "policy " + policy.name + " needs targets";
                return false;
            }
            for (const auto& target : it.value()["targets"]) {
                if (!target.is_string() || endpoint_names.count(target.get<std::string>()) == 0) {
                    error = "policy " + policy.name + " names unknown landing " +
                            (target.is_string() ? target.get<std::string>() : std::string("?"));
                    return false;
                }
                policy.targets.push_back(target.get<std::string>());
            }
            if (policy.targets.empty()) {
                error = "policy " + policy.name + " has no targets";
                return false;
            }
            config.landing_policies.push_back(std::move(policy));
        }
    }

    if (root.contains("defaultLandingPolicy")) {
        const auto& name = root["defaultLandingPolicy"];
        if (!name.is_string() || policy_names.count(name.get<std::string>()) == 0) {
            error = "bad defaultLandingPolicy";
            return false;
        }
        config.default_landing_policy = name.get<std::string>();
    }
    return true;
}

bool Parser::validate_dns_landings(const DnsConfig& dns_cfg) {
    for (const auto& srv : dns_cfg.servers) {
        if (srv.outbound == "landing") {
            if (!config.default_landing_policy.has_value()) {
                error = "dns server uses bare landing without defaultLandingPolicy";
                return false;
            }
        } else if (srv.outbound.rfind("landing:", 0) == 0) {
            std::string name = srv.outbound.substr(8);
            if (policy_names.count(name) == 0 && endpoint_names.count(name) == 0) {
                error = "dns server names unknown landing " + name;
                return false;
            }
        }
    }
    return true;
}

bool Parser::parse_node_routing(const json& item, NodeConfig& node) {
    if (item.contains("landingPolicy")) {
        const auto& policy = item["landingPolicy"];
        if (!policy.is_string() || policy_names.count(policy.get<std::string>()) == 0) {
            error = "node " + node.tag + " names unknown landing policy";
            return false;
        }
        node.landing_policy = policy.get<std::string>();
    }
    if (item.contains("landingAccess")) {
        const auto& access = item["landingAccess"];
        if (!access.is_array()) {
            error = "node " + node.tag + " has a non-array landingAccess";
            return false;
        }
        std::vector<std::string> allowed;
        for (const auto& name : access) {
            if (!name.is_string()) {
                error = "node " + node.tag + " has a non-string landingAccess entry";
                return false;
            }
            const std::string& value = name.get<std::string>();
            if (policy_names.count(value) == 0 && endpoint_names.count(value) == 0) {
                error = "node " + node.tag + " grants unknown landing " + value;
                return false;
            }
            allowed.push_back(value);
        }
        node.landing_access = std::move(allowed);
    }

    auto check_node_landing = [&](const std::string& name) -> bool {
        if (policy_names.count(name) == 0 && endpoint_names.count(name) == 0) {
            error = "node " + node.tag + " names unknown landing " + name;
            return false;
        }
        if (node.landing_access.has_value() &&
            std::find(node.landing_access->begin(), node.landing_access->end(), name) ==
                node.landing_access->end()) {
            error =
                "node " + node.tag + " names landing " + name + " outside its landingAccess";
            return false;
        }
        return true;
    };

    if (node.landing_policy && !check_node_landing(*node.landing_policy)) return false;

    // The default exit can name an endpoint. Bare rules still resolve against
    // the declared policy, independent of the destination of unmatched traffic.
    const auto bare_policy = node.landing_policy ? node.landing_policy
                                                 : config.default_landing_policy;
    auto check_default_landing = [&]() {
        if (!bare_policy) {
            error = "node " + node.tag + " uses bare landing without a policy";
            return false;
        }
        return check_node_landing(*bare_policy);
    };

    if (node.outbound.rfind("landing:", 0) == 0) {
        std::string name = node.outbound.substr(8);
        if (!check_node_landing(name)) return false;
        node.outbound_choice = OutboundChoice::Landing;
        node.landing_policy = name;
    } else if (node.outbound == "landing") {
        if (!check_default_landing()) return false;
        node.outbound_choice = OutboundChoice::Landing;
    } else if (auto choice = parse_outbound(node.outbound)) {
        node.outbound_choice = *choice;
    } else {
        error = "bad outbound " + node.outbound + " on node " + node.tag;
        return false;
    }

    if (item.contains("rules")) {
        if (!item["rules"].is_array()) {
            error = "node " + node.tag + " has a non-array rules";
            return false;
        }
        static const std::set<std::string> kAllowedRuleKeys = {
            "outbound", "domain", "geosite", "geoip", "ip",
        };
        for (const auto& rule : item["rules"]) {
            if (!rule.is_object() || !rule.contains("outbound") ||
                !rule["outbound"].is_string()) {
                error = "node " + node.tag + " has a bad rule";
                return false;
            }
            for (auto rit = rule.begin(); rit != rule.end(); ++rit) {
                if (kAllowedRuleKeys.count(rit.key()) == 0) {
                    error = "node " + node.tag + " rule has unknown key " + rit.key();
                    return false;
                }
            }
            Rule parsed;
            auto push = [&](const char* key, const char* prefix) -> bool {
                if (!rule.contains(key)) return true;
                if (!rule[key].is_array() || rule[key].empty()) {
                    error = "node " + node.tag + " rule '" + key +
                            "' must be a non-empty string array";
                    return false;
                }
                for (const auto& line : rule[key]) {
                    if (!line.is_string() || line.get<std::string>().empty()) {
                        error = "node " + node.tag + " rule '" + key +
                                "' entries must be non-empty strings";
                        return false;
                    }
                    parsed.lines.push_back(prefix + line.get<std::string>());
                }
                return true;
            };
            if (!push("domain", "") || !push("geosite", "geosite:") ||
                !push("geoip", "geoip:") || !push("ip", "ip:")) {
                return false;
            }
            if (parsed.lines.empty()) {
                error = "node " + node.tag + " rule specifies zero matchers";
                return false;
            }
            std::string outbound = rule["outbound"].get<std::string>();
            if (outbound.rfind("landing:", 0) == 0) {
                parsed.choice = OutboundChoice::Landing;
                std::string name = outbound.substr(8);
                if (!check_node_landing(name)) return false;
                parsed.landing_name = name;
            } else if (outbound == "landing") {
                parsed.choice = OutboundChoice::Landing;
                if (!check_default_landing()) return false;
                parsed.landing_name = bare_policy;
            } else if (auto choice = parse_outbound(outbound)) {
                parsed.choice = *choice;
            } else {
                error = "bad outbound " + outbound + " on node " + node.tag;
                return false;
            }
            node.rules.push_back(std::move(parsed));
        }
    }
    return true;
}

bool Parser::parse_inbounds() {
    // Nodes (`"inbounds": []` is valid for landing-only or link-only servers).
    if (!root.contains("inbounds") || !root["inbounds"].is_array()) {
        error = "config needs an inbounds array";
        return false;
    }
    for (const auto& item : root["inbounds"]) {
        if (!item.is_object()) {
            error = "bad inbound entry";
            return false;
        }
        NodeConfig node;
        if ((item.contains("tag") && !item["tag"].is_string()) ||
            (item.contains("protocol") && !item["protocol"].is_string()) ||
            (item.contains("listen") && !item["listen"].is_string()) ||
            (item.contains("outbound") && !item["outbound"].is_string())) {
            error = "bad inbound entry";
            return false;
        }
        node.tag = item.value("tag", std::string());
        node.protocol = item.value("protocol", std::string());
        node.listen = item.value("listen", std::string());
        uint64_t nport = 0;
        if (item.contains("port") && read_u64_strict(item["port"], nport) &&
            nport >= 1 && nport <= 65535) {
            node.port = static_cast<uint16_t>(nport);
        }
        node.outbound = item.value("outbound", std::string("default"));
        if (node_tags.insert(node.tag).second == false) {
            error = "duplicate node tag " + node.tag;
            return false;
        }
        if (node.tag.empty() || node.tag.find('>') != std::string::npos ||
            node.protocol.empty() || node.port == 0) {
            error = "bad node " + node.tag;
            return false;
        }
        if (node.listen != "0.0.0.0" && node.listen != "::" &&
            node.listen != "127.0.0.1" && node.listen != "::1") {
            error = "bad listen " + node.listen;
            return false;
        }

        if (item.contains("sniff")) {
            if (!item["sniff"].is_boolean()) {
                error = "node " + node.tag + " has non-boolean sniff";
                return false;
            }
            node.sniff = item["sniff"].get<bool>();
        }

        if (item.contains("dns")) {
            auto node_dns = DnsConfig::parse(item["dns"].dump(), error);
            if (!node_dns.has_value()) return false;
            if (!validate_dns_landings(*node_dns)) return false;
            if (node_dns->listen.has_value()) {
                const uint16_t dport = node_dns->listen_port.value_or(53);
                auto ndbind = make_canonical_bind(*node_dns->listen, dport);
                if (!ndbind.has_value()) {
                    error = "bad dns listen address on node " + node.tag;
                    return false;
                }
                node_dns->listen = ndbind->canonical;
                if (!bind_tracker.add_tcp(*ndbind, "node " + node.tag + " dns", error) ||
                    !bind_tracker.add_udp(*ndbind, "node " + node.tag + " dns", error)) {
                    return false;
                }
            }
            node.dns = std::move(*node_dns);
        }

        if (!parse_node_routing(item, node)) return false;

        if (node.dns.has_value() && node.landing_access.has_value()) {
            const auto& allowed = *node.landing_access;
            const auto bare_policy = node.landing_policy ? node.landing_policy
                                                         : config.default_landing_policy;
            for (const auto& srv : node.dns->servers) {
                std::string target_name;
                if (srv.outbound == "landing" && bare_policy.has_value()) {
                    target_name = *bare_policy;
                } else if (srv.outbound.rfind("landing:", 0) == 0) {
                    target_name = srv.outbound.substr(8);
                }
                if (!target_name.empty() &&
                    std::find(allowed.begin(), allowed.end(), target_name) == allowed.end()) {
                    error = "node " + node.tag + " dns names landing " + target_name +
                            " outside its landingAccess";
                    return false;
                }
            }
        }

        json node_settings_obj = json::object();
        if (item.contains("settings")) {
            if (!item["settings"].is_object()) {
                error = "node " + node.tag + " has non-object settings";
                return false;
            }
            node_settings_obj = item["settings"];
        }
        node.settings_json = node_settings_obj.dump();

        auto nbind = make_canonical_bind(node.listen, node.port);
        if (!nbind.has_value()) {
            error = "bad listen " + node.listen;
            return false;
        }
        std::string node_tr_str = modjson::str(node_settings_obj, "transport", "network");
        for (char& ch : node_tr_str) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        const bool node_both =
            (node_tr_str == "both" || node_tr_str == "tcp,udp" || node_tr_str == "udp,tcp");
        const bool node_udp = node_both || (modjson::transport(node_settings_obj) == Transport::Udp);
        const bool node_tcp = node_both || !node_udp;
        if (node_tcp && !bind_tracker.add_tcp(*nbind, "node " + node.tag, error)) {
            return false;
        }
        if (node_udp && !bind_tracker.add_udp(*nbind, "node " + node.tag, error)) {
            return false;
        }

        if (item.contains("users")) {
            if (!item["users"].is_array()) {
                error = "node " + node.tag + " has a non-array users";
                return false;
            }
            for (const auto& user : item["users"]) {
                if (!user.is_object() || !user.contains("email") ||
                    !user["email"].is_string()) {
                    error = "node " + node.tag + " has a user without an email";
                    return false;
                }
                const std::string& email = user["email"].get<std::string>();
                if (email.empty() || email.find('>') != std::string::npos) {
                    error = "node " + node.tag + " has a user with an invalid email";
                    return false;
                }
            }
            node.accounts_json = item["users"].dump();
        }
        config.nodes.push_back(std::move(node));
    }
    return true;
}

}  // namespace kerlico::config_detail
