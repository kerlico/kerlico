#pragma once

#include "kerlico/server/config.hpp"
#include "kerlico/server/config/address.hpp"

#include <nlohmann/json.hpp>
#include <set>

namespace kerlico::config_detail {

using json = nlohmann::json;

bool read_u64_strict(const json& value, uint64_t& result);

// A parse owns its name indexes and bind reservations. No partial configuration
// escapes if a later section fails a cross-reference or address check.
class Parser {
public:
    Parser(const json& document, std::string& diagnostic) : root(document), error(diagnostic) {}
    std::optional<ServerConfig> parse();

private:
    bool parse_process_name();
    bool parse_landings();
    bool validate_dns_landings(const DnsConfig& dns_cfg);
    bool parse_services();
    bool parse_inbounds();
    bool parse_node_routing(const json& item, NodeConfig& node);
    bool parse_links();
    bool parse_link_addresses(const json& item, LinkConfig& link);
    bool parse_bgp();
    bool parse_forwards();
    bool validate_forwarding();

    const json& root;
    std::string& error;
    ServerConfig config;
    BindTracker bind_tracker;
    std::set<std::string> endpoint_names;
    std::set<std::string> policy_names;
    std::set<std::string> node_tags;
    std::set<std::string> link_names;
};

}  // namespace kerlico::config_detail
