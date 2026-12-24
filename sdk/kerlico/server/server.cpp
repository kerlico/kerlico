#include "server.hpp"

#include <nlohmann/json.hpp>

namespace kerlico {

namespace {

using json = nlohmann::json;

std::vector<ModuleAccount> node_accounts(const NodeConfig& node, bool& external) {
    std::vector<ModuleAccount> accounts;
    auto ingest = [&](const json& users) {
        if (!users.is_array()) return;
        for (const auto& user : users) {
            if (!user.is_object()) continue;
            ModuleAccount account;
            account.email = user.value("email", std::string());
            account.password = modjson::str(user, "password", "pass");
            account.fields = user;
            accounts.push_back(std::move(account));
        }
    };
    external = !node.accounts_json.empty();
    if (external) {
        ingest(json::parse(node.accounts_json, nullptr, false));
    } else {
        json settings = json::parse(node.settings_json, nullptr, false);
        if (settings.is_object() && settings.contains("users")) {
            ingest(settings["users"]);
        } else if (settings.is_object() && settings.contains("clients")) {
            ingest(settings["clients"]);
        } else if (settings.is_object() && settings.contains("peers")) {
            ingest(settings["peers"]);
        }
    }
    return accounts;
}

json parse_object(const std::string& text) {
    json j = json::parse(text, nullptr, false);
    return j.is_object() ? j : json::object();
}

const ProtocolModule* find_inbound(const ModuleRegistry& modules, const std::string& alias,
                                   std::string& error) {
    const auto* module = modules.find(alias);
    if (module && module->make_inbound) return module;
    error = "protocol not compiled: " + alias;
    return nullptr;
}

const ProtocolModule* find_landing(const ModuleRegistry& modules, const std::string& alias,
                                   std::string& error) {
    const auto* module = modules.find(alias);
    if (module && module->make_landing) return module;
    error = "landing protocol not compiled: " + alias;
    return nullptr;
}

}  // namespace

Server::Server(const ModuleRegistry& modules) : modules_(modules) {}
Server::~Server() {
    // Drain API callbacks while the node handlers and their mutex still exist.
    api_server_.reset();
}

void Server::register_user_ops(
    const std::string& node_tag,
    std::function<bool(const std::string& email, const Settings& settings)> add_fn,
    std::function<bool(const std::string& email)> remove_fn) {
    std::lock_guard<std::mutex> lock(user_ops_mutex_);
    user_ops_[node_tag] = NodeUserOps{std::move(add_fn), std::move(remove_fn)};
}

bool Server::add_user(const std::string& node_tag, const std::string& email,
                      const Settings& settings) {
    if (node_tag.empty() || email.empty() || email.find('>') != std::string::npos) return false;
    std::function<bool(const std::string&, const Settings&)> fn;
    {
        std::lock_guard<std::mutex> lock(user_ops_mutex_);
        auto it = user_ops_.find(node_tag);
        if (it == user_ops_.end()) return false;
        fn = it->second.add;
    }
    return fn && fn(email, settings);
}

bool Server::remove_user(const std::string& node_tag, const std::string& email) {
    if (node_tag.empty() || email.empty()) return false;
    std::function<bool(const std::string&)> fn;
    {
        std::lock_guard<std::mutex> lock(user_ops_mutex_);
        auto it = user_ops_.find(node_tag);
        if (it == user_ops_.end()) return false;
        fn = it->second.remove;
    }
    return fn && fn(email);
}

void Server::install_landings(const ServerConfig& config, std::string& error) {
    auto resolver = std::make_shared<DnsResolver>(config.dns);
    outbound_.set_dns(resolver);

    for (const auto& endpoint : config.landing_endpoints) {
        json s = parse_object(endpoint.settings_json);
        const auto* module = find_landing(modules_, endpoint.protocol, error);
        if (!module) return;
        LandingSpec spec;
        spec.name = endpoint.name;
        spec.protocol = endpoint.protocol;
        spec.address = endpoint.address;
        spec.port = endpoint.port;
        spec.settings = std::move(s);
        spec.dns = resolver;
        std::string why;
        LandFn dialer = module->make_landing(spec, why);
        if (!dialer) {
            error = "landing dial setup failed: " + endpoint.name;
            return;
        }

        outbound_.add_landing_endpoint(LandingEndpoint{endpoint.name, std::move(dialer)});
    }

    for (const auto& policy : config.landing_policies) {
        outbound_.add_landing_policy({policy.name, policy.targets});
    }
    if (config.default_landing_policy.has_value()) {
        outbound_.set_default_landing_policy(*config.default_landing_policy);
    }
}

bool Server::start(const ServerConfig& config, std::string& error) {
    // 1. Ensure standalone DNS module is installed (reusing the instance created
    //    during install_landings if already configured).
    auto resolver = outbound_.dns();
    if (!resolver) {
        resolver = std::make_shared<DnsResolver>(config.dns);
        outbound_.set_dns(resolver);
    }
    if (config.dns.listen.has_value()) {
        auto listener = std::make_unique<DnsListener>(resolver);
        uint16_t lport = config.dns.listen_port.value_or(53);
        if (!listener->start(*config.dns.listen, lport)) {
            error = "dns listener failed to bind " + *config.dns.listen + ":" +
                    std::to_string(lport);
            return false;
        }
        dns_listener_ = std::move(listener);
    }

    // 1b. Enforce built-in post-rule private/loopback IP bypass in production Server
    //     (docs/architecture.md §2.3 & §4.2: private/loopback IP literals never leak to landings).
    outbound_.set_bypass_private_ip(true);

    // 2. Register per-node routing & default DNS invocation before starting nodes.
    for (const auto& node : config.nodes) {
        NodeRoute route;
        route.rules = node.rules;
        route.default_choice = node.outbound_choice;
        route.landing_policy = node.landing_policy;
        route.sniff = node.sniff;
        if (node.dns.has_value()) {
            route.dns = std::make_shared<DnsResolver>(*node.dns);
        } else {
            route.dns = resolver;
        }
        outbound_.set_node_route(node.tag, std::move(route));
    }

    // 3. Start inbound nodes.
    for (const auto& node : config.nodes) {
        const auto* module = find_inbound(modules_, node.protocol, error);
        if (!module) return false;
        InboundSpec spec;
        spec.tag = node.tag;
        spec.protocol = node.protocol;
        spec.listen = node.listen;
        spec.port = node.port;
        spec.settings = parse_object(node.settings_json);
        spec.accounts = node_accounts(node, spec.accounts_external);
        std::string why;
        auto started = module->make_inbound(spec, outbound_, stats_, why);
        if (!started) {
            error = "node " + node.tag + " failed to start";
            if (!why.empty()) error += ": " + why;
            return false;
        }
        UserOps ops = started->user_ops();
        if (ops.add || ops.remove) register_user_ops(node.tag, std::move(ops.add), std::move(ops.remove));
        nodes_.push_back(std::move(started));
    }

    // 4. Start optional gRPC management API over HTTP/2.
    if (config.api.has_value()) {
        auto api = std::make_unique<GrpcApiServer>(
            stats_,
            [this](const std::string& tag, const std::string& email, const Settings& s) {
                return this->add_user(tag, email, s);
            },
            [this](const std::string& tag, const std::string& email) {
                return this->remove_user(tag, email);
            });
        if (!api->start(config.api->listen, config.api->port)) {
            error = "api failed to bind " + config.api->listen + ":" +
                    std::to_string(config.api->port);
            return false;
        }
        api_server_ = std::move(api);
    }

    return true;
}

std::optional<ServerConfig> Server::check_config(const std::string& text,
                                                  const ModuleRegistry& modules,
                                                  std::string& error) {
    error.clear();
    std::optional<ServerConfig> config;
    try {
        config = ServerConfig::parse(text, error);
    } catch (const json::exception&) {
        // Parser diagnostics can include the contents of a landing setting.
        error = "invalid configuration value";
        return std::nullopt;
    }
    if (!config) return std::nullopt;
    for (const auto& endpoint : config->landing_endpoints) {
        if (!find_landing(modules, endpoint.protocol, error)) return std::nullopt;
    }
    for (const auto& node : config->nodes) {
        if (!find_inbound(modules, node.protocol, error)) return std::nullopt;
    }
    return config;
}

bool Server::run(const std::string& config_text, std::string& error) {
    auto config = check_config(config_text, modules_, error);
    if (!config) return false;

    install_landings(*config, error);
    if (!error.empty()) return false;

    return start(*config, error);
}

void Server::maintenance_tick() {
    (void)outbound_.prune_expired();
}

}  // namespace kerlico
