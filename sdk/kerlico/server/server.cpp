#include "server.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

namespace kerlico {

void apply_process_name(std::string_view name, int argc, char** argv) noexcept {
    if (name.empty()) return;
#if defined(__linux__)
    char comm[16]{};
    std::memcpy(comm, name.data(), std::min<size_t>(name.size(), 15));
    (void)::prctl(PR_SET_NAME, comm, 0, 0, 0);
#elif defined(__APPLE__)
    char comm[64]{};
    std::memcpy(comm, name.data(), std::min<size_t>(name.size(), 63));
    (void)::pthread_setname_np(comm);
#endif
    if (argc > 0 && argv != nullptr && argv[0] != nullptr) {
        const size_t avail = std::strlen(argv[0]);
        if (avail > 0) {
            const size_t copy_n = std::min(avail, name.size());
            std::memcpy(argv[0], name.data(), copy_n);
            if (copy_n < avail) {
                std::memset(argv[0] + copy_n, '\0', avail - copy_n);
            }
        }
    }
}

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

const ProtocolModule* find_link(const ModuleRegistry& modules, const std::string& alias,
                                std::string& error) {
    const auto* module = modules.find(alias);
    if (module && module->make_link) return module;
    error = "link protocol not compiled: " + alias;
    return nullptr;
}

LinkSpec make_link_spec_from_config(const LinkConfig& link) {
    LinkSpec spec;
    spec.name = link.name;
    spec.protocol = link.protocol;
    spec.mode = link.mode;
    spec.address = link.address;
    spec.listen = link.listen;
    spec.port = link.port;
    spec.listen_port = link.listen_port;
    spec.via = link.via;
    spec.streams = link.streams;
    spec.streams_explicit = link.streams_explicit;
    spec.mtu = link.mtu;
    spec.probe_interval_ms = link.probe_interval_ms;
    spec.probe_timeout_ms = link.probe_timeout_ms;
    spec.fast_failover_ms = link.fast_failover_ms;
    spec.fast_failover_explicit = link.fast_failover_explicit;
    spec.p2p_enabled = link.p2p.has_value() && link.p2p->enabled;
    spec.reliability = link.reliability;
    spec.allow_from = link.allow_from;
    spec.settings = parse_object(link.settings_json);
    return spec;
}

bool convert_prefix_rules(const std::vector<BgpPrefixRuleConfig>& in,
                          std::vector<bgp::PrefixRule>& out,
                          std::string& error) {
    out.clear();
    out.reserve(in.size());
    for (const auto& r : in) {
        std::string why;
        auto cidr = bgp::parse_strict_cidr(r.cidr, &why);
        if (!cidr.has_value()) {
            error = why;
            return false;
        }
        out.emplace_back(*cidr, r.max_length);
    }
    return true;
}

std::optional<bgp::RouterConfig> build_bgp_router_config(
    const BgpServerConfig& src,
    bool forward_client_enabled,
    const std::map<std::string, LinkDefaults>& link_defaults,
    std::string& error) {
    bgp::RouterConfig cfg;
    cfg.asn = src.asn;
    auto rid = ip_stack::IpAddr::parse(src.router_id);
    if (!rid.has_value()) {
        error = "bad bgp routerId";
        return std::nullopt;
    }
    cfg.router_id = *rid;
    cfg.max_paths = src.max_paths;
    cfg.route_maps = src.route_maps;
    cfg.forward_client_enabled = forward_client_enabled;

    cfg.tun.enabled = src.tun.enabled;
    cfg.tun.name = src.tun.name;
    cfg.tun.mtu = src.tun.mtu;
    cfg.tun.initcwnd = src.tun.initcwnd;
    cfg.tun.initrwnd = src.tun.initrwnd;
    cfg.transit_tcp_pep = src.transit_tcp_pep;
    for (const auto& addr_text : src.tun.addresses) {
        std::string why;
        auto parsed = bgp::parse_interface_cidr(addr_text, &why);
        if (!parsed.has_value()) {
            error = why;
            return std::nullopt;
        }
        cfg.tun.addresses.push_back(*parsed);
    }

    for (const auto& net_text : src.networks) {
        std::string why;
        auto parsed = bgp::parse_strict_cidr(net_text, &why);
        if (!parsed.has_value()) {
            error = why;
            return std::nullopt;
        }
        cfg.networks.push_back(*parsed);
    }

    cfg.listen = src.listen;
    cfg.listen_port = src.listen_port;

    for (const auto& nb : src.neighbors) {
        bgp::LinkNeighborConfig dst;
        dst.link = nb.link;
        dst.remote_asn = nb.remote_asn;

        LinkDefaults defs{};
        auto dit = link_defaults.find(nb.link);
        if (dit != link_defaults.end()) defs = dit->second;

        const bool explicit_ka = (nb.keepalive_sec > 0);
        const bool explicit_ht = (nb.hold_time_sec > 0);
        dst.timers_explicit = explicit_ka || explicit_ht;
        if (explicit_ka && explicit_ht) {
            dst.keepalive_sec = nb.keepalive_sec;
            dst.hold_time_sec = nb.hold_time_sec;
        } else if (explicit_ka) {
            dst.keepalive_sec = nb.keepalive_sec;
            const uint32_t ht = std::min<uint32_t>(65535u, uint32_t(nb.keepalive_sec) * 3u);
            dst.hold_time_sec = static_cast<uint16_t>(std::max<uint32_t>(ht, nb.keepalive_sec + 1u));
        } else if (explicit_ht) {
            dst.hold_time_sec = nb.hold_time_sec;
            dst.keepalive_sec = std::max<uint16_t>(1, static_cast<uint16_t>(nb.hold_time_sec / 3));
        } else {
            dst.keepalive_sec = defs.bgp_keepalive_sec;
            dst.hold_time_sec = defs.bgp_hold_time_sec;
        }

        if (!convert_prefix_rules(nb.allow_in_prefixes, dst.allow_in_prefixes, error) ||
            !convert_prefix_rules(nb.allow_out_prefixes, dst.allow_out_prefixes, error)) {
            return std::nullopt;
        }
        dst.max_prefixes = nb.max_prefixes;
        dst.local_pref = nb.local_pref;
        dst.local_pref_explicit = nb.local_pref_explicit;
        if (nb.local_role.has_value()) {
            dst.local_role = bgp::parse_bgp_role(*nb.local_role);
            if (!dst.local_role.has_value()) {
                error = "bgp neighbor " + nb.link + " has unknown localRole";
                return std::nullopt;
            }
        }
        dst.strict_role = nb.strict_role;
        dst.route_reflector_client = nb.route_reflector_client;
        dst.add_path = nb.add_path;
        dst.add_path_max = nb.add_path_max;
        dst.import_policy = nb.import_policy;
        dst.export_policy = nb.export_policy;
        dst.aigp = nb.aigp;
        dst.telemetry_routing = nb.telemetry_routing;
        dst.strict_rpf = nb.strict_rpf;
        dst.link_cost_us = nb.link_cost_us;
        if (nb.next_hop_v4.has_value()) dst.next_hop_v4 = ip_stack::IpAddr::parse(*nb.next_hop_v4);
        if (nb.next_hop_v6.has_value()) dst.next_hop_v6 = ip_stack::IpAddr::parse(*nb.next_hop_v6);
        cfg.neighbors.push_back(std::move(dst));
    }

    for (const auto& ext : src.external_neighbors) {
        bgp::ExternalNeighborConfig dst;
        dst.address = ext.address;
        dst.port = ext.port;
        dst.passive = ext.passive;
        dst.remote_asn = ext.remote_asn;
        dst.keepalive_sec = ext.keepalive_sec;
        dst.hold_time_sec = ext.hold_time_sec;
        dst.timers_explicit = true;
        if (!convert_prefix_rules(ext.allow_in_prefixes, dst.allow_in_prefixes, error) ||
            !convert_prefix_rules(ext.allow_out_prefixes, dst.allow_out_prefixes, error)) {
            return std::nullopt;
        }
        dst.max_prefixes = ext.max_prefixes;
        dst.local_pref = ext.local_pref;
        dst.local_pref_explicit = ext.local_pref_explicit;
        if (ext.local_role.has_value()) {
            dst.local_role = bgp::parse_bgp_role(*ext.local_role);
            if (!dst.local_role.has_value()) {
                error = "bgp externalNeighbor " + ext.address + " has unknown localRole";
                return std::nullopt;
            }
        }
        dst.strict_role = ext.strict_role;
        dst.route_reflector_client = ext.route_reflector_client;
        dst.add_path = ext.add_path;
        dst.add_path_max = ext.add_path_max;
        dst.import_policy = ext.import_policy;
        dst.export_policy = ext.export_policy;
        dst.aigp = ext.aigp;
        dst.telemetry_routing = ext.telemetry_routing;
        dst.strict_rpf = ext.strict_rpf;
        dst.link_cost_us = ext.link_cost_us;
        if (ext.next_hop_v4.has_value()) dst.next_hop_v4 = ip_stack::IpAddr::parse(*ext.next_hop_v4);
        if (ext.next_hop_v6.has_value()) dst.next_hop_v6 = ip_stack::IpAddr::parse(*ext.next_hop_v6);
        cfg.external_neighbors.push_back(std::move(dst));
    }

    if (!bgp::validate_router_config(cfg, error)) {
        return std::nullopt;
    }
    return cfg;
}

bool validate_links_and_bgp(const ServerConfig& config,
                            const ModuleRegistry& modules,
                            std::map<std::string, LinkDefaults>& defaults_out,
                            std::optional<bgp::RouterConfig>& bgp_out,
                            std::string& error) {
    defaults_out.clear();
    bgp_out.reset();
    for (const auto& link : config.links) {
        const auto* module = find_link(modules, link.protocol, error);
        if (!module) return false;
        LinkSpec spec = make_link_spec_from_config(link);
        LinkDefaults defs{};
        if (module->validate_link) {
            std::string why;
            bool valid = false;
            try {
                valid = module->validate_link(spec, &defs, why);
            } catch (...) {
                error = "link " + link.name + " invalid";
                return false;
            }
            if (!valid) {
                error = "link " + link.name + " invalid";
                if (!why.empty()) error += ": " + why;
                return false;
            }
        }
        if (link.streams_explicit && link.streams == 0) {
            defs.bgp_keepalive_sec = 60;
            defs.bgp_hold_time_sec = 180;
        }
        defaults_out[link.name] = defs;
    }
    if (config.bgp.has_value()) {
        const bool want_forward_client = !config.forwards.empty();
        bgp_out = build_bgp_router_config(*config.bgp, want_forward_client, defaults_out, error);
        if (!bgp_out.has_value()) return false;
    }
    return true;
}

}  // namespace

Server::Server(const ModuleRegistry& modules) : modules_(modules) {}
Server::~Server() { stop(); }

void Server::set_overlay_options(bgp::OverlayRouter::Options options) {
    overlay_options_ = std::move(options);
}

bool Server::has_active_services() const noexcept {
    return api_server_ != nullptr || !port_forwards_.empty() || !dns_listeners_.empty() ||
           !nodes_.empty() || overlay_router_ != nullptr || !links_.empty() ||
           !p2p_coordinators_.empty() || p2p_assist_server_ != nullptr;
}

void Server::stop() {
    // API callbacks can borrow nodes through user_ops_. Drain them first.
    api_server_.reset();
    // Forwarders and listeners can submit overlay work until they stop.
    for (auto& [_, fwd] : port_forwards_) {
        if (fwd.manager) fwd.manager->stop();
    }
    port_forwards_.clear();
    for (auto& listener : dns_listeners_) {
        if (listener) listener->stop();
    }
    dns_listeners_.clear();
    nodes_.clear();
    {
        std::lock_guard<std::mutex> lock(user_ops_mutex_);
        user_ops_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(overlay_state_mutex_);
        overlay_active_ = false;
        underlay_endpoint_hosts_.clear();
    }
    // Withdraw routes and fence router callbacks while peer links still exist.
    if (overlay_router_) {
        overlay_router_->stop();
    }
    // Cancel pending coordinator I/O before waiting for link workers.
    for (auto& [name, coord] : p2p_coordinators_) {
        if (coord) coord->stop();
    }
    for (auto& [name, link] : links_) {
        if (link) link->stop();
    }
    links_.clear();
    link_configs_.clear();
    p2p_coordinators_.clear();
    if (p2p_assist_server_) {
        p2p_assist_server_->stop();
        p2p_assist_server_.reset();
    }
    // Link callbacks can still reference the stopped router until link shutdown completes.
    overlay_router_.reset();
    active_config_.reset();
}

std::shared_ptr<PeerLink> Server::peer_link(const std::string& name) const {
    auto it = links_.find(name);
    return it != links_.end() ? it->second : nullptr;
}

std::shared_ptr<P2pPunchCoordinator> Server::p2p_coordinator(const std::string& link_name) const {
    auto it = p2p_coordinators_.find(link_name);
    return it != p2p_coordinators_.end() ? it->second : nullptr;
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
    error.clear();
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
        LandFn dialer;
        try {
            dialer = module->make_landing(spec, why);
        } catch (...) {
            dialer = {};
        }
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

std::vector<ip_stack::IpAddr> Server::resolve_protected_underlay_endpoints(
    const std::vector<ip_stack::IpAddr>& base,
    const std::vector<std::string>& hosts,
    const std::vector<std::shared_ptr<P2pPunchCoordinator>>& coords) const {
    std::vector<ip_stack::IpAddr> out = base;
    auto push_unique = [&](const ip_stack::IpAddr& ip) {
        if (!ip.valid() || bgp::is_loopback_addr(ip) || bgp::is_unspecified_addr(ip)) return;
        if (std::find(out.begin(), out.end(), ip) == out.end()) {
            out.push_back(ip);
        }
    };

    auto resolver = outbound_.dns();
    for (const auto& host : hosts) {
        std::string clean_host = host;
        if (clean_host.size() >= 2 && clean_host.front() == '[' && clean_host.back() == ']') {
            clean_host = clean_host.substr(1, clean_host.size() - 2);
        }
        if (auto literal = ip_stack::IpAddr::parse(clean_host)) {
            push_unique(*literal);
            continue;
        }
        if (resolver) {
            try {
                ResolvedAddresses resolved = resolver->resolve(clean_host);
                for (const auto& v4 : resolved.v4) {
                    if (auto ip = ip_stack::IpAddr::parse(v4)) push_unique(*ip);
                }
                for (const auto& v6 : resolved.v6) {
                    if (auto ip = ip_stack::IpAddr::parse(v6)) push_unique(*ip);
                }
            } catch (...) {
            }
        }
    }
    for (const auto& coord : coords) {
        if (!coord) continue;
        if (auto peer_ep = coord->last_peer_endpoint(); peer_ep.has_value()) {
            if (auto ip = ip_stack::IpAddr::parse(peer_ep->address)) {
                push_unique(*ip);
            }
        }
    }
    return out;
}

std::vector<ip_stack::IpAddr> Server::collect_protected_underlay_endpoints() const {
    std::vector<std::shared_ptr<P2pPunchCoordinator>> coords;
    coords.reserve(p2p_coordinators_.size());
    for (const auto& [link_name, coord] : p2p_coordinators_) {
        (void)link_name;
        if (coord) coords.push_back(coord);
    }
    return resolve_protected_underlay_endpoints(
        overlay_options_.protected_endpoints, underlay_endpoint_hosts_, coords);
}

bool Server::start(const ServerConfig& config, std::string& error) {
    error.clear();
    std::map<std::string, LinkDefaults> link_defaults;
    std::optional<bgp::RouterConfig> bgp_cfg;
    if (!validate_links_and_bgp(config, modules_, link_defaults, bgp_cfg, error)) {
        return false;
    }

    if (has_active_services()) {
        stop();
    }

    struct StartupRollback {
        Server* self;
        bool committed{false};
        ~StartupRollback() {
            if (!committed) self->stop();
        }
    } rollback{this};

    // Reuse the resolver captured by the landing dialers.
    auto resolver = outbound_.dns();
    if (!resolver) {
        resolver = std::make_shared<DnsResolver>(config.dns);
        outbound_.set_dns(resolver);
    }

    // Apply the private-address guard after node rules select an exit.
    outbound_.set_bypass_private_ip(true);

    // Install node routes before starting any producers of outbound traffic.
    std::vector<std::pair<const NodeConfig*, std::shared_ptr<DnsResolver>>> node_dns_to_listen;
    for (const auto& node : config.nodes) {
        NodeRoute route;
        route.rules = node.rules;
        route.default_choice = node.outbound_choice;
        route.landing_policy = node.landing_policy;
        route.sniff = node.sniff;
        if (node.dns.has_value()) {
            route.dns = std::make_shared<DnsResolver>(*node.dns);
            if (node.dns->listen.has_value()) {
                node_dns_to_listen.emplace_back(&node, route.dns);
            }
        } else {
            route.dns = resolver;
        }
        outbound_.set_node_route(node.tag, std::move(route));
    }

    if (config.p2p_assist.has_value() && config.p2p_assist->enabled) {
        auto assist = std::make_unique<P2pAssistServer>(*config.p2p_assist);
        std::string why;
        if (!assist->start(why)) {
            error = "p2pAssist failed to start";
            if (!why.empty()) error += ": " + why;
            return false;
        }
        p2p_assist_server_ = std::move(assist);
    }

    std::vector<std::string> local_tun_ips;
    if (bgp_cfg.has_value()) {
        for (const auto& cidr : bgp_cfg->effective_local_addresses()) {
            if (cidr.network.valid()) {
                local_tun_ips.push_back(cidr.network.to_string());
            }
        }
    }

    for (const auto& link : config.links) {
        const auto* module = find_link(modules_, link.protocol, error);
        if (!module) return false;
        LinkSpec spec = make_link_spec_from_config(link);
        const LinkDefaults defs = link_defaults[link.name];
        const uint8_t effective_streams = link.streams_explicit ? link.streams : defs.streams;
        const bool low_lowat = (effective_streams == 0);
        if (spec.p2p_enabled) {
            P2pPunchCoordinator::FallbackDialFn fallback_fn;
            if (spec.mode == LinkMode::Dial && !link.address.empty() && link.port != 0) {
                const std::string fb_host = link.address;
                const uint16_t fb_port = link.port;
                fallback_fn = [this, fb_host, fb_port, low_lowat](std::string& ferr) {
                    return outbound_.dial_direct_tcp_stream(fb_host, fb_port, low_lowat, ferr);
                };
            }
            LinkP2pConfig p2p_cfg = *link.p2p;
            p2p_cfg.excluded_local_addresses.insert(
                p2p_cfg.excluded_local_addresses.end(),
                local_tun_ips.begin(), local_tun_ips.end());
            auto coord = std::make_shared<P2pPunchCoordinator>(
                std::move(p2p_cfg),
                spec.mode == LinkMode::Dial ? P2pPunchRole::Dial : P2pPunchRole::Listen,
                resolver, low_lowat, std::move(fallback_fn));
            std::string why;
            if (!coord->init(why)) {
                error = "link " + link.name + " p2p setup failed: " + why;
                return false;
            }
            spec.cancel_io = [coord]() { coord->stop(); };
            if (spec.mode == LinkMode::Dial) {
                spec.dial = [coord](const std::string&, std::string& derr) {
                    return coord->dial_stream(derr);
                };
            } else {
                spec.accept = [coord](std::string& aerr) {
                    return coord->accept_stream(aerr);
                };
            }
            p2p_coordinators_[link.name] = std::move(coord);
        } else if (spec.mode == LinkMode::Dial || spec.mode == LinkMode::Both) {
            if (link.via.has_value()) {
                const std::string via_ref = *link.via;
                spec.via_endpoints = outbound_.list_landing_endpoints(via_ref);
                const Destination dst{link.address, link.port, Transport::Tcp};
                spec.dial = [this, via_ref, dst](const std::string& pinned, std::string& derr) {
                    return outbound_.dial_landing_stream(via_ref, dst, pinned, derr);
                };
            } else {
                const std::string host = link.address;
                const uint16_t port = link.port;
                spec.dial = [this, host, port, low_lowat](const std::string&, std::string& derr) {
                    return outbound_.dial_direct_tcp_stream(host, port, low_lowat, derr);
                };
            }
        }
        std::string why;
        std::unique_ptr<PeerLink> started;
        try {
            started = module->make_link(spec, stats_, why);
        } catch (...) {
            started.reset();
            why.clear();
        }
        if (!started) {
            error = "link " + link.name + " failed to start";
            if (!why.empty()) error += ": " + why;
            return false;
        }
        links_[link.name] = std::shared_ptr<PeerLink>(std::move(started));
        link_configs_[link.name] = link;
    }

    // Attach neighbors before accepting traffic that depends on overlay routes.
    if (bgp_cfg.has_value()) {
        std::vector<std::string> hosts;
        for (const auto& link : config.links) {
            if ((link.mode == LinkMode::Dial || link.mode == LinkMode::Both) &&
                !link.via.has_value() && !link.address.empty()) {
                hosts.push_back(link.address);
            }
            if (link.p2p.has_value() && link.p2p->enabled) {
                if (!link.p2p->assist_address.empty()) {
                    hosts.push_back(link.p2p->assist_address);
                }
                for (const auto& mep : link.p2p->mapped_endpoints) {
                    std::string mhost;
                    uint16_t mport = 0;
                    if (split_p2p_endpoint_host_port(mep, mhost, mport) && !mhost.empty()) {
                        hosts.push_back(std::move(mhost));
                    }
                }
            }
        }
        for (const auto& ep : config.landing_endpoints) {
            if (!ep.address.empty()) hosts.push_back(ep.address);
        }
        auto add_dns_upstreams = [&](const DnsConfig& dcfg) {
            for (const auto& ds : dcfg.servers) {
                if (ds.outbound != "landing" &&
                    ds.outbound.rfind("landing:", 0) != 0 && !ds.address.empty()) {
                    hosts.push_back(ds.address);
                }
            }
        };
        add_dns_upstreams(config.dns);
        for (const auto& node : config.nodes) {
            if (node.dns.has_value()) add_dns_upstreams(*node.dns);
        }
        for (const auto& ext : bgp_cfg->external_neighbors) {
            if (!ext.address.empty()) hosts.push_back(ext.address);
        }

        underlay_endpoint_hosts_ = std::move(hosts);
        bgp::OverlayRouter::Options opts = overlay_options_;
        opts.protected_endpoints = collect_protected_underlay_endpoints();

        // Store the router before attaching links so rollback always stops
        // links before destroying the router instance.
        overlay_router_ = std::make_unique<bgp::OverlayRouter>(*bgp_cfg, std::move(opts));
        for (const auto& nb : bgp_cfg->neighbors) {
            auto lit = links_.find(nb.link);
            if (lit == links_.end() || !lit->second) {
                error = "bgp neighbor references missing link " + nb.link;
                return false;
            }
            lit->second->set_telemetry_enabled(nb.aigp && nb.telemetry_routing);
            std::string why;
            if (!overlay_router_->add_peer_link(nb.link, lit->second, why)) {
                error = "bgp failed to attach link " + nb.link;
                if (!why.empty()) error += ": " + why;
                return false;
            }
        }
        std::string why;
        if (!overlay_router_->start(why)) {
            error = "bgp router failed to start";
            if (!why.empty()) error += ": " + why;
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(overlay_state_mutex_);
            overlay_active_ = true;
        }
    }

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
        std::unique_ptr<InboundNode> started;
        try {
            started = module->make_inbound(spec, outbound_, stats_, why);
        } catch (...) {
            started.reset();
            why.clear();
        }
        if (!started) {
            error = "node " + node.tag + " failed to start";
            if (!why.empty()) error += ": " + why;
            return false;
        }
        auto [nit, _] = nodes_.emplace(node.tag, ActiveNode{node, std::move(started)});
        UserOps ops = nit->second.node->user_ops();
        if (ops.add || ops.remove) {
            register_user_ops(node.tag, std::move(ops.add), std::move(ops.remove));
        }
    }

    if (config.dns.listen.has_value()) {
        auto listener = std::make_unique<DnsListener>(resolver);
        uint16_t lport = config.dns.listen_port.value_or(53);
        if (!listener->start(*config.dns.listen, lport)) {
            error = "dns listener failed to bind " + *config.dns.listen + ":" +
                    std::to_string(lport);
            return false;
        }
        dns_listeners_.push_back(std::move(listener));
    }
    for (const auto& [node_cfg, node_resolver] : node_dns_to_listen) {
        auto listener = std::make_unique<DnsListener>(node_resolver);
        const uint16_t lport = node_cfg->dns->listen_port.value_or(53);
        if (!listener->start(*node_cfg->dns->listen, lport)) {
            error = "node " + node_cfg->tag + " dns listener failed to bind " +
                    *node_cfg->dns->listen + ":" + std::to_string(lport);
            return false;
        }
        dns_listeners_.push_back(std::move(listener));
    }

    if (!config.forwards.empty()) {
        if (!overlay_router_ || !overlay_router_->has_forward_client_stack()) {
            error = "forwards require an active bgp forward client stack";
            return false;
        }
        for (const auto& rule : config.forwards) {
            auto pf = std::make_unique<PortForwardManager>(*overlay_router_, resolver, stats_);
            std::string why;
            if (!pf->start({rule}, why)) {
                error = why;
                return false;
            }
            port_forwards_.emplace(rule.tag, ActiveForward{rule, std::move(pf)});
        }
    }

    active_config_ = config;

    // Expose management operations only after the configured nodes are ready.
    if (config.api.has_value()) {
        std::string api_token = config.api->token;
        if (!config.api->token_file.empty()) {
            std::string tok_err;
            if (!load_api_token_file(config.api->token_file, api_token, tok_err)) {
                error = tok_err;
                return false;
            }
        }
        auto api = std::make_unique<GrpcApiServer>(
            stats_,
            [this](const std::string& tag, const std::string& email, const Settings& s) {
                return this->add_user(tag, email, s);
            },
            [this](const std::string& tag, const std::string& email) {
                return this->remove_user(tag, email);
            },
            [this](const std::string& section) {
                return this->status_json(section);
            },
            [this](const std::string& cfg_json, const std::string& cfg_path) {
                if (!cfg_json.empty()) return this->reload(cfg_json);
                return this->reload_from_file(cfg_path);
            },
            std::move(api_token), config.api->allow_cidrs);
        if (!api->start(config.api->listen, config.api->port)) {
            error = "api failed to bind " + config.api->listen + ":" +
                    std::to_string(config.api->port);
            return false;
        }
        api_server_ = std::move(api);
    }

    rollback.committed = true;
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
    std::map<std::string, LinkDefaults> link_defaults;
    std::optional<bgp::RouterConfig> bgp_cfg;
    if (!validate_links_and_bgp(*config, modules, link_defaults, bgp_cfg, error)) {
        return std::nullopt;
    }
    return config;
}

bool Server::run(const std::string& config_text, std::string& error) {
    auto config = check_config(config_text, modules_, error);
    if (!config) return false;

    if (config->process_name.has_value()) {
        apply_process_name(*config->process_name);
    }

    install_landings(*config, error);
    if (!error.empty()) return false;

    return start(*config, error);
}

void Server::set_config_path(std::string path) {
    std::lock_guard<std::mutex> lock(reload_mutex_);
    config_path_ = std::move(path);
}

namespace {

const char* link_health_str(LinkHealthState st) noexcept {
    switch (st) {
        case LinkHealthState::Binding: return "binding";
        case LinkHealthState::Ready: return "ready";
        case LinkHealthState::NoData: return "no_data";
        case LinkHealthState::Recovering: return "recovering";
        case LinkHealthState::Down:
        default: return "down";
    }
}

std::string format_cidr(const ip_stack::IpCidr& cidr) {
    return cidr.network.to_string() + "/" + std::to_string(cidr.prefix);
}

const char* bgp_fsm_str(bgp::BgpFsmState st) noexcept {
    switch (st) {
        case bgp::BgpFsmState::Idle: return "idle";
        case bgp::BgpFsmState::Connect: return "connect";
        case bgp::BgpFsmState::OpenSent: return "open_sent";
        case bgp::BgpFsmState::OpenConfirm: return "open_confirm";
        case bgp::BgpFsmState::Established: return "established";
        default: return "unknown";
    }
}

const char* fib_disp_str(bgp::FibDisposition d) noexcept {
    switch (d) {
        case bgp::FibDisposition::LocalTun: return "local";
        case bgp::FibDisposition::PeerLink: return "peer_link";
        case bgp::FibDisposition::HostGateway: return "host_gateway";
        case bgp::FibDisposition::Drop:
        default: return "drop";
    }
}

bool forward_config_equal(const ForwardConfig& a, const ForwardConfig& b) noexcept {
    if (a.tag != b.tag || a.listen != b.listen || a.transport != b.transport ||
        a.target != b.target || a.target_port != b.target_port ||
        a.target_port_mode != b.target_port_mode ||
        a.port_ranges.size() != b.port_ranges.size()) {
        return false;
    }
    for (size_t i = 0; i < a.port_ranges.size(); ++i) {
        if (a.port_ranges[i].start != b.port_ranges[i].start ||
            a.port_ranges[i].end != b.port_ranges[i].end) {
            return false;
        }
    }
    return true;
}

const char* link_mode_str(LinkMode mode) noexcept {
    switch (mode) {
        case LinkMode::Listen: return "listen";
        case LinkMode::Both: return "both";
        case LinkMode::Dial:
        default: return "dial";
    }
}

const char* link_active_role_str(LinkActiveRole role) noexcept {
    switch (role) {
        case LinkActiveRole::Dialer: return "dialer";
        case LinkActiveRole::Listener: return "listener";
        case LinkActiveRole::None:
        default: return "none";
    }
}

bool link_config_equal(const LinkConfig& a, const LinkConfig& b) noexcept {
    if (a.name != b.name || a.protocol != b.protocol || a.mode != b.mode ||
        a.port != b.port || a.listen_port != b.listen_port ||
        a.address != b.address || a.listen != b.listen ||
        a.via != b.via || a.streams != b.streams ||
        a.streams_explicit != b.streams_explicit || a.mtu != b.mtu ||
        a.probe_interval_ms != b.probe_interval_ms ||
        a.probe_timeout_ms != b.probe_timeout_ms ||
        a.fast_failover_ms != b.fast_failover_ms ||
        a.fast_failover_explicit != b.fast_failover_explicit ||
        a.allow_from != b.allow_from || a.settings_json != b.settings_json) {
        return false;
    }
    if (a.p2p.has_value() != b.p2p.has_value()) return false;
    if (a.p2p.has_value()) {
        const auto& pa = *a.p2p;
        const auto& pb = *b.p2p;
        if (pa.enabled != pb.enabled || pa.assist_address != pb.assist_address ||
            pa.assist_port != pb.assist_port || pa.secret_file != pb.secret_file ||
            pa.bind_address != pb.bind_address || pa.bind_port != pb.bind_port ||
            pa.enable_ipv6 != pb.enable_ipv6 || pa.bind_address_v6 != pb.bind_address_v6 ||
            pa.bind_port_v6 != pb.bind_port_v6 ||
            pa.mapped_endpoints != pb.mapped_endpoints) {
            return false;
        }
    }
    if (a.reliability.has_value() != b.reliability.has_value()) return false;
    if (a.reliability.has_value()) {
        const auto& ra = *a.reliability;
        const auto& rb = *b.reliability;
        if (ra.enabled != rb.enabled || ra.mode != rb.mode ||
            ra.window_ms != rb.window_ms || ra.flush_ms != rb.flush_ms ||
            ra.jitter_buffer_ms != rb.jitter_buffer_ms ||
            ra.data_shards != rb.data_shards ||
            ra.parity_shards != rb.parity_shards ||
            ra.small_packet_bytes != rb.small_packet_bytes ||
            ra.stripe_landings != rb.stripe_landings) {
            return false;
        }
    }
    return true;
}

Settings json_account_to_settings(const ModuleAccount& acc) {
    Settings s;
    if (!acc.password.empty()) s["password"] = acc.password;
    if (acc.fields.is_object()) {
        for (auto it = acc.fields.begin(); it != acc.fields.end(); ++it) {
            if (it.key() == "email") continue;
            if (it.value().is_string()) {
                s[it.key()] = it.value().get<std::string>();
            } else if (it.value().is_boolean()) {
                s[it.key()] = it.value().get<bool>() ? "true" : "false";
            } else if (it.value().is_number_integer()) {
                s[it.key()] = std::to_string(it.value().get<int64_t>());
            } else if (it.value().is_number_unsigned()) {
                s[it.key()] = std::to_string(it.value().get<uint64_t>());
            }
        }
    }
    return s;
}

std::optional<std::string> read_regular_config_file(const std::string& path, std::string& error) {
    if (path.empty() || path.find('\0') != std::string::npos) {
        error = "invalid config path";
        return std::nullopt;
    }
    constexpr off_t kMaxConfigBytes = 32 * 1024 * 1024;
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        error = "cannot open config file";
        return std::nullopt;
    }
    struct FdGuard {
        int fd;
        ~FdGuard() { ::close(fd); }
    } guard{fd};
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > kMaxConfigBytes) {
        error = "config path is not a readable regular file";
        return std::nullopt;
    }
    std::string out;
    if (st.st_size > 0) out.reserve(static_cast<size_t>(st.st_size));
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (out.size() + static_cast<size_t>(n) > static_cast<size_t>(kMaxConfigBytes)) {
                error = "config file exceeds maximum size";
                return std::nullopt;
            }
            out.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        error = "failed reading config file";
        return std::nullopt;
    }
    return out;
}

}  // namespace

std::string Server::status_json(const std::string& section) const {
    std::lock_guard<std::mutex> lock(reload_mutex_);
    const bool all = section.empty() || section == "all";
    json root = json::object();
    root["reloadGeneration"] = reload_generation_.load(std::memory_order_acquire);

    if (all || section == "nodes") {
        json nodes_arr = json::array();
        for (const auto& [tag, active] : nodes_) {
            json n = json::object();
            n["tag"] = tag;
            n["protocol"] = active.config.protocol;
            n["listen"] = active.config.listen;
            n["port"] = active.config.port;
            n["outbound"] = active.config.outbound;
            bool ext = false;
            n["userCount"] = node_accounts(active.config, ext).size();
            nodes_arr.push_back(std::move(n));
        }
        root["nodes"] = std::move(nodes_arr);
    }

    if (all || section == "links") {
        json links_arr = json::array();
        for (const auto& [name, link] : links_) {
            json l = json::object();
            l["name"] = name;
            if (auto cit = link_configs_.find(name); cit != link_configs_.end()) {
                l["protocol"] = cit->second.protocol;
                l["mode"] = link_mode_str(cit->second.mode);
            }
            if (link) {
                const LinkMetrics m = link->metrics();
                l["state"] = link_health_str(m.state);
                l["activeRole"] = link_active_role_str(m.active_role);
                l["controlUp"] = m.control_up;
                l["dataReady"] = m.data_ready;
                l["congested"] = m.congested;
                l["activeDataSlots"] = m.active_data_slots;
                l["dataRttUs"] = m.data_rtt_us;
                l["controlRttUs"] = m.control_rtt_us;
                l["txPackets"] = m.tx_packets;
                l["rxPackets"] = m.rx_packets;
                l["txQueueDrops"] = m.tx_queue_drops;
                l["slotStalls"] = m.slot_stalls;
                l["slotRebinds"] = m.slot_rebinds;
            }
            links_arr.push_back(std::move(l));
        }
        root["links"] = std::move(links_arr);
    }

    if (all || section == "bgp" || section == "routes") {
        json bgp_obj = json::object();
        bgp_obj["enabled"] = (overlay_router_ != nullptr);
        if (overlay_router_) {
            if (active_config_.has_value() && active_config_->bgp.has_value()) {
                bgp_obj["asn"] = active_config_->bgp->asn;
                bgp_obj["routerId"] = active_config_->bgp->router_id;
                bgp_obj["networks"] = active_config_->bgp->networks;
            }
            if (auto v4 = overlay_router_->local_overlay_ipv4()) {
                bgp_obj["localIpv4"] = v4->to_string();
            }
            if (auto v6 = overlay_router_->local_overlay_ipv6()) {
                bgp_obj["localIpv6"] = v6->to_string();
            }
            if (auto fib = overlay_router_->current_fib()) {
                bgp_obj["fibGeneration"] = fib->generation();
            }
            if (const auto* eng = overlay_router_->engine()) {
                if (all || section == "bgp") {
                    json nbs = json::array();
                    for (const auto& nb : eng->neighbor_snapshots()) {
                        json item = json::object();
                        item["id"] = nb.id;
                        if (!nb.link_name.empty()) item["link"] = nb.link_name;
                        if (!nb.remote_address.empty()) item["remoteAddress"] = nb.remote_address;
                        item["remoteAsn"] = nb.remote_asn;
                        item["state"] = bgp_fsm_str(nb.fsm_state);
                        item["linkDataReady"] = nb.link_data_ready;
                        item["acceptedV4"] = nb.accepted_prefixes_v4;
                        item["acceptedV6"] = nb.accepted_prefixes_v6;
                        item["exported"] = nb.exported_prefixes;
                        item["updatesReceived"] = nb.updates_received;
                        item["updatesSent"] = nb.updates_sent;
                        item["notificationsSent"] = nb.notifications_sent;
                        item["notificationsReceived"] = nb.notifications_received;
                        item["routeLeaksRejected"] = nb.route_leaks_rejected;
                        item["effectiveHopCostUs"] = nb.effective_hop_cost_us;
                        nbs.push_back(std::move(item));
                    }
                    bgp_obj["neighbors"] = std::move(nbs);
                }
                const auto rib = eng->loc_rib_snapshot();
                bgp_obj["locRibCount"] = rib.size();
                if (all || section == "routes" || section == "bgp") {
                    json rib_arr = json::array();
                    for (const auto& e : rib) {
                        json r = json::object();
                        r["prefix"] = format_cidr(e.prefix);
                        r["disposition"] = fib_disp_str(e.disposition);
                        if (!e.source_neighbor.empty()) r["source"] = e.source_neighbor;
                        if (!e.egress_link.empty()) r["egressLink"] = e.egress_link;
                        if (!e.ecmp_links.empty()) r["ecmpLinks"] = e.ecmp_links;
                        if (e.next_hop.has_value()) r["nextHop"] = e.next_hop->to_string();
                        r["localPref"] = e.local_pref;
                        r["asPathLen"] = e.as_path_len;
                        rib_arr.push_back(std::move(r));
                    }
                    bgp_obj["locRib"] = std::move(rib_arr);
                }
            }
            if (const auto* sync = overlay_router_->route_sync()) {
                bgp_obj["ownedOverlayRoutes"] = sync->owned_overlay_routes().size();
                bgp_obj["ownedUnderlayRoutes"] = sync->owned_underlay_routes().size();
                json fails = json::array();
                for (const auto& f : sync->last_failures()) {
                    fails.push_back({{"prefix", format_cidr(f.prefix)}, {"reason", f.reason}});
                }
                bgp_obj["routeSyncFailures"] = std::move(fails);
            }
        }
        root["bgp"] = std::move(bgp_obj);
    }

    if (all || section == "forwards") {
        json fwds = json::array();
        for (const auto& [tag, af] : port_forwards_) {
            json f = json::object();
            f["tag"] = tag;
            f["listen"] = af.config.listen;
            f["target"] = af.config.target;
            f["boundSockets"] = af.manager ? af.manager->bound_socket_count() : 0;
            fwds.push_back(std::move(f));
        }
        root["forwards"] = std::move(fwds);
    }

    if (all || section == "stats") {
        json st = json::object();
        for (const auto& [k, v] : stats_.snapshot()) {
            st[k] = v;
        }
        root["stats"] = std::move(st);
    }

    return root.dump();
}

ReloadOutcome Server::reload_from_file(const std::string& path) {
    std::string target_path = path;
    if (target_path.empty()) {
        std::lock_guard<std::mutex> lock(reload_mutex_);
        target_path = config_path_;
    }
    if (target_path.empty()) {
        return ReloadOutcome{false, false, "no config file path configured", ""};
    }
    std::string read_err;
    auto text = read_regular_config_file(target_path, read_err);
    if (!text.has_value()) {
        return ReloadOutcome{false, false, std::move(read_err), ""};
    }
    return reload(*text);
}

ReloadOutcome Server::reload(const std::string& config_text) {
    std::lock_guard<std::mutex> lock(reload_mutex_);
    ReloadOutcome out;

    if (!active_config_.has_value()) {
        out.error = "server is not running";
        return out;
    }

    std::string error;
    auto parsed = check_config(config_text, modules_, error);
    if (!parsed.has_value()) {
        out.error = std::move(error);
        return out;
    }
    const ServerConfig& cur = *active_config_;
    const ServerConfig& next = *parsed;

    // 1. Reject changes to immutable process/API/overlay-lifecycle boundaries.
    if (cur.api.has_value() != next.api.has_value() ||
        (cur.api.has_value() &&
         (cur.api->listen != next.api->listen || cur.api->port != next.api->port ||
          cur.api->token_file != next.api->token_file || cur.api->token != next.api->token ||
          cur.api->allow_cidrs != next.api->allow_cidrs))) {
        out.requires_restart = true;
        out.error = "changing api listen, port, or auth token requires restart";
        return out;
    }
    const bool cur_assist = cur.p2p_assist.has_value() && cur.p2p_assist->enabled;
    const bool next_assist = next.p2p_assist.has_value() && next.p2p_assist->enabled;
    if (cur_assist != next_assist ||
        (cur_assist &&
         (cur.p2p_assist->listen != next.p2p_assist->listen ||
          cur.p2p_assist->port != next.p2p_assist->port ||
          cur.p2p_assist->secret_file != next.p2p_assist->secret_file ||
          cur.p2p_assist->dual_stack != next.p2p_assist->dual_stack))) {
        out.requires_restart = true;
        out.error = "changing p2pAssist requires restart";
        return out;
    }
    if (cur.bgp.has_value() != next.bgp.has_value()) {
        out.requires_restart = true;
        out.error = "enabling or disabling bgp requires restart";
        return out;
    }

    std::map<std::string, LinkDefaults> link_defaults;
    std::optional<bgp::RouterConfig> next_bgp_cfg;
    if (!validate_links_and_bgp(next, modules_, link_defaults, next_bgp_cfg, error)) {
        out.error = std::move(error);
        return out;
    }

    if (next_bgp_cfg.has_value()) {
        const auto& cb = *cur.bgp;
        const auto& nb = *next.bgp;
        if (cb.asn != nb.asn || cb.router_id != nb.router_id ||
            cb.tun.enabled != nb.tun.enabled || cb.tun.mtu != nb.tun.mtu ||
            cb.tun.initcwnd != nb.tun.initcwnd || cb.tun.initrwnd != nb.tun.initrwnd ||
            cb.tun.addresses != nb.tun.addresses ||
            cb.listen != nb.listen || cb.listen_port != nb.listen_port ||
            (!cb.tun.name.empty() && !nb.tun.name.empty() && cb.tun.name != nb.tun.name) ||
            cur.forwards.empty() != next.forwards.empty()) {
            out.requires_restart = true;
            out.error = "changing bgp identity, tun, listen, or forward client mode requires restart";
            return out;
        }
    }

    // 2. Prepare new DNS resolver & landing dialers before mutating live state.
    auto next_resolver = std::make_shared<DnsResolver>(next.dns);
    std::vector<LandingEndpoint> next_endpoints;
    next_endpoints.reserve(next.landing_endpoints.size());
    for (const auto& ep : next.landing_endpoints) {
        const auto* module = find_landing(modules_, ep.protocol, error);
        if (!module) {
            out.error = std::move(error);
            return out;
        }
        LandingSpec spec;
        spec.name = ep.name;
        spec.protocol = ep.protocol;
        spec.address = ep.address;
        spec.port = ep.port;
        spec.settings = parse_object(ep.settings_json);
        spec.dns = next_resolver;
        std::string why;
        LandFn dialer;
        try {
            dialer = module->make_landing(spec, why);
        } catch (...) {
            dialer = {};
        }
        if (!dialer) {
            out.error = "landing dial setup failed: " + ep.name;
            return out;
        }
        next_endpoints.push_back(LandingEndpoint{ep.name, std::move(dialer)});
    }
    std::vector<LandingPolicy> next_policies;
    next_policies.reserve(next.landing_policies.size());
    for (const auto& pol : next.landing_policies) {
        next_policies.push_back(LandingPolicy{pol.name, pol.targets});
    }

    std::map<std::string, NodeRoute> next_routes;
    std::vector<std::pair<const NodeConfig*, std::shared_ptr<DnsResolver>>> next_node_dns_listeners;
    for (const auto& node : next.nodes) {
        NodeRoute route;
        route.rules = node.rules;
        route.default_choice = node.outbound_choice;
        route.landing_policy = node.landing_policy;
        route.sniff = node.sniff;
        if (node.dns.has_value()) {
            route.dns = std::make_shared<DnsResolver>(*node.dns);
            if (node.dns->listen.has_value()) {
                next_node_dns_listeners.emplace_back(&node, route.dns);
            }
        } else {
            route.dns = next_resolver;
        }
        next_routes.emplace(node.tag, std::move(route));
    }

    // Atomically swap DNS, landings, policies, and node routes in Outbound.
    outbound_.set_dns(next_resolver);
    outbound_.replace_landings(std::move(next_endpoints), std::move(next_policies),
                               next.default_landing_policy);
    outbound_.replace_node_routes(std::move(next_routes));

    // Refresh DNS listeners so they bind the updated resolvers and free old ones.
    for (auto& listener : dns_listeners_) {
        if (listener) listener->stop();
    }
    dns_listeners_.clear();
    if (next.dns.listen.has_value()) {
        auto listener = std::make_unique<DnsListener>(next_resolver);
        const uint16_t lport = next.dns.listen_port.value_or(53);
        if (!listener->start(*next.dns.listen, lport)) {
            out.error = "dns listener failed to bind " + *next.dns.listen + ":" +
                        std::to_string(lport);
            return out;
        }
        dns_listeners_.push_back(std::move(listener));
    }
    for (const auto& [node_cfg, node_resolver] : next_node_dns_listeners) {
        auto listener = std::make_unique<DnsListener>(node_resolver);
        const uint16_t lport = node_cfg->dns->listen_port.value_or(53);
        if (!listener->start(*node_cfg->dns->listen, lport)) {
            out.error = "node " + node_cfg->tag + " dns listener failed to bind " +
                        *node_cfg->dns->listen + ":" + std::to_string(lport);
            return out;
        }
        dns_listeners_.push_back(std::move(listener));
    }

    json summary = json::object();
    json links_kept = json::array();
    json links_started = json::array();
    json links_removed = json::array();

    // 3. Diff PeerLinks: keep unchanged links alive, start new/changed links.
    std::map<std::string, LinkConfig> next_link_cfgs;
    for (const auto& lc : next.links) next_link_cfgs[lc.name] = lc;

    std::map<std::string, std::shared_ptr<PeerLink>> merged_links;
    std::map<std::string, std::shared_ptr<P2pPunchCoordinator>> new_coords;
    std::vector<std::shared_ptr<PeerLink>> newly_started_links;

    std::vector<std::string> local_tun_ips;
    if (next_bgp_cfg.has_value()) {
        for (const auto& cidr : next_bgp_cfg->effective_local_addresses()) {
            if (cidr.network.valid()) local_tun_ips.push_back(cidr.network.to_string());
        }
    }

    auto build_and_start_link = [&](const LinkConfig& link,
                                    std::shared_ptr<P2pPunchCoordinator>& coord_out,
                                    std::string& why_out) -> std::shared_ptr<PeerLink> {
        std::string mod_err;
        const auto* module = find_link(modules_, link.protocol, mod_err);
        if (!module) {
            why_out = std::move(mod_err);
            return nullptr;
        }
        LinkDefaults defs{};
        auto dit = link_defaults.find(link.name);
        if (dit != link_defaults.end()) {
            defs = dit->second;
        } else {
            LinkSpec vspec = make_link_spec_from_config(link);
            if (module->validate_link) {
                std::string verr;
                (void)module->validate_link(vspec, &defs, verr);
            }
        }
        LinkSpec spec = make_link_spec_from_config(link);
        const uint8_t effective_streams = link.streams_explicit ? link.streams : defs.streams;
        const bool low_lowat = (effective_streams == 0);
        if (spec.p2p_enabled) {
            P2pPunchCoordinator::FallbackDialFn fallback_fn;
            if (spec.mode == LinkMode::Dial && !link.address.empty() && link.port != 0) {
                const std::string fb_host = link.address;
                const uint16_t fb_port = link.port;
                fallback_fn = [this, fb_host, fb_port, low_lowat](std::string& ferr) {
                    return outbound_.dial_direct_tcp_stream(fb_host, fb_port, low_lowat, ferr);
                };
            }
            LinkP2pConfig p2p_cfg = *link.p2p;
            p2p_cfg.excluded_local_addresses.insert(
                p2p_cfg.excluded_local_addresses.end(),
                local_tun_ips.begin(), local_tun_ips.end());
            auto coord = std::make_shared<P2pPunchCoordinator>(
                std::move(p2p_cfg),
                spec.mode == LinkMode::Dial ? P2pPunchRole::Dial : P2pPunchRole::Listen,
                next_resolver, low_lowat, std::move(fallback_fn));
            std::string why;
            if (!coord->init(why)) {
                why_out = "link " + link.name + " p2p setup failed: " + why;
                return nullptr;
            }
            spec.cancel_io = [coord]() { coord->stop(); };
            if (spec.mode == LinkMode::Dial) {
                spec.dial = [coord](const std::string&, std::string& derr) {
                    return coord->dial_stream(derr);
                };
            } else {
                spec.accept = [coord](std::string& aerr) {
                    return coord->accept_stream(aerr);
                };
            }
            coord_out = std::move(coord);
        } else if (spec.mode == LinkMode::Dial || spec.mode == LinkMode::Both) {
            if (link.via.has_value()) {
                const std::string via_ref = *link.via;
                spec.via_endpoints = outbound_.list_landing_endpoints(via_ref);
                const Destination dst{link.address, link.port, Transport::Tcp};
                spec.dial = [this, via_ref, dst](const std::string& pinned, std::string& derr) {
                    return outbound_.dial_landing_stream(via_ref, dst, pinned, derr);
                };
            } else {
                const std::string host = link.address;
                const uint16_t port = link.port;
                spec.dial = [this, host, port, low_lowat](const std::string&, std::string& derr) {
                    return outbound_.dial_direct_tcp_stream(host, port, low_lowat, derr);
                };
            }
        }
        std::string why;
        std::unique_ptr<PeerLink> started;
        try {
            started = module->make_link(spec, stats_, why);
        } catch (...) {
            started.reset();
            why.clear();
        }
        if (!started) {
            if (coord_out) {
                coord_out->stop();
                coord_out.reset();
            }
            why_out = "link " + link.name + " failed to start";
            if (!why.empty()) why_out += ": " + why;
            return nullptr;
        }
        return std::shared_ptr<PeerLink>(std::move(started));
    };

    for (const auto& link : next.links) {
        if (!find_link(modules_, link.protocol, error)) {
            out.error = std::move(error);
            return out;
        }
    }

    std::vector<LinkConfig> stopped_for_rebind;
    auto stop_old_link_listener = [&](const std::string& lname) {
        if (auto cit = p2p_coordinators_.find(lname); cit != p2p_coordinators_.end()) {
            if (cit->second) cit->second->stop();
            p2p_coordinators_.erase(cit);
        }
        if (auto lit = links_.find(lname); lit != links_.end() && lit->second) {
            lit->second->stop();
        }
        if (auto cfg_it = link_configs_.find(lname); cfg_it != link_configs_.end()) {
            stopped_for_rebind.push_back(cfg_it->second);
        }
    };

    auto rollback_new_links = [&]() {
        for (auto& [_, coord] : new_coords) {
            if (coord) coord->stop();
        }
        for (auto& l : newly_started_links) {
            if (l) l->stop();
        }
        // Best-effort restore of previous links stopped solely to free listener ports.
        bool restored_any = false;
        for (const auto& prev_cfg : stopped_for_rebind) {
            std::shared_ptr<P2pPunchCoordinator> prev_coord;
            std::string ignore_err;
            auto restored = build_and_start_link(prev_cfg, prev_coord, ignore_err);
            if (restored) {
                links_[prev_cfg.name] = std::move(restored);
                if (prev_coord) p2p_coordinators_[prev_cfg.name] = std::move(prev_coord);
                restored_any = true;
            }
        }
        if (restored_any && overlay_router_ && cur.bgp.has_value()) {
            std::map<std::string, LinkDefaults> cur_defs;
            std::optional<bgp::RouterConfig> cur_bgp_cfg;
            std::string ignore_err;
            if (validate_links_and_bgp(cur, modules_, cur_defs, cur_bgp_cfg, ignore_err) &&
                cur_bgp_cfg.has_value()) {
                bool req_rst = false;
                auto cur_eps = collect_protected_underlay_endpoints();
                (void)overlay_router_->reload(*cur_bgp_cfg, links_, cur_eps, req_rst, ignore_err);
            }
        }
    };

    // Stop deleted listener links first so newly added links can reuse freed ports.
    for (const auto& [name, old_cfg] : link_configs_) {
        if (next_link_cfgs.count(name) == 0 &&
            (old_cfg.mode != LinkMode::Dial || old_cfg.p2p.has_value())) {
            stop_old_link_listener(name);
        }
    }

    for (const auto& link : next.links) {
        auto old_cfg_it = link_configs_.find(link.name);
        auto old_link_it = links_.find(link.name);
        if (old_cfg_it != link_configs_.end() && old_link_it != links_.end() &&
            link_config_equal(old_cfg_it->second, link)) {
            merged_links[link.name] = old_link_it->second;
            links_kept.push_back(link.name);
            continue;
        }
        // Release the old listener port before rebinding a modified Listen/Both/P2P link.
        if (old_cfg_it != link_configs_.end() && old_link_it != links_.end() &&
            (old_cfg_it->second.mode != LinkMode::Dial || link.mode != LinkMode::Dial ||
             old_cfg_it->second.p2p.has_value() || link.p2p.has_value())) {
            stop_old_link_listener(link.name);
        }
        std::shared_ptr<P2pPunchCoordinator> coord;
        std::string why;
        auto sp = build_and_start_link(link, coord, why);
        if (!sp) {
            rollback_new_links();
            out.error = std::move(why);
            return out;
        }
        if (coord) {
            new_coords[link.name] = std::move(coord);
        }
        newly_started_links.push_back(sp);
        merged_links[link.name] = std::move(sp);
        links_started.push_back(link.name);
    }

    // 4. Hot-reload OverlayRouter / BgpEngine before stopping removed links.
    if (overlay_router_ && next_bgp_cfg.has_value()) {
        std::vector<std::string> hosts;
        for (const auto& link : next.links) {
            if ((link.mode == LinkMode::Dial || link.mode == LinkMode::Both) &&
                !link.via.has_value() && !link.address.empty()) {
                hosts.push_back(link.address);
            }
            if (link.p2p.has_value() && link.p2p->enabled && !link.p2p->assist_address.empty()) {
                hosts.push_back(link.p2p->assist_address);
            }
        }
        for (const auto& ep : next.landing_endpoints) {
            if (!ep.address.empty()) hosts.push_back(ep.address);
        }
        for (const auto& ext : next_bgp_cfg->external_neighbors) {
            if (!ext.address.empty()) hosts.push_back(ext.address);
        }
        std::vector<std::shared_ptr<P2pPunchCoordinator>> all_coords;
        for (const auto& [name, c] : p2p_coordinators_) {
            if (next_link_cfgs.count(name) != 0 && new_coords.count(name) == 0 && c) {
                all_coords.push_back(c);
            }
        }
        for (const auto& [_, c] : new_coords) {
            if (c) all_coords.push_back(c);
        }
        auto protected_eps = resolve_protected_underlay_endpoints(
            overlay_options_.protected_endpoints, hosts, all_coords);

        bool req_restart = false;
        std::string bgp_err;
        if (!overlay_router_->reload(*next_bgp_cfg, merged_links, protected_eps, req_restart,
                                     bgp_err)) {
            rollback_new_links();
            out.requires_restart = req_restart;
            out.error = std::move(bgp_err);
            return out;
        }
        {
            std::lock_guard<std::mutex> olock(overlay_state_mutex_);
            underlay_endpoint_hosts_ = std::move(hosts);
        }
    }

    // Stop and release removed or replaced links and coordinators.
    for (auto& [name, old_link] : links_) {
        auto mit = merged_links.find(name);
        if (mit == merged_links.end() || mit->second.get() != old_link.get()) {
            if (auto cit = p2p_coordinators_.find(name); cit != p2p_coordinators_.end()) {
                if (cit->second) cit->second->stop();
                p2p_coordinators_.erase(cit);
            }
            if (old_link) old_link->stop();
            if (mit == merged_links.end()) links_removed.push_back(name);
        }
    }
    for (auto& [name, coord] : new_coords) {
        p2p_coordinators_[name] = std::move(coord);
    }
    links_ = std::move(merged_links);
    link_configs_ = std::move(next_link_cfgs);

    // 5. Diff inbound nodes: keep untouched listeners running and diff users in place.
    json nodes_kept = json::array();
    json nodes_updated_users = json::array();
    json nodes_restarted = json::array();
    json nodes_added = json::array();
    json nodes_removed = json::array();

    std::map<std::string, NodeConfig> next_nodes_map;
    for (const auto& n : next.nodes) next_nodes_map[n.tag] = n;

    // Remove deleted nodes first so freed ports can be reused if needed.
    for (auto it = nodes_.begin(); it != nodes_.end();) {
        if (next_nodes_map.count(it->first) == 0) {
            {
                std::lock_guard<std::mutex> ulock(user_ops_mutex_);
                user_ops_.erase(it->first);
            }
            nodes_removed.push_back(it->first);
            it = nodes_.erase(it);
        } else {
            ++it;
        }
    }

    for (const auto& ncfg : next.nodes) {
        auto it = nodes_.find(ncfg.tag);
        if (it != nodes_.end()) {
            const NodeConfig& prev = it->second.config;
            const bool listener_same =
                prev.protocol == ncfg.protocol && prev.listen == ncfg.listen &&
                prev.port == ncfg.port && prev.settings_json == ncfg.settings_json;
            if (listener_same) {
                bool old_ext = false, new_ext = false;
                auto old_accs = node_accounts(prev, old_ext);
                auto new_accs = node_accounts(ncfg, new_ext);
                std::map<std::string, std::string> old_by_email;
                for (const auto& a : old_accs) old_by_email[a.email] = a.fields.dump();
                std::map<std::string, ModuleAccount> new_by_email;
                for (const auto& a : new_accs) new_by_email[a.email] = a;

                bool user_diff = false;
                for (const auto& [email, _] : old_by_email) {
                    if (new_by_email.count(email) == 0) {
                        (void)remove_user(ncfg.tag, email);
                        user_diff = true;
                    }
                }
                for (const auto& [email, acc] : new_by_email) {
                    auto oit = old_by_email.find(email);
                    if (oit == old_by_email.end() || oit->second != acc.fields.dump()) {
                        (void)add_user(ncfg.tag, email, json_account_to_settings(acc));
                        user_diff = true;
                    }
                }
                it->second.config = ncfg;
                if (user_diff) nodes_updated_users.push_back(ncfg.tag);
                else nodes_kept.push_back(ncfg.tag);
                continue;
            }
            // Listener parameters changed: tear down old node before rebinding.
            {
                std::lock_guard<std::mutex> ulock(user_ops_mutex_);
                user_ops_.erase(ncfg.tag);
            }
            nodes_.erase(it);
            nodes_restarted.push_back(ncfg.tag);
        } else {
            nodes_added.push_back(ncfg.tag);
        }

        const auto* module = find_inbound(modules_, ncfg.protocol, error);
        if (!module) {
            out.error = std::move(error);
            return out;
        }
        InboundSpec spec;
        spec.tag = ncfg.tag;
        spec.protocol = ncfg.protocol;
        spec.listen = ncfg.listen;
        spec.port = ncfg.port;
        spec.settings = parse_object(ncfg.settings_json);
        spec.accounts = node_accounts(ncfg, spec.accounts_external);
        std::string why;
        std::unique_ptr<InboundNode> started;
        try {
            started = module->make_inbound(spec, outbound_, stats_, why);
        } catch (...) {
            started.reset();
            why.clear();
        }
        if (!started) {
            out.error = "node " + ncfg.tag + " failed to start";
            if (!why.empty()) out.error += ": " + why;
            return out;
        }
        auto [nit, _] = nodes_.emplace(ncfg.tag, ActiveNode{ncfg, std::move(started)});
        UserOps ops = nit->second.node->user_ops();
        if (ops.add || ops.remove) {
            register_user_ops(ncfg.tag, std::move(ops.add), std::move(ops.remove));
        }
    }

    // 6. Diff port forwards by tag: keep unchanged rules & live sessions intact.
    json fwds_kept = json::array();
    json fwds_started = json::array();
    json fwds_removed = json::array();

    std::map<std::string, ForwardConfig> next_fwds_map;
    for (const auto& f : next.forwards) next_fwds_map[f.tag] = f;

    for (auto it = port_forwards_.begin(); it != port_forwards_.end();) {
        auto nit = next_fwds_map.find(it->first);
        if (nit == next_fwds_map.end() || !forward_config_equal(it->second.config, nit->second)) {
            if (it->second.manager) it->second.manager->stop();
            if (nit == next_fwds_map.end()) fwds_removed.push_back(it->first);
            it = port_forwards_.erase(it);
        } else {
            fwds_kept.push_back(it->first);
            ++it;
        }
    }
    for (const auto& f : next.forwards) {
        if (port_forwards_.count(f.tag) != 0) continue;
        if (!overlay_router_ || !overlay_router_->has_forward_client_stack()) {
            out.error = "forwards require an active bgp forward client stack";
            return out;
        }
        auto pf = std::make_unique<PortForwardManager>(*overlay_router_, next_resolver, stats_);
        std::string why;
        if (!pf->start({f}, why)) {
            out.error = std::move(why);
            return out;
        }
        port_forwards_.emplace(f.tag, ActiveForward{f, std::move(pf)});
        fwds_started.push_back(f.tag);
    }

    active_config_ = next;
    const uint64_t gen = reload_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    summary["reloadGeneration"] = gen;
    summary["nodes"] = {
        {"kept", std::move(nodes_kept)},
        {"usersUpdated", std::move(nodes_updated_users)},
        {"restarted", std::move(nodes_restarted)},
        {"added", std::move(nodes_added)},
        {"removed", std::move(nodes_removed)},
    };
    summary["links"] = {
        {"kept", std::move(links_kept)},
        {"started", std::move(links_started)},
        {"removed", std::move(links_removed)},
    };
    summary["forwards"] = {
        {"kept", std::move(fwds_kept)},
        {"started", std::move(fwds_started)},
        {"removed", std::move(fwds_removed)},
    };
    summary["bgpReloaded"] = (overlay_router_ != nullptr);

    out.ok = true;
    out.summary_json = summary.dump();
    return out;
}

void Server::maintenance_tick() {
    (void)outbound_.prune_expired();
    std::vector<ip_stack::IpAddr> base;
    std::vector<std::string> hosts;
    std::vector<std::shared_ptr<P2pPunchCoordinator>> coords;
    {
        std::lock_guard<std::mutex> lock(overlay_state_mutex_);
        if (!overlay_active_ || !overlay_router_ ||
            (underlay_endpoint_hosts_.empty() && p2p_coordinators_.empty())) {
            return;
        }
        base = overlay_options_.protected_endpoints;
        hosts = underlay_endpoint_hosts_;
        coords.reserve(p2p_coordinators_.size());
        for (const auto& [name, coord] : p2p_coordinators_) {
            (void)name;
            if (coord) coords.push_back(coord);
        }
    }
    const auto endpoints = resolve_protected_underlay_endpoints(base, hosts, coords);
    std::lock_guard<std::mutex> lock(overlay_state_mutex_);
    if (overlay_active_ && overlay_router_) {
        (void)overlay_router_->set_protected_endpoints(endpoints);
    }
}

}  // namespace kerlico
