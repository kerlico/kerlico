#include "server.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstring>
#include <pthread.h>
#include <set>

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
            if (!module->validate_link(spec, &defs, why)) {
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

void Server::stop() {
    // 1. Drain API callbacks while user_ops_ and nodes_ still exist.
    api_server_.reset();
    // 2. Stop host port forwarders, external DNS listener, and inbound proxy nodes
    //    before tearing down the BGP overlay router.
    if (port_forwards_) {
        port_forwards_->stop();
        port_forwards_.reset();
    }
    if (dns_listener_) {
        dns_listener_->stop();
        dns_listener_.reset();
    }
    nodes_.clear();
    {
        std::lock_guard<std::mutex> lock(user_ops_mutex_);
        user_ops_.clear();
    }
    // 3. Withdraw BGP exports, fence routing callbacks, abort forward client streams,
    //    remove owned routes, and release TUN before stopping peer link workers.
    if (overlay_router_) {
        overlay_router_->stop();
    }
    // 4. Signal any P2P hole-punch coordinators, then stop and join peer link streams and workers.
    for (auto& [name, coord] : p2p_coordinators_) {
        if (coord) coord->stop();
    }
    for (auto& [name, link] : links_) {
        if (link) link->stop();
    }
    links_.clear();
    p2p_coordinators_.clear();
    if (p2p_assist_server_) {
        p2p_assist_server_->stop();
        p2p_assist_server_.reset();
    }
    // 5. Destroy BGP router after all links and listeners have stopped.
    overlay_router_.reset();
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

std::vector<ip_stack::IpAddr> Server::collect_protected_underlay_endpoints() const {
    std::vector<ip_stack::IpAddr> out = overlay_options_.protected_endpoints;
    auto push_unique = [&](const ip_stack::IpAddr& ip) {
        if (!ip.valid() || bgp::is_loopback_addr(ip) || bgp::is_unspecified_addr(ip)) return;
        if (std::find(out.begin(), out.end(), ip) == out.end()) {
            out.push_back(ip);
        }
    };

    auto resolver = outbound_.dns();
    for (const auto& host : underlay_endpoint_hosts_) {
        std::string clean_host = host;
        if (clean_host.size() >= 2 && clean_host.front() == '[' && clean_host.back() == ']') {
            clean_host = clean_host.substr(1, clean_host.size() - 2);
        }
        if (auto literal = ip_stack::IpAddr::parse(clean_host)) {
            push_unique(*literal);
            continue;
        }
        if (resolver) {
            ResolvedAddresses resolved = resolver->resolve(clean_host);
            for (const auto& v4 : resolved.v4) {
                if (auto ip = ip_stack::IpAddr::parse(v4)) push_unique(*ip);
            }
            for (const auto& v6 : resolved.v6) {
                if (auto ip = ip_stack::IpAddr::parse(v6)) push_unique(*ip);
            }
        }
    }
    for (const auto& [link_name, coord] : p2p_coordinators_) {
        (void)link_name;
        if (!coord) continue;
        if (auto peer_ep = coord->last_peer_endpoint(); peer_ep.has_value()) {
            if (auto ip = ip_stack::IpAddr::parse(peer_ep->address)) {
                push_unique(*ip);
            }
        }
    }
    return out;
}

bool Server::start(const ServerConfig& config, std::string& error) {
    std::map<std::string, LinkDefaults> link_defaults;
    std::optional<bgp::RouterConfig> bgp_cfg;
    if (!validate_links_and_bgp(config, modules_, link_defaults, bgp_cfg, error)) {
        return false;
    }

    auto fail = [&]() -> bool {
        stop();
        return false;
    };

    // 1. Ensure standalone DNS resolver is installed (reusing the instance created
    //    during install_landings if already configured).
    auto resolver = outbound_.dns();
    if (!resolver) {
        resolver = std::make_shared<DnsResolver>(config.dns);
        outbound_.set_dns(resolver);
    }

    // 1b. Enforce built-in post-rule private/loopback IP bypass in production Server
    //     (docs/architecture.md §2.3 & §4.2: private/loopback IP literals never leak to landings).
    outbound_.set_bypass_private_ip(true);

    // 2. Register per-node routing & default DNS invocation before starting overlay or nodes.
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

    // 3. Start optional opt-in upstream P2P rendezvous broker (`p2pAssist`) before peer links.
    if (config.p2p_assist.has_value() && config.p2p_assist->enabled) {
        auto assist = std::make_unique<P2pAssistServer>(*config.p2p_assist);
        std::string why;
        if (!assist->start(why)) {
            error = "p2pAssist failed to start";
            if (!why.empty()) error += ": " + why;
            return fail();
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

    // 4. Start authenticated peer links (after landings and DNS resolver are installed).
    for (const auto& link : config.links) {
        const auto* module = find_link(modules_, link.protocol, error);
        if (!module) return fail();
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
                return fail();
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
        } else if (spec.mode == LinkMode::Dial) {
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
        auto started = module->make_link(spec, stats_, why);
        if (!started) {
            error = "link " + link.name + " failed to start";
            if (!why.empty()) error += ": " + why;
            return fail();
        }
        links_[link.name] = std::shared_ptr<PeerLink>(std::move(started));
    }

    // 5. Start optional MP-BGP OverlayRouter and attach configured neighbor links
    //    before opening proxy nodes, external DNS listeners, or port forwarders.
    if (bgp_cfg.has_value()) {
        underlay_endpoint_hosts_.clear();
        for (const auto& link : config.links) {
            if (link.mode == LinkMode::Dial && !link.via.has_value() && !link.address.empty()) {
                underlay_endpoint_hosts_.push_back(link.address);
            }
            if (link.p2p.has_value() && link.p2p->enabled) {
                if (!link.p2p->assist_address.empty()) {
                    underlay_endpoint_hosts_.push_back(link.p2p->assist_address);
                }
                for (const auto& mep : link.p2p->mapped_endpoints) {
                    std::string mhost;
                    uint16_t mport = 0;
                    if (split_p2p_endpoint_host_port(mep, mhost, mport) && !mhost.empty()) {
                        underlay_endpoint_hosts_.push_back(std::move(mhost));
                    }
                }
            }
        }
        for (const auto& ep : config.landing_endpoints) {
            if (!ep.address.empty()) underlay_endpoint_hosts_.push_back(ep.address);
        }
        for (const auto& ds : config.dns.servers) {
            if (ds.outbound != "landing" &&
                ds.outbound.rfind("landing:", 0) != 0 && !ds.address.empty()) {
                underlay_endpoint_hosts_.push_back(ds.address);
            }
        }
        for (const auto& ext : bgp_cfg->external_neighbors) {
            if (!ext.address.empty()) underlay_endpoint_hosts_.push_back(ext.address);
        }

        bgp::OverlayRouter::Options opts = overlay_options_;
        opts.protected_endpoints = collect_protected_underlay_endpoints();

        auto router = std::make_unique<bgp::OverlayRouter>(*bgp_cfg, std::move(opts));
        for (const auto& nb : bgp_cfg->neighbors) {
            auto lit = links_.find(nb.link);
            if (lit == links_.end() || !lit->second) {
                error = "bgp neighbor references missing link " + nb.link;
                return fail();
            }
            lit->second->set_telemetry_enabled(nb.aigp && nb.telemetry_routing);
            std::string why;
            if (!router->add_peer_link(nb.link, lit->second, why)) {
                error = "bgp failed to attach link " + nb.link;
                if (!why.empty()) error += ": " + why;
                return fail();
            }
        }
        std::string why;
        if (!router->start(why)) {
            error = "bgp router failed to start";
            if (!why.empty()) error += ": " + why;
            return fail();
        }
        overlay_router_ = std::move(router);
    }

    // 6. Start inbound proxy nodes, external DNS listener, and BGP port forwarders.
    for (const auto& node : config.nodes) {
        const auto* module = find_inbound(modules_, node.protocol, error);
        if (!module) return fail();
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
            return fail();
        }
        UserOps ops = started->user_ops();
        if (ops.add || ops.remove) {
            register_user_ops(node.tag, std::move(ops.add), std::move(ops.remove));
        }
        nodes_.push_back(std::move(started));
    }

    if (config.dns.listen.has_value()) {
        auto listener = std::make_unique<DnsListener>(resolver);
        uint16_t lport = config.dns.listen_port.value_or(53);
        if (!listener->start(*config.dns.listen, lport)) {
            error = "dns listener failed to bind " + *config.dns.listen + ":" +
                    std::to_string(lport);
            return fail();
        }
        dns_listener_ = std::move(listener);
    }

    if (!config.forwards.empty()) {
        if (!overlay_router_ || !overlay_router_->has_forward_client_stack()) {
            error = "forwards require an active bgp forward client stack";
            return fail();
        }
        auto pf = std::make_unique<PortForwardManager>(*overlay_router_, resolver, stats_);
        std::string why;
        if (!pf->start(config.forwards, why)) {
            error = why;
            return fail();
        }
        port_forwards_ = std::move(pf);
    }

    // 7. Start optional gRPC management API over HTTP/2.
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
            return fail();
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

void Server::maintenance_tick() {
    (void)outbound_.prune_expired();
    if (overlay_router_ && !underlay_endpoint_hosts_.empty()) {
        (void)overlay_router_->set_protected_endpoints(collect_protected_underlay_endpoints());
    }
}

}  // namespace kerlico
