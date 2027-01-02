#include "kerlico/server/config/parser.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <utility>

namespace kerlico::config_detail {

namespace {

bool parse_p2p(const json& item, LinkConfig& link, const json& parsed_settings,
               std::string& error) {
    const auto& name = link.name;
    if (item.contains("p2p")) {
        if (!item["p2p"].is_object()) {
            error = "link " + name + " has non-object p2p";
            return false;
        }
        const auto& jp = item["p2p"];
        static const std::set<std::string> kAllowedLinkP2pKeys = {
            "enabled", "assistAddress", "assistPort", "secretFile",
            "rendezvousId", "bindAddress", "bindPort",
            "enableIpv6", "bindAddressV6", "bindPortV6", "mappedEndpoints",
            "punchTimeoutMs", "maxFailures", "cooldownMs", "directFallback",
        };
        for (auto pit = jp.begin(); pit != jp.end(); ++pit) {
            if (kAllowedLinkP2pKeys.count(pit.key()) == 0) {
                error = "link " + name + " p2p has unknown key " + pit.key();
                return false;
            }
        }
        LinkP2pConfig pcfg;
        pcfg.enabled = true;
        if (jp.contains("enabled")) {
            if (!jp["enabled"].is_boolean()) {
                error = "link " + name + " p2p enabled must be boolean";
                return false;
            }
            pcfg.enabled = jp["enabled"].get<bool>();
        }
        if (jp.contains("assistAddress")) {
            if (!jp["assistAddress"].is_string()) {
                error = "link " + name + " p2p has bad assistAddress";
                return false;
            }
            std::string ahost = jp["assistAddress"].get<std::string>();
            if (!validate_host_or_peer_ip(ahost, /*allow_loopback=*/true)) {
                error = "link " + name + " p2p has bad assistAddress";
                return false;
            }
            pcfg.assist_address = std::move(ahost);
        }
        if (jp.contains("assistPort")) {
            uint64_t ap = 0;
            if (!read_u64_strict(jp["assistPort"], ap) || ap == 0 || ap > 65535) {
                error = "link " + name + " p2p has bad assistPort";
                return false;
            }
            pcfg.assist_port = static_cast<uint16_t>(ap);
        }
        if (jp.contains("secretFile")) {
            if (!jp["secretFile"].is_string() ||
                jp["secretFile"].get<std::string>().empty()) {
                error = "link " + name + " p2p has bad secretFile";
                return false;
            }
            pcfg.secret_file = jp["secretFile"].get<std::string>();
        }
        if (jp.contains("rendezvousId")) {
            if (!jp["rendezvousId"].is_string()) {
                error = "link " + name + " p2p rendezvousId must be string";
                return false;
            }
            pcfg.rendezvous_id_hex = jp["rendezvousId"].get<std::string>();
        } else if (parsed_settings.contains("linkId") &&
                   parsed_settings["linkId"].is_string()) {
            pcfg.rendezvous_id_hex = parsed_settings["linkId"].get<std::string>();
        }
        if (jp.contains("bindAddress")) {
            if (!jp["bindAddress"].is_string()) {
                error = "link " + name + " p2p has bad bindAddress";
                return false;
            }
            auto bp = parse_normalized_ip_literal(jp["bindAddress"].get<std::string>(),
                                                  /*allow_brackets=*/false);
            if (!bp.has_value() || bp->family != 4 || !bp->is_valid_listener_ip()) {
                error = "link " + name +
                        " p2p has bad bindAddress (expected IPv4 literal; use bindAddressV6 for IPv6)";
                return false;
            }
            pcfg.bind_address = bp->canonical;
        }
        if (jp.contains("bindPort")) {
            uint64_t bp = 0;
            if (!read_u64_strict(jp["bindPort"], bp) || bp > 65535) {
                error = "link " + name + " p2p has bad bindPort";
                return false;
            }
            pcfg.bind_port = static_cast<uint16_t>(bp);
        }
        if (jp.contains("enableIpv6")) {
            if (!jp["enableIpv6"].is_boolean()) {
                error = "link " + name + " p2p enableIpv6 must be boolean";
                return false;
            }
            pcfg.enable_ipv6 = jp["enableIpv6"].get<bool>();
        }
        if (jp.contains("bindAddressV6")) {
            if (!jp["bindAddressV6"].is_string()) {
                error = "link " + name + " p2p has bad bindAddressV6 (expected IPv6 literal)";
                return false;
            }
            auto bp6 = parse_normalized_ip_literal(jp["bindAddressV6"].get<std::string>(),
                                                   /*allow_brackets=*/false);
            if (!bp6.has_value() || bp6->was_v4_mapped || bp6->family != 6 ||
                !bp6->is_valid_listener_ip()) {
                error = "link " + name + " p2p has bad bindAddressV6 (expected IPv6 literal)";
                return false;
            }
            pcfg.bind_address_v6 = bp6->canonical;
        }
        if (jp.contains("bindPortV6")) {
            uint64_t bp6 = 0;
            if (!read_u64_strict(jp["bindPortV6"], bp6) || bp6 > 65535) {
                error = "link " + name + " p2p has bad bindPortV6";
                return false;
            }
            pcfg.bind_port_v6 = static_cast<uint16_t>(bp6);
        }
        if (jp.contains("mappedEndpoints")) {
            if (!jp["mappedEndpoints"].is_array() ||
                jp["mappedEndpoints"].size() > kMaxP2pMappedEndpoints) {
                error = "link " + name +
                        " p2p mappedEndpoints must be an array of at most 4 host:port entries";
                return false;
            }
            for (const auto& entry : jp["mappedEndpoints"]) {
                if (!entry.is_string()) {
                    error = "link " + name + " p2p mappedEndpoints entry must be string";
                    return false;
                }
                const std::string mep = entry.get<std::string>();
                std::string mhost;
                uint16_t mport = 0;
                if (!split_p2p_endpoint_host_port(mep, mhost, mport)) {
                    error = "link " + name + " p2p has invalid mappedEndpoints entry " + mep;
                    return false;
                }
                if (auto mip = parse_normalized_ip_literal(mhost, false)) {
                    if (mip->was_v4_mapped || !mip->is_valid_peer_ip(/*allow_loopback=*/true)) {
                        error = "link " + name + " p2p has invalid mappedEndpoints entry " + mep;
                        return false;
                    }
                }
                pcfg.mapped_endpoints.push_back(mep);
            }
        }
        if (jp.contains("punchTimeoutMs")) {
            uint64_t pt = 0;
            if (!read_u64_strict(jp["punchTimeoutMs"], pt) || pt < 500 || pt > 30000) {
                error = "link " + name + " p2p punchTimeoutMs must be in 500..30000";
                return false;
            }
            pcfg.punch_timeout_ms = static_cast<uint32_t>(pt);
        }
        if (jp.contains("maxFailures")) {
            uint64_t mf = 0;
            if (!read_u64_strict(jp["maxFailures"], mf) || mf > 1000) {
                error = "link " + name + " p2p maxFailures must be in 0..1000";
                return false;
            }
            pcfg.max_consecutive_failures = static_cast<uint32_t>(mf);
        }
        if (jp.contains("cooldownMs")) {
            uint64_t cd = 0;
            if (!read_u64_strict(jp["cooldownMs"], cd) || cd < 500 || cd > 3600000) {
                error = "link " + name + " p2p cooldownMs must be in 500..3600000";
                return false;
            }
            pcfg.cooldown_ms = static_cast<uint32_t>(cd);
        }
        if (jp.contains("directFallback")) {
            if (!jp["directFallback"].is_boolean()) {
                error = "link " + name + " p2p directFallback must be boolean";
                return false;
            }
            pcfg.direct_fallback = jp["directFallback"].get<bool>();
        }
        if (pcfg.enabled) {
            std::array<uint8_t, 16> tmp_rid{};
            if (pcfg.assist_address.empty() || pcfg.assist_port == 0 ||
                pcfg.secret_file.empty()) {
                error = "link " + name +
                        " enabled p2p requires assistAddress, assistPort, and secretFile";
                return false;
            }
            if (!parse_p2p_rendezvous_id_hex(pcfg.rendezvous_id_hex, tmp_rid)) {
                error = "link " + name +
                        " p2p requires a 32-character hex rendezvousId (or settings.linkId)";
                return false;
            }
        }
        link.p2p = std::move(pcfg);
    }
    return true;
}

bool parse_stream_options(const json& item, LinkConfig& link, std::string& error) {
    const auto& name = link.name;
    if (item.contains("streams")) {
        uint64_t streams = 0;
        if (!read_u64_strict(item["streams"], streams) || streams > 16) {
            error = "link " + name + " has bad streams";
            return false;
        }
        link.streams = static_cast<uint8_t>(streams);
        link.streams_explicit = true;
    }

    if (item.contains("mtu")) {
        uint64_t mtu = 0;
        if (!read_u64_strict(item["mtu"], mtu) || mtu < 1280 || mtu > 9000) {
            error = "link " + name + " has bad mtu";
            return false;
        }
        link.mtu = static_cast<uint16_t>(mtu);
    }

    const bool has_probe_interval = item.contains("probeIntervalMs");
    const bool has_probe_timeout = item.contains("probeTimeoutMs");
    if (has_probe_interval || has_probe_timeout) {
        uint64_t interval_ms = 0;
        if (!has_probe_interval ||
            !read_u64_strict(item["probeIntervalMs"], interval_ms) ||
            interval_ms == 0 ||
            interval_ms > std::numeric_limits<uint32_t>::max()) {
            error = "link " + name + " has bad probeIntervalMs";
            return false;
        }
        link.probe_interval_ms = static_cast<uint32_t>(interval_ms);

        if (has_probe_timeout) {
            uint64_t timeout_ms = 0;
            if (!read_u64_strict(item["probeTimeoutMs"], timeout_ms) ||
                timeout_ms <= interval_ms ||
                timeout_ms > std::numeric_limits<uint32_t>::max()) {
                error = "link " + name + " requires probeTimeoutMs > probeIntervalMs";
                return false;
            }
            link.probe_timeout_ms = static_cast<uint32_t>(timeout_ms);
        }
    }

    if (item.contains("fastFailoverMs")) {
        uint64_t ff = 0;
        if (!read_u64_strict(item["fastFailoverMs"], ff) ||
            ff > std::numeric_limits<uint32_t>::max()) {
            error = "link " + name + " has bad fastFailoverMs";
            return false;
        }
        link.fast_failover_ms = static_cast<uint32_t>(ff);
        link.fast_failover_explicit = true;
    }
    return true;
}

bool parse_reliability(const json& item, LinkConfig& link, std::string& error) {
    const auto& name = link.name;
    if (item.contains("reliability")) {
        if (!item["reliability"].is_object()) {
            error = "link " + name + " has non-object reliability";
            return false;
        }
        const auto& jr = item["reliability"];
        static const std::set<std::string> kAllowedReliabilityKeys = {
            "enabled", "mode", "windowMs", "flushMs", "jitterBufferMs",
            "dataShards", "parityShards", "smallPacketBytes", "stripeLandings",
        };
        for (auto rit = jr.begin(); rit != jr.end(); ++rit) {
            if (kAllowedReliabilityKeys.count(rit.key()) == 0) {
                error = "link " + name + " reliability has unknown key " + rit.key();
                return false;
            }
        }
        LinkReliabilityConfig rcfg;
        rcfg.enabled = true;
        bool explicit_enabled = false;
        if (jr.contains("enabled")) {
            if (!jr["enabled"].is_boolean()) {
                error = "link " + name + " reliability enabled must be boolean";
                return false;
            }
            rcfg.enabled = jr["enabled"].get<bool>();
            explicit_enabled = true;
        }
        if (jr.contains("mode")) {
            if (!jr["mode"].is_string()) {
                error = "link " + name + " reliability mode must be string";
                return false;
            }
            const std::string m = jr["mode"].get<std::string>();
            if (m == "off") {
                rcfg.mode = LinkReliabilityMode::Off;
                if (!explicit_enabled) {
                    rcfg.enabled = false;
                } else if (rcfg.enabled) {
                    error = "link " + name + " reliability cannot enable mode 'off'";
                    return false;
                }
            } else if (m == "adaptive") {
                rcfg.mode = LinkReliabilityMode::Adaptive;
            } else if (m == "fec") {
                rcfg.mode = LinkReliabilityMode::Fec;
            } else if (m == "duplicate") {
                rcfg.mode = LinkReliabilityMode::Duplicate;
            } else {
                error = "link " + name + " reliability has bad mode " + m;
                return false;
            }
        }
        if (jr.contains("windowMs")) {
            uint64_t wm = 0;
            if (!read_u64_strict(jr["windowMs"], wm) || wm < 1 || wm > 200) {
                error = "link " + name + " reliability windowMs must be in 1..200";
                return false;
            }
            rcfg.window_ms = static_cast<uint32_t>(wm);
        }
        if (jr.contains("flushMs")) {
            uint64_t fm = 0;
            if (!read_u64_strict(jr["flushMs"], fm) || fm < 1 || fm > 50) {
                error = "link " + name + " reliability flushMs must be in 1..50";
                return false;
            }
            rcfg.flush_ms = static_cast<uint32_t>(fm);
        } else if (rcfg.flush_ms > rcfg.window_ms) {
            rcfg.flush_ms = rcfg.window_ms;
        }
        if (rcfg.flush_ms > rcfg.window_ms) {
            error = "link " + name + " reliability flushMs cannot exceed windowMs";
            return false;
        }
        if (jr.contains("jitterBufferMs")) {
            uint64_t jm = 0;
            if (!read_u64_strict(jr["jitterBufferMs"], jm) || jm > 20) {
                error = "link " + name + " reliability jitterBufferMs must be in 0..20";
                return false;
            }
            rcfg.jitter_buffer_ms = static_cast<uint32_t>(jm);
        }
        if (rcfg.jitter_buffer_ms > rcfg.window_ms) {
            error = "link " + name + " reliability jitterBufferMs cannot exceed windowMs";
            return false;
        }
        if (jr.contains("dataShards")) {
            uint64_t ds = 0;
            if (!read_u64_strict(jr["dataShards"], ds) || ds < 2 || ds > 16) {
                error = "link " + name + " reliability dataShards must be in 2..16";
                return false;
            }
            rcfg.data_shards = static_cast<uint8_t>(ds);
        }
        if (jr.contains("parityShards")) {
            uint64_t ps = 0;
            if (!read_u64_strict(jr["parityShards"], ps) || ps < 1 || ps > 4) {
                error = "link " + name + " reliability parityShards must be in 1..4";
                return false;
            }
            rcfg.parity_shards = static_cast<uint8_t>(ps);
        }
        if (jr.contains("smallPacketBytes")) {
            uint64_t sb = 0;
            if (!read_u64_strict(jr["smallPacketBytes"], sb) || sb > 1500) {
                error = "link " + name + " reliability smallPacketBytes must be in 0..1500";
                return false;
            }
            rcfg.small_packet_bytes = static_cast<uint16_t>(sb);
        }
        if (jr.contains("stripeLandings")) {
            if (!jr["stripeLandings"].is_boolean()) {
                error = "link " + name + " reliability stripeLandings must be boolean";
                return false;
            }
            rcfg.stripe_landings = jr["stripeLandings"].get<bool>();
        }
        link.reliability = std::move(rcfg);
    }
    return true;
}

bool parse_allowed_sources(const json& item, LinkConfig& link, std::string& error) {
    const auto& name = link.name;
    if (item.contains("allowFrom")) {
        if (link.mode == LinkMode::Dial) {
            error = "dial link " + name + " cannot set allowFrom";
            return false;
        }
        if (!item["allowFrom"].is_array() || item["allowFrom"].empty()) {
            error = "link " + name + " allowFrom must be a non-empty array";
            return false;
        }
        for (const auto& entry : item["allowFrom"]) {
            if (!entry.is_string() || entry.get<std::string>().empty()) {
                error = "link " + name + " allowFrom entry must be a non-empty string";
                return false;
            }
            const std::string raw = entry.get<std::string>();
            const auto slash = raw.find('/');
            if (slash == std::string::npos) {
                auto ip = parse_normalized_ip_literal(raw, /*allow_brackets=*/false);
                if (!ip.has_value() || !ip->is_valid_peer_ip(/*allow_loopback=*/true)) {
                    error = "link " + name + " allowFrom has invalid IP " + raw;
                    return false;
                }
                link.allow_from.push_back(ip->canonical +
                                          (ip->family == 4 ? "/32" : "/128"));
            } else {
                std::string norm_cidr = raw;
                const std::string ip_part = raw.substr(0, slash);
                const std::string len_part = raw.substr(slash + 1);
                auto ip = parse_normalized_ip_literal(ip_part, /*allow_brackets=*/false);
                if (!ip.has_value()) {
                    error = "link " + name + " allowFrom has invalid CIDR " + raw;
                    return false;
                }
                if (ip->was_v4_mapped) {
                    uint32_t plen = 0;
                    if (!bgp::parse_strict_u32_decimal(len_part, plen) ||
                        plen < 96u || plen > 128u) {
                        error = "link " + name + " allowFrom has invalid CIDR " + raw;
                        return false;
                    }
                    norm_cidr = ip->canonical + "/" + std::to_string(plen - 96u);
                }
                std::string why;
                auto cidr = bgp::parse_interface_cidr(norm_cidr, &why);
                if (!cidr.has_value()) {
                    // Also allow `/0` if explicitly configured as `"0.0.0.0/0"` or `"::/0"`.
                    auto sc = bgp::parse_strict_cidr(norm_cidr, &why);
                    if (!sc.has_value() || sc->prefix != 0) {
                        error = "link " + name + " allowFrom has invalid CIDR " + raw;
                        return false;
                    }
                    link.allow_from.push_back(sc->network.to_string() + "/" +
                                              std::to_string(sc->prefix));
                } else {
                    if (ip->is_multicast_or_reserved() || ip->is_link_local() ||
                        ip->is_this_network_v4_nonzero()) {
                        error = "link " + name + " allowFrom has invalid CIDR " + raw;
                        return false;
                    }
                    const ip_stack::IpCidr canon = bgp::canonicalize_cidr(*cidr);
                    link.allow_from.push_back(canon.network.to_string() + "/" +
                                              std::to_string(canon.prefix));
                }
            }
        }
    }
    return true;
}

}  // namespace

bool Parser::parse_link_addresses(const json& item, LinkConfig& link) {
    const auto& name = link.name;
    const bool p2p_active = link.p2p.has_value() && link.p2p->enabled;

    if (p2p_active) {
        if (link.mode == LinkMode::Both) {
            error = "p2p link " + name + " requires mode 'dial' or 'listen'";
            return false;
        }
        if (item.contains("via")) {
            error = "p2p link " + name + " cannot set via";
            return false;
        }
        if (item.contains("listenPort")) {
            if (link.mode == LinkMode::Dial) {
                error = "dial link " + name + " cannot set listenPort";
                return false;
            }
            uint64_t lp = 0;
            if (!read_u64_strict(item["listenPort"], lp) || lp > 65535) {
                error = "link " + name + " has bad listenPort";
                return false;
            }
            link.listen_port = static_cast<uint16_t>(lp);
        }
        if (item.contains("port")) {
            uint64_t lport = 0;
            if (!read_u64_strict(item["port"], lport) || lport > 65535 ||
                (link.mode == LinkMode::Dial && lport == 0)) {
                error = "link " + name + " has bad port";
                return false;
            }
            link.port = static_cast<uint16_t>(lport);
        }
        if (link.mode == LinkMode::Listen) {
            if (link.listen_port != 0 && link.port != 0 && link.listen_port != link.port) {
                error = "listen link " + name + " has conflicting port and listenPort";
                return false;
            }
            if (link.listen_port == 0) link.listen_port = link.port;
            if (link.port == 0) link.port = link.listen_port;
        }
        if (link.mode == LinkMode::Dial) {
            if (item.contains("listen")) {
                error = "dial link " + name + " cannot set listen";
                return false;
            }
            if (item.contains("address")) {
                if (!item["address"].is_string()) {
                    error = "dial link " + name + " has bad address";
                    return false;
                }
                std::string daddr = item["address"].get<std::string>();
                if (!validate_host_or_peer_ip(daddr, /*allow_loopback=*/true)) {
                    error = "dial link " + name + " has bad address";
                    return false;
                }
                link.address = std::move(daddr);
            }
            if (link.address.empty() != (link.port == 0)) {
                error = "p2p dial link " + name +
                        " fallback requires both address and nonzero port (or neither)";
                return false;
            }
        } else {
            if (item.contains("address")) {
                error = "listen link " + name + " cannot set address";
                return false;
            }
            if (item.contains("listen")) {
                if (!item["listen"].is_string()) {
                    error = "listen link " + name + " has bad listen address";
                    return false;
                }
                auto lp = parse_normalized_ip_literal(item["listen"].get<std::string>(),
                                                      /*allow_brackets=*/false);
                if (!lp.has_value() || !lp->is_valid_listener_ip()) {
                    error = "listen link " + name + " has bad listen address";
                    return false;
                }
                link.listen = lp->canonical;
                if (lp->family == 4) {
                    if (link.p2p->bind_address.empty()) {
                        link.p2p->bind_address = lp->canonical;
                    }
                    if (link.port != 0 && link.p2p->bind_port == 0) {
                        link.p2p->bind_port = link.port;
                    }
                } else {
                    if (!link.p2p->enable_ipv6) {
                        error = "listen link " + name +
                                " cannot use IPv6 listen when p2p enableIpv6 is false";
                        return false;
                    }
                    if (link.p2p->bind_address_v6.empty()) {
                        link.p2p->bind_address_v6 = lp->canonical;
                    }
                    if (link.port != 0 && link.p2p->bind_port_v6 == 0) {
                        link.p2p->bind_port_v6 = link.port;
                    }
                    if (lp->is_loopback() && link.p2p->bind_address.empty()) {
                        link.p2p->bind_address = "127.0.0.1";
                    }
                }
            } else {
                if (!link.p2p->bind_address.empty()) {
                    link.listen = link.p2p->bind_address;
                    if (link.port != 0 && link.p2p->bind_port == 0) {
                        link.p2p->bind_port = link.port;
                    }
                } else if (link.p2p->enable_ipv6 && !link.p2p->bind_address_v6.empty()) {
                    link.listen = link.p2p->bind_address_v6;
                    if (link.port != 0 && link.p2p->bind_port_v6 == 0) {
                        link.p2p->bind_port_v6 = link.port;
                    }
                } else {
                    link.listen = "0.0.0.0";
                    if (link.port != 0 && link.p2p->bind_port == 0) {
                        link.p2p->bind_port = link.port;
                    }
                }
            }
        }
        if (link.p2p->bind_port != 0) {
            const std::string eff_v4 =
                link.p2p->bind_address.empty() ? "0.0.0.0" : link.p2p->bind_address;
            auto b4 = make_canonical_bind(eff_v4, link.p2p->bind_port);
            if (!b4.has_value() || !bind_tracker.add_tcp(*b4, "link " + name, error)) {
                if (error.empty()) error = "link " + name + " has bad p2p bindAddress";
                return false;
            }
        }
        const uint16_t eff_port_v6 =
            link.p2p->bind_port_v6 != 0 ? link.p2p->bind_port_v6 : link.p2p->bind_port;
        if (link.p2p->enable_ipv6 && eff_port_v6 != 0) {
            bool v4_loopback = false;
            if (auto b4_lit = parse_normalized_ip_literal(link.p2p->bind_address, false);
                b4_lit.has_value() && b4_lit->family == 4) {
                v4_loopback = (ntohl(b4_lit->v4.s_addr) >> 24) == 127u;
            }
            const std::string eff_v6 =
                !link.p2p->bind_address_v6.empty()
                    ? link.p2p->bind_address_v6
                    : (v4_loopback ? "::1" : "::");
            auto b6 = make_canonical_bind(eff_v6, eff_port_v6);
            if (!b6.has_value() || !bind_tracker.add_tcp(*b6, "link " + name, error)) {
                if (error.empty()) error = "link " + name + " has bad p2p bindAddressV6";
                return false;
            }
        }
    } else {
        auto parse_via = [&]() -> bool {
            if (!item.contains("via")) return true;
            if (!item["via"].is_string()) {
                error = "link " + name + " has non-string via";
                return false;
            }
            const std::string via = item["via"].get<std::string>();
            if (via == "landing") {
                if (!config.default_landing_policy.has_value()) {
                    error = "link " + name +
                            " uses bare landing without defaultLandingPolicy";
                    return false;
                }
            } else if (via.rfind("landing:", 0) == 0) {
                const std::string target = via.substr(8);
                if (target.empty() ||
                    (endpoint_names.count(target) == 0 &&
                     policy_names.count(target) == 0)) {
                    error = "link " + name + " names unknown landing " + target;
                    return false;
                }
            } else {
                error = "link " + name + " has bad via " + via;
                return false;
            }
            link.via = via;
            return true;
        };

        if (link.mode == LinkMode::Dial) {
            if (item.contains("listen")) {
                error = "dial link " + name + " cannot set listen";
                return false;
            }
            if (item.contains("listenPort")) {
                error = "dial link " + name + " cannot set listenPort";
                return false;
            }
            uint64_t lport = 0;
            if (!item.contains("port") || !read_u64_strict(item["port"], lport) ||
                lport == 0 || lport > 65535) {
                error = "link " + name + " has bad port";
                return false;
            }
            link.port = static_cast<uint16_t>(lport);
            if (!item.contains("address") || !item["address"].is_string()) {
                error = "dial link " + name + " needs address";
                return false;
            }
            std::string daddr = item["address"].get<std::string>();
            if (!validate_host_or_peer_ip(daddr, /*allow_loopback=*/true)) {
                error = "dial link " + name + " has bad address";
                return false;
            }
            link.address = std::move(daddr);
            if (!parse_via()) return false;
        } else if (link.mode == LinkMode::Listen) {
            if (item.contains("address")) {
                error = "listen link " + name + " cannot set address";
                return false;
            }
            if (item.contains("via")) {
                error = "listen link " + name + " cannot set via";
                return false;
            }
            uint64_t lport = 0;
            const bool has_port = item.contains("port");
            const bool has_lport = item.contains("listenPort");
            if (!has_port && !has_lport) {
                error = "link " + name + " has bad port";
                return false;
            }
            if (has_port) {
                if (!read_u64_strict(item["port"], lport) || lport == 0 || lport > 65535) {
                    error = "link " + name + " has bad port";
                    return false;
                }
                link.port = static_cast<uint16_t>(lport);
            }
            if (has_lport) {
                uint64_t lp = 0;
                if (!read_u64_strict(item["listenPort"], lp) || lp == 0 || lp > 65535) {
                    error = "link " + name + " has bad listenPort";
                    return false;
                }
                link.listen_port = static_cast<uint16_t>(lp);
            }
            if (has_port && has_lport && link.port != link.listen_port) {
                error = "listen link " + name + " has conflicting port and listenPort";
                return false;
            }
            if (!has_lport) link.listen_port = link.port;
            if (!has_port) link.port = link.listen_port;
            if (!item.contains("listen") || !item["listen"].is_string()) {
                error = "listen link " + name + " needs listen";
                return false;
            }
            const std::string raw_listen = item["listen"].get<std::string>();
            auto bind = make_canonical_bind(raw_listen, link.listen_port);
            if (!bind.has_value()) {
                error = "listen link " + name + " has bad listen address " + raw_listen;
                return false;
            }
            link.listen = bind->canonical;
            if (!bind_tracker.add_tcp(*bind, "listen link " + name, error)) {
                return false;
            }
        } else {
            // LinkMode::Both: requires both dial target (`address` + `port`) and
            // local listener (`listen` + `listenPort`, defaulting `listenPort` to `port`).
            uint64_t dport = 0;
            if (!item.contains("port") || !read_u64_strict(item["port"], dport) ||
                dport == 0 || dport > 65535) {
                error = "link " + name + " has bad port";
                return false;
            }
            link.port = static_cast<uint16_t>(dport);
            if (item.contains("listenPort")) {
                uint64_t lp = 0;
                if (!read_u64_strict(item["listenPort"], lp) || lp == 0 || lp > 65535) {
                    error = "link " + name + " has bad listenPort";
                    return false;
                }
                link.listen_port = static_cast<uint16_t>(lp);
            } else {
                link.listen_port = link.port;
            }

            if (!item.contains("address") || !item["address"].is_string()) {
                error = "both link " + name + " needs address";
                return false;
            }
            std::string daddr = item["address"].get<std::string>();
            if (!validate_host_or_peer_ip(daddr, /*allow_loopback=*/true)) {
                error = "both link " + name + " has bad address";
                return false;
            }
            link.address = std::move(daddr);

            if (!item.contains("listen") || !item["listen"].is_string()) {
                error = "both link " + name + " needs listen";
                return false;
            }
            const std::string raw_listen = item["listen"].get<std::string>();
            auto bind = make_canonical_bind(raw_listen, link.listen_port);
            if (!bind.has_value()) {
                error = "both link " + name + " has bad listen address " + raw_listen;
                return false;
            }
            link.listen = bind->canonical;
            if (auto addr_lit = parse_normalized_ip_literal(link.address, /*allow_brackets=*/false);
                addr_lit.has_value() && addr_lit->canonical == bind->canonical &&
                link.port == link.listen_port) {
                error = "link " + name + " cannot dial its own listen address and port";
                return false;
            }
            if (!bind_tracker.add_tcp(*bind, "link " + name, error)) {
                return false;
            }
            if (!parse_via()) return false;
        }
    }
    return true;
}

bool Parser::parse_links() {
    if (root.contains("links")) {
        if (!root["links"].is_object()) {
            error = "links is not a JSON object";
            return false;
        }
        for (auto it = root["links"].begin(); it != root["links"].end(); ++it) {
            const std::string& name = it.key();
            const json& item = it.value();
            if (name.empty()) {
                error = "empty link name";
                return false;
            }
            if (!link_names.insert(name).second) {
                error = "duplicate link name " + name;
                return false;
            }
            if (!item.is_object()) {
                error = "link " + name + " is not a JSON object";
                return false;
            }

            LinkConfig link;
            link.name = name;

            if (!item.contains("protocol") || !item["protocol"].is_string() ||
                item["protocol"].get<std::string>().empty()) {
                error = "link " + name + " needs a protocol";
                return false;
            }
            link.protocol = item["protocol"].get<std::string>();

            json parsed_settings = json::object();
            if (item.contains("settings")) {
                if (!item["settings"].is_object()) {
                    error = "link " + name + " has non-object settings";
                    return false;
                }
                parsed_settings = item["settings"];
                link.settings_json = parsed_settings.dump();
            }

            if (!parse_p2p(item, link, parsed_settings, error)) {
                return false;
            }
            const bool p2p_active = link.p2p.has_value() && link.p2p->enabled;

            if (item.contains("mode")) {
                if (!item["mode"].is_string()) {
                    error = "link " + name + " has bad mode";
                    return false;
                }
                const std::string mode_str = item["mode"].get<std::string>();
                if (mode_str == "dial") {
                    link.mode = LinkMode::Dial;
                } else if (mode_str == "listen") {
                    link.mode = LinkMode::Listen;
                } else if (mode_str == "both") {
                    link.mode = LinkMode::Both;
                } else {
                    error = "link " + name + " has bad mode " + mode_str;
                    return false;
                }
            } else if (p2p_active) {
                error = "p2p link " + name + " requires explicit mode 'dial' or 'listen'";
                return false;
            } else {
                const bool has_addr = item.contains("address");
                const bool has_listen = item.contains("listen");
                if (has_addr && has_listen) {
                    link.mode = LinkMode::Both;
                } else if (has_addr) {
                    link.mode = LinkMode::Dial;
                } else if (has_listen) {
                    link.mode = LinkMode::Listen;
                } else {
                    error = "link " + name + " needs a mode or address/listen";
                    return false;
                }
            }

            if (!parse_link_addresses(item, link) ||
                !parse_stream_options(item, link, error) ||
                !parse_reliability(item, link, error) ||
                !parse_allowed_sources(item, link, error)) {
                return false;
            }
            config.links.push_back(std::move(link));
        }
    }
    return true;
}

}  // namespace kerlico::config_detail
