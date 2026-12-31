#include "config.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <limits>
#include <map>
#include <netinet/in.h>
#include <set>
#include <string_view>
#include <utility>

namespace kerlico {

using json = nlohmann::json;

namespace {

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

struct ParsedIpLiteral {
    int family{0};  // 4 or 6 (IPv4-mapped ::ffff:a.b.c.d is normalized to family 4)
    bool was_v4_mapped{false};
    in_addr v4{};
    in6_addr v6{};
    std::string canonical;

    bool is_unspecified() const noexcept {
        if (family == 4) return ntohl(v4.s_addr) == 0;
        if (family == 6) {
            for (int i = 0; i < 16; ++i) {
                if (v6.s6_addr[i] != 0) return false;
            }
            return true;
        }
        return true;
    }

    bool is_this_network_v4_nonzero() const noexcept {
        if (family != 4) return false;
        const uint32_t h = ntohl(v4.s_addr);
        return (h >> 24) == 0 && h != 0;
    }

    bool is_loopback() const noexcept {
        if (family == 4) return (ntohl(v4.s_addr) >> 24) == 127;
        if (family == 6) {
            for (int i = 0; i < 15; ++i) {
                if (v6.s6_addr[i] != 0) return false;
            }
            return v6.s6_addr[15] == 1;
        }
        return false;
    }

    bool is_link_local() const noexcept {
        if (family == 4) return (ntohl(v4.s_addr) >> 16) == 0xA9FEu;
        if (family == 6) {
            return v6.s6_addr[0] == 0xFEu && (v6.s6_addr[1] & 0xC0u) == 0x80u;
        }
        return false;
    }

    bool is_multicast_or_reserved() const noexcept {
        if (family == 4) {
            return (ntohl(v4.s_addr) >> 24) >= 224;
        }
        if (family == 6) {
            if (v6.s6_addr[0] == 0xFFu) return true;
            // Reject deprecated RFC 4291 §2.5.5.1 IPv4-compatible `::a.b.c.d` bogons
            // (12 leading zero bytes where the low 32 bits are neither `::` nor `::1`).
            bool zeros_12 = true;
            for (int i = 0; i < 12; ++i) {
                if (v6.s6_addr[i] != 0) {
                    zeros_12 = false;
                    break;
                }
            }
            if (zeros_12) {
                const bool low3_zero =
                    v6.s6_addr[12] == 0 && v6.s6_addr[13] == 0 && v6.s6_addr[14] == 0;
                if (!(low3_zero && (v6.s6_addr[15] == 0 || v6.s6_addr[15] == 1))) {
                    return true;
                }
            }
        }
        return false;
    }

    bool is_valid_listener_ip() const noexcept {
        return (family == 4 || family == 6) &&
               !is_this_network_v4_nonzero() &&
               !is_link_local() &&
               !is_multicast_or_reserved();
    }

    bool is_valid_peer_ip(bool allow_loopback) const noexcept {
        return (family == 4 || family == 6) &&
               !is_unspecified() &&
               !is_this_network_v4_nonzero() &&
               !is_link_local() &&
               !is_multicast_or_reserved() &&
               (allow_loopback || !is_loopback());
    }
};

std::optional<ParsedIpLiteral> parse_normalized_ip_literal(std::string_view raw,
                                                           bool allow_brackets = false) {
    if (raw.empty()) return std::nullopt;
    bool had_brackets = false;
    if (raw.front() == '[' || raw.back() == ']') {
        if (!allow_brackets || raw.size() < 4 || raw.front() != '[' || raw.back() != ']') {
            return std::nullopt;
        }
        raw = raw.substr(1, raw.size() - 2);
        had_brackets = true;
    }
    if (raw.empty() || raw.size() > 45) return std::nullopt;
    const std::string text(raw);

    if (!had_brackets) {
        in_addr a4{};
        if (::inet_pton(AF_INET, text.c_str(), &a4) == 1) {
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) == nullptr) return std::nullopt;
            ParsedIpLiteral out;
            out.family = 4;
            out.v4 = a4;
            out.canonical = buf;
            return out;
        }
    }

    in6_addr a6{};
    if (::inet_pton(AF_INET6, text.c_str(), &a6) == 1) {
        static constexpr uint8_t kV4MappedPrefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (std::memcmp(a6.s6_addr, kV4MappedPrefix, 12) == 0) {
            in_addr a4{};
            std::memcpy(&a4, a6.s6_addr + 12, 4);
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) == nullptr) return std::nullopt;
            ParsedIpLiteral out;
            out.family = 4;
            out.was_v4_mapped = true;
            out.v4 = a4;
            out.canonical = buf;
            return out;
        }
        char buf[INET6_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET6, &a6, buf, sizeof(buf)) == nullptr) return std::nullopt;
        ParsedIpLiteral out;
        out.family = 6;
        out.v6 = a6;
        out.canonical = buf;
        return out;
    }
    return std::nullopt;
}

bool validate_host_or_peer_ip(std::string& host_or_ip, bool allow_loopback) {
    if (host_or_ip.empty()) return false;
    const bool has_bracket =
        host_or_ip.find('[') != std::string::npos || host_or_ip.find(']') != std::string::npos;
    if (auto ip = parse_normalized_ip_literal(host_or_ip, /*allow_brackets=*/true)) {
        if (has_bracket && ip->was_v4_mapped) return false;
        if (!ip->is_valid_peer_ip(allow_loopback)) return false;
        if (ip->was_v4_mapped) host_or_ip = ip->canonical;
        return true;
    }
    return !has_bracket;
}

struct CanonicalIpBind {
    int family{0};
    std::string canonical;
    bool wildcard{false};
    uint16_t port{0};
};

std::optional<CanonicalIpBind> make_canonical_bind(const std::string& ip, uint16_t port) {
    auto parsed = parse_normalized_ip_literal(ip, /*allow_brackets=*/false);
    if (!parsed.has_value() || !parsed->is_valid_listener_ip()) return std::nullopt;
    return CanonicalIpBind{parsed->family, parsed->canonical, parsed->is_unspecified(), port};
}

bool binds_collide(const CanonicalIpBind& a, const CanonicalIpBind& b) {
    if (a.port == 0 || b.port == 0) return false;
    if (a.port != b.port || a.family != b.family) return false;
    return a.wildcard || b.wildcard || a.canonical == b.canonical;
}

struct CanonicalIpRangeBind {
    int family{0};
    std::string canonical;
    bool wildcard{false};
    uint16_t start_port{0};
    uint16_t end_port{0};
};

bool ip_hosts_overlap(int fam_a, bool wild_a, const std::string& ip_a,
                      int fam_b, bool wild_b, const std::string& ip_b) {
    if (fam_a != fam_b) return false;
    return wild_a || wild_b || ip_a == ip_b;
}

bool range_collides_with_single(const CanonicalIpRangeBind& r, const CanonicalIpBind& b) {
    if (b.port == 0 || b.port < r.start_port || b.port > r.end_port) return false;
    return ip_hosts_overlap(r.family, r.wildcard, r.canonical,
                            b.family, b.wildcard, b.canonical);
}

bool ranges_collide(const CanonicalIpRangeBind& a, const CanonicalIpRangeBind& b) {
    if (a.end_port < b.start_port || b.end_port < a.start_port) return false;
    return ip_hosts_overlap(a.family, a.wildcard, a.canonical,
                            b.family, b.wildcard, b.canonical);
}

struct BindTracker {
    std::vector<CanonicalIpBind> tcp_binds;
    std::vector<CanonicalIpBind> udp_binds;
    std::vector<CanonicalIpRangeBind> tcp_ranges;
    std::vector<CanonicalIpRangeBind> udp_ranges;

    bool add_tcp(const CanonicalIpBind& b, const std::string& label, std::string& error) {
        if (b.port == 0) return true;
        for (const auto& prev : tcp_binds) {
            if (binds_collide(b, prev)) {
                error = label + " collides with existing TCP listener on " +
                        b.canonical + ":" + std::to_string(b.port);
                return false;
            }
        }
        for (const auto& prev_r : tcp_ranges) {
            if (range_collides_with_single(prev_r, b)) {
                error = label + " collides with TCP forward range on port " +
                        std::to_string(b.port);
                return false;
            }
        }
        tcp_binds.push_back(b);
        return true;
    }

    bool add_udp(const CanonicalIpBind& b, const std::string& label, std::string& error) {
        if (b.port == 0) return true;
        for (const auto& prev : udp_binds) {
            if (binds_collide(b, prev)) {
                error = label + " collides with existing UDP listener on " +
                        b.canonical + ":" + std::to_string(b.port);
                return false;
            }
        }
        for (const auto& prev_r : udp_ranges) {
            if (range_collides_with_single(prev_r, b)) {
                error = label + " collides with UDP forward range on port " +
                        std::to_string(b.port);
                return false;
            }
        }
        udp_binds.push_back(b);
        return true;
    }

    bool add_tcp_range(const CanonicalIpRangeBind& r, const std::string& tag,
                       std::string& error) {
        for (const auto& prev : tcp_binds) {
            if (range_collides_with_single(r, prev)) {
                error = "forward " + tag + " collides with TCP listener on port " +
                        std::to_string(prev.port);
                return false;
            }
        }
        for (const auto& prev_r : tcp_ranges) {
            if (ranges_collide(r, prev_r)) {
                error = "forward " + tag + " collides with existing TCP forward range";
                return false;
            }
        }
        tcp_ranges.push_back(r);
        return true;
    }

    bool add_udp_range(const CanonicalIpRangeBind& r, const std::string& tag,
                       std::string& error) {
        for (const auto& prev : udp_binds) {
            if (range_collides_with_single(r, prev)) {
                error = "forward " + tag + " collides with UDP listener on port " +
                        std::to_string(prev.port);
                return false;
            }
        }
        for (const auto& prev_r : udp_ranges) {
            if (ranges_collide(r, prev_r)) {
                error = "forward " + tag + " collides with existing UDP forward range";
                return false;
            }
        }
        udp_ranges.push_back(r);
        return true;
    }
};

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

std::optional<ServerConfig> ServerConfig::parse(const std::string& text,
                                                std::string& error) {
    json root = json::parse(text, nullptr, /*allow_exceptions=*/false, /*ignore_comments=*/true);
    if (root.is_discarded() || !root.is_object()) {
        error = "config is not a JSON object";
        return std::nullopt;
    }

    ServerConfig config;

    if (root.contains("processName")) {
        if (!root["processName"].is_string()) {
            error = "processName must be a string";
            return std::nullopt;
        }
        const std::string pname = root["processName"].get<std::string>();
        if (pname.empty() || pname.size() > 63) {
            error = "processName length must be in 1..63";
            return std::nullopt;
        }
        for (unsigned char ch : pname) {
            if (ch < 0x21u || ch > 0x7Eu || ch == '/') {
                error = "processName must contain only non-slash printable ASCII characters";
                return std::nullopt;
            }
        }
        config.process_name = pname;
    }

    // Named landing endpoints. Names are unique and never collide with a
    // policy name (docs/architecture.md §3.2).
    std::set<std::string> endpoint_names;
    if (root.contains("landings")) {
        if (!root["landings"].is_object()) {
            error = "landings is not a JSON object";
            return std::nullopt;
        }
        for (auto it = root["landings"].begin(); it != root["landings"].end(); ++it) {
            const json& item = it.value();
            if (it.key().empty()) {
                error = "empty landing name";
                return std::nullopt;
            }
            if (endpoint_names.insert(it.key()).second == false) {
                error = "duplicate landing name " + it.key();
                return std::nullopt;
            }
            if (!item.is_object()) {
                error = "bad landing " + it.key();
                return std::nullopt;
            }
            LandingEndpointConfig endpoint;
            endpoint.name = it.key();
            endpoint.protocol = item.value("protocol", std::string());
            endpoint.address = item.value("address", std::string());
            uint64_t lport = 0;
            if (!item.contains("port") || !read_u64_strict(item["port"], lport) ||
                lport == 0 || lport > 65535) {
                error = "bad landing " + endpoint.name;
                return std::nullopt;
            }
            endpoint.port = static_cast<uint16_t>(lport);
            if (endpoint.protocol.empty() ||
                !validate_host_or_peer_ip(endpoint.address, /*allow_loopback=*/true)) {
                error = "bad landing " + endpoint.name;
                return std::nullopt;
            }
            if (item.contains("settings") && !item["settings"].is_object()) {
                error = "bad landing settings " + endpoint.name;
                return std::nullopt;
            }
            endpoint.settings_json = item.contains("settings") ? item["settings"].dump() : "{}";
            config.landing_endpoints.push_back(std::move(endpoint));
        }
    }

    // Policies: ordered, non-empty, every target exists.
    std::set<std::string> policy_names;
    if (root.contains("landingPolicies")) {
        if (!root["landingPolicies"].is_object()) {
            error = "landingPolicies is not a JSON object";
            return std::nullopt;
        }
        for (auto it = root["landingPolicies"].begin(); it != root["landingPolicies"].end(); ++it) {
            if (it.key().empty()) {
                error = "empty policy name";
                return std::nullopt;
            }
            if (!policy_names.insert(it.key()).second) {
                error = "duplicate policy name " + it.key();
                return std::nullopt;
            }
            if (endpoint_names.count(it.key()) != 0) {
                error = "policy name collides with landing name " + it.key();
                return std::nullopt;
            }
            LandingPolicyConfig policy;
            policy.name = it.key();
            if (!it.value().is_object() || !it.value().contains("targets") ||
                !it.value()["targets"].is_array()) {
                error = "policy " + policy.name + " needs targets";
                return std::nullopt;
            }
            for (const auto& target : it.value()["targets"]) {
                if (!target.is_string() || endpoint_names.count(target.get<std::string>()) == 0) {
                    error = "policy " + policy.name + " names unknown landing " +
                            (target.is_string() ? target.get<std::string>() : std::string("?"));
                    return std::nullopt;
                }
                policy.targets.push_back(target.get<std::string>());
            }
            if (policy.targets.empty()) {
                error = "policy " + policy.name + " has no targets";
                return std::nullopt;
            }
            config.landing_policies.push_back(std::move(policy));
        }
    }

    if (root.contains("defaultLandingPolicy")) {
        const auto& name = root["defaultLandingPolicy"];
        if (!name.is_string() || policy_names.count(name.get<std::string>()) == 0) {
            error = "bad defaultLandingPolicy";
            return std::nullopt;
        }
        config.default_landing_policy = name.get<std::string>();
    }

    auto validate_dns_landings = [&](const DnsConfig& dns_cfg) -> bool {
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
    };

    BindTracker bind_tracker;

    // Optional top-level standalone DNS configuration.
    if (root.contains("dns")) {
        auto parsed_dns = DnsConfig::parse(root["dns"].dump(), error);
        if (!parsed_dns.has_value()) return std::nullopt;
        if (!validate_dns_landings(*parsed_dns)) return std::nullopt;
        if (parsed_dns->listen.has_value()) {
            const uint16_t dport = parsed_dns->listen_port.value_or(53);
            auto dbind = make_canonical_bind(*parsed_dns->listen, dport);
            if (!dbind.has_value()) {
                error = "bad dns listen address";
                return std::nullopt;
            }
            parsed_dns->listen = dbind->canonical;
            if (!bind_tracker.add_tcp(*dbind, "dns", error) ||
                !bind_tracker.add_udp(*dbind, "dns", error)) {
                return std::nullopt;
            }
        }
        config.dns = std::move(*parsed_dns);
    }

    // Optional gRPC management API configuration.
    if (root.contains("api")) {
        if (!root["api"].is_object()) {
            error = "api is not a JSON object";
            return std::nullopt;
        }
        const auto& api_obj = root["api"];
        ApiConfig api;
        if (api_obj.contains("listen") && !api_obj["listen"].is_string()) {
            error = "bad api listen address";
            return std::nullopt;
        }
        api.listen = api_obj.value("listen", std::string("127.0.0.1"));
        uint64_t p = 0;
        if (!api_obj.contains("port") || !read_u64_strict(api_obj["port"], p) ||
            p == 0 || p > 65535) {
            error = "bad api port";
            return std::nullopt;
        }
        api.port = static_cast<uint16_t>(p);
        auto abind = make_canonical_bind(api.listen, api.port);
        if (!abind.has_value()) {
            error = "bad api listen address";
            return std::nullopt;
        }
        api.listen = abind->canonical;
        if (!bind_tracker.add_tcp(*abind, "api", error)) {
            return std::nullopt;
        }
        config.api = std::move(api);
    }

    // Optional opt-in upstream P2P hole-punch rendezvous broker (`p2pAssist`).
    if (root.contains("p2pAssist")) {
        if (!root["p2pAssist"].is_object()) {
            error = "p2pAssist is not a JSON object";
            return std::nullopt;
        }
        const auto& pa = root["p2pAssist"];
        static const std::set<std::string> kAllowedAssistKeys = {
            "enabled", "listen", "port", "secretFile", "waitLeaseMs", "dualStack",
        };
        for (auto it = pa.begin(); it != pa.end(); ++it) {
            if (kAllowedAssistKeys.count(it.key()) == 0) {
                error = "unknown key in p2pAssist: " + it.key();
                return std::nullopt;
            }
        }
        P2pAssistConfig acfg;
        if (pa.contains("enabled")) {
            if (!pa["enabled"].is_boolean()) {
                error = "p2pAssist enabled must be boolean";
                return std::nullopt;
            }
            acfg.enabled = pa["enabled"].get<bool>();
        }
        if (pa.contains("listen")) {
            if (!pa["listen"].is_string()) {
                error = "bad p2pAssist listen address";
                return std::nullopt;
            }
            auto lparsed = parse_normalized_ip_literal(pa["listen"].get<std::string>(), false);
            if (!lparsed.has_value() || !lparsed->is_valid_listener_ip()) {
                error = "bad p2pAssist listen address";
                return std::nullopt;
            }
            acfg.listen = lparsed->canonical;
        }
        if (pa.contains("port")) {
            uint64_t p = 0;
            if (!read_u64_strict(pa["port"], p) || p == 0 || p > 65535) {
                error = "bad p2pAssist port";
                return std::nullopt;
            }
            acfg.port = static_cast<uint16_t>(p);
        }
        if (pa.contains("secretFile")) {
            if (!pa["secretFile"].is_string() || pa["secretFile"].get<std::string>().empty()) {
                error = "bad p2pAssist secretFile";
                return std::nullopt;
            }
            acfg.secret_file = pa["secretFile"].get<std::string>();
        }
        if (pa.contains("waitLeaseMs")) {
            uint64_t wl = 0;
            if (!read_u64_strict(pa["waitLeaseMs"], wl) || wl < 500 || wl > 60000) {
                error = "bad p2pAssist waitLeaseMs (expected 500..60000)";
                return std::nullopt;
            }
            acfg.wait_lease_ms = static_cast<uint32_t>(wl);
        }
        if (pa.contains("dualStack")) {
            if (!pa["dualStack"].is_boolean()) {
                error = "p2pAssist dualStack must be boolean";
                return std::nullopt;
            }
            acfg.dual_stack = pa["dualStack"].get<bool>();
        }
        if (acfg.enabled) {
            if (!pa.contains("listen") || acfg.port == 0 || acfg.secret_file.empty()) {
                error = "enabled p2pAssist requires listen, port, and secretFile";
                return std::nullopt;
            }
            auto ab = make_canonical_bind(acfg.listen, acfg.port);
            if (!ab.has_value() || !bind_tracker.add_tcp(*ab, "p2pAssist", error)) {
                if (error.empty()) error = "bad p2pAssist listen address";
                return std::nullopt;
            }
            if (acfg.listen == "::" && acfg.dual_stack) {
                auto ab4 = make_canonical_bind("0.0.0.0", acfg.port);
                if (!ab4.has_value() || !bind_tracker.add_tcp(*ab4, "p2pAssist", error)) {
                    return std::nullopt;
                }
            }
        }
        config.p2p_assist = std::move(acfg);
    }

    // Nodes (`"inbounds": []` is valid for landing-only or link-only servers).
    if (!root.contains("inbounds") || !root["inbounds"].is_array()) {
        error = "config needs an inbounds array";
        return std::nullopt;
    }
    std::set<std::string> node_tags;
    for (const auto& item : root["inbounds"]) {
        if (!item.is_object()) {
            error = "bad inbound entry";
            return std::nullopt;
        }
        NodeConfig node;
        if ((item.contains("tag") && !item["tag"].is_string()) ||
            (item.contains("protocol") && !item["protocol"].is_string()) ||
            (item.contains("listen") && !item["listen"].is_string()) ||
            (item.contains("outbound") && !item["outbound"].is_string())) {
            error = "bad inbound entry";
            return std::nullopt;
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
            return std::nullopt;
        }
        if (node.tag.empty() || node.tag.find('>') != std::string::npos ||
            node.protocol.empty() || node.port == 0) {
            error = "bad node " + node.tag;
            return std::nullopt;
        }
        if (node.listen != "0.0.0.0" && node.listen != "::" &&
            node.listen != "127.0.0.1" && node.listen != "::1") {
            error = "bad listen " + node.listen;
            return std::nullopt;
        }

        if (item.contains("sniff")) {
            if (!item["sniff"].is_boolean()) {
                error = "node " + node.tag + " has non-boolean sniff";
                return std::nullopt;
            }
            node.sniff = item["sniff"].get<bool>();
        }

        if (item.contains("dns")) {
            auto node_dns = DnsConfig::parse(item["dns"].dump(), error);
            if (!node_dns.has_value()) return std::nullopt;
            if (!validate_dns_landings(*node_dns)) return std::nullopt;
            if (node_dns->listen.has_value()) {
                const uint16_t dport = node_dns->listen_port.value_or(53);
                auto ndbind = make_canonical_bind(*node_dns->listen, dport);
                if (!ndbind.has_value()) {
                    error = "bad dns listen address on node " + node.tag;
                    return std::nullopt;
                }
                node_dns->listen = ndbind->canonical;
                if (!bind_tracker.add_tcp(*ndbind, "node " + node.tag + " dns", error) ||
                    !bind_tracker.add_udp(*ndbind, "node " + node.tag + " dns", error)) {
                    return std::nullopt;
                }
            }
            node.dns = std::move(*node_dns);
        }

        if (item.contains("landingPolicy")) {
            const auto& policy = item["landingPolicy"];
            if (!policy.is_string() || policy_names.count(policy.get<std::string>()) == 0) {
                error = "node " + node.tag + " names unknown landing policy";
                return std::nullopt;
            }
            node.landing_policy = policy.get<std::string>();
        }
        if (item.contains("landingAccess")) {
            const auto& access = item["landingAccess"];
            if (!access.is_array()) {
                error = "node " + node.tag + " has a non-array landingAccess";
                return std::nullopt;
            }
            std::vector<std::string> allowed;
            for (const auto& name : access) {
                if (!name.is_string()) {
                    error = "node " + node.tag + " has a non-string landingAccess entry";
                    return std::nullopt;
                }
                const std::string& value = name.get<std::string>();
                if (policy_names.count(value) == 0 && endpoint_names.count(value) == 0) {
                    error = "node " + node.tag + " grants unknown landing " + value;
                    return std::nullopt;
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

        // Validate node default outbound (`default`, `native-*`, `warp-*`,
        // `landing`, or `landing:<name>`).
        if (node.outbound.rfind("landing:", 0) == 0) {
            std::string name = node.outbound.substr(8);
            if (!check_node_landing(name)) return std::nullopt;
            node.outbound_choice = OutboundChoice::Landing;
            node.landing_policy = name;
        } else if (node.outbound == "landing") {
            node.outbound_choice = OutboundChoice::Landing;
            std::string resolved =
                node.landing_policy.value_or(config.default_landing_policy.value_or(""));
            if (resolved.empty()) {
                error = "node " + node.tag + " uses bare landing without a policy";
                return std::nullopt;
            }
            if (!check_node_landing(resolved)) return std::nullopt;
        } else if (auto choice = parse_outbound(node.outbound)) {
            node.outbound_choice = *choice;
        } else {
            error = "bad outbound " + node.outbound + " on node " + node.tag;
            return std::nullopt;
        }

        if (item.contains("rules")) {
            if (!item["rules"].is_array()) {
                error = "node " + node.tag + " has a non-array rules";
                return std::nullopt;
            }
            static const std::set<std::string> kAllowedRuleKeys = {
                "outbound", "domain", "geosite", "geoip", "ip",
            };
            for (const auto& rule : item["rules"]) {
                if (!rule.is_object() || !rule.contains("outbound") ||
                    !rule["outbound"].is_string()) {
                    error = "node " + node.tag + " has a bad rule";
                    return std::nullopt;
                }
                for (auto rit = rule.begin(); rit != rule.end(); ++rit) {
                    if (kAllowedRuleKeys.count(rit.key()) == 0) {
                        error = "node " + node.tag + " rule has unknown key " + rit.key();
                        return std::nullopt;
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
                    return std::nullopt;
                }
                if (parsed.lines.empty()) {
                    error = "node " + node.tag + " rule specifies zero matchers";
                    return std::nullopt;
                }
                std::string outbound = rule["outbound"].get<std::string>();
                if (outbound.rfind("landing:", 0) == 0) {
                    parsed.choice = OutboundChoice::Landing;
                    std::string name = outbound.substr(8);
                    if (!check_node_landing(name)) return std::nullopt;
                    parsed.landing_name = name;
                } else if (outbound == "landing") {
                    parsed.choice = OutboundChoice::Landing;
                    std::string resolved =
                        node.landing_policy.value_or(config.default_landing_policy.value_or(""));
                    if (node.landing_access.has_value()) {
                        if (resolved.empty() ||
                            std::find(node.landing_access->begin(), node.landing_access->end(),
                                      resolved) == node.landing_access->end()) {
                            error = "node " + node.tag + " bare landing outside its landingAccess";
                            return std::nullopt;
                        }
                    }
                } else if (auto choice = parse_outbound(outbound)) {
                    parsed.choice = *choice;
                } else {
                    error = "bad outbound " + outbound + " on node " + node.tag;
                    return std::nullopt;
                }
                node.rules.push_back(std::move(parsed));
            }
        }

        json node_settings_obj = json::object();
        if (item.contains("settings")) {
            if (!item["settings"].is_object()) {
                error = "node " + node.tag + " has non-object settings";
                return std::nullopt;
            }
            node_settings_obj = item["settings"];
        }
        node.settings_json = node_settings_obj.dump();

        auto nbind = make_canonical_bind(node.listen, node.port);
        if (!nbind.has_value()) {
            error = "bad listen " + node.listen;
            return std::nullopt;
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
            return std::nullopt;
        }
        if (node_udp && !bind_tracker.add_udp(*nbind, "node " + node.tag, error)) {
            return std::nullopt;
        }

        if (item.contains("users")) {
            if (!item["users"].is_array()) {
                error = "node " + node.tag + " has a non-array users";
                return std::nullopt;
            }
            for (const auto& user : item["users"]) {
                if (!user.is_object() || !user.contains("email") ||
                    !user["email"].is_string()) {
                    error = "node " + node.tag + " has a user without an email";
                    return std::nullopt;
                }
            }
            node.accounts_json = item["users"].dump();
        }
        config.nodes.push_back(std::move(node));
    }

    // Optional peer-link definitions (`links.<name>`).
    std::set<std::string> link_names;
    if (root.contains("links")) {
        if (!root["links"].is_object()) {
            error = "links is not a JSON object";
            return std::nullopt;
        }
        for (auto it = root["links"].begin(); it != root["links"].end(); ++it) {
            const std::string& name = it.key();
            const json& item = it.value();
            if (name.empty()) {
                error = "empty link name";
                return std::nullopt;
            }
            if (!link_names.insert(name).second) {
                error = "duplicate link name " + name;
                return std::nullopt;
            }
            if (!item.is_object()) {
                error = "link " + name + " is not a JSON object";
                return std::nullopt;
            }

            LinkConfig link;
            link.name = name;

            if (!item.contains("protocol") || !item["protocol"].is_string() ||
                item["protocol"].get<std::string>().empty()) {
                error = "link " + name + " needs a protocol";
                return std::nullopt;
            }
            link.protocol = item["protocol"].get<std::string>();

            if (!item.contains("mode") || !item["mode"].is_string()) {
                error = "link " + name + " needs a mode";
                return std::nullopt;
            }
            const std::string mode_str = item["mode"].get<std::string>();
            if (mode_str == "dial") {
                link.mode = LinkMode::Dial;
            } else if (mode_str == "listen") {
                link.mode = LinkMode::Listen;
            } else {
                error = "link " + name + " has bad mode " + mode_str;
                return std::nullopt;
            }

            json parsed_settings = json::object();
            if (item.contains("settings")) {
                if (!item["settings"].is_object()) {
                    error = "link " + name + " has non-object settings";
                    return std::nullopt;
                }
                parsed_settings = item["settings"];
                link.settings_json = parsed_settings.dump();
            }

            if (item.contains("p2p")) {
                if (!item["p2p"].is_object()) {
                    error = "link " + name + " has non-object p2p";
                    return std::nullopt;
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
                        return std::nullopt;
                    }
                }
                LinkP2pConfig pcfg;
                pcfg.enabled = true;
                if (jp.contains("enabled")) {
                    if (!jp["enabled"].is_boolean()) {
                        error = "link " + name + " p2p enabled must be boolean";
                        return std::nullopt;
                    }
                    pcfg.enabled = jp["enabled"].get<bool>();
                }
                if (jp.contains("assistAddress")) {
                    if (!jp["assistAddress"].is_string()) {
                        error = "link " + name + " p2p has bad assistAddress";
                        return std::nullopt;
                    }
                    std::string ahost = jp["assistAddress"].get<std::string>();
                    if (!validate_host_or_peer_ip(ahost, /*allow_loopback=*/true)) {
                        error = "link " + name + " p2p has bad assistAddress";
                        return std::nullopt;
                    }
                    pcfg.assist_address = std::move(ahost);
                }
                if (jp.contains("assistPort")) {
                    uint64_t ap = 0;
                    if (!read_u64_strict(jp["assistPort"], ap) || ap == 0 || ap > 65535) {
                        error = "link " + name + " p2p has bad assistPort";
                        return std::nullopt;
                    }
                    pcfg.assist_port = static_cast<uint16_t>(ap);
                }
                if (jp.contains("secretFile")) {
                    if (!jp["secretFile"].is_string() ||
                        jp["secretFile"].get<std::string>().empty()) {
                        error = "link " + name + " p2p has bad secretFile";
                        return std::nullopt;
                    }
                    pcfg.secret_file = jp["secretFile"].get<std::string>();
                }
                if (jp.contains("rendezvousId")) {
                    if (!jp["rendezvousId"].is_string()) {
                        error = "link " + name + " p2p rendezvousId must be string";
                        return std::nullopt;
                    }
                    pcfg.rendezvous_id_hex = jp["rendezvousId"].get<std::string>();
                } else if (parsed_settings.contains("linkId") &&
                           parsed_settings["linkId"].is_string()) {
                    pcfg.rendezvous_id_hex = parsed_settings["linkId"].get<std::string>();
                }
                if (jp.contains("bindAddress")) {
                    if (!jp["bindAddress"].is_string()) {
                        error = "link " + name + " p2p has bad bindAddress";
                        return std::nullopt;
                    }
                    auto bp = parse_normalized_ip_literal(jp["bindAddress"].get<std::string>(),
                                                          /*allow_brackets=*/false);
                    if (!bp.has_value() || bp->family != 4 || !bp->is_valid_listener_ip()) {
                        error = "link " + name +
                                " p2p has bad bindAddress (expected IPv4 literal; use bindAddressV6 for IPv6)";
                        return std::nullopt;
                    }
                    pcfg.bind_address = bp->canonical;
                }
                if (jp.contains("bindPort")) {
                    uint64_t bp = 0;
                    if (!read_u64_strict(jp["bindPort"], bp) || bp > 65535) {
                        error = "link " + name + " p2p has bad bindPort";
                        return std::nullopt;
                    }
                    pcfg.bind_port = static_cast<uint16_t>(bp);
                }
                if (jp.contains("enableIpv6")) {
                    if (!jp["enableIpv6"].is_boolean()) {
                        error = "link " + name + " p2p enableIpv6 must be boolean";
                        return std::nullopt;
                    }
                    pcfg.enable_ipv6 = jp["enableIpv6"].get<bool>();
                }
                if (jp.contains("bindAddressV6")) {
                    if (!jp["bindAddressV6"].is_string()) {
                        error = "link " + name + " p2p has bad bindAddressV6 (expected IPv6 literal)";
                        return std::nullopt;
                    }
                    auto bp6 = parse_normalized_ip_literal(jp["bindAddressV6"].get<std::string>(),
                                                           /*allow_brackets=*/false);
                    if (!bp6.has_value() || bp6->was_v4_mapped || bp6->family != 6 ||
                        !bp6->is_valid_listener_ip()) {
                        error = "link " + name + " p2p has bad bindAddressV6 (expected IPv6 literal)";
                        return std::nullopt;
                    }
                    pcfg.bind_address_v6 = bp6->canonical;
                }
                if (jp.contains("bindPortV6")) {
                    uint64_t bp6 = 0;
                    if (!read_u64_strict(jp["bindPortV6"], bp6) || bp6 > 65535) {
                        error = "link " + name + " p2p has bad bindPortV6";
                        return std::nullopt;
                    }
                    pcfg.bind_port_v6 = static_cast<uint16_t>(bp6);
                }
                if (jp.contains("mappedEndpoints")) {
                    if (!jp["mappedEndpoints"].is_array() ||
                        jp["mappedEndpoints"].size() > kMaxP2pMappedEndpoints) {
                        error = "link " + name +
                                " p2p mappedEndpoints must be an array of at most 4 host:port entries";
                        return std::nullopt;
                    }
                    for (const auto& entry : jp["mappedEndpoints"]) {
                        if (!entry.is_string()) {
                            error = "link " + name + " p2p mappedEndpoints entry must be string";
                            return std::nullopt;
                        }
                        const std::string mep = entry.get<std::string>();
                        std::string mhost;
                        uint16_t mport = 0;
                        if (!split_p2p_endpoint_host_port(mep, mhost, mport)) {
                            error = "link " + name + " p2p has invalid mappedEndpoints entry " + mep;
                            return std::nullopt;
                        }
                        if (auto mip = parse_normalized_ip_literal(mhost, false)) {
                            if (mip->was_v4_mapped || !mip->is_valid_peer_ip(/*allow_loopback=*/true)) {
                                error = "link " + name + " p2p has invalid mappedEndpoints entry " + mep;
                                return std::nullopt;
                            }
                        }
                        pcfg.mapped_endpoints.push_back(mep);
                    }
                }
                if (jp.contains("punchTimeoutMs")) {
                    uint64_t pt = 0;
                    if (!read_u64_strict(jp["punchTimeoutMs"], pt) || pt < 500 || pt > 30000) {
                        error = "link " + name + " p2p punchTimeoutMs must be in 500..30000";
                        return std::nullopt;
                    }
                    pcfg.punch_timeout_ms = static_cast<uint32_t>(pt);
                }
                if (jp.contains("maxFailures")) {
                    uint64_t mf = 0;
                    if (!read_u64_strict(jp["maxFailures"], mf) || mf > 1000) {
                        error = "link " + name + " p2p maxFailures must be in 0..1000";
                        return std::nullopt;
                    }
                    pcfg.max_consecutive_failures = static_cast<uint32_t>(mf);
                }
                if (jp.contains("cooldownMs")) {
                    uint64_t cd = 0;
                    if (!read_u64_strict(jp["cooldownMs"], cd) || cd < 500 || cd > 3600000) {
                        error = "link " + name + " p2p cooldownMs must be in 500..3600000";
                        return std::nullopt;
                    }
                    pcfg.cooldown_ms = static_cast<uint32_t>(cd);
                }
                if (jp.contains("directFallback")) {
                    if (!jp["directFallback"].is_boolean()) {
                        error = "link " + name + " p2p directFallback must be boolean";
                        return std::nullopt;
                    }
                    pcfg.direct_fallback = jp["directFallback"].get<bool>();
                }
                if (pcfg.enabled) {
                    std::array<uint8_t, 16> tmp_rid{};
                    if (pcfg.assist_address.empty() || pcfg.assist_port == 0 ||
                        pcfg.secret_file.empty()) {
                        error = "link " + name +
                                " enabled p2p requires assistAddress, assistPort, and secretFile";
                        return std::nullopt;
                    }
                    if (!parse_p2p_rendezvous_id_hex(pcfg.rendezvous_id_hex, tmp_rid)) {
                        error = "link " + name +
                                " p2p requires a 32-character hex rendezvousId (or settings.linkId)";
                        return std::nullopt;
                    }
                }
                link.p2p = std::move(pcfg);
            }

            const bool p2p_active = link.p2p.has_value() && link.p2p->enabled;

            if (p2p_active) {
                if (item.contains("via")) {
                    error = "p2p link " + name + " cannot set via";
                    return std::nullopt;
                }
                if (item.contains("port")) {
                    uint64_t lport = 0;
                    if (!read_u64_strict(item["port"], lport) || lport > 65535 ||
                        (link.mode == LinkMode::Dial && lport == 0)) {
                        error = "link " + name + " has bad port";
                        return std::nullopt;
                    }
                    link.port = static_cast<uint16_t>(lport);
                }
                if (link.mode == LinkMode::Dial) {
                    if (item.contains("listen")) {
                        error = "dial link " + name + " cannot set listen";
                        return std::nullopt;
                    }
                    if (item.contains("address")) {
                        if (!item["address"].is_string()) {
                            error = "dial link " + name + " has bad address";
                            return std::nullopt;
                        }
                        std::string daddr = item["address"].get<std::string>();
                        if (!validate_host_or_peer_ip(daddr, /*allow_loopback=*/true)) {
                            error = "dial link " + name + " has bad address";
                            return std::nullopt;
                        }
                        link.address = std::move(daddr);
                    }
                    if (link.address.empty() != (link.port == 0)) {
                        error = "p2p dial link " + name +
                                " fallback requires both address and nonzero port (or neither)";
                        return std::nullopt;
                    }
                } else {
                    if (item.contains("address")) {
                        error = "listen link " + name + " cannot set address";
                        return std::nullopt;
                    }
                    if (item.contains("listen")) {
                        if (!item["listen"].is_string()) {
                            error = "listen link " + name + " has bad listen address";
                            return std::nullopt;
                        }
                        auto lp = parse_normalized_ip_literal(item["listen"].get<std::string>(),
                                                              /*allow_brackets=*/false);
                        if (!lp.has_value() || !lp->is_valid_listener_ip()) {
                            error = "listen link " + name + " has bad listen address";
                            return std::nullopt;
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
                                return std::nullopt;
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
                        return std::nullopt;
                    }
                }
                if (link.p2p->enable_ipv6 && link.p2p->bind_port_v6 != 0) {
                    const std::string eff_v6 =
                        !link.p2p->bind_address_v6.empty()
                            ? link.p2p->bind_address_v6
                            : (link.p2p->bind_address == "127.0.0.1" ? "::1" : "::");
                    auto b6 = make_canonical_bind(eff_v6, link.p2p->bind_port_v6);
                    if (!b6.has_value() || !bind_tracker.add_tcp(*b6, "link " + name, error)) {
                        if (error.empty()) error = "link " + name + " has bad p2p bindAddressV6";
                        return std::nullopt;
                    }
                }
            } else {
                uint64_t lport = 0;
                if (!item.contains("port") || !read_u64_strict(item["port"], lport) ||
                    lport == 0 || lport > 65535) {
                    error = "link " + name + " has bad port";
                    return std::nullopt;
                }
                link.port = static_cast<uint16_t>(lport);

                if (link.mode == LinkMode::Dial) {
                    if (item.contains("listen")) {
                        error = "dial link " + name + " cannot set listen";
                        return std::nullopt;
                    }
                    if (!item.contains("address") || !item["address"].is_string()) {
                        error = "dial link " + name + " needs address";
                        return std::nullopt;
                    }
                    std::string daddr = item["address"].get<std::string>();
                    if (!validate_host_or_peer_ip(daddr, /*allow_loopback=*/true)) {
                        error = "dial link " + name + " has bad address";
                        return std::nullopt;
                    }
                    link.address = std::move(daddr);

                    if (item.contains("via")) {
                        if (!item["via"].is_string()) {
                            error = "link " + name + " has non-string via";
                            return std::nullopt;
                        }
                        const std::string via = item["via"].get<std::string>();
                        if (via == "landing") {
                            if (!config.default_landing_policy.has_value()) {
                                error = "link " + name +
                                        " uses bare landing without defaultLandingPolicy";
                                return std::nullopt;
                            }
                        } else if (via.rfind("landing:", 0) == 0) {
                            const std::string target = via.substr(8);
                            if (target.empty() ||
                                (endpoint_names.count(target) == 0 &&
                                 policy_names.count(target) == 0)) {
                                error = "link " + name + " names unknown landing " + target;
                                return std::nullopt;
                            }
                        } else {
                            error = "link " + name + " has bad via " + via;
                            return std::nullopt;
                        }
                        link.via = via;
                    }
                } else {
                    if (item.contains("address")) {
                        error = "listen link " + name + " cannot set address";
                        return std::nullopt;
                    }
                    if (item.contains("via")) {
                        error = "listen link " + name + " cannot set via";
                        return std::nullopt;
                    }
                    if (!item.contains("listen") || !item["listen"].is_string()) {
                        error = "listen link " + name + " needs listen";
                        return std::nullopt;
                    }
                    const std::string raw_listen = item["listen"].get<std::string>();
                    auto bind = make_canonical_bind(raw_listen, link.port);
                    if (!bind.has_value()) {
                        error = "listen link " + name + " has bad listen address " + raw_listen;
                        return std::nullopt;
                    }
                    link.listen = bind->canonical;
                    if (!bind_tracker.add_tcp(*bind, "listen link " + name, error)) {
                        return std::nullopt;
                    }
                }
            }

            if (item.contains("streams")) {
                uint64_t streams = 0;
                if (!read_u64_strict(item["streams"], streams) || streams > 16) {
                    error = "link " + name + " has bad streams";
                    return std::nullopt;
                }
                link.streams = static_cast<uint8_t>(streams);
                link.streams_explicit = true;
            }

            if (item.contains("mtu")) {
                uint64_t mtu = 0;
                if (!read_u64_strict(item["mtu"], mtu) || mtu < 1280 || mtu > 9000) {
                    error = "link " + name + " has bad mtu";
                    return std::nullopt;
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
                    return std::nullopt;
                }
                link.probe_interval_ms = static_cast<uint32_t>(interval_ms);

                if (has_probe_timeout) {
                    uint64_t timeout_ms = 0;
                    if (!read_u64_strict(item["probeTimeoutMs"], timeout_ms) ||
                        timeout_ms <= interval_ms ||
                        timeout_ms > std::numeric_limits<uint32_t>::max()) {
                        error = "link " + name + " requires probeTimeoutMs > probeIntervalMs";
                        return std::nullopt;
                    }
                    link.probe_timeout_ms = static_cast<uint32_t>(timeout_ms);
                }
            }

            if (item.contains("fastFailoverMs")) {
                uint64_t ff = 0;
                if (!read_u64_strict(item["fastFailoverMs"], ff) ||
                    ff > std::numeric_limits<uint32_t>::max()) {
                    error = "link " + name + " has bad fastFailoverMs";
                    return std::nullopt;
                }
                link.fast_failover_ms = static_cast<uint32_t>(ff);
                link.fast_failover_explicit = true;
            }

            if (item.contains("reliability")) {
                if (!item["reliability"].is_object()) {
                    error = "link " + name + " has non-object reliability";
                    return std::nullopt;
                }
                const auto& jr = item["reliability"];
                static const std::set<std::string> kAllowedReliabilityKeys = {
                    "enabled", "mode", "windowMs", "flushMs", "jitterBufferMs",
                    "dataShards", "parityShards", "smallPacketBytes", "stripeLandings",
                };
                for (auto rit = jr.begin(); rit != jr.end(); ++rit) {
                    if (kAllowedReliabilityKeys.count(rit.key()) == 0) {
                        error = "link " + name + " reliability has unknown key " + rit.key();
                        return std::nullopt;
                    }
                }
                LinkReliabilityConfig rcfg;
                rcfg.enabled = true;
                bool explicit_enabled = false;
                if (jr.contains("enabled")) {
                    if (!jr["enabled"].is_boolean()) {
                        error = "link " + name + " reliability enabled must be boolean";
                        return std::nullopt;
                    }
                    rcfg.enabled = jr["enabled"].get<bool>();
                    explicit_enabled = true;
                }
                if (jr.contains("mode")) {
                    if (!jr["mode"].is_string()) {
                        error = "link " + name + " reliability mode must be string";
                        return std::nullopt;
                    }
                    const std::string m = jr["mode"].get<std::string>();
                    if (m == "off") {
                        rcfg.mode = LinkReliabilityMode::Off;
                        if (!explicit_enabled) {
                            rcfg.enabled = false;
                        } else if (rcfg.enabled) {
                            error = "link " + name + " reliability cannot enable mode 'off'";
                            return std::nullopt;
                        }
                    } else if (m == "adaptive") {
                        rcfg.mode = LinkReliabilityMode::Adaptive;
                    } else if (m == "fec") {
                        rcfg.mode = LinkReliabilityMode::Fec;
                    } else if (m == "duplicate") {
                        rcfg.mode = LinkReliabilityMode::Duplicate;
                    } else {
                        error = "link " + name + " reliability has bad mode " + m;
                        return std::nullopt;
                    }
                }
                if (jr.contains("windowMs")) {
                    uint64_t wm = 0;
                    if (!read_u64_strict(jr["windowMs"], wm) || wm < 1 || wm > 50) {
                        error = "link " + name + " reliability windowMs must be in 1..50";
                        return std::nullopt;
                    }
                    rcfg.window_ms = static_cast<uint32_t>(wm);
                }
                if (jr.contains("flushMs")) {
                    uint64_t fm = 0;
                    if (!read_u64_strict(jr["flushMs"], fm) || fm < 1 || fm > 25) {
                        error = "link " + name + " reliability flushMs must be in 1..25";
                        return std::nullopt;
                    }
                    rcfg.flush_ms = static_cast<uint32_t>(fm);
                } else if (rcfg.flush_ms > rcfg.window_ms) {
                    rcfg.flush_ms = rcfg.window_ms;
                }
                if (rcfg.flush_ms > rcfg.window_ms) {
                    error = "link " + name + " reliability flushMs cannot exceed windowMs";
                    return std::nullopt;
                }
                if (jr.contains("jitterBufferMs")) {
                    uint64_t jm = 0;
                    if (!read_u64_strict(jr["jitterBufferMs"], jm) || jm > 20) {
                        error = "link " + name + " reliability jitterBufferMs must be in 0..20";
                        return std::nullopt;
                    }
                    rcfg.jitter_buffer_ms = static_cast<uint32_t>(jm);
                }
                if (rcfg.jitter_buffer_ms > rcfg.window_ms) {
                    error = "link " + name + " reliability jitterBufferMs cannot exceed windowMs";
                    return std::nullopt;
                }
                if (jr.contains("dataShards")) {
                    uint64_t ds = 0;
                    if (!read_u64_strict(jr["dataShards"], ds) || ds < 2 || ds > 16) {
                        error = "link " + name + " reliability dataShards must be in 2..16";
                        return std::nullopt;
                    }
                    rcfg.data_shards = static_cast<uint8_t>(ds);
                }
                if (jr.contains("parityShards")) {
                    uint64_t ps = 0;
                    if (!read_u64_strict(jr["parityShards"], ps) || ps < 1 || ps > 4) {
                        error = "link " + name + " reliability parityShards must be in 1..4";
                        return std::nullopt;
                    }
                    rcfg.parity_shards = static_cast<uint8_t>(ps);
                }
                if (jr.contains("smallPacketBytes")) {
                    uint64_t sb = 0;
                    if (!read_u64_strict(jr["smallPacketBytes"], sb) || sb > 1500) {
                        error = "link " + name + " reliability smallPacketBytes must be in 0..1500";
                        return std::nullopt;
                    }
                    rcfg.small_packet_bytes = static_cast<uint16_t>(sb);
                }
                if (jr.contains("stripeLandings")) {
                    if (!jr["stripeLandings"].is_boolean()) {
                        error = "link " + name + " reliability stripeLandings must be boolean";
                        return std::nullopt;
                    }
                    rcfg.stripe_landings = jr["stripeLandings"].get<bool>();
                }
                link.reliability = std::move(rcfg);
            }

            if (item.contains("allowFrom")) {
                if (link.mode != LinkMode::Listen) {
                    error = "dial link " + name + " cannot set allowFrom";
                    return std::nullopt;
                }
                if (!item["allowFrom"].is_array() || item["allowFrom"].empty()) {
                    error = "listen link " + name + " allowFrom must be a non-empty array";
                    return std::nullopt;
                }
                for (const auto& entry : item["allowFrom"]) {
                    if (!entry.is_string() || entry.get<std::string>().empty()) {
                        error = "listen link " + name + " allowFrom entry must be a non-empty string";
                        return std::nullopt;
                    }
                    const std::string raw = entry.get<std::string>();
                    const auto slash = raw.find('/');
                    if (slash == std::string::npos) {
                        auto ip = parse_normalized_ip_literal(raw, /*allow_brackets=*/false);
                        if (!ip.has_value() || !ip->is_valid_peer_ip(/*allow_loopback=*/true)) {
                            error = "listen link " + name + " allowFrom has invalid IP " + raw;
                            return std::nullopt;
                        }
                        link.allow_from.push_back(ip->canonical +
                                                  (ip->family == 4 ? "/32" : "/128"));
                    } else {
                        std::string norm_cidr = raw;
                        const std::string ip_part = raw.substr(0, slash);
                        const std::string len_part = raw.substr(slash + 1);
                        auto ip = parse_normalized_ip_literal(ip_part, /*allow_brackets=*/false);
                        if (!ip.has_value()) {
                            error = "listen link " + name + " allowFrom has invalid CIDR " + raw;
                            return std::nullopt;
                        }
                        if (ip->was_v4_mapped) {
                            uint32_t plen = 0;
                            if (!bgp::parse_strict_u32_decimal(len_part, plen) ||
                                plen < 96u || plen > 128u) {
                                error = "listen link " + name + " allowFrom has invalid CIDR " + raw;
                                return std::nullopt;
                            }
                            norm_cidr = ip->canonical + "/" + std::to_string(plen - 96u);
                        }
                        std::string why;
                        auto cidr = bgp::parse_interface_cidr(norm_cidr, &why);
                        if (!cidr.has_value()) {
                            // Also allow `/0` if explicitly configured as `"0.0.0.0/0"` or `"::/0"`.
                            auto sc = bgp::parse_strict_cidr(norm_cidr, &why);
                            if (!sc.has_value() || sc->prefix != 0) {
                                error = "listen link " + name + " allowFrom has invalid CIDR " + raw;
                                return std::nullopt;
                            }
                            link.allow_from.push_back(sc->network.to_string() + "/" +
                                                      std::to_string(sc->prefix));
                        } else {
                            if (ip->is_multicast_or_reserved() || ip->is_link_local() ||
                                ip->is_this_network_v4_nonzero()) {
                                error = "listen link " + name + " allowFrom has invalid CIDR " + raw;
                                return std::nullopt;
                            }
                            const ip_stack::IpCidr canon = bgp::canonicalize_cidr(*cidr);
                            link.allow_from.push_back(canon.network.to_string() + "/" +
                                                      std::to_string(canon.prefix));
                        }
                    }
                }
            }

            config.links.push_back(std::move(link));
        }
    }

    // Optional MP-BGP router configuration (`bgp`).
    if (root.contains("bgp")) {
        if (!root["bgp"].is_object()) {
            error = "bgp is not a JSON object";
            return std::nullopt;
        }
        const json& bgp_obj = root["bgp"];
        BgpServerConfig bgp;

        uint64_t asn = 0;
        if (!bgp_obj.contains("asn") || !read_u64_strict(bgp_obj["asn"], asn) || asn == 0 ||
            asn > std::numeric_limits<uint32_t>::max()) {
            error = "bad bgp asn";
            return std::nullopt;
        }
        bgp.asn = static_cast<uint32_t>(asn);

        if (!bgp_obj.contains("routerId") || !bgp_obj["routerId"].is_string() ||
            !is_nonzero_ipv4_literal(bgp_obj["routerId"].get<std::string>())) {
            error = "bad bgp routerId";
            return std::nullopt;
        }
        bgp.router_id = bgp_obj["routerId"].get<std::string>();

        if (bgp_obj.contains("maxPaths")) {
            uint64_t mp = 0;
            if (!read_u64_strict(bgp_obj["maxPaths"], mp) || mp < 1 || mp > 64) {
                error = "bad bgp maxPaths (expected 1..64)";
                return std::nullopt;
            }
            bgp.max_paths = static_cast<uint32_t>(mp);
        }

        if (bgp_obj.contains("routeMaps")) {
            if (!bgp_obj["routeMaps"].is_object()) {
                error = "bgp routeMaps must be a JSON object";
                return std::nullopt;
            }
            for (auto it = bgp_obj["routeMaps"].begin(); it != bgp_obj["routeMaps"].end(); ++it) {
                if (it.key().empty()) {
                    error = "bgp routeMaps name cannot be empty";
                    return std::nullopt;
                }
                std::vector<bgp::RouteMapRule> rules;
                std::string rerr;
                if (!bgp::parse_route_map_rule_array(it.value(), rules, rerr)) {
                    error = "bgp routeMaps." + it.key() + ": " + rerr;
                    return std::nullopt;
                }
                bgp.route_maps.emplace(it.key(), std::move(rules));
            }
        }

        if (bgp_obj.contains("tun")) {
            if (!bgp_obj["tun"].is_object()) {
                error = "bgp tun is not a JSON object";
                return std::nullopt;
            }
            const json& tun_obj = bgp_obj["tun"];
            if (tun_obj.contains("enabled")) {
                if (!tun_obj["enabled"].is_boolean()) {
                    error = "bgp tun enabled must be boolean";
                    return std::nullopt;
                }
                bgp.tun.enabled = tun_obj["enabled"].get<bool>();
            }
            if (tun_obj.contains("name")) {
                if (!tun_obj["name"].is_string()) {
                    error = "bgp tun name must be string";
                    return std::nullopt;
                }
                bgp.tun.name = tun_obj["name"].get<std::string>();
            }
            if (tun_obj.contains("addresses")) {
                if (!tun_obj["addresses"].is_array()) {
                    error = "bgp tun addresses must be an array";
                    return std::nullopt;
                }
                for (const auto& addr_item : tun_obj["addresses"]) {
                    if (!addr_item.is_string()) {
                        error = "bgp tun address must be string";
                        return std::nullopt;
                    }
                    const std::string cidr = addr_item.get<std::string>();
                    uint8_t plen = 0;
                    uint8_t fbits = 0;
                    if (!parse_cidr(cidr, /*allow_zero_prefix=*/false, plen, fbits)) {
                        error = "bad bgp tun address " + cidr;
                        return std::nullopt;
                    }
                    bgp.tun.addresses.push_back(cidr);
                }
            }
            if (tun_obj.contains("mtu")) {
                uint64_t tmtu = 0;
                if (!read_u64_strict(tun_obj["mtu"], tmtu) || tmtu < 1280 || tmtu > 9000) {
                    error = "bad bgp tun mtu";
                    return std::nullopt;
                }
                bgp.tun.mtu = static_cast<uint16_t>(tmtu);
            }
        }

        if (bgp.tun.enabled) {
            for (const auto& link : config.links) {
                if (link.mtu > bgp.tun.mtu) {
                    error = "link " + link.name + " mtu exceeds bgp tun mtu";
                    return std::nullopt;
                }
            }
        }

        if (bgp_obj.contains("networks")) {
            if (!bgp_obj["networks"].is_array()) {
                error = "bgp networks must be an array";
                return std::nullopt;
            }
            for (const auto& net_item : bgp_obj["networks"]) {
                if (!net_item.is_string()) {
                    error = "bgp network must be string";
                    return std::nullopt;
                }
                const std::string cidr = net_item.get<std::string>();
                uint8_t plen = 0;
                uint8_t fbits = 0;
                if (!parse_cidr(cidr, /*allow_zero_prefix=*/true, plen, fbits)) {
                    error = "bad bgp network " + cidr;
                    return std::nullopt;
                }
                bgp.networks.push_back(cidr);
            }
        }

        if (bgp_obj.contains("neighbors")) {
            if (!bgp_obj["neighbors"].is_array()) {
                error = "bgp neighbors must be an array";
                return std::nullopt;
            }
            std::set<std::string> neighbor_links;
            for (const auto& nbr_item : bgp_obj["neighbors"]) {
                if (!nbr_item.is_object()) {
                    error = "bgp neighbor is not a JSON object";
                    return std::nullopt;
                }
                if (!nbr_item.contains("link") || !nbr_item["link"].is_string() ||
                    nbr_item["link"].get<std::string>().empty()) {
                    error = "bgp neighbor needs link";
                    return std::nullopt;
                }
                const std::string link_ref = nbr_item["link"].get<std::string>();
                if (link_names.count(link_ref) == 0) {
                    error = "bgp neighbor names unknown link " + link_ref;
                    return std::nullopt;
                }
                if (!neighbor_links.insert(link_ref).second) {
                    error = "duplicate bgp neighbor for link " + link_ref;
                    return std::nullopt;
                }

                CommonNeighborFields common;
                if (!parse_common_bgp_neighbor(nbr_item, bgp.asn, bgp.route_maps,
                                               /*default_keepalive=*/0,
                                               /*default_hold=*/0,
                                               "bgp neighbor " + link_ref, common, error)) {
                    return std::nullopt;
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
                return std::nullopt;
            }
            const std::string blisten = bgp_obj["listen"].get<std::string>();
            if (bgp_obj.contains("listenPort") || bgp_obj.contains("port")) {
                const json& pval =
                    bgp_obj.contains("listenPort") ? bgp_obj["listenPort"] : bgp_obj["port"];
                uint64_t bp = 0;
                if (!read_u64_strict(pval, bp) || bp == 0 || bp > 65535) {
                    error = "bad bgp listenPort";
                    return std::nullopt;
                }
                bgp.listen_port = static_cast<uint16_t>(bp);
            }
            auto bbind = make_canonical_bind(blisten, bgp.listen_port);
            if (!bbind.has_value()) {
                error = "bad bgp listen address " + blisten;
                return std::nullopt;
            }
            if (!bind_tracker.add_tcp(*bbind, "bgp listen", error)) {
                return std::nullopt;
            }
            bgp.listen = bbind->canonical;
        } else if (bgp_obj.contains("listenPort") || bgp_obj.contains("port")) {
            error = "bgp listenPort requires listen";
            return std::nullopt;
        }

        if (bgp_obj.contains("externalNeighbors")) {
            if (!bgp_obj["externalNeighbors"].is_array()) {
                error = "bgp externalNeighbors must be an array";
                return std::nullopt;
            }
            std::set<std::pair<std::string, uint16_t>> seen_ext;
            for (const auto& ext_item : bgp_obj["externalNeighbors"]) {
                if (!ext_item.is_object()) {
                    error = "bgp externalNeighbor is not a JSON object";
                    return std::nullopt;
                }
                if (!ext_item.contains("address") || !ext_item["address"].is_string()) {
                    error = "bgp externalNeighbor needs address";
                    return std::nullopt;
                }
                const std::string addr = ext_item["address"].get<std::string>();
                uint16_t eport = 179;
                if (ext_item.contains("port")) {
                    uint64_t ep = 0;
                    if (!read_u64_strict(ext_item["port"], ep) || ep == 0 || ep > 65535) {
                        error = "bgp externalNeighbor has bad port";
                        return std::nullopt;
                    }
                    eport = static_cast<uint16_t>(ep);
                }
                auto eparsed = parse_normalized_ip_literal(addr, /*allow_brackets=*/false);
                if (!eparsed.has_value() || !eparsed->is_valid_peer_ip(/*allow_loopback=*/true)) {
                    error = "bgp externalNeighbor has bad address " + addr;
                    return std::nullopt;
                }
                if (!seen_ext.insert({eparsed->canonical, eport}).second) {
                    error = "duplicate bgp externalNeighbor " + addr + ":" +
                            std::to_string(eport);
                    return std::nullopt;
                }

                bool passive = false;
                if (ext_item.contains("passive")) {
                    if (!ext_item["passive"].is_boolean()) {
                        error = "bgp externalNeighbor has non-boolean passive";
                        return std::nullopt;
                    }
                    passive = ext_item["passive"].get<bool>();
                }
                if (passive && !bgp.listen.has_value()) {
                    error = "passive bgp externalNeighbor requires bgp listen";
                    return std::nullopt;
                }

                CommonNeighborFields common;
                if (!parse_common_bgp_neighbor(ext_item, bgp.asn, bgp.route_maps,
                                               /*default_keepalive=*/60,
                                               /*default_hold=*/180,
                                               "bgp externalNeighbor " + eparsed->canonical,
                                               common, error)) {
                    return std::nullopt;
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

    // Optional native BGP overlay port-forwarding rules (`forwards`).
    if (root.contains("forwards")) {
        if (!root["forwards"].is_array()) {
            error = "forwards is not a JSON array";
            return std::nullopt;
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
                return std::nullopt;
            }
            for (auto it = item.begin(); it != item.end(); ++it) {
                if (kAllowedForwardKeys.count(it.key()) == 0) {
                    error = "forward has unknown key " + it.key();
                    return std::nullopt;
                }
            }

            ForwardConfig fwd;
            if (!item.contains("tag") || !item["tag"].is_string()) {
                error = "forward entry needs string tag";
                return std::nullopt;
            }
            fwd.tag = item["tag"].get<std::string>();
            if (fwd.tag.empty() || fwd.tag.find('>') != std::string::npos) {
                error = "bad forward tag " + fwd.tag;
                return std::nullopt;
            }
            if (!forward_tags.insert(fwd.tag).second || node_tags.count(fwd.tag) != 0) {
                error = "duplicate forward tag " + fwd.tag;
                return std::nullopt;
            }

            if (item.contains("listen")) {
                if (!item["listen"].is_string()) {
                    error = "forward " + fwd.tag + " listen must be string";
                    return std::nullopt;
                }
                fwd.listen = item["listen"].get<std::string>();
            }
            auto host_bind = make_canonical_bind(fwd.listen, 1);
            if (!host_bind.has_value()) {
                error = "forward " + fwd.tag + " has bad listen address " + fwd.listen;
                return std::nullopt;
            }
            fwd.listen = host_bind->canonical;

            if (!item.contains("ports") ||
                !parse_forward_ports(item["ports"], fwd.port_ranges, error)) {
                if (error.empty()) error = "forward " + fwd.tag + " needs ports";
                return std::nullopt;
            }

            if (item.contains("transport")) {
                if (!item["transport"].is_string()) {
                    error = "forward " + fwd.tag + " transport must be string";
                    return std::nullopt;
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
                    return std::nullopt;
                }
            }

            if (!item.contains("target") || !item["target"].is_string()) {
                error = "forward " + fwd.tag + " needs string target";
                return std::nullopt;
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
                    return std::nullopt;
                }
                clean_target = tip->canonical;
            } else if (target_has_bracket) {
                error = "forward " + fwd.tag + " has invalid bracketed target";
                return std::nullopt;
            }
            if (clean_target.empty() ||
                dns_wire::normalize_host(clean_target) == "localhost") {
                error = "forward " + fwd.tag + " has invalid target";
                return std::nullopt;
            }
            fwd.target = std::move(clean_target);

            if (item.contains("targetPort")) {
                uint64_t tp = 0;
                if (!read_u64_strict(item["targetPort"], tp) || tp > 65535) {
                    error = "forward " + fwd.tag + " has bad targetPort";
                    return std::nullopt;
                }
                fwd.target_port = static_cast<uint16_t>(tp);
            }

            std::optional<std::string> mode_text;
            if (item.contains("targetPortMode")) {
                if (!item["targetPortMode"].is_string()) {
                    error = "forward " + fwd.tag + " targetPortMode must be string";
                    return std::nullopt;
                }
                mode_text = item["targetPortMode"].get<std::string>();
            }

            if (fwd.target_port == 0) {
                if (mode_text.has_value() && *mode_text != "same") {
                    error = "forward " + fwd.tag + " targetPortMode requires nonzero targetPort";
                    return std::nullopt;
                }
                fwd.target_port_mode = ForwardTargetPortMode::Same;
            } else {
                if (!mode_text.has_value() || *mode_text == "offset") {
                    if (fwd.port_ranges.size() != 1) {
                        error = "forward " + fwd.tag +
                                " with multiple port ranges and targetPort requires targetPortMode 'fixed'";
                        return std::nullopt;
                    }
                    const uint32_t span =
                        uint32_t(fwd.port_ranges.front().end) - fwd.port_ranges.front().start;
                    if (uint32_t(fwd.target_port) + span > 65535u) {
                        error = "forward " + fwd.tag + " targetPort range overflows 65535";
                        return std::nullopt;
                    }
                    fwd.target_port_mode = ForwardTargetPortMode::Offset;
                } else if (*mode_text == "fixed") {
                    fwd.target_port_mode = ForwardTargetPortMode::Fixed;
                } else {
                    error = "forward " + fwd.tag + " has bad targetPortMode " + *mode_text;
                    return std::nullopt;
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
                    return std::nullopt;
                }

                CanonicalIpRangeBind rb{host_bind->family, host_bind->canonical,
                                        host_bind->wildcard, pr.start, pr.end};
                if (use_tcp && !bind_tracker.add_tcp_range(rb, fwd.tag, error)) {
                    return std::nullopt;
                }
                if (use_udp && !bind_tracker.add_udp_range(rb, fwd.tag, error)) {
                    return std::nullopt;
                }
            }

            config.forwards.push_back(std::move(fwd));
        }
    }

    const bool forward_client_used = !config.forwards.empty();
    if (forward_client_used) {
        if (!config.bgp.has_value()) {
            error = "forwards require bgp configuration";
            return std::nullopt;
        }
        bool has_local_v4 = false;
        bool has_local_v6 = false;
        compute_bgp_local_forward_families(*config.bgp, /*forward_client_enabled=*/true,
                                           has_local_v4, has_local_v6);
        if (!has_local_v4 && !has_local_v6) {
            error = "forwards require a local BGP address in bgp.tun.addresses or bgp.networks";
            return std::nullopt;
        }
        for (const auto& fwd : config.forwards) {
            if (auto tip = ip_stack::IpAddr::parse(fwd.target); tip.has_value()) {
                if (tip->is_v4() && !has_local_v4) {
                    error = "forward " + fwd.tag + " targets IPv4 without a local IPv4 BGP address";
                    return std::nullopt;
                }
                if (tip->is_v6() && !has_local_v6) {
                    error = "forward " + fwd.tag + " targets IPv6 without a local IPv6 BGP address";
                    return std::nullopt;
                }
            }
        }
    }

    if (config.bgp.has_value()) {
        const auto& bgp = *config.bgp;
        if (!bgp.tun.enabled && !forward_client_used && !bgp.networks.empty()) {
            error = "bgp transit-only node cannot originate networks when tun is disabled";
            return std::nullopt;
        }
    }

    return config;
}

}  // namespace kerlico
