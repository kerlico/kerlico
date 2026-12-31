#pragma once

/// Protocol-agnostic MP-BGP router, neighbor policy, and TUN configuration.

#include "kerlico/ip_stack/ip_stack.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstring>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace kerlico::bgp {

struct IpCidrLess {
    bool operator()(const ip_stack::IpCidr& a, const ip_stack::IpCidr& b) const noexcept {
        if (a.network != b.network) return a.network < b.network;
        return a.prefix < b.prefix;
    }
};

/// Masks host bits beyond `cidr.prefix` so prefix comparisons and `IpCidr::contains`
/// operate on canonical network prefixes even if `cidr.network` carried an interface IP.
inline ip_stack::IpCidr canonicalize_cidr(const ip_stack::IpCidr& cidr) {
    ip_stack::IpCidr out;
    if (!cidr.network.valid()) return out;
    const int max_bits = cidr.network.is_v4() ? 32 : 128;
    const int plen = (cidr.prefix < 0) ? 0 : (cidr.prefix > max_bits ? max_bits : cidr.prefix);
    out.network.family = cidr.network.family;
    out.prefix = plen;
    const int full_bytes = plen / 8;
    const int rem_bits = plen % 8;
    if (full_bytes > 0) {
        std::memcpy(out.network.bytes.data(), cidr.network.bytes.data(),
                    static_cast<size_t>(full_bytes));
    }
    if (rem_bits > 0) {
        const uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
        out.network.bytes[static_cast<size_t>(full_bytes)] =
            static_cast<uint8_t>(cidr.network.bytes[static_cast<size_t>(full_bytes)] & mask);
    }
    return out;
}

/// Parses an explicit `"addr/len"` CIDR requiring zero host bits outside `len`.
inline std::optional<ip_stack::IpCidr> parse_strict_cidr(const std::string& text,
                                                         std::string* error = nullptr) {
    const auto slash = text.find('/');
    if (slash == std::string::npos) {
        if (error) *error = "CIDR must include '/prefixLength': " + text;
        return std::nullopt;
    }
    const auto ip = ip_stack::IpAddr::parse(text.substr(0, slash));
    if (!ip.has_value()) {
        if (error) *error = "invalid IP address in CIDR: " + text;
        return std::nullopt;
    }
    const std::string plen_str = text.substr(slash + 1);
    if (plen_str.empty() || plen_str.size() > 3) {
        if (error) *error = "invalid prefix length in CIDR: " + text;
        return std::nullopt;
    }
    int plen = 0;
    for (char c : plen_str) {
        if (c < '0' || c > '9') {
            if (error) *error = "non-numeric prefix length in CIDR: " + text;
            return std::nullopt;
        }
        plen = plen * 10 + (c - '0');
    }
    const int max_bits = ip->is_v4() ? 32 : 128;
    if (plen < 0 || plen > max_bits) {
        if (error) *error = "prefix length out of range in CIDR: " + text;
        return std::nullopt;
    }
    ip_stack::IpCidr raw{*ip, plen};
    ip_stack::IpCidr canon = canonicalize_cidr(raw);
    if (canon.network != *ip) {
        if (error) *error = "non-zero host bits in network prefix: " + text;
        return std::nullopt;
    }
    return canon;
}

/// Parses a TUN interface address `"ip/len"` while preserving the exact interface host IP
/// in `IpCidr::network` and the prefix length in `IpCidr::prefix`.
inline std::optional<ip_stack::IpCidr> parse_interface_cidr(const std::string& text,
                                                            std::string* error = nullptr) {
    const auto slash = text.find('/');
    if (slash == std::string::npos) {
        if (error) *error = "interface address must include '/prefixLength': " + text;
        return std::nullopt;
    }
    const auto ip = ip_stack::IpAddr::parse(text.substr(0, slash));
    if (!ip.has_value()) {
        if (error) *error = "invalid interface IP address: " + text;
        return std::nullopt;
    }
    const std::string plen_str = text.substr(slash + 1);
    if (plen_str.empty() || plen_str.size() > 3) {
        if (error) *error = "invalid interface prefix length: " + text;
        return std::nullopt;
    }
    int plen = 0;
    for (char c : plen_str) {
        if (c < '0' || c > '9') {
            if (error) *error = "non-numeric interface prefix length: " + text;
            return std::nullopt;
        }
        plen = plen * 10 + (c - '0');
    }
    const int max_bits = ip->is_v4() ? 32 : 128;
    if (plen < 1 || plen > max_bits) {
        if (error) *error = "interface prefix length out of range: " + text;
        return std::nullopt;
    }
    return ip_stack::IpCidr{*ip, plen};
}

/// Derives the virtual link-local IPv6 address `fe80::aefe:HHHH:LLLL` from an IPv4 `router_id`.
inline std::optional<ip_stack::IpAddr> derive_virtual_link_local(
    const ip_stack::IpAddr& router_id) {
    if (!router_id.is_v4() || router_id.to_v4_host_u32() == 0) {
        return std::nullopt;
    }
    ip_stack::IpAddr out;
    out.family = 6;
    out.bytes.fill(0);
    out.bytes[0] = 0xFE;
    out.bytes[1] = 0x80;
    out.bytes[10] = 0xAE;
    out.bytes[11] = 0xFE;
    out.bytes[12] = router_id.bytes[0];
    out.bytes[13] = router_id.bytes[1];
    out.bytes[14] = router_id.bytes[2];
    out.bytes[15] = router_id.bytes[3];
    return out;
}

inline bool is_link_local_v6(const ip_stack::IpAddr& addr) {
    return addr.is_v6() && addr.bytes[0] == 0xFE && (addr.bytes[1] & 0xC0u) == 0x80u;
}

inline bool is_unspecified_addr(const ip_stack::IpAddr& addr) {
    if (addr.is_v4()) return addr.to_v4_host_u32() == 0;
    if (addr.is_v6()) {
        for (uint8_t b : addr.bytes) {
            if (b != 0) return false;
        }
        return true;
    }
    return true;
}

inline bool is_loopback_addr(const ip_stack::IpAddr& addr) {
    if (addr.is_v4()) return addr.bytes[0] == 127;
    if (addr.is_v6()) {
        for (size_t i = 0; i < 15; ++i) {
            if (addr.bytes[i] != 0) return false;
        }
        return addr.bytes[15] == 1;
    }
    return false;
}

inline bool is_multicast_or_broadcast_addr(const ip_stack::IpAddr& addr) {
    if (addr.is_v4()) {
        return (addr.bytes[0] & 0xF0u) == 0xE0u || addr.to_v4_host_u32() == 0xFFFFFFFFu;
    }
    if (addr.is_v6()) {
        return addr.bytes[0] == 0xFFu;
    }
    return false;
}

/// Returns true if `raw_cidr` is a reserved/bogon NLRI destination that must never be
/// imported or routed (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`,
/// `240.0.0.0/4`, `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`, `::ffff:0:0/96`).
/// Note: exact default routes `0.0.0.0/0` and `::/0` are NOT bogons (they are gated by
/// explicit `PrefixRule` default-route matching).
inline bool is_bogon_or_reserved_nlri(const ip_stack::IpCidr& raw_cidr) {
    if (!raw_cidr.network.valid()) return true;
    const ip_stack::IpCidr cidr = canonicalize_cidr(raw_cidr);
    if (cidr.network.is_v4()) {
        if (cidr.prefix < 0 || cidr.prefix > 32) return true;
        if (cidr.prefix == 0) return false;  // 0.0.0.0/0 gated by PrefixRule
        const uint8_t b0 = cidr.network.bytes[0];
        const uint8_t b1 = cidr.network.bytes[1];
        // Any prefix overlapping 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4, or 240.0.0.0/4
        // (including supernets like 126.0.0.0/7 or 224.0.0.0/3) or inside them:
        auto overlaps_v4 = [&](uint32_t block_net, int block_len) {
            const int common = (cidr.prefix < block_len) ? cidr.prefix : block_len;
            if (common == 0) return false;
            const uint32_t mask = 0xFFFFFFFFu << (32 - common);
            return (cidr.network.to_v4_host_u32() & mask) == (block_net & mask);
        };
        if (cidr.prefix >= 8 && b0 == 0) return true;                      // 0.0.0.0/8
        if (overlaps_v4(0x7F000000u, 8)) return true;                      // 127.0.0.0/8
        if (cidr.prefix >= 16 && b0 == 169 && b1 == 254) return true;      // 169.254.0.0/16
        if (overlaps_v4(0xE0000000u, 4)) return true;                      // 224.0.0.0/4
        if (overlaps_v4(0xF0000000u, 4)) return true;                      // 240.0.0.0/4
        return false;
    }
    if (cidr.network.is_v6()) {
        if (cidr.prefix < 0 || cidr.prefix > 128) return true;
        if (cidr.prefix == 0) return false;  // ::/0 gated by PrefixRule
        if (is_unspecified_addr(cidr.network) && cidr.prefix >= 96) return true;  // ::/128, ::/96
        if (is_loopback_addr(cidr.network) && cidr.prefix == 128) return true;    // ::1/128
        // Check ::1/128 containment for narrow prefixes near ::1 without rejecting ::/0:
        if (cidr.prefix >= 120) {
            ip_stack::IpAddr lo;
            lo.family = 6;
            lo.bytes.fill(0);
            lo.bytes[15] = 1;
            if (cidr.contains(lo)) return true;
        }
        // fe80::/10 link-local NLRI
        if (cidr.prefix >= 10) {
            if (cidr.network.bytes[0] == 0xFE && (cidr.network.bytes[1] & 0xC0u) == 0x80u) {
                return true;
            }
        } else if (cidr.prefix >= 8 && cidr.network.bytes[0] == 0xFE) {
            return true;
        }
        // ff00::/8 multicast NLRI
        if (cidr.prefix >= 8 && cidr.network.bytes[0] == 0xFFu) return true;
        if (cidr.prefix < 8) {
            const uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - cidr.prefix));
            if ((cidr.network.bytes[0] & mask) == (0xFFu & mask)) return true;
        }
        // ::ffff:0:0/96 IPv4-mapped IPv6
        if (cidr.prefix >= 96) {
            bool zeros_0_9 = true;
            for (size_t i = 0; i < 10; ++i) {
                if (cidr.network.bytes[i] != 0) {
                    zeros_0_9 = false;
                    break;
                }
            }
            if (zeros_0_9 && cidr.network.bytes[10] == 0xFFu && cidr.network.bytes[11] == 0xFFu) {
                return true;
            }
        }
        return false;
    }
    return true;
}

/// One entry in a neighbor's `allowInPrefixes` or `allowOutPrefixes` policy list.
/// - Exact CIDR rule: `"10.1.0.0/16"` -> `max_length == prefix.prefix`.
/// - Range rule: `{"prefix": "10.0.0.0/8", "maxLength": 24}`.
/// - Default routes (`0.0.0.0/0` and `::/0`) match ONLY an exact `0.0.0.0/0` or `::/0`
///   rule (`prefix.prefix == 0 && max_length == 0`), never a wildcard (`max_length > 0`).
struct PrefixRule {
    ip_stack::IpCidr prefix{};
    uint8_t max_length{0};

    PrefixRule() = default;
    PrefixRule(const ip_stack::IpCidr& p, uint8_t max_len)
        : prefix(canonicalize_cidr(p)), max_length(max_len) {}
    explicit PrefixRule(const ip_stack::IpCidr& exact)
        : prefix(canonicalize_cidr(exact)),
          max_length(static_cast<uint8_t>(prefix.prefix)) {}

    bool matches(const ip_stack::IpCidr& raw_candidate) const {
        if (!prefix.network.valid() || !raw_candidate.network.valid()) return false;
        if (prefix.network.family != raw_candidate.network.family) return false;
        const int max_bits = prefix.network.is_v4() ? 32 : 128;
        if (raw_candidate.prefix < 0 || raw_candidate.prefix > max_bits) return false;
        const ip_stack::IpCidr candidate = canonicalize_cidr(raw_candidate);
        if (candidate.network != raw_candidate.network) return false;

        if (candidate.prefix == 0) {
            return prefix.prefix == 0 && max_length == 0 &&
                   is_unspecified_addr(candidate.network) &&
                   is_unspecified_addr(prefix.network);
        }
        if (candidate.prefix < prefix.prefix) return false;
        if (static_cast<int>(max_length) < prefix.prefix ||
            candidate.prefix > static_cast<int>(max_length)) {
            return false;
        }
        return prefix.contains(candidate.network);
    }

    bool contains_addr(const ip_stack::IpAddr& addr) const {
        if (!prefix.network.valid() || !addr.valid()) return false;
        if (prefix.network.family != addr.family) return false;
        return prefix.contains(addr);
    }

    bool operator==(const PrefixRule& o) const {
        return prefix == o.prefix && max_length == o.max_length;
    }

    static std::optional<PrefixRule> parse(const std::string& cidr_text,
                                           std::string* error = nullptr) {
        auto cidr = parse_strict_cidr(cidr_text, error);
        if (!cidr.has_value()) return std::nullopt;
        return PrefixRule(*cidr, static_cast<uint8_t>(cidr->prefix));
    }

    static std::optional<PrefixRule> parse(const nlohmann::json& j,
                                           std::string* error = nullptr) {
        if (j.is_string()) {
            return parse(j.get<std::string>(), error);
        }
        if (!j.is_object()) {
            if (error) *error = "prefix rule must be a CIDR string or {prefix, maxLength} object";
            return std::nullopt;
        }
        for (auto it = j.begin(); it != j.end(); ++it) {
            if (it.key() != "prefix" && it.key() != "maxLength") {
                if (error) *error = "unknown key in prefix rule: " + it.key();
                return std::nullopt;
            }
        }
        if (!j.contains("prefix") || !j["prefix"].is_string() ||
            !j.contains("maxLength") || !j["maxLength"].is_number_integer()) {
            if (error) *error = "prefix rule object requires string 'prefix' and integer 'maxLength'";
            return std::nullopt;
        }
        auto cidr = parse_strict_cidr(j["prefix"].get<std::string>(), error);
        if (!cidr.has_value()) return std::nullopt;
        const int64_t max_len = j["maxLength"].get<int64_t>();
        const int max_bits = cidr->network.is_v4() ? 32 : 128;
        if (max_len < cidr->prefix || max_len > max_bits) {
            if (error) *error = "prefix rule maxLength out of valid range";
            return std::nullopt;
        }
        return PrefixRule(*cidr, static_cast<uint8_t>(max_len));
    }
};

inline bool prefix_list_allows(const std::vector<PrefixRule>& rules,
                               const ip_stack::IpCidr& candidate) {
    if (rules.empty()) return false;
    for (const auto& rule : rules) {
        if (rule.matches(candidate)) return true;
    }
    return false;
}

struct TunConfig {
    bool enabled{false};
    std::string name;
    std::vector<ip_stack::IpCidr> addresses;
    uint16_t mtu{1360};
};

struct LinkNeighborConfig {
    std::string link;
    uint32_t remote_asn{0};
    uint16_t keepalive_sec{60};
    uint16_t hold_time_sec{180};
    bool timers_explicit{false};
    std::vector<PrefixRule> allow_in_prefixes;
    std::vector<PrefixRule> allow_out_prefixes;
    uint32_t max_prefixes{2000};
    uint32_t local_pref{100};
    bool route_reflector_client{false};
    bool aigp{false};
    bool telemetry_routing{false};
    bool strict_rpf{false};
    uint64_t link_cost_us{1000};
    std::optional<ip_stack::IpAddr> next_hop_v4;
    std::optional<ip_stack::IpAddr> next_hop_v6;
};

struct ExternalNeighborConfig {
    std::string address;
    uint16_t port{179};
    bool passive{false};
    uint32_t remote_asn{0};
    uint16_t keepalive_sec{60};
    uint16_t hold_time_sec{180};
    bool timers_explicit{false};
    std::vector<PrefixRule> allow_in_prefixes;
    std::vector<PrefixRule> allow_out_prefixes;
    uint32_t max_prefixes{2000};
    uint32_t local_pref{100};
    bool route_reflector_client{false};
    bool aigp{false};
    bool telemetry_routing{false};
    bool strict_rpf{false};
    uint64_t link_cost_us{1000};
    std::optional<ip_stack::IpAddr> next_hop_v4;
    std::optional<ip_stack::IpAddr> next_hop_v6;
};

struct RouterConfig {
    uint32_t asn{0};
    ip_stack::IpAddr router_id{};
    TunConfig tun{};
    std::vector<ip_stack::IpCidr> networks;
    std::optional<std::string> listen;
    uint16_t listen_port{179};
    std::vector<LinkNeighborConfig> neighbors;
    std::vector<ExternalNeighborConfig> external_neighbors;

    static std::optional<RouterConfig> from_json(const nlohmann::json& j, std::string& error);
};

/// Validates all protocol-agnostic invariants of a `RouterConfig`.
bool validate_router_config(const RouterConfig& cfg, std::string& error);

}  // namespace kerlico::bgp
