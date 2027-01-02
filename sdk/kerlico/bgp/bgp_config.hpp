#pragma once

/// Protocol-agnostic MP-BGP router, neighbor policy, and TUN configuration.

#include "kerlico/ip_stack/ip_stack.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace kerlico::bgp {

// RFC 1997 & RFC 3765 Well-Known BGP Communities.
inline constexpr uint32_t kBgpCommunityNoExport = 0xFFFFFF01u;
inline constexpr uint32_t kBgpCommunityNoAdvertise = 0xFFFFFF02u;
inline constexpr uint32_t kBgpCommunityNoExportSubconfed = 0xFFFFFF03u;
inline constexpr uint32_t kBgpCommunityNoPeer = 0xFFFFFF04u;

struct BgpLargeCommunity {
    uint32_t global_admin{0};
    uint32_t local_data1{0};
    uint32_t local_data2{0};

    bool operator==(const BgpLargeCommunity& o) const noexcept {
        return global_admin == o.global_admin &&
               local_data1 == o.local_data1 &&
               local_data2 == o.local_data2;
    }
    bool operator!=(const BgpLargeCommunity& o) const noexcept { return !(*this == o); }
};

struct BgpAsPathSegment {
    uint8_t segment_type{2};  // 1 = AS_SET, 2 = AS_SEQUENCE
    std::vector<uint32_t> asns;
};

/// RFC 7911 §4 ADD-PATH Send/Receive capability modes per `<AFI, SAFI>`.
enum class BgpAddPathMode : uint8_t {
    None = 0,
    Receive = 1,
    Send = 2,
    Both = 3,
};

inline constexpr bool add_path_allows_rx(BgpAddPathMode m) noexcept {
    return (static_cast<uint8_t>(m) & 1u) != 0;
}

inline constexpr bool add_path_allows_tx(BgpAddPathMode m) noexcept {
    return (static_cast<uint8_t>(m) & 2u) != 0;
}

inline constexpr const char* bgp_add_path_mode_to_string(BgpAddPathMode m) noexcept {
    switch (m) {
        case BgpAddPathMode::None: return "none";
        case BgpAddPathMode::Receive: return "receive";
        case BgpAddPathMode::Send: return "send";
        case BgpAddPathMode::Both: return "both";
    }
    return "none";
}

inline std::optional<BgpAddPathMode> parse_bgp_add_path_mode(std::string_view text) noexcept {
    if (text == "none") return BgpAddPathMode::None;
    if (text == "receive") return BgpAddPathMode::Receive;
    if (text == "send") return BgpAddPathMode::Send;
    if (text == "both") return BgpAddPathMode::Both;
    return std::nullopt;
}

inline std::optional<BgpAddPathMode> bgp_add_path_mode_from_wire(uint8_t raw) noexcept {
    if (raw >= 1 && raw <= 3) return static_cast<BgpAddPathMode>(raw);
    return std::nullopt;
}

inline bool parse_strict_u32_decimal(std::string_view s, uint32_t& out) noexcept {
    if (s.empty() || s.size() > 10) return false;
    uint64_t acc = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        acc = acc * 10 + static_cast<uint64_t>(c - '0');
        if (acc > 0xFFFFFFFFULL) return false;
    }
    out = static_cast<uint32_t>(acc);
    return true;
}

inline bool read_bgp_json_u64(const nlohmann::json& val,
                              uint64_t max_v,
                              uint64_t& dst) noexcept {
    if (val.is_number_unsigned()) {
        const uint64_t u = val.get<uint64_t>();
        if (u > max_v) return false;
        dst = u;
        return true;
    }
    if (val.is_number_integer()) {
        const int64_t s = val.get<int64_t>();
        if (s < 0) return false;
        const uint64_t u = static_cast<uint64_t>(s);
        if (u > max_v) return false;
        dst = u;
        return true;
    }
    return false;
}

/// Parses a standard 32-bit BGP community from `"ASN:VAL"`, well-known name
/// (`"no-export"`, `"no-advertise"`, `"no-export-subconfed"`, `"nopeer"`), or `uint32` JSON.
inline std::optional<uint32_t> parse_bgp_community_json(const nlohmann::json& j,
                                                        std::string* error = nullptr) {
    if (j.is_number_integer()) {
        uint64_t v = 0;
        if (!read_bgp_json_u64(j, 0xFFFFFFFFULL, v)) {
            if (error) *error = "community value must be in 0..4294967295";
            return std::nullopt;
        }
        return static_cast<uint32_t>(v);
    }
    if (!j.is_string()) {
        if (error) *error = "community must be an 'ASN:VAL' string or unsigned 32-bit integer";
        return std::nullopt;
    }
    const std::string s = j.get<std::string>();
    if (s == "no-export") return kBgpCommunityNoExport;
    if (s == "no-advertise") return kBgpCommunityNoAdvertise;
    if (s == "no-export-subconfed") return kBgpCommunityNoExportSubconfed;
    if (s == "nopeer") return kBgpCommunityNoPeer;

    const auto colon = s.find(':');
    if (colon == std::string::npos || s.find(':', colon + 1) != std::string::npos) {
        if (error) *error = "invalid community '" + s + "' (expected 'ASN:VAL' or well-known name)";
        return std::nullopt;
    }
    uint32_t hi = 0;
    uint32_t lo = 0;
    if (!parse_strict_u32_decimal(std::string_view(s).substr(0, colon), hi) ||
        !parse_strict_u32_decimal(std::string_view(s).substr(colon + 1), lo) ||
        hi > 65535u || lo > 65535u) {
        if (error) *error = "community 'ASN:VAL' parts must be in 0..65535: " + s;
        return std::nullopt;
    }
    return (hi << 16) | lo;
}

/// Parses an RFC 8092 12-octet Large Community from `"GLOBAL:DATA1:DATA2"`.
inline std::optional<BgpLargeCommunity> parse_bgp_large_community_json(
    const nlohmann::json& j,
    std::string* error = nullptr) {
    if (!j.is_string()) {
        if (error) *error = "large community must be a 'GLOBAL:DATA1:DATA2' string";
        return std::nullopt;
    }
    const std::string s = j.get<std::string>();
    const auto c1 = s.find(':');
    if (c1 == std::string::npos) {
        if (error) *error = "invalid large community '" + s + "'";
        return std::nullopt;
    }
    const auto c2 = s.find(':', c1 + 1);
    if (c2 == std::string::npos || s.find(':', c2 + 1) != std::string::npos) {
        if (error) *error = "invalid large community '" + s + "' (expected 3 parts)";
        return std::nullopt;
    }
    BgpLargeCommunity lc;
    if (!parse_strict_u32_decimal(std::string_view(s).substr(0, c1), lc.global_admin) ||
        !parse_strict_u32_decimal(std::string_view(s).substr(c1 + 1, c2 - c1 - 1),
                                  lc.local_data1) ||
        !parse_strict_u32_decimal(std::string_view(s).substr(c2 + 1), lc.local_data2)) {
        if (error) *error = "large community parts must be valid uint32 values: " + s;
        return std::nullopt;
    }
    return lc;
}

inline std::optional<uint8_t> parse_bgp_origin_string(std::string_view text) noexcept {
    if (text == "igp") return uint8_t(0);
    if (text == "egp") return uint8_t(1);
    if (text == "incomplete") return uint8_t(2);
    return std::nullopt;
}

/// RFC 9234 §4.1 Table 1 predefined BGP Role values for the local AS on an eBGP session.
enum class BgpRole : uint8_t {
    Provider = 0,  // Local AS is transit provider of remote AS (remote is Customer)
    Rs = 1,        // Local AS is Route Server (remote is RS-Client)
    RsClient = 2,  // Local AS is RS-Client (remote is Route Server)
    Customer = 3,  // Local AS is transit customer of remote AS (remote is Provider)
    Peer = 4,      // Local and remote ASes are lateral Peers
};

inline constexpr const char* bgp_role_to_string(BgpRole role) noexcept {
    switch (role) {
        case BgpRole::Provider: return "provider";
        case BgpRole::Rs: return "rs";
        case BgpRole::RsClient: return "rs-client";
        case BgpRole::Customer: return "customer";
        case BgpRole::Peer: return "peer";
    }
    return "unknown";
}

inline std::optional<BgpRole> parse_bgp_role(std::string_view text) noexcept {
    if (text == "provider") return BgpRole::Provider;
    if (text == "rs") return BgpRole::Rs;
    if (text == "rs-client") return BgpRole::RsClient;
    if (text == "customer") return BgpRole::Customer;
    if (text == "peer") return BgpRole::Peer;
    return std::nullopt;
}

inline std::optional<BgpRole> bgp_role_from_wire(uint8_t raw) noexcept {
    if (raw <= static_cast<uint8_t>(BgpRole::Peer)) {
        return static_cast<BgpRole>(raw);
    }
    return std::nullopt;
}

/// Returns the remote AS's implied role given `local_role` per RFC 9234 §4.2 Table 2.
inline constexpr BgpRole implied_remote_bgp_role(BgpRole local_role) noexcept {
    switch (local_role) {
        case BgpRole::Provider: return BgpRole::Customer;
        case BgpRole::Customer: return BgpRole::Provider;
        case BgpRole::Rs: return BgpRole::RsClient;
        case BgpRole::RsClient: return BgpRole::Rs;
        case BgpRole::Peer: return BgpRole::Peer;
    }
    return BgpRole::Peer;
}

/// RFC 9234 §4.2 Table 2 allowed pairs of BGP Role Capabilities.
inline bool are_bgp_roles_compatible(BgpRole local_role, uint8_t remote_wire_role) noexcept {
    const auto remote = bgp_role_from_wire(remote_wire_role);
    return remote.has_value() && *remote == implied_remote_bgp_role(local_role);
}

/// Gao-Rexford default `LOCAL_PREF` when `local_role` is configured and `localPref` was not
/// explicitly overridden: downstream Customer / RS-Client (`150`) > lateral Peer / RS (`100`)
/// > upstream Provider (`50`).
inline constexpr uint32_t default_local_pref_for_role(BgpRole local_role) noexcept {
    switch (local_role) {
        case BgpRole::Provider:
        case BgpRole::Rs:
            return 150;
        case BgpRole::Peer:
        case BgpRole::RsClient:
            return 100;
        case BgpRole::Customer:
            return 50;
    }
    return 100;
}

inline constexpr uint32_t effective_neighbor_local_pref(
    uint32_t local_pref,
    bool local_pref_explicit,
    std::optional<BgpRole> local_role) noexcept {
    if (!local_pref_explicit && local_pref == 100 && local_role.has_value()) {
        return default_local_pref_for_role(*local_role);
    }
    return local_pref;
}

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

inline bool is_link_local_v4(const ip_stack::IpAddr& addr) noexcept {
    return addr.is_v4() && addr.bytes[0] == 169 && addr.bytes[1] == 254;
}

inline bool is_link_local_v6(const ip_stack::IpAddr& addr) {
    return addr.is_v6() && addr.bytes[0] == 0xFE && (addr.bytes[1] & 0xC0u) == 0x80u;
}

inline bool is_zero_net_v4(const ip_stack::IpAddr& addr) noexcept {
    return addr.is_v4() && addr.bytes[0] == 0;
}

inline bool is_reserved_v4(const ip_stack::IpAddr& addr) noexcept {
    return addr.is_v4() && (addr.bytes[0] & 0xF0u) == 0xF0u;
}

inline bool is_ipv4_mapped_v6(const ip_stack::IpAddr& addr) noexcept {
    if (!addr.is_v6()) return false;
    for (size_t i = 0; i < 10; ++i) {
        if (addr.bytes[i] != 0) return false;
    }
    return addr.bytes[10] == 0xFFu && addr.bytes[11] == 0xFFu;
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

inline bool is_invalid_bgp_next_hop_addr(const ip_stack::IpAddr& addr) noexcept {
    return !addr.valid() || is_unspecified_addr(addr) || is_zero_net_v4(addr) ||
           is_loopback_addr(addr) || is_multicast_or_broadcast_addr(addr) ||
           is_reserved_v4(addr) || is_ipv4_mapped_v6(addr);
}

inline bool is_non_routable_packet_dst(const ip_stack::IpAddr& addr) noexcept {
    return is_invalid_bgp_next_hop_addr(addr) ||
           is_link_local_v4(addr) || is_link_local_v6(addr);
}

/// Returns true if `raw_cidr` is a reserved/bogon NLRI destination that must never be
/// imported or routed (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`,
/// `240.0.0.0/4`, `::/1..::/128`, `::1/128`, `fe80::/10`, `ff00::/8`, `::ffff:0:0/96`).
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
        // (including supernets like 0.0.0.0/1, 126.0.0.0/7, or 224.0.0.0/3) or inside them:
        auto overlaps_v4 = [&](uint32_t block_net, int block_len) {
            const int common = (cidr.prefix < block_len) ? cidr.prefix : block_len;
            if (common == 0) return false;
            const uint32_t mask = 0xFFFFFFFFu << (32 - common);
            return (cidr.network.to_v4_host_u32() & mask) == (block_net & mask);
        };
        if (overlaps_v4(0x00000000u, 8)) return true;                      // 0.0.0.0/8
        if (overlaps_v4(0x7F000000u, 8)) return true;                      // 127.0.0.0/8
        if (cidr.prefix >= 16 && b0 == 169 && b1 == 254) return true;      // 169.254.0.0/16
        if (overlaps_v4(0xE0000000u, 4)) return true;                      // 224.0.0.0/4
        if (overlaps_v4(0xF0000000u, 4)) return true;                      // 240.0.0.0/4
        return false;
    }
    if (cidr.network.is_v6()) {
        if (cidr.prefix < 0 || cidr.prefix > 128) return true;
        if (cidr.prefix == 0) return false;  // ::/0 gated by PrefixRule

        ip_stack::IpAddr unspec6;
        unspec6.family = 6;
        unspec6.bytes.fill(0);
        ip_stack::IpAddr lo6 = unspec6;
        lo6.bytes[15] = 1;
        // Reject all non-default prefixes covering ::/128 or ::1/128 (including ::/1..::/128).
        if (cidr.contains(unspec6) || cidr.contains(lo6)) return true;

        auto overlaps_v6 = [&](const ip_stack::IpAddr& block, int block_len) {
            const int common = (cidr.prefix < block_len) ? cidr.prefix : block_len;
            if (common <= 0) return false;
            const int full = common / 8;
            const int rem = common % 8;
            if (full > 0 &&
                std::memcmp(cidr.network.bytes.data(), block.bytes.data(),
                            static_cast<size_t>(full)) != 0) {
                return false;
            }
            if (rem > 0) {
                const uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem));
                if ((cidr.network.bytes[static_cast<size_t>(full)] & mask) !=
                    (block.bytes[static_cast<size_t>(full)] & mask)) {
                    return false;
                }
            }
            return true;
        };

        ip_stack::IpAddr ll6 = unspec6;
        ll6.bytes[0] = 0xFE;
        ll6.bytes[1] = 0x80;
        if (overlaps_v6(ll6, 10)) return true;  // fe80::/10 link-local NLRI

        ip_stack::IpAddr mc6 = unspec6;
        mc6.bytes[0] = 0xFF;
        if (overlaps_v6(mc6, 8)) return true;   // ff00::/8 multicast NLRI

        ip_stack::IpAddr v4map6 = unspec6;
        v4map6.bytes[10] = 0xFF;
        v4map6.bytes[11] = 0xFF;
        if (overlaps_v6(v4map6, 96)) return true;  // ::ffff:0:0/96 IPv4-mapped IPv6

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
        const int max_bits = cidr->network.is_v4() ? 32 : 128;
        uint64_t max_len = 0;
        if (!read_bgp_json_u64(j["maxLength"], static_cast<uint64_t>(max_bits), max_len) ||
            max_len < static_cast<uint64_t>(cidr->prefix)) {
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
    uint32_t initcwnd{0};  // Optional Linux RTA_METRICS RTAX_INITCWND on overlay routes (0 = default)
    uint32_t initrwnd{0};  // Optional Linux RTA_METRICS RTAX_INITRWND on overlay routes (0 = default)
};

/// Optional transparent transit Split-TCP PEP configuration (`bgp.transitTcpPep`).
struct TransitTcpPepConfig {
    bool enabled{false};
    bool only_on_transport_mismatch{false};
    uint32_t min_combined_rtt_ms{0};  // Optional RTT threshold (ms) to engage PEP on high-RTT same-transport hops
    std::vector<PrefixRule> prefixes;
    std::vector<uint16_t> exclude_ports{179};
    uint32_t max_sessions{512};
    uint32_t idle_timeout_sec{300};

    bool operator==(const TransitTcpPepConfig& o) const {
        return enabled == o.enabled &&
               only_on_transport_mismatch == o.only_on_transport_mismatch &&
               min_combined_rtt_ms == o.min_combined_rtt_ms &&
               prefixes == o.prefixes &&
               exclude_ports == o.exclude_ports && max_sessions == o.max_sessions &&
               idle_timeout_sec == o.idle_timeout_sec;
    }
    bool operator!=(const TransitTcpPepConfig& o) const { return !(*this == o); }
};

enum class RouteMapAction : uint8_t {
    Permit = 0,
    Deny = 1,
};

/// Ordered programmable BGP `route-map` clause evaluated on `importPolicy` or `exportPolicy`.
struct RouteMapRule {
    RouteMapAction action{RouteMapAction::Permit};
    bool continue_next{false};

    // Match predicates (all specified fields must match; empty/nullopt matches all).
    std::vector<PrefixRule> match_prefixes;
    std::vector<uint32_t> match_communities_all;
    std::vector<uint32_t> match_communities_any;
    std::vector<BgpLargeCommunity> match_large_communities_all;
    std::vector<BgpLargeCommunity> match_large_communities_any;
    std::vector<uint32_t> match_as_path_contains;
    std::optional<uint32_t> match_first_as;
    std::optional<uint32_t> match_min_as_path_len;
    std::optional<uint32_t> match_max_as_path_len;
    std::optional<uint8_t> match_origin;
    std::optional<bool> match_has_otc;

    // Mutation actions (valid strictly when `action == RouteMapAction::Permit`).
    std::optional<uint32_t> set_local_pref;
    std::optional<uint32_t> set_med;
    bool clear_med{false};
    std::optional<uint8_t> set_origin;
    uint8_t prepend_count{0};                 // 0..16 copies of remote_asn (import) / local_asn (export)
    std::vector<uint32_t> prepend_asns;       // explicit 1..16 ASNs prepended in order
    bool clear_communities{false};
    std::optional<std::vector<uint32_t>> set_communities;
    std::vector<uint32_t> add_communities;
    std::vector<uint32_t> remove_communities;
    bool clear_large_communities{false};
    std::optional<std::vector<BgpLargeCommunity>> set_large_communities;
    std::vector<BgpLargeCommunity> add_large_communities;
    std::vector<BgpLargeCommunity> remove_large_communities;
    std::optional<uint64_t> add_aigp_us;

    bool has_mutations() const noexcept {
        return set_local_pref.has_value() || set_med.has_value() || clear_med ||
               set_origin.has_value() || prepend_count > 0 || !prepend_asns.empty() ||
               clear_communities || set_communities.has_value() ||
               !add_communities.empty() || !remove_communities.empty() ||
               clear_large_communities || set_large_communities.has_value() ||
               !add_large_communities.empty() || !remove_large_communities.empty() ||
               add_aigp_us.has_value();
    }

    static std::optional<RouteMapRule> parse(const nlohmann::json& j, std::string& error) {
        if (!j.is_object()) {
            error = "route-map rule must be a JSON object";
            return std::nullopt;
        }
        static const std::set<std::string> kAllowedKeys = {
            "action", "continue",
            "prefixes", "communities", "anyCommunities",
            "largeCommunities", "anyLargeCommunities",
            "asPathContains", "firstAs", "minAsPathLength", "maxAsPathLength",
            "origin", "hasOtc",
            "setLocalPref", "setMed", "clearMed", "setOrigin",
            "prependCount", "prependAsns",
            "clearCommunities", "setCommunities", "addCommunities", "removeCommunities",
            "clearLargeCommunities", "setLargeCommunities",
            "addLargeCommunities", "removeLargeCommunities",
            "addAigpUs",
        };
        for (auto it = j.begin(); it != j.end(); ++it) {
            if (kAllowedKeys.count(it.key()) == 0) {
                error = "unknown key in route-map rule: " + it.key();
                return std::nullopt;
            }
        }

        auto read_strict_uint = [&](const nlohmann::json& val, uint64_t max_v,
                                    uint64_t& dst) -> bool {
            return read_bgp_json_u64(val, max_v, dst);
        };

        RouteMapRule r;
        if (j.contains("action")) {
            if (!j["action"].is_string()) {
                error = "route-map 'action' must be 'permit' or 'deny'";
                return std::nullopt;
            }
            const std::string act = j["action"].get<std::string>();
            if (act == "permit") {
                r.action = RouteMapAction::Permit;
            } else if (act == "deny") {
                r.action = RouteMapAction::Deny;
            } else {
                error = "unknown route-map 'action': " + act;
                return std::nullopt;
            }
        }
        if (j.contains("continue")) {
            if (!j["continue"].is_boolean()) {
                error = "route-map 'continue' must be boolean";
                return std::nullopt;
            }
            r.continue_next = j["continue"].get<bool>();
        }

        if (j.contains("prefixes")) {
            if (!j["prefixes"].is_array() || j["prefixes"].empty()) {
                error = "route-map 'prefixes' must be a non-empty array";
                return std::nullopt;
            }
            for (const auto& item : j["prefixes"]) {
                auto pr = PrefixRule::parse(item, &error);
                if (!pr.has_value()) return std::nullopt;
                r.match_prefixes.push_back(*pr);
            }
        }

        auto parse_comm_vec = [&](const char* key, std::vector<uint32_t>& dst,
                                  bool require_non_empty) -> bool {
            if (!j.contains(key)) return true;
            if (!j[key].is_array() || (require_non_empty && j[key].empty())) {
                error = std::string("route-map '") + key + "' must be a" +
                        (require_non_empty ? " non-empty" : "n") + " array";
                return false;
            }
            for (const auto& item : j[key]) {
                auto c = parse_bgp_community_json(item, &error);
                if (!c.has_value()) return false;
                dst.push_back(*c);
            }
            return true;
        };

        auto parse_lcomm_vec = [&](const char* key, std::vector<BgpLargeCommunity>& dst,
                                   bool require_non_empty) -> bool {
            if (!j.contains(key)) return true;
            if (!j[key].is_array() || (require_non_empty && j[key].empty())) {
                error = std::string("route-map '") + key + "' must be a" +
                        (require_non_empty ? " non-empty" : "n") + " array";
                return false;
            }
            for (const auto& item : j[key]) {
                auto lc = parse_bgp_large_community_json(item, &error);
                if (!lc.has_value()) return false;
                dst.push_back(*lc);
            }
            return true;
        };

        if (!parse_comm_vec("communities", r.match_communities_all, true)) return std::nullopt;
        if (!parse_comm_vec("anyCommunities", r.match_communities_any, true)) return std::nullopt;
        if (!parse_lcomm_vec("largeCommunities", r.match_large_communities_all, true)) {
            return std::nullopt;
        }
        if (!parse_lcomm_vec("anyLargeCommunities", r.match_large_communities_any, true)) {
            return std::nullopt;
        }

        if (j.contains("asPathContains")) {
            if (!j["asPathContains"].is_array() || j["asPathContains"].empty()) {
                error = "route-map 'asPathContains' must be a non-empty array";
                return std::nullopt;
            }
            for (const auto& item : j["asPathContains"]) {
                uint64_t asn = 0;
                if (!read_strict_uint(item, 0xFFFFFFFFULL, asn) || asn == 0) {
                    error = "route-map 'asPathContains' requires nonzero 32-bit ASNs";
                    return std::nullopt;
                }
                r.match_as_path_contains.push_back(static_cast<uint32_t>(asn));
            }
        }
        if (j.contains("firstAs")) {
            uint64_t asn = 0;
            if (!read_strict_uint(j["firstAs"], 0xFFFFFFFFULL, asn) || asn == 0) {
                error = "route-map 'firstAs' requires nonzero 32-bit ASN";
                return std::nullopt;
            }
            r.match_first_as = static_cast<uint32_t>(asn);
        }
        if (j.contains("minAsPathLength")) {
            uint64_t v = 0;
            if (!read_strict_uint(j["minAsPathLength"], 0xFFFFFFFFULL, v)) {
                error = "invalid route-map 'minAsPathLength'";
                return std::nullopt;
            }
            r.match_min_as_path_len = static_cast<uint32_t>(v);
        }
        if (j.contains("maxAsPathLength")) {
            uint64_t v = 0;
            if (!read_strict_uint(j["maxAsPathLength"], 0xFFFFFFFFULL, v)) {
                error = "invalid route-map 'maxAsPathLength'";
                return std::nullopt;
            }
            r.match_max_as_path_len = static_cast<uint32_t>(v);
        }
        if (r.match_min_as_path_len.has_value() && r.match_max_as_path_len.has_value() &&
            *r.match_min_as_path_len > *r.match_max_as_path_len) {
            error = "route-map 'minAsPathLength' exceeds 'maxAsPathLength'";
            return std::nullopt;
        }
        if (j.contains("origin")) {
            if (!j["origin"].is_string()) {
                error = "route-map 'origin' must be string";
                return std::nullopt;
            }
            auto orig = parse_bgp_origin_string(j["origin"].get<std::string>());
            if (!orig.has_value()) {
                error = "route-map 'origin' must be 'igp', 'egp', or 'incomplete'";
                return std::nullopt;
            }
            r.match_origin = *orig;
        }
        if (j.contains("hasOtc")) {
            if (!j["hasOtc"].is_boolean()) {
                error = "route-map 'hasOtc' must be boolean";
                return std::nullopt;
            }
            r.match_has_otc = j["hasOtc"].get<bool>();
        }

        if (j.contains("setLocalPref")) {
            uint64_t v = 0;
            if (!read_strict_uint(j["setLocalPref"], 0xFFFFFFFFULL, v)) {
                error = "invalid route-map 'setLocalPref'";
                return std::nullopt;
            }
            r.set_local_pref = static_cast<uint32_t>(v);
        }
        if (j.contains("setMed")) {
            uint64_t v = 0;
            if (!read_strict_uint(j["setMed"], 0xFFFFFFFFULL, v)) {
                error = "invalid route-map 'setMed'";
                return std::nullopt;
            }
            r.set_med = static_cast<uint32_t>(v);
        }
        if (j.contains("clearMed")) {
            if (!j["clearMed"].is_boolean()) {
                error = "route-map 'clearMed' must be boolean";
                return std::nullopt;
            }
            r.clear_med = j["clearMed"].get<bool>();
        }
        if (r.set_med.has_value() && r.clear_med) {
            error = "route-map rule cannot combine 'setMed' and 'clearMed'";
            return std::nullopt;
        }
        if (j.contains("setOrigin")) {
            if (!j["setOrigin"].is_string()) {
                error = "route-map 'setOrigin' must be string";
                return std::nullopt;
            }
            auto orig = parse_bgp_origin_string(j["setOrigin"].get<std::string>());
            if (!orig.has_value()) {
                error = "route-map 'setOrigin' must be 'igp', 'egp', or 'incomplete'";
                return std::nullopt;
            }
            r.set_origin = *orig;
        }
        if (j.contains("prependCount")) {
            uint64_t v = 0;
            if (!read_strict_uint(j["prependCount"], 16, v) || v == 0) {
                error = "route-map 'prependCount' must be in 1..16";
                return std::nullopt;
            }
            r.prepend_count = static_cast<uint8_t>(v);
        }
        if (j.contains("prependAsns")) {
            if (!j["prependAsns"].is_array() || j["prependAsns"].empty() ||
                j["prependAsns"].size() > 16) {
                error = "route-map 'prependAsns' must be an array of 1..16 ASNs";
                return std::nullopt;
            }
            for (const auto& item : j["prependAsns"]) {
                uint64_t asn = 0;
                if (!read_strict_uint(item, 0xFFFFFFFFULL, asn) || asn == 0) {
                    error = "route-map 'prependAsns' requires nonzero 32-bit ASNs";
                    return std::nullopt;
                }
                r.prepend_asns.push_back(static_cast<uint32_t>(asn));
            }
        }

        if (j.contains("clearCommunities")) {
            if (!j["clearCommunities"].is_boolean()) {
                error = "route-map 'clearCommunities' must be boolean";
                return std::nullopt;
            }
            r.clear_communities = j["clearCommunities"].get<bool>();
        }
        if (j.contains("setCommunities")) {
            std::vector<uint32_t> sc;
            if (!parse_comm_vec("setCommunities", sc, false)) return std::nullopt;
            r.set_communities = std::move(sc);
        }
        if (r.clear_communities && r.set_communities.has_value()) {
            error = "route-map rule cannot combine 'clearCommunities' and 'setCommunities'";
            return std::nullopt;
        }
        if (!parse_comm_vec("addCommunities", r.add_communities, false)) return std::nullopt;
        if (!parse_comm_vec("removeCommunities", r.remove_communities, false)) return std::nullopt;

        if (j.contains("clearLargeCommunities")) {
            if (!j["clearLargeCommunities"].is_boolean()) {
                error = "route-map 'clearLargeCommunities' must be boolean";
                return std::nullopt;
            }
            r.clear_large_communities = j["clearLargeCommunities"].get<bool>();
        }
        if (j.contains("setLargeCommunities")) {
            std::vector<BgpLargeCommunity> slc;
            if (!parse_lcomm_vec("setLargeCommunities", slc, false)) return std::nullopt;
            r.set_large_communities = std::move(slc);
        }
        if (r.clear_large_communities && r.set_large_communities.has_value()) {
            error = "route-map rule cannot combine 'clearLargeCommunities' and 'setLargeCommunities'";
            return std::nullopt;
        }
        if (!parse_lcomm_vec("addLargeCommunities", r.add_large_communities, false)) {
            return std::nullopt;
        }
        if (!parse_lcomm_vec("removeLargeCommunities", r.remove_large_communities, false)) {
            return std::nullopt;
        }

        if (j.contains("addAigpUs")) {
            uint64_t v = 0;
            if (!read_strict_uint(j["addAigpUs"], UINT64_MAX, v)) {
                error = "invalid route-map 'addAigpUs'";
                return std::nullopt;
            }
            r.add_aigp_us = v;
        }

        if (r.action == RouteMapAction::Deny && (r.continue_next || r.has_mutations())) {
            error = "route-map 'deny' rule cannot set 'continue' or route mutations";
            return std::nullopt;
        }
        return r;
    }
};

inline bool parse_route_map_rule_array(const nlohmann::json& arr,
                                       std::vector<RouteMapRule>& out,
                                       std::string& error) {
    if (!arr.is_array()) {
        error = "route-map policy must be a JSON array of rule objects";
        return false;
    }
    out.clear();
    out.reserve(arr.size());
    for (const auto& item : arr) {
        auto r = RouteMapRule::parse(item, error);
        if (!r.has_value()) return false;
        out.push_back(std::move(*r));
    }
    return true;
}

inline bool resolve_neighbor_policy_json(
    const nlohmann::json& val,
    const std::map<std::string, std::vector<RouteMapRule>>& named_maps,
    std::optional<std::vector<RouteMapRule>>& out,
    std::string& error) {
    if (val.is_string()) {
        const std::string name = val.get<std::string>();
        const auto it = named_maps.find(name);
        if (it == named_maps.end()) {
            error = "unknown routeMap reference: " + name;
            return false;
        }
        out = it->second;
        return true;
    }
    if (val.is_array()) {
        std::vector<RouteMapRule> rules;
        if (!parse_route_map_rule_array(val, rules, error)) return false;
        out = std::move(rules);
        return true;
    }
    error = "neighbor policy must be a routeMap name string or an inline rule array";
    return false;
}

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
    bool local_pref_explicit{false};
    std::optional<BgpRole> local_role;
    bool strict_role{false};
    bool route_reflector_client{false};
    BgpAddPathMode add_path{BgpAddPathMode::None};
    uint32_t add_path_max{4};
    std::optional<std::vector<RouteMapRule>> import_policy;
    std::optional<std::vector<RouteMapRule>> export_policy;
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
    bool local_pref_explicit{false};
    std::optional<BgpRole> local_role;
    bool strict_role{false};
    bool route_reflector_client{false};
    BgpAddPathMode add_path{BgpAddPathMode::None};
    uint32_t add_path_max{4};
    std::optional<std::vector<RouteMapRule>> import_policy;
    std::optional<std::vector<RouteMapRule>> export_policy;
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
    uint32_t max_paths{1};
    TunConfig tun{};
    TransitTcpPepConfig transit_tcp_pep{};
    bool forward_client_enabled{false};
    std::vector<ip_stack::IpCidr> networks;
    std::map<std::string, std::vector<RouteMapRule>> route_maps;
    std::optional<std::string> listen;
    uint16_t listen_port{179};
    std::vector<LinkNeighborConfig> neighbors;
    std::vector<ExternalNeighborConfig> external_neighbors;

    bool has_local_delivery() const noexcept {
        return tun.enabled || forward_client_enabled;
    }

    std::vector<ip_stack::IpCidr> effective_local_addresses() const {
        if (!tun.addresses.empty()) return tun.addresses;
        if (!forward_client_enabled) return {};

        std::vector<ip_stack::IpCidr> inferred;
        bool has_v4 = false;
        bool has_v6 = false;
        for (const auto& raw_net : networks) {
            const ip_stack::IpCidr net = canonicalize_cidr(raw_net);
            if (!net.network.valid() || is_bogon_or_reserved_nlri(net)) continue;
            if (!has_v4 && router_id.is_v4() && net.network.is_v4() && net.contains(router_id)) {
                inferred.push_back(ip_stack::IpCidr{router_id, 32});
                has_v4 = true;
            } else if (!has_v6 && net.network.is_v6() && net.prefix == 128 &&
                       !is_unspecified_addr(net.network) && !is_loopback_addr(net.network) &&
                       !is_link_local_v6(net.network) &&
                       !is_multicast_or_broadcast_addr(net.network)) {
                inferred.push_back(ip_stack::IpCidr{net.network, 128});
                has_v6 = true;
            }
        }
        if (!has_v4) {
            for (const auto& raw_net : networks) {
                const ip_stack::IpCidr net = canonicalize_cidr(raw_net);
                if (net.network.is_v4() && net.prefix == 32 &&
                    !is_unspecified_addr(net.network) && !is_loopback_addr(net.network) &&
                    !is_multicast_or_broadcast_addr(net.network)) {
                    inferred.insert(inferred.begin(), ip_stack::IpCidr{net.network, 32});
                    break;
                }
            }
        }
        return inferred;
    }

    static std::optional<RouterConfig> from_json(const nlohmann::json& j, std::string& error);
};

/// Validates all protocol-agnostic invariants of a `RouterConfig`.
bool validate_router_config(const RouterConfig& cfg, std::string& error);

}  // namespace kerlico::bgp
