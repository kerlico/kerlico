#include "kerlico/outbound/destination.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstring>

namespace kerlico::outbound_detail {

bool domain_suffix_hit_sv(std::string_view lower_host, std::string_view lower_domain) {
    if (lower_domain.empty()) return false;
    if (lower_host == lower_domain) return true;
    if (lower_host.size() > lower_domain.size() &&
        lower_host[lower_host.size() - lower_domain.size() - 1] == '.' &&
        lower_host.compare(lower_host.size() - lower_domain.size(), lower_domain.size(),
                           lower_domain) == 0) {
        return true;
    }
    return false;
}

bool has_invalid_destination_host_chars(std::string_view host) noexcept {
    if (host.empty()) return true;
    for (unsigned char c : host) {
        if (c <= 0x20 || c == 0x7F) return true;
    }
    return false;
}

std::string normalize_host_or_ip_token(std::string_view raw) {
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) raw.remove_prefix(1);
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) raw.remove_suffix(1);
    while (!raw.empty() && raw.back() == '.') {
        raw.remove_suffix(1);
    }
    if (raw.size() >= 2 && raw.front() == '[' && raw.back() == ']') {
        raw.remove_prefix(1);
        raw.remove_suffix(1);
    }
    while (!raw.empty() && raw.back() == '.') {
        raw.remove_suffix(1);
    }
    std::string out(raw);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool looks_like_legacy_ipv4(std::string_view s) noexcept {
    if (s.empty()) return false;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t dot = s.find('.', pos);
        std::string_view part =
            (dot == std::string_view::npos) ? s.substr(pos) : s.substr(pos, dot - pos);
        if (part.empty()) return false;
        if (part.size() >= 2 && part[0] == '0' && (part[1] == 'x' || part[1] == 'X')) {
            if (part.size() == 2) return false;
            for (size_t i = 2; i < part.size(); ++i) {
                char c = part[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            }
        } else {
            for (char c : part) {
                if (c < '0' || c > '9') return false;
            }
        }
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    return true;
}

bool parse_v4_for_guard(const std::string& norm, uint32_t& host_order_out) noexcept {
    if (norm.empty() || norm[0] < '0' || norm[0] > '9' ||
        norm.find(':') != std::string::npos || norm.find('\0') != std::string::npos) {
        return false;
    }
    in_addr a4{};
    if (::inet_pton(AF_INET, norm.c_str(), &a4) == 1) {
        host_order_out = ntohl(a4.s_addr);
        return true;
    }
    if (looks_like_legacy_ipv4(norm) && ::inet_aton(norm.c_str(), &a4) == 1) {
        host_order_out = ntohl(a4.s_addr);
        return true;
    }
    return false;
}

bool parse_v6_for_guard(const std::string& norm, in6_addr& out6) noexcept {
    if (norm.find(':') == std::string::npos || norm.find('\0') != std::string::npos) {
        return false;
    }
    const auto pct = norm.find('%');
    const std::string stripped = (pct == std::string::npos) ? norm : norm.substr(0, pct);
    if (stripped.empty()) return false;
    return ::inet_pton(AF_INET6, stripped.c_str(), &out6) == 1;
}

namespace {

constexpr uint32_t read_be32_u8(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

bool is_all_zero(const uint8_t* p, size_t n) noexcept {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

// Evaluates `pred` against every IPv4 address embedded inside IPv6 transition or
// translation encodings: IPv4-mapped (::ffff:0:0/96), SIIT IPv4-translated
// (::ffff:0:0:0/96), deprecated IPv4-compatible (::/96 excluding :: and ::1),
// Well-Known NAT64 (64:ff9b::/96), Local-Use NAT64 (64:ff9b:1::/48 across RFC 6052
// /48, /56, /64, /96 layouts), 6to4 (2002::/16), Teredo (2001:0000::/32 server and
// obfuscated client IPv4), and ISATAP interface identifiers (*::[02]00:5efe:w.x.y.z).
template <typename Pred>
bool any_embedded_v4_in_v6(const in6_addr& v6, Pred&& pred) noexcept {
    const uint8_t* b = v6.s6_addr;

    if (is_all_zero(b, 10) && b[10] == 0xFF && b[11] == 0xFF) {
        if (pred(read_be32_u8(b + 12))) return true;
    }
    if (is_all_zero(b, 8) && b[8] == 0xFF && b[9] == 0xFF && b[10] == 0 && b[11] == 0) {
        if (pred(read_be32_u8(b + 12))) return true;
    }
    if (is_all_zero(b, 12)) {
        const uint32_t low = read_be32_u8(b + 12);
        if (low > 1 && pred(low)) return true;
    }
    if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B) {
        if (is_all_zero(b + 4, 8)) {
            if (pred(read_be32_u8(b + 12))) return true;
        } else if (b[4] == 0x00 && b[5] == 0x01) {
            if (pred(read_be32_u8(b + 12))) return true;
            if (b[8] == 0x00) {
                if (pred(read_be32_u8(b + 9))) return true;
                if (pred((uint32_t(b[7]) << 24) | (uint32_t(b[9]) << 16) |
                         (uint32_t(b[10]) << 8) | uint32_t(b[11]))) {
                    return true;
                }
                if (pred((uint32_t(b[6]) << 24) | (uint32_t(b[7]) << 16) |
                         (uint32_t(b[9]) << 8) | uint32_t(b[10]))) {
                    return true;
                }
            }
        }
    }
    if (b[0] == 0x20 && b[1] == 0x02) {
        if (pred(read_be32_u8(b + 2))) return true;
    }
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) {
        const uint32_t server_v4 = read_be32_u8(b + 4);
        const uint32_t client_v4 = ~read_be32_u8(b + 12);
        if (pred(server_v4) || pred(client_v4)) return true;
    }
    if ((b[8] & 0xFC) == 0x00 && b[9] == 0x00 && b[10] == 0x5E && b[11] == 0xFE) {
        if (pred(read_be32_u8(b + 12))) return true;
    }
    return false;
}

bool is_fake_v4_host_order(uint32_t h) noexcept {
    return (h & 0xFFFE0000u) == 0xC6120000u;  // 198.18.0.0/15
}

std::string format_v4_host_order(uint32_t h) {
    in_addr a4{};
    a4.s_addr = htonl(h);
    char buf[INET_ADDRSTRLEN]{};
    return (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) != nullptr) ? std::string(buf)
                                                                    : std::string();
}

}  // namespace

bool is_ip_literal_for_guard(std::string_view raw) {
    const std::string norm = normalize_host_or_ip_token(raw);
    uint32_t v4 = 0;
    if (parse_v4_for_guard(norm, v4)) return true;
    in6_addr v6{};
    return parse_v6_for_guard(norm, v6);
}

std::optional<std::string> canonical_fake_pool_ip_text(std::string_view raw) {
    const std::string norm = normalize_host_or_ip_token(raw);
    uint32_t v4 = 0;
    if (parse_v4_for_guard(norm, v4)) {
        if (!is_fake_v4_host_order(v4)) return std::nullopt;
        std::string out = format_v4_host_order(v4);
        return out.empty() ? std::nullopt : std::optional<std::string>(std::move(out));
    }
    in6_addr v6{};
    if (parse_v6_for_guard(norm, v6)) {
        if (v6.s6_addr[0] == 0xFC && v6.s6_addr[1] == 0x00 && (v6.s6_addr[2] & 0xC0) == 0x00) {
            char buf[INET6_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET6, &v6, buf, sizeof(buf)) != nullptr) {
                return std::string(buf);
            }
            return std::nullopt;
        }
        uint32_t embedded_fake_v4 = 0;
        const bool hit = any_embedded_v4_in_v6(v6, [&](uint32_t cand) noexcept {
            if (is_fake_v4_host_order(cand)) {
                embedded_fake_v4 = cand;
                return true;
            }
            return false;
        });
        if (hit) {
            std::string out = format_v4_host_order(embedded_fake_v4);
            return out.empty() ? std::nullopt : std::optional<std::string>(std::move(out));
        }
    }
    return std::nullopt;
}

bool is_cloud_imds_v4(uint32_t h) noexcept {
    // 169.254.169.254 (cloud instance metadata) and 169.254.170.2 (ECS task credential endpoint).
    return h == 0xA9FEA9FEu || h == 0xA9FEAA02u;
}

bool is_cloud_imds_v6(const in6_addr& v6) noexcept {
    // AWS EC2 IPv6 IMDS: fd00:ec2::254
    static constexpr uint8_t kAwsImdsV6[16] = {
        0xFD, 0x00, 0x0E, 0xC2, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x54};
    // OpenStack / Hetzner / Vultr / DigitalOcean IPv6 link-local IMDS: fe80::a9fe:a9fe
    static constexpr uint8_t kLinkLocalImdsV6[16] = {
        0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xA9, 0xFE, 0xA9, 0xFE};
    if (std::memcmp(v6.s6_addr, kAwsImdsV6, 16) == 0 ||
        std::memcmp(v6.s6_addr, kLinkLocalImdsV6, 16) == 0) {
        return true;
    }
    return any_embedded_v4_in_v6(v6, is_cloud_imds_v4);
}

bool is_private_v4(uint32_t h) noexcept {
    if ((h & 0xFF000000u) == 0x00000000u) return true;  // 0.0.0.0/8
    if ((h & 0xFF000000u) == 0x0A000000u) return true;  // 10.0.0.0/8
    if ((h & 0xFFC00000u) == 0x64400000u) return true;  // 100.64.0.0/10
    if ((h & 0xFF000000u) == 0x7F000000u) return true;  // 127.0.0.0/8
    if ((h & 0xFFFF0000u) == 0xA9FE0000u) return true;  // 169.254.0.0/16
    if ((h & 0xFFF00000u) == 0xAC100000u) return true;  // 172.16.0.0/12
    if ((h & 0xFFFFFF00u) == 0xC0000000u) return true;  // 192.0.0.0/24
    if ((h & 0xFFFF0000u) == 0xC0A80000u) return true;  // 192.168.0.0/16
    if ((h & 0xFFFE0000u) == 0xC6120000u) return true;  // 198.18.0.0/15
    if ((h & 0xE0000000u) == 0xE0000000u) return true;  // 224.0.0.0/4 + 240.0.0.0/4
    return false;
}

bool is_private_v6(const in6_addr& v6) noexcept {
    const uint8_t* b = v6.s6_addr;
    // ::/96 covers ::, ::1, and deprecated RFC 4291 IPv4-compatible addresses.
    if (is_all_zero(b, 12)) return true;
    // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
    if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B &&
        b[4] == 0x00 && b[5] == 0x01) {
        return true;
    }
    // 100::/64 (RFC 6666 discard-only prefix)
    if (b[0] == 0x01 && b[1] == 0x00 && is_all_zero(b + 2, 6)) return true;
    // fc00::/7 (ULA, includes fd00:ec2::254), fe80::/10 (link-local), ff00::/8 (multicast)
    if ((b[0] & 0xFE) == 0xFC) return true;
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
    if (b[0] == 0xFF) return true;
    return any_embedded_v4_in_v6(v6, is_private_v4);
}

bool is_imds_ip_text(std::string_view raw) {
    const std::string norm = normalize_host_or_ip_token(raw);
    uint32_t v4 = 0;
    if (parse_v4_for_guard(norm, v4)) {
        return is_cloud_imds_v4(v4);
    }
    in6_addr v6{};
    if (parse_v6_for_guard(norm, v6)) {
        return is_cloud_imds_v6(v6);
    }
    return false;
}

bool is_imds_target(const Destination& destination,
                    const std::optional<ResolvedAddresses>& resolved_cache) {
    if (is_imds_ip_text(destination.host)) return true;
    if (resolved_cache.has_value()) {
        for (const auto& ip : resolved_cache->v4) {
            if (is_imds_ip_text(ip)) return true;
        }
        for (const auto& ip : resolved_cache->v6) {
            if (is_imds_ip_text(ip)) return true;
        }
    }
    return false;
}

bool is_private_ip_text(std::string_view raw) {
    const std::string norm = normalize_host_or_ip_token(raw);
    uint32_t v4 = 0;
    if (parse_v4_for_guard(norm, v4)) {
        return is_private_v4(v4);
    }
    in6_addr v6{};
    if (parse_v6_for_guard(norm, v6)) {
        return is_private_v6(v6);
    }
    return false;
}

// Post-rule private/loopback/link-local/CGNAT guard for Landing and Warp exits.
// Inspects `resolved_cache` if already populated by rule evaluation without
// issuing a new local DNS query, preserving Landing no-local-DNS semantics.
bool is_private_or_local_target(const Destination& destination,
                                const std::optional<ResolvedAddresses>& resolved_cache) {
    if (is_private_ip_text(destination.host)) return true;
    const std::string norm = normalize_host_or_ip_token(destination.host);
    if (domain_suffix_hit_sv(norm, "localhost")) return true;
    if (resolved_cache.has_value()) {
        for (const auto& ip : resolved_cache->v4) {
            if (is_private_ip_text(ip)) return true;
        }
        for (const auto& ip : resolved_cache->v6) {
            if (is_private_ip_text(ip)) return true;
        }
    }
    return false;
}

}  // namespace kerlico::outbound_detail
