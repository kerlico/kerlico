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

std::string normalize_host_or_ip_token(std::string_view raw) {
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) raw.remove_prefix(1);
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) raw.remove_suffix(1);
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
    in_addr a4{};
    if (::inet_pton(AF_INET, norm.c_str(), &a4) == 1) {
        host_order_out = ntohl(a4.s_addr);
        return true;
    }
    if (norm.find(':') == std::string::npos && looks_like_legacy_ipv4(norm) &&
        ::inet_aton(norm.c_str(), &a4) == 1) {
        host_order_out = ntohl(a4.s_addr);
        return true;
    }
    return false;
}

bool parse_v6_for_guard(const std::string& norm, in6_addr& out6) noexcept {
    if (norm.find(':') == std::string::npos) return false;
    const auto pct = norm.find('%');
    const std::string stripped = (pct == std::string::npos) ? norm : norm.substr(0, pct);
    if (stripped.empty()) return false;
    return ::inet_pton(AF_INET6, stripped.c_str(), &out6) == 1;
}

bool is_cloud_imds_v4(uint32_t h) noexcept {
    return h == 0xA9FEA9FEu;  // 169.254.169.254
}

bool is_cloud_imds_v6(const in6_addr& v6) noexcept {
    // AWS EC2 IPv6 IMDS: fd00:ec2::254
    static constexpr uint8_t kAwsImdsV6[16] = {
        0xFD, 0x00, 0x0E, 0xC2, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x54};
    if (std::memcmp(v6.s6_addr, kAwsImdsV6, 16) == 0) return true;

    static constexpr uint8_t kV4MappedPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    static constexpr uint8_t kNat64Prefix[12] = {0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0};
    if (std::memcmp(v6.s6_addr, kV4MappedPrefix, 12) == 0 ||
        std::memcmp(v6.s6_addr, kNat64Prefix, 12) == 0) {
        uint32_t v4 = (uint32_t(v6.s6_addr[12]) << 24) |
                      (uint32_t(v6.s6_addr[13]) << 16) |
                      (uint32_t(v6.s6_addr[14]) << 8) |
                      uint32_t(v6.s6_addr[15]);
        return is_cloud_imds_v4(v4);
    }
    return false;
}

bool is_private_v4(uint32_t h) noexcept {
    if ((h & 0xFF000000u) == 0x00000000u) return true;  // 0.0.0.0/8
    if ((h & 0xFF000000u) == 0x0A000000u) return true;  // 10.0.0.0/8
    if ((h & 0xFFC00000u) == 0x64400000u) return true;  // 100.64.0.0/10
    if ((h & 0xFFF00000u) == 0xAC100000u) return true;  // 172.16.0.0/12
    if ((h & 0xFFFF0000u) == 0xC0A80000u) return true;  // 192.168.0.0/16
    if ((h & 0xFF000000u) == 0x7F000000u) return true;  // 127.0.0.0/8
    if ((h & 0xFFFF0000u) == 0xA9FE0000u) return true;  // 169.254.0.0/16
    if (h == 0xFFFFFFFFu) return true;                  // 255.255.255.255
    return false;
}

bool is_private_v6(const in6_addr& v6) noexcept {
    bool all_zero_prefix = true;
    for (int i = 0; i < 15; ++i) all_zero_prefix &= (v6.s6_addr[i] == 0);
    if (all_zero_prefix && (v6.s6_addr[15] == 1 || v6.s6_addr[15] == 0)) return true;

    static constexpr uint8_t kV4MappedPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    static constexpr uint8_t kNat64Prefix[12] = {0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0};
    if (std::memcmp(v6.s6_addr, kV4MappedPrefix, 12) == 0 ||
        std::memcmp(v6.s6_addr, kNat64Prefix, 12) == 0) {
        uint32_t v4 = (uint32_t(v6.s6_addr[12]) << 24) |
                      (uint32_t(v6.s6_addr[13]) << 16) |
                      (uint32_t(v6.s6_addr[14]) << 8) |
                      uint32_t(v6.s6_addr[15]);
        return is_private_v4(v4);
    }
    // fc00::/7 (ULA, includes fd00:ec2::254) or fe80::/10 (link-local)
    if ((v6.s6_addr[0] & 0xFE) == 0xFC) return true;
    if (v6.s6_addr[0] == 0xFE && (v6.s6_addr[1] & 0xC0) == 0x80) return true;
    return false;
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
