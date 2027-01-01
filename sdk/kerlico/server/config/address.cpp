#include "kerlico/server/config/address.hpp"

#include <cstring>

namespace kerlico::config_detail {

std::optional<ParsedIpLiteral> parse_normalized_ip_literal(std::string_view raw,
                                                           bool allow_brackets) {
    if (raw.empty() || raw.find('\0') != std::string_view::npos ||
        raw.find('%') != std::string_view::npos) {
        return std::nullopt;
    }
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
    if (host_or_ip.empty() || host_or_ip.find('\0') != std::string::npos) return false;
    const bool has_bracket =
        host_or_ip.find('[') != std::string::npos || host_or_ip.find(']') != std::string::npos;
    if (auto ip = parse_normalized_ip_literal(host_or_ip, /*allow_brackets=*/true)) {
        if (has_bracket && ip->was_v4_mapped) return false;
        if (!ip->is_valid_peer_ip(allow_loopback)) return false;
        if (ip->was_v4_mapped || has_bracket) host_or_ip = ip->canonical;
        return true;
    }
    return !has_bracket && host_or_ip.find(':') == std::string::npos;
}

std::optional<CanonicalIpBind> make_canonical_bind(const std::string& ip, uint16_t port) {
    auto parsed = parse_normalized_ip_literal(ip, /*allow_brackets=*/false);
    if (!parsed.has_value() || !parsed->is_valid_listener_ip()) return std::nullopt;
    return CanonicalIpBind{parsed->family, parsed->canonical, parsed->is_unspecified(), port};
}

namespace {

bool binds_collide(const CanonicalIpBind& a, const CanonicalIpBind& b) {
    if (a.port == 0 || b.port == 0) return false;
    if (a.port != b.port || a.family != b.family) return false;
    return a.wildcard || b.wildcard || a.canonical == b.canonical;
}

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

}  // namespace


bool BindTracker::Bindings::add(const CanonicalIpBind& bind, const std::string& label,
                                std::string& error) {
    if (bind.port == 0) return true;
    for (const auto& previous : singles) {
        if (binds_collide(bind, previous)) {
            error = label + " collides with existing " + transport + " listener on " +
                    bind.canonical + ":" + std::to_string(bind.port);
            return false;
        }
    }
    for (const auto& range : ranges) {
        if (range_collides_with_single(range, bind)) {
            error = label + " collides with " + transport + " forward range on port " +
                    std::to_string(bind.port);
            return false;
        }
    }
    singles.push_back(bind);
    return true;
}

bool BindTracker::Bindings::add(const CanonicalIpRangeBind& range, const std::string& tag,
                                std::string& error) {
    for (const auto& bind : singles) {
        if (range_collides_with_single(range, bind)) {
            error = "forward " + tag + " collides with " + transport + " listener on port " +
                    std::to_string(bind.port);
            return false;
        }
    }
    for (const auto& previous : ranges) {
        if (ranges_collide(range, previous)) {
            error = "forward " + tag + " collides with existing " + transport + " forward range";
            return false;
        }
    }
    ranges.push_back(range);
    return true;
}

}  // namespace kerlico::config_detail
