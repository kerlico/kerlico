#include "kerlico/outbound/destination.hpp"
#include "kerlico/outbound/landing_guard.hpp"
#include "kerlico/outbound/string_hash.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <cstring>
#include <regex>
#include <shared_mutex>
#include <string_view>

namespace kerlico {
namespace outbound_detail {

constexpr size_t kMaxUdpSessions = 8192;

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

std::string make_udp_session_key(const Handoff& flow) {
    std::string key;
    key.reserve(flow.node.size() + flow.user.size() + flow.destination.host.size() + 12);
    key.append(flow.node);
    key.push_back('\0');
    key.append(flow.user);
    key.push_back('\0');
    key.append(flow.destination.host);
    key.push_back(':');
    key.append(std::to_string(flow.destination.port));
    return key;
}

struct V4CidrBlock {
    uint32_t net;
    uint32_t mask;
};

constexpr V4CidrBlock make_v4_cidr(uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                                   uint8_t prefix) noexcept {
    const uint32_t ip =
        (uint32_t(a) << 24) | (uint32_t(b) << 16) | (uint32_t(c) << 8) | uint32_t(d);
    const uint32_t mask = (prefix == 0) ? 0u : ((~uint32_t(0)) << (32 - prefix));
    return V4CidrBlock{ip & mask, mask};
}

// Built-in sorted, pairwise-disjoint APNIC China (`CN`) IPv4 CIDR table.
constexpr std::array<V4CidrBlock, 118> kCnV4Cidrs = {{
    make_v4_cidr(1, 0, 1, 0, 24),       make_v4_cidr(1, 0, 2, 0, 23),
    make_v4_cidr(1, 0, 8, 0, 21),       make_v4_cidr(1, 0, 32, 0, 19),
    make_v4_cidr(1, 2, 0, 0, 15),       make_v4_cidr(1, 12, 0, 0, 14),
    make_v4_cidr(1, 24, 0, 0, 13),      make_v4_cidr(1, 48, 0, 0, 15),
    make_v4_cidr(1, 56, 0, 0, 13),      make_v4_cidr(1, 68, 0, 0, 14),
    make_v4_cidr(1, 80, 0, 0, 13),      make_v4_cidr(1, 92, 0, 0, 14),
    make_v4_cidr(1, 116, 0, 0, 14),     make_v4_cidr(1, 180, 0, 0, 14),
    make_v4_cidr(1, 188, 0, 0, 14),     make_v4_cidr(1, 192, 0, 0, 13),
    make_v4_cidr(1, 202, 0, 0, 15),     make_v4_cidr(1, 204, 0, 0, 14),
    make_v4_cidr(14, 16, 0, 0, 12),     make_v4_cidr(14, 104, 0, 0, 13),
    make_v4_cidr(14, 112, 0, 0, 12),    make_v4_cidr(14, 144, 0, 0, 12),
    make_v4_cidr(14, 204, 0, 0, 15),    make_v4_cidr(14, 208, 0, 0, 12),
    make_v4_cidr(27, 8, 0, 0, 13),      make_v4_cidr(27, 16, 0, 0, 12),
    make_v4_cidr(27, 36, 0, 0, 14),     make_v4_cidr(27, 40, 0, 0, 13),
    make_v4_cidr(27, 148, 0, 0, 14),    make_v4_cidr(27, 152, 0, 0, 13),
    make_v4_cidr(27, 184, 0, 0, 13),    make_v4_cidr(27, 208, 0, 0, 12),
    make_v4_cidr(36, 0, 0, 0, 11),      make_v4_cidr(36, 32, 0, 0, 14),
    make_v4_cidr(36, 40, 0, 0, 13),     make_v4_cidr(36, 48, 0, 0, 14),
    make_v4_cidr(36, 56, 0, 0, 13),     make_v4_cidr(36, 96, 0, 0, 11),
    make_v4_cidr(36, 128, 0, 0, 10),    make_v4_cidr(39, 64, 0, 0, 11),
    make_v4_cidr(39, 96, 0, 0, 13),     make_v4_cidr(39, 104, 0, 0, 14),
    make_v4_cidr(39, 128, 0, 0, 10),    make_v4_cidr(42, 48, 0, 0, 13),
    make_v4_cidr(42, 80, 0, 0, 13),     make_v4_cidr(42, 88, 0, 0, 13),
    make_v4_cidr(42, 96, 0, 0, 14),     make_v4_cidr(42, 120, 0, 0, 14),
    make_v4_cidr(42, 176, 0, 0, 13),    make_v4_cidr(42, 184, 0, 0, 14),
    make_v4_cidr(42, 192, 0, 0, 15),    make_v4_cidr(42, 224, 0, 0, 12),
    make_v4_cidr(47, 92, 0, 0, 14),     make_v4_cidr(47, 96, 0, 0, 13),
    make_v4_cidr(47, 104, 0, 0, 13),    make_v4_cidr(47, 112, 0, 0, 13),
    make_v4_cidr(49, 4, 0, 0, 14),      make_v4_cidr(49, 64, 0, 0, 11),
    make_v4_cidr(49, 220, 0, 0, 14),    make_v4_cidr(49, 232, 0, 0, 14),
    make_v4_cidr(58, 16, 0, 0, 13),     make_v4_cidr(58, 24, 0, 0, 15),
    make_v4_cidr(58, 32, 0, 0, 11),     make_v4_cidr(58, 192, 0, 0, 11),
    make_v4_cidr(58, 240, 0, 0, 12),    make_v4_cidr(59, 32, 0, 0, 11),
    make_v4_cidr(59, 64, 0, 0, 13),     make_v4_cidr(59, 108, 0, 0, 15),
    make_v4_cidr(59, 172, 0, 0, 14),    make_v4_cidr(60, 0, 0, 0, 11),
    make_v4_cidr(60, 160, 0, 0, 11),    make_v4_cidr(60, 208, 0, 0, 12),
    make_v4_cidr(61, 48, 0, 0, 13),     make_v4_cidr(61, 128, 0, 0, 10),
    make_v4_cidr(101, 4, 0, 0, 14),     make_v4_cidr(101, 16, 0, 0, 12),
    make_v4_cidr(101, 64, 0, 0, 11),    make_v4_cidr(101, 200, 0, 0, 15),
    make_v4_cidr(101, 224, 0, 0, 13),   make_v4_cidr(106, 0, 0, 0, 11),
    make_v4_cidr(106, 32, 0, 0, 12),    make_v4_cidr(106, 80, 0, 0, 12),
    make_v4_cidr(106, 112, 0, 0, 12),   make_v4_cidr(110, 80, 0, 0, 13),
    make_v4_cidr(110, 176, 0, 0, 12),   make_v4_cidr(110, 240, 0, 0, 12),
    make_v4_cidr(111, 0, 0, 0, 10),     make_v4_cidr(111, 128, 0, 0, 9),
    make_v4_cidr(112, 0, 0, 0, 9),      make_v4_cidr(112, 224, 0, 0, 11),
    make_v4_cidr(113, 0, 0, 0, 12),     make_v4_cidr(113, 64, 0, 0, 10),
    make_v4_cidr(113, 128, 0, 0, 12),   make_v4_cidr(113, 192, 0, 0, 11),
    make_v4_cidr(113, 224, 0, 0, 12),   make_v4_cidr(114, 80, 0, 0, 12),
    make_v4_cidr(114, 96, 0, 0, 11),    make_v4_cidr(114, 216, 0, 0, 13),
    make_v4_cidr(114, 224, 0, 0, 11),   make_v4_cidr(115, 192, 0, 0, 11),
    make_v4_cidr(115, 224, 0, 0, 12),   make_v4_cidr(116, 128, 0, 0, 10),
    make_v4_cidr(117, 64, 0, 0, 10),    make_v4_cidr(117, 128, 0, 0, 10),
    make_v4_cidr(119, 0, 0, 0, 13),     make_v4_cidr(119, 28, 0, 0, 15),
    make_v4_cidr(119, 96, 0, 0, 11),    make_v4_cidr(119, 128, 0, 0, 11),
    make_v4_cidr(120, 192, 0, 0, 10),   make_v4_cidr(123, 112, 0, 0, 12),
    make_v4_cidr(123, 128, 0, 0, 11),   make_v4_cidr(180, 76, 0, 0, 16),
    make_v4_cidr(180, 96, 0, 0, 11),    make_v4_cidr(183, 0, 0, 0, 10),
    make_v4_cidr(183, 192, 0, 0, 10),   make_v4_cidr(202, 96, 0, 0, 11),
    make_v4_cidr(223, 4, 0, 0, 14),     make_v4_cidr(223, 64, 0, 0, 10),
}};

constexpr bool verify_cn_v4_table() noexcept {
    for (size_t i = 0; i < kCnV4Cidrs.size(); ++i) {
        if ((kCnV4Cidrs[i].net & ~kCnV4Cidrs[i].mask) != 0) return false;
        if (i > 0) {
            const uint32_t prev_end = kCnV4Cidrs[i - 1].net | ~kCnV4Cidrs[i - 1].mask;
            if (prev_end >= kCnV4Cidrs[i].net) return false;
        }
    }
    return true;
}
static_assert(verify_cn_v4_table(), "kCnV4Cidrs must be strictly sorted and non-overlapping");

constexpr bool is_cn_v4(uint32_t h) noexcept {
    size_t lo = 0;
    size_t hi = kCnV4Cidrs.size();
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (kCnV4Cidrs[mid].net <= h) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return false;
    const auto& blk = kCnV4Cidrs[lo - 1];
    return (h & blk.mask) == blk.net;
}

static_assert(is_cn_v4(0xDF050505u));   // 223.5.5.5 (AliDNS)
static_assert(is_cn_v4(0xDF060606u));   // 223.6.6.6 (AliDNS)
static_assert(is_cn_v4(0x72727272u));   // 114.114.114.114 (114DNS)
static_assert(is_cn_v4(0x771D1D1Du));   // 119.29.29.29 (DNSPod)
static_assert(is_cn_v4(0xB44C4C4Cu));   // 180.76.76.76 (Baidu DNS)
static_assert(!is_cn_v4(0x01010101u));  // 1.1.1.1 (Cloudflare)
static_assert(!is_cn_v4(0x08080808u));  // 8.8.8.8 (Google)
static_assert(!is_cn_v4(0x7F000001u));  // 127.0.0.1
static_assert(!is_cn_v4(0xC6336401u));  // 198.51.100.1 (TEST-NET-2)
static_assert(!is_cn_v4(0xCB007101u));  // 203.0.113.1 (TEST-NET-3)

bool is_cn_v6(const in6_addr& v6) noexcept {
    const uint8_t* b = v6.s6_addr;
    static constexpr uint8_t kV4MappedPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    if (std::memcmp(b, kV4MappedPrefix, 12) == 0) {
        uint32_t v4 = (uint32_t(b[12]) << 24) | (uint32_t(b[13]) << 16) |
                      (uint32_t(b[14]) << 8) | uint32_t(b[15]);
        return is_cn_v4(v4);
    }
    // 2400:3200::/32 (Alibaba), 2400:da00::/32 (Baidu)
    if (b[0] == 0x24 && b[1] == 0x00 &&
        ((b[2] == 0x32 && b[3] == 0x00) || (b[2] == 0xDA && b[3] == 0x00))) {
        return true;
    }
    // 2402:4e00::/32 (Tencent)
    if (b[0] == 0x24 && b[1] == 0x02 && b[2] == 0x4E && b[3] == 0x00) return true;
    // 2408:8000::/20 (China Unicom)
    if (b[0] == 0x24 && b[1] == 0x08 && (b[2] & 0xF0) == 0x80) return true;
    // 2409:8000::/20 (China Mobile)
    if (b[0] == 0x24 && b[1] == 0x09 && (b[2] & 0xF0) == 0x80) return true;
    // 240e::/18 (China Telecom)
    if (b[0] == 0x24 && b[1] == 0x0E && (b[2] & 0xC0) == 0x00) return true;
    // 2001:0250::/32 and 2001:0da8::/32 (CERNET / CERNET2)
    if (b[0] == 0x20 && b[1] == 0x01 &&
        ((b[2] == 0x02 && b[3] == 0x50) || (b[2] == 0x0D && b[3] == 0xA8))) {
        return true;
    }
    return false;
}

enum class MatcherKind : uint8_t {
    Full,
    Domain,
    Keyword,
    Regexp,
    GeositePrivate,
    GeositeCn,
    GeositeGeneric,
    IpPrivate,
    IpCn,
    IpCidrV4,
    IpCidrV6,
    IpExactV4,
    IpExactV6,
    IpNever,
};

struct CompiledMatcher {
    MatcherKind kind{MatcherKind::Domain};
    bool negate{false};
    uint8_t v6_full_bytes{0};
    uint8_t v6_rem_mask{0};
    uint32_t v4_net{0};
    uint32_t v4_mask{0};
    in6_addr v6_net{};
    std::string pattern;
    std::shared_ptr<const std::regex> regex;
};

struct CompiledRule {
    std::vector<CompiledMatcher> matchers;
    OutboundChoice choice{OutboundChoice::Default};
    std::optional<std::string> landing_name;
};

struct AdhocCompiledEntry {
    std::vector<Rule> raw_rules;
    std::shared_ptr<const std::vector<CompiledRule>> compiled;
};

struct AdhocCache {
    std::shared_mutex rw;
    std::unordered_multimap<uint64_t, std::shared_ptr<const AdhocCompiledEntry>> entries;
};

CompiledMatcher compile_ip_or_cidr(std::string_view spec, bool negate) {
    auto strip_v6_brackets = [](std::string_view s) {
        if (s.size() >= 2 && s.front() == '[' && s.back() == ']') {
            s.remove_prefix(1);
            s.remove_suffix(1);
        }
        return std::string(s);
    };

    auto slash = spec.find('/');
    if (slash == std::string_view::npos) {
        const std::string host = strip_v6_brackets(spec);
        in_addr exact4{};
        if (::inet_pton(AF_INET, host.c_str(), &exact4) == 1) {
            CompiledMatcher m;
            m.kind = MatcherKind::IpExactV4;
            m.negate = negate;
            m.v4_net = ntohl(exact4.s_addr);
            return m;
        }
        in6_addr exact6{};
        if (::inet_pton(AF_INET6, host.c_str(), &exact6) == 1) {
            CompiledMatcher m;
            m.kind = MatcherKind::IpExactV6;
            m.negate = negate;
            m.v6_net = exact6;
            return m;
        }
        CompiledMatcher m;
        m.kind = MatcherKind::IpNever;
        return m;
    }

    std::string net = strip_v6_brackets(spec.substr(0, slash));
    int prefix = -1;
    try {
        prefix = std::stoi(std::string(spec.substr(slash + 1)));
    } catch (...) {
        CompiledMatcher m;
        m.kind = MatcherKind::IpNever;
        return m;
    }

    in_addr net4{};
    if (::inet_pton(AF_INET, net.c_str(), &net4) == 1) {
        if (prefix < 0 || prefix > 32) {
            CompiledMatcher m;
            m.kind = MatcherKind::IpNever;
            return m;
        }
        uint32_t mask = (prefix == 0) ? 0u : ((~uint32_t(0)) << (32 - prefix));
        CompiledMatcher m;
        m.kind = MatcherKind::IpCidrV4;
        m.negate = negate;
        m.v4_mask = mask;
        m.v4_net = ntohl(net4.s_addr) & mask;
        return m;
    }

    in6_addr net6{};
    if (::inet_pton(AF_INET6, net.c_str(), &net6) == 1) {
        if (prefix < 0 || prefix > 128) {
            CompiledMatcher m;
            m.kind = MatcherKind::IpNever;
            return m;
        }
        uint8_t full_bytes = static_cast<uint8_t>(prefix / 8);
        int rem_bits = prefix % 8;
        uint8_t rem_mask = rem_bits > 0 ? static_cast<uint8_t>(0xFFu << (8 - rem_bits)) : 0u;
        if (rem_bits > 0) {
            net6.s6_addr[full_bytes] = static_cast<uint8_t>(net6.s6_addr[full_bytes] & rem_mask);
        }
        for (size_t i = full_bytes + (rem_bits > 0 ? 1u : 0u); i < 16; ++i) {
            net6.s6_addr[i] = 0;
        }
        CompiledMatcher m;
        m.kind = MatcherKind::IpCidrV6;
        m.negate = negate;
        m.v6_full_bytes = full_bytes;
        m.v6_rem_mask = rem_mask;
        m.v6_net = net6;
        return m;
    }

    CompiledMatcher m;
    m.kind = MatcherKind::IpNever;
    return m;
}

void compile_rule_line(std::string_view raw_line, std::vector<CompiledMatcher>& out) {
    size_t start = raw_line.find_first_not_of(" \t");
    if (start == std::string_view::npos || raw_line[start] == '#') return;
    size_t end = raw_line.find_last_not_of(" \t\r\n");
    std::string_view trimmed = raw_line.substr(start, end - start + 1);

    if (starts_with(trimmed, "full:")) {
        CompiledMatcher m;
        m.kind = MatcherKind::Full;
        m.pattern = dns_wire::normalize_host(std::string(trimmed.substr(5)));
        if (!m.pattern.empty()) out.push_back(std::move(m));
    } else if (starts_with(trimmed, "domain:")) {
        CompiledMatcher m;
        m.kind = MatcherKind::Domain;
        m.pattern = dns_wire::normalize_host(std::string(trimmed.substr(7)));
        while (!m.pattern.empty() && m.pattern.front() == '.') m.pattern.erase(m.pattern.begin());
        if (!m.pattern.empty()) out.push_back(std::move(m));
    } else if (starts_with(trimmed, "keyword:")) {
        CompiledMatcher m;
        m.kind = MatcherKind::Keyword;
        m.pattern = to_lower(std::string(trimmed.substr(8)));
        if (!m.pattern.empty()) out.push_back(std::move(m));
    } else if (starts_with(trimmed, "regexp:")) {
        try {
            auto re = std::make_shared<const std::regex>(
                std::string(trimmed.substr(7)),
                std::regex::ECMAScript | std::regex::icase | std::regex::optimize);
            CompiledMatcher m;
            m.kind = MatcherKind::Regexp;
            m.regex = std::move(re);
            out.push_back(std::move(m));
        } catch (...) {
            // Malformed regex never matches.
        }
    } else if (starts_with(trimmed, "geosite:")) {
        std::string cat = dns_wire::normalize_host(std::string(trimmed.substr(8)));
        while (!cat.empty() && cat.front() == '.') cat.erase(cat.begin());
        if (cat.empty()) return;
        CompiledMatcher m;
        if (cat == "private" || cat == "localhost") {
            m.kind = MatcherKind::GeositePrivate;
        } else if (cat == "cn") {
            m.kind = MatcherKind::GeositeCn;
        } else {
            m.kind = MatcherKind::GeositeGeneric;
            m.pattern = std::move(cat);
        }
        out.push_back(std::move(m));
    } else if (starts_with(trimmed, "geoip:") || starts_with(trimmed, "ip:")) {
        std::string_view spec = trimmed.substr(starts_with(trimmed, "geoip:") ? 6 : 3);
        if (starts_with(spec, "geoip:")) {
            spec.remove_prefix(6);
        } else if (starts_with(spec, "ip:")) {
            spec.remove_prefix(3);
        }
        bool negate = false;
        if (!spec.empty() && spec.front() == '!') {
            negate = true;
            spec.remove_prefix(1);
        }
        std::string lower_spec = to_lower(std::string(spec));
        if (lower_spec == "private") {
            CompiledMatcher m;
            m.kind = MatcherKind::IpPrivate;
            m.negate = negate;
            out.push_back(std::move(m));
        } else if (lower_spec == "cn") {
            CompiledMatcher m;
            m.kind = MatcherKind::IpCn;
            m.negate = negate;
            out.push_back(std::move(m));
        } else {
            out.push_back(compile_ip_or_cidr(spec, negate));
        }
    } else if (auto slash = trimmed.find('/');
               slash != std::string_view::npos &&
               dns_wire::ip_literal_family(std::string(trimmed.substr(0, slash))) != 0) {
        out.push_back(compile_ip_or_cidr(trimmed, /*negate=*/false));
    } else {
        CompiledMatcher m;
        m.kind = MatcherKind::Domain;
        m.pattern = dns_wire::normalize_host(std::string(trimmed));
        out.push_back(std::move(m));
    }
}

std::shared_ptr<const std::vector<CompiledRule>> compile_rules_vector(
    const std::vector<Rule>& rules) {
    auto out = std::make_shared<std::vector<CompiledRule>>();
    out->reserve(rules.size());
    for (const auto& r : rules) {
        CompiledRule cr;
        cr.choice = r.choice;
        cr.landing_name = r.landing_name;
        cr.matchers.reserve(r.lines.size());
        for (const auto& line : r.lines) {
            compile_rule_line(line, cr.matchers);
        }
        if (!cr.matchers.empty()) {
            out->push_back(std::move(cr));
        }
    }
    return out;
}

uint64_t hash_rules(const std::vector<Rule>& rules) noexcept {
    constexpr uint64_t kFnvOffset = 14695981039346656037ull;
    constexpr uint64_t kFnvPrime = 1099511628211ull;
    uint64_t h = kFnvOffset;
    auto mix_byte = [&](uint8_t b) {
        h ^= b;
        h *= kFnvPrime;
    };
    auto mix_sv = [&](std::string_view sv) {
        for (unsigned char c : sv) mix_byte(c);
        mix_byte(0xFF);
    };
    for (const auto& r : rules) {
        mix_byte(static_cast<uint8_t>(r.choice));
        if (r.landing_name.has_value()) {
            mix_byte(1);
            mix_sv(*r.landing_name);
        } else {
            mix_byte(0);
        }
        for (const auto& line : r.lines) {
            mix_sv(line);
        }
        mix_byte(0xFE);
    }
    return h;
}

bool rules_equal(const std::vector<Rule>& a, const std::vector<Rule>& b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].choice != b[i].choice || a[i].landing_name != b[i].landing_name ||
            a[i].lines != b[i].lines) {
            return false;
        }
    }
    return true;
}

struct TlsAdhocRuleSlot {
    uint64_t hash{0};
    std::shared_ptr<const AdhocCompiledEntry> entry;
};
thread_local std::array<TlsAdhocRuleSlot, 4> g_tls_adhoc_rules;
thread_local size_t g_tls_adhoc_rr = 0;

std::shared_ptr<const std::vector<CompiledRule>> get_or_compile_adhoc_rules(
    AdhocCache& cache, const std::vector<Rule>& rules) {
    static const auto kEmptyCompiled = std::make_shared<const std::vector<CompiledRule>>();
    if (rules.empty()) return kEmptyCompiled;

    uint64_t h = hash_rules(rules);
    for (const auto& slot : g_tls_adhoc_rules) {
        if (slot.hash == h && slot.entry && rules_equal(slot.entry->raw_rules, rules)) {
            return slot.entry->compiled;
        }
    }

    {
        std::shared_lock<std::shared_mutex> rlock(cache.rw);
        auto range = cache.entries.equal_range(h);
        for (auto it = range.first; it != range.second; ++it) {
            if (rules_equal(it->second->raw_rules, rules)) {
                auto& slot = g_tls_adhoc_rules[g_tls_adhoc_rr++ & 3];
                slot.hash = h;
                slot.entry = it->second;
                return it->second->compiled;
            }
        }
    }

    auto entry = std::make_shared<AdhocCompiledEntry>();
    entry->raw_rules = rules;
    entry->compiled = compile_rules_vector(rules);

    {
        std::unique_lock<std::shared_mutex> wlock(cache.rw);
        auto range = cache.entries.equal_range(h);
        for (auto it = range.first; it != range.second; ++it) {
            if (rules_equal(it->second->raw_rules, rules)) {
                auto& slot = g_tls_adhoc_rules[g_tls_adhoc_rr++ & 3];
                slot.hash = h;
                slot.entry = it->second;
                return it->second->compiled;
            }
        }
        if (cache.entries.size() >= 256) {
            cache.entries.clear();
        }
        cache.entries.emplace(h, entry);
    }

    auto& slot = g_tls_adhoc_rules[g_tls_adhoc_rr++ & 3];
    slot.hash = h;
    slot.entry = entry;
    return entry->compiled;
}

// Inline stack storage for parsed binary destination IPs (zero heap allocations
// for up to 4 IPv4 and 4 IPv6 resolved addresses per flow).
struct ParsedDestinationIps {
    std::array<uint32_t, 4> v4_inline{};
    size_t v4_count{0};
    std::vector<uint32_t> v4_extra;

    std::array<in6_addr, 4> v6_inline{};
    size_t v6_count{0};
    std::vector<in6_addr> v6_extra;

    bool has_any_raw{false};

    void add_v4(uint32_t h) {
        if (v4_count < v4_inline.size()) {
            v4_inline[v4_count++] = h;
        } else {
            v4_extra.push_back(h);
            ++v4_count;
        }
    }

    void add_v6(const in6_addr& a6) {
        if (v6_count < v6_inline.size()) {
            v6_inline[v6_count++] = a6;
        } else {
            v6_extra.push_back(a6);
            ++v6_count;
        }
    }

    template <typename Fn>
    bool any_v4(Fn&& fn) const {
        size_t inline_n = std::min(v4_count, v4_inline.size());
        for (size_t i = 0; i < inline_n; ++i) {
            if (fn(v4_inline[i])) return true;
        }
        for (uint32_t h : v4_extra) {
            if (fn(h)) return true;
        }
        return false;
    }

    template <typename Fn>
    bool any_v6(Fn&& fn) const {
        size_t inline_n = std::min(v6_count, v6_inline.size());
        for (size_t i = 0; i < inline_n; ++i) {
            if (fn(v6_inline[i])) return true;
        }
        for (const auto& a6 : v6_extra) {
            if (fn(a6)) return true;
        }
        return false;
    }
};

Exit evaluate_compiled_rules(const std::optional<std::string>& rule_host,
                             const std::vector<CompiledRule>& rules,
                             OutboundChoice node_default,
                             const Destination& destination,
                             const DnsResolver& resolver,
                             std::optional<ResolvedAddresses>& resolved_cache,
                             std::optional<std::string>& landing_name) {
    auto ensure_ips = [&]() -> const ResolvedAddresses& {
        if (!resolved_cache.has_value()) {
            resolved_cache = resolver.resolve(destination.host);
        }
        return *resolved_cache;
    };

    auto apply_choice = [&](OutboundChoice choice,
                            const std::optional<std::string>& lname) -> Exit {
        switch (choice) {
            case OutboundChoice::Default: {
                const auto& res = ensure_ips();
                if (!res.v4.empty()) return Exit::NativeV4;
                if (!res.v6.empty()) return Exit::NativeV6;
                return Exit::NativeV4;
            }
            case OutboundChoice::NativeV4: return Exit::NativeV4;
            case OutboundChoice::NativeV6: return Exit::NativeV6;
            case OutboundChoice::WarpV4: return Exit::WarpV4;
            case OutboundChoice::WarpV6: return Exit::WarpV6;
            case OutboundChoice::Landing:
                landing_name = lname;
                return Exit::Landing;
        }
        return Exit::NativeV4;
    };

    if (rules.empty()) {
        return apply_choice(node_default, std::nullopt);
    }

    const std::string& host = rule_host ? *rule_host : destination.host;
    // Stack-normalize hostname for <= 256-char hosts (zero heap allocation).
    char lower_buf[256];
    std::string lower_heap;
    std::string_view host_trimmed(host);
    while (!host_trimmed.empty() && host_trimmed.back() == '.') {
        host_trimmed.remove_suffix(1);
    }
    std::string_view lower_host;
    if (host_trimmed.size() <= sizeof(lower_buf)) {
        for (size_t i = 0; i < host_trimmed.size(); ++i) {
            lower_buf[i] =
                static_cast<char>(std::tolower(static_cast<unsigned char>(host_trimmed[i])));
        }
        lower_host = std::string_view(lower_buf, host_trimmed.size());
    } else {
        lower_heap.assign(host_trimmed.data(), host_trimmed.size());
        for (char& c : lower_heap) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        lower_host = lower_heap;
    }

    std::optional<ParsedDestinationIps> parsed_ips;
    auto ensure_parsed_ips = [&]() -> const ParsedDestinationIps& {
        if (!parsed_ips.has_value()) {
            const ResolvedAddresses& res = ensure_ips();
            ParsedDestinationIps p;
            p.has_any_raw = !res.empty();
            for (const auto& ip : res.v4) {
                in_addr a4{};
                if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
                    p.add_v4(ntohl(a4.s_addr));
                }
            }
            for (const auto& ip : res.v6) {
                in6_addr a6{};
                if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
                    p.add_v6(a6);
                }
            }
            parsed_ips.emplace(std::move(p));
        }
        return *parsed_ips;
    };

    for (const auto& rule : rules) {
        for (const auto& m : rule.matchers) {
            bool hit = false;
            switch (m.kind) {
                case MatcherKind::Full:
                    hit = (lower_host == m.pattern);
                    break;
                case MatcherKind::Domain:
                    hit = domain_suffix_hit_sv(lower_host, m.pattern);
                    break;
                case MatcherKind::Keyword:
                    hit = (lower_host.find(m.pattern) != std::string_view::npos);
                    break;
                case MatcherKind::Regexp:
                    hit = m.regex && std::regex_search(host.begin(), host.end(), *m.regex);
                    break;
                case MatcherKind::GeositePrivate:
                    hit = (lower_host == "localhost" ||
                           domain_suffix_hit_sv(lower_host, "local") ||
                           domain_suffix_hit_sv(lower_host, "lan"));
                    break;
                case MatcherKind::GeositeCn:
                    hit = domain_suffix_hit_sv(lower_host, "cn") ||
                          domain_suffix_hit_sv(lower_host, "baidu.com") ||
                          domain_suffix_hit_sv(lower_host, "qq.com") ||
                          domain_suffix_hit_sv(lower_host, "bilibili.com");
                    break;
                case MatcherKind::GeositeGeneric:
                    hit = domain_suffix_hit_sv(lower_host, m.pattern);
                    break;
                case MatcherKind::IpPrivate: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip = pips.any_v4(is_private_v4) || pips.any_v6(is_private_v6);
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpCn: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip = pips.any_v4(is_cn_v4) || pips.any_v6(is_cn_v6);
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpCidrV4: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip =
                        pips.any_v4([&](uint32_t ip4) { return (ip4 & m.v4_mask) == m.v4_net; });
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpCidrV6: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip = pips.any_v6([&](const in6_addr& ip6) {
                        if (m.v6_full_bytes > 0 &&
                            std::memcmp(ip6.s6_addr, m.v6_net.s6_addr, m.v6_full_bytes) != 0) {
                            return false;
                        }
                        if (m.v6_rem_mask != 0 &&
                            (ip6.s6_addr[m.v6_full_bytes] & m.v6_rem_mask) !=
                                m.v6_net.s6_addr[m.v6_full_bytes]) {
                            return false;
                        }
                        return true;
                    });
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpExactV4: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip = pips.any_v4([&](uint32_t ip4) { return ip4 == m.v4_net; });
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpExactV6: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip = pips.any_v6([&](const in6_addr& ip6) {
                        return std::memcmp(ip6.s6_addr, m.v6_net.s6_addr, 16) == 0;
                    });
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpNever: {
                    hit = false;
                    break;
                }
            }
            if (hit) {
                return apply_choice(rule.choice, rule.landing_name);
            }
        }
    }

    return apply_choice(node_default, std::nullopt);
}

}  // namespace outbound_detail

using namespace outbound_detail;

struct Outbound::CompiledRoute {
    NodeRoute source;
    std::shared_ptr<const std::vector<CompiledRule>> rules;
};

struct Outbound::RoutingState {
    std::shared_mutex mutex;
    std::shared_ptr<DnsResolver> default_dns = std::make_shared<DnsResolver>();
    std::unordered_map<std::string, std::shared_ptr<const CompiledRoute>,
                       StringHash, std::equal_to<>> nodes;
    AdhocCache adhoc;
};

struct Outbound::DnsHookState {
    mutable std::shared_mutex mu;
    const Outbound* owner{nullptr};
};

Outbound::Outbound()
    : dns_hook_state_(std::make_shared<DnsHookState>()), routes_(std::make_unique<RoutingState>()) {
    dns_hook_state_->owner = this;
    attach_dns_hook(routes_->default_dns);
}

Outbound::~Outbound() {
    // Resolvers may outlive this Outbound. Detach only after active exchanges finish.
    std::unique_lock lock(dns_hook_state_->mu);
    dns_hook_state_->owner = nullptr;
}

void Outbound::set_dns(std::shared_ptr<DnsResolver> resolver) {
    if (!resolver) resolver = std::make_shared<DnsResolver>();
    attach_dns_hook(resolver);
    std::unique_lock lock(routes_->mutex);
    routes_->default_dns.swap(resolver);
}

std::shared_ptr<DnsResolver> Outbound::dns() const {
    std::shared_lock lock(routes_->mutex);
    return routes_->default_dns;
}

void Outbound::attach_dns_hook(const std::shared_ptr<DnsResolver>& resolver) {
    if (!resolver || !dns_hook_state_) return;
    std::shared_ptr<DnsHookState> state = dns_hook_state_;
    resolver->set_exchange_fn(
        [state](const DnsUpstream& upstream, Transport transport, const uint8_t* query,
                size_t length) -> std::optional<std::vector<uint8_t>> {
            std::shared_lock<std::shared_mutex> rlock(state->mu);
            if (state->owner == nullptr) {
                return std::nullopt;
            }
            return state->owner->exchange_dns_upstream(upstream, transport, query, length);
        });
}

void Outbound::set_node_route(const std::string& node_tag, NodeRoute route) {
    if (route.dns) attach_dns_hook(route.dns);
    auto compiled = std::make_shared<CompiledRoute>();
    compiled->rules = compile_rules_vector(route.rules);
    compiled->source = std::move(route);

    // Publish raw settings and compiled rules together. Existing flows retain
    // their snapshot and never hold the routing lock across DNS or socket I/O.
    std::unique_lock lock(routes_->mutex);
    routes_->nodes.insert_or_assign(node_tag, std::move(compiled));
}

void Outbound::replace_node_routes(std::map<std::string, NodeRoute> routes) {
    std::unordered_map<std::string, std::shared_ptr<const CompiledRoute>,
                       StringHash, std::equal_to<>> next_nodes;
    next_nodes.reserve(routes.size());
    for (auto& [tag, route] : routes) {
        if (route.dns) attach_dns_hook(route.dns);
        auto compiled = std::make_shared<CompiledRoute>();
        compiled->rules = compile_rules_vector(route.rules);
        compiled->source = std::move(route);
        next_nodes.emplace(tag, std::move(compiled));
    }
    std::unique_lock lock(routes_->mutex);
    routes_->nodes.swap(next_nodes);
}

void Outbound::replace_landings(std::vector<LandingEndpoint> endpoints,
                                std::vector<LandingPolicy> policies,
                                std::optional<std::string> default_policy) {
    std::map<std::string, std::unique_ptr<LandingEndpoint>> next_eps;
    for (auto& ep : endpoints) {
        auto key = ep.name;
        next_eps.emplace(std::move(key), std::make_unique<LandingEndpoint>(std::move(ep)));
    }
    std::map<std::string, LandingPolicy> next_policies;
    for (auto& pol : policies) {
        auto key = pol.name;
        next_policies.emplace(std::move(key), std::move(pol));
    }
    std::map<std::string, std::unique_ptr<LandingEndpoint>> old_eps;
    {
        std::lock_guard<std::mutex> lock(landing_mutex_);
        old_eps = std::move(endpoints_);
        endpoints_ = std::move(next_eps);
        policies_ = std::move(next_policies);
        default_policy_ = std::move(default_policy);
    }
    // Destroy replaced endpoints outside `landing_mutex_`. In-flight dials copy
    // `LandingEndpoint` by value in `resolve_landing_endpoints()`.
    old_eps.clear();
}

std::optional<NodeRoute> Outbound::get_node_route(const std::string& node_tag) const {
    std::shared_lock lock(routes_->mutex);
    auto it = routes_->nodes.find(node_tag);
    if (it == routes_->nodes.end()) return std::nullopt;
    return it->second->source;
}

bool Outbound::dispatch_node(Handoff flow, Stats& stats) {
    std::shared_ptr<const CompiledRoute> route;
    std::shared_ptr<DnsResolver> resolver;
    {
        std::shared_lock lock(routes_->mutex);
        auto it = routes_->nodes.find(flow.node);
        if (it != routes_->nodes.end()) route = it->second;
        resolver = route && route->source.dns ? route->source.dns : routes_->default_dns;
    }
    static const CompiledRoute fallback{{}, compile_rules_vector({})};
    return dispatch_route(std::move(flow), stats, route ? *route : fallback, *resolver);
}

bool Outbound::dispatch(Handoff flow, const std::vector<Rule>& rules,
                        OutboundChoice node_default, Stats& stats,
                        const std::optional<std::string>& node_landing_policy) {
    if (rules.empty() && node_default == OutboundChoice::Default && !node_landing_policy) {
        return dispatch_node(std::move(flow), stats);
    }
    CompiledRoute route;
    route.source.default_choice = node_default;
    route.source.landing_policy = node_landing_policy;
    route.rules = get_or_compile_adhoc_rules(routes_->adhoc, rules);
    auto resolver = dns();
    return dispatch_route(std::move(flow), stats, route, *resolver);
}

bool Outbound::dispatch_route(Handoff flow, Stats& stats, const CompiledRoute& route,
                              const DnsResolver& active_dns) {
    if (active_dns.fake_enabled() && FakeDnsPool::is_in_fake_pool(flow.destination.host)) {
        if (auto restored = active_dns.restore_fake_ip(flow.destination.host)) {
            flow.destination.host = *restored;
        } else {
            flow.stream->report_connect(false);
            return false;
        }
    }

    // Some protocols acknowledge a connection before sniffing its first bytes.
    if (is_imds_ip_text(flow.destination.host)) {
        flow.stream->report_connect(false);
        return false;
    }

    bool connect_already_reported = false;
    std::optional<std::string> rule_host;
    if (route.source.sniff && !route.rules->empty() && flow.destination.transport == Transport::Tcp &&
        dns_wire::ip_literal_family(flow.destination.host) != 0) {
        if (!try_sniff_flow(flow, connect_already_reported, rule_host)) {
            return false;
        }
    }

    const bool is_udp = (flow.destination.transport == Transport::Udp);
    std::string udp_key;
    std::optional<Exit> sticky_exit;
    std::optional<std::string> sticky_requested_landing;
    std::optional<std::string> sticky_landing_ep;
    if (is_udp) {
        udp_key = make_udp_session_key(flow);
        auto now = std::chrono::steady_clock::now();
        auto ttl =
            std::chrono::milliseconds(udp_session_ttl_ms_.load(std::memory_order_relaxed));
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        auto it = udp_sessions_.find(udp_key);
        if (it != udp_sessions_.end()) {
            if (now - it->second.last_used < ttl) {
                sticky_exit = it->second.exit;
                sticky_requested_landing = it->second.requested_landing;
                sticky_landing_ep = it->second.pinned_landing_endpoint;
            } else {
                udp_sessions_.erase(it);
            }
        }
    }

    auto evict_udp_session = [&]() {
        if (!is_udp || udp_key.empty()) return;
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        udp_sessions_.erase(udp_key);
    };

    auto fail_flow = [&]() -> bool {
        evict_udp_session();
        if (!connect_already_reported) {
            flow.stream->report_connect(false);
        } else {
            flow.stream->abort();
        }
        return false;
    };

    // Reuse one DNS result for address matching and dialing.
    std::optional<ResolvedAddresses> resolved_cache;
    std::optional<std::string> landing_name;
    Exit exit = sticky_exit.has_value()
                    ? *sticky_exit
                    : evaluate_compiled_rules(rule_host, *route.rules, route.source.default_choice,
                                              flow.destination, active_dns, resolved_cache, landing_name);

    if (is_imds_target(flow.destination, resolved_cache)) {
        return fail_flow();
    }

    if (bypass_private_ip_.load(std::memory_order_relaxed) &&
        (exit == Exit::Landing || exit == Exit::WarpV4 || exit == Exit::WarpV6)) {
        if (is_private_or_local_target(flow.destination, resolved_cache)) {
            return fail_flow();
        }
    }

    if (exit == Exit::Landing && LandingRecursionGuard::in_progress()) {
        return fail_flow();
    }

    std::optional<std::string> requested =
        sticky_exit.has_value() ? sticky_requested_landing : landing_name;
    if (!sticky_exit.has_value() && !requested.has_value() && exit == Exit::Landing) {
        requested = route.source.landing_policy;
    }
    std::optional<std::vector<LandingEndpoint>> selection;
    if (exit == Exit::Landing) {
        if (sticky_landing_ep.has_value()) {
            selection = resolve_landing_endpoints(sticky_landing_ep);
            if (selection.has_value()) {
                if (auto policy_eps = resolve_landing_endpoints(requested)) {
                    for (auto& ep : *policy_eps) {
                        if (ep.name != *sticky_landing_ep) {
                            selection->push_back(std::move(ep));
                        }
                    }
                }
            } else {
                evict_udp_session();
            }
        }
        if (!selection.has_value()) {
            selection = resolve_landing_endpoints(requested);
        }
        if (!selection.has_value()) {
            return fail_flow();
        }
    }

    auto on_udp_dial_ok = [&](Exit chosen_exit,
                              std::optional<std::string> req_landing,
                              std::optional<std::string> pinned_ep) {
        if (!is_udp) return;
        auto now = std::chrono::steady_clock::now();
        auto ttl =
            std::chrono::milliseconds(udp_session_ttl_ms_.load(std::memory_order_relaxed));
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        if (udp_sessions_.find(udp_key) == udp_sessions_.end() &&
            udp_sessions_.size() >= kMaxUdpSessions) {
            for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
                if (now - it->second.last_used >= ttl) {
                    it = udp_sessions_.erase(it);
                } else {
                    ++it;
                }
            }
            if (udp_sessions_.size() >= kMaxUdpSessions) {
                udp_sessions_.erase(udp_sessions_.begin());
            }
        }
        udp_sessions_[udp_key] = UdpSessionEntry{
            chosen_exit, std::move(req_landing), std::move(pinned_ep), now};
    };

    auto finalize_udp_session = [&](Exit chosen_exit,
                                    const std::optional<std::string>& pinned_ep,
                                    bool dial_ok,
                                    bool relay_failed,
                                    std::chrono::steady_clock::time_point last_act) {
        if (!is_udp) return;
        auto close_now = std::chrono::steady_clock::now();
        auto ttl =
            std::chrono::milliseconds(udp_session_ttl_ms_.load(std::memory_order_relaxed));
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        auto it = udp_sessions_.find(udp_key);
        if (it == udp_sessions_.end()) {
            return;
        }
        if (!dial_ok || relay_failed) {
            udp_sessions_.erase(it);
            return;
        }
        if (it->second.exit != chosen_exit ||
            it->second.pinned_landing_endpoint != pinned_ep) {
            return;
        }
        if (close_now - last_act >= ttl) {
            udp_sessions_.erase(it);
        } else if (last_act > it->second.last_used) {
            it->second.last_used = last_act;
        }
    };

    std::string tag = exit_tag(exit);
    TrafficCounters counters = stats.bind(flow.user, flow.node, tag);

    switch (exit) {
        case Exit::NativeV4:
        case Exit::NativeV6: {
            bool relay_failed = false;
            auto last_act = std::chrono::steady_clock::now();
            bool ok = dial_native(
                flow.destination, flow, exit, counters, active_dns, resolved_cache,
                connect_already_reported,
                is_udp ? std::function<void()>(
                             [&] { on_udp_dial_ok(exit, std::nullopt, std::nullopt); })
                       : std::function<void()>{},
                &relay_failed, &last_act);
            finalize_udp_session(exit, std::nullopt, ok, relay_failed, last_act);
            return ok;
        }
        case Exit::WarpV4:
        case Exit::WarpV6:
            return fail_flow();
        case Exit::Landing: {
            std::string chosen_ep;
            bool relay_failed = false;
            auto last_act = std::chrono::steady_clock::now();
            bool ok = dial_landing(
                *selection, flow, counters, stats, flow.destination, connect_already_reported,
                &chosen_ep,
                is_udp ? std::function<void(const std::string&)>(
                             [&](const std::string& ep_name) {
                                 if (!ep_name.empty()) {
                                     on_udp_dial_ok(Exit::Landing, requested, ep_name);
                                 }
                             })
                       : std::function<void(const std::string&)>{},
                &relay_failed, &last_act);
            std::optional<std::string> pinned =
                chosen_ep.empty() ? sticky_landing_ep
                                  : std::optional<std::string>(chosen_ep);
            finalize_udp_session(Exit::Landing, pinned, ok, relay_failed, last_act);
            return ok;
        }
    }
    return false;
}

size_t Outbound::prune_expired() {
    size_t pruned = 0;
    const auto now = std::chrono::steady_clock::now();
    const auto ttl =
        std::chrono::milliseconds(udp_session_ttl_ms_.load(std::memory_order_relaxed));
    {
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
            if (now - it->second.last_used >= ttl) {
                it = udp_sessions_.erase(it);
                ++pruned;
            } else {
                ++it;
            }
        }
    }

    std::vector<std::shared_ptr<DnsResolver>> resolvers;
    if (auto d = dns()) resolvers.push_back(std::move(d));
    {
        std::shared_lock lock(routes_->mutex);
        for (const auto& [_, compiled] : routes_->nodes) {
            const auto& route = compiled->source;
            if (route.dns &&
                std::find(resolvers.begin(), resolvers.end(), route.dns) == resolvers.end()) {
                resolvers.push_back(route.dns);
            }
        }
    }
    for (const auto& r : resolvers) {
        pruned += r->prune_expired();
    }
    return pruned;
}

}  // namespace kerlico
