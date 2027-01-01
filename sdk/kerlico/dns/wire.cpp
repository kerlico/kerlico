#include "kerlico/dns/wire.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <utility>

namespace kerlico::dns_wire {

bool is_already_normalized_host(std::string_view s) noexcept {
    if (s.empty() || s.back() == '.') return false;
    for (unsigned char c : s) {
        if (c >= 'A' && c <= 'Z') return false;
    }
    return true;
}

bool is_valid_rfc1035_domain(std::string_view host) noexcept {
    if (host.empty() || host.size() > kMaxHostLength) return false;
    size_t start = 0;
    while (start <= host.size()) {
        size_t dot = host.find('.', start);
        size_t end = (dot == std::string_view::npos) ? host.size() : dot;
        size_t len = end - start;
        if (len == 0 || len > 63) return false;
        for (size_t i = start; i < end; ++i) {
            unsigned char c = static_cast<unsigned char>(host[i]);
            if (c <= 0x20 || c >= 0x7F) return false;
        }
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }
    return true;
}

std::string normalize_host(const std::string& host) {
    std::string_view sv(host);
    while (!sv.empty() && sv.back() == '.') sv.remove_suffix(1);
    std::string out(sv.data(), sv.size());
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

int ip_literal_family(const std::string& text) {
    const size_t n = text.size();
    if (n < 2 || n > 45 || text.find('\0') != std::string::npos) return 0;
    const unsigned char first = static_cast<unsigned char>(text[0]);
    if (n >= 7 && n <= 15 && first >= '0' && first <= '9') {
        const unsigned char last = static_cast<unsigned char>(text[n - 1]);
        if (last >= '0' && last <= '9' && text.find('.') != std::string::npos) {
            in_addr v4{};
            if (::inet_pton(AF_INET, text.c_str(), &v4) == 1) return 4;
        }
    }
    const size_t colon_scan = std::min<size_t>(n, 5);
    bool has_early_colon = false;
    for (size_t i = 0; i < colon_scan; ++i) {
        if (text[i] == ':') {
            has_early_colon = true;
            break;
        }
    }
    if (has_early_colon && text.find('%') == std::string::npos) {
        in6_addr v6{};
        if (::inet_pton(AF_INET6, text.c_str(), &v6) == 1) return 6;
    }
    return 0;
}

namespace {

bool encode_qname(std::string_view host, std::vector<uint8_t>& out) {
    if (!host.empty() && host.back() == '.') host.remove_suffix(1);
    if (!is_valid_rfc1035_domain(host)) return false;
    size_t start = 0;
    while (start <= host.size()) {
        size_t dot = host.find('.', start);
        size_t end = (dot == std::string_view::npos) ? host.size() : dot;
        size_t len = end - start;
        out.push_back(static_cast<uint8_t>(len));
        for (size_t i = start; i < end; ++i) {
            out.push_back(
                static_cast<uint8_t>(std::tolower(static_cast<unsigned char>(host[i]))));
        }
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }
    out.push_back(0);
    return true;
}

// Decoding and skipping must accept the same names. The first compression
// pointer ends the on-wire field even when its target contains more labels,
// and every jump target must terminate strictly before the referencing pointer.
bool read_name(const uint8_t* packet, size_t length, size_t& offset, std::string* name) {
    if (offset < 12 || offset >= length) return false;
    size_t cur = offset;
    size_t scan_limit = length;
    size_t jumps = 0;
    size_t total = 0;
    while (cur < scan_limit) {
        const uint8_t b = packet[cur];
        if (b == 0) {
            if (jumps == 0) offset = cur + 1;
            return true;
        }
        if ((b & 0xC0) == 0xC0) {
            if (scan_limit - cur < 2) return false;
            const size_t ptr = ((b & 0x3F) << 8) | packet[cur + 1];
            if (ptr < 12 || ptr >= cur || jumps == 32) return false;
            if (jumps++ == 0) offset = cur + 2;
            scan_limit = cur;
            cur = ptr;
            continue;
        }
        if ((b & 0xC0) != 0 || scan_limit - cur <= b) return false;
        if (name && total) name->push_back('.');
        total += b + (total != 0);
        if (total > kMaxHostLength) return false;
        for (size_t i = 0; i < b; ++i) {
            const unsigned char ch = packet[cur + 1 + i];
            if (ch == 0 || ch == '.') return false;
            if (name) name->push_back(static_cast<char>(std::tolower(ch)));
        }
        cur += 1 + b;
    }
    return false;
}

bool skip_wire_name(const uint8_t* packet, size_t length, size_t& offset) {
    return read_name(packet, length, offset, nullptr);
}

std::optional<std::string> decode_name(const uint8_t* packet, size_t length, size_t& offset) {
    std::string name;
    if (!read_name(packet, length, offset, &name)) return std::nullopt;
    return name;
}

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) |
           uint32_t(p[3]);
}

void push_be16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void push_be32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void append_opt(std::vector<uint8_t>& packet) {
    packet.push_back(0);  // root owner
    push_be16(packet, kTypeOpt);
    push_be16(packet, 4096);
    push_be32(packet, 0);  // extended RCODE, EDNS version and flags
    push_be16(packet, 0);
}

// Additional records are optional. A malformed tail must not invalidate a
// complete first question or discard an OPT record already read.
std::optional<uint16_t> advertised_udp_size(const uint8_t* packet, size_t length, size_t at) {
    const uint16_t additional = read_be16(packet + 10);
    if (!additional) return std::nullopt;
    const uint16_t questions = read_be16(packet + 4);
    for (uint16_t i = 1; i < questions; ++i) {
        if (!skip_wire_name(packet, length, at) || at + 4 > length) return std::nullopt;
        at += 4;
    }
    std::optional<uint16_t> udp_size;
    const uint32_t before = uint32_t(read_be16(packet + 6)) + read_be16(packet + 8);
    for (uint32_t i = 0; i < before + additional; ++i) {
        if (!skip_wire_name(packet, length, at) || at + 10 > length) break;
        const uint16_t type = read_be16(packet + at);
        const uint16_t rclass = read_be16(packet + at + 2);
        at += 10 + read_be16(packet + at + 8);
        if (at > length) break;
        if (i >= before && type == kTypeOpt) udp_size = rclass;
    }
    return udp_size;
}

}  // namespace

std::optional<std::vector<uint8_t>> build_query(uint16_t id, const std::string& qname,
                                                uint16_t qtype, bool edns) {
    std::vector<uint8_t> pkt;
    pkt.reserve(32 + qname.size());
    push_be16(pkt, id);
    push_be16(pkt, 0x0100);  // RD = 1
    push_be16(pkt, 1);       // QDCOUNT = 1
    push_be16(pkt, 0);       // ANCOUNT
    push_be16(pkt, 0);       // NSCOUNT
    push_be16(pkt, edns ? 1 : 0);
    if (!encode_qname(qname, pkt)) return std::nullopt;
    push_be16(pkt, qtype);
    push_be16(pkt, kClassIn);
    if (edns) append_opt(pkt);
    return pkt;
}

std::optional<DnsParsedAnswer> parse_response(const uint8_t* packet, size_t length,
                                              uint16_t expected_id,
                                              const std::string& expected_qname,
                                              uint16_t expected_qtype) {
    if (packet == nullptr || length < 12) return std::nullopt;
    uint16_t id = read_be16(packet);
    uint16_t flags = read_be16(packet + 2);
    if (id != expected_id) return std::nullopt;
    if ((flags & 0x8000) == 0) return std::nullopt;  // must be a response

    bool tc = (flags & 0x0200) != 0;
    uint8_t rcode = static_cast<uint8_t>(flags & 0x0F);
    uint16_t qdcount = read_be16(packet + 4);
    uint16_t ancount = read_be16(packet + 6);
    uint16_t nscount = read_be16(packet + 8);
    uint16_t arcount = read_be16(packet + 10);
    if (qdcount == 0) return std::nullopt;

    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(expected_qname);
    if (!already_norm) norm_buf = normalize_host(expected_qname);
    const std::string& want_name = already_norm ? expected_qname : norm_buf;
    if (want_name.empty() || want_name.size() > kMaxHostLength) return std::nullopt;

    size_t offset = 12;
    for (uint16_t i = 0; i < qdcount; ++i) {
        if (i == 0) {
            auto qname = decode_name(packet, length, offset);
            if (!qname.has_value() || offset + 4 > length) return std::nullopt;
            uint16_t qtype = read_be16(packet + offset);
            uint16_t qclass = read_be16(packet + offset + 2);
            offset += 4;
            if (*qname != want_name || qtype != expected_qtype || qclass != kClassIn) {
                return std::nullopt;
            }
        } else {
            if (!skip_wire_name(packet, length, offset) || offset + 4 > length) return std::nullopt;
            offset += 4;
        }
    }

    DnsParsedAnswer out;
    out.truncated = tc;
    out.rcode = rcode;
    if (tc) {
        return out;
    }

    struct RawRecord {
        std::string owner;
        uint16_t rtype{};
        uint16_t rclass{};
        uint32_t ttl{};
        size_t rdata_offset{};
        uint16_t rdlength{};
    };
    std::vector<RawRecord> answers;
    answers.reserve(std::min<size_t>(ancount, 256));

    bool seen_opt = false;
    const uint32_t auth_end = uint32_t(ancount) + uint32_t(nscount);
    const uint32_t total_rr = auth_end + uint32_t(arcount);
    for (uint32_t i = 0; i < total_rr; ++i) {
        if (i < ancount) {
            auto owner = decode_name(packet, length, offset);
            if (!owner.has_value() || offset + 10 > length) return std::nullopt;
            uint16_t rtype = read_be16(packet + offset);
            uint16_t rclass = read_be16(packet + offset + 2);
            uint32_t ttl = read_be32(packet + offset + 4);
            uint16_t rdlen = read_be16(packet + offset + 8);
            offset += 10;
            if (rtype == kTypeOpt || offset + rdlen > length) return std::nullopt;
            answers.push_back(RawRecord{std::move(*owner), rtype, rclass, ttl, offset, rdlen});
            offset += rdlen;
        } else {
            const size_t owner_pos = offset;
            if (!skip_wire_name(packet, length, offset) || offset + 10 > length) return std::nullopt;
            uint16_t rtype = read_be16(packet + offset);
            uint32_t ttl = read_be32(packet + offset + 4);
            uint16_t rdlen = read_be16(packet + offset + 8);
            offset += 10;
            if (offset + rdlen > length) return std::nullopt;
            if (rtype == kTypeOpt) {
                if (i < auth_end || seen_opt || packet[owner_pos] != 0) {
                    return std::nullopt;
                }
                seen_opt = true;
                // RFC 6891 §6.1.3: upper 8 bits of OPT TTL form bits 4..11 of
                // the 12-bit Extended RCODE (e.g. BADVERS = 16).
                const uint16_t ext_rcode = static_cast<uint16_t>((ttl >> 24) & 0xFF);
                const uint16_t full_rcode = static_cast<uint16_t>((ext_rcode << 4) | rcode);
                out.rcode = static_cast<uint8_t>(std::min<uint16_t>(full_rcode, 255));
            }
            offset += rdlen;
        }
    }

    if (out.rcode != 0) {
        return out;
    }

    std::string target = want_name;
    uint32_t min_ttl = 300;
    bool have_ttl = false;
    std::vector<std::string> seen_cnames;
    seen_cnames.push_back(target);
    for (int depth = 0; depth < 8; ++depth) {
        bool followed = false;
        for (const auto& rr : answers) {
            if (rr.rtype == kTypeCname && rr.rclass == kClassIn && rr.owner == target) {
                size_t rdata_pos = rr.rdata_offset;
                auto cname = decode_name(packet, rr.rdata_offset + rr.rdlength, rdata_pos);
                if (!cname.has_value() || cname->empty() ||
                    rdata_pos != rr.rdata_offset + rr.rdlength) {
                    return std::nullopt;
                }
                // Reject CNAME self-loops and multi-hop cycles so they fail over
                // instead of being cached as valid NODATA.
                if (std::find(seen_cnames.begin(), seen_cnames.end(), *cname) !=
                    seen_cnames.end()) {
                    return std::nullopt;
                }
                seen_cnames.push_back(*cname);
                target = std::move(*cname);
                min_ttl = have_ttl ? std::min(min_ttl, rr.ttl) : rr.ttl;
                have_ttl = true;
                followed = true;
                break;
            }
        }
        if (!followed) break;
        if (depth == 7) {
            for (const auto& rr : answers) {
                if (rr.rtype == kTypeCname && rr.rclass == kClassIn && rr.owner == target) {
                    return std::nullopt;
                }
            }
        }
    }

    for (const auto& rr : answers) {
        if (rr.rclass != kClassIn || rr.rtype != expected_qtype || rr.owner != target) continue;
        char buf[INET6_ADDRSTRLEN]{};
        if (expected_qtype == kTypeA) {
            if (rr.rdlength != 4) return std::nullopt;
            if (::inet_ntop(AF_INET, packet + rr.rdata_offset, buf, sizeof(buf)) == nullptr) {
                return std::nullopt;
            }
        } else if (expected_qtype == kTypeAAAA) {
            if (rr.rdlength != 16) return std::nullopt;
            if (::inet_ntop(AF_INET6, packet + rr.rdata_offset, buf, sizeof(buf)) == nullptr) {
                return std::nullopt;
            }
        } else {
            continue;
        }
        out.addresses.emplace_back(buf);
        min_ttl = have_ttl ? std::min(min_ttl, rr.ttl) : rr.ttl;
        have_ttl = true;
    }
    if (have_ttl) {
        if (min_ttl < 5) min_ttl = 5;
        if (min_ttl > 300) min_ttl = 300;
        out.min_ttl = min_ttl;
    }
    return out;
}

std::optional<Question> parse_question(const uint8_t* query, size_t length) {
    if (!query || length < 12) return std::nullopt;
    const uint16_t flags = read_be16(query + 2);
    if ((flags & 0x8000) || read_be16(query + 4) == 0) return std::nullopt;

    size_t offset = 12;
    auto name = decode_name(query, length, offset);
    if (!name || offset + 4 > length) return std::nullopt;
    return Question{read_be16(query), flags, read_be16(query + offset),
                    read_be16(query + offset + 2), std::move(*name),
                    {query + 12, offset + 4 - 12}, advertised_udp_size(query, length, offset + 4)};
}

std::vector<uint8_t> encode_answer(const Question& question,
                                   const DnsResolver::ListenerAnswer& answer,
                                   Transport transport) {
    constexpr size_t opt_size = 11;
    const size_t limit = transport == Transport::Udp
        ? std::clamp<size_t>(question.udp_size.value_or(512), 512, 4096)
        : 65535;
    const size_t question_end = 12 + question.wire.size();
    const bool has_opt = question.udp_size.has_value();
    const size_t address_size = question.type == kTypeA ? 4 : 16;
    const size_t size = question_end + answer.addresses.size() * (12 + address_size) +
                        (has_opt ? opt_size : 0);
    // Truncated replies contain the first question and, if it fits, the OPT.
    const bool truncated = size > limit;
    const bool echo_opt = has_opt && question_end + opt_size <= limit;
    const uint16_t flags = 0x8080 | (question.flags & 0x7900) | (answer.rcode & 0x0F) |
                           (truncated ? 0x0200 : 0);

    std::vector<uint8_t> packet;
    packet.reserve(std::min(size, limit));
    push_be16(packet, question.id);
    push_be16(packet, flags);
    push_be16(packet, 1);
    push_be16(packet, truncated ? 0 : static_cast<uint16_t>(answer.addresses.size()));
    push_be16(packet, 0);
    push_be16(packet, echo_opt ? 1 : 0);
    packet.insert(packet.end(), question.wire.begin(), question.wire.end());

    if (!truncated) {
        for (const auto& ip : answer.addresses) {
            push_be16(packet, 0xC00C);  // compressed owner points at the first question
            push_be16(packet, question.type);
            push_be16(packet, kClassIn);
            push_be32(packet, answer.ttl);
            push_be16(packet, static_cast<uint16_t>(address_size));
            const size_t off = packet.size();
            packet.resize(off + address_size);
            ::inet_pton(address_size == 4 ? AF_INET : AF_INET6, ip.c_str(), packet.data() + off);
        }
    }
    if (echo_opt) append_opt(packet);
    return packet;
}

}  // namespace kerlico::dns_wire
