#include "kerlico/bgp/wire_internal.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <set>

namespace kerlico::bgp {

namespace {

constexpr uint8_t kAttrFlagOptional = 0x80;
constexpr uint8_t kAttrFlagTransitive = 0x40;
constexpr uint8_t kAttrFlagExtendedLen = 0x10;

constexpr uint8_t kAttrOrigin = 1;
constexpr uint8_t kAttrAsPath = 2;
constexpr uint8_t kAttrNextHop = 3;
constexpr uint8_t kAttrMed = 4;
constexpr uint8_t kAttrLocalPref = 5;
constexpr uint8_t kAttrAtomicAggregate = 6;
constexpr uint8_t kAttrAggregator = 7;
constexpr uint8_t kAttrCommunities = 8;
constexpr uint8_t kAttrOriginatorId = 9;
constexpr uint8_t kAttrClusterList = 10;
constexpr uint8_t kAttrMpReachNlri = 14;
constexpr uint8_t kAttrMpUnreachNlri = 15;
constexpr uint8_t kAttrAs4Path = 17;
constexpr uint8_t kAttrAs4Aggregator = 18;
constexpr uint8_t kAttrAigp = 26;
constexpr uint8_t kAttrLargeCommunities = 32;
constexpr uint8_t kAttrOtc = 35;

constexpr uint8_t kCapMpBgp = 1;
constexpr uint8_t kCapExtendedNextHop = 5;
constexpr uint8_t kCapExtendedMessage = 6;
constexpr uint8_t kCapBgpRole = 9;
constexpr uint8_t kCapFourOctetAsn = 65;
constexpr uint8_t kCapAddPath = 69;
constexpr uint8_t kCapLinkLocalNextHop = 71;

uint16_t read_u16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t read_u32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t read_u64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(read_u32(p)) << 32) | static_cast<uint64_t>(read_u32(p + 4));
}

void push_u16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void push_u32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void push_u64(std::vector<uint8_t>& buf, uint64_t v) {
    push_u32(buf, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
    push_u32(buf, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

void append_bgp_header(std::vector<uint8_t>& out, BgpMessageType type, size_t body_len) {
    out.insert(out.end(), 16, 0xFFu);
    push_u16(out, static_cast<uint16_t>(kBgpHeaderSize + body_len));
    out.push_back(static_cast<uint8_t>(type));
}

void append_attr(std::vector<uint8_t>& attrs,
                 uint8_t flags,
                 uint8_t code,
                 std::span<const uint8_t> val) {
    if (val.size() > 255) {
        attrs.push_back(static_cast<uint8_t>(flags | kAttrFlagExtendedLen));
        attrs.push_back(code);
        push_u16(attrs, static_cast<uint16_t>(val.size()));
    } else {
        attrs.push_back(static_cast<uint8_t>(flags & ~kAttrFlagExtendedLen));
        attrs.push_back(code);
        attrs.push_back(static_cast<uint8_t>(val.size()));
    }
    attrs.insert(attrs.end(), val.begin(), val.end());
}

void encode_nlri_prefix(std::vector<uint8_t>& out, const ip_stack::IpCidr& raw) {
    const ip_stack::IpCidr cidr = canonicalize_cidr(raw);
    const int max_bits = cidr.network.is_v4() ? 32 : 128;
    const uint8_t plen = static_cast<uint8_t>(std::clamp(cidr.prefix, 0, max_bits));
    const size_t octets = (static_cast<size_t>(plen) + 7u) / 8u;
    out.push_back(plen);
    if (octets > 0) {
        out.insert(out.end(), cidr.network.bytes.begin(),
                   cidr.network.bytes.begin() + static_cast<std::ptrdiff_t>(octets));
    }
}

void encode_nlri_entry(std::vector<uint8_t>& out,
                       const ip_stack::IpCidr& raw,
                       bool with_path_id,
                       uint32_t path_id) {
    if (with_path_id) {
        push_u32(out, path_id);
    }
    encode_nlri_prefix(out, raw);
}

bool decode_nlri_entries(const uint8_t* data,
                         size_t len,
                         uint8_t family,
                         bool with_path_id,
                         std::vector<ip_stack::IpCidr>& out_prefixes,
                         std::vector<BgpNlriEntry>& out_paths) {
    const uint8_t max_bits = (family == 4) ? 32 : 128;
    size_t pos = 0;
    while (pos < len) {
        uint32_t path_id = 0;
        if (with_path_id) {
            if (pos + 4 > len) return false;
            path_id = read_u32(data + pos);
            pos += 4;
        }
        if (pos >= len) return false;
        const uint8_t bit_len = data[pos++];
        if (bit_len > max_bits) return false;
        const size_t octets = (static_cast<size_t>(bit_len) + 7u) / 8u;
        if (pos + octets > len) return false;

        ip_stack::IpCidr cidr;
        cidr.network.family = family;
        cidr.network.bytes.fill(0);
        if (octets > 0) {
            std::memcpy(cidr.network.bytes.data(), data + pos, octets);
        }
        cidr.prefix = bit_len;
        const ip_stack::IpCidr canon = canonicalize_cidr(cidr);
        out_prefixes.push_back(canon);
        out_paths.push_back(BgpNlriEntry{path_id, canon});
        pos += octets;
    }
    return true;
}

bool parse_as_path_bytes(const uint8_t* data,
                         size_t len,
                         bool four_byte_asn,
                         std::vector<BgpAsPathSegment>& out) {
    out.clear();
    const size_t asn_width = four_byte_asn ? 4 : 2;
    size_t pos = 0;
    while (pos < len) {
        if (pos + 2 > len) return false;
        const uint8_t seg_type = data[pos];
        const uint8_t seg_count = data[pos + 1];
        pos += 2;
        // Reject RFC 5065 Confederation AS_PATH segment types (3, 4) when not configured for
        // confederations; only RFC 4271 AS_SET (1) and AS_SEQUENCE (2) are valid here.
        if ((seg_type != 1 && seg_type != 2) || seg_count == 0) {
            return false;
        }
        const size_t bytes_needed = static_cast<size_t>(seg_count) * asn_width;
        if (pos + bytes_needed > len) return false;
        BgpAsPathSegment seg;
        seg.segment_type = seg_type;
        seg.asns.reserve(seg_count);
        for (uint8_t i = 0; i < seg_count; ++i) {
            const uint32_t asn =
                four_byte_asn ? read_u32(data + pos) : static_cast<uint32_t>(read_u16(data + pos));
            seg.asns.push_back(asn);
            pos += asn_width;
        }
        out.push_back(std::move(seg));
    }
    return true;
}

std::vector<uint8_t> serialize_as_path(const std::vector<BgpAsPathSegment>& segs,
                                       bool four_byte_asn,
                                       bool* had_unmappable_4byte = nullptr) {
    if (had_unmappable_4byte) *had_unmappable_4byte = false;
    std::vector<uint8_t> out;
    for (const auto& s : segs) {
        size_t idx = 0;
        while (idx < s.asns.size()) {
            const size_t chunk = std::min<size_t>(255, s.asns.size() - idx);
            out.push_back(s.segment_type);
            out.push_back(static_cast<uint8_t>(chunk));
            for (size_t k = 0; k < chunk; ++k) {
                const uint32_t asn = s.asns[idx + k];
                if (four_byte_asn) {
                    push_u32(out, asn);
                } else {
                    if (asn > 65535u) {
                        if (had_unmappable_4byte) *had_unmappable_4byte = true;
                        push_u16(out, kBgpAsTrans);
                    } else {
                        push_u16(out, static_cast<uint16_t>(asn));
                    }
                }
            }
            idx += chunk;
        }
    }
    return out;
}

}  // namespace

std::vector<uint8_t> encode_max_prefix_cease_data(uint16_t afi, uint32_t limit) {
    std::vector<uint8_t> data;
    data.reserve(7);
    push_u16(data, afi);
    data.push_back(kSafiUnicast);
    push_u32(data, limit);
    return data;
}

std::optional<BgpFrameHeader> peek_bgp_frame_header(std::span<const uint8_t> buf,
                                                    bool extended_message_enabled,
                                                    BgpErrorCode& err_code,
                                                    uint8_t& err_subcode,
                                                    std::vector<uint8_t>& err_data) {
    err_data.clear();
    if (buf.size() < kBgpHeaderSize) {
        err_code = BgpErrorCode::MessageHeaderError;
        err_subcode = 2;  // Bad Message Length
        return std::nullopt;
    }

    for (size_t i = 0; i < 16; ++i) {
        if (buf[i] != 0xFFu) {
            err_code = BgpErrorCode::MessageHeaderError;
            err_subcode = 1;  // Connection Not Synchronized
            return std::nullopt;
        }
    }

    const uint16_t msg_len = read_u16(buf.data() + 16);
    const uint8_t raw_type = buf[18];

    if (raw_type < 1 || raw_type > 4) {
        err_code = BgpErrorCode::MessageHeaderError;
        err_subcode = 3;  // Bad Message Type
        err_data = {raw_type};
        return std::nullopt;
    }

    const auto type = static_cast<BgpMessageType>(raw_type);
    const uint16_t max_len =
        (type == BgpMessageType::Open || !extended_message_enabled)
            ? kBgpStandardMaxMessage
            : kBgpExtendedMaxMessage;

    bool len_ok = (msg_len >= kBgpHeaderSize && msg_len <= max_len);
    if (type == BgpMessageType::Open && msg_len < 29) len_ok = false;
    if (type == BgpMessageType::Update && msg_len < 23) len_ok = false;
    if (type == BgpMessageType::Notification && msg_len < 21) len_ok = false;
    if (type == BgpMessageType::Keepalive && msg_len != 19) len_ok = false;

    if (!len_ok) {
        err_code = BgpErrorCode::MessageHeaderError;
        err_subcode = 2;  // Bad Message Length
        push_u16(err_data, msg_len);
        return std::nullopt;
    }

    return BgpFrameHeader{msg_len, type};
}

std::vector<uint8_t> encode_bgp_open(const BgpOpenMessage& open) {
    std::vector<uint8_t> caps;
    auto add_cap = [&](uint8_t code, std::span<const uint8_t> val) {
        caps.push_back(code);
        caps.push_back(static_cast<uint8_t>(val.size()));
        caps.insert(caps.end(), val.begin(), val.end());
    };

    if (open.capabilities.mp_ipv4_unicast) {
        const uint8_t v[4] = {0x00, 0x01, 0x00, 0x01};
        add_cap(kCapMpBgp, v);
    }
    if (open.capabilities.mp_ipv6_unicast) {
        const uint8_t v[4] = {0x00, 0x02, 0x00, 0x01};
        add_cap(kCapMpBgp, v);
    }
    if (open.capabilities.ext_nexthop_ipv4_via_ipv6) {
        // RFC 8950 §3: 2-octet NLRI AFI=1, 2-octet NLRI SAFI=1, 2-octet NH AFI=2 (6 octets).
        const uint8_t v[6] = {0x00, 0x01, 0x00, 0x01, 0x00, 0x02};
        add_cap(kCapExtendedNextHop, v);
    }
    if (open.capabilities.extended_message) {
        add_cap(kCapExtendedMessage, {});
    }
    if (open.capabilities.bgp_role.has_value()) {
        const uint8_t v[1] = {static_cast<uint8_t>(*open.capabilities.bgp_role)};
        add_cap(kCapBgpRole, v);
    } else if (open.capabilities.bgp_role_raw.has_value()) {
        const uint8_t v[1] = {*open.capabilities.bgp_role_raw};
        add_cap(kCapBgpRole, v);
    }
    if (open.capabilities.four_octet_asn.has_value()) {
        std::vector<uint8_t> v;
        push_u32(v, *open.capabilities.four_octet_asn);
        add_cap(kCapFourOctetAsn, v);
    }
    if (open.capabilities.add_path_ipv4 != BgpAddPathMode::None ||
        open.capabilities.add_path_ipv6 != BgpAddPathMode::None) {
        // RFC 7911 §4: advertise multiple <AFI, SAFI, Send/Receive> tuples in one Cap 69 instance.
        std::vector<uint8_t> ap;
        if (open.capabilities.add_path_ipv4 != BgpAddPathMode::None) {
            push_u16(ap, kAfiIpv4);
            ap.push_back(kSafiUnicast);
            ap.push_back(static_cast<uint8_t>(open.capabilities.add_path_ipv4));
        }
        if (open.capabilities.add_path_ipv6 != BgpAddPathMode::None) {
            push_u16(ap, kAfiIpv6);
            ap.push_back(kSafiUnicast);
            ap.push_back(static_cast<uint8_t>(open.capabilities.add_path_ipv6));
        }
        add_cap(kCapAddPath, ap);
    }
    if (open.capabilities.link_local_nexthop) {
        add_cap(kCapLinkLocalNextHop, {});
    }

    std::vector<uint8_t> opt_params;
    if (!caps.empty()) {
        opt_params.push_back(2);  // Capability Optional Parameter (RFC 5492)
        opt_params.push_back(static_cast<uint8_t>(caps.size()));
        opt_params.insert(opt_params.end(), caps.begin(), caps.end());
    }

    const uint32_t eff_asn = open.effective_asn();
    const uint16_t hdr_as =
        (open.my_as_2byte != 0)
            ? open.my_as_2byte
            : (eff_asn > 65535u ? kBgpAsTrans : static_cast<uint16_t>(eff_asn));

    std::vector<uint8_t> body;
    body.reserve(10 + opt_params.size());
    body.push_back(open.version);
    push_u16(body, hdr_as);
    push_u16(body, open.hold_time_sec);
    body.insert(body.end(), open.bgp_identifier.bytes.begin(),
                open.bgp_identifier.bytes.begin() + 4);
    body.push_back(static_cast<uint8_t>(opt_params.size()));
    body.insert(body.end(), opt_params.begin(), opt_params.end());

    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + body.size());
    append_bgp_header(out, BgpMessageType::Open, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::optional<BgpOpenMessage> decode_bgp_open(std::span<const uint8_t> frame,
                                              BgpErrorCode& err_code,
                                              uint8_t& err_subcode,
                                              std::vector<uint8_t>& err_data,
                                              std::string* diag) {
    err_data.clear();
    auto hdr = peek_bgp_frame_header(frame, /*extended_message_enabled=*/false,
                                     err_code, err_subcode, err_data);
    if (!hdr.has_value()) {
        if (diag) *diag = "invalid BGP header on OPEN";
        return std::nullopt;
    }
    if (hdr->type != BgpMessageType::Open || frame.size() != hdr->length) {
        err_code = BgpErrorCode::MessageHeaderError;
        err_subcode = 2;
        if (diag) *diag = "unexpected message type or truncated OPEN";
        return std::nullopt;
    }

    const uint8_t* body = frame.data() + kBgpHeaderSize;
    const size_t body_len = frame.size() - kBgpHeaderSize;

    BgpOpenMessage out;
    out.capabilities.mp_ipv4_unicast = false;
    out.capabilities.mp_ipv6_unicast = false;
    out.capabilities.ext_nexthop_ipv4_via_ipv6 = false;
    out.capabilities.extended_message = false;
    out.capabilities.bgp_role = std::nullopt;
    out.capabilities.bgp_role_raw = std::nullopt;
    out.capabilities.four_octet_asn = std::nullopt;
    out.capabilities.add_path_ipv4 = BgpAddPathMode::None;
    out.capabilities.add_path_ipv6 = BgpAddPathMode::None;
    out.capabilities.link_local_nexthop = false;

    out.version = body[0];
    if (out.version != kBgpVersion) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 1;  // Unsupported Version Number
        push_u16(err_data, kBgpVersion);
        if (diag) *diag = "unsupported BGP version";
        return std::nullopt;
    }

    out.my_as_2byte = read_u16(body + 1);
    out.hold_time_sec = read_u16(body + 3);
    if (out.hold_time_sec == 1 || out.hold_time_sec == 2) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 6;  // Unacceptable Hold Time
        if (diag) *diag = "unacceptable BGP HoldTime (1 or 2)";
        return std::nullopt;
    }

    out.bgp_identifier.family = 4;
    out.bgp_identifier.bytes.fill(0);
    std::memcpy(out.bgp_identifier.bytes.data(), body + 5, 4);
    if (out.bgp_identifier.to_v4_host_u32() == 0 ||
        is_multicast_or_broadcast_addr(out.bgp_identifier)) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 3;  // Bad BGP Identifier
        if (diag) *diag = "invalid BGP Identifier in OPEN";
        return std::nullopt;
    }

    const size_t opt_len = body[9];
    if (10 + opt_len != body_len) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 0;  // Unspecific OPEN error (malformed Optional Parameters)
        if (diag) *diag = "OPEN Optional Parameters length mismatch";
        return std::nullopt;
    }

    size_t pos = 10;
    while (pos < body_len) {
        if (pos + 2 > body_len) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 0;
            return std::nullopt;
        }
        const uint8_t param_type = body[pos];
        const uint8_t param_len = body[pos + 1];
        pos += 2;
        if (pos + param_len > body_len) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 0;
            return std::nullopt;
        }
        if (param_type != 2) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 4;  // Unsupported Optional Parameter
            return std::nullopt;
        }
        size_t cpos = 0;
        const uint8_t* cbuf = body + pos;
        while (cpos < param_len) {
            if (cpos + 2 > param_len) {
                err_code = BgpErrorCode::OpenMessageError;
                err_subcode = 0;
                return std::nullopt;
            }
            const uint8_t cap_code = cbuf[cpos];
            const uint8_t cap_len = cbuf[cpos + 1];
            cpos += 2;
            if (cpos + cap_len > param_len) {
                err_code = BgpErrorCode::OpenMessageError;
                err_subcode = 0;
                return std::nullopt;
            }
            const uint8_t* cval = cbuf + cpos;
            if (cap_code == kCapMpBgp) {
                if (cap_len != 4) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                const uint16_t afi = read_u16(cval);
                const uint8_t safi = cval[3];
                if (afi == kAfiIpv4 && safi == kSafiUnicast) {
                    out.capabilities.mp_ipv4_unicast = true;
                } else if (afi == kAfiIpv6 && safi == kSafiUnicast) {
                    out.capabilities.mp_ipv6_unicast = true;
                }
            } else if (cap_code == kCapExtendedNextHop) {
                if (cap_len % 6 != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                for (size_t off = 0; off < cap_len; off += 6) {
                    const uint16_t nlri_afi = read_u16(cval + off);
                    const uint16_t nlri_safi = read_u16(cval + off + 2);
                    const uint16_t nh_afi = read_u16(cval + off + 4);
                    if (nlri_afi == kAfiIpv4 &&
                        (nlri_safi == kSafiUnicast || (nlri_safi & 0xFFu) == kSafiUnicast) &&
                        nh_afi == kAfiIpv6) {
                        out.capabilities.ext_nexthop_ipv4_via_ipv6 = true;
                    }
                }
            } else if (cap_code == kCapExtendedMessage) {
                if (cap_len != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                out.capabilities.extended_message = true;
            } else if (cap_code == kCapBgpRole) {
                if (cap_len != 1) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    if (diag) *diag = "OPEN BGP Role capability must have length 1";
                    return std::nullopt;
                }
                const uint8_t raw_role = cval[0];
                if (out.capabilities.bgp_role_raw.has_value() &&
                    *out.capabilities.bgp_role_raw != raw_role) {
                    // RFC 9234 §4.2: multiple BGP Role capabilities with differing values
                    // MUST be rejected with Role Mismatch Notification (code 2, subcode 11).
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = kBgpOpenSubcodeRoleMismatch;
                    if (diag) *diag = "OPEN carries conflicting BGP Role capabilities";
                    return std::nullopt;
                }
                out.capabilities.bgp_role_raw = raw_role;
                out.capabilities.bgp_role = bgp_role_from_wire(raw_role);
            } else if (cap_code == kCapFourOctetAsn) {
                if (cap_len != 4) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                const uint32_t as4 = read_u32(cval);
                if (out.capabilities.four_octet_asn.has_value() &&
                    *out.capabilities.four_octet_asn != as4) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 2;  // Bad Peer AS
                    if (diag) *diag = "OPEN carries conflicting 4-octet AS capabilities";
                    return std::nullopt;
                }
                out.capabilities.four_octet_asn = as4;
            } else if (cap_code == kCapAddPath) {
                // RFC 7911 §4: multiples of 4-octet <AFI(2), SAFI(1), Send/Receive(1)> tuples.
                if ((cap_len % 4) != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    if (diag) *diag = "OPEN ADD-PATH capability length must be a multiple of 4";
                    return std::nullopt;
                }
                for (size_t off = 0; off < cap_len; off += 4) {
                    const uint16_t afi = read_u16(cval + off);
                    const uint8_t safi = cval[off + 2];
                    const auto mode = bgp_add_path_mode_from_wire(cval[off + 3]);
                    // RFC 7911 §4: unknown Send/Receive values outside 1..3 SHOULD be ignored.
                    if (!mode.has_value() || safi != kSafiUnicast) continue;
                    if (afi == kAfiIpv4) {
                        out.capabilities.add_path_ipv4 = *mode;
                    } else if (afi == kAfiIpv6) {
                        out.capabilities.add_path_ipv6 = *mode;
                    }
                }
            } else if (cap_code == kCapLinkLocalNextHop) {
                if (cap_len != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                out.capabilities.link_local_nexthop = true;
            }
            cpos += cap_len;
        }
        pos += param_len;
    }

    if (out.effective_asn() == 0) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 2;  // Bad Peer AS
        if (diag) *diag = "OPEN carries zero Peer AS";
        return std::nullopt;
    }
    if (out.capabilities.four_octet_asn.has_value()) {
        const uint32_t as4 = *out.capabilities.four_octet_asn;
        if (as4 <= 65535u && out.my_as_2byte != as4) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 2;
            if (diag) *diag = "OPEN 2-byte AS disagrees with Capability 65 4-octet AS";
            return std::nullopt;
        }
        if (as4 > 65535u && out.my_as_2byte != kBgpAsTrans) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 2;
            if (diag) *diag = "OPEN 4-octet AS > 65535 requires AS_TRANS (23456) in 2-byte field";
            return std::nullopt;
        }
    }
    return out;
}

std::vector<uint8_t> encode_bgp_keepalive() {
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize);
    append_bgp_header(out, BgpMessageType::Keepalive, 0);
    return out;
}

std::vector<uint8_t> encode_bgp_notification(BgpErrorCode code,
                                             uint8_t subcode,
                                             std::span<const uint8_t> data) {
    const size_t max_data = kBgpExtendedMaxMessage - kBgpHeaderSize - 2;
    if (data.size() > max_data) {
        data = data.first(max_data);
    }
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + 2 + data.size());
    append_bgp_header(out, BgpMessageType::Notification, 2 + data.size());
    out.push_back(static_cast<uint8_t>(code));
    out.push_back(subcode);
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

std::vector<uint8_t> encode_bgp_update(const std::vector<ip_stack::IpCidr>& classic_withdrawn_v4,
                                       const std::vector<ip_stack::IpCidr>& mp_unreach,
                                       uint16_t mp_unreach_afi,
                                       const BgpUpdateAttributes& attrs,
                                       const std::vector<ip_stack::IpCidr>& classic_nlri_v4,
                                       const BgpSessionEncodeParams& params) {
    std::vector<uint8_t> withdrawn_bytes;
    for (const auto& p : classic_withdrawn_v4) {
        if (p.network.is_v4()) {
            encode_nlri_entry(withdrawn_bytes, p, params.add_path_ipv4, attrs.nlri_path_id);
        }
    }

    const bool has_mp_reach = !attrs.mp_reach_paths.empty() || !attrs.mp_reach_nlri.empty();
    const bool has_reachable = !classic_nlri_v4.empty() || has_mp_reach;

    std::vector<uint8_t> attr_bytes;
    if (has_reachable) {
        // ORIGIN (Well-known Mandatory, flags = 0x40)
        const uint8_t origin_val[1] = {attrs.origin};
        append_attr(attr_bytes, kAttrFlagTransitive, kAttrOrigin, origin_val);

        // AS_PATH (+ RFC 6793 AS4_PATH when speaking to a 2-octet peer with >65535 ASNs)
        bool needed_as4 = false;
        const auto as_bytes = serialize_as_path(attrs.as_path, params.four_byte_asn, &needed_as4);
        append_attr(attr_bytes, kAttrFlagTransitive, kAttrAsPath, as_bytes);

        // NEXT_HOP (for classic IPv4 NLRI)
        if (!classic_nlri_v4.empty() && attrs.next_hop_v4.has_value() &&
            attrs.next_hop_v4->is_v4()) {
            append_attr(attr_bytes, kAttrFlagTransitive, kAttrNextHop,
                        std::span<const uint8_t>(attrs.next_hop_v4->bytes.data(), 4));
        }

        // MED (Optional Non-transitive = 0x80)
        if (attrs.med.has_value()) {
            std::vector<uint8_t> v;
            push_u32(v, *attrs.med);
            append_attr(attr_bytes, kAttrFlagOptional, kAttrMed, v);
        }

        // LOCAL_PREF (Well-known on iBGP only, flags = 0x40)
        if (!params.is_ebgp) {
            std::vector<uint8_t> v;
            push_u32(v, attrs.local_pref.value_or(100));
            append_attr(attr_bytes, kAttrFlagTransitive, kAttrLocalPref, v);
        }

        // ATOMIC_AGGREGATE
        if (attrs.atomic_aggregate) {
            append_attr(attr_bytes, kAttrFlagTransitive, kAttrAtomicAggregate, {});
        }

        // AGGREGATOR (+ AS4_AGGREGATOR if 2-byte session & ASN > 65535)
        if (attrs.aggregator.has_value() && attrs.aggregator->second.is_v4()) {
            const uint32_t agg_asn = attrs.aggregator->first;
            const auto& agg_ip = attrs.aggregator->second;
            std::vector<uint8_t> v;
            if (params.four_byte_asn) {
                push_u32(v, agg_asn);
            } else {
                push_u16(v, agg_asn > 65535u ? kBgpAsTrans : static_cast<uint16_t>(agg_asn));
            }
            v.insert(v.end(), agg_ip.bytes.begin(), agg_ip.bytes.begin() + 4);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive, kAttrAggregator, v);

            if (!params.four_byte_asn && agg_asn > 65535u) {
                std::vector<uint8_t> v4;
                push_u32(v4, agg_asn);
                v4.insert(v4.end(), agg_ip.bytes.begin(), agg_ip.bytes.begin() + 4);
                append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive,
                            kAttrAs4Aggregator, v4);
            }
        }

        // COMMUNITIES
        if (!attrs.communities.empty()) {
            std::vector<uint8_t> v;
            v.reserve(attrs.communities.size() * 4);
            for (uint32_t c : attrs.communities) push_u32(v, c);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive, kAttrCommunities, v);
        }

        // 9 & 10. ORIGINATOR_ID & CLUSTER_LIST (RFC 4456, iBGP only, Optional Non-transitive)
        if (!params.is_ebgp) {
            if (attrs.originator_id.has_value() && attrs.originator_id->is_v4()) {
                append_attr(attr_bytes, kAttrFlagOptional, kAttrOriginatorId,
                            std::span<const uint8_t>(attrs.originator_id->bytes.data(), 4));
            }
            if (!attrs.cluster_list.empty()) {
                std::vector<uint8_t> v;
                for (const auto& cid : attrs.cluster_list) {
                    if (cid.is_v4()) {
                        v.insert(v.end(), cid.bytes.begin(), cid.bytes.begin() + 4);
                    }
                }
                if (!v.empty()) {
                    append_attr(attr_bytes, kAttrFlagOptional, kAttrClusterList, v);
                }
            }
        }

        // 14. MP_REACH_NLRI (Optional Non-transitive = 0x80)
        if (has_mp_reach && attrs.mp_next_hop.has_value() && attrs.mp_next_hop->valid()) {
            std::vector<uint8_t> mp;
            const ip_stack::IpCidr& first_pfx =
                !attrs.mp_reach_paths.empty() ? attrs.mp_reach_paths.front().prefix
                                              : attrs.mp_reach_nlri.front();
            const uint16_t afi =
                (attrs.mp_reach_afi != 0)
                    ? attrs.mp_reach_afi
                    : (first_pfx.network.is_v4() ? kAfiIpv4 : kAfiIpv6);
            const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
            push_u16(mp, afi);
            mp.push_back(kSafiUnicast);
            if (attrs.mp_next_hop->is_v4()) {
                mp.push_back(4);
                mp.insert(mp.end(), attrs.mp_next_hop->bytes.begin(),
                          attrs.mp_next_hop->bytes.begin() + 4);
            } else {
                const bool include_ll = attrs.mp_link_local_next_hop.has_value() &&
                                        attrs.mp_link_local_next_hop->is_v6();
                mp.push_back(include_ll ? 32 : 16);
                mp.insert(mp.end(), attrs.mp_next_hop->bytes.begin(),
                          attrs.mp_next_hop->bytes.end());
                if (include_ll) {
                    mp.insert(mp.end(), attrs.mp_link_local_next_hop->bytes.begin(),
                              attrs.mp_link_local_next_hop->bytes.end());
                }
            }
            mp.push_back(0);  // Reserved SNPA count = 0
            if (!attrs.mp_reach_paths.empty()) {
                for (const auto& entry : attrs.mp_reach_paths) {
                    encode_nlri_entry(mp, entry.prefix, use_ap, entry.path_id);
                }
            } else {
                for (const auto& p : attrs.mp_reach_nlri) {
                    encode_nlri_entry(mp, p, use_ap, attrs.nlri_path_id);
                }
            }
            append_attr(attr_bytes, kAttrFlagOptional, kAttrMpReachNlri, mp);
        }

        // 17. AS4_PATH (RFC 6793 when 2-byte session carries 4-byte ASNs)
        if (!params.four_byte_asn && needed_as4) {
            const auto as4_bytes = serialize_as_path(attrs.as_path, /*four_byte_asn=*/true);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive,
                        kAttrAs4Path, as4_bytes);
        }

        // 26. AIGP (RFC 7311: Optional Non-transitive = 0x80, TLV Type=1, Length=11, Value=u64)
        if (attrs.aigp_metric.has_value()) {
            std::vector<uint8_t> tlv;
            tlv.reserve(11);
            tlv.push_back(1);       // AIGP TLV Type 1
            push_u16(tlv, 11);      // TLV Length including 3-byte header
            push_u64(tlv, *attrs.aigp_metric);
            append_attr(attr_bytes, kAttrFlagOptional, kAttrAigp, tlv);
        }

        // 32. LARGE_COMMUNITIES (RFC 8092: Optional Transitive = 0xC0, 12 octets per tuple)
        if (!attrs.large_communities.empty()) {
            std::vector<uint8_t> v;
            v.reserve(attrs.large_communities.size() * 12);
            for (const auto& lc : attrs.large_communities) {
                push_u32(v, lc.global_admin);
                push_u32(v, lc.local_data1);
                push_u32(v, lc.local_data2);
            }
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive,
                        kAttrLargeCommunities, v);
        }

        // 35. OTC — Only to Customer (RFC 9234 §5: Optional Transitive = 0xC0, 4-octet ASN)
        if (attrs.otc.has_value()) {
            std::vector<uint8_t> v;
            v.reserve(4);
            push_u32(v, *attrs.otc);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive, kAttrOtc, v);
        }
    }

    // 15. MP_UNREACH_NLRI
    if (!mp_unreach.empty()) {
        std::vector<uint8_t> unreach;
        const uint16_t afi =
            (mp_unreach_afi != 0)
                ? mp_unreach_afi
                : (mp_unreach.front().network.is_v4() ? kAfiIpv4 : kAfiIpv6);
        const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
        push_u16(unreach, afi);
        unreach.push_back(kSafiUnicast);
        for (const auto& p : mp_unreach) {
            encode_nlri_entry(unreach, p, use_ap, attrs.nlri_path_id);
        }
        append_attr(attr_bytes, kAttrFlagOptional, kAttrMpUnreachNlri, unreach);
    }

    std::vector<uint8_t> nlri_bytes;
    for (const auto& p : classic_nlri_v4) {
        if (p.network.is_v4()) {
            encode_nlri_entry(nlri_bytes, p, params.add_path_ipv4, attrs.nlri_path_id);
        }
    }

    const size_t body_len = 2 + withdrawn_bytes.size() + 2 + attr_bytes.size() + nlri_bytes.size();
    if (withdrawn_bytes.size() > 65535u || attr_bytes.size() > 65535u ||
        kBgpHeaderSize + body_len > kBgpExtendedMaxMessage) {
        return {};
    }
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + body_len);
    append_bgp_header(out, BgpMessageType::Update, body_len);
    push_u16(out, static_cast<uint16_t>(withdrawn_bytes.size()));
    out.insert(out.end(), withdrawn_bytes.begin(), withdrawn_bytes.end());
    push_u16(out, static_cast<uint16_t>(attr_bytes.size()));
    out.insert(out.end(), attr_bytes.begin(), attr_bytes.end());
    out.insert(out.end(), nlri_bytes.begin(), nlri_bytes.end());
    return out;
}

namespace {

std::vector<uint8_t> build_single_withdraw_update_frame(
    std::span<const uint8_t> withdrawn_bytes,
    std::span<const uint8_t> mp_unreach_nlri_bytes,
    uint16_t mp_unreach_afi) {
    std::vector<uint8_t> attr_bytes;
    if (!mp_unreach_nlri_bytes.empty()) {
        std::vector<uint8_t> unreach;
        unreach.reserve(3 + mp_unreach_nlri_bytes.size());
        push_u16(unreach, mp_unreach_afi);
        unreach.push_back(kSafiUnicast);
        unreach.insert(unreach.end(), mp_unreach_nlri_bytes.begin(), mp_unreach_nlri_bytes.end());
        append_attr(attr_bytes, kAttrFlagOptional, kAttrMpUnreachNlri, unreach);
    }

    const size_t body_len = 2 + withdrawn_bytes.size() + 2 + attr_bytes.size();
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + body_len);
    append_bgp_header(out, BgpMessageType::Update, body_len);
    push_u16(out, static_cast<uint16_t>(withdrawn_bytes.size()));
    out.insert(out.end(), withdrawn_bytes.begin(), withdrawn_bytes.end());
    push_u16(out, static_cast<uint16_t>(attr_bytes.size()));
    out.insert(out.end(), attr_bytes.begin(), attr_bytes.end());
    return out;
}

}  // namespace

std::vector<std::vector<uint8_t>> encode_bgp_withdraw_updates(
    const std::vector<BgpNlriEntry>& classic_withdrawn_v4,
    const std::vector<BgpNlriEntry>& mp_unreach,
    uint16_t mp_unreach_afi,
    const BgpSessionEncodeParams& params) {
    std::vector<std::vector<uint8_t>> v4_items;
    v4_items.reserve(classic_withdrawn_v4.size());
    size_t total_v4_bytes = 0;
    for (const auto& entry : classic_withdrawn_v4) {
        if (entry.prefix.network.is_v4()) {
            std::vector<uint8_t> item;
            encode_nlri_entry(item, entry.prefix, params.add_path_ipv4, entry.path_id);
            total_v4_bytes += item.size();
            v4_items.push_back(std::move(item));
        }
    }

    uint16_t eff_afi = mp_unreach_afi;
    if (eff_afi == 0 && !mp_unreach.empty()) {
        eff_afi = mp_unreach.front().prefix.network.is_v4() ? kAfiIpv4 : kAfiIpv6;
    }
    const bool use_mp_ap = (eff_afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;

    std::vector<std::vector<uint8_t>> mp_items;
    mp_items.reserve(mp_unreach.size());
    size_t total_mp_bytes = 0;
    for (const auto& entry : mp_unreach) {
        std::vector<uint8_t> item;
        encode_nlri_entry(item, entry.prefix, use_mp_ap, entry.path_id);
        total_mp_bytes += item.size();
        mp_items.push_back(std::move(item));
    }

    if (v4_items.empty() && mp_items.empty()) {
        return {build_single_withdraw_update_frame({}, {}, eff_afi)};
    }

    // Fast path: if both classic IPv4 withdrawn routes and MP_UNREACH_NLRI fit together inside
    // a single `<= 4096 B` UPDATE message, emit them in one frame.
    const size_t combined_mp_attr_len =
        mp_items.empty() ? 0 : (((3 + total_mp_bytes) > 255 ? 4 : 3) + 3 + total_mp_bytes);
    if (23 + total_v4_bytes + combined_mp_attr_len <= kBgpStandardMaxMessage) {
        std::vector<uint8_t> w_all;
        w_all.reserve(total_v4_bytes);
        for (const auto& it : v4_items) w_all.insert(w_all.end(), it.begin(), it.end());

        std::vector<uint8_t> mp_all;
        mp_all.reserve(total_mp_bytes);
        for (const auto& it : mp_items) mp_all.insert(mp_all.end(), it.begin(), it.end());

        return {build_single_withdraw_update_frame(w_all, mp_all, eff_afi)};
    }

    std::vector<std::vector<uint8_t>> frames;

    // Chunk classic IPv4 Withdrawn Routes (`23 + chunk.size() <= 4096`).
    if (!v4_items.empty()) {
        std::vector<uint8_t> chunk;
        chunk.reserve(kBgpStandardMaxMessage);
        for (const auto& item : v4_items) {
            if (!chunk.empty() && 23 + chunk.size() + item.size() > kBgpStandardMaxMessage) {
                frames.push_back(build_single_withdraw_update_frame(chunk, {}, 0));
                chunk.clear();
            }
            chunk.insert(chunk.end(), item.begin(), item.end());
        }
        if (!chunk.empty()) {
            frames.push_back(build_single_withdraw_update_frame(chunk, {}, 0));
        }
    }

    // Chunk MP_UNREACH_NLRI (`23 + attr_hdr + 3 + chunk.size() <= 4096`).
    if (!mp_items.empty()) {
        std::vector<uint8_t> chunk;
        chunk.reserve(kBgpStandardMaxMessage);
        for (const auto& item : mp_items) {
            const size_t next_unreach_len = 3 + chunk.size() + item.size();
            const size_t next_attr_hdr = (next_unreach_len > 255) ? 4 : 3;
            if (!chunk.empty() &&
                23 + next_attr_hdr + next_unreach_len > kBgpStandardMaxMessage) {
                frames.push_back(build_single_withdraw_update_frame({}, chunk, eff_afi));
                chunk.clear();
            }
            chunk.insert(chunk.end(), item.begin(), item.end());
        }
        if (!chunk.empty()) {
            frames.push_back(build_single_withdraw_update_frame({}, chunk, eff_afi));
        }
    }

    return frames;
}

std::vector<uint8_t> encode_bgp_withdraw_paths(
    const std::vector<BgpNlriEntry>& classic_withdrawn_v4,
    const std::vector<BgpNlriEntry>& mp_unreach,
    uint16_t mp_unreach_afi,
    const BgpSessionEncodeParams& params) {
    const auto frames =
        encode_bgp_withdraw_updates(classic_withdrawn_v4, mp_unreach, mp_unreach_afi, params);
    if (frames.size() == 1) {
        return frames.front();
    }
    size_t total = 0;
    for (const auto& f : frames) total += f.size();
    std::vector<uint8_t> out;
    out.reserve(total);
    for (const auto& f : frames) {
        out.insert(out.end(), f.begin(), f.end());
    }
    return out;
}

DecodedBgpUpdate decode_bgp_update(std::span<const uint8_t> frame,
                                   const BgpSessionEncodeParams& params) {
    DecodedBgpUpdate res;
    auto fail_reset = [&](BgpErrorCode code, uint8_t subcode, const char* msg) {
        res.action = UpdateErrorAction::SessionReset;
        res.notify_code = code;
        res.notify_subcode = subcode;
        res.diagnostic = msg;
        return res;
    };

    auto hdr = peek_bgp_frame_header(frame, params.extended_message,
                                     res.notify_code, res.notify_subcode, res.notify_data);
    if (!hdr.has_value()) {
        res.action = UpdateErrorAction::SessionReset;
        res.diagnostic = "invalid BGP header on UPDATE";
        return res;
    }
    if (hdr->type != BgpMessageType::Update || frame.size() != hdr->length) {
        return fail_reset(BgpErrorCode::MessageHeaderError, 2, "truncated UPDATE frame");
    }

    const uint8_t* body = frame.data() + kBgpHeaderSize;
    const size_t body_len = frame.size() - kBgpHeaderSize;
    if (body_len < 4) {
        return fail_reset(BgpErrorCode::MessageHeaderError, 2, "UPDATE shorter than 23 bytes");
    }

    const uint16_t withdrawn_len = read_u16(body);
    if (2 + static_cast<size_t>(withdrawn_len) + 2 > body_len) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                          "Withdrawn Routes Length overflows UPDATE");
    }
    if (!decode_nlri_entries(body + 2, withdrawn_len, 4, params.add_path_ipv4,
                             res.withdrawn, res.withdrawn_paths)) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 10,
                          "malformed IPv4 prefix in Withdrawn Routes");
    }

    const uint16_t attr_len = read_u16(body + 2 + withdrawn_len);
    const size_t attr_offset = 4 + static_cast<size_t>(withdrawn_len);
    if (attr_offset + static_cast<size_t>(attr_len) > body_len) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                          "Total Path Attribute Length overflows UPDATE");
    }

    const size_t nlri_offset = attr_offset + static_cast<size_t>(attr_len);
    if (!decode_nlri_entries(body + nlri_offset, body_len - nlri_offset, 4, params.add_path_ipv4,
                             res.classic_nlri_v4, res.classic_nlri_v4_paths)) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 10,
                          "malformed IPv4 prefix in classic NLRI");
    }
    if (!res.classic_nlri_v4_paths.empty()) {
        res.attrs.nlri_path_id = res.classic_nlri_v4_paths.front().path_id;
    }

    // Parse Path Attributes applying RFC 7606 error classification.
    bool treat_as_withdraw = false;
    std::string taw_reason;
    auto mark_taw = [&](const char* reason) {
        if (!treat_as_withdraw) {
            treat_as_withdraw = true;
            taw_reason = reason;
        }
    };

    std::set<uint8_t> seen_attrs;
    bool has_origin = false;
    bool has_as_path = false;
    bool has_next_hop_v4 = false;
    std::optional<std::vector<BgpAsPathSegment>> parsed_as4_path;
    std::optional<std::pair<uint32_t, ip_stack::IpAddr>> parsed_as4_agg;

    const uint8_t* abuf = body + attr_offset;
    size_t apos = 0;
    while (apos < attr_len) {
        if (apos + 2 > attr_len) {
            return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                              "truncated Path Attribute header");
        }
        const uint8_t flags = abuf[apos];
        const uint8_t code = abuf[apos + 1];
        apos += 2;

        size_t alen = 0;
        if ((flags & kAttrFlagExtendedLen) != 0) {
            if (apos + 2 > attr_len) {
                return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                                  "truncated extended Path Attribute length");
            }
            alen = read_u16(abuf + apos);
            apos += 2;
        } else {
            if (apos + 1 > attr_len) {
                return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                                  "truncated Path Attribute length");
            }
            alen = abuf[apos];
            apos += 1;
        }

        if (apos + alen > attr_len) {
            // RFC 7606 §4: attribute length overruns Total Path Attribute Length.
            return fail_reset(BgpErrorCode::UpdateMessageError, 5,
                              "Path Attribute length exceeds Total Path Attribute Length");
        }

        const uint8_t* aval = abuf + apos;
        apos += alen;

        // RFC 7606 §3(e): duplicate attributes -> discard duplicates except MP_REACH/MP_UNREACH.
        if (!seen_attrs.insert(code).second) {
            if (code == kAttrMpReachNlri || code == kAttrMpUnreachNlri) {
                return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                                  "duplicate MP_REACH_NLRI or MP_UNREACH_NLRI attribute");
            }
            ++res.discarded_attributes;
            continue;
        }

        switch (code) {
            case kAttrOrigin: {
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 1 || aval[0] > 2) {
                    mark_taw("RFC 7606 §7.1: malformed ORIGIN attribute");
                    break;
                }
                res.attrs.origin = aval[0];
                has_origin = true;
                break;
            }
            case kAttrAsPath: {
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    !parse_as_path_bytes(aval, alen, params.four_byte_asn, res.attrs.as_path)) {
                    mark_taw("RFC 7606 §7.2: malformed AS_PATH attribute");
                    break;
                }
                has_as_path = true;
                break;
            }
            case kAttrNextHop: {
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.3: malformed NEXT_HOP attribute length/flags");
                    break;
                }
                ip_stack::IpAddr nh;
                nh.family = 4;
                nh.bytes.fill(0);
                std::memcpy(nh.bytes.data(), aval, 4);
                if (is_invalid_bgp_next_hop_addr(nh)) {
                    mark_taw("RFC 7606 §7.3: syntactically invalid IPv4 NEXT_HOP");
                    break;
                }
                res.attrs.next_hop_v4 = nh;
                has_next_hop_v4 = true;
                break;
            }
            case kAttrMed: {
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) != 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.4: malformed MULTI_EXIT_DISC attribute");
                    break;
                }
                res.attrs.med = read_u32(aval);
                break;
            }
            case kAttrLocalPref: {
                if (params.is_ebgp) {
                    // RFC 7606 §7.5: LOCAL_PREF on eBGP -> attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.5: malformed LOCAL_PREF attribute on iBGP");
                    break;
                }
                res.attrs.local_pref = read_u32(aval);
                break;
            }
            case kAttrAtomicAggregate: {
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 0) {
                    // RFC 7606 §7.6: attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                res.attrs.atomic_aggregate = true;
                break;
            }
            case kAttrAggregator: {
                const size_t expected = params.four_byte_asn ? 8 : 6;
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != expected) {
                    // RFC 7606 §7.7: attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                const uint32_t agg_as =
                    params.four_byte_asn ? read_u32(aval) : static_cast<uint32_t>(read_u16(aval));
                ip_stack::IpAddr agg_ip;
                agg_ip.family = 4;
                std::memcpy(agg_ip.bytes.data(), aval + (params.four_byte_asn ? 4 : 2), 4);
                res.attrs.aggregator = std::make_pair(agg_as, agg_ip);
                break;
            }
            case kAttrCommunities: {
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen == 0 || (alen % 4) != 0) {
                    // RFC 7606 §7.8: attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                res.attrs.communities.reserve(alen / 4);
                for (size_t off = 0; off < alen; off += 4) {
                    res.attrs.communities.push_back(read_u32(aval + off));
                }
                break;
            }
            case kAttrOriginatorId: {
                if (params.is_ebgp) {
                    ++res.discarded_attributes;
                    break;
                }
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) != 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.9: malformed ORIGINATOR_ID attribute");
                    break;
                }
                ip_stack::IpAddr oid;
                oid.family = 4;
                std::memcpy(oid.bytes.data(), aval, 4);
                res.attrs.originator_id = oid;
                break;
            }
            case kAttrClusterList: {
                if (params.is_ebgp) {
                    ++res.discarded_attributes;
                    break;
                }
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) != 0 ||
                    alen == 0 || (alen % 4) != 0) {
                    mark_taw("RFC 7606 §7.10: malformed CLUSTER_LIST attribute");
                    break;
                }
                for (size_t off = 0; off < alen; off += 4) {
                    ip_stack::IpAddr cid;
                    cid.family = 4;
                    std::memcpy(cid.bytes.data(), aval + off, 4);
                    res.attrs.cluster_list.push_back(cid);
                }
                break;
            }
            case kAttrMpReachNlri: {
                // RFC 7606 §3(c) & §7.11: malformed MP_REACH_NLRI requires session reset.
                if ((flags & kAttrFlagOptional) == 0 || (flags & kAttrFlagTransitive) != 0) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 4,
                                      "invalid Attribute Flags on MP_REACH_NLRI");
                }
                if (alen < 5) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "MP_REACH_NLRI shorter than 5 bytes");
                }
                const uint16_t afi = read_u16(aval);
                const uint8_t safi = aval[2];
                const uint8_t nh_len = aval[3];
                if ((afi != kAfiIpv4 && afi != kAfiIpv6) || safi != kSafiUnicast) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "unsupported AFI/SAFI in MP_REACH_NLRI");
                }
                if (4 + static_cast<size_t>(nh_len) + 1 > alen) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "MP_REACH_NLRI next-hop length overflows attribute");
                }
                bool mp_nh_invalid = false;
                const uint8_t* nh_ptr = aval + 4;
                if (nh_len == 4 && afi == kAfiIpv4) {
                    ip_stack::IpAddr nh;
                    nh.family = 4;
                    std::memcpy(nh.bytes.data(), nh_ptr, 4);
                    res.attrs.mp_next_hop = nh;
                    mp_nh_invalid = is_invalid_bgp_next_hop_addr(nh);
                } else if (nh_len == 16) {
                    ip_stack::IpAddr nh;
                    nh.family = 6;
                    std::memcpy(nh.bytes.data(), nh_ptr, 16);
                    res.attrs.mp_next_hop = nh;
                    mp_nh_invalid = is_invalid_bgp_next_hop_addr(nh);
                } else if (nh_len == 32) {
                    ip_stack::IpAddr nh_g;
                    nh_g.family = 6;
                    std::memcpy(nh_g.bytes.data(), nh_ptr, 16);
                    ip_stack::IpAddr nh_ll;
                    nh_ll.family = 6;
                    std::memcpy(nh_ll.bytes.data(), nh_ptr + 16, 16);
                    if (!is_unspecified_addr(nh_g) && is_invalid_bgp_next_hop_addr(nh_g)) {
                        mp_nh_invalid = true;
                    }
                    if (is_invalid_bgp_next_hop_addr(nh_ll)) {
                        mp_nh_invalid = true;
                    }
                    res.attrs.mp_next_hop = is_unspecified_addr(nh_g) ? nh_ll : nh_g;
                    res.attrs.mp_link_local_next_hop = nh_ll;
                    if (is_invalid_bgp_next_hop_addr(*res.attrs.mp_next_hop)) {
                        mp_nh_invalid = true;
                    }
                } else {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "invalid next-hop length in MP_REACH_NLRI");
                }

                const size_t nlri_pos = 4 + static_cast<size_t>(nh_len) + 1;
                const uint8_t fam = (afi == kAfiIpv4) ? 4 : 6;
                const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
                res.attrs.mp_reach_afi = afi;
                if (!decode_nlri_entries(aval + nlri_pos, alen - nlri_pos, fam, use_ap,
                                         res.attrs.mp_reach_nlri, res.attrs.mp_reach_paths)) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "malformed NLRI inside MP_REACH_NLRI");
                }
                if (!res.attrs.mp_reach_paths.empty() && res.classic_nlri_v4_paths.empty()) {
                    res.attrs.nlri_path_id = res.attrs.mp_reach_paths.front().path_id;
                }
                if (mp_nh_invalid) {
                    mark_taw("syntactically invalid next hop in MP_REACH_NLRI");
                }
                break;
            }
            case kAttrMpUnreachNlri: {
                if ((flags & kAttrFlagOptional) == 0 || (flags & kAttrFlagTransitive) != 0) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 4,
                                      "invalid Attribute Flags on MP_UNREACH_NLRI");
                }
                if (alen < 3) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "MP_UNREACH_NLRI shorter than 3 bytes");
                }
                const uint16_t afi = read_u16(aval);
                const uint8_t safi = aval[2];
                if ((afi != kAfiIpv4 && afi != kAfiIpv6) || safi != kSafiUnicast) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "unsupported AFI/SAFI in MP_UNREACH_NLRI");
                }
                const uint8_t fam = (afi == kAfiIpv4) ? 4 : 6;
                const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
                if (!decode_nlri_entries(aval + 3, alen - 3, fam, use_ap,
                                         res.withdrawn, res.withdrawn_paths)) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "malformed NLRI inside MP_UNREACH_NLRI");
                }
                break;
            }
            case kAttrAs4Path: {
                if (params.four_byte_asn ||
                    (flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0) {
                    // RFC 6793 §4.1 & §6: discard AS4_PATH on 4-octet sessions or bad flags.
                    ++res.discarded_attributes;
                    break;
                }
                std::vector<BgpAsPathSegment> segs4;
                if (!parse_as_path_bytes(aval, alen, /*four_byte_asn=*/true, segs4)) {
                    ++res.discarded_attributes;
                    break;
                }
                parsed_as4_path = std::move(segs4);
                break;
            }
            case kAttrAs4Aggregator: {
                if (params.four_byte_asn ||
                    (flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 8) {
                    ++res.discarded_attributes;
                    break;
                }
                const uint32_t agg_as4 = read_u32(aval);
                ip_stack::IpAddr agg_ip;
                agg_ip.family = 4;
                std::memcpy(agg_ip.bytes.data(), aval + 4, 4);
                parsed_as4_agg = std::make_pair(agg_as4, agg_ip);
                break;
            }
            case kAttrAigp: {
                // RFC 7311 §3.2 / RFC 7606 §7.13: malformed AIGP -> attribute discard.
                if ((flags & kAttrFlagOptional) == 0 || (flags & kAttrFlagTransitive) != 0) {
                    ++res.discarded_attributes;
                    break;
                }
                size_t tpos = 0;
                bool aigp_bad = (alen < 11);
                std::optional<uint64_t> first_aigp;
                while (!aigp_bad && tpos < alen) {
                    if (tpos + 3 > alen) {
                        aigp_bad = true;
                        break;
                    }
                    const uint8_t tlv_type = aval[tpos];
                    const uint16_t tlv_len = read_u16(aval + tpos + 1);
                    if (tlv_len < 3 || tpos + tlv_len > alen) {
                        aigp_bad = true;
                        break;
                    }
                    if (tlv_type == 1) {
                        if (tlv_len != 11) {
                            aigp_bad = true;
                            break;
                        }
                        if (!first_aigp.has_value()) {
                            first_aigp = read_u64(aval + tpos + 3);
                        }
                    }
                    tpos += tlv_len;
                }
                if (aigp_bad || !first_aigp.has_value()) {
                    ++res.discarded_attributes;
                } else {
                    res.attrs.aigp_metric = *first_aigp;
                }
                break;
            }
            case kAttrLargeCommunities: {
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen == 0 || (alen % 12) != 0) {
                    // RFC 8092 §4 / RFC 7606: malformed LARGE_COMMUNITIES -> attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                res.attrs.large_communities.reserve(alen / 12);
                for (size_t off = 0; off < alen; off += 12) {
                    BgpLargeCommunity lc;
                    lc.global_admin = read_u32(aval + off);
                    lc.local_data1 = read_u32(aval + off + 4);
                    lc.local_data2 = read_u32(aval + off + 8);
                    res.attrs.large_communities.push_back(lc);
                }
                break;
            }
            case kAttrOtc: {
                // RFC 9234 §5: OTC is Optional Transitive (Type 35) with length == 4 octets;
                // a malformed OTC attribute SHALL be handled using RFC 7606 "treat-as-withdraw".
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 4) {
                    mark_taw("RFC 9234 §5: malformed OTC attribute");
                    break;
                }
                res.attrs.otc = read_u32(aval);
                break;
            }
            default: {
                // Unrecognized attribute: if Well-known (Optional bit clear) -> treat-as-withdraw
                // when NLRIs present, else ignore optional transitive/non-transitive safely.
                if ((flags & kAttrFlagOptional) == 0) {
                    mark_taw("unrecognized well-known attribute");
                }
                break;
            }
        }
    }

    // Reconstruct 4-octet AS_PATH on legacy 2-octet speaker sessions per RFC 6793 §4.2.3
    // (counting each AS_SET as 1 hop per RFC 4271 §9.1.2.2).
    if (!params.four_byte_asn && has_as_path && parsed_as4_path.has_value()) {
        const uint32_t n2 = compute_as_path_length(res.attrs.as_path);
        const uint32_t n4 = compute_as_path_length(*parsed_as4_path);
        if (n2 < n4) {
            ++res.discarded_attributes;
        } else {
            const uint32_t keep_leading = n2 - n4;
            std::vector<BgpAsPathSegment> merged;
            uint32_t kept = 0;
            for (const auto& s : res.attrs.as_path) {
                if (kept >= keep_leading) break;
                if (s.segment_type == 1) {  // AS_SET counts as 1 atomic hop
                    if (!s.asns.empty()) {
                        merged.push_back(s);
                        ++kept;
                    }
                    continue;
                }
                BgpAsPathSegment part;
                part.segment_type = s.segment_type;
                for (uint32_t a : s.asns) {
                    if (kept >= keep_leading) break;
                    part.asns.push_back(a);
                    ++kept;
                }
                if (!part.asns.empty()) merged.push_back(std::move(part));
            }
            for (const auto& s4 : *parsed_as4_path) {
                if (!merged.empty() && merged.back().segment_type == 2 &&
                    s4.segment_type == 2 &&
                    merged.back().asns.size() + s4.asns.size() <= 255) {
                    merged.back().asns.insert(merged.back().asns.end(),
                                              s4.asns.begin(), s4.asns.end());
                } else {
                    merged.push_back(s4);
                }
            }
            res.attrs.as_path = std::move(merged);
        }
    }
    if (!params.four_byte_asn && parsed_as4_agg.has_value() &&
        res.attrs.aggregator.has_value() &&
        res.attrs.aggregator->first == kBgpAsTrans) {
        res.attrs.aggregator = *parsed_as4_agg;
    }

    // Check mandatory attributes whenever reachable NLRIs are present (RFC 7606 §3(c)).
    const bool has_any_reachable =
        !res.classic_nlri_v4.empty() || !res.attrs.mp_reach_nlri.empty();
    if (has_any_reachable) {
        if (!has_origin) mark_taw("missing mandatory ORIGIN attribute");
        if (!has_as_path) mark_taw("missing mandatory AS_PATH attribute");
        if (!res.classic_nlri_v4.empty() && !has_next_hop_v4) {
            mark_taw("missing mandatory NEXT_HOP attribute for classic IPv4 NLRI");
        }
    }

    if (treat_as_withdraw) {
        if (has_any_reachable) {
            res.action = UpdateErrorAction::TreatAsWithdraw;
            res.diagnostic = taw_reason;
            for (const auto& p : res.classic_nlri_v4) res.withdrawn.push_back(p);
            for (const auto& p : res.attrs.mp_reach_nlri) res.withdrawn.push_back(p);
            for (const auto& ep : res.classic_nlri_v4_paths) res.withdrawn_paths.push_back(ep);
            for (const auto& ep : res.attrs.mp_reach_paths) res.withdrawn_paths.push_back(ep);
            res.classic_nlri_v4.clear();
            res.classic_nlri_v4_paths.clear();
            res.attrs.mp_reach_nlri.clear();
            res.attrs.mp_reach_paths.clear();
        } else {
            // Pure withdrawal UPDATE with stray malformed attribute: apply withdrawals cleanly.
            ++res.discarded_attributes;
        }
    }
    return res;
}

}  // namespace kerlico::bgp
