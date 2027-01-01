#include "kerlico/ip_stack/packet.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace kerlico::ip_stack {

bool is_icmp_echo_addr_allowed(const IpAddr& src_ip, const IpAddr& dst_ip) {
    if (!src_ip.valid() || src_ip.family != dst_ip.family) return false;
    if (src_ip.is_v4()) {
        const uint32_t s = src_ip.to_v4_host_u32();
        const uint32_t d = dst_ip.to_v4_host_u32();
        if ((s >> 24) == 0 || (s & 0xF0000000u) == 0xE0000000u || s == 0xFFFFFFFFu) {
            return false;
        }
        if ((d >> 24) == 0 || (d & 0xF0000000u) == 0xE0000000u || d == 0xFFFFFFFFu) {
            return false;
        }
        return true;
    }
    static constexpr std::array<uint8_t, 16> kZeroV6{};
    if (src_ip.bytes == kZeroV6 || dst_ip.bytes == kZeroV6) return false;
    if (src_ip.bytes[0] == 0xFFu || dst_ip.bytes[0] == 0xFFu) return false;
    return true;
}

uint32_t ones_complement_add(const uint8_t* data, size_t len, uint32_t sum) {
    if (data == nullptr || len == 0) return sum;
    uint64_t acc = 0;
    while (len >= 32) {
        uint64_t w0, w1, w2, w3;
        std::memcpy(&w0, data, 8);
        std::memcpy(&w1, data + 8, 8);
        std::memcpy(&w2, data + 16, 8);
        std::memcpy(&w3, data + 24, 8);
        acc += (w0 & 0xFFFFFFFFULL) + (w0 >> 32);
        acc += (w1 & 0xFFFFFFFFULL) + (w1 >> 32);
        acc += (w2 & 0xFFFFFFFFULL) + (w2 >> 32);
        acc += (w3 & 0xFFFFFFFFULL) + (w3 >> 32);
        data += 32;
        len -= 32;
    }
    while (len >= 8) {
        uint64_t w;
        std::memcpy(&w, data, 8);
        acc += (w & 0xFFFFFFFFULL) + (w >> 32);
        data += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t w;
        std::memcpy(&w, data, 4);
        acc += w;
        data += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t w;
        std::memcpy(&w, data, 2);
        acc += w;
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        if constexpr (std::endian::native == std::endian::little) {
            acc += uint64_t(data[0]);
        } else {
            acc += uint64_t(data[0]) << 8;
        }
    }
    acc = (acc & 0xFFFFFFFFULL) + (acc >> 32);
    acc = (acc & 0xFFFFFFFFULL) + (acc >> 32);
    acc = (acc & 0xFFFFULL) + (acc >> 16);
    acc = (acc & 0xFFFFULL) + (acc >> 16);
    if constexpr (std::endian::native == std::endian::little) {
        acc = ((acc & 0xFFULL) << 8) | ((acc >> 8) & 0xFFULL);
    }
    uint64_t total = static_cast<uint64_t>(sum) + acc;
    total = (total & 0xFFFFFFFFULL) + (total >> 32);
    total = (total & 0xFFFFFFFFULL) + (total >> 32);
    return static_cast<uint32_t>(total);
}

uint16_t fold_and_complement(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

uint16_t pseudo_header_checksum(const IpAddr& src, const IpAddr& dst,
                                uint8_t proto, const uint8_t* l4, size_t l4_len) {
    uint32_t sum = 0;
    if (src.is_v4()) {
        sum = ones_complement_add(src.bytes.data(), 4, sum);
        sum = ones_complement_add(dst.bytes.data(), 4, sum);
        sum += uint32_t(proto);
        sum += static_cast<uint32_t>(l4_len & 0xFFFFu);
    } else {
        sum = ones_complement_add(src.bytes.data(), 16, sum);
        sum = ones_complement_add(dst.bytes.data(), 16, sum);
        sum += static_cast<uint32_t>((l4_len >> 16) & 0xFFFFu);
        sum += static_cast<uint32_t>(l4_len & 0xFFFFu);
        sum += uint32_t(proto);
    }
    sum = ones_complement_add(l4, l4_len, sum);
    return fold_and_complement(sum);
}

void write_ip_header_in_place(uint8_t* pkt, const IpAddr& src, const IpAddr& dst,
                              uint8_t proto, size_t l4_len, uint16_t ip_id) {
    if (src.is_v4()) {
        size_t total_len = 20 + l4_len;
        pkt[0] = 0x45;
        pkt[1] = 0x00;
        pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xFFu);
        pkt[3] = static_cast<uint8_t>(total_len & 0xFFu);
        pkt[4] = static_cast<uint8_t>((ip_id >> 8) & 0xFFu);
        pkt[5] = static_cast<uint8_t>(ip_id & 0xFFu);
        pkt[6] = 0x40;  // DF
        pkt[7] = 0x00;
        pkt[8] = 64;    // TTL
        pkt[9] = proto;
        pkt[10] = 0;
        pkt[11] = 0;
        std::memcpy(pkt + 12, src.bytes.data(), 4);
        std::memcpy(pkt + 16, dst.bytes.data(), 4);
        uint16_t csum = fold_and_complement(ones_complement_add(pkt, 20));
        pkt[10] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
        pkt[11] = static_cast<uint8_t>(csum & 0xFFu);
    } else {
        pkt[0] = 0x60;
        pkt[1] = 0x00;
        pkt[2] = 0x00;
        pkt[3] = 0x00;
        pkt[4] = static_cast<uint8_t>((l4_len >> 8) & 0xFFu);
        pkt[5] = static_cast<uint8_t>(l4_len & 0xFFu);
        pkt[6] = proto;
        pkt[7] = 64;  // Hop Limit
        std::memcpy(pkt + 8, src.bytes.data(), 16);
        std::memcpy(pkt + 24, dst.bytes.data(), 16);
    }
}

std::vector<uint8_t> build_tcp_ip_packet_raw(const IpAddr& src_ip, uint16_t src_port,
                                             const IpAddr& dst_ip, uint16_t dst_port,
                                             uint32_t seq, uint32_t ack,
                                             uint8_t flags, uint16_t window,
                                             const uint8_t* opt_data, size_t opt_len,
                                             const uint8_t* payload, size_t payload_len,
                                             uint16_t ip_id) {
    if (!src_ip.valid() || src_ip.family != dst_ip.family) return {};
    const size_t ip_hdr_len = src_ip.is_v4() ? 20 : 40;
    const size_t actual_opt_len = (opt_data != nullptr) ? opt_len : 0;
    if (actual_opt_len > 40) return {};
    const size_t padded_opts = (actual_opt_len + 3) & ~size_t(3);
    const size_t tcp_hdr_len = 20 + padded_opts;
    const size_t actual_payload_len = (payload != nullptr) ? payload_len : 0;
    const size_t max_l4_len = src_ip.is_v4() ? (65535u - 20u) : 65535u;
    if (actual_payload_len > max_l4_len - tcp_hdr_len) return {};
    const size_t tcp_total = tcp_hdr_len + actual_payload_len;

    std::vector<uint8_t> pkt;
    pkt.reserve(ip_hdr_len + tcp_total);
    pkt.resize(ip_hdr_len + tcp_hdr_len);

    write_ip_header_in_place(pkt.data(), src_ip, dst_ip, kProtoTcp, tcp_total, ip_id);

    uint8_t* tcp = pkt.data() + ip_hdr_len;
    tcp[0] = static_cast<uint8_t>((src_port >> 8) & 0xFFu);
    tcp[1] = static_cast<uint8_t>(src_port & 0xFFu);
    tcp[2] = static_cast<uint8_t>((dst_port >> 8) & 0xFFu);
    tcp[3] = static_cast<uint8_t>(dst_port & 0xFFu);
    tcp[4] = static_cast<uint8_t>((seq >> 24) & 0xFFu);
    tcp[5] = static_cast<uint8_t>((seq >> 16) & 0xFFu);
    tcp[6] = static_cast<uint8_t>((seq >> 8) & 0xFFu);
    tcp[7] = static_cast<uint8_t>(seq & 0xFFu);
    tcp[8] = static_cast<uint8_t>((ack >> 24) & 0xFFu);
    tcp[9] = static_cast<uint8_t>((ack >> 16) & 0xFFu);
    tcp[10] = static_cast<uint8_t>((ack >> 8) & 0xFFu);
    tcp[11] = static_cast<uint8_t>(ack & 0xFFu);
    tcp[12] = static_cast<uint8_t>((tcp_hdr_len / 4) << 4);
    tcp[13] = flags;
    tcp[14] = static_cast<uint8_t>((window >> 8) & 0xFFu);
    tcp[15] = static_cast<uint8_t>(window & 0xFFu);
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;

    if (actual_opt_len > 0) {
        std::memcpy(tcp + 20, opt_data, actual_opt_len);
        for (size_t i = actual_opt_len; i < padded_opts; ++i) {
            tcp[20 + i] = 1;  // NOP padding
        }
    }
    if (actual_payload_len > 0) {
        pkt.insert(pkt.end(), payload, payload + actual_payload_len);
        tcp = pkt.data() + ip_hdr_len;
    }

    uint16_t csum = pseudo_header_checksum(src_ip, dst_ip, kProtoTcp, tcp, tcp_total);
    tcp[16] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
    tcp[17] = static_cast<uint8_t>(csum & 0xFFu);
    return pkt;
}

std::optional<std::span<const uint8_t>> udp_payload(const ParsedIpPacket& ip) {
    if (!ip.src.valid() || ip.src.family != ip.dst.family ||
        ip.l4 == nullptr || ip.l4_len < 8) {
        return std::nullopt;
    }
    const uint16_t length = static_cast<uint16_t>((uint16_t(ip.l4[4]) << 8) | ip.l4[5]);
    const uint16_t checksum = static_cast<uint16_t>((uint16_t(ip.l4[6]) << 8) | ip.l4[7]);
    if (length < 8 || length > ip.l4_len) return std::nullopt;
    if (checksum == 0) {
        if (ip.src.is_v6()) return std::nullopt;
    } else if (pseudo_header_checksum(ip.src, ip.dst, kProtoUdp, ip.l4, length) != 0) {
        return std::nullopt;
    }
    return std::span<const uint8_t>(ip.l4 + 8, length - 8);
}

std::optional<ParsedIpPacket> parse_ip_packet(const uint8_t* data, size_t len) {
    if (data == nullptr || len < 20) return std::nullopt;
    uint8_t version = data[0] >> 4;
    if (version == 4) {
        size_t ihl = static_cast<size_t>(data[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl > len) return std::nullopt;
        uint16_t total_len = static_cast<uint16_t>((uint16_t(data[2]) << 8) | data[3]);
        if (total_len < ihl || total_len > len) return std::nullopt;
        // Reject fragmented IPv4 packets (MF=0x2000 or offset != 0).
        uint16_t frag = static_cast<uint16_t>((uint16_t(data[6]) << 8) | data[7]);
        if ((frag & 0x3FFFu) != 0) return std::nullopt;
        if (fold_and_complement(ones_complement_add(data, ihl)) != 0) {
            return std::nullopt;
        }
        ParsedIpPacket out;
        out.src.family = 4;
        out.dst.family = 4;
        std::memcpy(out.src.bytes.data(), data + 12, 4);
        std::memcpy(out.dst.bytes.data(), data + 16, 4);
        out.proto = data[9];
        out.l4 = data + ihl;
        out.l4_len = total_len - ihl;
        return out;
    }
    if (version == 6) {
        if (len < 40) return std::nullopt;
        uint16_t pay_len = static_cast<uint16_t>((uint16_t(data[4]) << 8) | data[5]);
        if (40 + static_cast<size_t>(pay_len) > len) return std::nullopt;
        ParsedIpPacket out;
        out.src.family = 6;
        out.dst.family = 6;
        std::memcpy(out.src.bytes.data(), data + 8, 16);
        std::memcpy(out.dst.bytes.data(), data + 24, 16);

        uint8_t next_hdr = data[6];
        size_t offset = 40;
        size_t total = 40 + static_cast<size_t>(pay_len);
        for (int ext = 0; ext < 6; ++ext) {
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                // RFC 8200 §4.1: Hop-by-Hop Options may appear only immediately after the IPv6 header.
                if (next_hdr == 0 && offset != 40) return std::nullopt;
                if (offset + 8 > total) return std::nullopt;
                // RFC 8200 §4.4 / RFC 5095: reject Routing Headers with Segments Left > 0.
                if (next_hdr == 43 && data[offset + 3] != 0) return std::nullopt;
                size_t ext_len = (static_cast<size_t>(data[offset + 1]) + 1) * 8;
                if (offset + ext_len > total) return std::nullopt;
                if (next_hdr == 0 || next_hdr == 60) {
                    // RFC 8200 §4.2: validate option TLVs and discard unrecognized non-00 options.
                    size_t pos = offset + 2;
                    const size_t ext_end = offset + ext_len;
                    while (pos < ext_end) {
                        const uint8_t opt = data[pos];
                        if (opt == 0) {  // Pad1
                            ++pos;
                            continue;
                        }
                        if (pos + 2 > ext_end) return std::nullopt;
                        const size_t opt_len = static_cast<size_t>(data[pos + 1]);
                        if (pos + 2 + opt_len > ext_end) return std::nullopt;
                        if (opt != 1 && (opt & 0xC0u) != 0x00u) return std::nullopt;
                        pos += 2 + opt_len;
                    }
                }
                next_hdr = data[offset];
                offset += ext_len;
            } else {
                break;
            }
        }
        // Reject unparsed extension header chains or fragmented IPv6 packets (Next Header 44).
        if (next_hdr == 0 || next_hdr == 43 || next_hdr == 44 || next_hdr == 60) {
            return std::nullopt;
        }
        out.proto = next_hdr;
        out.l4 = data + offset;
        out.l4_len = total - offset;
        return out;
    }
    return std::nullopt;
}

std::optional<ParsedTcpSegment> parse_tcp_segment(const IpAddr& src_ip,
                                                  const IpAddr& dst_ip,
                                                  const uint8_t* l4,
                                                  size_t l4_len) {
    if (!src_ip.valid() || src_ip.family != dst_ip.family ||
        l4 == nullptr || l4_len < 20) {
        return std::nullopt;
    }
    size_t hdr_len = static_cast<size_t>(l4[12] >> 4) * 4;
    if (hdr_len < 20 || hdr_len > l4_len) return std::nullopt;
    if (pseudo_header_checksum(src_ip, dst_ip, kProtoTcp, l4, l4_len) != 0) {
        return std::nullopt;
    }
    ParsedTcpSegment seg;
    seg.src_port = static_cast<uint16_t>((uint16_t(l4[0]) << 8) | l4[1]);
    seg.dst_port = static_cast<uint16_t>((uint16_t(l4[2]) << 8) | l4[3]);
    if (seg.src_port == 0 || seg.dst_port == 0) return std::nullopt;
    seg.seq = (uint32_t(l4[4]) << 24) | (uint32_t(l4[5]) << 16) |
              (uint32_t(l4[6]) << 8) | uint32_t(l4[7]);
    seg.ack = (uint32_t(l4[8]) << 24) | (uint32_t(l4[9]) << 16) |
              (uint32_t(l4[10]) << 8) | uint32_t(l4[11]);
    seg.flags = l4[13];
    seg.window = static_cast<uint16_t>((uint16_t(l4[14]) << 8) | l4[15]);
    seg.payload = l4 + hdr_len;
    seg.payload_len = l4_len - hdr_len;

    size_t opt_pos = 20;
    while (opt_pos < hdr_len) {
        uint8_t kind = l4[opt_pos];
        if (kind == 0) break;  // EOL
        if (kind == 1) {       // NOP
            ++opt_pos;
            continue;
        }
        if (opt_pos + 1 >= hdr_len) break;
        uint8_t olen = l4[opt_pos + 1];
        if (olen < 2 || opt_pos + olen > hdr_len) break;
        if (kind == 2 && olen == 4) {
            seg.mss = static_cast<uint16_t>((uint16_t(l4[opt_pos + 2]) << 8) |
                                            l4[opt_pos + 3]);
        } else if (kind == 3 && olen == 3) {
            seg.ws_shift = std::min<uint8_t>(l4[opt_pos + 2], 14);
        } else if (kind == 4 && olen == 2) {
            seg.sack_permitted = true;
        } else if (kind == 5 && olen >= 10 && ((olen - 2) % 8) == 0) {
            const size_t blocks = std::min<size_t>((olen - 2) / 8, 4);
            for (size_t bi = 0; bi < blocks; ++bi) {
                const uint8_t* bp = l4 + opt_pos + 2 + bi * 8;
                const uint32_t left = (uint32_t(bp[0]) << 24) | (uint32_t(bp[1]) << 16) |
                                      (uint32_t(bp[2]) << 8) | bp[3];
                const uint32_t right = (uint32_t(bp[4]) << 24) | (uint32_t(bp[5]) << 16) |
                                       (uint32_t(bp[6]) << 8) | bp[7];
                if (seq_gt(right, left) && seg.sack_block_count < seg.sack_blocks.size()) {
                    seg.sack_blocks[seg.sack_block_count++] = SackBlock{left, right};
                }
            }
        }
        opt_pos += olen;
    }
    return seg;
}

bool trim_and_extract_ips(std::span<const uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip) {
    if (packet.size() < 20) return false;
    uint8_t ver = packet[0] >> 4;
    if (ver == 4) {
        size_t ihl = static_cast<size_t>(packet[0] & 0x0Fu) * 4;
        uint16_t tot = static_cast<uint16_t>((uint16_t(packet[2]) << 8) | packet[3]);
        if (ihl < 20 || tot < ihl || tot > packet.size()) return false;
        packet = packet.first(tot);
        src_ip.family = 4;
        src_ip.bytes.fill(0);
        dst_ip.family = 4;
        dst_ip.bytes.fill(0);
        std::memcpy(src_ip.bytes.data(), packet.data() + 12, 4);
        std::memcpy(dst_ip.bytes.data(), packet.data() + 16, 4);
        return true;
    }
    if (ver == 6) {
        if (packet.size() < 40) return false;
        uint16_t pay = static_cast<uint16_t>((uint16_t(packet[4]) << 8) | packet[5]);
        size_t tot = 40 + static_cast<size_t>(pay);
        if (tot > packet.size()) return false;
        packet = packet.first(tot);
        src_ip.family = 6;
        dst_ip.family = 6;
        std::memcpy(src_ip.bytes.data(), packet.data() + 8, 16);
        std::memcpy(dst_ip.bytes.data(), packet.data() + 24, 16);
        return true;
    }
    return false;
}

bool trim_and_extract_ips(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip) {
    std::span<const uint8_t> view(packet);
    if (!trim_and_extract_ips(view, src_ip, dst_ip)) return false;
    packet.resize(view.size());
    return true;
}

std::vector<uint8_t> build_udp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id) {
    if (!src_ip.valid() || src_ip.family != dst_ip.family) return {};
    if (payload == nullptr && payload_len > 0) return {};
    const size_t ip_hdr_len = src_ip.is_v4() ? 20 : 40;
    const size_t actual_payload_len = payload_len;
    const size_t max_l4_len = src_ip.is_v4() ? (65535u - 20u) : 65535u;
    if (actual_payload_len > max_l4_len - 8u) return {};
    const size_t udp_len = 8 + actual_payload_len;

    std::vector<uint8_t> pkt;
    pkt.reserve(ip_hdr_len + udp_len);
    pkt.resize(ip_hdr_len + 8);

    write_ip_header_in_place(pkt.data(), src_ip, dst_ip, kProtoUdp, udp_len, ip_id);

    uint8_t* udp = pkt.data() + ip_hdr_len;
    udp[0] = static_cast<uint8_t>((src_port >> 8) & 0xFFu);
    udp[1] = static_cast<uint8_t>(src_port & 0xFFu);
    udp[2] = static_cast<uint8_t>((dst_port >> 8) & 0xFFu);
    udp[3] = static_cast<uint8_t>(dst_port & 0xFFu);
    udp[4] = static_cast<uint8_t>((udp_len >> 8) & 0xFFu);
    udp[5] = static_cast<uint8_t>(udp_len & 0xFFu);
    udp[6] = 0;
    udp[7] = 0;

    if (actual_payload_len > 0) {
        pkt.insert(pkt.end(), payload, payload + actual_payload_len);
        udp = pkt.data() + ip_hdr_len;
    }

    uint16_t csum = pseudo_header_checksum(src_ip, dst_ip, kProtoUdp, udp, udp_len);
    if (csum == 0) csum = 0xFFFFu;
    udp[6] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
    udp[7] = static_cast<uint8_t>(csum & 0xFFu);
    return pkt;
}

std::vector<uint8_t> build_tcp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         uint32_t seq, uint32_t ack,
                                         uint8_t flags, uint16_t window,
                                         const std::vector<uint8_t>& options,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id) {
    return build_tcp_ip_packet_raw(src_ip, src_port, dst_ip, dst_port, seq, ack, flags, window,
                                   options.empty() ? nullptr : options.data(), options.size(),
                                   payload, payload_len, ip_id);
}

}  // namespace kerlico::ip_stack
