#include "ip_stack.hpp"
#include "relay.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <bit>
#include <cmath>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>

namespace kerlico::ip_stack {

namespace {

constexpr uint8_t kProtoIcmpV4 = 1;
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;
constexpr uint8_t kProtoIcmpV6 = 58;

constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpAck = 0x10;

constexpr size_t kMaxRcvBuffer = 8 * 1024 * 1024;
constexpr size_t kMaxSndBuffer = 8 * 1024 * 1024;
constexpr uint8_t kDefaultRcvWsShift = 7;  // 65535 << 7 (~8 MiB) RFC 7323 window scale
constexpr size_t kReactorReadQuantum = 256 * 1024;
constexpr size_t kMaxOooSegments = 64;
constexpr size_t kMaxOooBytes = 2 * 1024 * 1024;
constexpr size_t kMaxTxSegments = 8192;
constexpr size_t kMaxWriteBatchSegments = 256;
constexpr int kMaxTcpRetries = 8;
constexpr int kMaxSynReceivedRetries = 3;
constexpr int kSynReceivedTimeoutSec = 10;
constexpr int kTcpIdleSeconds = 300;
constexpr int kUdpIdleSeconds = 300;
constexpr int kMaxZeroWindowSeconds = 120;
constexpr int kTimeWaitMs = 2000;
constexpr size_t kMaxRecentClientTuples = 2048;

// RFC 6298 initial RTO = 1000ms, clamped to [60ms, 60000ms].
constexpr uint32_t kInitialRtoMs = 1000;
constexpr uint32_t kMinRtoMs = 60;
constexpr uint32_t kMaxRtoMs = 60000;

// RFC 9293 §3.8.6.1 zero-window persist probe backoff: 500ms -> 5000ms cap.
constexpr uint32_t kInitialPersistMs = 500;
constexpr uint32_t kMaxPersistMs = 5000;

template <typename Tag>
struct ReentrantDepthTracker {
    struct Slot {
        const void* key;
        uint32_t depth;
    };
    static SmallVec<Slot, 4>& slots() {
        thread_local SmallVec<Slot, 4> tls;
        return tls;
    }
    static uint32_t current(const void* key) {
        for (const auto& s : slots()) {
            if (s.key == key) return s.depth;
        }
        return 0;
    }
    static void enter(const void* key) {
        for (auto& s : slots()) {
            if (s.key == key) {
                ++s.depth;
                return;
            }
        }
        slots().push_back(Slot{key, 1});
    }
    static void leave(const void* key) {
        auto& v = slots();
        for (size_t i = 0; i < v.size(); ++i) {
            if (v[i].key == key) {
                if (--v[i].depth == 0) {
                    v[i] = v.back();
                    v.pop_back();
                }
                return;
            }
        }
    }
};

struct StackCallbackTag {};
struct UdpSinkCallbackTag {};

bool is_icmp_echo_addr_allowed(const IpAddr& src_ip, const IpAddr& dst_ip) {
    if (!src_ip.valid() || src_ip.family != dst_ip.family) return false;
    if (src_ip.is_v4()) {
        const uint32_t s = src_ip.to_v4_host_u32();
        const uint32_t d = dst_ip.to_v4_host_u32();
        if ((s >> 24) == 0 || (s & 0xF0000000u) == 0xE0000000u || s == 0xFFFFFFFFu) {
            return false;
        }
        if (d == 0 || (d & 0xF0000000u) == 0xE0000000u || d == 0xFFFFFFFFu) {
            return false;
        }
        return true;
    }
    static constexpr std::array<uint8_t, 16> kZeroV6{};
    if (src_ip.bytes == kZeroV6 || dst_ip.bytes == kZeroV6) return false;
    if (src_ip.bytes[0] == 0xFFu || dst_ip.bytes[0] == 0xFFu) return false;
    return true;
}

inline bool seq_lt(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) < 0;
}
inline bool seq_le(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) <= 0;
}
inline bool seq_gt(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) > 0;
}
inline bool seq_ge(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) >= 0;
}

uint16_t compute_max_mss(uint16_t mtu, bool is_v4) {
    const size_t hdr = (is_v4 ? 20u : 40u) + 20u;
    const uint16_t raw = (mtu > hdr) ? static_cast<uint16_t>(mtu - hdr) : uint16_t(1200);
    return std::max<uint16_t>(128u, raw);
}

uint16_t clamp_peer_mss(uint16_t peer_mss, uint16_t max_mss) {
    const uint16_t safe_max = std::max<uint16_t>(128u, max_mss);
    const uint16_t min_mss = std::min<uint16_t>(536u, safe_max);
    return std::clamp<uint16_t>(peer_mss, min_mss, safe_max);
}

uint32_t random_u32() {
    uint32_t v = 0;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v)) != 1) {
        v = 0x12345678u;
    }
    return v;
}

uint32_t ones_complement_add(const uint8_t* data, size_t len, uint32_t sum = 0) {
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
    return sum + static_cast<uint32_t>(acc);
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
    const size_t ip_hdr_len = src_ip.is_v4() ? 20 : 40;
    const size_t actual_opt_len = (opt_data != nullptr) ? opt_len : 0;
    const size_t padded_opts = (actual_opt_len + 3) & ~size_t(3);
    const size_t tcp_hdr_len = 20 + padded_opts;
    const size_t actual_payload_len = (payload != nullptr) ? payload_len : 0;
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

struct ParsedIpPacket {
    IpAddr src{};
    IpAddr dst{};
    uint8_t proto{0};
    const uint8_t* l4{nullptr};
    size_t l4_len{0};
};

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
                if (offset + 8 > total) return std::nullopt;
                // RFC 8200 §4.4 / RFC 5095: reject Routing Headers with Segments Left > 0.
                if (next_hdr == 43 && data[offset + 3] != 0) return std::nullopt;
                size_t ext_len = (static_cast<size_t>(data[offset + 1]) + 1) * 8;
                if (offset + ext_len > total) return std::nullopt;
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

struct SackBlock {
    uint32_t left{0};
    uint32_t right{0};
};

struct ParsedTcpSegment {
    uint16_t src_port{0};
    uint16_t dst_port{0};
    uint32_t seq{0};
    uint32_t ack{0};
    uint8_t flags{0};
    uint16_t window{0};
    std::optional<uint16_t> mss;
    std::optional<uint8_t> ws_shift;
    bool sack_permitted{false};
    std::array<SackBlock, 4> sack_blocks{};
    uint8_t sack_block_count{0};
    const uint8_t* payload{nullptr};
    size_t payload_len{0};
};

std::optional<ParsedTcpSegment> parse_tcp_segment(const IpAddr& src_ip,
                                                  const IpAddr& dst_ip,
                                                  const uint8_t* l4,
                                                  size_t l4_len) {
    if (l4 == nullptr || l4_len < 20) return std::nullopt;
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

    // Parse TCP options (MSS=2, WS=3).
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

}  // namespace

// ---------------------------------------------------------------- IpAddr ---

std::optional<IpAddr> IpAddr::parse(const std::string& text) {
    IpAddr addr;
    in_addr v4{};
    if (::inet_pton(AF_INET, text.c_str(), &v4) == 1) {
        addr.family = 4;
        std::memcpy(addr.bytes.data(), &v4, 4);
        return addr;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
        addr.family = 6;
        std::memcpy(addr.bytes.data(), &v6, 16);
        return addr;
    }
    return std::nullopt;
}

IpAddr IpAddr::from_v4_host_u32(uint32_t host_order_ip) {
    IpAddr addr;
    addr.family = 4;
    addr.bytes[0] = static_cast<uint8_t>((host_order_ip >> 24) & 0xFFu);
    addr.bytes[1] = static_cast<uint8_t>((host_order_ip >> 16) & 0xFFu);
    addr.bytes[2] = static_cast<uint8_t>((host_order_ip >> 8) & 0xFFu);
    addr.bytes[3] = static_cast<uint8_t>(host_order_ip & 0xFFu);
    return addr;
}

uint32_t IpAddr::to_v4_host_u32() const {
    return (uint32_t(bytes[0]) << 24) | (uint32_t(bytes[1]) << 16) |
           (uint32_t(bytes[2]) << 8) | uint32_t(bytes[3]);
}

std::string IpAddr::to_string() const {
    if (family == 4) {
        char buf[INET_ADDRSTRLEN] = {0};
        if (::inet_ntop(AF_INET, bytes.data(), buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    } else if (family == 6) {
        char buf[INET6_ADDRSTRLEN] = {0};
        if (::inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    }
    return {};
}

std::optional<IpCidr> IpCidr::parse(const std::string& text) {
    auto slash = text.find('/');
    std::string ip_part = (slash == std::string::npos) ? text : text.substr(0, slash);
    auto ip = IpAddr::parse(ip_part);
    if (!ip.has_value()) return std::nullopt;

    int max_prefix = ip->is_v4() ? 32 : 128;
    int prefix = max_prefix;
    if (slash != std::string::npos) {
        std::string pstr = text.substr(slash + 1);
        if (pstr.empty()) return std::nullopt;
        for (char c : pstr) {
            if (c < '0' || c > '9') return std::nullopt;
        }
        try {
            prefix = std::stoi(pstr);
        } catch (...) {
            return std::nullopt;
        }
        if (prefix < 0 || prefix > max_prefix) return std::nullopt;
    }

    IpCidr cidr;
    cidr.network.family = ip->family;
    cidr.prefix = prefix;
    int full_bytes = prefix / 8;
    int rem_bits = prefix % 8;
    if (full_bytes > 0) {
        std::memcpy(cidr.network.bytes.data(), ip->bytes.data(), static_cast<size_t>(full_bytes));
    }
    if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
        cidr.network.bytes[static_cast<size_t>(full_bytes)] =
            static_cast<uint8_t>(ip->bytes[static_cast<size_t>(full_bytes)] & mask);
    }
    return cidr;
}

bool IpCidr::contains(const IpAddr& addr) const {
    if (addr.family != network.family || !addr.valid()) return false;
    int full_bytes = prefix / 8;
    int rem_bits = prefix % 8;
    if (full_bytes > 0 &&
        std::memcmp(addr.bytes.data(), network.bytes.data(), static_cast<size_t>(full_bytes)) != 0) {
        return false;
    }
    if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
        if ((addr.bytes[static_cast<size_t>(full_bytes)] & mask) !=
            network.bytes[static_cast<size_t>(full_bytes)]) {
            return false;
        }
    }
    return true;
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
    const size_t ip_hdr_len = src_ip.is_v4() ? 20 : 40;
    const size_t actual_payload_len = (payload != nullptr) ? payload_len : 0;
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

// ------------------------------------------------------------ WorkerReaper ---

void WorkerReaper::begin_shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    shutdown_ = true;
}

bool WorkerReaper::spawn(std::function<void()> fn) {
    reap_finished();
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutdown_) return false;
    auto entry = std::make_shared<Entry>();
    entry->thread = std::thread([entry, task = std::move(fn)]() mutable {
        task();
        entry->done.store(true, std::memory_order_release);
    });
    workers_.push_back(std::move(entry));
    return true;
}

void WorkerReaper::reap_finished() {
    std::vector<std::shared_ptr<Entry>> finished;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                finished.push_back(std::move(*it));
                it = workers_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& e : finished) {
        if (e->thread.joinable()) {
            e->thread.join();
        }
    }
}

void WorkerReaper::join_all() {
    std::vector<std::shared_ptr<Entry>> remaining;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        shutdown_ = true;
        remaining.swap(workers_);
    }
    for (auto& e : remaining) {
        if (e->thread.joinable()) {
            e->thread.join();
        }
    }
}

// ------------------------------------------------------------- StackCore ---

struct UserSpaceStack::StackCore {
    StackCore(uint16_t initial_mtu, SendPacketFn send_cb, NewFlowFn new_flow_cb)
        : mtu(initial_mtu),
          has_new_flow_handler(static_cast<bool>(new_flow_cb)),
          send_fn(send_cb ? std::make_shared<const SendPacketFn>(std::move(send_cb)) : nullptr),
          new_flow_fn(new_flow_cb ? std::make_shared<const NewFlowFn>(std::move(new_flow_cb))
                                  : nullptr) {}

    bool is_closed() const noexcept {
        return closed.load(std::memory_order_acquire);
    }

    bool accepts_passive_flows() const noexcept {
        return has_new_flow_handler && !is_closed();
    }

    uint16_t current_mtu() const noexcept {
        return mtu.load(std::memory_order_relaxed);
    }

    bool ensure_reactor_locked() {
        if (!reactor) {
            try {
                reactor = IpStackRelayReactor::acquire(this);
            } catch (const std::system_error&) {
                return false;
            }
        }
        return true;
    }

    void send_packet(uint64_t peer_id, std::vector<uint8_t> pkt) {
        if (is_closed()) return;
        std::shared_ptr<const SendPacketFn> fn;
        {
            std::lock_guard<std::mutex> lock(sink_mu);
            if (is_closed() || sinks_detached || !send_fn) return;
            fn = send_fn;
            ++inflight_callbacks;
        }
        ReentrantDepthTracker<StackCallbackTag>::enter(this);
        struct Guard {
            StackCore* self;
            ~Guard() {
                ReentrantDepthTracker<StackCallbackTag>::leave(self);
                std::lock_guard<std::mutex> lock(self->sink_mu);
                --self->inflight_callbacks;
                self->sink_cv.notify_all();
            }
        } guard{this};
        (*fn)(peer_id, std::move(pkt));
    }

    void dispatch_new_flow(uint64_t peer_id, Destination dest,
                           std::shared_ptr<TunnelStream> stream) {
        if (is_closed()) {
            if (stream) stream->abort();
            return;
        }
        std::shared_ptr<const NewFlowFn> fn;
        {
            std::lock_guard<std::mutex> lock(sink_mu);
            if (is_closed() || sinks_detached || !new_flow_fn) {
                fn.reset();
            } else {
                fn = new_flow_fn;
                ++inflight_callbacks;
            }
        }
        if (!fn) {
            if (stream) stream->abort();
            return;
        }
        ReentrantDepthTracker<StackCallbackTag>::enter(this);
        struct Guard {
            StackCore* self;
            ~Guard() {
                ReentrantDepthTracker<StackCallbackTag>::leave(self);
                std::lock_guard<std::mutex> lock(self->sink_mu);
                --self->inflight_callbacks;
                self->sink_cv.notify_all();
            }
        } guard{this};
        (*fn)(peer_id, std::move(dest), std::move(stream));
    }

    void detach_sinks_and_wait() {
        std::unique_lock<std::mutex> lock(sink_mu);
        sinks_detached = true;
        send_fn.reset();
        new_flow_fn.reset();
        const uint32_t self_depth = ReentrantDepthTracker<StackCallbackTag>::current(this);
        sink_cv.wait(lock, [&] { return inflight_callbacks <= self_depth; });
    }

    void prune_recent_client_tcp_locked(std::chrono::steady_clock::time_point now) {
        while (!recent_tcp_tuples.empty() &&
               (now - recent_tcp_tuples.front().second) >= std::chrono::milliseconds(kTimeWaitMs)) {
            recent_tcp_tuples.pop_front();
        }
    }

    void record_recent_client_tcp_locked(const FlowTuple& tuple) {
        if (tuple.peer_id != 0) return;
        const auto now = std::chrono::steady_clock::now();
        prune_recent_client_tcp_locked(now);
        if (recent_tcp_tuples.size() >= kMaxRecentClientTuples) {
            recent_tcp_tuples.pop_front();
        }
        recent_tcp_tuples.emplace_back(tuple, now);
    }

    bool is_recent_client_tcp_locked(const FlowTuple& tuple) const {
        for (const auto& entry : recent_tcp_tuples) {
            if (entry.first == tuple) return true;
        }
        return false;
    }

    void erase_tcp_locked(std::map<FlowTuple, std::shared_ptr<TcpConn>>::iterator it) {
        const uint64_t pid = it->first.peer_id;
        if (pid == 0) {
            record_recent_client_tcp_locked(it->first);
        }
        tcp_conns.erase(it);
        auto cit = tcp_count_by_peer.find(pid);
        if (cit != tcp_count_by_peer.end()) {
            if (cit->second <= 1) {
                tcp_count_by_peer.erase(cit);
            } else {
                --cit->second;
            }
        }
    }

    void erase_udp_locked(std::map<FlowTuple, std::shared_ptr<UdpFlow>>::iterator it) {
        const uint64_t pid = it->first.peer_id;
        udp_flows.erase(it);
        auto cit = udp_count_by_peer.find(pid);
        if (cit != udp_count_by_peer.end()) {
            if (cit->second <= 1) {
                udp_count_by_peer.erase(cit);
            } else {
                --cit->second;
            }
        }
    }

    void erase_tcp_if_same(const FlowTuple& tuple, const TcpConn* expected) {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = tcp_conns.find(tuple);
        if (it != tcp_conns.end() && it->second.get() == expected) {
            erase_tcp_locked(it);
        }
    }

    void erase_udp_if_same(const FlowTuple& tuple, const UdpFlow* expected) {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = udp_flows.find(tuple);
        if (it != udp_flows.end() && it->second.get() == expected) {
            erase_udp_locked(it);
        }
    }

    uint16_t allocate_ephemeral_port_locked(const IpAddr& local_ip,
                                            const IpAddr& target_ip,
                                            uint16_t target_port,
                                            bool is_tcp) {
        if (is_tcp) {
            prune_recent_client_tcp_locked(std::chrono::steady_clock::now());
        }
        for (int pass = 0; pass < (is_tcp ? 2 : 1); ++pass) {
            for (uint32_t tries = 0; tries < 32768; ++tries) {
                const uint16_t port = next_ephemeral;
                next_ephemeral = (next_ephemeral == 65535)
                                     ? uint16_t(32768)
                                     : static_cast<uint16_t>(next_ephemeral + 1);
                const FlowTuple tuple{0, target_ip, target_port, local_ip, port};
                if (is_tcp) {
                    if (tcp_conns.find(tuple) != tcp_conns.end()) continue;
                    if (pass == 0 && is_recent_client_tcp_locked(tuple)) continue;
                    return port;
                } else {
                    if (udp_flows.find(tuple) == udp_flows.end()) return port;
                }
            }
        }
        return 0;
    }

    void reclaim_tcp_slot_locked();
    void reclaim_udp_slot_locked(SmallVec<std::shared_ptr<UdpFlow>, 8>& evicted);

    std::atomic<uint16_t> mtu{1420};
    std::atomic<uint16_t> next_ip_id{1};
    std::atomic<bool> closed{false};
    const bool has_new_flow_handler{false};

    std::mutex sink_mu;
    std::condition_variable sink_cv;
    std::shared_ptr<const SendPacketFn> send_fn;
    std::shared_ptr<const NewFlowFn> new_flow_fn;
    size_t inflight_callbacks{0};
    bool sinks_detached{false};

    mutable std::mutex mutex;
    std::shared_ptr<IpStackRelayReactor> reactor;
    uint16_t next_ephemeral{32768};
    std::map<FlowTuple, std::shared_ptr<TcpConn>> tcp_conns;
    std::map<FlowTuple, std::shared_ptr<UdpFlow>> udp_flows;
    std::unordered_map<uint64_t, size_t> tcp_count_by_peer;
    std::unordered_map<uint64_t, size_t> udp_count_by_peer;
    std::deque<std::pair<FlowTuple, std::chrono::steady_clock::time_point>> recent_tcp_tuples;
};

// --------------------------------------------------------------- UdpFlow ---

class UserSpaceStack::UdpFlow : public IpStackRelayReactor::Flow {
public:
    UdpFlow(std::shared_ptr<StackCore> core, FlowTuple tuple)
        : core_(std::move(core)),
          tuple_(tuple),
          last_active_ns_(relay_ns()),
          idle_timeout_ns_(int64_t(kUdpIdleSeconds) * 1000000000LL) {
        timeout_ns = int64_t(kUdpIdleSeconds) * 1000000000LL;
    }

    using Reactor = IpStackRelayReactor;
    bool adopt(const std::shared_ptr<UdpFlow>& self, int fd, const TrafficCounters& stats,
               int idle, const uint8_t* initial, size_t size) {
        std::lock_guard table_lock(core_->mutex);
        auto it = core_->udp_flows.find(tuple_);
        if (core_->is_closed() || it == core_->udp_flows.end() || it->second != self) {
            return false;
        }
        std::lock_guard lock(mutex_);
        if (closed_.load(std::memory_order_relaxed) || is_adopted() ||
            !core_->ensure_reactor_locked() || !Reactor::nonblocking(fd)) {
            return false;
        }
        counters.handles = stats;
        const int64_t eff_idle_ns =
            int64_t(idle > 0 ? idle : kUdpIdleSeconds) * 1000000000LL;
        timeout_ns = eff_idle_ns;
        idle_timeout_ns_.store(eff_idle_ns, std::memory_order_relaxed);
        if (size) send_datagram(fd, initial, size);
        for (auto& pkt : rx_queue_) send_datagram(fd, pkt.data(), pkt.size());
        rx_queue_.clear();
        adopted_fd_.store(fd);
        // An enqueue may already have released the table lock. Publish the
        // descriptor and counters before it can take the direct-send path.
        adopted.store(true, std::memory_order_release);
        core_->reactor->add(core_.get(), tuple_.peer_id, fd, self);
        return true;
    }

    void send_datagram(int fd, const uint8_t* data, size_t size) {
        ssize_t n;
        do n = ::send(fd, data, size, MSG_DONTWAIT | MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
        if (n > 0) counters.add_up(n);
    }

    bool set_datagram_sink(TunnelStream::DatagramSinkFn sink) {
        std::unique_lock<std::mutex> lock(mutex_);
        const uint32_t self_depth = ReentrantDepthTracker<UdpSinkCallbackTag>::current(this);
        if (!sink) {
            ++sink_epoch_;
            datagram_sink_.reset();
            sink_cv_.wait(lock, [&] { return sink_inflight_ <= self_depth; });
            return !closed_.load(std::memory_order_relaxed) && !is_adopted() &&
                   !core_->is_closed();
        }
        if (closed_.load(std::memory_order_relaxed) || is_adopted() || core_->is_closed()) {
            return false;
        }
        sink_cv_.wait(lock, [&] { return sink_inflight_ <= self_depth; });
        if (closed_.load(std::memory_order_relaxed) || is_adopted() || core_->is_closed()) {
            return false;
        }
        const uint64_t my_epoch = ++sink_epoch_;
        datagram_sink_ = std::make_shared<const TunnelStream::DatagramSinkFn>(std::move(sink));
        sink_draining_ = true;
        ++sink_inflight_;

        struct DrainGuard {
            UdpFlow* self;
            std::unique_lock<std::mutex>& lk;
            ~DrainGuard() {
                if (!lk.owns_lock()) lk.lock();
                self->sink_draining_ = false;
                if (--self->sink_inflight_ == 0) {
                    self->sink_cv_.notify_all();
                } else {
                    self->sink_cv_.notify_all();
                }
            }
        } drain_guard{this, lock};

        while (!closed_.load(std::memory_order_relaxed) && datagram_sink_ &&
               sink_epoch_ == my_epoch && !rx_queue_.empty()) {
            std::deque<std::vector<uint8_t>> batch;
            batch.swap(rx_queue_);
            auto fn = datagram_sink_;
            lock.unlock();
            ReentrantDepthTracker<UdpSinkCallbackTag>::enter(this);
            struct CallDepthGuard {
                UdpFlow* self;
                ~CallDepthGuard() {
                    ReentrantDepthTracker<UdpSinkCallbackTag>::leave(self);
                }
            } depth_guard{this};
            for (const auto& pkt : batch) {
                (*fn)(pkt.data(), pkt.size());
            }
            lock.lock();
        }
        return true;
    }

    void enqueue(const uint8_t* data, size_t size) {
        if (closed_.load(std::memory_order_acquire) || core_->is_closed()) return;
        last_active_ns_.store(relay_ns(), std::memory_order_relaxed);
        if (!is_adopted()) {
            std::shared_ptr<const TunnelStream::DatagramSinkFn> sink_ref;
            {
                std::lock_guard lock(mutex_);
                if (closed_.load(std::memory_order_relaxed) || core_->is_closed()) return;
                if (!is_adopted()) {
                    if (datagram_sink_ && !sink_draining_) {
                        sink_ref = datagram_sink_;
                        ++sink_inflight_;
                    } else {
                        if (rx_queue_.size() < 512) rx_queue_.emplace_back(data, data + size);
                        if (!sink_draining_) cv_.notify_all();
                        return;
                    }
                }
            }
            if (sink_ref) {
                ReentrantDepthTracker<UdpSinkCallbackTag>::enter(this);
                struct InflightGuard {
                    UdpFlow* self;
                    ~InflightGuard() {
                        ReentrantDepthTracker<UdpSinkCallbackTag>::leave(self);
                        std::lock_guard<std::mutex> lk(self->mutex_);
                        --self->sink_inflight_;
                        self->sink_cv_.notify_all();
                    }
                } guard{this};
                (*sink_ref)(data, size);
                return;
            }
        }
        // A close invalidates the fd before checking the number of borrowers.
        // These operations are sequentially consistent across both atomics.
        borrowers_.fetch_add(1);
        int fd = adopted_fd_.load();
        if (fd >= 0) send_datagram(fd, data, size);
        borrowers_.fetch_sub(1);
    }

    int ready(int events, int64_t available, AlignedRawBuf& scratch) override {
        if (closed_.load(std::memory_order_acquire) || core_->is_closed()) return Reactor::Done;
        if (relay_ns() - last_active_ns_.load(std::memory_order_relaxed) > timeout_ns) {
            return Reactor::Failed;
        }
        if (events & Reactor::Read) {
            scratch.ensure_capacity(65536);
            for (int i = 0; i < 32 && !closed_.load(std::memory_order_relaxed); ++i) {
                ssize_t n = ::recv(adopted_fd_.load(), scratch.data(), 65536, MSG_DONTWAIT);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    return Reactor::Failed;
                }
                if (n > 0) {
                    write(scratch.data(), size_t(n));
                    counters.add_down(n);
                }
                if (available >= 0 && (available -= n) <= 0) break;
            }
        }
        if (events & Reactor::Failed) return Reactor::Failed;
        return Reactor::Read;
    }

    void retire(bool error) override {
        adopted_fd_.store(-1);
        while (borrowers_.load() != 0) std::this_thread::yield();
        close(error, /*unregister_from_table=*/true);
    }

    size_t read(uint8_t* buffer, size_t capacity) {
        std::unique_lock<std::mutex> lock(mutex_);
        const int64_t wait_ns = idle_timeout_ns_.load(std::memory_order_relaxed);
        bool ready = cv_.wait_for(lock, std::chrono::nanoseconds(wait_ns), [&] {
            return !rx_queue_.empty() || closed_.load(std::memory_order_relaxed) ||
                   core_->is_closed();
        });
        if (!rx_queue_.empty()) {
            auto& front = rx_queue_.front();
            size_t n = std::min(capacity, front.size());
            if (n > 0 && buffer != nullptr) {
                std::memcpy(buffer, front.data(), n);
            }
            rx_queue_.pop_front();
            if (rx_queue_.empty() && closed_.load(std::memory_order_relaxed)) {
                std::deque<std::vector<uint8_t>>().swap(rx_queue_);
            }
            last_active_ns_.store(relay_ns(), std::memory_order_relaxed);
            return n;
        }
        if (!ready) {
            closed_.store(true, std::memory_order_release);
            return 0;
        }
        if (aborted_ || core_->is_closed()) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return 0;
    }

    size_t write(const uint8_t* data, size_t length) {
        if (closed_.load(std::memory_order_acquire) || core_->is_closed()) {
            throw OpenError(OpenError::Kind::Transport);
        }
        last_active_ns_.store(relay_ns(), std::memory_order_relaxed);
        const size_t ip_overhead = (tuple_.dst_ip.is_v4() ? 20 : 40) + 8;
        const uint16_t cur_mtu = core_->current_mtu();
        const size_t max_payload = cur_mtu > ip_overhead ? (cur_mtu - ip_overhead) : 1200;
        if (length > max_payload) {
            // Oversized UDP datagram beyond tunnel MTU: drop silently.
            return length;
        }
        const uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
        auto pkt = build_udp_ip_packet(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       data, length, ip_id);
        core_->send_packet(tuple_.peer_id, std::move(pkt));
        return length;
    }

    void close_internal(bool abort_flag) {
        std::unique_lock<std::mutex> lock(mutex_);
        closed_.store(true, std::memory_order_release);
        ++sink_epoch_;
        datagram_sink_.reset();
        if (abort_flag) {
            aborted_ = true;
            std::deque<std::vector<uint8_t>>().swap(rx_queue_);
        } else if (rx_queue_.empty()) {
            std::deque<std::vector<uint8_t>>().swap(rx_queue_);
        }
        cv_.notify_all();
        const uint32_t self_depth = ReentrantDepthTracker<UdpSinkCallbackTag>::current(this);
        sink_cv_.wait(lock, [&] { return sink_inflight_ <= self_depth; });
    }

    void close(bool abort_flag, bool unregister_from_table = true) {
        close_internal(abort_flag);
        if (unregister_from_table) {
            core_->erase_udp_if_same(tuple_, this);
        }
    }

    bool is_expired(std::chrono::steady_clock::time_point now) const noexcept {
        if (closed_.load(std::memory_order_acquire)) return true;
        return relay_ns(now) - last_active_ns_.load(std::memory_order_relaxed) >
               idle_timeout_ns_.load(std::memory_order_relaxed);
    }

    bool should_prune(std::chrono::steady_clock::time_point now) {
        if (closed_.load(std::memory_order_acquire)) return true;
        if (!is_expired(now)) return false;
        close_internal(true);
        return true;
    }

private:
    std::shared_ptr<StackCore> core_;
    FlowTuple tuple_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::condition_variable sink_cv_;
    std::deque<std::vector<uint8_t>> rx_queue_;
    std::shared_ptr<const TunnelStream::DatagramSinkFn> datagram_sink_;
    uint64_t sink_epoch_{0};
    size_t sink_inflight_{0};
    bool sink_draining_{false};
    std::atomic<int64_t> last_active_ns_;
    std::atomic<int64_t> idle_timeout_ns_;
    std::atomic<int> adopted_fd_{-1};
    std::atomic<unsigned> borrowers_{0};
    std::atomic<bool> closed_{false};
    bool aborted_{false};
};

class UserSpaceStack::UdpFlowStream : public TunnelStream {
public:
    UdpFlowStream(std::shared_ptr<UdpFlow> flow, bool close_on_destroy)
        : flow_(std::move(flow)), close_on_destroy_(close_on_destroy) {}

    ~UdpFlowStream() override {
        auto flow = flow_;
        if (close_on_destroy_ && flow && !flow->is_adopted()) {
            flow->close(false);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        auto flow = flow_;
        return flow->read(buffer, capacity);
    }
    size_t write(const uint8_t* data, size_t length) override {
        auto flow = flow_;
        return flow->write(data, length);
    }
    void report_connect(bool ok) override {
        if (!ok) {
            auto flow = flow_;
            flow->close(true);
        }
    }
    bool is_adopted() const override {
        auto flow = flow_;
        return flow->is_adopted();
    }
    bool set_datagram_sink(DatagramSinkFn sink) override {
        auto flow = flow_;
        return flow->set_datagram_sink(std::move(sink));
    }
    bool try_adopt_native_udp_fd(int fd, const TrafficCounters& stats, int idle,
                                  const uint8_t* first, size_t size) override {
        auto flow = flow_;
        return flow->adopt(flow, fd, stats, idle, first, size);
    }
    void finish_downlink() override {
        auto flow = flow_;
        if (flow->is_adopted()) return;
        flow->close(false);
    }
    void abort() override {
        auto flow = flow_;
        flow->close(true);
    }

private:
    std::shared_ptr<UdpFlow> flow_;
    bool close_on_destroy_{false};
};

// --------------------------------------------------------------- TcpConn ---

class UserSpaceStack::TcpConn : public IpStackRelayReactor::Flow {
public:
    enum class State {
        SynReceived,
        SynSent,
        Established,
        CloseWait,
        FinWait,
        LastAck,
        TimeWait,
        Closed,
    };

    struct TxSeg {
        uint32_t seq{0};
        uint8_t flags{0};
        std::vector<uint8_t> payload;
        size_t offset{0};
        std::chrono::steady_clock::time_point sent_at{};
        uint32_t rto_ms{kInitialRtoMs};
        int retries{0};
        bool sacked{false};
        bool coalesced{false};

        const uint8_t* payload_data() const { return payload.data() + offset; }
        size_t payload_len() const { return payload.size() - offset; }
        size_t seq_len() const {
            return payload_len() + ((flags & kTcpFin) ? 1u : 0u);
        }
    };

    struct OooSeg {
        uint32_t seq{0};
        std::vector<uint8_t> payload;
        bool has_fin{false};
    };

    // Server-side constructor (from incoming SYN): sends SYN|ACK immediately
    // and waits in `SynReceived` until the peer's ACK completes the 3-way
    // handshake before spawning an Outbound flow (prevents SYN flood thread exhaustion).
    static std::shared_ptr<TcpConn> create_server(std::shared_ptr<StackCore> core,
                                                  const FlowTuple& tuple,
                                                  const ParsedTcpSegment& syn,
                                                  std::vector<uint8_t>& out_syn_ack_pkt) {
        const uint16_t cur_mtu = core->current_mtu();
        auto conn = std::shared_ptr<TcpConn>(new TcpConn(std::move(core), tuple));
        const uint16_t max_mss = compute_max_mss(cur_mtu, tuple.dst_ip.is_v4());
        conn->local_mss_ = max_mss;
        conn->peer_mss_ = syn.mss.has_value()
                              ? clamp_peer_mss(*syn.mss, max_mss)
                              : max_mss;
        if (syn.ws_shift.has_value()) {
            conn->use_ws_ = true;
            conn->snd_ws_ = *syn.ws_shift;
            conn->rcv_ws_ = kDefaultRcvWsShift;
        }
        conn->use_sack_ = syn.sack_permitted;
        conn->irs_ = syn.seq;
        conn->rcv_nxt_ = syn.seq + 1;
        conn->iss_ = random_u32();
        conn->snd_una_ = conn->iss_;
        conn->snd_nxt_ = conn->iss_ + 1;
        conn->snd_wl1_ = syn.seq;
        conn->snd_wl2_ = conn->iss_;
        conn->has_snd_wl_ = false;
        conn->peer_wnd_ = std::max<uint32_t>(syn.window, conn->peer_mss_);
        conn->state_ = State::SynReceived;
        conn->dispatched_ = false;
        auto now = std::chrono::steady_clock::now();
        conn->syn_created_at_ = now;
        conn->syn_sent_at_ = now;
        conn->syn_rto_ms_ = kInitialRtoMs;
        conn->syn_retries_ = 0;
        out_syn_ack_pkt = conn->build_syn_packet_locked(true);
        return conn;
    }

    // Client-side constructor (active open).
    static std::shared_ptr<TcpConn> create_client(std::shared_ptr<StackCore> core,
                                                  const FlowTuple& tuple,
                                                  std::vector<uint8_t>& out_syn_pkt) {
        const uint16_t cur_mtu = core->current_mtu();
        auto conn = std::shared_ptr<TcpConn>(new TcpConn(std::move(core), tuple));
        const uint16_t max_mss = compute_max_mss(cur_mtu, tuple.dst_ip.is_v4());
        conn->local_mss_ = max_mss;
        conn->peer_mss_ = max_mss;
        conn->use_ws_ = true;
        conn->rcv_ws_ = kDefaultRcvWsShift;
        conn->snd_ws_ = 0;
        conn->use_sack_ = true;
        conn->iss_ = random_u32();
        conn->snd_una_ = conn->iss_;
        conn->snd_nxt_ = conn->iss_ + 1;
        conn->state_ = State::SynSent;
        conn->dispatched_ = true;
        auto now = std::chrono::steady_clock::now();
        conn->syn_created_at_ = now;
        conn->syn_sent_at_ = now;
        conn->syn_rto_ms_ = 250;
        conn->syn_retries_ = 0;
        out_syn_pkt = conn->build_syn_packet_locked(false);
        return conn;
    }

    bool is_closed_state() {
        std::lock_guard<std::mutex> lock(mutex_);
        return state_ == State::Closed;
    }

    bool is_timewait_state(std::chrono::steady_clock::time_point* out_closed_at = nullptr) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != State::TimeWait) return false;
        if (out_closed_at != nullptr) *out_closed_at = closed_at_;
        return true;
    }

    bool is_closed_or_timewait() {
        std::lock_guard<std::mutex> lock(mutex_);
        return state_ == State::Closed || state_ == State::TimeWait;
    }

    bool wait_client_connected(int timeout_ms) {
        std::unique_lock<std::mutex> lock(mutex_);
        connect_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [&] {
            return state_ == State::Established || state_ == State::CloseWait ||
                   state_ == State::Closed || aborted_ || core_->is_closed();
        });
        if ((state_ == State::Established || state_ == State::CloseWait) &&
            !aborted_ && !core_->is_closed()) {
            return true;
        }
        mark_aborted_locked();
        return false;
    }

    void report_connect(bool ok) {
        if (ok) return;  // 3-way handshake already completed before Outbound dispatch.
        abort(/*send_rst=*/true, /*unregister_from_table=*/true);
    }

    using Reactor = IpStackRelayReactor;
    bool adopt(const std::shared_ptr<TcpConn>& self, int fd, const TrafficCounters& stats,
               int idle, const uint8_t* initial, size_t size) {
        std::lock_guard table_lock(core_->mutex);
        auto it = core_->tcp_conns.find(tuple_);
        if (core_->is_closed() || it == core_->tcp_conns.end() || it->second != self) {
            return false;
        }
        std::lock_guard lock(mutex_);
        if (aborted_ || is_adopted() ||
            (state_ != State::Established && state_ != State::CloseWait) ||
            !core_->ensure_reactor_locked() || !Reactor::nonblocking(fd)) {
            return false;
        }
        counters.handles = stats;
        const int eff_idle = (idle > 0) ? idle : kTcpIdleSeconds;
        timeout_ns = int64_t(eff_idle) * 1000000000LL;
        idle_timeout_ = std::chrono::seconds(eff_idle);
        if (size) {
            std::vector<uint8_t> queued(rcv_buf_.size());
            if (!queued.empty()) rcv_buf_.pop(queued.data(), queued.size());
            rcv_buf_.append(initial, size);
            rcv_buf_.append(queued.data(), queued.size());
        }
        adopted_fd_ = fd;
        drain_locked();
        adopted.store(true, std::memory_order_release);
        core_->reactor->add(core_.get(), tuple_.peer_id, fd, self);
        return true;
    }

    void deliver_locked(const uint8_t* p, size_t n) {
        if (adopted_fd_ >= 0 && rcv_buf_.empty() && !io_error_) {
            ssize_t sent;
            do sent = ::send(adopted_fd_, p, n, MSG_DONTWAIT | MSG_NOSIGNAL);
            while (sent < 0 && errno == EINTR);
            if (sent > 0) {
                counters.add_up(sent);
                p += sent;
                n -= sent;
            } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                io_error_ = true;
                return;
            }
        } else if (parked_ && rcv_buf_.empty()) {
            auto direct = std::min(n, parked_cap_ - parked_n_);
            std::memcpy(parked_ + parked_n_, p, direct);
            parked_n_ += direct;
            p += direct;
            n -= direct;
        }
        rcv_buf_.append(p, n);
    }

    void shutdown_if_drained_locked() {
        if (!write_eof_ && peer_eof_ && rcv_buf_.empty()) {
            ::shutdown(adopted_fd_, SHUT_WR);
            write_eof_ = true;
        }
    }

    void drain_locked() {
        while (!rcv_buf_.empty()) {
            iovec spans[2];
            msghdr msg{};
            msg.msg_iov = spans;
            msg.msg_iovlen = rcv_buf_.readable_iov(spans);
            ssize_t n = ::sendmsg(adopted_fd_, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n > 0) {
                counters.add_up(n);
                rcv_buf_.consume(n);
                last_active_ = std::chrono::steady_clock::now();
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) io_error_ = true;
                break;
            }
        }
        shutdown_if_drained_locked();
    }

    size_t effective_mss_locked() const {
        return std::max<size_t>(1u, std::min<size_t>(peer_mss_, local_mss_));
    }

    bool can_coalesce_tail_locked() const {
        if (tx_unacked_.empty()) return false;
        const auto& tail = tx_unacked_.back();
        return !(tail.flags & kTcpFin) && !tail.sacked && tail.retries == 0 &&
               tail.seq + static_cast<uint32_t>(tail.payload_len()) == snd_nxt_ &&
               tail.payload_len() < effective_mss_locked();
    }

    size_t tx_segment_capacity_bytes_locked() const {
        const size_t eff_mss = effective_mss_locked();
        size_t cap = 0;
        if (can_coalesce_tail_locked()) {
            cap += eff_mss - tx_unacked_.back().payload_len();
        }
        if (tx_unacked_.size() < kMaxTxSegments) {
            const size_t free_segs = kMaxTxSegments - tx_unacked_.size();
            const size_t seg_bytes = free_segs * static_cast<size_t>(peer_mss_);
            cap = (seg_bytes >= kMaxSndBuffer || cap > kMaxSndBuffer - seg_bytes)
                      ? kMaxSndBuffer
                      : (cap + seg_bytes);
        }
        return cap;
    }

    size_t available_locked() const {
        const size_t limit = send_budget_locked();
        if (fin_queued_ || in_flight_bytes_ >= limit) return 0;
        const size_t seg_cap = tx_segment_capacity_bytes_locked();
        if (seg_cap == 0) return 0;
        const size_t avail = std::min(limit - in_flight_bytes_, seg_cap);
        // With no outstanding ACK, allow a short advertised window or one persist byte.
        if (avail < peer_mss_ && in_flight_bytes_) return 0;
        return std::min<size_t>(avail, kReactorReadQuantum);
    }

    void refresh_locked() {
        if (adopted_fd_ < 0 || refresh_pending_ || !core_->reactor) return;
        if (aborted_ || io_error_ || (write_eof_ && fin_queued_) ||
            (!watch_write_ && !rcv_buf_.empty()) || (!watch_read_ && available_locked())) {
            refresh_pending_ = true;
            core_->reactor->refresh(token);
        }
    }

    // Only the immutable retransmission copy and the borrowed source need to
    // coexist. Finish one owned packet at a time after releasing the flow lock.
    struct PendingSegment {
        const uint8_t* data;
        uint32_t seq, ack;
        uint16_t length, window;
    };
    using Pending = SmallVec<PendingSegment, 256>;

    void emit(const Pending& packets) {
        if (core_->is_closed()) return;
        for (const auto& p : packets) {
            auto id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
            auto packet = build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                                  tuple_.src_ip, tuple_.src_port,
                                                  p.seq, p.ack, kTcpPsh | kTcpAck, p.window,
                                                  nullptr, 0, p.data, p.length, id);
            core_->send_packet(tuple_.peer_id, std::move(packet));
        }
    }

    int ready(int events, int64_t, AlignedRawBuf& scratch) override {
        Pending packets;
        std::vector<uint8_t> window_update;
        bool eof = false;
        bool failed_after_emit = false;
        {
            std::lock_guard lock(mutex_);
            refresh_pending_ = false;
            if (aborted_ || core_->is_closed()) return Reactor::Done;
            if (io_error_ || relay_ns() - relay_ns(last_active_) >= timeout_ns) {
                return Reactor::Failed;
            }
            if ((events & Reactor::Write) && !rcv_buf_.empty() && !(events & Reactor::Failed)) {
                const size_t before = available_rcv_window_locked();
                drain_locked();
                const size_t after = available_rcv_window_locked();
                if (should_send_window_update_locked(before, after)) {
                    window_update = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
                }
            }
            const size_t budget = available_locked();
            if ((events & Reactor::Read) && budget && !io_error_) {
                scratch.ensure_capacity(kReactorReadQuantum);
                ssize_t n = ::recv(adopted_fd_, scratch.data(), budget, MSG_DONTWAIT);
                if (n > 0) {
                    stage_locked(scratch.data(), size_t(n), packets);
                    counters.add_down(n);
                    if ((events & Reactor::Failed) &&
                        (size_t(n) < budget || available_locked() == 0)) {
                        failed_after_emit = true;
                    }
                } else if (!n) {
                    eof = true;
                    if (events & Reactor::Failed) failed_after_emit = true;
                } else {
                    if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                        io_error_ = true;
                    }
                    if (events & Reactor::Failed) {
                        io_error_ = true;
                    }
                }
            } else if (events & Reactor::Failed) {
                io_error_ = true;
            }
        }
        if (!window_update.empty()) core_->send_packet(tuple_.peer_id, std::move(window_update));
        emit(packets);
        if (eof && !failed_after_emit) finish_downlink_from_reactor();
        std::lock_guard lock(mutex_);
        if (failed_after_emit) io_error_ = true;
        if (io_error_) return Reactor::Failed;
        if (aborted_ || core_->is_closed() || (write_eof_ && fin_queued_)) return Reactor::Done;
        watch_read_ = available_locked() > 0;
        watch_write_ = !rcv_buf_.empty();
        return (watch_read_ ? Reactor::Read : 0) | (watch_write_ ? Reactor::Write : 0);
    }

    void finish_downlink_from_reactor() { finish_downlink(); }
    void abort_from_reactor() { abort(true, /*unregister_from_table=*/true); }
    void retire(bool error) override {
        {
            std::lock_guard lock(mutex_);
            adopted_fd_ = -1;
        }
        if (error) abort_from_reactor();
    }

    void on_segment(const ParsedTcpSegment& seg,
                    std::vector<std::vector<uint8_t>>& out_pkts,
                    bool& became_established) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto now = std::chrono::steady_clock::now();
        last_active_ = now;
        if (state_ == State::Closed) return;

        // 1. Handle SYN_SENT (Client Landing mode, RFC 9293 §3.10.7.3).
        if (state_ == State::SynSent) {
            if (seg.flags & kTcpAck) {
                if (seq_le(seg.ack, iss_) || seq_gt(seg.ack, snd_nxt_)) {
                    if (seg.flags & kTcpRst) {
                        // RFC 9293 §3.10.7.3: allow RST+ACK when SND.UNA <= SEG.ACK <= SND.NXT.
                        if (seq_le(snd_una_, seg.ack) && seq_le(seg.ack, snd_nxt_)) {
                            mark_aborted_locked();
                        }
                        return;
                    }
                    out_pkts.push_back(build_ctrl_packet_locked(seg.ack, 0, kTcpRst));
                    return;
                }
            }
            if (seg.flags & kTcpRst) {
                if ((seg.flags & kTcpAck) &&
                    seq_le(snd_una_, seg.ack) && seq_le(seg.ack, snd_nxt_)) {
                    mark_aborted_locked();
                }
                return;
            }
            if ((seg.flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck) &&
                seg.ack == snd_nxt_) {
                irs_ = seg.seq;
                rcv_nxt_ = seg.seq + 1;
                snd_una_ = seg.ack;
                if (seg.mss.has_value()) {
                    peer_mss_ = clamp_peer_mss(*seg.mss, local_mss_);
                }
                if (seg.ws_shift.has_value()) {
                    snd_ws_ = *seg.ws_shift;
                } else {
                    // Per RFC 7323 §2.2: both sides must send WS in SYN to enable scaling.
                    use_ws_ = false;
                    snd_ws_ = 0;
                    rcv_ws_ = 0;
                }
                use_sack_ = seg.sack_permitted;
                peer_wnd_ = std::max<uint32_t>(seg.window, peer_mss_);
                snd_wl1_ = seg.seq;
                snd_wl2_ = seg.ack;
                has_snd_wl_ = true;
                if (syn_retries_ == 0) {
                    auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      now - syn_sent_at_)
                                      .count();
                    update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
                }
                state_ = State::Established;
                out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
                connect_cv_.notify_all();
                write_cv_.notify_all();
            }
            return;
        }

        // 2a. Retransmitted pure SYN while server is waiting in SYN_RECEIVED.
        if ((seg.flags & (kTcpSyn | kTcpAck | kTcpRst)) == kTcpSyn &&
            state_ == State::SynReceived && seg.seq == irs_) {
            out_pkts.push_back(build_syn_packet_locked(true));
            return;
        }

        // 2b. Retransmitted SYN|ACK after active-open client transitioned past SYN_SENT
        //     (e.g. the 3rd handshake ACK was lost on the wire).
        if (state_ != State::SynReceived && !(seg.flags & kTcpRst) &&
            (seg.flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck) &&
            seg.seq == irs_) {
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
            return;
        }

        // 3. RFC 9293 §3.10.7.4 Step 1: Validate SEG.SEQ against [rcv_nxt_, rcv_nxt_ + rcv_wnd)
        //    BEFORE transitioning SynReceived -> Established or updating SND.WL1/SND.WL2/peer_wnd_.
        const size_t seg_len = seg.payload_len +
                               ((seg.flags & kTcpSyn) ? 1u : 0u) +
                               ((seg.flags & kTcpFin) ? 1u : 0u);
        const uint32_t rcv_wnd =
            peer_eof_ ? 0u : static_cast<uint32_t>(available_rcv_window_locked());
        bool seq_acceptable = false;
        if (seg_len == 0) {
            if (rcv_wnd == 0) {
                seq_acceptable = (seg.seq == rcv_nxt_);
            } else {
                seq_acceptable =
                    seq_le(rcv_nxt_, seg.seq) && seq_lt(seg.seq, rcv_nxt_ + rcv_wnd);
            }
        } else {
            if (rcv_wnd == 0) {
                seq_acceptable = false;
            } else {
                const uint32_t wnd_end = rcv_nxt_ + rcv_wnd;
                const uint32_t seg_end = seg.seq + static_cast<uint32_t>(seg_len);
                seq_acceptable = seq_lt(seg.seq, wnd_end) && seq_gt(seg_end, rcv_nxt_);
            }
        }
        if (!seq_acceptable) {
            if (!(seg.flags & kTcpRst)) {
                out_pkts.push_back(build_dup_ack_packet_locked());
            }
            return;
        }

        // 4. RFC 5961 §3.2 & §4.2: Blind RST and in-window SYN protection.
        if (seg.flags & kTcpRst) {
            if (seg.seq == rcv_nxt_) {
                mark_aborted_locked();
            } else {
                emit_challenge_ack_locked(now, out_pkts);
            }
            return;
        }
        if (seg.flags & kTcpSyn) {
            emit_challenge_ack_locked(now, out_pkts);
            return;
        }

        if (!(seg.flags & kTcpAck)) return;

        // 5. Transition SYN_RECEIVED -> ESTABLISHED on valid ACK.
        bool just_established = false;
        if (state_ == State::SynReceived) {
            if (seq_gt(seg.ack, iss_) && seq_le(seg.ack, snd_nxt_)) {
                snd_una_ = seg.ack;
                peer_wnd_ = static_cast<uint32_t>(seg.window) << snd_ws_;
                snd_wl1_ = seg.seq;
                snd_wl2_ = seg.ack;
                has_snd_wl_ = true;
                if (peer_wnd_ == 0) {
                    persist_sent_at_ = now;
                    persist_rto_ms_ = kInitialPersistMs;
                }
                if (syn_retries_ == 0) {
                    auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      now - syn_sent_at_)
                                      .count();
                    update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
                }
                state_ = State::Established;
                just_established = true;
                if (!dispatched_) {
                    dispatched_ = true;
                    became_established = true;
                }
                connect_cv_.notify_all();
                write_cv_.notify_all();
            } else {
                out_pkts.push_back(build_ctrl_packet_locked(seg.ack, 0, kTcpRst));
                return;
            }
        }

        // 6. Process ACK & RFC 9293 §3.10.7.4 SND.WL1/SND.WL2 window update ordering.
        if (seq_gt(seg.ack, snd_nxt_)) {
            // ACK for unsent data: reply with current ACK per RFC 9293.
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
            return;
        }

        const bool ack_in_range = seq_le(snd_una_, seg.ack) && seq_le(seg.ack, snd_nxt_);
        const bool window_newer = !has_snd_wl_ ||
                                  seq_lt(snd_wl1_, seg.seq) ||
                                  (snd_wl1_ == seg.seq && seq_le(snd_wl2_, seg.ack));
        const uint32_t prev_wnd = peer_wnd_;
        bool zero_wnd_opened = false;
        if (!just_established && ack_in_range && window_newer) {
            peer_wnd_ = static_cast<uint32_t>(seg.window) << snd_ws_;
            snd_wl1_ = seg.seq;
            snd_wl2_ = seg.ack;
            has_snd_wl_ = true;
            if (prev_wnd > 0 && peer_wnd_ == 0) {
                persist_sent_at_ = now;
                persist_rto_ms_ = kInitialPersistMs;
                if (!tx_unacked_.empty() && !zero_wnd_active_) {
                    zero_wnd_active_ = true;
                    zero_wnd_since_ = now;
                }
            } else if (prev_wnd == 0 && peer_wnd_ > 0) {
                zero_wnd_active_ = false;
                persist_rto_ms_ = kInitialPersistMs;
                zero_wnd_opened = true;
            }
        }

        if (seq_gt(seg.ack, snd_una_)) {
            snd_una_ = seg.ack;
            bool sampled_rtt = false;
            while (!tx_unacked_.empty()) {
                auto& front = tx_unacked_.front();
                uint32_t end_seq = front.seq + static_cast<uint32_t>(front.seq_len());
                if (seq_le(end_seq, snd_una_)) {
                    // Karn's algorithm: update SRTT/RTTVAR only from non-retransmitted,
                    // un-coalesced segments.
                    if (!sampled_rtt && front.retries == 0 && !front.coalesced) {
                        auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                          now - front.sent_at)
                                          .count();
                        update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
                        sampled_rtt = true;
                    }
                    size_t plen = front.payload_len();
                    in_flight_bytes_ = (in_flight_bytes_ >= plen) ? (in_flight_bytes_ - plen) : 0;
                    tx_unacked_.pop_front();
                } else if (seq_gt(snd_una_, front.seq) && front.payload_len() > 0) {
                    size_t acked = static_cast<size_t>(snd_una_ - front.seq);
                    if (acked < front.payload_len()) {
                        front.offset += acked;
                        front.seq = snd_una_;
                        front.sacked = false;
                        front.retries = 0;
                        in_flight_bytes_ =
                            (in_flight_bytes_ >= acked) ? (in_flight_bytes_ - acked) : 0;
                    }
                    break;
                } else {
                    break;
                }
            }
            if (tx_unacked_.empty()) {
                zero_wnd_active_ = false;
            }
            uint32_t highest_sacked = snd_una_;
            if (use_sack_ && !tx_unacked_.empty()) {
                if (seg.sack_block_count > 0) {
                    highest_sacked = apply_sack_blocks_locked(
                        std::span<const SackBlock>(seg.sack_blocks.data(), seg.sack_block_count));
                } else {
                    highest_sacked = highest_sacked_seq_locked();
                }
            }
            if (in_fast_recovery_) {
                if (tx_unacked_.empty() || seq_ge(snd_una_, recover_seq_)) {
                    in_fast_recovery_ = false;
                    dup_ack_count_ = 0;
                } else {
                    // RFC 6582 / RFC 6675 Partial ACK: advance retransmission to remaining
                    // missing head and any newly exposed SACK holes.
                    dup_ack_count_ = 0;
                    retransmit_missing_locked(now, highest_sacked, /*max_burst=*/4,
                                              /*allow_retried_head=*/false, out_pkts);
                }
            } else {
                dup_ack_count_ = 0;
            }
            if (fin_queued_ && tx_unacked_.empty()) {
                std::deque<TxSeg>().swap(tx_unacked_);
            }
            write_cv_.notify_all();
        } else if (!just_established && seg.ack == snd_una_ && !tx_unacked_.empty()) {
            uint32_t highest_sacked = snd_una_;
            bool newly_sacked = false;
            if (use_sack_) {
                if (seg.sack_block_count > 0) {
                    highest_sacked = apply_sack_blocks_locked(
                        std::span<const SackBlock>(seg.sack_blocks.data(), seg.sack_block_count),
                        &newly_sacked);
                } else {
                    highest_sacked = highest_sacked_seq_locked();
                }
            }
            const bool is_pure_dup_ack =
                seg.payload_len == 0 && !(seg.flags & (kTcpSyn | kTcpFin)) &&
                peer_wnd_ == prev_wnd;
            if (is_pure_dup_ack) {
                ++dup_ack_count_;
            }
            const bool sack_proves_loss =
                use_sack_ && newly_sacked &&
                (seq_gt(highest_sacked, snd_una_ + uint32_t(2u * peer_mss_)) ||
                 sacked_segment_count_locked() >= 3);
            if (!in_fast_recovery_ && (dup_ack_count_ >= 3 || sack_proves_loss)) {
                in_fast_recovery_ = true;
                recover_seq_ = snd_nxt_;
                retransmit_missing_locked(now, highest_sacked, /*max_burst=*/4,
                                          /*allow_retried_head=*/true, out_pkts);
            } else if (in_fast_recovery_ && (newly_sacked || is_pure_dup_ack)) {
                retransmit_missing_locked(now, highest_sacked, /*max_burst=*/2,
                                          /*allow_retried_head=*/false, out_pkts);
            }
        }

        if (zero_wnd_opened) {
            // Peer opened its receive window from 0: immediately transmit/retransmit
            // pending unacknowledged data within the newly opened window instead of
            // waiting for RTO/persist backoff, and wake blocked writers.
            size_t resent = 0;
            const uint32_t wnd_right = snd_una_ + peer_wnd_;
            for (auto& seg_tx : tx_unacked_) {
                seg_tx.retries = 0;
                seg_tx.rto_ms = rto_ms_;
                seg_tx.sent_at = now;
                const uint32_t seg_end = seg_tx.seq + static_cast<uint32_t>(seg_tx.seq_len());
                if (resent < 8 && !seg_tx.sacked && seq_le(seg_end, wnd_right)) {
                    out_pkts.push_back(build_data_packet_locked(seg_tx));
                    ++resent;
                }
            }
            write_cv_.notify_all();
        } else if (peer_wnd_ > prev_wnd && ack_in_range && window_newer) {
            write_cv_.notify_all();
        }

        refresh_locked();

        // Check if our FIN was just acknowledged.
        if (fin_queued_ && tx_unacked_.empty()) {
            if (state_ == State::LastAck) {
                enter_closed_cleanly_locked(now);
            } else if (state_ == State::FinWait && peer_eof_) {
                enter_timewait_locked(now);
            }
        }

        // 7. Process payload bytes and/or FIN.
        bool has_fin = (seg.flags & kTcpFin) != 0;
        if (seg.payload_len == 0 && !has_fin) {
            return;
        }
        if (peer_eof_) {
            // Already received FIN; re-ACK in case previous ACK was lost.
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
            return;
        }

        uint32_t seg_seq = seg.seq;
        const uint8_t* pay = seg.payload;
        size_t pay_len = seg.payload_len;

        // Trim any bytes already before `rcv_nxt_`.
        if (seq_lt(seg_seq, rcv_nxt_)) {
            uint32_t overlap = rcv_nxt_ - seg_seq;
            if (overlap >= pay_len) {
                if (has_fin && seg_seq + static_cast<uint32_t>(pay_len) == rcv_nxt_) {
                    pay_len = 0;
                    seg_seq = rcv_nxt_;
                } else {
                    // Pure duplicate segment: immediately ACK current `rcv_nxt_`.
                    out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
                    return;
                }
            } else {
                pay += overlap;
                pay_len -= overlap;
                seg_seq = rcv_nxt_;
            }
        }

        size_t avail_wnd = available_rcv_window_locked();
        if (seg_seq == rcv_nxt_) {
            size_t accept_len = std::min(pay_len, avail_wnd);
            if (accept_len < pay_len) {
                // Truncated by receive window: cannot accept trailing FIN yet.
                has_fin = false;
            }
            if (accept_len > 0) {
                deliver_locked(pay, accept_len);
                rcv_nxt_ += static_cast<uint32_t>(accept_len);
            }
            if (has_fin) {
                accept_peer_fin_locked();
            } else {
                drain_ooo_locked();
            }
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
            if (adopted_fd_ >= 0) {
                shutdown_if_drained_locked();
                refresh_locked();
            } else {
                read_cv_.notify_all();
            }
        } else if (seq_gt(seg_seq, rcv_nxt_)) {
            uint32_t distance = seg_seq - rcv_nxt_;
            if (distance < avail_wnd) {
                size_t keep = std::min(pay_len, avail_wnd - distance);
                bool keep_fin = has_fin && (keep == pay_len);
                if (keep > 0 || keep_fin) {
                    insert_ooo_locked(seg_seq, pay, keep, keep_fin);
                }
            }
            // Send duplicate ACK (with RFC 2018 SACK blocks when negotiated) so sender knows `rcv_nxt_`.
            out_pkts.push_back(build_dup_ack_packet_locked());
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) {
        std::vector<uint8_t> wnd_update_ack;
        size_t n = 0;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if (rcv_buf_.empty() && !parked_ && buffer && capacity) {
                parked_ = buffer;
                parked_cap_ = capacity;
                parked_n_ = 0;
            }
            read_cv_.wait(lock, [&] {
                return (parked_ == buffer && parked_n_) || unread_bytes_locked() > 0 ||
                       peer_eof_ || aborted_ || state_ == State::Closed || core_->is_closed();
            });
            if (parked_ == buffer) {
                parked_ = nullptr;
                if (parked_n_) return std::exchange(parked_n_, 0);
            }
            size_t unread = unread_bytes_locked();
            if (unread > 0) {
                size_t prev_wnd = available_rcv_window_locked();
                n = rcv_buf_.pop(buffer, std::min(capacity, unread));
                if (rcv_buf_.empty() &&
                    (peer_eof_ || aborted_ || state_ == State::Closed || core_->is_closed())) {
                    rcv_buf_.release();
                }
                size_t new_wnd = available_rcv_window_locked();
                if (should_send_window_update_locked(prev_wnd, new_wnd)) {
                    wnd_update_ack = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
                }
            } else if (aborted_ || (!peer_eof_ && (state_ == State::Closed || core_->is_closed()))) {
                rcv_buf_.release();
                throw OpenError(OpenError::Kind::Transport);
            } else {
                rcv_buf_.release();
                return 0;  // Clean TCP EOF
            }
        }
        if (!wnd_update_ack.empty()) {
            core_->send_packet(tuple_.peer_id, std::move(wnd_update_ack));
        }
        return n;
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) {
        std::vector<uint8_t> wnd_update_ack;
        int64_t result = -1;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            auto pred = [&] {
                return unread_bytes_locked() > 0 || peer_eof_ || aborted_ ||
                       state_ == State::Closed || core_->is_closed();
            };
            bool ready = (timeout_ms <= 0)
                             ? pred()
                             : read_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), pred);
            size_t unread = unread_bytes_locked();
            if (unread > 0) {
                size_t prev_wnd = available_rcv_window_locked();
                size_t n = rcv_buf_.pop(buffer, std::min(capacity, unread));
                if (rcv_buf_.empty() &&
                    (peer_eof_ || aborted_ || state_ == State::Closed || core_->is_closed())) {
                    rcv_buf_.release();
                }
                size_t new_wnd = available_rcv_window_locked();
                if (should_send_window_update_locked(prev_wnd, new_wnd)) {
                    wnd_update_ack = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
                }
                result = static_cast<int64_t>(n);
            } else if (!ready) {
                return -1;
            } else if (aborted_ || (!peer_eof_ && (state_ == State::Closed || core_->is_closed()))) {
                rcv_buf_.release();
                throw OpenError(OpenError::Kind::Transport);
            } else {
                rcv_buf_.release();
                return 0;
            }
        }
        if (!wnd_update_ack.empty()) {
            core_->send_packet(tuple_.peer_id, std::move(wnd_update_ack));
        }
        return result;
    }

    size_t stage_locked(const uint8_t* data, size_t length, Pending& batch,
                        size_t max_packets = 0) {
        size_t sent = 0;
        auto now = std::chrono::steady_clock::now();
        last_active_ = now;
        const bool was_empty = tx_unacked_.empty();
        if (peer_wnd_ == 0 && was_empty) {
            persist_sent_at_ = now;
            persist_rto_ms_ = kInitialPersistMs;
        }
        const size_t eff_mss = effective_mss_locked();
        while (sent < length && in_flight_bytes_ < send_budget_locked()) {
            if (max_packets > 0 && batch.size() >= max_packets) break;
            const bool coalesce = can_coalesce_tail_locked();
            if (!coalesce && tx_unacked_.size() >= kMaxTxSegments) break;

            size_t budget = send_budget_locked() - in_flight_bytes_;
            size_t chunk = std::min({length - sent,
                                     static_cast<size_t>(peer_mss_),
                                     budget});
            if (tx_unacked_.size() >= kMaxTxSegments) {
                // Only coalescing into `tx_unacked_.back()` is permitted at the segment cap.
                chunk = std::min(chunk, eff_mss - tx_unacked_.back().payload_len());
            }
            if (chunk == 0) break;

            const uint32_t wire_seq = snd_nxt_;
            snd_nxt_ += static_cast<uint32_t>(chunk);
            in_flight_bytes_ += chunk;

            batch.push_back({data + sent, wire_seq, rcv_nxt_, uint16_t(chunk),
                             advertise_rcv_window_locked()});

            if (coalesce && tx_unacked_.back().payload_len() + chunk <= eff_mss) {
                auto& tail = tx_unacked_.back();
                if (tail.offset > 0 && tail.payload.size() + chunk > tail.payload.capacity()) {
                    tail.payload.erase(
                        tail.payload.begin(),
                        tail.payload.begin() + static_cast<std::ptrdiff_t>(tail.offset));
                    tail.offset = 0;
                }
                tail.payload.insert(tail.payload.end(), data + sent, data + sent + chunk);
                tail.sent_at = now;
                tail.rto_ms = rto_ms_;
                tail.coalesced = true;
            } else {
                TxSeg seg;
                seg.seq = wire_seq;
                seg.flags = kTcpPsh | kTcpAck;
                seg.payload.assign(data + sent, data + sent + chunk);
                seg.sent_at = now;
                seg.rto_ms = rto_ms_;
                seg.retries = 0;
                tx_unacked_.push_back(std::move(seg));
            }
            sent += chunk;
        }
        if (peer_wnd_ == 0 && !tx_unacked_.empty() && !zero_wnd_active_) {
            zero_wnd_active_ = true;
            zero_wnd_since_ = now;
        }
        return sent;
    }

    size_t write(const uint8_t* data, size_t length) {
        if (length == 0) {
            if (core_->is_closed()) throw OpenError(OpenError::Kind::Transport);
            return 0;
        }
        size_t sent = 0;
        while (sent < length) {
            Pending batch;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                write_cv_.wait(lock, [&] {
                    if (aborted_ || fin_queued_ || state_ == State::Closed || core_->is_closed()) {
                        return true;
                    }
                    if (state_ != State::Established && state_ != State::CloseWait) return false;
                    return in_flight_bytes_ < send_budget_locked() &&
                           tx_segment_capacity_bytes_locked() > 0;
                });
                if (aborted_ || fin_queued_ || state_ == State::Closed || core_->is_closed()) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                sent += stage_locked(data + sent, length - sent, batch, kMaxWriteBatchSegments);
            }
            emit(batch);
        }
        return length;
    }

    void finish_downlink() {
        std::vector<uint8_t> fin_pkt;
        bool became_aborted = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (aborted_ || fin_queued_ || state_ == State::Closed || core_->is_closed()) return;
            if (state_ != State::Established && state_ != State::CloseWait) {
                mark_aborted_locked();
                became_aborted = true;
            } else {
                fin_queued_ = true;
                auto now = std::chrono::steady_clock::now();
                TxSeg fin_seg;
                fin_seg.seq = snd_nxt_;
                fin_seg.flags = kTcpFin | kTcpAck;
                fin_seg.sent_at = now;
                fin_seg.rto_ms = rto_ms_;
                fin_seg.retries = 0;
                snd_nxt_ += 1;

                fin_pkt = build_data_packet_locked(fin_seg);
                tx_unacked_.push_back(std::move(fin_seg));

                if (state_ == State::CloseWait) {
                    state_ = State::LastAck;
                } else {
                    state_ = State::FinWait;
                }
                write_cv_.notify_all();
            }
        }
        if (became_aborted) {
            core_->erase_tcp_if_same(tuple_, this);
            return;
        }
        if (!fin_pkt.empty()) {
            core_->send_packet(tuple_.peer_id, std::move(fin_pkt));
        }
    }

    void abort(bool send_rst, bool unregister_from_table = true) {
        std::vector<uint8_t> rst_pkt;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (state_ != State::Closed) {
                if (send_rst && !core_->is_closed() &&
                    state_ != State::SynReceived && state_ != State::TimeWait) {
                    rst_pkt = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpRst | kTcpAck);
                }
                mark_aborted_locked();
            }
        }
        if (unregister_from_table) {
            core_->erase_tcp_if_same(tuple_, this);
        }
        if (!rst_pkt.empty()) {
            core_->send_packet(tuple_.peer_id, std::move(rst_pkt));
        }
    }

    // Returns true if this connection should be removed from the stack table.
    bool on_tick(std::chrono::steady_clock::time_point now,
                 std::vector<std::vector<uint8_t>>& out_pkts) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ == State::Closed || core_->is_closed()) {
            return true;
        }
        if (state_ == State::TimeWait) {
            if ((now - closed_at_) >= std::chrono::milliseconds(kTimeWaitMs)) {
                if (rcv_buf_.empty()) rcv_buf_.release();
                clear_ooo_locked();
                std::deque<TxSeg>().swap(tx_unacked_);
                return true;
            }
            return false;
        }
        if (now - last_active_ > idle_timeout_) {
            mark_aborted_locked();
            return true;
        }

        // Retransmit SYN or SYN|ACK if unacknowledged.
        if (state_ == State::SynReceived) {
            if ((now - syn_created_at_) >= std::chrono::seconds(kSynReceivedTimeoutSec)) {
                mark_aborted_locked();
                return true;
            }
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                               now - syn_sent_at_)
                               .count();
            if (elapsed >= static_cast<int64_t>(syn_rto_ms_)) {
                if (syn_retries_ >= kMaxSynReceivedRetries) {
                    mark_aborted_locked();
                    return true;
                }
                ++syn_retries_;
                syn_rto_ms_ = std::min<uint32_t>(syn_rto_ms_ * 2, 4000u);
                syn_sent_at_ = now;
                out_pkts.push_back(build_syn_packet_locked(true));
            }
            return false;
        }
        if (state_ == State::SynSent) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                               now - syn_sent_at_)
                               .count();
            if (elapsed >= static_cast<int64_t>(syn_rto_ms_)) {
                if (syn_retries_ >= kMaxTcpRetries) {
                    mark_aborted_locked();
                    return true;
                }
                ++syn_retries_;
                syn_rto_ms_ = std::min<uint32_t>(syn_rto_ms_ * 2, 3000u);
                syn_sent_at_ = now;
                out_pkts.push_back(build_syn_packet_locked(false));
            }
            return false;
        }

        // RFC 9293 §3.8.6.1: Zero-window persist probing with bounded lifetime
        // (`kMaxZeroWindowSeconds`) so zero-window tar-pit peers cannot leak forever.
        if (peer_wnd_ == 0 && !tx_unacked_.empty()) {
            if (!zero_wnd_active_) {
                zero_wnd_active_ = true;
                zero_wnd_since_ = now;
            }
            if ((now - zero_wnd_since_) >= std::chrono::seconds(kMaxZeroWindowSeconds)) {
                out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpRst | kTcpAck));
                mark_aborted_locked();
                return true;
            }
            auto persist_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       now - persist_sent_at_)
                                       .count();
            if (persist_elapsed >= static_cast<int64_t>(persist_rto_ms_)) {
                persist_rto_ms_ = std::min<uint32_t>(persist_rto_ms_ * 2, kMaxPersistMs);
                persist_sent_at_ = now;
                const auto& front = tx_unacked_.front();
                if (front.payload_len() > 0) {
                    out_pkts.push_back(build_probe_packet_locked(front.seq, front.payload_data()));
                } else {
                    out_pkts.push_back(build_data_packet_locked(front));
                }
            }
            return false;
        }

        // Retransmit unacknowledged data / FIN segments.
        size_t resent = 0;
        for (size_t idx = 0; idx < tx_unacked_.size(); ++idx) {
            auto& seg = tx_unacked_[idx];
            if (seg.sacked && idx > 0) continue;
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                               now - seg.sent_at)
                               .count();
            if (elapsed >= static_cast<int64_t>(seg.rto_ms)) {
                if (seg.retries >= kMaxTcpRetries) {
                    mark_aborted_locked();
                    return true;
                }
                if (idx == 0) {
                    // RFC 2018 §5.1: clear SACK scoreboard on RTO in case peer reneged.
                    for (auto& s : tx_unacked_) s.sacked = false;
                    in_fast_recovery_ = false;
                    dup_ack_count_ = 0;
                }
                ++seg.retries;
                seg.rto_ms = std::min<uint32_t>(seg.rto_ms * 2, kMaxRtoMs);
                seg.sent_at = now;
                out_pkts.push_back(build_data_packet_locked(seg));
                if (++resent >= 8) break;
            }
        }
        return false;
    }

private:
    TcpConn(std::shared_ptr<StackCore> core, FlowTuple tuple)
        : core_(std::move(core)),
          tuple_(tuple),
          last_active_(std::chrono::steady_clock::now()),
          persist_sent_at_(last_active_) {
        timeout_ns = int64_t(kTcpIdleSeconds) * 1000000000LL;
    }

    void update_rtt_locked(double rtt_ms) {
        if (rtt_ms < 1.0) rtt_ms = 1.0;
        if (!has_rtt_) {
            has_rtt_ = true;
            srtt_ms_ = rtt_ms;
            rttvar_ms_ = rtt_ms / 2.0;
        } else {
            rttvar_ms_ = 0.75 * rttvar_ms_ + 0.25 * std::abs(srtt_ms_ - rtt_ms);
            srtt_ms_ = 0.875 * srtt_ms_ + 0.125 * rtt_ms;
        }
        double computed = srtt_ms_ + std::max(50.0, 4.0 * rttvar_ms_);
        rto_ms_ = static_cast<uint32_t>(
            std::clamp(computed, static_cast<double>(kMinRtoMs), static_cast<double>(kMaxRtoMs)));
    }

    size_t unread_bytes_locked() const {
        return rcv_buf_.size();
    }

    size_t available_rcv_window_locked() const {
        size_t used = unread_bytes_locked();
        return used < kMaxRcvBuffer ? (kMaxRcvBuffer - used) : 0;
    }

    uint16_t scaled_rcv_window_locked() const {
        size_t avail = available_rcv_window_locked();
        size_t scaled = avail >> rcv_ws_;
        return static_cast<uint16_t>(std::min<size_t>(scaled, 65535));
    }

    uint16_t advertise_rcv_window_locked() {
        uint16_t wnd = scaled_rcv_window_locked();
        last_advertised_wnd_ = static_cast<size_t>(wnd) << rcv_ws_;
        return wnd;
    }

    bool should_send_window_update_locked(size_t prev_wnd, size_t new_wnd) const {
        if (aborted_ || peer_eof_ || state_ == State::Closed || state_ == State::TimeWait ||
            core_->is_closed()) {
            return false;
        }
        if (new_wnd <= prev_wnd) return false;
        const size_t two_mss = 2u * static_cast<size_t>(local_mss_);
        const size_t half_cap = kMaxRcvBuffer / 2u;
        if ((prev_wnd < two_mss || last_advertised_wnd_ < two_mss) && new_wnd >= two_mss) {
            return true;
        }
        if ((prev_wnd < half_cap || last_advertised_wnd_ < half_cap) && new_wnd >= half_cap) {
            return true;
        }
        if (new_wnd > last_advertised_wnd_ && (new_wnd - last_advertised_wnd_) >= half_cap) {
            return true;
        }
        return false;
    }

    size_t send_budget_locked() const {
        // Permit 1 byte (zero-window probe) when peer_wnd_ == 0, else peer_wnd_ up to kMaxSndBuffer.
        size_t wnd = peer_wnd_ > 0 ? static_cast<size_t>(peer_wnd_) : 1u;
        return std::min<size_t>(kMaxSndBuffer, wnd);
    }

    void clear_ooo_locked() {
        std::vector<OooSeg>().swap(ooo_segs_);
        ooo_bytes_ = 0;
        has_last_ooo_ = false;
    }

    void enter_timewait_locked(std::chrono::steady_clock::time_point now) {
        state_ = State::TimeWait;
        closed_at_ = now;
        clear_ooo_locked();
        std::deque<TxSeg>().swap(tx_unacked_);
        in_flight_bytes_ = 0;
        zero_wnd_active_ = false;
        if (rcv_buf_.empty()) {
            rcv_buf_.release();
        }
        refresh_locked();
        read_cv_.notify_all();
        write_cv_.notify_all();
    }

    void enter_closed_cleanly_locked(std::chrono::steady_clock::time_point now) {
        state_ = State::Closed;
        closed_at_ = now;
        clear_ooo_locked();
        std::deque<TxSeg>().swap(tx_unacked_);
        in_flight_bytes_ = 0;
        zero_wnd_active_ = false;
        if (rcv_buf_.empty()) {
            rcv_buf_.release();
        }
        refresh_locked();
        read_cv_.notify_all();
        write_cv_.notify_all();
    }

    void accept_peer_fin_locked() {
        if (peer_eof_) return;
        peer_eof_ = true;
        rcv_nxt_ += 1;
        clear_ooo_locked();
        if (rcv_buf_.empty()) {
            rcv_buf_.release();
        }
        if (state_ == State::Established) {
            state_ = State::CloseWait;
        } else if (state_ == State::FinWait) {
            if (tx_unacked_.empty()) {
                enter_timewait_locked(std::chrono::steady_clock::now());
            } else {
                state_ = State::LastAck;
            }
        }
    }

    void insert_ooo_locked(uint32_t seg_seq, const uint8_t* pay, size_t keep, bool keep_fin) {
        last_ooo_seq_ = seg_seq;
        has_last_ooo_ = true;

        if (keep == 0) {
            if (!keep_fin) return;
            for (auto& existing : ooo_segs_) {
                const uint32_t e_end = existing.seq + static_cast<uint32_t>(existing.payload.size());
                if (e_end == seg_seq) {
                    existing.has_fin = true;
                    return;
                }
                if (seq_le(existing.seq, seg_seq) && seq_gt(e_end, seg_seq)) {
                    return;
                }
            }
            if (ooo_segs_.size() >= kMaxOooSegments) return;
            auto pos = std::lower_bound(
                ooo_segs_.begin(), ooo_segs_.end(), seg_seq,
                [](const OooSeg& a, uint32_t s) { return seq_lt(a.seq, s); });
            OooSeg fin_only;
            fin_only.seq = seg_seq;
            fin_only.has_fin = true;
            ooo_segs_.insert(pos, std::move(fin_only));
            return;
        }

        const uint32_t in_left = seg_seq;
        const uint32_t in_right = seg_seq + static_cast<uint32_t>(keep);

        // `ooo_segs_` is kept sorted by `seq` and strictly disjoint (even adjacent
        // blocks are coalesced). Find all existing intervals touching `[in_left, in_right]`.
        size_t first = ooo_segs_.size();
        size_t last = 0;
        size_t insert_at = ooo_segs_.size();
        for (size_t i = 0; i < ooo_segs_.size(); ++i) {
            const uint32_t e_left = ooo_segs_[i].seq;
            const uint32_t e_right = e_left + static_cast<uint32_t>(ooo_segs_[i].payload.size());
            if (insert_at == ooo_segs_.size() && seq_gt(e_left, in_left)) {
                insert_at = i;
            }
            if (seq_le(e_left, in_right) && seq_ge(e_right, in_left)) {
                if (first == ooo_segs_.size()) first = i;
                last = i + 1;
            }
        }

        if (first == ooo_segs_.size()) {
            OooSeg ooo;
            ooo.seq = in_left;
            ooo.payload.assign(pay, pay + keep);
            ooo.has_fin = keep_fin;
            ooo_bytes_ += keep;
            ooo_segs_.insert(ooo_segs_.begin() + static_cast<std::ptrdiff_t>(insert_at),
                             std::move(ooo));
        } else {
            const uint32_t merged_left =
                seq_lt(ooo_segs_[first].seq, in_left) ? ooo_segs_[first].seq : in_left;
            const auto& last_seg = ooo_segs_[last - 1];
            const uint32_t last_right =
                last_seg.seq + static_cast<uint32_t>(last_seg.payload.size());
            const uint32_t merged_right = seq_gt(last_right, in_right) ? last_right : in_right;
            const bool merged_fin = (merged_right == in_right && keep_fin) ||
                                    (merged_right == last_right && last_seg.has_fin);
            const size_t merged_len = static_cast<size_t>(merged_right - merged_left);

            std::vector<uint8_t> merged_buf(merged_len);
            std::memcpy(merged_buf.data() + static_cast<size_t>(in_left - merged_left),
                        pay, keep);
            for (size_t i = first; i < last; ++i) {
                const auto& ex = ooo_segs_[i];
                if (!ex.payload.empty()) {
                    std::memcpy(merged_buf.data() + static_cast<size_t>(ex.seq - merged_left),
                                ex.payload.data(), ex.payload.size());
                    ooo_bytes_ = (ooo_bytes_ >= ex.payload.size())
                                     ? (ooo_bytes_ - ex.payload.size())
                                     : 0;
                }
            }

            ooo_segs_[first].seq = merged_left;
            ooo_segs_[first].payload = std::move(merged_buf);
            ooo_segs_[first].has_fin = merged_fin;
            ooo_bytes_ += merged_len;
            if (last > first + 1) {
                ooo_segs_.erase(ooo_segs_.begin() + static_cast<std::ptrdiff_t>(first + 1),
                                ooo_segs_.begin() + static_cast<std::ptrdiff_t>(last));
            }
        }

        // Enforce segment-count and total-byte caps by trimming highest-sequence
        // tail segments first so holes near `rcv_nxt_` can always still converge.
        while (!ooo_segs_.empty() &&
               (ooo_segs_.size() > kMaxOooSegments || ooo_bytes_ > kMaxOooBytes)) {
            if (ooo_segs_.size() == 1 && ooo_bytes_ > kMaxOooBytes) {
                auto& only = ooo_segs_.front();
                const size_t trim_to = kMaxOooBytes;
                only.payload.resize(trim_to);
                only.has_fin = false;
                ooo_bytes_ = trim_to;
                break;
            }
            auto& tail = ooo_segs_.back();
            ooo_bytes_ = (ooo_bytes_ >= tail.payload.size())
                             ? (ooo_bytes_ - tail.payload.size())
                             : 0;
            ooo_segs_.pop_back();
        }
    }

    void drain_ooo_locked() {
        while (!peer_eof_ && !ooo_segs_.empty()) {
            auto& front = ooo_segs_.front();
            if (!seq_le(front.seq, rcv_nxt_)) break;

            const uint32_t overlap = rcv_nxt_ - front.seq;
            const size_t seg_size = front.payload.size();
            bool consumed_all = true;
            if (overlap < seg_size) {
                const size_t rem = seg_size - overlap;
                const size_t avail = available_rcv_window_locked();
                const size_t take = std::min(rem, avail);
                if (take > 0) {
                    deliver_locked(front.payload.data() + overlap, take);
                    rcv_nxt_ += static_cast<uint32_t>(take);
                }
                if (take < rem) {
                    consumed_all = false;
                }
            }
            if (!consumed_all) {
                // Trim already-delivered prefix in place if `rcv_buf_` reached `kMaxRcvBuffer`.
                const size_t new_overlap = static_cast<size_t>(rcv_nxt_ - front.seq);
                front.payload.erase(
                    front.payload.begin(),
                    front.payload.begin() + static_cast<std::ptrdiff_t>(new_overlap));
                front.seq = rcv_nxt_;
                ooo_bytes_ = (ooo_bytes_ >= new_overlap) ? (ooo_bytes_ - new_overlap) : 0;
                break;
            }
            const bool fin = front.has_fin &&
                             (front.seq + static_cast<uint32_t>(seg_size) == rcv_nxt_);
            ooo_bytes_ = (ooo_bytes_ >= seg_size) ? (ooo_bytes_ - seg_size) : 0;
            ooo_segs_.erase(ooo_segs_.begin());
            if (fin) {
                accept_peer_fin_locked();
            }
        }
        if (ooo_segs_.empty()) {
            ooo_bytes_ = 0;
            has_last_ooo_ = false;
        }
    }

    void mark_aborted_locked() {
        aborted_ = true;
        state_ = State::Closed;
        closed_at_ = std::chrono::steady_clock::now();
        parked_ = nullptr;
        parked_cap_ = 0;
        parked_n_ = 0;
        rcv_buf_.release();
        std::deque<TxSeg>().swap(tx_unacked_);
        clear_ooo_locked();
        in_flight_bytes_ = 0;
        zero_wnd_active_ = false;
        refresh_locked();
        connect_cv_.notify_all();
        read_cv_.notify_all();
        write_cv_.notify_all();
    }

    void emit_challenge_ack_locked(std::chrono::steady_clock::time_point now,
                                   std::vector<std::vector<uint8_t>>& out_pkts) {
        if (!has_challenge_window_ ||
            (now - challenge_ack_window_start_) >= std::chrono::seconds(1)) {
            has_challenge_window_ = true;
            challenge_ack_window_start_ = now;
            challenge_ack_count_ = 0;
        }
        if (challenge_ack_count_ < 2) {
            ++challenge_ack_count_;
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        }
    }

    uint32_t highest_sacked_seq_locked() const {
        uint32_t highest = snd_una_;
        for (const auto& tx : tx_unacked_) {
            const size_t plen = tx.payload_len();
            if (plen == 0 || !tx.sacked) continue;
            const uint32_t tx_end = tx.seq + static_cast<uint32_t>(plen);
            if (seq_gt(tx_end, highest)) highest = tx_end;
        }
        return highest;
    }

    size_t sacked_segment_count_locked() const {
        size_t n = 0;
        for (const auto& tx : tx_unacked_) {
            if (tx.sacked && tx.payload_len() > 0) ++n;
        }
        return n;
    }

    uint32_t apply_sack_blocks_locked(std::span<const SackBlock> blocks,
                                      bool* newly_sacked = nullptr) {
        if (newly_sacked) *newly_sacked = false;
        SmallVec<SackBlock, 4> valid_blocks;
        for (const auto& blk : blocks) {
            if (seq_lt(snd_una_, blk.left) &&
                seq_lt(blk.left, blk.right) &&
                seq_le(blk.right, snd_nxt_)) {
                valid_blocks.push_back(blk);
            }
        }
        uint32_t highest = snd_una_;
        for (auto& tx : tx_unacked_) {
            const size_t plen = tx.payload_len();
            if (plen == 0) continue;
            const uint32_t tx_end = tx.seq + static_cast<uint32_t>(plen);
            for (const auto& blk : valid_blocks) {
                if (seq_ge(tx.seq, blk.left) && seq_le(tx_end, blk.right)) {
                    if (!tx.sacked) {
                        tx.sacked = true;
                        if (newly_sacked) *newly_sacked = true;
                    }
                    break;
                }
            }
            if (tx.sacked && seq_gt(tx_end, highest)) {
                highest = tx_end;
            }
        }
        return highest;
    }

    void retransmit_missing_locked(std::chrono::steady_clock::time_point now,
                                   uint32_t highest_sacked,
                                   size_t max_burst,
                                   bool allow_retried_head,
                                   std::vector<std::vector<uint8_t>>& out_pkts) {
        size_t sent = 0;
        for (size_t i = 0; i < tx_unacked_.size() && sent < max_burst; ++i) {
            auto& tx = tx_unacked_[i];
            if (tx.sacked) continue;
            if (tx.retries > 0 && (i > 0 || !allow_retried_head)) continue;
            const uint32_t tx_end = tx.seq + static_cast<uint32_t>(tx.seq_len());
            if (i > 0 && (!seq_gt(highest_sacked, snd_una_) ||
                          !seq_le(tx_end, highest_sacked))) {
                continue;
            }
            if (tx.retries >= kMaxTcpRetries) break;
            ++tx.retries;
            tx.sent_at = now;
            tx.rto_ms = std::min<uint32_t>(
                std::max<uint32_t>(tx.rto_ms, rto_ms_) * 2u, kMaxRtoMs);
            out_pkts.push_back(build_data_packet_locked(tx));
            ++sent;
        }
    }

    std::vector<uint8_t> build_syn_packet_locked(bool is_ack) {
        // Note per RFC 7323 §2.2: SYN / SYN-ACK window field is never scaled.
        const size_t avail = available_rcv_window_locked();
        uint16_t syn_wnd = static_cast<uint16_t>(std::min<size_t>(avail, 65535));
        last_advertised_wnd_ = avail;
        uint8_t opts[12]{};
        opts[0] = 2;
        opts[1] = 4;
        opts[2] = static_cast<uint8_t>((local_mss_ >> 8) & 0xFFu);
        opts[3] = static_cast<uint8_t>(local_mss_ & 0xFFu);
        size_t opts_len = 4;
        if (use_ws_) {
            opts[opts_len++] = 1;
            opts[opts_len++] = 3;
            opts[opts_len++] = 3;
            opts[opts_len++] = rcv_ws_;
        }
        if (use_sack_) {
            opts[opts_len++] = 4;
            opts[opts_len++] = 2;
        }
        uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
        uint8_t flags = is_ack ? (kTcpSyn | kTcpAck) : kTcpSyn;
        uint32_t ack = is_ack ? rcv_nxt_ : 0;
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       iss_, ack, flags, syn_wnd,
                                       opts, opts_len, nullptr, 0, ip_id);
    }

    std::vector<uint8_t> build_dup_ack_packet_locked() {
        if (!use_sack_ || ooo_segs_.empty()) {
            return build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
        }
        // RFC 2018 §4: first SACK block reports the contiguous range containing the
        // most recently arrived out-of-order segment (`last_ooo_seq_`).
        SmallVec<SackBlock, 8> coalesced;
        for (const auto& seg : ooo_segs_) {
            if (seg.payload.empty()) continue;
            coalesced.push_back(SackBlock{
                seg.seq,
                seg.seq + static_cast<uint32_t>(seg.payload.size()),
            });
        }
        if (coalesced.empty()) {
            return build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
        }
        size_t first_idx = coalesced.size() - 1;
        if (has_last_ooo_) {
            for (size_t i = 0; i < coalesced.size(); ++i) {
                if (seq_le(coalesced[i].left, last_ooo_seq_) &&
                    seq_gt(coalesced[i].right, last_ooo_seq_)) {
                    first_idx = i;
                    break;
                }
            }
        }
        if (first_idx != 0) {
            std::swap(coalesced[0], coalesced[first_idx]);
        }
        const size_t count = std::min<size_t>(coalesced.size(), 3);
        uint8_t opts[28]{};
        opts[0] = 1;  // NOP
        opts[1] = 1;  // NOP
        opts[2] = 5;  // SACK
        opts[3] = static_cast<uint8_t>(2 + count * 8);
        for (size_t i = 0; i < count; ++i) {
            uint8_t* p = opts + 4 + i * 8;
            const uint32_t l = coalesced[i].left;
            const uint32_t r = coalesced[i].right;
            p[0] = static_cast<uint8_t>((l >> 24) & 0xFFu);
            p[1] = static_cast<uint8_t>((l >> 16) & 0xFFu);
            p[2] = static_cast<uint8_t>((l >> 8) & 0xFFu);
            p[3] = static_cast<uint8_t>(l & 0xFFu);
            p[4] = static_cast<uint8_t>((r >> 24) & 0xFFu);
            p[5] = static_cast<uint8_t>((r >> 16) & 0xFFu);
            p[6] = static_cast<uint8_t>((r >> 8) & 0xFFu);
            p[7] = static_cast<uint8_t>(r & 0xFFu);
        }
        const uint16_t wnd = advertise_rcv_window_locked();
        const uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       snd_nxt_, rcv_nxt_, kTcpAck, wnd,
                                       opts, 4 + count * 8, nullptr, 0, ip_id);
    }

    std::vector<uint8_t> build_ctrl_packet_locked(uint32_t seq, uint32_t ack, uint8_t flags) {
        uint16_t wnd = (flags & kTcpRst) ? 0 : advertise_rcv_window_locked();
        uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       seq, ack, flags, wnd,
                                       nullptr, 0, nullptr, 0, ip_id);
    }

    std::vector<uint8_t> build_data_packet_locked(const TxSeg& seg) {
        uint16_t wnd = advertise_rcv_window_locked();
        uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       seg.seq, rcv_nxt_, seg.flags, wnd,
                                       nullptr, 0, seg.payload_data(), seg.payload_len(), ip_id);
    }

    std::vector<uint8_t> build_probe_packet_locked(uint32_t seq, const uint8_t* one_byte) {
        uint16_t wnd = advertise_rcv_window_locked();
        uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       seq, rcv_nxt_, kTcpAck, wnd,
                                       nullptr, 0, one_byte, 1, ip_id);
    }

    std::shared_ptr<StackCore> core_;
    FlowTuple tuple_;

    std::mutex mutex_;
    std::condition_variable connect_cv_;
    std::condition_variable read_cv_;
    std::condition_variable write_cv_;

    State state_{State::Closed};
    bool dispatched_{false};
    uint16_t local_mss_{1380};
    uint16_t peer_mss_{1380};
    bool use_ws_{false};
    bool use_sack_{false};
    uint8_t rcv_ws_{0};
    uint8_t snd_ws_{0};
    uint32_t dup_ack_count_{0};
    bool in_fast_recovery_{false};
    uint32_t recover_seq_{0};

    uint32_t iss_{0};
    uint32_t irs_{0};
    uint32_t snd_una_{0};
    uint32_t snd_nxt_{0};
    uint32_t rcv_nxt_{0};
    uint32_t peer_wnd_{65535};
    size_t last_advertised_wnd_{kMaxRcvBuffer};
    uint32_t snd_wl1_{0};
    uint32_t snd_wl2_{0};
    bool has_snd_wl_{false};

    bool has_rtt_{false};
    double srtt_ms_{0.0};
    double rttvar_ms_{0.0};
    uint32_t rto_ms_{kInitialRtoMs};

    std::chrono::steady_clock::time_point syn_created_at_{};
    std::chrono::steady_clock::time_point syn_sent_at_{};
    uint32_t syn_rto_ms_{kInitialRtoMs};
    int syn_retries_{0};

    ContiguousByteRing rcv_buf_;
    int adopted_fd_{-1};
    bool write_eof_{false}, io_error_{false};
    bool watch_write_{false}, watch_read_{false}, refresh_pending_{false};
    uint8_t* parked_{nullptr};
    size_t parked_cap_{0}, parked_n_{0};
    std::vector<OooSeg> ooo_segs_;
    size_t ooo_bytes_{0};
    uint32_t last_ooo_seq_{0};
    bool has_last_ooo_{false};
    std::deque<TxSeg> tx_unacked_;
    size_t in_flight_bytes_{0};

    bool peer_eof_{false};
    bool fin_queued_{false};
    bool aborted_{false};
    std::chrono::seconds idle_timeout_{kTcpIdleSeconds};
    std::chrono::steady_clock::time_point last_active_{};
    std::chrono::steady_clock::time_point persist_sent_at_{};
    uint32_t persist_rto_ms_{kInitialPersistMs};
    bool zero_wnd_active_{false};
    std::chrono::steady_clock::time_point zero_wnd_since_{};
    bool has_challenge_window_{false};
    std::chrono::steady_clock::time_point challenge_ack_window_start_{};
    uint32_t challenge_ack_count_{0};
    std::chrono::steady_clock::time_point closed_at_{};
};

class UserSpaceStack::TcpFlowStream : public TunnelStream {
public:
    TcpFlowStream(std::shared_ptr<TcpConn> conn, bool finish_on_destroy)
        : conn_(std::move(conn)), finish_on_destroy_(finish_on_destroy) {}

    ~TcpFlowStream() override {
        auto conn = conn_;
        if (finish_on_destroy_ && conn && !conn->is_adopted()) {
            conn->finish_downlink();
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        auto conn = conn_;
        return conn->read(buffer, capacity);
    }
    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        auto conn = conn_;
        return conn->read_sniff(buffer, capacity, timeout_ms);
    }
    size_t write(const uint8_t* data, size_t length) override {
        auto conn = conn_;
        return conn->write(data, length);
    }
    void report_connect(bool ok) override {
        auto conn = conn_;
        conn->report_connect(ok);
    }
    bool is_adopted() const override {
        auto conn = conn_;
        return conn->is_adopted();
    }
    bool try_adopt_native_tcp_fd(int fd, const TrafficCounters& stats, int idle,
                                  const uint8_t* first, size_t size) override {
        auto conn = conn_;
        return conn->adopt(conn, fd, stats, idle, first, size);
    }
    void finish_downlink() override {
        auto conn = conn_;
        if (conn->is_adopted()) return;
        conn->finish_downlink();
    }
    void abort() override {
        auto conn = conn_;
        conn->abort(true);
    }

private:
    std::shared_ptr<TcpConn> conn_;
    bool finish_on_destroy_{false};
};

void UserSpaceStack::StackCore::reclaim_tcp_slot_locked() {
    auto oldest_tw = tcp_conns.end();
    std::chrono::steady_clock::time_point oldest_tw_at{};
    for (auto it = tcp_conns.begin(); it != tcp_conns.end();) {
        if (it->second->is_closed_state()) {
            auto next_it = std::next(it);
            erase_tcp_locked(it);
            it = next_it;
            continue;
        }
        std::chrono::steady_clock::time_point tw_at{};
        if (it->second->is_timewait_state(&tw_at)) {
            if (oldest_tw == tcp_conns.end() || tw_at < oldest_tw_at) {
                oldest_tw = it;
                oldest_tw_at = tw_at;
            }
        }
        ++it;
    }
    if (tcp_conns.size() >= kMaxTotalTcpConns && oldest_tw != tcp_conns.end()) {
        erase_tcp_locked(oldest_tw);
    }
}

void UserSpaceStack::StackCore::reclaim_udp_slot_locked(
    SmallVec<std::shared_ptr<UdpFlow>, 8>& evicted) {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = udp_flows.begin(); it != udp_flows.end();) {
        if (it->second->is_expired(now)) {
            evicted.push_back(it->second);
            auto next_it = std::next(it);
            erase_udp_locked(it);
            it = next_it;
        } else {
            ++it;
        }
    }
}

// --------------------------------------------------------- UserSpaceStack ---

UserSpaceStack::UserSpaceStack(uint16_t mtu, SendPacketFn send_fn, NewFlowFn new_flow_fn)
    : core_(std::make_shared<StackCore>(mtu, std::move(send_fn), std::move(new_flow_fn))) {}

UserSpaceStack::~UserSpaceStack() {
    close_all();
    if (core_) {
        core_->detach_sinks_and_wait();
    }
}

void UserSpaceStack::set_mtu(uint16_t mtu) {
    core_->mtu.store(mtu, std::memory_order_relaxed);
}

uint16_t UserSpaceStack::mtu() const {
    return core_->mtu.load(std::memory_order_relaxed);
}

size_t UserSpaceStack::active_tcp_count() const {
    auto core = core_;
    std::lock_guard<std::mutex> lock(core->mutex);
    return core->tcp_conns.size();
}

size_t UserSpaceStack::active_udp_count() const {
    auto core = core_;
    std::lock_guard<std::mutex> lock(core->mutex);
    return core->udp_flows.size();
}

void UserSpaceStack::receive_ip_packet(uint64_t peer_id, const uint8_t* data, size_t len) {
    auto core = core_;
    if (core->is_closed()) return;
    auto ip = parse_ip_packet(data, len);
    if (!ip.has_value()) return;

    if (ip->proto == kProtoIcmpV4 || ip->proto == kProtoIcmpV6) {
        if (ip->l4 == nullptr || ip->l4_len < 8) return;
        if (!is_icmp_echo_addr_allowed(ip->src, ip->dst)) return;
        const size_t ip_hdr_len = ip->src.is_v4() ? 20u : 40u;
        const uint16_t cur_mtu = core->current_mtu();
        const size_t max_pkt =
            cur_mtu > ip_hdr_len ? static_cast<size_t>(cur_mtu) : (ip_hdr_len + 1200u);
        if (ip_hdr_len + ip->l4_len > max_pkt) return;

        if (ip->proto == kProtoIcmpV4 && ip->src.is_v4()) {
            if (ip->l4[0] != 8 || ip->l4[1] != 0) return;
            if (fold_and_complement(ones_complement_add(ip->l4, ip->l4_len)) != 0) return;
            uint16_t ip_id = core->next_ip_id.fetch_add(1, std::memory_order_relaxed);
            std::vector<uint8_t> pkt;
            pkt.reserve(20 + ip->l4_len);
            pkt.resize(20);
            pkt.insert(pkt.end(), ip->l4, ip->l4 + ip->l4_len);
            write_ip_header_in_place(pkt.data(), ip->dst, ip->src, kProtoIcmpV4, ip->l4_len, ip_id);
            uint8_t* reply = pkt.data() + 20;
            reply[0] = 0;  // Echo Reply
            reply[2] = 0;
            reply[3] = 0;
            uint16_t csum = fold_and_complement(ones_complement_add(reply, ip->l4_len));
            reply[2] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
            reply[3] = static_cast<uint8_t>(csum & 0xFFu);
            core->send_packet(peer_id, std::move(pkt));
        } else if (ip->proto == kProtoIcmpV6 && ip->src.is_v6()) {
            if (ip->l4[0] != 128 || ip->l4[1] != 0) return;
            if (pseudo_header_checksum(ip->src, ip->dst, kProtoIcmpV6, ip->l4, ip->l4_len) != 0) {
                return;
            }
            uint16_t ip_id = core->next_ip_id.fetch_add(1, std::memory_order_relaxed);
            std::vector<uint8_t> pkt;
            pkt.reserve(40 + ip->l4_len);
            pkt.resize(40);
            pkt.insert(pkt.end(), ip->l4, ip->l4 + ip->l4_len);
            write_ip_header_in_place(pkt.data(), ip->dst, ip->src, kProtoIcmpV6, ip->l4_len, ip_id);
            uint8_t* reply = pkt.data() + 40;
            reply[0] = 129;  // ICMPv6 Echo Reply
            reply[2] = 0;
            reply[3] = 0;
            uint16_t csum =
                pseudo_header_checksum(ip->dst, ip->src, kProtoIcmpV6, reply, ip->l4_len);
            reply[2] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
            reply[3] = static_cast<uint8_t>(csum & 0xFFu);
            core->send_packet(peer_id, std::move(pkt));
        }
        return;
    }

    if (ip->proto == kProtoUdp) {
        if (ip->l4 == nullptr || ip->l4_len < 8) return;
        const uint16_t src_port = static_cast<uint16_t>((uint16_t(ip->l4[0]) << 8) | ip->l4[1]);
        const uint16_t dst_port = static_cast<uint16_t>((uint16_t(ip->l4[2]) << 8) | ip->l4[3]);
        const uint16_t udp_len = static_cast<uint16_t>((uint16_t(ip->l4[4]) << 8) | ip->l4[5]);
        const uint16_t udp_csum = static_cast<uint16_t>((uint16_t(ip->l4[6]) << 8) | ip->l4[7]);
        if (src_port == 0 || dst_port == 0 || udp_len < 8 || udp_len > ip->l4_len) return;

        if (ip->src.is_v6()) {
            // RFC 8200 §8.1: IPv6 UDP checksum 0 is invalid.
            if (udp_csum == 0) return;
            if (pseudo_header_checksum(ip->src, ip->dst, kProtoUdp, ip->l4, udp_len) != 0) return;
        } else if (udp_csum != 0) {
            if (pseudo_header_checksum(ip->src, ip->dst, kProtoUdp, ip->l4, udp_len) != 0) return;
        }

        const FlowTuple tuple{peer_id, ip->src, src_port, ip->dst, dst_port};
        std::shared_ptr<UdpFlow> flow;
        SmallVec<std::shared_ptr<UdpFlow>, 8> expired_flows;
        std::shared_ptr<TunnelStream> new_stream;
        {
            std::lock_guard<std::mutex> lock(core->mutex);
            if (core->is_closed()) return;
            const auto now = std::chrono::steady_clock::now();
            auto it = core->udp_flows.find(tuple);
            if (it != core->udp_flows.end() && !it->second->is_expired(now)) {
                flow = it->second;
            } else {
                if (!core->accepts_passive_flows()) {
                    if (it != core->udp_flows.end()) {
                        expired_flows.push_back(it->second);
                        core->erase_udp_locked(it);
                    }
                } else {
                    if (it != core->udp_flows.end()) {
                        expired_flows.push_back(it->second);
                        core->erase_udp_locked(it);
                    }
                    if (core->udp_flows.size() >= kMaxTotalUdpFlows) {
                        core->reclaim_udp_slot_locked(expired_flows);
                    }
                    if (core->udp_flows.size() < kMaxTotalUdpFlows) {
                        size_t peer_udp = core->udp_count_by_peer[peer_id];
                        if (peer_udp < kMaxPerPeerUdpFlows) {
                            flow = std::make_shared<UdpFlow>(core, tuple);
                            core->udp_flows[tuple] = flow;
                            core->udp_count_by_peer[peer_id] = peer_udp + 1;
                            new_stream = std::make_shared<UdpFlowStream>(flow, false);
                        }
                    }
                }
            }
        }

        for (auto& ef : expired_flows) {
            ef->close(true, /*unregister_from_table=*/false);
        }
        if (!flow) return;

        flow->enqueue(ip->l4 + 8, udp_len - 8);

        if (new_stream) {
            Destination dest{ip->dst.to_string(), dst_port, Transport::Udp};
            core->dispatch_new_flow(peer_id, std::move(dest), std::move(new_stream));
        }
        return;
    }

    if (ip->proto == kProtoTcp) {
        auto seg = parse_tcp_segment(ip->src, ip->dst, ip->l4, ip->l4_len);
        if (!seg.has_value()) return;

        const FlowTuple tuple{peer_id, ip->src, seg->src_port, ip->dst, seg->dst_port};
        std::shared_ptr<TcpConn> conn;
        std::vector<uint8_t> immediate_pkt;
        const bool is_pure_syn = ((seg->flags & (kTcpSyn | kTcpAck | kTcpRst)) == kTcpSyn);

        {
            std::lock_guard<std::mutex> lock(core->mutex);
            if (core->is_closed()) return;
            auto it = core->tcp_conns.find(tuple);
            if (it != core->tcp_conns.end()) {
                if (is_pure_syn && core->accepts_passive_flows() &&
                    it->second->is_closed_or_timewait()) {
                    core->erase_tcp_locked(it);
                    it = core->tcp_conns.end();
                } else {
                    conn = it->second;
                }
            }
            if (!conn) {
                if (is_pure_syn && core->accepts_passive_flows()) {
                    if (core->tcp_conns.size() >= kMaxTotalTcpConns) {
                        core->reclaim_tcp_slot_locked();
                    }
                    if (core->tcp_conns.size() >= kMaxTotalTcpConns) return;
                    size_t peer_tcp = core->tcp_count_by_peer[peer_id];
                    if (peer_tcp >= kMaxPerPeerTcpConns) return;
                    conn = TcpConn::create_server(core, tuple, *seg, immediate_pkt);
                    core->tcp_conns[tuple] = conn;
                    core->tcp_count_by_peer[peer_id] = peer_tcp + 1;
                    // Do NOT dispatch new_flow_fn yet: wait for the 3-way handshake ACK!
                    conn.reset();
                } else if (!(seg->flags & kTcpRst)) {
                    uint16_t ip_id = core->next_ip_id.fetch_add(1, std::memory_order_relaxed);
                    if (seg->flags & kTcpAck) {
                        immediate_pkt = build_tcp_ip_packet_raw(ip->dst, seg->dst_port,
                                                                ip->src, seg->src_port,
                                                                seg->ack, 0, kTcpRst, 0,
                                                                nullptr, 0, nullptr, 0, ip_id);
                    } else {
                        uint32_t ack = seg->seq + static_cast<uint32_t>(seg->payload_len) +
                                       ((seg->flags & kTcpSyn) ? 1u : 0u) +
                                       ((seg->flags & kTcpFin) ? 1u : 0u);
                        immediate_pkt = build_tcp_ip_packet_raw(ip->dst, seg->dst_port,
                                                                ip->src, seg->src_port,
                                                                0, ack, kTcpRst | kTcpAck, 0,
                                                                nullptr, 0, nullptr, 0, ip_id);
                    }
                }
            }
        }

        if (!immediate_pkt.empty()) {
            core->send_packet(peer_id, std::move(immediate_pkt));
            return;
        }

        if (conn) {
            std::vector<std::vector<uint8_t>> out_pkts;
            bool became_established = false;
            conn->on_segment(*seg, out_pkts, became_established);
            if (conn->is_closed_state()) {
                core->erase_tcp_if_same(tuple, conn.get());
            }
            for (auto& pkt : out_pkts) {
                core->send_packet(peer_id, std::move(pkt));
            }
            if (became_established && core->accepts_passive_flows()) {
                auto new_stream = std::make_shared<TcpFlowStream>(conn, false);
                Destination dest{ip->dst.to_string(), seg->dst_port, Transport::Tcp};
                core->dispatch_new_flow(peer_id, std::move(dest), std::move(new_stream));
            }
        }
    }
}

bool UserSpaceStack::consume_if_tracked(uint64_t peer_id, const uint8_t* data, size_t len) {
    auto core = core_;
    if (core->is_closed()) return false;
    auto ip = parse_ip_packet(data, len);
    if (!ip.has_value() || ip->l4 == nullptr) return false;

    if (ip->proto == kProtoTcp) {
        if (ip->l4_len < 20) return false;
        const uint16_t src_port = static_cast<uint16_t>((uint16_t(ip->l4[0]) << 8) | ip->l4[1]);
        const uint16_t dst_port = static_cast<uint16_t>((uint16_t(ip->l4[2]) << 8) | ip->l4[3]);
        if (src_port == 0 || dst_port == 0) return false;
        const FlowTuple tuple{peer_id, ip->src, src_port, ip->dst, dst_port};
        std::shared_ptr<TcpConn> conn;
        {
            // Single atomic lookup: grab the tracked `shared_ptr<TcpConn>` directly so
            // concurrent removal never falls through to an untracked `RST` response.
            std::lock_guard<std::mutex> lock(core->mutex);
            if (core->is_closed()) return false;
            auto it = core->tcp_conns.find(tuple);
            if (it == core->tcp_conns.end()) return false;
            conn = it->second;
        }
        auto seg = parse_tcp_segment(ip->src, ip->dst, ip->l4, ip->l4_len);
        if (!seg.has_value()) {
            return true;  // Corrupt TCP segment on a tracked tuple: consume and drop.
        }
        std::vector<std::vector<uint8_t>> out_pkts;
        bool became_established = false;
        conn->on_segment(*seg, out_pkts, became_established);
        if (conn->is_closed_state()) {
            core->erase_tcp_if_same(tuple, conn.get());
        }
        for (auto& pkt : out_pkts) {
            core->send_packet(peer_id, std::move(pkt));
        }
        if (became_established && core->accepts_passive_flows()) {
            auto new_stream = std::make_shared<TcpFlowStream>(conn, false);
            Destination dest{ip->dst.to_string(), seg->dst_port, Transport::Tcp};
            core->dispatch_new_flow(peer_id, std::move(dest), std::move(new_stream));
        }
        return true;
    }

    if (ip->proto == kProtoUdp) {
        if (ip->l4_len < 8) return false;
        const uint16_t src_port = static_cast<uint16_t>((uint16_t(ip->l4[0]) << 8) | ip->l4[1]);
        const uint16_t dst_port = static_cast<uint16_t>((uint16_t(ip->l4[2]) << 8) | ip->l4[3]);
        if (src_port == 0 || dst_port == 0) return false;
        const FlowTuple tuple{peer_id, ip->src, src_port, ip->dst, dst_port};
        std::shared_ptr<UdpFlow> flow;
        std::shared_ptr<UdpFlow> expired_flow;
        {
            std::lock_guard<std::mutex> lock(core->mutex);
            if (core->is_closed()) return false;
            auto it = core->udp_flows.find(tuple);
            if (it == core->udp_flows.end()) return false;
            if (it->second->is_expired(std::chrono::steady_clock::now())) {
                expired_flow = it->second;
                core->erase_udp_locked(it);
            } else {
                flow = it->second;
            }
        }
        if (expired_flow) {
            expired_flow->close(true, /*unregister_from_table=*/false);
            return false;
        }
        const uint16_t udp_len = static_cast<uint16_t>((uint16_t(ip->l4[4]) << 8) | ip->l4[5]);
        const uint16_t udp_csum = static_cast<uint16_t>((uint16_t(ip->l4[6]) << 8) | ip->l4[7]);
        if (udp_len < 8 || udp_len > ip->l4_len) return true;
        if (ip->src.is_v6()) {
            if (udp_csum == 0 ||
                pseudo_header_checksum(ip->src, ip->dst, kProtoUdp, ip->l4, udp_len) != 0) {
                return true;
            }
        } else if (udp_csum != 0 &&
                   pseudo_header_checksum(ip->src, ip->dst, kProtoUdp, ip->l4, udp_len) != 0) {
            return true;
        }
        flow->enqueue(ip->l4 + 8, udp_len - 8);
        return true;
    }

    return false;
}

void UserSpaceStack::tick() {
    tick_at(std::chrono::steady_clock::now());
}

void UserSpaceStack::tick_at(std::chrono::steady_clock::time_point now) {
    auto core = core_;
    if (core->is_closed()) return;
    std::vector<std::pair<FlowTuple, std::shared_ptr<TcpConn>>> tcp_list;
    std::vector<std::pair<FlowTuple, std::shared_ptr<UdpFlow>>> udp_list;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        core->prune_recent_client_tcp_locked(now);
        if (core->tcp_conns.empty() && core->udp_flows.empty()) return;
        tcp_list.reserve(core->tcp_conns.size());
        for (const auto& kv : core->tcp_conns) tcp_list.push_back(kv);
        udp_list.reserve(core->udp_flows.size());
        for (const auto& kv : core->udp_flows) udp_list.push_back(kv);
    }

    std::vector<std::pair<FlowTuple, const TcpConn*>> dead_tcp;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> out_pkts;
    for (auto& [key, conn] : tcp_list) {
        std::vector<std::vector<uint8_t>> pkts;
        if (conn->on_tick(now, pkts)) {
            dead_tcp.emplace_back(key, conn.get());
        }
        for (auto& p : pkts) {
            out_pkts.emplace_back(key.peer_id, std::move(p));
        }
    }

    std::vector<std::pair<FlowTuple, const UdpFlow*>> dead_udp;
    for (auto& [key, flow] : udp_list) {
        if (flow->should_prune(now)) {
            dead_udp.emplace_back(key, flow.get());
        }
    }

    if (!dead_tcp.empty() || !dead_udp.empty()) {
        std::lock_guard<std::mutex> lock(core->mutex);
        for (const auto& [k, conn_ptr] : dead_tcp) {
            auto it = core->tcp_conns.find(k);
            if (it != core->tcp_conns.end() && it->second.get() == conn_ptr) {
                core->erase_tcp_locked(it);
            }
        }
        for (const auto& [k, flow_ptr] : dead_udp) {
            auto it = core->udp_flows.find(k);
            if (it != core->udp_flows.end() && it->second.get() == flow_ptr) {
                core->erase_udp_locked(it);
            }
        }
    }

    for (auto& [pid, pkt] : out_pkts) {
        core->send_packet(pid, std::move(pkt));
    }
}

void UserSpaceStack::remove_peer(uint64_t peer_id) {
    auto core = core_;
    std::shared_ptr<IpStackRelayReactor> reactor;
    std::vector<std::shared_ptr<TcpConn>> tcps;
    std::vector<std::shared_ptr<UdpFlow>> udps;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        reactor = core->reactor;
        for (auto it = core->tcp_conns.begin(); it != core->tcp_conns.end();) {
            if (it->first.peer_id == peer_id) {
                tcps.push_back(it->second);
                auto next_it = std::next(it);
                core->erase_tcp_locked(it);
                it = next_it;
            } else {
                ++it;
            }
        }
        for (auto it = core->udp_flows.begin(); it != core->udp_flows.end();) {
            if (it->first.peer_id == peer_id) {
                udps.push_back(it->second);
                auto next_it = std::next(it);
                core->erase_udp_locked(it);
                it = next_it;
            } else {
                ++it;
            }
        }
    }
    for (auto& c : tcps) c->abort(false, /*unregister_from_table=*/false);
    for (auto& u : udps) u->close(true, /*unregister_from_table=*/false);
    if (reactor) reactor->close_owner_sync(core.get(), peer_id);
}

void UserSpaceStack::close_all() {
    auto core = core_;
    core->closed.store(true, std::memory_order_release);
    std::shared_ptr<IpStackRelayReactor> reactor;
    std::vector<std::shared_ptr<TcpConn>> tcps;
    std::vector<std::shared_ptr<UdpFlow>> udps;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        reactor = core->reactor;
        for (auto& kv : core->tcp_conns) tcps.push_back(kv.second);
        for (auto& kv : core->udp_flows) udps.push_back(kv.second);
        core->tcp_conns.clear();
        core->udp_flows.clear();
        core->tcp_count_by_peer.clear();
        core->udp_count_by_peer.clear();
        core->recent_tcp_tuples.clear();
    }
    for (auto& c : tcps) c->abort(false, /*unregister_from_table=*/false);
    for (auto& u : udps) u->close(true, /*unregister_from_table=*/false);
    if (reactor) {
        reactor->close_owner_sync(core.get());
        // A carrier callback can close its own stack. Leave the shard pinned
        // until an external close or the stack destructor can join it.
        if (reactor->on_shard()) return;
    }
    std::lock_guard lock(core->mutex);
    core->reactor.reset();
}

std::shared_ptr<TunnelStream> UserSpaceStack::dial_tcp(const IpAddr& local_ip,
                                                       const IpAddr& target_ip,
                                                       uint16_t target_port,
                                                       int connect_timeout_ms) {
    auto core = core_;
    if (core->is_closed() ||
        !local_ip.valid() || local_ip.family != target_ip.family || target_port == 0) {
        return nullptr;
    }

    FlowTuple tuple{};
    std::shared_ptr<TcpConn> conn;
    std::vector<uint8_t> syn_pkt;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        if (core->is_closed()) return nullptr;
        if (core->tcp_conns.size() >= kMaxTotalTcpConns) {
            core->reclaim_tcp_slot_locked();
        }
        if (core->tcp_conns.size() >= kMaxTotalTcpConns) return nullptr;
        uint16_t local_port = core->allocate_ephemeral_port_locked(local_ip, target_ip,
                                                                   target_port, true);
        if (local_port == 0) return nullptr;
        tuple = FlowTuple{0, target_ip, target_port, local_ip, local_port};
        conn = TcpConn::create_client(core, tuple, syn_pkt);
        core->tcp_conns[tuple] = conn;
        ++core->tcp_count_by_peer[0];
    }

    if (!syn_pkt.empty()) {
        core->send_packet(0, std::move(syn_pkt));
    }

    if (!conn->wait_client_connected(connect_timeout_ms)) {
        core->erase_tcp_if_same(tuple, conn.get());
        return nullptr;
    }
    return std::make_shared<TcpFlowStream>(conn, true);
}

std::shared_ptr<TunnelStream> UserSpaceStack::open_udp(const IpAddr& local_ip,
                                                       const IpAddr& target_ip,
                                                       uint16_t target_port) {
    auto core = core_;
    if (core->is_closed() ||
        !local_ip.valid() || local_ip.family != target_ip.family || target_port == 0) {
        return nullptr;
    }

    std::shared_ptr<UdpFlow> flow;
    SmallVec<std::shared_ptr<UdpFlow>, 8> expired_flows;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        if (core->is_closed()) return nullptr;
        if (core->udp_flows.size() >= kMaxTotalUdpFlows) {
            core->reclaim_udp_slot_locked(expired_flows);
        }
        if (core->udp_flows.size() >= kMaxTotalUdpFlows) {
            // Release lock before closing any reclaimed flows.
            flow.reset();
        } else {
            uint16_t local_port = core->allocate_ephemeral_port_locked(local_ip, target_ip,
                                                                       target_port, false);
            if (local_port != 0) {
                FlowTuple tuple{0, target_ip, target_port, local_ip, local_port};
                flow = std::make_shared<UdpFlow>(core, tuple);
                core->udp_flows[tuple] = flow;
                ++core->udp_count_by_peer[0];
            }
        }
    }
    for (auto& ef : expired_flows) {
        ef->close(true, /*unregister_from_table=*/false);
    }
    if (!flow) return nullptr;
    return std::make_shared<UdpFlowStream>(flow, true);
}

}  // namespace kerlico::ip_stack
