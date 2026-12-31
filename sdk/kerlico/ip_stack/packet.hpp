#pragma once

#include "kerlico/ip_stack/ip_stack.hpp"

namespace kerlico::ip_stack {

inline constexpr uint8_t kProtoIcmpV4 = 1;
inline constexpr uint8_t kProtoTcp = 6;
inline constexpr uint8_t kProtoUdp = 17;
inline constexpr uint8_t kProtoIcmpV6 = 58;

inline constexpr uint8_t kTcpFin = 0x01;
inline constexpr uint8_t kTcpSyn = 0x02;
inline constexpr uint8_t kTcpRst = 0x04;
inline constexpr uint8_t kTcpPsh = 0x08;
inline constexpr uint8_t kTcpAck = 0x10;

// TCP sequence numbers wrap. Compare signed differences within a window.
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

// Both parsers borrow the caller's packet. Neither payload pointer may
// outlive that storage or a refill of the tunnel receive buffer.
struct ParsedIpPacket {
    IpAddr src{};
    IpAddr dst{};
    uint8_t proto{0};
    const uint8_t* l4{nullptr};
    size_t l4_len{0};
};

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

bool is_icmp_echo_addr_allowed(const IpAddr& src_ip, const IpAddr& dst_ip);
uint32_t ones_complement_add(const uint8_t* data, size_t len, uint32_t sum = 0);
uint16_t fold_and_complement(uint32_t sum);
uint16_t pseudo_header_checksum(const IpAddr& src, const IpAddr& dst,
                                uint8_t proto, const uint8_t* l4, size_t l4_len);
void write_ip_header_in_place(uint8_t* pkt, const IpAddr& src, const IpAddr& dst,
                              uint8_t proto, size_t l4_len, uint16_t ip_id);
std::vector<uint8_t> build_tcp_ip_packet_raw(const IpAddr& src_ip, uint16_t src_port,
                                             const IpAddr& dst_ip, uint16_t dst_port,
                                             uint32_t seq, uint32_t ack,
                                             uint8_t flags, uint16_t window,
                                             const uint8_t* opt_data, size_t opt_len,
                                             const uint8_t* payload, size_t payload_len,
                                             uint16_t ip_id);
// A valid empty UDP payload has an engaged span. IPv4 permits an omitted
// checksum, while IPv6 requires one. Trailing IP padding is excluded.
std::optional<std::span<const uint8_t>> udp_payload(const ParsedIpPacket& ip);
std::optional<ParsedIpPacket> parse_ip_packet(const uint8_t* data, size_t len);
std::optional<ParsedTcpSegment> parse_tcp_segment(const IpAddr& src_ip,
                                                  const IpAddr& dst_ip,
                                                  const uint8_t* l4,
                                                  size_t l4_len);

}  // namespace kerlico::ip_stack
