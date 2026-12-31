#pragma once

#include "kerlico/outbound/p2p_assist.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <sys/socket.h>

namespace kerlico::p2p_detail {

inline constexpr uint8_t kProtocolVersion = 0x02;
inline constexpr uint8_t kCommitByte = 0xA5;

inline constexpr size_t kMaxWireIpCandidates = 8;
inline constexpr size_t kMaxWireMappedEndpoints = kMaxP2pMappedEndpoints;  // 4
inline constexpr size_t kWireMappedSlotBytes = 128;                        // 1-byte len + 127 chars

// REGISTER wire frame (752 bytes, fits in a single TCP segment):
//   [0..3]     "KP2R" (4)
//   [4]        version = 0x02 (1)
//   [5]        op (1)
//   [6..21]    rendezvous_id (16)
//   [22..29]   unix_timestamp_be64 (8)
//   [30..45]   client_nonce (16)
//   [46]       ip_cand_count (0..8) (1)
//   [47]       mapped_ep_count (0..4) (1)
//   [48..207]  ip_candidates[8] (160)
//   [208..719] mapped_endpoints[4] (512)
//   [720..751] HMAC-SHA256 over [0..719] (32)
inline constexpr size_t kRegisterBodyBytes = 720;
inline constexpr size_t kRegisterWireBytes = 752;

// RESPONSE wire frame (800 bytes, fits in a single TCP segment):
//   [0..3]     "KP2A" (4)
//   [4]        version = 0x02 (1)
//   [5]        status (1)
//   [6..21]    rendezvous_id (16)
//   [22..37]   echo_client_nonce (16)
//   [38..53]   pair_nonce (16)
//   [54..73]   self_observed (20)
//   [74..93]   peer_observed (20)
//   [94]       peer_ip_count (0..8) (1)
//   [95]       peer_mapped_count (0..4) (1)
//   [96..255]  peer_ip_candidates[8] (160)
//   [256..767] peer_mapped_endpoints[4] (512)
//   [768..799] HMAC-SHA256 over [0..767] (32)
inline constexpr size_t kResponseBodyBytes = 768;
inline constexpr size_t kResponseWireBytes = 800;

inline constexpr size_t kPeerGreetingBytes = 22;

inline constexpr uint8_t kOpDial = 0x00;
inline constexpr uint8_t kOpListen = 0x01;
inline constexpr uint8_t kOpProbeOnly = 0x02;

inline constexpr uint8_t kStatusPunchGo = 0x01;
inline constexpr uint8_t kStatusProbeOk = 0x02;
inline constexpr uint8_t kStatusWaitTimeout = 0x03;

inline constexpr int64_t kEmfileBackoffMs = 50;

struct WireIpEndpoint {
    uint8_t family{0};  // 4, 6, or 0
    std::array<uint8_t, 16> bytes{};
    uint16_t port{0};

    P2pEndpoint to_public() const {
        P2pEndpoint ep;
        if (family == 4 && port != 0) {
            char buf[INET_ADDRSTRLEN]{};
            in_addr a4{};
            std::memcpy(&a4, bytes.data(), 4);
            if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) != nullptr) {
                ep.address = buf;
                ep.port = port;
            }
        } else if (family == 6 && port != 0) {
            char buf[INET6_ADDRSTRLEN]{};
            in6_addr a6{};
            std::memcpy(&a6, bytes.data(), 16);
            if (::inet_ntop(AF_INET6, &a6, buf, sizeof(buf)) != nullptr) {
                ep.address = buf;
                ep.port = port;
            }
        }
        return ep;
    }

    static WireIpEndpoint from_ip_port(const std::string& ip_text, uint16_t port) noexcept {
        WireIpEndpoint out;
        if (port == 0) return out;
        in_addr a4{};
        if (::inet_pton(AF_INET, ip_text.c_str(), &a4) == 1) {
            out.family = 4;
            std::memcpy(out.bytes.data(), &a4, 4);
            out.port = port;
            return out;
        }
        in6_addr a6{};
        if (::inet_pton(AF_INET6, ip_text.c_str(), &a6) == 1) {
            static constexpr uint8_t kV4MappedPrefix[12] = {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
            if (std::memcmp(a6.s6_addr, kV4MappedPrefix, 12) == 0) {
                out.family = 4;
                std::memcpy(out.bytes.data(), a6.s6_addr + 12, 4);
            } else {
                out.family = 6;
                std::memcpy(out.bytes.data(), &a6, 16);
            }
            out.port = port;
        }
        return out;
    }

    static WireIpEndpoint from_sockaddr(const sockaddr_storage& ss) noexcept {
        WireIpEndpoint out;
        if (ss.ss_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
            out.family = 4;
            std::memcpy(out.bytes.data(), &sin->sin_addr, 4);
            out.port = ntohs(sin->sin_port);
        } else if (ss.ss_family == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
            // Unwrap IPv4-mapped IPv6 `::ffff:a.b.c.d` when accepted on a dual-stack `::` socket.
            static constexpr uint8_t kV4MappedPrefix[12] = {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
            if (std::memcmp(sin6->sin6_addr.s6_addr, kV4MappedPrefix, 12) == 0) {
                out.family = 4;
                std::memcpy(out.bytes.data(), sin6->sin6_addr.s6_addr + 12, 4);
            } else {
                out.family = 6;
                std::memcpy(out.bytes.data(), &sin6->sin6_addr, 16);
            }
            out.port = ntohs(sin6->sin6_port);
        }
        return out;
    }

    bool to_sockaddr(sockaddr_storage& ss, socklen_t& slen) const noexcept {
        std::memset(&ss, 0, sizeof(ss));
        if (family == 4 && port != 0) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(port);
            std::memcpy(&sin->sin_addr, bytes.data(), 4);
            slen = sizeof(sockaddr_in);
            return true;
        }
        if (family == 6 && port != 0) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(port);
            std::memcpy(&sin6->sin6_addr, bytes.data(), 16);
            slen = sizeof(sockaddr_in6);
            return true;
        }
        return false;
    }

    bool is_unspecified() const noexcept {
        if (family == 4) {
            return bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 0;
        }
        if (family == 6) {
            for (uint8_t b : bytes) {
                if (b != 0) return false;
            }
            return true;
        }
        return true;
    }

    bool is_loopback() const noexcept {
        if (family == 4) {
            return bytes[0] == 127;
        }
        if (family == 6) {
            for (int i = 0; i < 15; ++i) {
                if (bytes[i] != 0) return false;
            }
            return bytes[15] == 1;
        }
        return false;
    }

    bool operator==(const WireIpEndpoint& o) const noexcept {
        return family == o.family && port == o.port && bytes == o.bytes;
    }
};

uint64_t read_be64(const uint8_t* p) noexcept;
uint64_t unix_now_sec() noexcept;
bool set_cloexec(int fd) noexcept;
bool set_nonblocking(int fd, bool nonblock) noexcept;
void set_reuse_addr_port(int fd) noexcept;
int send_no_sigpipe(int fd, const uint8_t* data, size_t len) noexcept;
std::string strip_brackets_if_v6(const std::string& host);
bool parse_ip_port_to_sockaddr(const std::string& ip_text,
                               uint16_t port,
                               sockaddr_storage& ss,
                               socklen_t& slen,
                               int& af_out) noexcept;
void compute_hmac_sha256(const std::array<uint8_t, 32>& key,
                         const uint8_t* data,
                         size_t len,
                         uint8_t out32[32]) noexcept;
void build_peer_greeting(const std::array<uint8_t, 32>& secret,
                         const std::array<uint8_t, 16>& rendezvous_id,
                         const std::array<uint8_t, 16>& pair_nonce,
                         uint8_t sender_side,
                         bool via_connect,
                         std::array<uint8_t, kPeerGreetingBytes>& out) noexcept;
bool verify_peer_greeting(const std::array<uint8_t, 32>& secret,
                          const std::array<uint8_t, 16>& rendezvous_id,
                          const std::array<uint8_t, 16>& pair_nonce,
                          uint8_t expected_peer_side,
                          const uint8_t received[kPeerGreetingBytes]) noexcept;
WireIpEndpoint read_wire_ep(const uint8_t* src20) noexcept;
void encode_register_frame(const std::array<uint8_t, 32>& secret,
                           uint8_t op,
                           const std::array<uint8_t, 16>& rendezvous_id,
                           uint64_t ts_sec,
                           const std::array<uint8_t, 16>& client_nonce,
                           const std::vector<WireIpEndpoint>& ip_cands,
                           const std::vector<std::string>& mapped_eps,
                           std::array<uint8_t, kRegisterWireBytes>& buf) noexcept;
std::array<uint8_t, kResponseWireBytes> encode_assist_response(
    const std::array<uint8_t, 32>& secret,
    uint8_t status,
    const std::array<uint8_t, 16>& rendezvous_id,
    const std::array<uint8_t, 16>& echo_client_nonce,
    const std::array<uint8_t, 16>& pair_nonce,
    const WireIpEndpoint& self_obs,
    const WireIpEndpoint& peer_obs,
    const std::vector<WireIpEndpoint>& peer_ips,
    const std::vector<std::string>& peer_mapped) noexcept;
bool decode_mapped_slots(const uint8_t* slots_base,
                         uint8_t count,
                         std::vector<std::string>& out);

}  // namespace kerlico::p2p_detail
