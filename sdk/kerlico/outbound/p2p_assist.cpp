#include "kerlico/outbound/p2p_assist.hpp"

#include "kerlico/core/socket_tune.hpp"

#include <openssl/base64.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <ifaddrs.h>
#include <map>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>

namespace kerlico {

namespace {

constexpr uint8_t kProtocolVersion = 0x02;
constexpr uint8_t kCommitByte = 0xA5;

constexpr size_t kMaxWireIpCandidates = 8;
constexpr size_t kMaxWireMappedEndpoints = kMaxP2pMappedEndpoints;  // 4
constexpr size_t kWireMappedSlotBytes = 128;                        // 1-byte len + 127 chars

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
constexpr size_t kRegisterBodyBytes = 720;
constexpr size_t kRegisterWireBytes = 752;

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
constexpr size_t kResponseBodyBytes = 768;
constexpr size_t kResponseWireBytes = 800;

constexpr size_t kPeerGreetingBytes = 22;

constexpr uint8_t kOpDial = 0x00;
constexpr uint8_t kOpListen = 0x01;
constexpr uint8_t kOpProbeOnly = 0x02;

constexpr uint8_t kStatusPunchGo = 0x01;
constexpr uint8_t kStatusProbeOk = 0x02;
constexpr uint8_t kStatusWaitTimeout = 0x03;

constexpr uint64_t kMaxClockSkewSec = 120;
constexpr size_t kMaxAssistClients = 256;
constexpr size_t kMaxAssistWaiters = 512;
constexpr size_t kMaxAssistReplies = 512;
constexpr int64_t kPreAuthTimeoutMs = 1500;
constexpr int64_t kReplyTimeoutMs = 1500;
constexpr int64_t kEmfileBackoffMs = 50;
constexpr uint64_t kReplayBucketSpanSec = 64;
constexpr size_t kReplayBucketCount = 8;
constexpr size_t kMaxReplayEntriesPerBucket = 16384;
constexpr size_t kMaxPunchCandidateConns = 24;
constexpr int64_t kHappyEyeballsV6GraceMs = 40;

uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint64_t read_be64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

void write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

void write_be64(uint8_t* p, uint64_t v) noexcept {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

uint64_t unix_now_sec() noexcept {
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
    return secs <= 0 ? 0ULL : static_cast<uint64_t>(secs);
}

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool set_cloexec(int fd) noexcept {
    const int fl = ::fcntl(fd, F_GETFD, 0);
    return fl >= 0 && ::fcntl(fd, F_SETFD, fl | FD_CLOEXEC) == 0;
}

bool set_nonblocking(int fd, bool nonblock) noexcept {
    const int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl < 0) return false;
    const int desired = nonblock ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    return ::fcntl(fd, F_SETFL, desired) == 0;
}

void set_reuse_addr_port(int fd) noexcept {
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
#ifdef SO_NOSIGPIPE
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

int send_no_sigpipe(int fd, const uint8_t* data, size_t len) noexcept {
#ifdef MSG_NOSIGNAL
    const ssize_t n = ::send(fd, data, len, MSG_NOSIGNAL);
#else
    const ssize_t n = ::send(fd, data, len, 0);
#endif
    return static_cast<int>(n);
}

bool is_valid_dns_hostname(std::string_view host) noexcept {
    if (!host.empty() && host.back() == '.') {
        host.remove_suffix(1);
    }
    if (host.empty() || host.size() > 253) return false;
    size_t label_len = 0;
    bool any_alpha = false;
    for (size_t i = 0; i < host.size(); ++i) {
        const char c = host[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63) return false;
            label_len = 0;
            continue;
        }
        const bool is_alnum =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!is_alnum && c != '-' && c != '_') return false;
        if ((c == '-') && (label_len == 0 || i + 1 == host.size() || host[i + 1] == '.')) {
            return false;
        }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            any_alpha = true;
        }
        ++label_len;
    }
    return label_len >= 1 && label_len <= 63 && any_alpha;
}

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

std::string strip_brackets_if_v6(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        std::string inner = host.substr(1, host.size() - 2);
        if (inner.find(':') != std::string::npos) {
            return inner;
        }
    }
    return host;
}

bool parse_ip_port_to_sockaddr(const std::string& ip_text,
                               uint16_t port,
                               sockaddr_storage& ss,
                               socklen_t& slen,
                               int& af_out) noexcept {
    std::memset(&ss, 0, sizeof(ss));
    const std::string clean = strip_brackets_if_v6(ip_text);
    if (clean.empty()) return false;
    in_addr a4{};
    if (::inet_pton(AF_INET, clean.c_str(), &a4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = a4;
        slen = sizeof(sockaddr_in);
        af_out = AF_INET;
        return true;
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, clean.c_str(), &a6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = a6;
        slen = sizeof(sockaddr_in6);
        af_out = AF_INET6;
        return true;
    }
    const size_t pct = clean.find('%');
    if (clean.find(':') != std::string::npos && pct != std::string::npos && pct > 0 &&
        pct + 1 < clean.size()) {
        const std::string ip_part = clean.substr(0, pct);
        const std::string scope_part = clean.substr(pct + 1);
        if (::inet_pton(AF_INET6, ip_part.c_str(), &a6) == 1) {
            uint32_t scope_id = ::if_nametoindex(scope_part.c_str());
            if (scope_id == 0) {
                char* endp = nullptr;
                const unsigned long parsed = std::strtoul(scope_part.c_str(), &endp, 10);
                if (endp != scope_part.c_str() && endp != nullptr && *endp == '\0' &&
                    parsed > 0 && parsed <= UINT32_MAX) {
                    scope_id = static_cast<uint32_t>(parsed);
                }
            }
            if (scope_id != 0) {
                auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
                sin6->sin6_family = AF_INET6;
                sin6->sin6_port = htons(port);
                sin6->sin6_addr = a6;
                sin6->sin6_scope_id = scope_id;
                slen = sizeof(sockaddr_in6);
                af_out = AF_INET6;
                return true;
            }
        }
    }
    return false;
}

void compute_hmac_sha256(const std::array<uint8_t, 32>& key,
                         const uint8_t* data,
                         size_t len,
                         uint8_t out32[32]) noexcept {
    unsigned int out_len = 0;
    (void)::HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
                 data, len, out32, &out_len);
}

void build_peer_greeting(const std::array<uint8_t, 32>& secret,
                         const std::array<uint8_t, 16>& rendezvous_id,
                         const std::array<uint8_t, 16>& pair_nonce,
                         uint8_t sender_side,
                         bool via_connect,
                         std::array<uint8_t, kPeerGreetingBytes>& out) noexcept {
    uint8_t msg[9 + 16 + 16 + 1];
    std::memcpy(msg, "KP2P-PEER", 9);
    std::memcpy(msg + 9, rendezvous_id.data(), 16);
    std::memcpy(msg + 25, pair_nonce.data(), 16);
    msg[41] = sender_side;

    uint8_t full_hmac[32]{};
    compute_hmac_sha256(secret, msg, sizeof(msg), full_hmac);

    out[0] = 'K';
    out[1] = 'P';
    out[2] = '2';
    out[3] = 'P';
    out[4] = sender_side;
    out[5] = via_connect ? 0x01 : 0x00;
    std::memcpy(out.data() + 6, full_hmac, 16);
    OPENSSL_cleanse(full_hmac, sizeof(full_hmac));
}

bool verify_peer_greeting(const std::array<uint8_t, 32>& secret,
                          const std::array<uint8_t, 16>& rendezvous_id,
                          const std::array<uint8_t, 16>& pair_nonce,
                          uint8_t expected_peer_side,
                          const uint8_t received[kPeerGreetingBytes]) noexcept {
    if (received[0] != 'K' || received[1] != 'P' ||
        received[2] != '2' || received[3] != 'P') {
        return false;
    }
    if (received[4] != expected_peer_side) {
        return false;
    }
    std::array<uint8_t, kPeerGreetingBytes> expected{};
    build_peer_greeting(secret, rendezvous_id, pair_nonce, expected_peer_side,
                        received[5] != 0, expected);
    const bool ok = CRYPTO_memcmp(received + 6, expected.data() + 6, 16) == 0;
    OPENSSL_cleanse(expected.data(), expected.size());
    return ok;
}

void write_wire_ep(uint8_t* dst20, const WireIpEndpoint& ep) noexcept {
    dst20[0] = ep.family;
    dst20[1] = 0;
    std::memcpy(dst20 + 2, ep.bytes.data(), 16);
    write_be16(dst20 + 18, ep.port);
}

WireIpEndpoint read_wire_ep(const uint8_t* src20) noexcept {
    WireIpEndpoint ep;
    ep.family = src20[0];
    if (ep.family != 4 && ep.family != 6) {
        ep.family = 0;
        return ep;
    }
    std::memcpy(ep.bytes.data(), src20 + 2, 16);
    ep.port = read_be16(src20 + 18);
    return ep;
}

void encode_register_frame(const std::array<uint8_t, 32>& secret,
                           uint8_t op,
                           const std::array<uint8_t, 16>& rendezvous_id,
                           uint64_t ts_sec,
                           const std::array<uint8_t, 16>& client_nonce,
                           const std::vector<WireIpEndpoint>& ip_cands,
                           const std::vector<std::string>& mapped_eps,
                           std::array<uint8_t, kRegisterWireBytes>& buf) noexcept {
    buf.fill(0);
    buf[0] = 'K';
    buf[1] = 'P';
    buf[2] = '2';
    buf[3] = 'R';
    buf[4] = kProtocolVersion;
    buf[5] = op;
    std::memcpy(buf.data() + 6, rendezvous_id.data(), 16);
    write_be64(buf.data() + 22, ts_sec);
    std::memcpy(buf.data() + 30, client_nonce.data(), 16);

    const size_t n_ip = std::min(ip_cands.size(), kMaxWireIpCandidates);
    const size_t n_map = std::min(mapped_eps.size(), kMaxWireMappedEndpoints);
    buf[46] = static_cast<uint8_t>(n_ip);
    buf[47] = static_cast<uint8_t>(n_map);

    for (size_t i = 0; i < n_ip; ++i) {
        write_wire_ep(buf.data() + 48 + i * 20, ip_cands[i]);
    }
    for (size_t i = 0; i < n_map; ++i) {
        const std::string& s = mapped_eps[i];
        const size_t slen = std::min(s.size(), kMaxP2pMappedEndpointLen);
        uint8_t* slot = buf.data() + 208 + i * kWireMappedSlotBytes;
        slot[0] = static_cast<uint8_t>(slen);
        if (slen > 0) {
            std::memcpy(slot + 1, s.data(), slen);
        }
    }
    compute_hmac_sha256(secret, buf.data(), kRegisterBodyBytes, buf.data() + kRegisterBodyBytes);
}

std::array<uint8_t, kResponseWireBytes> encode_assist_response(
    const std::array<uint8_t, 32>& secret,
    uint8_t status,
    const std::array<uint8_t, 16>& rendezvous_id,
    const std::array<uint8_t, 16>& echo_client_nonce,
    const std::array<uint8_t, 16>& pair_nonce,
    const WireIpEndpoint& self_obs,
    const WireIpEndpoint& peer_obs,
    const std::vector<WireIpEndpoint>& peer_ips,
    const std::vector<std::string>& peer_mapped) noexcept {
    std::array<uint8_t, kResponseWireBytes> buf{};
    buf[0] = 'K';
    buf[1] = 'P';
    buf[2] = '2';
    buf[3] = 'A';
    buf[4] = kProtocolVersion;
    buf[5] = status;
    std::memcpy(buf.data() + 6, rendezvous_id.data(), 16);
    std::memcpy(buf.data() + 22, echo_client_nonce.data(), 16);
    std::memcpy(buf.data() + 38, pair_nonce.data(), 16);
    write_wire_ep(buf.data() + 54, self_obs);
    write_wire_ep(buf.data() + 74, peer_obs);

    const size_t n_ip = std::min(peer_ips.size(), kMaxWireIpCandidates);
    const size_t n_map = std::min(peer_mapped.size(), kMaxWireMappedEndpoints);
    buf[94] = static_cast<uint8_t>(n_ip);
    buf[95] = static_cast<uint8_t>(n_map);

    for (size_t i = 0; i < n_ip; ++i) {
        write_wire_ep(buf.data() + 96 + i * 20, peer_ips[i]);
    }
    for (size_t i = 0; i < n_map; ++i) {
        const std::string& s = peer_mapped[i];
        const size_t slen = std::min(s.size(), kMaxP2pMappedEndpointLen);
        uint8_t* slot = buf.data() + 256 + i * kWireMappedSlotBytes;
        slot[0] = static_cast<uint8_t>(slen);
        if (slen > 0) {
            std::memcpy(slot + 1, s.data(), slen);
        }
    }
    compute_hmac_sha256(secret, buf.data(), kResponseBodyBytes, buf.data() + kResponseBodyBytes);
    return buf;
}

bool decode_mapped_slots(const uint8_t* slots_base,
                         uint8_t count,
                         std::vector<std::string>& out) {
    out.clear();
    if (count > kMaxWireMappedEndpoints) return false;
    out.reserve(count);
    for (uint8_t i = 0; i < count; ++i) {
        const uint8_t* slot = slots_base + static_cast<size_t>(i) * kWireMappedSlotBytes;
        const uint8_t slen = slot[0];
        if (slen == 0 || slen > kMaxP2pMappedEndpointLen) return false;
        std::string text(reinterpret_cast<const char*>(slot + 1), slen);
        std::string host;
        uint16_t port = 0;
        if (!split_p2p_endpoint_host_port(text, host, port)) return false;
        out.push_back(std::move(text));
    }
    return true;
}

}  // namespace

std::string P2pEndpoint::to_string() const {
    if (!valid()) return {};
    if (address.find(':') != std::string::npos) {
        return "[" + address + "]:" + std::to_string(port);
    }
    return address + ":" + std::to_string(port);
}

bool parse_p2p_rendezvous_id_hex(const std::string& hex,
                                 std::array<uint8_t, 16>& out) noexcept {
    if (hex.size() != 32) return false;
    for (size_t i = 0; i < 16; ++i) {
        const int hi = hex_nibble(hex[2 * i]);
        const int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool split_p2p_endpoint_host_port(const std::string& text,
                                  std::string& host_out,
                                  uint16_t& port_out) noexcept {
    host_out.clear();
    port_out = 0;
    if (text.empty() || text.size() > kMaxP2pMappedEndpointLen) return false;
    for (char c : text) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc <= 0x20 || uc >= 0x7F) return false;
    }

    std::string host_part;
    std::string_view port_part;
    if (text.front() == '[') {
        const auto close_br = text.find(']');
        if (close_br == std::string::npos || close_br <= 1 ||
            close_br + 2 > text.size() || text[close_br + 1] != ':') {
            return false;
        }
        host_part = text.substr(1, close_br - 1);
        if (dns_wire::ip_literal_family(host_part) != 6) return false;
        port_part = std::string_view(text.data() + close_br + 2, text.size() - close_br - 2);
    } else {
        const auto colon = text.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= text.size()) {
            return false;
        }
        // Reject unbracketed IPv6 literals containing multiple colons.
        if (text.find(':') != colon) return false;
        host_part = text.substr(0, colon);
        if (host_part.find('[') != std::string::npos ||
            host_part.find(']') != std::string::npos) {
            return false;
        }
        const int fam = dns_wire::ip_literal_family(host_part);
        if (fam != 4 && !is_valid_dns_hostname(host_part)) {
            return false;
        }
        port_part = std::string_view(text.data() + colon + 1, text.size() - colon - 1);
    }

    if (port_part.empty() || port_part.size() > 5 || port_part.front() == '0') {
        return false;
    }
    uint32_t pval = 0;
    for (char c : port_part) {
        if (c < '0' || c > '9') return false;
        pval = pval * 10u + static_cast<uint32_t>(c - '0');
    }
    if (pval == 0 || pval > 65535) return false;

    host_out = std::move(host_part);
    port_out = static_cast<uint16_t>(pval);
    return true;
}

int classify_p2p_local_ip_candidate(const std::string& ip_literal,
                                    bool allow_loopback,
                                    const std::vector<std::string>& excluded_ips) noexcept {
    in_addr a4{};
    if (::inet_pton(AF_INET, ip_literal.c_str(), &a4) == 1) {
        for (const auto& ex_raw : excluded_ips) {
            const auto slash = ex_raw.find('/');
            const std::string ex = (slash == std::string::npos) ? ex_raw : ex_raw.substr(0, slash);
            in_addr ex4{};
            if (::inet_pton(AF_INET, ex.c_str(), &ex4) == 1 && ex4.s_addr == a4.s_addr) {
                return 0;
            }
        }
        const uint32_t h = ntohl(a4.s_addr);
        if ((h >> 24) == 0) return 0;                           // 0.0.0.0/8
        if ((h >> 24) == 127) return allow_loopback ? 1 : 0;    // 127.0.0.0/8
        if ((h >> 16) == 0xA9FEu) return 0;                     // 169.254.0.0/16 link-local
        if ((h & 0xFFFE0000u) == 0xC6120000u) return 0;         // 198.18.0.0/15 FakeDNS pool
        if ((h >> 24) >= 224) return 0;                         // Multicast & reserved
        return 1;
    }

    in6_addr a6{};
    if (::inet_pton(AF_INET6, ip_literal.c_str(), &a6) == 1) {
        for (const auto& ex_raw : excluded_ips) {
            const auto slash = ex_raw.find('/');
            const std::string ex = (slash == std::string::npos) ? ex_raw : ex_raw.substr(0, slash);
            in6_addr ex6{};
            if (::inet_pton(AF_INET6, ex.c_str(), &ex6) == 1 &&
                std::memcmp(ex6.s6_addr, a6.s6_addr, 16) == 0) {
                return 0;
            }
        }
        const uint8_t* b = a6.s6_addr;
        bool prefix_zero = true;
        for (int i = 0; i < 15; ++i) {
            if (b[i] != 0) {
                prefix_zero = false;
                break;
            }
        }
        if (prefix_zero && b[15] == 0) return 0;                       // ::
        if (prefix_zero && b[15] == 1) return allow_loopback ? 2 : 0;  // ::1

        static constexpr uint8_t kV4MappedPrefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (std::memcmp(b, kV4MappedPrefix, 12) == 0) return 0;        // ::ffff:0:0/96
        if (b[0] == 0xFF) return 0;                                    // ff00::/8 multicast
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return 0;           // fe80::/10 link-local
        if (b[0] == 0xFC && b[1] == 0x00 && (b[2] & 0xC0) == 0x00) {   // fc00::/18 FakeDNS pool
            return 0;
        }
        if ((b[0] & 0xE0) == 0x20) return 3;                           // 2000::/3 Global Unicast
        if ((b[0] & 0xFE) == 0xFC) return 2;                           // fc00::/7 Unique Local
        return 0;
    }

    return 0;
}

bool load_p2p_secret_file(const std::string& path,
                          std::array<uint8_t, 32>& secret_out,
                          std::string& error) {
    if (path.empty()) {
        error = "p2p secretFile is empty";
        return false;
    }
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC
#ifdef O_NOFOLLOW
                                      | O_NOFOLLOW
#endif
    );
    if (fd < 0) {
        error = "p2p secretFile cannot be opened";
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0077) != 0) {
        ::close(fd);
        error = "p2p secretFile must be a regular file with 0600 permissions";
        return false;
    }
    if (st.st_size <= 0 || st.st_size > 256) {
        ::close(fd);
        error = "p2p secretFile must contain a 32-byte Base64 key";
        return false;
    }

    char raw[257]{};
    const ssize_t n = ::read(fd, raw, 256);
    ::close(fd);
    if (n <= 0) {
        OPENSSL_cleanse(raw, sizeof(raw));
        error = "p2p secretFile read failed";
        return false;
    }

    std::string trimmed;
    trimmed.reserve(static_cast<size_t>(n));
    for (ssize_t i = 0; i < n; ++i) {
        const char c = raw[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        trimmed.push_back(c);
    }
    OPENSSL_cleanse(raw, sizeof(raw));

    uint8_t decoded[48]{};
    size_t decoded_len = 0;
    const bool ok = trimmed.size() == 44 && trimmed[43] == '=' &&
                    EVP_DecodeBase64(decoded, &decoded_len, sizeof(decoded),
                                     reinterpret_cast<const uint8_t*>(trimmed.data()),
                                     trimmed.size()) == 1 &&
                    decoded_len == 32;
    if (!trimmed.empty()) {
        OPENSSL_cleanse(trimmed.data(), trimmed.size());
    }
    if (!ok) {
        OPENSSL_cleanse(decoded, sizeof(decoded));
        error = "p2p secretFile must contain a canonical 32-byte Base64 key";
        return false;
    }
    std::memcpy(secret_out.data(), decoded, 32);
    OPENSSL_cleanse(decoded, sizeof(decoded));
    return true;
}

// ------------------------------------------------------- P2pAssistServer ---

struct P2pAssistServer::Impl {
    struct PendingClient {
        int fd{-1};
        WireIpEndpoint observed;
        std::chrono::steady_clock::time_point accept_deadline;
        std::array<uint8_t, kRegisterWireBytes> rx_buf{};
        size_t rx_off{0};
    };

    struct RegisteredWaiter {
        int fd{-1};
        uint8_t side{0};
        std::array<uint8_t, 16> rendezvous_id{};
        std::array<uint8_t, 16> client_nonce{};
        WireIpEndpoint observed;
        std::vector<WireIpEndpoint> ip_candidates;
        std::vector<std::string> mapped_endpoints;
        std::chrono::steady_clock::time_point expires_at;
    };

    struct OutgoingReply {
        int fd{-1};
        std::array<uint8_t, kResponseWireBytes> tx_buf{};
        size_t tx_off{0};
        std::chrono::steady_clock::time_point deadline;
    };

    struct NonceKey {
        std::array<uint8_t, 16> bytes{};
        bool operator==(const NonceKey& o) const noexcept { return bytes == o.bytes; }
    };

    struct NonceKeyHash {
        size_t operator()(const NonceKey& k) const noexcept {
            uint64_t w0 = 0;
            uint64_t w1 = 0;
            std::memcpy(&w0, k.bytes.data(), 8);
            std::memcpy(&w1, k.bytes.data() + 8, 8);
            return static_cast<size_t>(w0 ^ (w1 * 0x9E3779B97F4A7C15ULL));
        }
    };

    struct ReplayBucket {
        uint64_t bucket_id{0};
        bool valid{false};
        std::unordered_set<NonceKey, NonceKeyHash> nonces;
    };

    std::mutex start_stop_mu;
    int listen_fd{-1};
    int stop_rfd{-1};
    int stop_wfd{-1};
    std::atomic<bool> running{false};
    std::atomic<bool> stop_flag{false};
    CompactThread thread;

    std::atomic<uint64_t> registrations_total{0};
    std::atomic<uint64_t> pairs_matched{0};
    std::atomic<uint64_t> probes_served{0};
    std::atomic<uint64_t> auth_failures{0};
    std::atomic<uint64_t> replay_rejects{0};
    std::atomic<uint64_t> wait_timeouts{0};
    std::atomic<size_t> active_waiters{0};

    std::array<ReplayBucket, kReplayBucketCount> replay_buckets{};
};

P2pAssistServer::P2pAssistServer(P2pAssistConfig config)
    : config_(std::move(config)), impl_(std::make_unique<Impl>()) {}

P2pAssistServer::~P2pAssistServer() {
    stop();
    OPENSSL_cleanse(secret_.data(), secret_.size());
}

bool P2pAssistServer::start(std::string& error) {
    if (!config_.enabled) return true;
    std::lock_guard<std::mutex> lock(impl_->start_stop_mu);
    if (impl_->running.load(std::memory_order_acquire)) return true;

    if (!load_p2p_secret_file(config_.secret_file, secret_, error)) {
        return false;
    }

    sockaddr_storage bind_ss{};
    socklen_t bind_len = 0;
    int af = 0;
    if (!parse_ip_port_to_sockaddr(config_.listen, config_.port, bind_ss, bind_len, af)) {
        error = "p2pAssist has invalid listen address";
        return false;
    }

    int pfd[2]{-1, -1};
    if (::pipe(pfd) != 0 || !set_cloexec(pfd[0]) || !set_cloexec(pfd[1]) ||
        !set_nonblocking(pfd[0], true) || !set_nonblocking(pfd[1], true)) {
        if (pfd[0] >= 0) ::close(pfd[0]);
        if (pfd[1] >= 0) ::close(pfd[1]);
        error = "p2pAssist failed to create wakeup pipe";
        return false;
    }

    int lfd = ::socket(af, SOCK_STREAM, 0);
    if (lfd < 0 || !set_cloexec(lfd) || !set_nonblocking(lfd, true)) {
        if (lfd >= 0) ::close(lfd);
        ::close(pfd[0]);
        ::close(pfd[1]);
        error = "p2pAssist failed to create listen socket";
        return false;
    }
    int one = 1;
    (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (af == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&bind_ss);
        const bool is_wildcard_v6 = IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr);
        // Dual-stack `::` listener (`IPV6_V6ONLY = 0`) accepts both IPv6 and IPv4 peers on one port.
        int v6only = (is_wildcard_v6 && config_.dual_stack) ? 0 : 1;
        (void)::setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }

    if (::bind(lfd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) != 0 ||
        ::listen(lfd, 64) != 0) {
        error = std::string("p2pAssist bind/listen failed: ") + std::strerror(errno);
        ::close(lfd);
        ::close(pfd[0]);
        ::close(pfd[1]);
        return false;
    }

    sockaddr_storage actual{};
    socklen_t alen = sizeof(actual);
    if (::getsockname(lfd, reinterpret_cast<sockaddr*>(&actual), &alen) == 0) {
        if (actual.ss_family == AF_INET) {
            bound_port_.store(ntohs(reinterpret_cast<sockaddr_in*>(&actual)->sin_port),
                              std::memory_order_release);
        } else if (actual.ss_family == AF_INET6) {
            bound_port_.store(ntohs(reinterpret_cast<sockaddr_in6*>(&actual)->sin6_port),
                              std::memory_order_release);
        }
    }

    for (auto& b : impl_->replay_buckets) {
        b.nonces.clear();
        b.bucket_id = 0;
        b.valid = false;
    }

    impl_->listen_fd = lfd;
    impl_->stop_rfd = pfd[0];
    impl_->stop_wfd = pfd[1];
    impl_->stop_flag.store(false, std::memory_order_release);
    impl_->running.store(true, std::memory_order_release);

    const uint32_t lease_ms = std::clamp<uint32_t>(config_.wait_lease_ms, 500, 60000);
    impl_->thread = CompactThread([this, lease_ms]() {
        std::deque<Impl::PendingClient> pending;
        std::map<std::pair<std::array<uint8_t, 16>, uint8_t>, Impl::RegisteredWaiter> waiters;
        std::deque<Impl::OutgoingReply> replies;
        std::vector<pollfd> pfds;
        std::chrono::steady_clock::time_point accept_backoff_until{};

        const std::vector<WireIpEndpoint> empty_ips;
        const std::vector<std::string> empty_mapped;

        auto push_bounded_reply = [&](const Impl::OutgoingReply& r) {
            if (replies.size() >= kMaxAssistReplies) {
                ::close(replies.front().fd);
                replies.pop_front();
            }
            replies.push_back(r);
        };

        auto queue_reply = [&](int fd, const std::array<uint8_t, kResponseWireBytes>& wire) {
            Impl::OutgoingReply r;
            r.fd = fd;
            r.tx_buf = wire;
            r.tx_off = 0;
            r.deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(kReplyTimeoutMs);
            const int n = send_no_sigpipe(fd, r.tx_buf.data(), r.tx_buf.size());
            if (n == static_cast<int>(r.tx_buf.size())) {
                ::close(fd);
                return;
            }
            if (n > 0) {
                r.tx_off = static_cast<size_t>(n);
                push_bounded_reply(r);
            } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                push_bounded_reply(r);
            } else {
                ::close(fd);
            }
        };

        auto check_and_record_nonce = [&](uint64_t now_s,
                                          uint64_t msg_ts,
                                          const std::array<uint8_t, 16>& cnonce) -> bool {
            const uint64_t cur_bucket = now_s / kReplayBucketSpanSec;
            for (auto& b : impl_->replay_buckets) {
                if (!b.valid) continue;
                const uint64_t dist = (cur_bucket >= b.bucket_id) ? (cur_bucket - b.bucket_id)
                                                                  : (b.bucket_id - cur_bucket);
                if (dist > 5) {
                    b.nonces.clear();
                    b.bucket_id = 0;
                    b.valid = false;
                }
            }

            const Impl::NonceKey key{cnonce};
            for (const auto& b : impl_->replay_buckets) {
                if (b.valid && b.nonces.find(key) != b.nonces.end()) {
                    return false;
                }
            }

            const uint64_t target_id = msg_ts / kReplayBucketSpanSec;
            auto& dst = impl_->replay_buckets[target_id % kReplayBucketCount];
            if (!dst.valid || dst.bucket_id != target_id) {
                dst.nonces.clear();
                dst.bucket_id = target_id;
                dst.valid = true;
            }
            if (dst.nonces.size() >= kMaxReplayEntriesPerBucket) {
                dst.nonces.erase(dst.nonces.begin());
            }
            dst.nonces.insert(key);
            return true;
        };

        while (!impl_->stop_flag.load(std::memory_order_acquire)) {
            const auto now = std::chrono::steady_clock::now();

            // 1. Accept new connections (with EMFILE backoff and FIFO eviction of idle unauth slots).
            size_t accepted_this_tick = 0;
            while (impl_->listen_fd >= 0 && now >= accept_backoff_until &&
                   accepted_this_tick < kMaxAssistClients) {
                sockaddr_storage peer_ss{};
                socklen_t plen = sizeof(peer_ss);
                int cfd = ::accept(impl_->listen_fd,
                                   reinterpret_cast<sockaddr*>(&peer_ss), &plen);
                if (cfd < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EMFILE || errno == ENFILE ||
                        errno == ENOBUFS || errno == ENOMEM) {
                        if (!pending.empty()) {
                            ::close(pending.front().fd);
                            pending.pop_front();
                        } else if (!replies.empty()) {
                            ::close(replies.front().fd);
                            replies.pop_front();
                        }
                        accept_backoff_until =
                            now + std::chrono::milliseconds(kEmfileBackoffMs);
                    }
                    break;
                }
                ++accepted_this_tick;
                if (!set_cloexec(cfd) || !set_nonblocking(cfd, true)) {
                    ::close(cfd);
                    continue;
                }
                if (pending.size() >= kMaxAssistClients) {
                    ::close(pending.front().fd);
                    pending.pop_front();
                }
                tune_tcp_socket(cfd);
                Impl::PendingClient pc;
                pc.fd = cfd;
                pc.observed = WireIpEndpoint::from_sockaddr(peer_ss);
                pc.accept_deadline = now + std::chrono::milliseconds(kPreAuthTimeoutMs);
                pending.push_back(pc);
            }

            // 2. Expire stale pending handshakes, waiters, and partial replies.
            for (auto it = pending.begin(); it != pending.end();) {
                if (now >= it->accept_deadline) {
                    ::close(it->fd);
                    it = pending.erase(it);
                } else {
                    ++it;
                }
            }

            for (auto it = waiters.begin(); it != waiters.end();) {
                uint8_t probe_byte = 0;
                const ssize_t pr = ::recv(it->second.fd, &probe_byte, 1, MSG_DONTWAIT);
                if (pr == 0 ||
                    (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
                    pr > 0) {
                    ::close(it->second.fd);
                    it = waiters.erase(it);
                    continue;
                }
                if (now >= it->second.expires_at) {
                    impl_->wait_timeouts.fetch_add(1, std::memory_order_relaxed);
                    std::array<uint8_t, 16> zero_pair{};
                    WireIpEndpoint empty_ep{};
                    const auto wire = encode_assist_response(
                        secret_, kStatusWaitTimeout, it->second.rendezvous_id,
                        it->second.client_nonce, zero_pair, it->second.observed,
                        empty_ep, empty_ips, empty_mapped);
                    queue_reply(it->second.fd, wire);
                    it = waiters.erase(it);
                } else {
                    ++it;
                }
            }

            for (auto it = replies.begin(); it != replies.end();) {
                if (now >= it->deadline) {
                    ::close(it->fd);
                    it = replies.erase(it);
                } else {
                    const int n = send_no_sigpipe(it->fd, it->tx_buf.data() + it->tx_off,
                                                  it->tx_buf.size() - it->tx_off);
                    if (n > 0) {
                        it->tx_off += static_cast<size_t>(n);
                        if (it->tx_off >= it->tx_buf.size()) {
                            ::close(it->fd);
                            it = replies.erase(it);
                            continue;
                        }
                    } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        ::close(it->fd);
                        it = replies.erase(it);
                        continue;
                    }
                    ++it;
                }
            }

            // 3. Drive pending `REGISTER` reads.
            for (auto it = pending.begin(); it != pending.end();) {
                const ssize_t n = ::recv(it->fd, it->rx_buf.data() + it->rx_off,
                                         kRegisterWireBytes - it->rx_off, 0);
                if (n == 0 ||
                    (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    ::close(it->fd);
                    it = pending.erase(it);
                    continue;
                }
                if (n > 0) {
                    it->rx_off += static_cast<size_t>(n);
                }
                if (it->rx_off < kRegisterWireBytes) {
                    ++it;
                    continue;
                }

                // Full 752-byte REGISTER received.
                const std::array<uint8_t, kRegisterWireBytes> frame = it->rx_buf;
                const uint8_t* b = frame.data();
                int cfd = it->fd;
                const WireIpEndpoint obs = it->observed;
                it = pending.erase(it);

                if (b[0] != 'K' || b[1] != 'P' || b[2] != '2' || b[3] != 'R' ||
                    b[4] != kProtocolVersion || b[5] > kOpProbeOnly) {
                    impl_->auth_failures.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                uint8_t expected_hmac[32]{};
                compute_hmac_sha256(secret_, b, kRegisterBodyBytes, expected_hmac);
                const bool mac_ok = CRYPTO_memcmp(expected_hmac, b + kRegisterBodyBytes, 32) == 0;
                OPENSSL_cleanse(expected_hmac, sizeof(expected_hmac));
                if (!mac_ok) {
                    impl_->auth_failures.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                const uint8_t ip_cnt = b[46];
                const uint8_t map_cnt = b[47];
                std::vector<std::string> mapped_eps;
                if (ip_cnt > kMaxWireIpCandidates ||
                    !decode_mapped_slots(b + 208, map_cnt, mapped_eps)) {
                    impl_->auth_failures.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                const uint64_t now_s = unix_now_sec();
                const uint64_t msg_ts = read_be64(b + 22);
                const uint64_t skew = (now_s >= msg_ts) ? (now_s - msg_ts) : (msg_ts - now_s);
                if (skew > kMaxClockSkewSec) {
                    impl_->replay_rejects.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                std::array<uint8_t, 16> cnonce{};
                std::memcpy(cnonce.data(), b + 30, 16);
                if (!check_and_record_nonce(now_s, msg_ts, cnonce)) {
                    impl_->replay_rejects.fetch_add(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }

                const uint8_t op = b[5];
                std::array<uint8_t, 16> rid{};
                std::memcpy(rid.data(), b + 6, 16);

                std::vector<WireIpEndpoint> ip_cands;
                ip_cands.reserve(ip_cnt);
                for (uint8_t i = 0; i < ip_cnt; ++i) {
                    const WireIpEndpoint ep = read_wire_ep(b + 48 + static_cast<size_t>(i) * 20);
                    if ((ep.family == 4 || ep.family == 6) && ep.port != 0 &&
                        !ep.is_unspecified()) {
                        ip_cands.push_back(ep);
                    }
                }

                impl_->registrations_total.fetch_add(1, std::memory_order_relaxed);

                if (op == kOpProbeOnly) {
                    impl_->probes_served.fetch_add(1, std::memory_order_relaxed);
                    std::array<uint8_t, 16> zero_pair{};
                    WireIpEndpoint empty_ep{};
                    const auto wire = encode_assist_response(
                        secret_, kStatusProbeOk, rid, cnonce, zero_pair,
                        obs, empty_ep, empty_ips, empty_mapped);
                    queue_reply(cfd, wire);
                    continue;
                }

                const uint8_t peer_side = (op == kOpDial) ? kOpListen : kOpDial;
                const auto peer_key = std::make_pair(rid, peer_side);
                auto wit = waiters.find(peer_key);
                if (wit != waiters.end()) {
                    uint8_t dummy = 0;
                    const ssize_t pr = ::recv(wit->second.fd, &dummy, 1, MSG_DONTWAIT);
                    if (pr == 0 ||
                        (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
                        pr > 0) {
                        ::close(wit->second.fd);
                        waiters.erase(wit);
                        wit = waiters.end();
                    }
                }

                if (wit != waiters.end()) {
                    Impl::RegisteredWaiter peer = std::move(wit->second);
                    waiters.erase(wit);

                    std::array<uint8_t, 16> pair_nonce{};
                    (void)RAND_bytes(pair_nonce.data(), pair_nonce.size());

                    const auto wire_self = encode_assist_response(
                        secret_, kStatusPunchGo, rid, cnonce, pair_nonce,
                        obs, peer.observed, peer.ip_candidates, peer.mapped_endpoints);
                    const auto wire_peer = encode_assist_response(
                        secret_, kStatusPunchGo, rid, peer.client_nonce, pair_nonce,
                        peer.observed, obs, ip_cands, mapped_eps);

                    impl_->pairs_matched.fetch_add(1, std::memory_order_relaxed);
                    queue_reply(cfd, wire_self);
                    queue_reply(peer.fd, wire_peer);
                } else {
                    const auto self_key = std::make_pair(rid, op);
                    auto prev = waiters.find(self_key);
                    if (prev != waiters.end()) {
                        ::close(prev->second.fd);
                        waiters.erase(prev);
                    } else if (waiters.size() >= kMaxAssistWaiters) {
                        ::close(cfd);
                        continue;
                    }
                    Impl::RegisteredWaiter w;
                    w.fd = cfd;
                    w.side = op;
                    w.rendezvous_id = rid;
                    w.client_nonce = cnonce;
                    w.observed = obs;
                    w.ip_candidates = std::move(ip_cands);
                    w.mapped_endpoints = std::move(mapped_eps);
                    w.expires_at = now + std::chrono::milliseconds(lease_ms);
                    waiters.emplace(self_key, std::move(w));
                }
            }

            impl_->active_waiters.store(waiters.size(), std::memory_order_relaxed);

            // 4. Poll until readable/writable event or next expiry.
            const auto poll_tp = std::chrono::steady_clock::now();
            const bool can_accept = (impl_->listen_fd >= 0 && poll_tp >= accept_backoff_until);
            pfds.clear();
            pfds.push_back(pollfd{impl_->stop_rfd, POLLIN, 0});
            if (can_accept) {
                pfds.push_back(pollfd{impl_->listen_fd, POLLIN, 0});
            }
            for (const auto& pc : pending) {
                pfds.push_back(pollfd{pc.fd, POLLIN, 0});
            }
            for (const auto& [k, w] : waiters) {
                (void)k;
                pfds.push_back(pollfd{w.fd, POLLIN, 0});
            }
            for (const auto& r : replies) {
                pfds.push_back(pollfd{r.fd, POLLOUT, 0});
            }

            int poll_ms = 100;
            if (!can_accept && poll_tp < accept_backoff_until) {
                const int64_t rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        accept_backoff_until - poll_tp)
                                        .count();
                poll_ms = static_cast<int>(std::clamp<int64_t>(rem, 1, 100));
            }

            if (impl_->stop_flag.load(std::memory_order_acquire)) break;
            const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), poll_ms);
            if (rc > 0 && (pfds[0].revents & POLLIN) != 0) {
                uint8_t drain[32];
                while (::read(impl_->stop_rfd, drain, sizeof(drain)) > 0) {
                }
            }
        }

        for (const auto& pc : pending) ::close(pc.fd);
        for (const auto& [k, w] : waiters) {
            (void)k;
            ::close(w.fd);
        }
        for (const auto& r : replies) ::close(r.fd);
        impl_->active_waiters.store(0, std::memory_order_relaxed);
    });

    return true;
}

void P2pAssistServer::stop() {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->start_stop_mu);
    if (!impl_->running.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    impl_->stop_flag.store(true, std::memory_order_release);
    if (impl_->stop_wfd >= 0) {
        const uint8_t b = 1;
        if (::write(impl_->stop_wfd, &b, 1) < 0) {}
    }
    if (impl_->thread.joinable()) {
        impl_->thread.join();
    }
    if (impl_->listen_fd >= 0) {
        ::close(impl_->listen_fd);
        impl_->listen_fd = -1;
    }
    if (impl_->stop_rfd >= 0) {
        ::close(impl_->stop_rfd);
        impl_->stop_rfd = -1;
    }
    if (impl_->stop_wfd >= 0) {
        ::close(impl_->stop_wfd);
        impl_->stop_wfd = -1;
    }
    bound_port_.store(0, std::memory_order_release);
}

P2pAssistStatsSnapshot P2pAssistServer::stats() const noexcept {
    P2pAssistStatsSnapshot s;
    if (!impl_) return s;
    s.registrations_total = impl_->registrations_total.load(std::memory_order_relaxed);
    s.pairs_matched = impl_->pairs_matched.load(std::memory_order_relaxed);
    s.probes_served = impl_->probes_served.load(std::memory_order_relaxed);
    s.auth_failures = impl_->auth_failures.load(std::memory_order_relaxed);
    s.replay_rejects = impl_->replay_rejects.load(std::memory_order_relaxed);
    s.wait_timeouts = impl_->wait_timeouts.load(std::memory_order_relaxed);
    s.active_waiters = impl_->active_waiters.load(std::memory_order_relaxed);
    return s;
}

// --------------------------------------------------- P2pPunchCoordinator ---

P2pPunchCoordinator::P2pPunchCoordinator(LinkP2pConfig config,
                                         P2pPunchRole role,
                                         std::shared_ptr<DnsResolver> dns,
                                         bool single_stream_lowat,
                                         FallbackDialFn fallback_dial)
    : config_(std::move(config)),
      role_(role),
      dns_(std::move(dns)),
      single_stream_lowat_(single_stream_lowat),
      fallback_dial_(std::move(fallback_dial)) {}

P2pPunchCoordinator::~P2pPunchCoordinator() {
    stop();
    {
        std::unique_lock<std::mutex> lock(lifecycle_mu_);
        lifecycle_cv_.wait(lock, [this] { return active_ops_ == 0; });
        if (stop_read_fd_ >= 0) {
            ::close(stop_read_fd_);
            stop_read_fd_ = -1;
        }
        if (stop_write_fd_ >= 0) {
            ::close(stop_write_fd_);
            stop_write_fd_ = -1;
        }
    }
    OPENSSL_cleanse(secret_.data(), secret_.size());
}

bool P2pPunchCoordinator::init(std::string& error) {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    return init_locked(error);
}

bool P2pPunchCoordinator::init_locked(std::string& error) {
    if (initialized_) return true;
    if (config_.assist_address.empty() || config_.assist_port == 0) {
        error = "p2p requires non-empty assistAddress and nonzero assistPort";
        return false;
    }
    if (!parse_p2p_rendezvous_id_hex(config_.rendezvous_id_hex, rendezvous_id_)) {
        error = "p2p rendezvousId must be a 32-character hex string";
        return false;
    }
    if (!config_.bind_address.empty()) {
        sockaddr_storage bss{};
        socklen_t blen = 0;
        int baf = 0;
        if (!parse_ip_port_to_sockaddr(config_.bind_address, 0, bss, blen, baf)) {
            error = "p2p bindAddress must be a valid IPv4 or IPv6 literal";
            return false;
        }
        if (baf == AF_INET6 && !config_.enable_ipv6) {
            error = "p2p IPv6 bindAddress requires enableIpv6";
            return false;
        }
    }
    if (!config_.bind_address_v6.empty()) {
        sockaddr_storage bss6{};
        socklen_t blen6 = 0;
        int baf6 = 0;
        if (!parse_ip_port_to_sockaddr(config_.bind_address_v6, 0, bss6, blen6, baf6) ||
            baf6 != AF_INET6) {
            error = "p2p bindAddressV6 must be a valid IPv6 literal";
            return false;
        }
    }
    if (config_.mapped_endpoints.size() > kMaxP2pMappedEndpoints) {
        error = "p2p mappedEndpoints exceeds maximum of 4 entries";
        return false;
    }
    for (const auto& mep : config_.mapped_endpoints) {
        std::string mhost;
        uint16_t mport = 0;
        if (!split_p2p_endpoint_host_port(mep, mhost, mport)) {
            error = "p2p mappedEndpoints contains invalid host:port entry";
            return false;
        }
    }
    if (!load_p2p_secret_file(config_.secret_file, secret_, error)) {
        return false;
    }

    int pfd[2]{-1, -1};
    if (::pipe(pfd) != 0 || !set_cloexec(pfd[0]) || !set_cloexec(pfd[1]) ||
        !set_nonblocking(pfd[0], true) || !set_nonblocking(pfd[1], true)) {
        if (pfd[0] >= 0) ::close(pfd[0]);
        if (pfd[1] >= 0) ::close(pfd[1]);
        error = "p2p failed to create wakeup pipe";
        return false;
    }
    stop_read_fd_ = pfd[0];
    stop_write_fd_ = pfd[1];
    if (stopped_.load(std::memory_order_acquire)) {
        const uint8_t b = 1;
        if (::write(stop_write_fd_, &b, 1) < 0) {}
    }
    initialized_ = true;
    return true;
}

void P2pPunchCoordinator::stop() {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    const bool already = stopped_.exchange(true, std::memory_order_acq_rel);
    if (!already && stop_write_fd_ >= 0) {
        const uint8_t b = 1;
        if (::write(stop_write_fd_, &b, 1) < 0) {}
    }
    lifecycle_cv_.notify_all();
}

namespace {

struct ActiveOpScope {
    std::mutex& mu;
    std::condition_variable& cv;
    uint32_t& count;
    bool active{false};

    ActiveOpScope(std::mutex& m, std::condition_variable& c, uint32_t& cnt,
                  const std::atomic<bool>& stopped)
        : mu(m), cv(c), count(cnt) {
        std::lock_guard<std::mutex> lock(mu);
        if (!stopped.load(std::memory_order_acquire)) {
            ++count;
            active = true;
        }
    }

    ~ActiveOpScope() {
        if (!active) return;
        std::lock_guard<std::mutex> lock(mu);
        if (--count == 0) {
            cv.notify_all();
        }
    }
};

bool resolve_host_targets(const std::string& raw_host,
                          const std::shared_ptr<DnsResolver>& dns,
                          bool enable_ipv6,
                          std::vector<std::string>& v6_out,
                          std::vector<std::string>& v4_out,
                          bool& is_domain_out) {
    v6_out.clear();
    v4_out.clear();
    is_domain_out = false;

    const std::string target = strip_brackets_if_v6(raw_host);
    const int fam = dns_wire::ip_literal_family(target);
    if (fam == 6) {
        if (enable_ipv6) v6_out.push_back(target);
        return !v6_out.empty();
    }
    if (fam == 4) {
        v4_out.push_back(target);
        return true;
    }

    is_domain_out = true;
    const QueryStrategy strat = enable_ipv6 ? QueryStrategy::UseIP : QueryStrategy::UseIPv4;
    ResolvedAddresses resolved =
        dns ? dns->resolve(target, strat) : DnsResolver{}.resolve(target, strat);
    if (enable_ipv6) {
        v6_out = std::move(resolved.v6);
    }
    v4_out = std::move(resolved.v4);
    return !v6_out.empty() || !v4_out.empty();
}

bool connect_with_stop(int fd,
                       const sockaddr* addr,
                       socklen_t alen,
                       int stop_rfd,
                       const std::atomic<bool>& stopped,
                       int timeout_ms) {
    const int rc = ::connect(fd, addr, alen);
    if (rc == 0) return true;
    if (errno != EINPROGRESS) return false;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!stopped.load(std::memory_order_acquire)) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int rem = std::max<int>(
            1, static_cast<int>(
                   std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
        pollfd pfds[2] = {
            pollfd{stop_rfd, POLLIN, 0},
            pollfd{fd, POLLOUT, 0},
        };
        const int pr = ::poll(pfds, 2, rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        if ((pfds[0].revents & POLLIN) != 0) return false;
        if ((pfds[1].revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
            int so_err = 0;
            socklen_t elen = sizeof(so_err);
            return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) == 0 && so_err == 0;
        }
    }
    return false;
}

bool send_all_with_stop(int fd,
                        const uint8_t* buf,
                        size_t len,
                        int stop_rfd,
                        const std::atomic<bool>& stopped,
                        int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    size_t off = 0;
    while (off < len && !stopped.load(std::memory_order_acquire)) {
        const int n = send_no_sigpipe(fd, buf + off, len - off);
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int rem = std::max<int>(
            1, static_cast<int>(
                   std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
        pollfd pfds[2] = {
            pollfd{stop_rfd, POLLIN, 0},
            pollfd{fd, POLLOUT, 0},
        };
        const int pr = ::poll(pfds, 2, rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return false;
        }
        if ((pfds[0].revents & POLLIN) != 0) return false;
    }
    return off == len;
}

bool recv_all_with_stop(int fd,
                        uint8_t* buf,
                        size_t len,
                        int stop_rfd,
                        const std::atomic<bool>& stopped,
                        int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    size_t off = 0;
    while (off < len && !stopped.load(std::memory_order_acquire)) {
        const ssize_t n = ::recv(fd, buf + off, len - off, 0);
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) return false;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int rem = std::max<int>(
            1, static_cast<int>(
                   std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
        pollfd pfds[2] = {
            pollfd{stop_rfd, POLLIN, 0},
            pollfd{fd, POLLIN, 0},
        };
        const int pr = ::poll(pfds, 2, rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return false;
        }
        if ((pfds[0].revents & POLLIN) != 0) return false;
    }
    return off == len;
}

int bind_shared_tcp_socket(int af,
                           const std::string& bind_address,
                           uint16_t preferred_port,
                           bool allow_ephemeral_fallback) {
    int fd = ::socket(af, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (!set_cloexec(fd) || !set_nonblocking(fd, true)) {
        ::close(fd);
        return -1;
    }
    if (af == AF_INET6) {
        // Keep peer-side AF_INET6 sockets strictly IPv6-only so `listen_fd_v4` (`0.0.0.0:P`)
        // and `listen_fd_v6` (`[::]:P`) can bind the exact same port number simultaneously.
        int one = 1;
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    set_reuse_addr_port(fd);
    tune_tcp_socket(fd);

    const std::string eff_ip =
        bind_address.empty() ? (af == AF_INET ? "0.0.0.0" : "::") : bind_address;
    sockaddr_storage ss{};
    socklen_t slen = 0;
    int parsed_af = 0;
    if (!parse_ip_port_to_sockaddr(eff_ip, preferred_port, ss, slen, parsed_af) ||
        parsed_af != af) {
        ::close(fd);
        return -1;
    }

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) {
        return fd;
    }
    if (allow_ephemeral_fallback && preferred_port != 0) {
        if (af == AF_INET) {
            reinterpret_cast<sockaddr_in*>(&ss)->sin_port = 0;
        } else {
            reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = 0;
        }
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) {
            return fd;
        }
    }
    ::close(fd);
    return -1;
}

uint16_t query_bound_port(int fd) noexcept {
    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &slen) != 0) return 0;
    if (ss.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
    }
    return 0;
}

/// Uses a connected UDP socket (`SOCK_DGRAM` `connect()` + `getsockname()`, zero wire packets!)
/// so the OS kernel's RFC 6724 source-address selection table chooses the preferred routable
/// non-deprecated outbound Global Unicast IPv6 or IPv4 source address.
std::string probe_kernel_preferred_source_ip(int af) noexcept {
    const char* target_ip = (af == AF_INET6) ? "2606:4700:4700::1111" : "1.1.1.1";
    sockaddr_storage dst{};
    socklen_t dlen = 0;
    int parsed_af = 0;
    if (!parse_ip_port_to_sockaddr(target_ip, 80, dst, dlen, parsed_af) || parsed_af != af) {
        return {};
    }
    int ufd = ::socket(af, SOCK_DGRAM, 0);
    if (ufd < 0) return {};
    (void)set_cloexec(ufd);
    std::string out;
    if (::connect(ufd, reinterpret_cast<const sockaddr*>(&dst), dlen) == 0) {
        sockaddr_storage local{};
        socklen_t llen = sizeof(local);
        if (::getsockname(ufd, reinterpret_cast<sockaddr*>(&local), &llen) == 0) {
            WireIpEndpoint ep = WireIpEndpoint::from_sockaddr(local);
            ep.port = 1;
            const P2pEndpoint pub = ep.to_public();
            out = pub.address;
        }
    }
    ::close(ufd);
    return out;
}

bool is_overlay_tun_ifname(const char* ifa_name) noexcept {
    if (ifa_name == nullptr) return false;
    std::string_view sv(ifa_name);
    return sv.rfind("kerlico", 0) == 0 || sv.rfind("utun", 0) == 0;
}

std::vector<WireIpEndpoint> discover_local_ip_candidates(
    uint16_t port_v4,
    uint16_t port_v6,
    bool enable_ipv6,
    bool allow_loopback,
    const std::vector<std::string>& excluded_ips,
    const WireIpEndpoint& reg_local_ep,
    const std::optional<WireIpEndpoint>& secondary_obs_ep) {
    struct ScoredEp {
        int score{0};
        WireIpEndpoint ep;
    };
    std::vector<ScoredEp> scored;

    auto push_candidate = [&](int score, const WireIpEndpoint& ep) {
        if ((ep.family != 4 && ep.family != 6) || ep.port == 0 || ep.is_unspecified()) return;
        for (const auto& existing : scored) {
            if (existing.ep == ep) return;
        }
        scored.push_back(ScoredEp{score, ep});
    };

    if (secondary_obs_ep.has_value()) {
        const int bonus = (secondary_obs_ep->family == 6) ? 100 : 80;
        push_candidate(bonus, *secondary_obs_ep);
    }

    if (allow_loopback) {
        // Local loopback test topology: stay strictly on loopback without scraping host WAN NICs.
        if (enable_ipv6 && port_v6 != 0 && reg_local_ep.family == 6 &&
            !reg_local_ep.is_unspecified()) {
            const P2pEndpoint pub = reg_local_ep.to_public();
            if (classify_p2p_local_ip_candidate(pub.address, true, excluded_ips) > 0) {
                push_candidate(65, reg_local_ep);
            }
        }
        if (enable_ipv6 && port_v6 != 0 &&
            classify_p2p_local_ip_candidate("::1", /*allow_loopback=*/true, excluded_ips) > 0) {
            push_candidate(60, WireIpEndpoint::from_ip_port("::1", port_v6));
        }
        if (reg_local_ep.family == 4 && port_v4 != 0 && !reg_local_ep.is_unspecified()) {
            const P2pEndpoint pub = reg_local_ep.to_public();
            if (classify_p2p_local_ip_candidate(pub.address, true, excluded_ips) > 0) {
                push_candidate(40, reg_local_ep);
            }
        }
        if (port_v4 != 0 &&
            classify_p2p_local_ip_candidate("127.0.0.1", /*allow_loopback=*/true, excluded_ips) > 0) {
            push_candidate(35, WireIpEndpoint::from_ip_port("127.0.0.1", port_v4));
        }
    } else {
        if (enable_ipv6 && port_v6 != 0) {
            if (reg_local_ep.family == 6 && !reg_local_ep.is_unspecified()) {
                const P2pEndpoint pub = reg_local_ep.to_public();
                const int rank = classify_p2p_local_ip_candidate(pub.address, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 6, reg_local_ep);
                }
            }
            const std::string pref_v6 = probe_kernel_preferred_source_ip(AF_INET6);
            if (!pref_v6.empty()) {
                const int rank = classify_p2p_local_ip_candidate(pref_v6, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 5, WireIpEndpoint::from_ip_port(pref_v6, port_v6));
                }
            }
        }

        if (port_v4 != 0) {
            if (reg_local_ep.family == 4 && !reg_local_ep.is_unspecified()) {
                const P2pEndpoint pub = reg_local_ep.to_public();
                const int rank = classify_p2p_local_ip_candidate(pub.address, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 4, reg_local_ep);
                }
            }
            const std::string pref_v4 = probe_kernel_preferred_source_ip(AF_INET);
            if (!pref_v4.empty()) {
                const int rank = classify_p2p_local_ip_candidate(pref_v4, false, excluded_ips);
                if (rank > 0) {
                    push_candidate(rank * 20 + 3, WireIpEndpoint::from_ip_port(pref_v4, port_v4));
                }
            }
        }

        ifaddrs* ifap = nullptr;
        if (::getifaddrs(&ifap) == 0 && ifap != nullptr) {
            for (ifaddrs* ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
                if (ifa->ifa_addr == nullptr) continue;
                if ((ifa->ifa_flags & IFF_UP) == 0) continue;
                if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
                if (is_overlay_tun_ifname(ifa->ifa_name)) continue;

                const int fam = ifa->ifa_addr->sa_family;
                if (fam == AF_INET6 && enable_ipv6 && port_v6 != 0) {
                    char buf[INET6_ADDRSTRLEN]{};
                    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr);
                    if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr) {
                        const int rank =
                            classify_p2p_local_ip_candidate(buf, false, excluded_ips);
                        if (rank > 0) {
                            push_candidate(rank * 20, WireIpEndpoint::from_ip_port(buf, port_v6));
                        }
                    }
                } else if (fam == AF_INET && port_v4 != 0) {
                    char buf[INET_ADDRSTRLEN]{};
                    const auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
                    if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr) {
                        const int rank =
                            classify_p2p_local_ip_candidate(buf, false, excluded_ips);
                        if (rank > 0) {
                            push_candidate(rank * 20, WireIpEndpoint::from_ip_port(buf, port_v4));
                        }
                    }
                }
            }
            ::freeifaddrs(ifap);
        }
    }

    std::stable_sort(scored.begin(), scored.end(),
                     [](const ScoredEp& a, const ScoredEp& b) { return a.score > b.score; });

    std::vector<WireIpEndpoint> out;
    out.reserve(std::min(scored.size(), kMaxWireIpCandidates));
    for (const auto& item : scored) {
        if (out.size() >= kMaxWireIpCandidates) break;
        out.push_back(item.ep);
    }
    return out;
}

std::optional<WireIpEndpoint> run_single_probe_exchange(
    const std::string& assist_ip,
    uint16_t assist_port,
    const std::string& bind_addr,
    uint16_t bind_port,
    const std::array<uint8_t, 32>& secret,
    const std::array<uint8_t, 16>& rendezvous_id,
    int stop_rfd,
    const std::atomic<bool>& stopped,
    int timeout_ms,
    std::atomic<uint64_t>& auth_errors) {
    sockaddr_storage assist_ss{};
    socklen_t assist_len = 0;
    int af = 0;
    if (!parse_ip_port_to_sockaddr(assist_ip, assist_port, assist_ss, assist_len, af)) {
        return std::nullopt;
    }

    int reg_fd = bind_shared_tcp_socket(af, bind_addr, bind_port,
                                        /*allow_ephemeral_fallback=*/true);
    if (reg_fd < 0) return std::nullopt;

    if (!connect_with_stop(reg_fd, reinterpret_cast<const sockaddr*>(&assist_ss), assist_len,
                           stop_rfd, stopped, timeout_ms)) {
        ::close(reg_fd);
        return std::nullopt;
    }

    std::vector<WireIpEndpoint> local_cands;
    sockaddr_storage local_ss{};
    socklen_t local_len = sizeof(local_ss);
    if (::getsockname(reg_fd, reinterpret_cast<sockaddr*>(&local_ss), &local_len) == 0) {
        const WireIpEndpoint lep = WireIpEndpoint::from_sockaddr(local_ss);
        if (!lep.is_unspecified() && lep.port != 0) {
            local_cands.push_back(lep);
        }
    }

    std::array<uint8_t, 16> cnonce{};
    (void)RAND_bytes(cnonce.data(), cnonce.size());

    std::array<uint8_t, kRegisterWireBytes> req{};
    const std::vector<std::string> no_mapped;
    encode_register_frame(secret, kOpProbeOnly, rendezvous_id, unix_now_sec(),
                          cnonce, local_cands, no_mapped, req);

    std::array<uint8_t, kResponseWireBytes> resp{};
    const bool io_ok = send_all_with_stop(reg_fd, req.data(), req.size(),
                                          stop_rfd, stopped, timeout_ms) &&
                       recv_all_with_stop(reg_fd, resp.data(), resp.size(),
                                          stop_rfd, stopped, timeout_ms);
    ::close(reg_fd);
    if (!io_ok) return std::nullopt;

    uint8_t expected_mac[32]{};
    compute_hmac_sha256(secret, resp.data(), kResponseBodyBytes, expected_mac);
    const bool mac_ok =
        resp[0] == 'K' && resp[1] == 'P' && resp[2] == '2' && resp[3] == 'A' &&
        resp[4] == kProtocolVersion && resp[5] == kStatusProbeOk &&
        CRYPTO_memcmp(resp.data() + 6, rendezvous_id.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + 22, cnonce.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + kResponseBodyBytes, expected_mac, 32) == 0;
    OPENSSL_cleanse(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        auth_errors.fetch_add(1, std::memory_order_relaxed);
        return std::nullopt;
    }

    const WireIpEndpoint obs = read_wire_ep(resp.data() + 54);
    if ((obs.family != 4 && obs.family != 6) || obs.port == 0 || obs.is_unspecified()) {
        return std::nullopt;
    }
    return obs;
}

struct EffectiveBinds {
    bool enable_v4{true};
    std::string bind_v4{"0.0.0.0"};
    uint16_t port_v4{0};
    bool enable_v6{true};
    std::string bind_v6{"::"};
    uint16_t port_v6{0};
};

EffectiveBinds resolve_effective_binds(const LinkP2pConfig& cfg) {
    EffectiveBinds out;
    out.port_v4 = cfg.bind_port;
    out.port_v6 = (cfg.bind_port_v6 != 0) ? cfg.bind_port_v6 : cfg.bind_port;
    out.enable_v6 = cfg.enable_ipv6;

    const std::string clean_v6_override = strip_brackets_if_v6(cfg.bind_address_v6);
    if (cfg.bind_address.empty()) {
        out.enable_v4 = true;
        out.bind_v4 = "0.0.0.0";
        out.bind_v6 = clean_v6_override.empty() ? std::string("::") : clean_v6_override;
        return out;
    }

    sockaddr_storage ss{};
    socklen_t slen = 0;
    int baf = 0;
    if (!parse_ip_port_to_sockaddr(cfg.bind_address, 0, ss, slen, baf)) {
        out.enable_v4 = false;
        out.enable_v6 = false;
        out.bind_v4.clear();
        out.bind_v6.clear();
        return out;
    }

    const std::string clean_bind = strip_brackets_if_v6(cfg.bind_address);
    if (baf == AF_INET) {
        out.enable_v4 = true;
        out.bind_v4 = clean_bind;
        if (!clean_v6_override.empty()) {
            out.bind_v6 = clean_v6_override;
        } else if (WireIpEndpoint::from_ip_port(clean_bind, 1).is_loopback()) {
            out.bind_v6 = "::1";
        } else {
            out.bind_v6 = "::";
        }
    } else {
        // Explicit IPv6 `bind_address`: bind IPv6 directly and never silently fall back to 0.0.0.0!
        out.bind_v6 = clean_v6_override.empty() ? clean_bind : clean_v6_override;
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
            out.enable_v4 = true;
            out.bind_v4 = "0.0.0.0";
        } else {
            out.enable_v4 = false;
            out.bind_v4.clear();
        }
    }
    return out;
}

void prepare_stream_fd_for_handoff(int fd, bool single_stream_lowat) noexcept {
    (void)set_nonblocking(fd, false);
    tune_tcp_socket(fd);
#ifdef TCP_NOTSENT_LOWAT
    if (single_stream_lowat) {
        int lowat = 65536;
        (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
    }
#endif
}

}  // namespace

std::vector<P2pEndpoint> P2pPunchCoordinator::probe_external_endpoints(std::string& error) {
    std::vector<P2pEndpoint> out;
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p coordinator stopped";
        return out;
    }
    if (!init(error)) return out;
    int local_stop_rfd = -1;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        if (stopped_.load(std::memory_order_acquire)) {
            error = "p2p coordinator stopped";
            return out;
        }
        local_stop_rfd = stop_read_fd_;
    }

    const EffectiveBinds binds = resolve_effective_binds(config_);
    if (!binds.enable_v4 && !binds.enable_v6) {
        error = "p2p bindAddress configuration leaves no usable address family";
        return out;
    }

    std::vector<std::string> assist_v6;
    std::vector<std::string> assist_v4;
    bool assist_is_domain = false;
    if (!resolve_host_targets(config_.assist_address, dns_, binds.enable_v6,
                              assist_v6, assist_v4, assist_is_domain)) {
        error = "p2p assistAddress resolution failed";
        return out;
    }

    if (binds.enable_v6) {
        for (const auto& ip6 : assist_v6) {
            if (auto obs6 = run_single_probe_exchange(
                    ip6, config_.assist_port, binds.bind_v6, binds.port_v6, secret_,
                    rendezvous_id_, local_stop_rfd, stopped_, 3000, auth_errors_)) {
                if (P2pEndpoint pub = obs6->to_public(); pub.valid()) {
                    out.push_back(std::move(pub));
                    break;
                }
            }
        }
    }
    if (binds.enable_v4) {
        for (const auto& ip4 : assist_v4) {
            if (auto obs4 = run_single_probe_exchange(
                    ip4, config_.assist_port, binds.bind_v4, binds.port_v4, secret_,
                    rendezvous_id_, local_stop_rfd, stopped_, 3000, auth_errors_)) {
                if (P2pEndpoint pub = obs4->to_public(); pub.valid()) {
                    if (std::find(out.begin(), out.end(), pub) == out.end()) {
                        out.push_back(std::move(pub));
                    }
                    break;
                }
            }
        }
    }

    if (out.empty()) {
        if (assist_is_domain && dns_) {
            dns_->invalidate(config_.assist_address);
        }
        error = "p2p probe exchange failed";
        return out;
    }

    {
        std::lock_guard<std::mutex> lock(ep_mu_);
        last_observed_ = out.front();
    }
    return out;
}

std::optional<P2pEndpoint> P2pPunchCoordinator::probe_external_endpoint(std::string& error) {
    auto all = probe_external_endpoints(error);
    if (all.empty()) return std::nullopt;
    return all.front();
}

std::shared_ptr<RawTcpStream> P2pPunchCoordinator::run_one_punch_round(
    bool& timed_out_waiting,
    std::string& error) {
    timed_out_waiting = false;
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p coordinator stopped";
        return nullptr;
    }
    if (!init(error)) return nullptr;
    int local_stop_rfd = -1;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        if (stopped_.load(std::memory_order_acquire)) {
            error = "p2p coordinator stopped";
            return nullptr;
        }
        local_stop_rfd = stop_read_fd_;
    }

    attempts_.fetch_add(1, std::memory_order_relaxed);

    const EffectiveBinds binds = resolve_effective_binds(config_);
    if (!binds.enable_v4 && !binds.enable_v6) {
        error = "p2p bindAddress configuration leaves no usable address family";
        return nullptr;
    }

    std::vector<std::string> assist_v6;
    std::vector<std::string> assist_v4;
    bool assist_is_domain = false;
    if (!resolve_host_targets(config_.assist_address, dns_, binds.enable_v6,
                              assist_v6, assist_v4, assist_is_domain)) {
        error = "p2p assistAddress resolution failed";
        return nullptr;
    }
    if (!binds.enable_v6) assist_v6.clear();
    if (!binds.enable_v4) assist_v4.clear();
    if (assist_v6.empty() && assist_v4.empty()) {
        error = "p2p assistAddress incompatible with configured bindAddress family";
        return nullptr;
    }

    const std::string& eff_bind_v4 = binds.bind_v4;
    const uint16_t pref_port_v4 = binds.port_v4;
    const std::string& eff_bind_v6 = binds.bind_v6;
    const uint16_t pref_port_v6 = binds.port_v6;

    std::vector<std::string> ordered_assist;
    ordered_assist.reserve(assist_v6.size() + assist_v4.size());
    ordered_assist.insert(ordered_assist.end(), assist_v6.begin(), assist_v6.end());
    ordered_assist.insert(ordered_assist.end(), assist_v4.begin(), assist_v4.end());

    sockaddr_storage assist_ss{};
    socklen_t assist_len = 0;
    int reg_af = 0;
    int reg_fd = -1;
    WireIpEndpoint assist_wire_ep;
    for (const auto& ip : ordered_assist) {
        if (!parse_ip_port_to_sockaddr(ip, config_.assist_port, assist_ss, assist_len, reg_af)) {
            continue;
        }
        const std::string& b_addr = (reg_af == AF_INET6) ? eff_bind_v6 : eff_bind_v4;
        const uint16_t b_port = (reg_af == AF_INET6) ? pref_port_v6 : pref_port_v4;
        reg_fd = bind_shared_tcp_socket(reg_af, b_addr, b_port,
                                        /*allow_ephemeral_fallback=*/true);
        if (reg_fd < 0) continue;
        if (connect_with_stop(reg_fd, reinterpret_cast<const sockaddr*>(&assist_ss), assist_len,
                              local_stop_rfd, stopped_, 3000)) {
            assist_wire_ep = WireIpEndpoint::from_sockaddr(assist_ss);
            break;
        }
        ::close(reg_fd);
        reg_fd = -1;
    }
    if (reg_fd < 0) {
        if (assist_is_domain && dns_) {
            dns_->invalidate(config_.assist_address);
        }
        error = "p2p failed to connect to assist server";
        return nullptr;
    }

    sockaddr_storage local_ss{};
    socklen_t local_len = sizeof(local_ss);
    if (::getsockname(reg_fd, reinterpret_cast<sockaddr*>(&local_ss), &local_len) != 0) {
        ::close(reg_fd);
        error = "p2p getsockname failed";
        return nullptr;
    }
    const WireIpEndpoint reg_local_ep = WireIpEndpoint::from_sockaddr(local_ss);
    const P2pEndpoint reg_local_pub = reg_local_ep.to_public();

    const bool allow_loopback =
        assist_wire_ep.is_loopback() ||
        (!eff_bind_v4.empty() && WireIpEndpoint::from_ip_port(eff_bind_v4, 1).is_loopback()) ||
        (!eff_bind_v6.empty() && WireIpEndpoint::from_ip_port(eff_bind_v6, 1).is_loopback());

    // Open passive listeners (`SO_REUSEADDR` + `SO_REUSEPORT`) on all enabled address families
    // BEFORE sending `REGISTER` so stable local ports are ready to accept incoming SYNs
    // immediately — even when `P2pAssistServer` itself is IPv4-only!
    int listen_fd_v4 = -1;
    int listen_fd_v6 = -1;
    uint16_t port_v4 = 0;
    uint16_t port_v6 = 0;
    std::string probe_bind_v4 = eff_bind_v4;
    std::string probe_bind_v6 = eff_bind_v6;

    if (reg_af == AF_INET) {
        port_v4 = reg_local_ep.port;
        listen_fd_v4 = bind_shared_tcp_socket(AF_INET, eff_bind_v4, port_v4,
                                              /*allow_ephemeral_fallback=*/false);
        if (listen_fd_v4 < 0 && eff_bind_v4 == "0.0.0.0" && !reg_local_pub.address.empty()) {
            listen_fd_v4 = bind_shared_tcp_socket(AF_INET, reg_local_pub.address, port_v4,
                                                  /*allow_ephemeral_fallback=*/false);
            if (listen_fd_v4 >= 0) probe_bind_v4 = reg_local_pub.address;
        }
        if (listen_fd_v4 >= 0 && ::listen(listen_fd_v4, 16) != 0) {
            ::close(listen_fd_v4);
            listen_fd_v4 = -1;
        }

        if (binds.enable_v6) {
            listen_fd_v6 = bind_shared_tcp_socket(AF_INET6, eff_bind_v6, pref_port_v6,
                                                  /*allow_ephemeral_fallback=*/true);
            if (listen_fd_v6 >= 0) {
                if (::listen(listen_fd_v6, 16) == 0) {
                    port_v6 = query_bound_port(listen_fd_v6);
                }
                if (port_v6 == 0) {
                    ::close(listen_fd_v6);
                    listen_fd_v6 = -1;
                }
            }
        }
    } else {
        port_v6 = reg_local_ep.port;
        listen_fd_v6 = bind_shared_tcp_socket(AF_INET6, eff_bind_v6, port_v6,
                                              /*allow_ephemeral_fallback=*/false);
        if (listen_fd_v6 < 0 && eff_bind_v6 == "::" && !reg_local_pub.address.empty()) {
            listen_fd_v6 = bind_shared_tcp_socket(AF_INET6, reg_local_pub.address, port_v6,
                                                  /*allow_ephemeral_fallback=*/false);
            if (listen_fd_v6 >= 0) probe_bind_v6 = reg_local_pub.address;
        }
        if (listen_fd_v6 >= 0 && ::listen(listen_fd_v6, 16) != 0) {
            ::close(listen_fd_v6);
            listen_fd_v6 = -1;
        }

        if (binds.enable_v4) {
            listen_fd_v4 = bind_shared_tcp_socket(AF_INET, eff_bind_v4, pref_port_v4,
                                                  /*allow_ephemeral_fallback=*/true);
            if (listen_fd_v4 >= 0) {
                if (::listen(listen_fd_v4, 16) == 0) {
                    port_v4 = query_bound_port(listen_fd_v4);
                }
                if (port_v4 == 0) {
                    ::close(listen_fd_v4);
                    listen_fd_v4 = -1;
                }
            }
        }
    }

    auto cleanup_fds = [&](int keep_fd) {
        if (reg_fd >= 0 && reg_fd != keep_fd) {
            ::close(reg_fd);
            reg_fd = -1;
        }
        if (listen_fd_v4 >= 0 && listen_fd_v4 != keep_fd) {
            ::close(listen_fd_v4);
            listen_fd_v4 = -1;
        }
        if (listen_fd_v6 >= 0 && listen_fd_v6 != keep_fd) {
            ::close(listen_fd_v6);
            listen_fd_v6 = -1;
        }
    };

    // If `assistAddress` resolved to BOTH IPv6 and IPv4, run a fast secondary-family probe bound
    // to the secondary listener's port so we also advertise our NAT-mapped external endpoint on
    // the second address family.
    std::optional<WireIpEndpoint> secondary_obs;
    if (reg_af == AF_INET6 && binds.enable_v4 && !assist_v4.empty() && port_v4 != 0) {
        secondary_obs = run_single_probe_exchange(assist_v4.front(), config_.assist_port,
                                                  probe_bind_v4, port_v4, secret_, rendezvous_id_,
                                                  local_stop_rfd, stopped_, 600, auth_errors_);
    } else if (reg_af == AF_INET && binds.enable_v6 && !assist_v6.empty() && port_v6 != 0) {
        secondary_obs = run_single_probe_exchange(assist_v6.front(), config_.assist_port,
                                                  probe_bind_v6, port_v6, secret_, rendezvous_id_,
                                                  local_stop_rfd, stopped_, 600, auth_errors_);
    }

    const std::vector<WireIpEndpoint> our_ip_cands = discover_local_ip_candidates(
        port_v4, port_v6, binds.enable_v6, allow_loopback,
        config_.excluded_local_addresses, reg_local_ep, secondary_obs);

    const uint8_t self_side = (role_ == P2pPunchRole::Dial) ? kOpDial : kOpListen;
    const uint8_t expected_peer_side = (role_ == P2pPunchRole::Dial) ? kOpListen : kOpDial;

    std::array<uint8_t, 16> cnonce{};
    (void)RAND_bytes(cnonce.data(), cnonce.size());

    std::array<uint8_t, kRegisterWireBytes> req{};
    encode_register_frame(secret_, self_side, rendezvous_id_, unix_now_sec(),
                          cnonce, our_ip_cands, config_.mapped_endpoints, req);

    const int wait_ms =
        (role_ == P2pPunchRole::Listen)
            ? 20000
            : static_cast<int>(std::clamp<uint32_t>(config_.punch_timeout_ms, 500, 30000));

    std::array<uint8_t, kResponseWireBytes> resp{};
    if (!send_all_with_stop(reg_fd, req.data(), req.size(), local_stop_rfd, stopped_, 3000) ||
        !recv_all_with_stop(reg_fd, resp.data(), resp.size(), local_stop_rfd, stopped_, wait_ms)) {
        cleanup_fds(-1);
        timed_out_waiting = !stopped_.load(std::memory_order_acquire);
        if (timed_out_waiting) {
            timeouts_.fetch_add(1, std::memory_order_relaxed);
        }
        error = "p2p rendezvous wait timed out";
        return nullptr;
    }

    uint8_t expected_mac[32]{};
    compute_hmac_sha256(secret_, resp.data(), kResponseBodyBytes, expected_mac);
    const bool mac_ok =
        resp[0] == 'K' && resp[1] == 'P' && resp[2] == '2' && resp[3] == 'A' &&
        resp[4] == kProtocolVersion &&
        CRYPTO_memcmp(resp.data() + 6, rendezvous_id_.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + 22, cnonce.data(), 16) == 0 &&
        CRYPTO_memcmp(resp.data() + kResponseBodyBytes, expected_mac, 32) == 0;
    OPENSSL_cleanse(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        cleanup_fds(-1);
        auth_errors_.fetch_add(1, std::memory_order_relaxed);
        error = "p2p assist response authentication failed";
        return nullptr;
    }

    const uint8_t status = resp[5];
    const WireIpEndpoint self_obs = read_wire_ep(resp.data() + 54);
    if (const P2pEndpoint pub_self = self_obs.to_public(); pub_self.valid()) {
        std::lock_guard<std::mutex> lock(ep_mu_);
        last_observed_ = pub_self;
    }

    if (status == kStatusWaitTimeout) {
        cleanup_fds(-1);
        timed_out_waiting = true;
        error = "p2p assist wait lease expired without peer";
        return nullptr;
    }
    if (status != kStatusPunchGo) {
        cleanup_fds(-1);
        error = "p2p assist rejected punch request";
        return nullptr;
    }

    std::array<uint8_t, 16> pair_nonce{};
    std::memcpy(pair_nonce.data(), resp.data() + 38, 16);
    const WireIpEndpoint peer_obs = read_wire_ep(resp.data() + 74);
    const uint8_t peer_ip_cnt = resp[94];
    const uint8_t peer_map_cnt = resp[95];

    std::vector<std::string> peer_mapped;
    if (peer_ip_cnt > kMaxWireIpCandidates ||
        !decode_mapped_slots(resp.data() + 256, peer_map_cnt, peer_mapped)) {
        cleanup_fds(-1);
        auth_errors_.fetch_add(1, std::memory_order_relaxed);
        error = "p2p assist returned malformed peer candidate list";
        return nullptr;
    }

    if (const P2pEndpoint pub_peer = peer_obs.to_public(); pub_peer.valid()) {
        std::lock_guard<std::mutex> lock(ep_mu_);
        last_peer_ = pub_peer;
    }

    // Build deduplicated IPv6 and IPv4 target lists from:
    //   1. Peer's advertised `mappedEndpoints` (including dynamically resolved DDNS hostnames!)
    //   2. Peer's broker-observed endpoint `peer_obs`
    //   3. Peer's discovered Global Unicast / ULA IPv6 and LAN/secondary IPv4 candidates
    std::vector<WireIpEndpoint> targets_v6;
    std::vector<WireIpEndpoint> targets_v4;
    std::vector<std::string> peer_ddns_hosts;

    auto add_target = [&](const WireIpEndpoint& ep, bool allow_loopback_target) {
        if (ep.port == 0 || ep.is_unspecified()) return;
        const P2pEndpoint pub = ep.to_public();
        if (!pub.valid()) return;
        if (classify_p2p_local_ip_candidate(pub.address, allow_loopback_target,
                                            config_.excluded_local_addresses) == 0) {
            return;
        }
        if (ep.family == 6) {
            if (!binds.enable_v6) return;
            if (std::find(targets_v6.begin(), targets_v6.end(), ep) == targets_v6.end()) {
                targets_v6.push_back(ep);
            }
        } else if (ep.family == 4) {
            if (!binds.enable_v4) return;
            if (std::find(targets_v4.begin(), targets_v4.end(), ep) == targets_v4.end()) {
                targets_v4.push_back(ep);
            }
        }
    };

    for (const auto& mep : peer_mapped) {
        std::string mhost;
        uint16_t mport = 0;
        if (!split_p2p_endpoint_host_port(mep, mhost, mport)) continue;
        std::vector<std::string> mv6;
        std::vector<std::string> mv4;
        bool is_dom = false;
        if (resolve_host_targets(mhost, dns_, binds.enable_v6, mv6, mv4, is_dom)) {
            if (is_dom) {
                peer_ddns_hosts.push_back(mhost);
            }
            for (const auto& ip6 : mv6) {
                add_target(WireIpEndpoint::from_ip_port(ip6, mport),
                           /*allow_loopback_target=*/allow_loopback);
            }
            for (const auto& ip4 : mv4) {
                add_target(WireIpEndpoint::from_ip_port(ip4, mport),
                           /*allow_loopback_target=*/allow_loopback);
            }
        } else if (is_dom) {
            peer_ddns_hosts.push_back(mhost);
        }
    }

    add_target(peer_obs, allow_loopback);
    for (uint8_t i = 0; i < peer_ip_cnt; ++i) {
        add_target(read_wire_ep(resp.data() + 96 + static_cast<size_t>(i) * 20), allow_loopback);
    }

    if (targets_v6.empty() && targets_v4.empty() && listen_fd_v6 < 0 && listen_fd_v4 < 0) {
        cleanup_fds(-1);
        error = "p2p received no compatible peer candidate endpoints";
        return nullptr;
    }

    struct CandidateConn {
        int fd{-1};
        int family{AF_INET};
        bool connecting{false};
        bool via_connect{false};
        bool used_shared_port{false};
        WireIpEndpoint local_ep{};
        WireIpEndpoint remote_ep{};
        std::array<uint8_t, kPeerGreetingBytes> tx_greeting{};
        size_t tx_off{0};
        std::array<uint8_t, kPeerGreetingBytes + 1> rx_buf{};
        size_t rx_off{0};
        bool greeting_verified{false};
    };

    std::vector<CandidateConn> cands;
    auto close_all_cands_except = [&](int keep_fd) {
        for (auto& c : cands) {
            if (c.fd >= 0 && c.fd != keep_fd) {
                ::close(c.fd);
                c.fd = -1;
            }
        }
    };

    auto has_duplicate_4tuple = [&](const WireIpEndpoint& lep, const WireIpEndpoint& rep) {
        if (lep.port == 0 || rep.port == 0) return false;
        for (const auto& c : cands) {
            if (c.fd >= 0 && c.local_ep == lep && c.remote_ep == rep) {
                return true;
            }
        }
        return false;
    };

    auto query_local_ep = [](int sfd) noexcept -> WireIpEndpoint {
        sockaddr_storage lss{};
        socklen_t llen = sizeof(lss);
        if (::getsockname(sfd, reinterpret_cast<sockaddr*>(&lss), &llen) == 0) {
            return WireIpEndpoint::from_sockaddr(lss);
        }
        return {};
    };

    auto launch_outbound_probe = [&](const WireIpEndpoint& target, bool bind_shared_port) {
        cands.erase(
            std::remove_if(cands.begin(), cands.end(),
                           [](const CandidateConn& c) { return c.fd < 0; }),
            cands.end());
        if (cands.size() >= kMaxPunchCandidateConns) return;

        const int af = (target.family == 6) ? AF_INET6 : AF_INET;
        const std::string& b_ip = (af == AF_INET6) ? probe_bind_v6 : probe_bind_v4;
        const uint16_t b_port = (af == AF_INET6) ? port_v6 : port_v4;
        const bool want_shared = (bind_shared_port && b_port != 0);

        // Deduplicate retries targeting a peer endpoint that already has an active probe
        // of the same binding mode (or any active unbound fallback when shared bind is unavailable).
        for (const auto& c : cands) {
            if (c.fd >= 0 && c.via_connect && c.remote_ep == target &&
                c.used_shared_port == want_shared) {
                return;
            }
        }

        sockaddr_storage dst_ss{};
        socklen_t dst_len = 0;
        if (!target.to_sockaddr(dst_ss, dst_len)) return;

        auto open_unbound = [&]() -> int {
            for (const auto& c : cands) {
                if (c.fd >= 0 && c.via_connect && !c.used_shared_port && c.remote_ep == target) {
                    return -1;
                }
            }
            int sfd = ::socket(af, SOCK_STREAM, 0);
            if (sfd < 0) return -1;
            if (!set_cloexec(sfd) || !set_nonblocking(sfd, true)) {
                ::close(sfd);
                return -1;
            }
            if (af == AF_INET6) {
                int one = 1;
                (void)::setsockopt(sfd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
            }
            set_reuse_addr_port(sfd);
            tune_tcp_socket(sfd);
            return sfd;
        };

        int pfd = -1;
        bool used_shared_port = false;
        if (want_shared) {
            pfd = bind_shared_tcp_socket(af, b_ip, b_port, /*allow_ephemeral_fallback=*/false);
            used_shared_port = (pfd >= 0);
        }
        if (pfd < 0) {
            pfd = open_unbound();
        }
        if (pfd < 0) return;

        const int rc = ::connect(pfd, reinterpret_cast<const sockaddr*>(&dst_ss), dst_len);
        if (rc < 0 && errno != EINPROGRESS) {
            const int saved_err = errno;
            ::close(pfd);
            // If kernel rejected connecting from the active listener port (e.g. BSD loopback),
            // launch at most one unbound probe per target so direct / mapped connect succeeds.
            if (used_shared_port &&
                (saved_err == EADDRINUSE || saved_err == EADDRNOTAVAIL || saved_err == EINVAL)) {
                pfd = open_unbound();
                if (pfd < 0) return;
                const int rc2 = ::connect(pfd, reinterpret_cast<const sockaddr*>(&dst_ss), dst_len);
                if (rc2 < 0 && errno != EINPROGRESS) {
                    ::close(pfd);
                    return;
                }
                const WireIpEndpoint lep2 = query_local_ep(pfd);
                if (has_duplicate_4tuple(lep2, target)) {
                    ::close(pfd);
                    return;
                }
                CandidateConn cc;
                cc.fd = pfd;
                cc.family = af;
                cc.connecting = (rc2 < 0);
                cc.via_connect = true;
                cc.used_shared_port = false;
                cc.local_ep = lep2;
                cc.remote_ep = target;
                build_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                                    self_side, /*via_connect=*/true, cc.tx_greeting);
                cands.push_back(cc);
            }
            return;
        }

        const WireIpEndpoint lep = query_local_ep(pfd);
        if (has_duplicate_4tuple(lep, target)) {
            ::close(pfd);
            return;
        }
        CandidateConn cc;
        cc.fd = pfd;
        cc.family = af;
        cc.connecting = (rc < 0);
        cc.via_connect = true;
        cc.used_shared_port = used_shared_port;
        cc.local_ep = lep;
        cc.remote_ep = target;
        build_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                            self_side, /*via_connect=*/true, cc.tx_greeting);
        cands.push_back(cc);
    };

    // Launch initial simultaneous-open probes from our exact bound IPv6 and IPv4 ports first
    // (piercing both stateful IPv6 firewalls and IPv4 NAT1 cones before closing `reg_fd`!).
    for (const auto& t6 : targets_v6) {
        launch_outbound_probe(t6, /*bind_shared_port=*/true);
    }
    for (const auto& t4 : targets_v4) {
        launch_outbound_probe(t4, /*bind_shared_port=*/true);
    }
    if (reg_fd >= 0) {
        ::close(reg_fd);
        reg_fd = -1;
    }

    auto finalize_winner = [&](CandidateConn& winner) -> std::shared_ptr<RawTcpStream> {
        const int win_fd = winner.fd;
        winner.fd = -1;
        close_all_cands_except(win_fd);
        cleanup_fds(win_fd);

        sockaddr_storage peer_ss{};
        socklen_t plen = sizeof(peer_ss);
        if (::getpeername(win_fd, reinterpret_cast<sockaddr*>(&peer_ss), &plen) == 0) {
            const WireIpEndpoint actual_peer = WireIpEndpoint::from_sockaddr(peer_ss);
            if (actual_peer.family == 6) {
                ipv6_succeeded_.fetch_add(1, std::memory_order_relaxed);
            }
            if (const P2pEndpoint pub_peer = actual_peer.to_public(); pub_peer.valid()) {
                std::lock_guard<std::mutex> lock(ep_mu_);
                last_peer_ = pub_peer;
            }
        } else if (winner.family == AF_INET6) {
            ipv6_succeeded_.fetch_add(1, std::memory_order_relaxed);
        }

        prepare_stream_fd_for_handoff(win_fd, single_stream_lowat_);
        succeeded_.fetch_add(1, std::memory_order_relaxed);
        return std::make_shared<RawTcpStream>(win_fd);
    };

    std::chrono::steady_clock::time_point listener_backoff_until{};
    auto accept_from_listener = [&](int lfd, int af,
                                    std::chrono::steady_clock::time_point now_tp) {
        if (lfd < 0 || now_tp < listener_backoff_until) return;
        while (cands.size() < kMaxPunchCandidateConns) {
            sockaddr_storage peer_ss{};
            socklen_t plen = sizeof(peer_ss);
            int afd = ::accept(lfd, reinterpret_cast<sockaddr*>(&peer_ss), &plen);
            if (afd < 0) {
                if (errno == EINTR) continue;
                if (errno == EMFILE || errno == ENFILE ||
                    errno == ENOBUFS || errno == ENOMEM) {
                    listener_backoff_until =
                        now_tp + std::chrono::milliseconds(kEmfileBackoffMs);
                }
                break;
            }
            if (!set_cloexec(afd) || !set_nonblocking(afd, true)) {
                ::close(afd);
                continue;
            }
            const WireIpEndpoint lep = query_local_ep(afd);
            const WireIpEndpoint rep = WireIpEndpoint::from_sockaddr(peer_ss);
            if (has_duplicate_4tuple(lep, rep)) {
                ::close(afd);
                continue;
            }
            tune_tcp_socket(afd);
            CandidateConn cc;
            cc.fd = afd;
            cc.family = af;
            cc.connecting = false;
            cc.via_connect = false;
            cc.used_shared_port = false;
            cc.local_ep = lep;
            cc.remote_ep = rep;
            build_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                                self_side, /*via_connect=*/false, cc.tx_greeting);
            cands.push_back(cc);
        }
    };

    const uint32_t punch_ms = std::clamp<uint32_t>(config_.punch_timeout_ms, 500, 30000);
    const auto punch_start = std::chrono::steady_clock::now();
    const auto deadline = punch_start + std::chrono::milliseconds(punch_ms);
    const auto v6_grace_until = punch_start + std::chrono::milliseconds(kHappyEyeballsV6GraceMs);
    auto next_retry_at = punch_start + std::chrono::milliseconds(80);
    bool launched_unbound_wave = false;

    std::vector<pollfd> pfds;
    while (!stopped_.load(std::memory_order_acquire)) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;

        if (now >= next_retry_at) {
            if (!launched_unbound_wave) {
                launched_unbound_wave = true;
                for (const auto& t6 : targets_v6) {
                    launch_outbound_probe(t6, /*bind_shared_port=*/false);
                }
                for (const auto& t4 : targets_v4) {
                    launch_outbound_probe(t4, /*bind_shared_port=*/false);
                }
            } else {
                bool any_verified = false;
                for (const auto& c : cands) {
                    if (c.fd >= 0 && c.greeting_verified) {
                        any_verified = true;
                        break;
                    }
                }
                if (!any_verified) {
                    for (const auto& t6 : targets_v6) {
                        launch_outbound_probe(t6, /*bind_shared_port=*/true);
                    }
                    for (const auto& t4 : targets_v4) {
                        launch_outbound_probe(t4, /*bind_shared_port=*/true);
                    }
                }
            }
            next_retry_at = now + std::chrono::milliseconds(150);
        }

        // Accept incoming TCP peers on both IPv6 and IPv4 listeners (IPv6 checked first).
        accept_from_listener(listen_fd_v6, AF_INET6, now);
        accept_from_listener(listen_fd_v4, AF_INET, now);

        const size_t wanted_rx =
            (role_ == P2pPunchRole::Dial) ? kPeerGreetingBytes : (kPeerGreetingBytes + 1);

        // Drive I/O and greeting verification on all active candidate sockets.
        for (auto& c : cands) {
            if (c.fd < 0) continue;

            if (c.connecting) {
                pollfd cp{c.fd, POLLOUT, 0};
                if (::poll(&cp, 1, 0) > 0 && (cp.revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
                    int so_err = 0;
                    socklen_t elen = sizeof(so_err);
                    if (::getsockopt(c.fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 ||
                        so_err != 0) {
                        ::close(c.fd);
                        c.fd = -1;
                        continue;
                    }
                    c.connecting = false;
                }
            }

            if (!c.connecting && c.tx_off < kPeerGreetingBytes) {
                const int n = send_no_sigpipe(c.fd, c.tx_greeting.data() + c.tx_off,
                                              kPeerGreetingBytes - c.tx_off);
                if (n > 0) {
                    c.tx_off += static_cast<size_t>(n);
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
            }

            if (!c.connecting && c.rx_off < wanted_rx) {
                const ssize_t n = ::recv(c.fd, c.rx_buf.data() + c.rx_off,
                                         wanted_rx - c.rx_off, 0);
                if (n > 0) {
                    c.rx_off += static_cast<size_t>(n);
                } else if (n == 0 ||
                           (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
            }

            if (!c.greeting_verified && c.rx_off >= kPeerGreetingBytes) {
                if (!verify_peer_greeting(secret_, rendezvous_id_, pair_nonce,
                                          expected_peer_side, c.rx_buf.data())) {
                    auth_errors_.fetch_add(1, std::memory_order_relaxed);
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
                c.greeting_verified = true;
            }

            if (role_ == P2pPunchRole::Listen &&
                c.greeting_verified && c.tx_off == kPeerGreetingBytes &&
                c.rx_off == kPeerGreetingBytes + 1) {
                if (c.rx_buf[kPeerGreetingBytes] != kCommitByte) {
                    ::close(c.fd);
                    c.fd = -1;
                    continue;
                }
                return finalize_winner(c);
            }
        }

        // Dialer arbiter with Happy-Eyeballs IPv6 preference:
        //   1. Commit immediately on any verified IPv6 (`AF_INET6`) candidate.
        //   2. If an IPv4 (`AF_INET`) candidate verifies first while IPv6 targets are actively
        //      in flight within the initial 40ms grace window, hold IPv4 open briefly so native
        //      IPv6 wins whenever reachable; commit IPv4 immediately once grace expires or if
        //      no IPv6 candidates remain active.
        bool holding_v4_for_v6_grace = false;
        if (role_ == P2pPunchRole::Dial) {
            for (auto& c : cands) {
                if (c.fd >= 0 && c.family == AF_INET6 &&
                    c.greeting_verified && c.tx_off == kPeerGreetingBytes) {
                    const uint8_t commit = kCommitByte;
                    if (!send_all_with_stop(c.fd, &commit, 1, local_stop_rfd, stopped_, 1000)) {
                        ::close(c.fd);
                        c.fd = -1;
                        continue;
                    }
                    return finalize_winner(c);
                }
            }

            bool any_v6_in_flight = false;
            if (binds.enable_v6 && !targets_v6.empty()) {
                for (const auto& c : cands) {
                    if (c.fd >= 0 && c.family == AF_INET6) {
                        any_v6_in_flight = true;
                        break;
                    }
                }
            }

            const auto check_now = std::chrono::steady_clock::now();
            const bool v6_grace_active = any_v6_in_flight && (check_now < v6_grace_until);
            for (auto& c : cands) {
                if (c.fd >= 0 && c.family == AF_INET &&
                    c.greeting_verified && c.tx_off == kPeerGreetingBytes) {
                    if (v6_grace_active) {
                        holding_v4_for_v6_grace = true;
                        break;
                    }
                    const uint8_t commit = kCommitByte;
                    if (!send_all_with_stop(c.fd, &commit, 1, local_stop_rfd, stopped_, 1000)) {
                        ::close(c.fd);
                        c.fd = -1;
                        continue;
                    }
                    return finalize_winner(c);
                }
            }
        }

        cands.erase(
            std::remove_if(cands.begin(), cands.end(),
                           [](const CandidateConn& c) { return c.fd < 0; }),
            cands.end());

        const auto poll_now = std::chrono::steady_clock::now();
        // Mask out listener POLLIN when candidate table is full or backing off on EMFILE
        // so poll() never spins at 100% CPU on an unaccepted backlog socket.
        const bool can_accept_more =
            (cands.size() < kMaxPunchCandidateConns) && (poll_now >= listener_backoff_until);
        pfds.clear();
        pfds.push_back(pollfd{local_stop_rfd, POLLIN, 0});
        if (can_accept_more && listen_fd_v6 >= 0) {
            pfds.push_back(pollfd{listen_fd_v6, POLLIN, 0});
        }
        if (can_accept_more && listen_fd_v4 >= 0) {
            pfds.push_back(pollfd{listen_fd_v4, POLLIN, 0});
        }
        for (const auto& c : cands) {
            short ev = POLLIN;
            if (c.connecting || c.tx_off < kPeerGreetingBytes) {
                ev = static_cast<short>(ev | POLLOUT);
            }
            pfds.push_back(pollfd{c.fd, ev, 0});
        }

        int64_t next_wake_ms = std::min<int64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - poll_now).count(),
            std::max<int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(next_retry_at - poll_now)
                       .count()));
        if (holding_v4_for_v6_grace && poll_now < v6_grace_until) {
            const int64_t rem_grace = std::max<int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(v6_grace_until - poll_now)
                       .count());
            next_wake_ms = std::min(next_wake_ms, rem_grace);
        }
        if (poll_now < listener_backoff_until) {
            const int64_t rem_backoff = std::max<int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(
                       listener_backoff_until - poll_now)
                       .count());
            next_wake_ms = std::min(next_wake_ms, rem_backoff);
        }
        const int slice_ms = static_cast<int>(std::clamp<int64_t>(next_wake_ms, 1, 50));

        const int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), slice_ms);
        if (pr > 0 && (pfds[0].revents & POLLIN) != 0) {
            break;
        }
    }

    close_all_cands_except(-1);
    cleanup_fds(-1);
    if (dns_) {
        for (const auto& dhost : peer_ddns_hosts) {
            dns_->invalidate(dhost);
        }
    }
    timeouts_.fetch_add(1, std::memory_order_relaxed);
    error = "p2p hole punch timed out";
    return nullptr;
}

DialedLinkStream P2pPunchCoordinator::dial_stream(std::string& error) {
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p coordinator stopped";
        return {};
    }

    if (config_.max_consecutive_failures > 0) {
        bool in_cooldown = false;
        {
            std::lock_guard<std::mutex> lock(ep_mu_);
            in_cooldown = (std::chrono::steady_clock::now() < cooldown_until_);
        }
        if (in_cooldown) {
            cooldown_skips_.fetch_add(1, std::memory_order_relaxed);
            if (config_.direct_fallback && fallback_dial_ &&
                !stopped_.load(std::memory_order_acquire)) {
                fallback_dials_.fetch_add(1, std::memory_order_relaxed);
                return fallback_dial_(error);
            }
            error = "p2p hole punch in failure cooldown";
            return {};
        }
    }

    bool timed_out_waiting = false;
    auto stream = run_one_punch_round(timed_out_waiting, error);
    if (stream) {
        if (config_.max_consecutive_failures > 0) {
            std::lock_guard<std::mutex> lock(ep_mu_);
            consecutive_failures_ = 0;
            cooldown_until_ = {};
        }
        return DialedLinkStream{std::move(stream), std::string("p2p"), CarrierSharing::Dedicated};
    }

    if (config_.max_consecutive_failures > 0 && !stopped_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lock(ep_mu_);
        ++consecutive_failures_;
        if (consecutive_failures_ >= config_.max_consecutive_failures) {
            const uint32_t cd_ms = std::clamp<uint32_t>(config_.cooldown_ms, 500, 3600000);
            cooldown_until_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(cd_ms);
            consecutive_failures_ = 0;
        }
    }

    if (config_.direct_fallback && fallback_dial_ &&
        !stopped_.load(std::memory_order_acquire)) {
        fallback_dials_.fetch_add(1, std::memory_order_relaxed);
        return fallback_dial_(error);
    }
    return {};
}

std::shared_ptr<InboundStream> P2pPunchCoordinator::accept_stream(std::string& error) {
    ActiveOpScope op_guard(lifecycle_mu_, lifecycle_cv_, active_ops_, stopped_);
    if (!op_guard.active) {
        error = "p2p listener stopped";
        return nullptr;
    }
    if (!init(error)) return nullptr;
    while (!stopped_.load(std::memory_order_acquire)) {
        bool timed_out_waiting = false;
        std::string round_err;
        auto stream = run_one_punch_round(timed_out_waiting, round_err);
        if (stream) {
            return stream;
        }
        if (stopped_.load(std::memory_order_acquire)) {
            error = "p2p listener stopped";
            return nullptr;
        }
        if (!timed_out_waiting) {
            std::unique_lock<std::mutex> lock(lifecycle_mu_);
            lifecycle_cv_.wait_for(
                lock, std::chrono::milliseconds(200),
                [this] { return stopped_.load(std::memory_order_acquire); });
        }
    }
    error = "p2p listener stopped";
    return nullptr;
}

std::optional<P2pEndpoint> P2pPunchCoordinator::last_observed_endpoint() const {
    std::lock_guard<std::mutex> lock(ep_mu_);
    return last_observed_;
}

std::optional<P2pEndpoint> P2pPunchCoordinator::last_peer_endpoint() const {
    std::lock_guard<std::mutex> lock(ep_mu_);
    return last_peer_;
}

P2pPunchStatsSnapshot P2pPunchCoordinator::stats() const noexcept {
    P2pPunchStatsSnapshot s;
    s.attempts = attempts_.load(std::memory_order_relaxed);
    s.succeeded = succeeded_.load(std::memory_order_relaxed);
    s.ipv6_succeeded = ipv6_succeeded_.load(std::memory_order_relaxed);
    s.timeouts = timeouts_.load(std::memory_order_relaxed);
    s.auth_errors = auth_errors_.load(std::memory_order_relaxed);
    s.cooldown_skips = cooldown_skips_.load(std::memory_order_relaxed);
    s.fallback_dials = fallback_dials_.load(std::memory_order_relaxed);
    return s;
}

}  // namespace kerlico
