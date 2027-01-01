#include "kerlico/outbound/p2p_internal.hpp"

#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <fcntl.h>
#include <net/if.h>
#include <unistd.h>

namespace kerlico::p2p_detail {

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
    // Check `%scope` before `inet_pton(AF_INET6)`: Darwin's `inet_pton` silently stops at `%`
    // and returns 1 without populating `sin6_scope_id` or validating the suffix.
    in6_addr a6{};
    const size_t pct = clean.find('%');
    if (pct == std::string::npos) {
        if (::inet_pton(AF_INET6, clean.c_str(), &a6) == 1) {
            if (is_v4_mapped_v6(a6.s6_addr)) return false;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(port);
            sin6->sin6_addr = a6;
            slen = sizeof(sockaddr_in6);
            af_out = AF_INET6;
            return true;
        }
        return false;
    }
    if (clean.find(':') != std::string::npos && pct > 0 && pct + 1 < clean.size()) {
        const std::string ip_part = clean.substr(0, pct);
        const std::string scope_part = clean.substr(pct + 1);
        if (scope_part.find('%') == std::string::npos &&
            ::inet_pton(AF_INET6, ip_part.c_str(), &a6) == 1 &&
            !is_v4_mapped_v6(a6.s6_addr)) {
            uint32_t scope_id = ::if_nametoindex(scope_part.c_str());
            if (scope_id == 0 && !scope_part.empty() && scope_part.size() <= 10 &&
                scope_part.front() != '0') {
                uint64_t parsed = 0;
                bool digits_ok = true;
                for (char c : scope_part) {
                    if (c < '0' || c > '9') {
                        digits_ok = false;
                        break;
                    }
                    parsed = parsed * 10ULL + static_cast<uint64_t>(c - '0');
                }
                if (digits_ok && parsed > 0 && parsed <= UINT32_MAX) {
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
    if (src20[0] == 4) {
        ep.family = 4;
        std::memcpy(ep.bytes.data(), src20 + 2, 4);
        ep.port = read_be16(src20 + 18);
    } else if (src20[0] == 6 && !is_v4_mapped_v6(src20 + 2)) {
        ep.family = 6;
        std::memcpy(ep.bytes.data(), src20 + 2, 16);
        ep.port = read_be16(src20 + 18);
    }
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

}  // namespace kerlico::p2p_detail
