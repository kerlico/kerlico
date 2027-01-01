#include "kerlico/outbound/p2p_assist.hpp"
#include "kerlico/outbound/p2p_internal.hpp"

#include <openssl/base64.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace kerlico {

namespace {

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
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
        in6_addr a6{};
        if (host_part.find('%') != std::string::npos ||
            dns_wire::ip_literal_family(host_part) != 6 ||
            ::inet_pton(AF_INET6, host_part.c_str(), &a6) != 1 ||
            p2p_detail::is_v4_mapped_v6(a6.s6_addr)) {
            return false;
        }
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
    if (ip_literal.find('%') == std::string::npos &&
        ::inet_pton(AF_INET6, ip_literal.c_str(), &a6) == 1) {
        for (const auto& ex_raw : excluded_ips) {
            const auto slash = ex_raw.find('/');
            const std::string ex = (slash == std::string::npos) ? ex_raw : ex_raw.substr(0, slash);
            in6_addr ex6{};
            if (ex.find('%') == std::string::npos &&
                ::inet_pton(AF_INET6, ex.c_str(), &ex6) == 1 &&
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

        if (p2p_detail::is_v4_mapped_v6(b)) return 0;                  // ::ffff:0:0/96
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
    error.clear();
    if (path.empty()) {
        error = "p2p secretFile is empty";
        return false;
    }
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK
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
    size_t total = 0;
    bool read_err = false;
    while (total < sizeof(raw)) {
        const ssize_t n = ::read(fd, raw + total, sizeof(raw) - total);
        if (n > 0) {
            total += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        read_err = true;
        break;
    }
    ::close(fd);
    if (read_err || total == 0) {
        OPENSSL_cleanse(raw, sizeof(raw));
        error = "p2p secretFile read failed";
        return false;
    }
    if (total > 256) {
        OPENSSL_cleanse(raw, sizeof(raw));
        error = "p2p secretFile must contain a 32-byte Base64 key";
        return false;
    }

    auto is_ascii_ws = [](char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    size_t begin = 0;
    while (begin < total && is_ascii_ws(raw[begin])) ++begin;
    size_t end = total;
    while (end > begin && is_ascii_ws(raw[end - 1])) --end;
    const std::string_view trimmed(raw + begin, end - begin);

    uint8_t decoded[48]{};
    uint8_t reencoded[45]{};
    size_t decoded_len = 0;
    const bool ok = trimmed.size() == 44 && trimmed[43] == '=' &&
                    EVP_DecodeBase64(decoded, &decoded_len, sizeof(decoded),
                                     reinterpret_cast<const uint8_t*>(trimmed.data()),
                                     trimmed.size()) == 1 &&
                    decoded_len == 32 &&
                    EVP_EncodeBlock(reencoded, decoded, 32) == 44 &&
                    CRYPTO_memcmp(reencoded, trimmed.data(), 44) == 0;
    OPENSSL_cleanse(raw, sizeof(raw));
    OPENSSL_cleanse(reencoded, sizeof(reencoded));
    if (!ok) {
        OPENSSL_cleanse(decoded, sizeof(decoded));
        error = "p2p secretFile must contain a canonical 32-byte Base64 key";
        return false;
    }
    std::memcpy(secret_out.data(), decoded, 32);
    OPENSSL_cleanse(decoded, sizeof(decoded));
    return true;
}

}  // namespace kerlico
