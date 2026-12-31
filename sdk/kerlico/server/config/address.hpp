#pragma once

#include <arpa/inet.h>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kerlico::config_detail {

struct ParsedIpLiteral {
    int family{0};  // 4 or 6 (IPv4-mapped ::ffff:a.b.c.d is normalized to family 4)
    bool was_v4_mapped{false};
    in_addr v4{};
    in6_addr v6{};
    std::string canonical;

    bool is_unspecified() const noexcept {
        if (family == 4) return ntohl(v4.s_addr) == 0;
        if (family == 6) {
            for (int i = 0; i < 16; ++i) {
                if (v6.s6_addr[i] != 0) return false;
            }
            return true;
        }
        return true;
    }

    bool is_this_network_v4_nonzero() const noexcept {
        if (family != 4) return false;
        const uint32_t h = ntohl(v4.s_addr);
        return (h >> 24) == 0 && h != 0;
    }

    bool is_loopback() const noexcept {
        if (family == 4) return (ntohl(v4.s_addr) >> 24) == 127;
        if (family == 6) {
            for (int i = 0; i < 15; ++i) {
                if (v6.s6_addr[i] != 0) return false;
            }
            return v6.s6_addr[15] == 1;
        }
        return false;
    }

    bool is_link_local() const noexcept {
        if (family == 4) return (ntohl(v4.s_addr) >> 16) == 0xA9FEu;
        if (family == 6) {
            return v6.s6_addr[0] == 0xFEu && (v6.s6_addr[1] & 0xC0u) == 0x80u;
        }
        return false;
    }

    bool is_multicast_or_reserved() const noexcept {
        if (family == 4) {
            return (ntohl(v4.s_addr) >> 24) >= 224;
        }
        if (family == 6) {
            if (v6.s6_addr[0] == 0xFFu) return true;
            // Reject deprecated RFC 4291 §2.5.5.1 IPv4-compatible `::a.b.c.d` bogons
            // (12 leading zero bytes where the low 32 bits are neither `::` nor `::1`).
            bool zeros_12 = true;
            for (int i = 0; i < 12; ++i) {
                if (v6.s6_addr[i] != 0) {
                    zeros_12 = false;
                    break;
                }
            }
            if (zeros_12) {
                const bool low3_zero =
                    v6.s6_addr[12] == 0 && v6.s6_addr[13] == 0 && v6.s6_addr[14] == 0;
                if (!(low3_zero && (v6.s6_addr[15] == 0 || v6.s6_addr[15] == 1))) {
                    return true;
                }
            }
        }
        return false;
    }

    bool is_valid_listener_ip() const noexcept {
        return (family == 4 || family == 6) &&
               !is_this_network_v4_nonzero() &&
               !is_link_local() &&
               !is_multicast_or_reserved();
    }

    bool is_valid_peer_ip(bool allow_loopback) const noexcept {
        return (family == 4 || family == 6) &&
               !is_unspecified() &&
               !is_this_network_v4_nonzero() &&
               !is_link_local() &&
               !is_multicast_or_reserved() &&
               (allow_loopback || !is_loopback());
    }
};

std::optional<ParsedIpLiteral> parse_normalized_ip_literal(std::string_view raw,
                                                           bool allow_brackets = false);
bool validate_host_or_peer_ip(std::string& host_or_ip, bool allow_loopback);

struct CanonicalIpBind {
    int family{0};
    std::string canonical;
    bool wildcard{false};
    uint16_t port{0};
};

std::optional<CanonicalIpBind> make_canonical_bind(const std::string& ip, uint16_t port);

struct CanonicalIpRangeBind {
    int family{0};
    std::string canonical;
    bool wildcard{false};
    uint16_t start_port{0};
    uint16_t end_port{0};
};

// Wildcard listeners conflict with any address in the same family and transport.
// Ranges stay compact even for a forward spanning thousands of ports.
class BindTracker {
public:
    bool add_tcp(const CanonicalIpBind& bind, const std::string& label, std::string& error) {
        return tcp_.add(bind, label, error);
    }
    bool add_udp(const CanonicalIpBind& bind, const std::string& label, std::string& error) {
        return udp_.add(bind, label, error);
    }
    bool add_tcp_range(const CanonicalIpRangeBind& range, const std::string& tag,
                       std::string& error) {
        return tcp_.add(range, tag, error);
    }
    bool add_udp_range(const CanonicalIpRangeBind& range, const std::string& tag,
                       std::string& error) {
        return udp_.add(range, tag, error);
    }

private:
    struct Bindings {
        explicit Bindings(const char* name) : transport(name) {}
        bool add(const CanonicalIpBind& bind, const std::string& label, std::string& error);
        bool add(const CanonicalIpRangeBind& range, const std::string& tag, std::string& error);

        const char* transport;
        std::vector<CanonicalIpBind> singles;
        std::vector<CanonicalIpRangeBind> ranges;
    };

    Bindings tcp_{"TCP"};
    Bindings udp_{"UDP"};
};

}  // namespace kerlico::config_detail
