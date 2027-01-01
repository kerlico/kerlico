#include "kerlico/ip_stack/ip_stack.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>

namespace kerlico::ip_stack {

std::optional<IpAddr> IpAddr::parse(const std::string& text) {
    if (text.find('\0') != std::string::npos) return std::nullopt;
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
    const int max_prefix = network.is_v4() ? 32 : 128;
    if (prefix < 0 || prefix > max_prefix) return false;
    int full_bytes = prefix / 8;
    int rem_bits = prefix % 8;
    if (full_bytes > 0 &&
        std::memcmp(addr.bytes.data(), network.bytes.data(), static_cast<size_t>(full_bytes)) != 0) {
        return false;
    }
    if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
        if (((addr.bytes[static_cast<size_t>(full_bytes)] ^
              network.bytes[static_cast<size_t>(full_bytes)]) &
             mask) != 0) {
            return false;
        }
    }
    return true;
}

}  // namespace kerlico::ip_stack
