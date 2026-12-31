#pragma once

#include "kerlico/dns/dns.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

namespace kerlico::dns_wire {

inline constexpr size_t kMaxHostLength = 253;

bool is_already_normalized_host(std::string_view host) noexcept;
bool is_valid_rfc1035_domain(std::string_view host) noexcept;

// The question borrows the original wire bytes so the response can echo the
// client's spelling. Keep the receive buffer alive until encode_answer returns.
struct Question {
    uint16_t id;
    uint16_t flags;
    uint16_t type;
    uint16_t qclass;
    std::string name;
    std::span<const uint8_t> wire;
    std::optional<uint16_t> udp_size;
};

std::optional<Question> parse_question(const uint8_t* query, size_t length);
std::vector<uint8_t> encode_answer(const Question& question,
                                   const DnsResolver::ListenerAnswer& answer,
                                   Transport transport);

}  // namespace kerlico::dns_wire
