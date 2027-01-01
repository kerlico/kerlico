#pragma once

#include "kerlico/outbound/outbound.hpp"
#include <netinet/in.h>
#include <optional>
#include <string>
#include <string_view>

namespace kerlico::outbound_detail {

bool domain_suffix_hit_sv(std::string_view host, std::string_view domain);
bool has_invalid_destination_host_chars(std::string_view host) noexcept;
bool is_ip_literal_for_guard(std::string_view raw);
std::optional<std::string> canonical_fake_pool_ip_text(std::string_view raw);
bool is_private_v4(uint32_t host_order) noexcept;
bool is_private_v6(const in6_addr& address) noexcept;
bool is_imds_ip_text(std::string_view raw);
bool is_imds_target(const Destination& destination,
                    const std::optional<ResolvedAddresses>& resolved);
bool is_private_or_local_target(const Destination& destination,
                                const std::optional<ResolvedAddresses>& resolved);

}  // namespace kerlico::outbound_detail
