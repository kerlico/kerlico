#pragma once

#include "kerlico/bgp/bgp.hpp"

namespace kerlico::bgp {

// Metric overflow must not turn an expensive route into the cheapest route.
inline uint64_t sat_add_u64(uint64_t a, uint64_t b) noexcept {
    return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

}  // namespace kerlico::bgp
