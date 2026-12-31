#pragma once

#include "kerlico/bgp/bgp.hpp"

namespace kerlico::bgp {

// The encoded attributes and NLRI must fit in each negotiated UPDATE frame.
// A large withdrawal can require more than one standard 4096-byte message.
std::vector<std::vector<uint8_t>> encode_bgp_withdraw_updates(
    const std::vector<BgpNlriEntry>& classic_withdrawn_v4,
    const std::vector<BgpNlriEntry>& mp_unreach,
    uint16_t mp_unreach_afi,
    const BgpSessionEncodeParams& params);

std::vector<uint8_t> encode_max_prefix_cease_data(uint16_t afi, uint32_t limit);

}  // namespace kerlico::bgp
