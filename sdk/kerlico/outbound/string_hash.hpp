#pragma once

#include <functional>
#include <string_view>

namespace kerlico::outbound_detail {

// Probe the owning string maps with borrowed keys on the hot path.
struct StringHash {
    using is_transparent = void;
    size_t operator()(std::string_view key) const noexcept {
        return std::hash<std::string_view>{}(key);
    }
};

}  // namespace kerlico::outbound_detail
