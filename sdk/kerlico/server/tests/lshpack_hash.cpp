#include "deps/xxhash/xxhash.h"

#include <cassert>
#include <cstddef>
#include <cstring>

int main() {
    alignas(8) unsigned char input[65];
    for (std::size_t i = 0; i < sizeof(input); ++i) input[i] = static_cast<unsigned char>(i);

    // Reference seed-zero results for the byte sequence 0 through 64.
    assert(XXH32(input, sizeof(input), 0) == 0xa4da78a4U);
    assert(XXH64(input, sizeof(input), 0) == 0xc31eb63b2ae4465bULL);

    // Cross both stripe sizes (16 and 32 bytes) and every possible tail.
    alignas(8) unsigned char buffer[sizeof(input) + 7];
    for (std::size_t offset = 1; offset < 8; ++offset) {
        auto* shifted = buffer + offset;
        std::memcpy(shifted, input, sizeof(input));
        for (std::size_t len = 0; len <= sizeof(input); ++len) {
            assert(XXH32(shifted, len, 0) == XXH32(input, len, 0));
            assert(XXH64(shifted, len, 0) == XXH64(input, len, 0));
        }
    }
}
