#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

struct lshpack_enc;

namespace kerlico::management {

using SteadyClock = std::chrono::steady_clock;
using TimePoint = SteadyClock::time_point;
inline constexpr size_t kMaxFrameSize = 16384;

struct H2Frame {
    uint8_t type{};
    uint8_t flags{};
    uint32_t stream_id{};
    std::vector<uint8_t> payload;
};

// Both descriptors are borrowed from the server. Stop interrupts socket waits even while a
// partial frame is buffered. The optional cap starts with the first byte.
bool read_exact(int fd, int stop_fd, uint8_t* out, size_t len, TimePoint deadline,
                std::optional<std::chrono::milliseconds> after_first_byte_cap = std::nullopt);
bool write_all(int fd, int stop_fd, const uint8_t* data, size_t len, TimePoint deadline);
std::vector<uint8_t> build_h2_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                                    const uint8_t* payload, size_t length);
std::optional<H2Frame> read_h2_frame(int fd, int stop_fd, TimePoint header_deadline);
bool send_grpc_headers(int fd, int stop_fd, lshpack_enc& enc, uint32_t stream_id, bool initial,
                       const char* grpc_status, TimePoint deadline);
void send_goaway_and_shutdown_wr(int fd, int stop_fd, uint32_t last_stream_id,
                                 uint32_t error_code, bool send_goaway) noexcept;

}  // namespace kerlico::management
