#include "http2.hpp"

#include "lshpack.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>

namespace kerlico::management {

constexpr auto kFrameCompleteTimeout = std::chrono::seconds(5);

static int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

static int remaining_timeout_ms(TimePoint deadline) noexcept {
    const auto now = SteadyClock::now();
    if (now >= deadline) return 0;
    const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return static_cast<int>(std::clamp<int64_t>(rem, 1, 30000));
}

bool read_exact(int fd, int stop_fd, uint8_t* out, size_t len, TimePoint deadline,
                std::optional<std::chrono::milliseconds> after_first_byte_cap) {
    size_t got = 0;
    bool clamped = false;
    while (got < len) {
        const int wait_ms = remaining_timeout_ms(deadline);
        if (wait_ms <= 0) return false;
        pollfd pfds[2] = {
            {fd, POLLIN, 0},
            {stop_fd, POLLIN, 0},
        };
        const nfds_t nfds = (stop_fd >= 0) ? 2 : 1;
        const int prc = ::poll(pfds, nfds, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (prc == 0) return false;
        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            return false;
        }
        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
            if ((pfds[0].revents & POLLNVAL) != 0) return false;
            continue;
        }
        ssize_t n = ::recv(fd, out + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        if (n == 0) return false;
        got += static_cast<size_t>(n);
        if (!clamped && after_first_byte_cap.has_value()) {
            clamped = true;
            const TimePoint frame_cap = SteadyClock::now() + *after_first_byte_cap;
            if (frame_cap < deadline) deadline = frame_cap;
        }
    }
    return true;
}

bool write_all(int fd, int stop_fd, const uint8_t* data, size_t len, TimePoint deadline) {
    size_t sent = 0;
    while (sent < len) {
        const int wait_ms = remaining_timeout_ms(deadline);
        if (wait_ms <= 0) return false;
        pollfd pfds[2] = {
            {fd, POLLOUT, 0},
            {stop_fd, POLLIN, 0},
        };
        const nfds_t nfds = (stop_fd >= 0) ? 2 : 1;
        const int prc = ::poll(pfds, nfds, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (prc == 0) return false;
        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            return false;
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[0].revents & POLLOUT) == 0) {
            return false;
        }
        if ((pfds[0].revents & POLLOUT) == 0) continue;
        ssize_t n = ::send(fd, data + sent, len - sent, send_flags());
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        if (n == 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

std::vector<uint8_t> build_h2_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                                    const uint8_t* payload, size_t length) {
    std::vector<uint8_t> out(9 + length);
    out[0] = static_cast<uint8_t>((length >> 16) & 0xFF);
    out[1] = static_cast<uint8_t>((length >> 8) & 0xFF);
    out[2] = static_cast<uint8_t>(length & 0xFF);
    out[3] = type;
    out[4] = flags;
    uint32_t sid = stream_id & 0x7FFFFFFFu;
    out[5] = static_cast<uint8_t>((sid >> 24) & 0xFF);
    out[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    out[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    out[8] = static_cast<uint8_t>(sid & 0xFF);
    if (length > 0 && payload != nullptr) {
        std::memcpy(out.data() + 9, payload, length);
    }
    return out;
}

void send_goaway_and_shutdown_wr(int fd, int stop_fd, uint32_t last_stream_id,
                                 uint32_t error_code, bool send_goaway) noexcept {
    if (fd < 0) return;
    if (send_goaway) {
        const uint32_t sid = last_stream_id & 0x7FFFFFFFu;
        const uint8_t payload[8] = {
            static_cast<uint8_t>((sid >> 24) & 0xFF),
            static_cast<uint8_t>((sid >> 16) & 0xFF),
            static_cast<uint8_t>((sid >> 8) & 0xFF),
            static_cast<uint8_t>(sid & 0xFF),
            static_cast<uint8_t>((error_code >> 24) & 0xFF),
            static_cast<uint8_t>((error_code >> 16) & 0xFF),
            static_cast<uint8_t>((error_code >> 8) & 0xFF),
            static_cast<uint8_t>(error_code & 0xFF),
        };
        const auto goaway = build_h2_frame(7, 0, 0, payload, sizeof(payload));
        (void)write_all(fd, stop_fd, goaway.data(), goaway.size(),
                        SteadyClock::now() + std::chrono::milliseconds(250));
    }
    (void)::shutdown(fd, SHUT_WR);
    // A short drain after GOAWAY lets the peer receive queued output and FIN
    // before unread input can trigger a reset on close.
    uint8_t discard[4096];
    const TimePoint drain_deadline = SteadyClock::now() + std::chrono::milliseconds(20);
    for (int i = 0; i < 64; ++i) {
#ifdef MSG_DONTWAIT
        const ssize_t n = ::recv(fd, discard, sizeof(discard), MSG_DONTWAIT);
        if (n > 0) continue;
        if (n == 0) break;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
#endif
        const int wait_ms = remaining_timeout_ms(drain_deadline);
        if (wait_ms <= 0) break;
        pollfd pfds[2] = {
            {fd, POLLIN, 0},
            {stop_fd, POLLIN, 0},
        };
        const nfds_t nfds = (stop_fd >= 0) ? 2 : 1;
        const int prc = ::poll(pfds, nfds, wait_ms);
        if (prc <= 0) break;
        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) break;
        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) == 0) break;
        const ssize_t rn = ::recv(fd, discard, sizeof(discard),
#ifdef MSG_DONTWAIT
                                  MSG_DONTWAIT
#else
                                  0
#endif
        );
        if (rn <= 0) break;
    }
}

std::optional<H2Frame> read_h2_frame(int fd, int stop_fd, TimePoint header_deadline) {
    uint8_t hdr[9];
    const auto frame_cap =
        std::chrono::duration_cast<std::chrono::milliseconds>(kFrameCompleteTimeout);
    if (!read_exact(fd, stop_fd, hdr, 9, header_deadline, frame_cap)) return std::nullopt;
    uint32_t len = (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | uint32_t(hdr[2]);
    if (len > kMaxFrameSize) return std::nullopt;
    H2Frame f;
    f.type = hdr[3];
    f.flags = hdr[4];
    f.stream_id = ((uint32_t(hdr[5]) << 24) | (uint32_t(hdr[6]) << 16) |
                   (uint32_t(hdr[7]) << 8) | uint32_t(hdr[8])) &
                  0x7FFFFFFFu;
    if (len > 0) {
        const TimePoint body_deadline =
            std::min(header_deadline, SteadyClock::now() + kFrameCompleteTimeout);
        f.payload.resize(len);
        if (!read_exact(fd, stop_fd, f.payload.data(), len, body_deadline)) return std::nullopt;
    }
    return f;
}

static void hpack_encode_pair(lshpack_enc& enc, std::vector<uint8_t>& out, std::string_view name,
                       std::string_view val) {
    std::string scratch;
    scratch.reserve(name.size() + val.size());
    scratch.append(name);
    scratch.append(val);
    lsxpack_header_t xhdr;
    lsxpack_header_set_offset2(&xhdr, scratch.data(), 0, name.size(), name.size(), val.size());
    uint8_t tmp[1024];
    unsigned char* end = lshpack_enc_encode(&enc, tmp, tmp + sizeof(tmp), &xhdr);
    if (end > tmp) {
        out.insert(out.end(), tmp, end);
    }
}

bool send_grpc_headers(int fd, int stop_fd, lshpack_enc& enc, uint32_t stream_id, bool initial,
                       const char* grpc_status, TimePoint deadline) {
    std::vector<uint8_t> block;
    block.reserve(128);
    if (initial) {
        hpack_encode_pair(enc, block, ":status", "200");
        hpack_encode_pair(enc, block, "content-type", "application/grpc");
    }
    if (grpc_status != nullptr) {
        hpack_encode_pair(enc, block, "grpc-status", grpc_status);
    }
    uint8_t flags = (grpc_status != nullptr) ? 0x05 : 0x04;  // END_HEADERS (+ END_STREAM)
    auto frame = build_h2_frame(1, flags, stream_id, block.data(), block.size());
    return write_all(fd, stop_fd, frame.data(), frame.size(), deadline);
}

}  // namespace kerlico::management
