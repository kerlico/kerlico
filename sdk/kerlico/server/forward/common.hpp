#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <unistd.h>

namespace kerlico::forward_detail {

inline constexpr uint32_t kWakeToken = 0xFFFFFFFFu;

inline int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline bool set_nonblock_cloexec(int fd) noexcept {
    const int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return false;
    const int fdfl = ::fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
    return true;
}

// A listener releases its socket to the binding table. A TCP worker
// releases its client only when the tunnel takes ownership.
class PendingSocket {
public:
    explicit PendingSocket(int fd) noexcept : fd_(fd) {}
    PendingSocket(const PendingSocket&) = delete;
    PendingSocket& operator=(const PendingSocket&) = delete;
    ~PendingSocket() { if (fd_ >= 0) ::close(fd_); }
    void release() noexcept { fd_ = -1; }

private:
    int fd_;
};

// A worker owns its admission slot from launch until its final return,
// including early exits during shutdown and exceptions from callbacks.
struct ActiveJob {
    std::atomic<size_t>& count;
    ~ActiveJob() { count.fetch_sub(1, std::memory_order_acq_rel); }
};

}  // namespace kerlico::forward_detail
