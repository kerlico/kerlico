#pragma once

#include <atomic>
#include <sys/socket.h>

namespace kerlico {

// One owner opens before starting workers and resets only after joining them.
// All waiters share the same persistent stop event. Never read from fd().
class StopPipe {
public:
    StopPipe() noexcept = default;
    ~StopPipe() { reset(); }
    StopPipe(const StopPipe&) = delete;
    StopPipe& operator=(const StopPipe&) = delete;

    [[nodiscard]] bool open() noexcept;
    void signal() noexcept;
    void reset() noexcept;
    int fd() const noexcept { return reader_.load(std::memory_order_acquire); }

    // 1 for readable, 0 for timeout, -1 for stop or error. Stop wins ties.
    int wait_readable(int fd, int timeout_ms = -1) const noexcept;

private:
    std::atomic<int> reader_{-1};
    std::atomic<int> writer_{-1};
    std::atomic<bool> signaled_{false};
    mutable std::atomic<bool> gate_{false};
};

// Both helpers borrow the listener. Prepare it once before launching acceptors.
[[nodiscard]] bool prepare_listener(int fd) noexcept;
// Returns an owned blocking socket, or -1 on stop or fatal error.
int accept_client(int listener, const StopPipe& stop, sockaddr* peer = nullptr,
                  socklen_t* len = nullptr) noexcept;

}  // namespace kerlico
