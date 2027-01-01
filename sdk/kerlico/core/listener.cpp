#include "kerlico/core/listener.hpp"

#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <unistd.h>

namespace kerlico {

namespace {

struct StopPipeLock {
    std::atomic<bool>& gate;

    explicit StopPipeLock(std::atomic<bool>& g) noexcept : gate(g) {
        while (gate.exchange(true, std::memory_order_acquire)) {
            while (gate.load(std::memory_order_relaxed)) {
                ::sched_yield();
            }
        }
    }

    ~StopPipeLock() {
        gate.store(false, std::memory_order_release);
    }
};

}  // namespace

bool StopPipe::open() noexcept {
    StopPipeLock lk(gate_);
    if (reader_.load(std::memory_order_relaxed) >= 0) return true;
    int fds[2];
#ifdef __linux__
    if (::pipe2(fds, O_CLOEXEC | O_NONBLOCK) < 0) return false;
#else
    if (::pipe(fds) < 0) return false;
    if (::fcntl(fds[0], F_SETFD, FD_CLOEXEC) < 0 ||
        ::fcntl(fds[1], F_SETFD, FD_CLOEXEC) < 0 ||
        ::fcntl(fds[1], F_SETFL, O_NONBLOCK) < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return false;
    }
#endif
    signaled_.store(false, std::memory_order_relaxed);
    writer_.store(fds[1], std::memory_order_release);
    reader_.store(fds[0], std::memory_order_release);
    return true;
}

void StopPipe::signal() noexcept {
    StopPipeLock lk(gate_);
    int w = writer_.load(std::memory_order_relaxed);
    if (w < 0 || signaled_.exchange(true, std::memory_order_acq_rel)) return;
    // Leave one byte queued so even later pollers observe the signal.
    while (::write(w, "x", 1) < 0 && errno == EINTR) {}
}

void StopPipe::reset() noexcept {
    StopPipeLock lk(gate_);
    int w = writer_.exchange(-1, std::memory_order_acq_rel);
    int r = reader_.exchange(-1, std::memory_order_acq_rel);
    signaled_.store(false, std::memory_order_release);
    if (w >= 0) ::close(w);
    if (r >= 0) ::close(r);
}

int StopPipe::wait_readable(int fd, int timeout_ms) const noexcept {
    int rfd = reader_.load(std::memory_order_acquire);
    if (rfd < 0 || fd < 0) return -1;
    using namespace std::chrono;
    const auto deadline = timeout_ms > 0 ? steady_clock::now() + milliseconds(timeout_ms)
                                         : steady_clock::time_point{};
    pollfd events[] = {{fd, POLLIN, 0}, {rfd, POLLIN, 0}};
    for (;;) {
        int n = ::poll(events, 2, timeout_ms);
        if (n == 0) return 0;
        if (n > 0) {
            if (events[1].revents) return -1;
            if (events[0].revents & POLLIN) return 1;
            // An asynchronous UDP error can surface as POLLERR alone.
            // Clear it before polling again. Never retry a stuck event.
            if (events[0].revents != POLLERR) return -1;
            int error = 0;
            socklen_t size = sizeof(error);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0 || !error) return -1;
        } else if (errno != EINTR) {
            return -1;
        }
        if (timeout_ms > 0) {
            auto left = ceil<milliseconds>(deadline - steady_clock::now()).count();
            if (left <= 0) return 0;
            timeout_ms = static_cast<int>(left);
        }
    }
}

bool prepare_listener(int fd) noexcept {
    int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

int accept_client(int listener, const StopPipe& stop, sockaddr* peer, socklen_t* len) noexcept {
    while (stop.wait_readable(listener) == 1) {
        const bool want_peer = (peer != nullptr && len != nullptr);
        socklen_t size = want_peer ? *len : 0;
#ifdef __linux__
        // Linux does not inherit O_NONBLOCK from the listener.
        int client = ::accept4(listener, want_peer ? peer : nullptr,
                               want_peer ? &size : nullptr, SOCK_CLOEXEC);
#else
        int client = ::accept(listener, want_peer ? peer : nullptr,
                              want_peer ? &size : nullptr);
#endif
        if (client >= 0) {
#ifndef __linux__
            // BSD inherits O_NONBLOCK. Keep the blocking worker contract.
            int flags = ::fcntl(client, F_GETFL);
            if (flags < 0 || ::fcntl(client, F_SETFL, flags & ~O_NONBLOCK) < 0 ||
                ::fcntl(client, F_SETFD, FD_CLOEXEC) < 0) {
                ::close(client);
                continue;
            }
#endif
            if (want_peer) *len = size;
            return client;
        }
        switch (errno) {
            case EBADF:
            case ENOTSOCK:
            case EINVAL:
            case EFAULT:
                return -1;
            case EMFILE:
            case ENFILE:
            case ENOBUFS:
            case ENOMEM:
#ifdef ENOSR
            case ENOSR:
#endif
            {
                // Descriptor or kernel buffer exhaustion leaves the listener
                // readable; back off briefly while still watching the stop pipe.
                int wake_fd = stop.fd();
                if (wake_fd < 0) return -1;
                pollfd wake{wake_fd, POLLIN, 0};
                int result = ::poll(&wake, 1, 100);
                if (result > 0 || (result < 0 && errno != EINTR)) return -1;
                break;
            }
            case EINTR:
            case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
            case EWOULDBLOCK:
#endif
            case ECONNABORTED:
            case ECONNRESET:
            case ETIMEDOUT:
            case EPERM:
#ifdef EPROTO
            case EPROTO:
#endif
#ifdef ENOPROTOOPT
            case ENOPROTOOPT:
#endif
#ifdef EHOSTDOWN
            case EHOSTDOWN:
#endif
#ifdef ENONET
            case ENONET:
#endif
#ifdef EHOSTUNREACH
            case EHOSTUNREACH:
#endif
#ifdef ENETUNREACH
            case ENETUNREACH:
#endif
#ifdef ENETDOWN
            case ENETDOWN:
#endif
#ifdef EOPNOTSUPP
            case EOPNOTSUPP:
#endif
            default:
                break;
        }
    }
    return -1;
}

}  // namespace kerlico
