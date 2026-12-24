#include "kerlico/core/listener.hpp"

#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

namespace kerlico {

bool StopPipe::open() noexcept {
    if (reader_ >= 0) return true;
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
    reader_ = fds[0];
    writer_ = fds[1];
    return true;
}

void StopPipe::signal() noexcept {
    if (writer_ < 0 || signaled_.exchange(true)) return;
    // Leave one byte queued so even later pollers observe the signal.
    while (::write(writer_, "x", 1) < 0 && errno == EINTR) {}
}

void StopPipe::reset() noexcept {
    if (writer_ >= 0) ::close(writer_);
    if (reader_ >= 0) ::close(reader_);
    reader_ = writer_ = -1;
    signaled_.store(false);
}

int StopPipe::wait_readable(int fd, int timeout_ms) const noexcept {
    if (reader_ < 0 || fd < 0) return -1;
    using namespace std::chrono;
    const auto deadline = timeout_ms > 0 ? steady_clock::now() + milliseconds(timeout_ms)
                                         : steady_clock::time_point{};
    pollfd events[] = {{fd, POLLIN, 0}, {reader_, POLLIN, 0}};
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
        socklen_t size = len ? *len : 0;
#ifdef __linux__
        // Linux does not inherit O_NONBLOCK from the listener.
        int client = ::accept4(listener, peer, len ? &size : nullptr, SOCK_CLOEXEC);
#else
        int client = ::accept(listener, peer, len ? &size : nullptr);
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
            if (len) *len = size;
            return client;
        }
        switch (errno) {
            case EBADF: case ENOTSOCK: case EINVAL: case EFAULT:
                return -1;
            case EINTR: case EAGAIN: case ECONNABORTED:
                break;
            default: {
                // EMFILE, ENFILE and memory pressure leave the listener
                // readable. Back off on unexpected persistent errors too.
                pollfd wake{stop.fd(), POLLIN, 0};
                int result = ::poll(&wake, 1, 100);
                if (result > 0 || (result < 0 && errno != EINTR)) return -1;
                break;
            }
        }
    }
    return -1;
}

}  // namespace kerlico
