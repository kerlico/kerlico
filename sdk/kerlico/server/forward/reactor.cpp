#include "kerlico/server/port_forward.hpp"
#include "kerlico/server/forward/common.hpp"

#include <algorithm>
#include <cerrno>
#include <unistd.h>

#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif

namespace kerlico {

using forward_detail::steady_now_ns;

bool PortForwardManager::register_poll_read(int fd, uint32_t token) {
#ifdef __linux__
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u32 = token;
    int rc = 0;
    do {
        rc = ::epoll_ctl(poll_fd_, EPOLL_CTL_ADD, fd, &ev);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#else
    struct kevent kev{};
    EV_SET(&kev, fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0,
           reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
    int rc = 0;
    do {
        rc = ::kevent(poll_fd_, &kev, 1, nullptr, 0, nullptr);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#endif
}

bool PortForwardManager::set_poll_read_enabled(int fd, uint32_t token, bool enabled) noexcept {
    if (poll_fd_ < 0 || fd < 0) return false;
#ifdef __linux__
    epoll_event ev{};
    ev.events = enabled ? EPOLLIN : 0u;
    ev.data.u32 = token;
    int rc = 0;
    do {
        rc = ::epoll_ctl(poll_fd_, EPOLL_CTL_MOD, fd, &ev);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#else
    struct kevent kev{};
    EV_SET(&kev, fd, EVFILT_READ, enabled ? EV_ENABLE : EV_DISABLE, 0, 0,
           reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
    int rc = 0;
    do {
        rc = ::kevent(poll_fd_, &kev, 1, nullptr, 0, nullptr);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#endif
}

void PortForwardManager::pause_tcp_accepts(int64_t resume_ns) noexcept {
    const int64_t now_ns = steady_now_ns();
    sweep_expired_udp_sessions(now_ns);
    reap_finished_workers();
    accept_resume_ns_ = std::max(accept_resume_ns_, resume_ns);
    if (tcp_accept_paused_) return;
    tcp_accept_paused_ = true;
    for (size_t i = 0; i < bindings_.size(); ++i) {
        if (bindings_[i].is_tcp && bindings_[i].fd >= 0) {
            (void)set_poll_read_enabled(bindings_[i].fd, static_cast<uint32_t>(i), false);
        }
    }
}

void PortForwardManager::resume_tcp_accepts() noexcept {
    if (!tcp_accept_paused_) return;
    tcp_accept_paused_ = false;
    accept_resume_ns_ = 0;
    for (size_t i = 0; i < bindings_.size(); ++i) {
        if (bindings_[i].is_tcp && bindings_[i].fd >= 0) {
            (void)set_poll_read_enabled(bindings_[i].fd, static_cast<uint32_t>(i), true);
        }
    }
}

void PortForwardManager::wake_loop() noexcept {
    if (wake_pipe_[1] >= 0) {
        const char ch = '!';
        while (::write(wake_pipe_[1], &ch, 1) < 0 && errno == EINTR) {}
    }
}

void PortForwardManager::event_loop() {
    std::vector<uint8_t> udp_scratch(65536);
    int64_t next_housekeeping_ns = steady_now_ns() + 5'000'000'000LL;

    while (!stopping_.load(std::memory_order_acquire)) {
        int wait_ms = 1000;
        if (tcp_accept_paused_) {
            const int64_t now_ns = steady_now_ns();
            if (now_ns >= accept_resume_ns_) {
                resume_tcp_accepts();
            } else {
                const int64_t rem_ms = (accept_resume_ns_ - now_ns + 999'999LL) / 1'000'000LL;
                wait_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, 1000));
            }
        }

#ifdef __linux__
        epoll_event events[128];
        const int n = ::epoll_wait(poll_fd_, events, 128, wait_ms);
#else
        struct kevent events[128];
        timespec ts{wait_ms / 1000, static_cast<long>((wait_ms % 1000) * 1'000'000L)};
        const int n = ::kevent(poll_fd_, nullptr, 0, events, 128, &ts);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; ++i) {
#ifdef __linux__
            const uint32_t token = events[i].data.u32;
#else
            const uint32_t token = static_cast<uint32_t>(
                reinterpret_cast<uintptr_t>(events[i].udata));
#endif
            if (token == forward_detail::kWakeToken) {
                char drain[64];
                while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {}
                drain_ready_udp_packets();
                continue;
            }
            if (token >= bindings_.size()) continue;
            if (bindings_[token].is_tcp) {
                handle_tcp_accept(token);
            } else {
                handle_udp_readable(token, udp_scratch.data(), udp_scratch.size());
            }
        }

        drain_ready_udp_packets();

        const int64_t now_ns = steady_now_ns();
        if (tcp_accept_paused_ && now_ns >= accept_resume_ns_) {
            resume_tcp_accepts();
        }
        if (now_ns >= next_housekeeping_ns) {
            sweep_expired_udp_sessions(now_ns);
            reap_finished_workers();
            next_housekeeping_ns = now_ns + 5'000'000'000LL;
        }
    }
}

}  // namespace kerlico
