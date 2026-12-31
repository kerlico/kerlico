#pragma once

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <pthread.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>

namespace kerlico {

// Uniform low-latency, high-throughput, leak-resistant TCP socket tuning applied
// to all inbound-accepted and outbound-connected TCP sockets:
//   - SO_NOSIGPIPE = 1 (macOS/BSD)
//   - TCP_NODELAY = 1
//   - SO_KEEPALIVE = 1 (45s idle / 15s interval / 4 probes = ~105s dead-peer reaping)
//   - TCP_CONGESTION = "bbr" (Linux: enables kernel BBR per socket whenever
//     tcp_bbr is available, even if sysctl defaults to cubic; silently falls
//     back to kernel default if unsupported)
//   - TCP_NOTSENT_LOWAT = 128 KiB (caps kernel unsent queue bufferbloat while
//     keeping high-BDP / splice() pipelines fed)
inline void tune_tcp_socket(int fd) noexcept {
    if (fd < 0) return;
#ifdef SO_NOSIGPIPE
    int nosig = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
    int nodelay = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    int keepalive = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
#if defined(TCP_KEEPIDLE)
    int keepidle = 45;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &keepidle, sizeof(keepidle));
#elif defined(TCP_KEEPALIVE)
    int keepidle = 45;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &keepidle, sizeof(keepidle));
#endif
#if defined(TCP_KEEPINTVL)
    int keepintvl = 15;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &keepintvl, sizeof(keepintvl));
#endif
#if defined(TCP_KEEPCNT)
    int keepcnt = 4;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &keepcnt, sizeof(keepcnt));
#endif

#ifdef TCP_CONGESTION
    static constexpr char kBbr[] = "bbr";
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, kBbr, sizeof(kBbr) - 1);
#endif
#ifdef TCP_NOTSENT_LOWAT
    int lowat = 131072;  // 128 KiB
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
}

inline void set_tcp_socket_timeouts(int fd, int rcv_ms, int snd_ms) noexcept {
    if (fd < 0) return;
    struct timeval rtv{};
    if (rcv_ms > 0) {
        rtv.tv_sec = rcv_ms / 1000;
        rtv.tv_usec = static_cast<decltype(rtv.tv_usec)>((rcv_ms % 1000) * 1000);
    }
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    struct timeval stv{};
    if (snd_ms > 0) {
        stv.tv_sec = snd_ms / 1000;
        stv.tv_usec = static_cast<decltype(stv.tv_usec)>((snd_ms % 1000) * 1000);
    }
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
}

// Default 1 MiB stack for short-lived connection/relay worker threads (instead
// of Linux glibc's 8 MiB RLIMIT_STACK default), cutting virtual memory and
// Committed_AS by 8x under high concurrency while leaving >900 KiB headroom.
inline constexpr size_t kDefaultWorkerStackBytes = 1024 * 1024;

inline size_t clamp_worker_stack_bytes(size_t requested) noexcept {
    size_t min_bytes = 65536;
#ifdef PTHREAD_STACK_MIN
    const long sys_min_raw = static_cast<long>(PTHREAD_STACK_MIN);
    if (sys_min_raw > 0 && static_cast<size_t>(sys_min_raw) > min_bytes) {
        min_bytes = static_cast<size_t>(sys_min_raw);
    }
#endif
    static const size_t page_size = []() noexcept -> size_t {
#ifdef _SC_PAGESIZE
        const long ps = ::sysconf(_SC_PAGESIZE);
        if (ps > 0) return static_cast<size_t>(ps);
#endif
        return 4096;
    }();
    size_t bytes = std::max(requested, min_bytes);
    if (page_size > 1) {
        const size_t rem = bytes % page_size;
        if (rem != 0 && bytes <= static_cast<size_t>(-1) - (page_size - rem)) {
            bytes += (page_size - rem);
        }
    }
    return bytes;
}

template <typename Fn>
inline void spawn_detached_worker(Fn&& fn,
                                  size_t stack_bytes = kDefaultWorkerStackBytes) {
    using Task = std::decay_t<Fn>;
    auto* task = new Task(std::forward<Fn>(fn));
    auto entry = +[](void* raw) -> void* {
        std::unique_ptr<Task> owned(static_cast<Task*>(raw));
        (*owned)();
        return nullptr;
    };

    pthread_attr_t attr;
    if (::pthread_attr_init(&attr) == 0) {
        (void)::pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        int stack_rc = ::pthread_attr_setstacksize(&attr, clamp_worker_stack_bytes(stack_bytes));
        pthread_t tid{};
        int rc = (stack_rc == 0) ? ::pthread_create(&tid, &attr, entry, task) : stack_rc;
        ::pthread_attr_destroy(&attr);
        if (rc == 0) return;
    }

    // Fallback if pthread_create with custom stack ever fails.
    std::unique_ptr<Task> fallback_owned(task);
    std::thread(std::move(*fallback_owned)).detach();
}

class CompactThread {
public:
    CompactThread() noexcept = default;

    template <typename Fn>
    explicit CompactThread(Fn&& fn, size_t stack_bytes = kDefaultWorkerStackBytes) {
        using Task = std::decay_t<Fn>;
        struct TaskState final : State {
            std::optional<Task> task;
            explicit TaskState(Fn&& f) : task(std::in_place, std::forward<Fn>(f)) {}
        };

        auto* ts = new TaskState(std::forward<Fn>(fn));
        state_.store(ts, std::memory_order_release);

        auto run_child = [](TaskState* self) {
            current_thread_state() = self;
            while (self->launch_state.load(std::memory_order_acquire) == 0) {
                ::sched_yield();
            }
            struct ExitGuard {
                TaskState* s;
                ~ExitGuard() {
                    s->task.reset();
                    current_thread_state() = nullptr;
                    s->release();
                }
            } guard{self};
            (*self->task)();
        };

        auto pthread_entry = +[](void* raw) -> void* {
            auto* self = static_cast<TaskState*>(raw);
            current_thread_state() = self;
            while (self->launch_state.load(std::memory_order_acquire) == 0) {
                ::sched_yield();
            }
            struct ExitGuard {
                TaskState* s;
                ~ExitGuard() {
                    s->task.reset();
                    current_thread_state() = nullptr;
                    s->release();
                }
            } guard{self};
            (*self->task)();
            return nullptr;
        };

        pthread_attr_t attr;
        if (::pthread_attr_init(&attr) == 0) {
            int stack_rc =
                ::pthread_attr_setstacksize(&attr, clamp_worker_stack_bytes(stack_bytes));
            int rc = (stack_rc == 0) ? ::pthread_create(&ts->tid, &attr, pthread_entry, ts)
                                     : stack_rc;
            ::pthread_attr_destroy(&attr);
            if (rc == 0) {
                ts->launch_state.store(1, std::memory_order_release);
                return;
            }
        }

        try {
            ts->fallback = std::thread(run_child, ts);
            ts->launch_state.store(2, std::memory_order_release);
        } catch (...) {
            state_.store(nullptr, std::memory_order_relaxed);
            delete ts;
            throw;
        }
    }

    CompactThread(const CompactThread&) = delete;
    CompactThread& operator=(const CompactThread&) = delete;

    CompactThread(CompactThread&& other) noexcept
        : state_(other.state_.exchange(nullptr, std::memory_order_acq_rel)) {}

    CompactThread& operator=(CompactThread&& other) noexcept {
        if (this != &other) {
            if (joinable()) std::terminate();
            State* next = other.state_.exchange(nullptr, std::memory_order_acq_rel);
            state_.store(next, std::memory_order_release);
        }
        return *this;
    }

    ~CompactThread() {
        if (joinable()) std::terminate();
    }

    bool joinable() const noexcept {
        return state_.load(std::memory_order_acquire) != nullptr;
    }

    bool is_current_thread() const noexcept {
        const State* s = state_.load(std::memory_order_acquire);
        return s != nullptr && s == current_thread_state();
    }

    void join() {
        State* s = state_.load(std::memory_order_acquire);
        if (s == nullptr) return;
        const uint8_t mode = s->launch_state.load(std::memory_order_acquire);
        if (mode == 1) {
            (void)::pthread_join(s->tid, nullptr);
        } else if (mode == 2 && s->fallback.joinable()) {
            s->fallback.join();
        }
        state_.store(nullptr, std::memory_order_release);
        s->release();
    }

    void detach() {
        State* s = state_.exchange(nullptr, std::memory_order_acq_rel);
        if (s == nullptr) return;
        const uint8_t mode = s->launch_state.load(std::memory_order_acquire);
        if (mode == 1) {
            (void)::pthread_detach(s->tid);
        } else if (mode == 2 && s->fallback.joinable()) {
            s->fallback.detach();
        }
        s->release();
    }

private:
    struct State {
        // Initial refcount = 2: one owned by the CompactThread handle and one
        // owned by the running child thread until it exits.
        std::atomic<uint32_t> refs{2};
        // 0 = launching, 1 = pthread_t ready, 2 = std::thread fallback ready.
        std::atomic<uint8_t> launch_state{0};
        pthread_t tid{};
        std::thread fallback;

        virtual ~State() = default;

        void release() noexcept {
            if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                delete this;
            }
        }
    };

    static const State*& current_thread_state() noexcept {
        thread_local const State* current = nullptr;
        return current;
    }

    std::atomic<State*> state_{nullptr};
};

}  // namespace kerlico
