#pragma once

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <optional>
#include <system_error>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif

namespace kerlico::ip_stack {

inline int64_t relay_ns(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
}

struct FastTrafficCounters {
    TrafficCounters handles;
    void add_up(size_t n) const {
        for (const auto& c : handles.uplink) if (c) c->fetch_add(n, std::memory_order_relaxed);
        if (handles.endpoint_uplink) handles.endpoint_uplink->fetch_add(n, std::memory_order_relaxed);
    }
    void add_down(size_t n) const {
        for (const auto& c : handles.downlink) if (c) c->fetch_add(n, std::memory_order_relaxed);
        if (handles.endpoint_downlink) handles.endpoint_downlink->fetch_add(n, std::memory_order_relaxed);
    }
};

class IpStackRelayReactor {
public:
    enum { Read = 1, Write = 2, Done = 4, Failed = 8 };
    struct Flow {
        virtual ~Flow() = default;
        virtual int ready(int events, int64_t available, AlignedRawBuf& scratch) = 0;
        virtual void retire(bool error) = 0;
        bool is_adopted() const { return adopted.load(std::memory_order_acquire); }
        std::atomic<bool> adopted{false};
        FastTrafficCounters counters;
        int64_t timeout_ns{};
        uint64_t token{};
    };

    static std::shared_ptr<IpStackRelayReactor> acquire(const void* owner) {
        static std::mutex mu;
        static std::weak_ptr<IpStackRelayReactor> shards[4];
        static const size_t count = std::clamp(std::thread::hardware_concurrency(), 1u, 4u);
        std::lock_guard lock(mu);
        auto& shard = shards[(reinterpret_cast<uintptr_t>(owner) >> 6) % count];
        auto r = shard.lock();
        if (!r) shard = r = std::shared_ptr<IpStackRelayReactor>(new IpStackRelayReactor);
        return r;
    }

    ~IpStackRelayReactor() {
        post([this] { stopping_ = true; });
        thread_.join();
        close_poll();
    }

    static bool nonblocking(int fd) {
        int flags = ::fcntl(fd, F_GETFL);
        return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
    }

    static bool cloexec(int fd) {
        int flags = ::fcntl(fd, F_GETFD);
        return flags >= 0 && ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
    }

    // The caller holds the flow and table locks through publication.
    void add(const void* owner, uint64_t peer, int fd, const std::shared_ptr<Flow>& flow) {
        const auto id = next_.fetch_add(1, std::memory_order_relaxed);
        flow->token = id;
        post([=, this] {
            entries_.try_emplace(id, Entry{owner, peer, fd, flow});
            service(id, 0, -1);
        });
    }

    void refresh(uint64_t id) {
        post([=, this] { service(id, 0, -1); });
    }

    bool on_shard() const noexcept { return thread_.is_current_thread(); }

    void close_owner_sync(const void* owner, std::optional<uint64_t> peer = {}) {
        auto close = [=, this] {
            SmallVec<uint64_t, 32> closing;
            entries_.for_each([&](uint64_t id, const Entry& entry) {
                if (entry.owner == owner && (!peer || entry.peer == *peer)) closing.push_back(id);
            });
            for (uint64_t id : closing) retire(id, false);
        };
        if (on_shard()) return close();
        std::mutex done_mu;
        std::condition_variable done_cv;
        bool done = false;
        post([&] {
            close();
            std::lock_guard lock(done_mu);
            done = true;
            done_cv.notify_all();
        });
        std::unique_lock lock(done_mu);
        done_cv.wait(lock, [&] { return done; });
    }

private:
    struct Entry {
        const void* owner;
        uint64_t peer;
        int fd;
        std::shared_ptr<Flow> flow;
        int mask{};
    };
    int poll_{-1}, pipe_[2]{-1,-1};
    std::mutex mu_;
    std::vector<std::function<void()>> tasks_;
    std::atomic<uint64_t> next_{1};
    FlatHashMap<uint64_t, Entry> entries_;
    CompactThread thread_;
    AlignedRawBuf scratch_;
    bool stopping_{};

    IpStackRelayReactor() {
#ifdef __linux__
        poll_ = ::epoll_create1(EPOLL_CLOEXEC);
#else
        poll_ = ::kqueue();
#endif
        try {
            if (poll_ < 0 ||
#ifndef __linux__
                !cloexec(poll_) ||
#endif
                ::pipe(pipe_) ||
                !cloexec(pipe_[0]) || !cloexec(pipe_[1]) ||
                !nonblocking(pipe_[0]) || !nonblocking(pipe_[1]) ||
                !interest(pipe_[0], 0, 0, Read)) {
                throw std::system_error(errno, std::generic_category());
            }
            thread_ = CompactThread([this] { run(); }, 1024 * 1024);
        } catch (...) {
            close_poll();
            throw;
        }
    }
    void close_poll() {
        for (int fd : {pipe_[0], pipe_[1], poll_}) if (fd >= 0) ::close(fd);
    }
    void post(std::function<void()> task) {
        std::lock_guard lock(mu_);
        const bool wake = tasks_.empty();
        tasks_.push_back(std::move(task));
        if (wake) {
            while (::write(pipe_[1], "!", 1) < 0 && errno == EINTR) {}
        }
    }
    bool interest(int fd, uint64_t id, int prev, int mask) {
        if (mask == prev) return true;
#ifdef __linux__
        epoll_event ev{};
        ev.data.u64 = id;
        if (mask & Read) ev.events |= EPOLLIN | EPOLLRDHUP;
        if (mask & Write) ev.events |= EPOLLOUT;
        int op = !mask ? EPOLL_CTL_DEL : prev ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
        int rc;
        do rc = ::epoll_ctl(poll_, op, fd, &ev); while (rc < 0 && errno == EINTR);
        return rc == 0;
#else
        struct kevent changes[2];
        int n = 0;
        for (int bit : {Read, Write}) {
            if ((prev ^ mask) & bit) {
                EV_SET(&changes[n], fd, bit == Read ? EVFILT_READ : EVFILT_WRITE,
                       mask & bit ? EV_ADD : EV_DELETE, 0, 0, reinterpret_cast<void*>(id));
                ++n;
            }
        }
        int rc;
        do rc = ::kevent(poll_, changes, n, nullptr, 0, nullptr); while (rc < 0 && errno == EINTR);
        return rc == 0;
#endif
    }
    void retire(uint64_t id, bool error) {
        auto* entry = entries_.find(id);
        if (!entry) return;
        auto e = std::move(*entry);
        entries_.erase(id);
        try {
            e.flow->retire(error);
        } catch (...) {
            // A failed carrier may reject the final reset as well.
        }
        ::close(e.fd);
    }
    void service(uint64_t id, int events, int64_t available) {
        auto it = entries_.find(id);
        if (!it) return;  // A queued event for an earlier incarnation.
        auto flow = it->flow;
        int mask;
        try {
            mask = flow->ready(events, available, scratch_);
        } catch (...) {
            mask = Failed;
        }
        it = entries_.find(id);
        if (!it) return;
        auto& e = *it;
        if ((mask & (Done | Failed)) || !interest(e.fd, id, e.mask, mask)) {
            retire(id, (mask & Failed) != 0 || !(mask & Done));
        } else {
            e.mask = mask;
        }
    }
    void run() {
        std::vector<std::function<void()>> work;
        auto deadline = std::chrono::steady_clock::now();
        while (!stopping_) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                SmallVec<uint64_t, 32> ids;
                entries_.for_each([&](uint64_t id, const Entry&) { ids.push_back(id); });
                for (auto id : ids) service(id, 0, -1);
                deadline = now + std::chrono::seconds(1);
            }
            auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
#ifdef __linux__
            epoll_event events[64];
            int n = ::epoll_wait(poll_, events, 64, entries_.empty() ? -1 : int(ms));
#else
            struct kevent events[64];
            timespec timeout{long(ms / 1000), long(ms % 1000) * 1000000};
            int n = ::kevent(poll_, nullptr, 0, events, 64, entries_.empty() ? nullptr : &timeout);
#endif
            for (int i=0; i<n; ++i) {
                auto& ev = events[i];
#ifdef __linux__
                auto id = ev.data.u64;
                int mask = 0;
                if (ev.events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) mask |= Read;
                if (ev.events & (EPOLLOUT | EPOLLHUP)) mask |= Write;
                if (ev.events & EPOLLERR) mask |= Failed;
                int64_t hint = -1;
#else
                auto id = reinterpret_cast<uintptr_t>(ev.udata);
                int mask = ev.filter == EVFILT_READ ? Read : Write;
                if (ev.flags & EV_ERROR) mask |= Failed;
                int64_t hint = ev.data;
#endif
                if (id) {
                    service(id, mask, hint);
                } else {
                    char buf[128];
                    for (;;) {
                        const ssize_t r = ::read(pipe_[0], buf, sizeof(buf));
                        if (r > 0 || (r < 0 && errno == EINTR)) continue;
                        break;
                    }
                    {
                        std::lock_guard lock(mu_);
                        work.swap(tasks_);
                    }
                    for (auto& task : work) task();
                    work.clear();
                }
            }
        }
    }
};
}  // namespace kerlico::ip_stack
