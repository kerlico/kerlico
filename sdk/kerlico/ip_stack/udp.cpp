#include "kerlico/ip_stack/udp.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

namespace kerlico::ip_stack {

namespace {

constexpr int kUdpIdleSeconds = 300;

}  // namespace

UserSpaceStack::UdpFlow::UdpFlow(std::shared_ptr<StackCore> core, FlowTuple tuple)
    : core_(std::move(core)),
      tuple_(tuple),
      last_active_ns_(relay_ns()),
      idle_timeout_ns_(int64_t(kUdpIdleSeconds) * 1000000000LL) {
    timeout_ns = int64_t(kUdpIdleSeconds) * 1000000000LL;
}

bool UserSpaceStack::UdpFlow::adopt(
    const std::shared_ptr<UdpFlow>& self, int fd, const TrafficCounters& stats, int idle,
    const uint8_t* initial, size_t size) {
    std::lock_guard table_lock(core_->mutex);
    auto it = core_->udp_flows.find(tuple_);
    if (core_->is_closed() || it == core_->udp_flows.end() || it->second != self) {
        return false;
    }
    std::lock_guard lock(mutex_);
    if (closed_.load(std::memory_order_relaxed) || is_adopted() ||
        !core_->ensure_reactor_locked() || !Reactor::nonblocking(fd)) {
        return false;
    }
    counters.handles = stats;
    const int64_t eff_idle_ns =
        int64_t(idle > 0 ? idle : kUdpIdleSeconds) * 1000000000LL;
    timeout_ns = eff_idle_ns;
    idle_timeout_ns_.store(eff_idle_ns, std::memory_order_relaxed);
    if (size) send_datagram(fd, initial, size);
    for (auto& pkt : rx_queue_) send_datagram(fd, pkt.data(), pkt.size());
    rx_queue_.clear();
    adopted_fd_.store(fd);
    // An enqueue may already have released the table lock. Publish the
    // descriptor and counters before it can take the direct-send path.
    adopted.store(true, std::memory_order_release);
    core_->reactor->add(core_.get(), tuple_.peer_id, fd, self);
    return true;
}

void UserSpaceStack::UdpFlow::send_datagram(int fd, const uint8_t* data, size_t size) {
    ssize_t n;
    do n = ::send(fd, data, size, MSG_DONTWAIT | MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
    if (n > 0) counters.add_up(n);
}

bool UserSpaceStack::UdpFlow::set_datagram_sink(TunnelStream::DatagramSinkFn sink) {
    std::unique_lock<std::mutex> lock(mutex_);
    const uint32_t self_depth = ReentrantDepthTracker<UdpSinkCallbackTag>::current(this);
    if (!sink) {
        ++sink_epoch_;
        datagram_sink_.reset();
        sink_cv_.wait(lock, [&] { return sink_inflight_ <= self_depth; });
        return !closed_.load(std::memory_order_relaxed) && !is_adopted() &&
               !core_->is_closed();
    }
    if (closed_.load(std::memory_order_relaxed) || is_adopted() || core_->is_closed()) {
        return false;
    }
    sink_cv_.wait(lock, [&] { return sink_inflight_ <= self_depth; });
    if (closed_.load(std::memory_order_relaxed) || is_adopted() || core_->is_closed()) {
        return false;
    }
    const uint64_t my_epoch = ++sink_epoch_;
    datagram_sink_ = std::make_shared<const TunnelStream::DatagramSinkFn>(std::move(sink));
    sink_draining_ = true;
    ++sink_inflight_;

    struct DrainGuard {
        UdpFlow* self;
        std::unique_lock<std::mutex>& lk;
        ~DrainGuard() {
            if (!lk.owns_lock()) lk.lock();
            self->sink_draining_ = false;
            --self->sink_inflight_;
            self->sink_cv_.notify_all();
        }
    } drain_guard{this, lock};

    while (!closed_.load(std::memory_order_relaxed) && datagram_sink_ &&
           sink_epoch_ == my_epoch && !rx_queue_.empty()) {
        std::deque<std::vector<uint8_t>> batch;
        batch.swap(rx_queue_);
        auto fn = datagram_sink_;
        lock.unlock();
        ReentrantDepthTracker<UdpSinkCallbackTag>::enter(this);
        struct CallDepthGuard {
            UdpFlow* self;
            ~CallDepthGuard() {
                ReentrantDepthTracker<UdpSinkCallbackTag>::leave(self);
            }
        } depth_guard{this};
        for (const auto& pkt : batch) {
            (*fn)(pkt.data(), pkt.size());
        }
        lock.lock();
    }
    return true;
}

void UserSpaceStack::UdpFlow::enqueue(const uint8_t* data, size_t size) {
    if (closed_.load(std::memory_order_acquire) || core_->is_closed()) return;
    last_active_ns_.store(relay_ns(), std::memory_order_relaxed);
    if (!is_adopted()) {
        std::shared_ptr<const TunnelStream::DatagramSinkFn> sink_ref;
        {
            std::lock_guard lock(mutex_);
            if (closed_.load(std::memory_order_relaxed) || core_->is_closed()) return;
            if (!is_adopted()) {
                if (datagram_sink_ && !sink_draining_) {
                    sink_ref = datagram_sink_;
                    ++sink_inflight_;
                } else {
                    if (rx_queue_.size() < 512) rx_queue_.emplace_back(data, data + size);
                    if (!sink_draining_) cv_.notify_all();
                    return;
                }
            }
        }
        if (sink_ref) {
            ReentrantDepthTracker<UdpSinkCallbackTag>::enter(this);
            struct InflightGuard {
                UdpFlow* self;
                ~InflightGuard() {
                    ReentrantDepthTracker<UdpSinkCallbackTag>::leave(self);
                    std::lock_guard<std::mutex> lk(self->mutex_);
                    --self->sink_inflight_;
                    self->sink_cv_.notify_all();
                }
            } guard{this};
            (*sink_ref)(data, size);
            return;
        }
    }
    // A close invalidates the fd before checking the number of borrowers.
    // These operations are sequentially consistent across both atomics.
    borrowers_.fetch_add(1);
    int fd = adopted_fd_.load();
    if (fd >= 0) send_datagram(fd, data, size);
    borrowers_.fetch_sub(1);
}

int UserSpaceStack::UdpFlow::ready(int events, int64_t available, AlignedRawBuf& scratch) {
    if (closed_.load(std::memory_order_acquire) || core_->is_closed()) return Reactor::Done;
    if (relay_ns() - last_active_ns_.load(std::memory_order_relaxed) > timeout_ns) {
        return Reactor::Failed;
    }
    if (events & Reactor::Read) {
        scratch.ensure_capacity(65536);
        for (int i = 0; i < 32 && !closed_.load(std::memory_order_relaxed); ++i) {
            ssize_t n = ::recv(adopted_fd_.load(), scratch.data(), 65536, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                return Reactor::Failed;
            }
            if (n > 0) {
                write(scratch.data(), size_t(n));
                counters.add_down(n);
            }
            if (available >= 0 && (available -= n) <= 0) break;
        }
    }
    if (events & Reactor::Failed) return Reactor::Failed;
    return Reactor::Read;
}

void UserSpaceStack::UdpFlow::retire(bool error) {
    adopted_fd_.store(-1);
    while (borrowers_.load() != 0) std::this_thread::yield();
    close(error, /*unregister_from_table=*/true);
}

size_t UserSpaceStack::UdpFlow::read(uint8_t* buffer, size_t capacity) {
    std::unique_lock<std::mutex> lock(mutex_);
    const int64_t wait_ns = idle_timeout_ns_.load(std::memory_order_relaxed);
    bool ready = cv_.wait_for(lock, std::chrono::nanoseconds(wait_ns), [&] {
        return !rx_queue_.empty() || closed_.load(std::memory_order_relaxed) ||
               core_->is_closed();
    });
    if (!rx_queue_.empty()) {
        auto& front = rx_queue_.front();
        size_t n = std::min(capacity, front.size());
        if (n > 0 && buffer != nullptr) {
            std::memcpy(buffer, front.data(), n);
        }
        rx_queue_.pop_front();
        if (rx_queue_.empty() && closed_.load(std::memory_order_relaxed)) {
            std::deque<std::vector<uint8_t>>().swap(rx_queue_);
        }
        last_active_ns_.store(relay_ns(), std::memory_order_relaxed);
        return n;
    }
    if (!ready) {
        closed_.store(true, std::memory_order_release);
        return 0;
    }
    if (aborted_ || core_->is_closed()) {
        throw OpenError(OpenError::Kind::Transport);
    }
    return 0;
}

size_t UserSpaceStack::UdpFlow::write(const uint8_t* data, size_t length) {
    if (closed_.load(std::memory_order_acquire) || core_->is_closed()) {
        throw OpenError(OpenError::Kind::Transport);
    }
    last_active_ns_.store(relay_ns(), std::memory_order_relaxed);
    const size_t ip_overhead = (tuple_.dst_ip.is_v4() ? 20 : 40) + 8;
    const uint16_t cur_mtu = core_->current_mtu();
    const size_t max_payload = cur_mtu > ip_overhead ? (cur_mtu - ip_overhead) : 1200;
    if (length > max_payload) {
        // Oversized UDP datagram beyond tunnel MTU: drop silently.
        return length;
    }
    const uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
    auto pkt = build_udp_ip_packet(tuple_.dst_ip, tuple_.dst_port,
                                   tuple_.src_ip, tuple_.src_port,
                                   data, length, ip_id);
    core_->send_packet(tuple_.peer_id, std::move(pkt));
    return length;
}

void UserSpaceStack::UdpFlow::close_internal(bool abort_flag) {
    bool wake_reactor = false;
    uint64_t reactor_token = 0;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        closed_.store(true, std::memory_order_release);
        ++sink_epoch_;
        datagram_sink_.reset();
        if (abort_flag) {
            aborted_ = true;
            std::deque<std::vector<uint8_t>>().swap(rx_queue_);
        } else if (rx_queue_.empty()) {
            std::deque<std::vector<uint8_t>>().swap(rx_queue_);
        }
        cv_.notify_all();
        const uint32_t self_depth = ReentrantDepthTracker<UdpSinkCallbackTag>::current(this);
        sink_cv_.wait(lock, [&] { return sink_inflight_ <= self_depth; });
        if (is_adopted() && adopted_fd_.load(std::memory_order_relaxed) >= 0 &&
            !core_->is_closed()) {
            wake_reactor = true;
            reactor_token = token;
        }
    }
    if (wake_reactor) {
        std::shared_ptr<IpStackRelayReactor> reactor;
        {
            std::lock_guard<std::mutex> table_lock(core_->mutex);
            reactor = core_->reactor;
        }
        if (reactor) reactor->refresh(reactor_token);
    }
}

void UserSpaceStack::UdpFlow::close(bool abort_flag, bool unregister_from_table) {
    close_internal(abort_flag);
    if (unregister_from_table) {
        core_->erase_udp_if_same(tuple_, this);
    }
}

bool UserSpaceStack::UdpFlow::is_expired(std::chrono::steady_clock::time_point now) const noexcept {
    if (closed_.load(std::memory_order_acquire)) return true;
    return relay_ns(now) - last_active_ns_.load(std::memory_order_relaxed) >
           idle_timeout_ns_.load(std::memory_order_relaxed);
}

bool UserSpaceStack::UdpFlow::should_prune(std::chrono::steady_clock::time_point now) {
    if (closed_.load(std::memory_order_acquire)) return true;
    if (!is_expired(now)) return false;
    close_internal(true);
    return true;
}

}  // namespace kerlico::ip_stack
