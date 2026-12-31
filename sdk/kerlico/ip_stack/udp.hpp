#pragma once

#include "kerlico/ip_stack/stack_core.hpp"

namespace kerlico::ip_stack {

class UserSpaceStack::UdpFlow : public IpStackRelayReactor::Flow {
public:
    UdpFlow(std::shared_ptr<StackCore> core, FlowTuple tuple);
    using Reactor = IpStackRelayReactor;
    bool adopt(const std::shared_ptr<UdpFlow>& self, int fd, const TrafficCounters& stats,
               int idle, const uint8_t* initial, size_t size);
    void send_datagram(int fd, const uint8_t* data, size_t size);
    bool set_datagram_sink(TunnelStream::DatagramSinkFn sink);
    void enqueue(const uint8_t* data, size_t size);
    int ready(int events, int64_t available, AlignedRawBuf& scratch) override;
    void retire(bool error) override;
    size_t read(uint8_t* buffer, size_t capacity);
    size_t write(const uint8_t* data, size_t length);
    void close_internal(bool abort_flag);
    void close(bool abort_flag, bool unregister_from_table = true);
    bool is_expired(std::chrono::steady_clock::time_point now) const noexcept;
    bool should_prune(std::chrono::steady_clock::time_point now);

private:
    std::shared_ptr<StackCore> core_;
    FlowTuple tuple_;

    std::mutex mutex_;
    std::condition_variable cv_;
    std::condition_variable sink_cv_;
    std::deque<std::vector<uint8_t>> rx_queue_;

    // Sink changes wait for callbacks from the previous epoch. New arrivals
    // queue behind a drain so they cannot overtake buffered datagrams.
    std::shared_ptr<const TunnelStream::DatagramSinkFn> datagram_sink_;
    uint64_t sink_epoch_{0};
    size_t sink_inflight_{0};
    bool sink_draining_{false};
    std::atomic<int64_t> last_active_ns_;
    std::atomic<int64_t> idle_timeout_ns_;
    std::atomic<int> adopted_fd_{-1};

    // retire() invalidates adopted_fd_ and waits for outstanding sends
    // before the reactor can close and recycle the descriptor.
    std::atomic<unsigned> borrowers_{0};
    std::atomic<bool> closed_{false};
    bool aborted_{false};
};

}  // namespace kerlico::ip_stack
