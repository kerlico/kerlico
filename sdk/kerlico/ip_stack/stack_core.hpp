#pragma once

#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/ip_stack/relay.hpp"

namespace kerlico::ip_stack {

inline constexpr int kTimeWaitMs = 2000;

// A callback can reenter the stack. Count nested calls per owner and
// per callback type so shutdown can exclude the current thread's own calls.
template <typename Tag>
struct ReentrantDepthTracker {
    struct Slot {
        const void* key;
        uint32_t depth;
    };
    static SmallVec<Slot, 4>& slots() {
        thread_local SmallVec<Slot, 4> tls;
        return tls;
    }
    static uint32_t current(const void* key) {
        for (const auto& s : slots()) {
            if (s.key == key) return s.depth;
        }
        return 0;
    }
    static void enter(const void* key) {
        for (auto& s : slots()) {
            if (s.key == key) {
                ++s.depth;
                return;
            }
        }
        slots().push_back(Slot{key, 1});
    }
    static void leave(const void* key) {
        auto& v = slots();
        for (size_t i = 0; i < v.size(); ++i) {
            if (v[i].key == key) {
                if (--v[i].depth == 0) {
                    v[i] = v.back();
                    v.pop_back();
                }
                return;
            }
        }
    }
};

struct StackCallbackTag {};
struct UdpSinkCallbackTag {};

struct ParsedIpPacket;
struct ParsedTcpSegment;

struct UserSpaceStack::StackCore {
    StackCore(uint16_t initial_mtu, SendPacketFn send_cb, NewFlowFn new_flow_cb)
        : mtu(initial_mtu),
          has_new_flow_handler(static_cast<bool>(new_flow_cb)),
          send_fn(send_cb ? std::make_shared<const SendPacketFn>(std::move(send_cb)) : nullptr),
          new_flow_fn(new_flow_cb ? std::make_shared<const NewFlowFn>(std::move(new_flow_cb))
                                  : nullptr) {}

    bool is_closed() const noexcept {
        return closed.load(std::memory_order_acquire);
    }

    bool accepts_passive_flows() const noexcept {
        return has_new_flow_handler && !is_closed();
    }

    uint16_t current_mtu() const noexcept {
        return mtu.load(std::memory_order_relaxed);
    }

    bool ensure_reactor_locked();

    struct CallbackGuard;
    void send_packet(uint64_t peer_id, std::vector<uint8_t> pkt);
    void dispatch_new_flow(uint64_t peer_id, Destination dest,
                           std::shared_ptr<TunnelStream> stream);
    void detach_sinks_and_wait();

    // The caller pins the stack across delivery. A send or handoff callback
    // may close the owning UserSpaceStack before packet processing returns.
    void answer_echo(uint64_t peer_id, const ParsedIpPacket& ip);
    static void receive_udp(const std::shared_ptr<StackCore>& core, uint64_t peer_id,
                            const ParsedIpPacket& ip);
    static void receive_tcp(const std::shared_ptr<StackCore>& core, uint64_t peer_id,
                            const ParsedIpPacket& ip);
    void deliver_tcp(const std::shared_ptr<TcpConn>& conn, const FlowTuple& tuple,
                     const ParsedTcpSegment& seg);

    void prune_recent_client_tcp_locked(std::chrono::steady_clock::time_point now);
    void record_recent_client_tcp_locked(const FlowTuple& tuple);
    bool is_recent_client_tcp_locked(const FlowTuple& tuple) const;
    void erase_tcp_locked(std::map<FlowTuple, std::shared_ptr<TcpConn>>::iterator it);
    void erase_udp_locked(std::map<FlowTuple, std::shared_ptr<UdpFlow>>::iterator it);
    void erase_tcp_if_same(const FlowTuple& tuple, const TcpConn* expected);
    void erase_udp_if_same(const FlowTuple& tuple, const UdpFlow* expected);
    uint16_t allocate_ephemeral_port_locked(const IpAddr& local_ip,
                                            const IpAddr& target_ip,
                                            uint16_t target_port,
                                            bool is_tcp);
    void reclaim_tcp_slot_locked(std::optional<uint64_t> peer_id = std::nullopt);
    void reclaim_udp_slot_locked(SmallVec<std::shared_ptr<UdpFlow>, 8>& evicted);

    std::atomic<uint16_t> mtu{1420};
    std::atomic<uint16_t> next_ip_id{1};
    std::atomic<bool> congestion_control{false};
    std::atomic<bool> closed{false};
    const bool has_new_flow_handler{false};

    // Snapshot callbacks under sink_mu and invoke them unlocked. Shutdown
    // waits for other callers only, since a callback may close its own stack.
    std::mutex sink_mu;
    std::condition_variable sink_cv;
    std::shared_ptr<const SendPacketFn> send_fn;
    std::shared_ptr<const NewFlowFn> new_flow_fn;
    size_t inflight_callbacks{0};
    bool sinks_detached{false};

    // Protects flow tables, per-peer counts and reactor publication. Adoption
    // takes this lock before the flow lock. Removal checks identity so a
    // retiring flow cannot erase a replacement that reused its tuple.
    mutable std::mutex mutex;
    std::shared_ptr<IpStackRelayReactor> reactor;
    uint16_t next_ephemeral{32768};
    std::map<FlowTuple, std::shared_ptr<TcpConn>> tcp_conns;
    std::map<FlowTuple, std::shared_ptr<UdpFlow>> udp_flows;
    std::unordered_map<uint64_t, size_t> tcp_count_by_peer;
    std::unordered_map<uint64_t, size_t> udp_count_by_peer;
    std::deque<std::pair<FlowTuple, std::chrono::steady_clock::time_point>> recent_tcp_tuples;
};

}  // namespace kerlico::ip_stack
