#pragma once

// User-space IPv4/IPv6 stack for tunnel inbounds and landings. Inbounds
// dispatch TCP only after the handshake, enforce peer limits and require no
// kernel TUN device. Landings originate TCP and UDP flows on peer zero.

#include "kerlico/core/domain.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kerlico::ip_stack {

struct IpAddr {
    uint8_t family{0};  // 4 or 6
    std::array<uint8_t, 16> bytes{};

    bool is_v4() const { return family == 4; }
    bool is_v6() const { return family == 6; }
    bool valid() const { return family == 4 || family == 6; }

    bool operator==(const IpAddr& o) const {
        return family == o.family && bytes == o.bytes;
    }
    bool operator!=(const IpAddr& o) const { return !(*this == o); }
    bool operator<(const IpAddr& o) const {
        if (family != o.family) return family < o.family;
        return bytes < o.bytes;
    }

    static std::optional<IpAddr> parse(const std::string& text);
    static IpAddr from_v4_host_u32(uint32_t host_order_ip);
    uint32_t to_v4_host_u32() const;
    std::string to_string() const;
};

struct IpCidr {
    IpAddr network{};
    int prefix{0};

    static std::optional<IpCidr> parse(const std::string& text);
    bool contains(const IpAddr& addr) const;
    bool operator==(const IpCidr& o) const {
        return network == o.network && prefix == o.prefix;
    }
};

struct FlowTuple {
    uint64_t peer_id{0};
    IpAddr src_ip{};
    uint16_t src_port{0};
    IpAddr dst_ip{};
    uint16_t dst_port{0};

    bool operator<(const FlowTuple& o) const {
        if (peer_id != o.peer_id) return peer_id < o.peer_id;
        if (src_ip != o.src_ip) return src_ip < o.src_ip;
        if (src_port != o.src_port) return src_port < o.src_port;
        if (dst_ip != o.dst_ip) return dst_ip < o.dst_ip;
        return dst_port < o.dst_port;
    }
    bool operator==(const FlowTuple& o) const {
        return peer_id == o.peer_id && src_ip == o.src_ip &&
               src_port == o.src_port && dst_ip == o.dst_ip &&
               dst_port == o.dst_port;
    }
};

// Inspects the IPv4/IPv6 header of a decrypted packet, trims any trailing
// tunnel padding using the IP header length field, and extracts `(src_ip, dst_ip)`.
// The span borrows the caller's storage. Failure leaves the packet and addresses unchanged.
bool trim_and_extract_ips(std::span<const uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip);
bool trim_and_extract_ips(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip);

inline bool inspect_ip_packet(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip) {
    return trim_and_extract_ips(packet, src_ip, dst_ip);
}

// Builds a raw IPv4 or IPv6 UDP packet (useful in both stack and unit tests).
std::vector<uint8_t> build_udp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id = 1);

// Builds a raw IPv4 or IPv6 TCP packet (useful in both stack and unit tests).
std::vector<uint8_t> build_tcp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         uint32_t seq, uint32_t ack,
                                         uint8_t flags, uint16_t window,
                                         const std::vector<uint8_t>& options,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id = 1);

class IpStackRelayReactor;

class TunnelStream : public InboundStream {
public:
    using DatagramSinkFn = std::function<void(const uint8_t* data, size_t length)>;

    virtual bool is_adopted() const { return false; }
    // Optional zero-thread return-datagram callback for UDP tunnel streams.
    // Returning true delivers subsequent incoming tunnel datagrams (and drains any
    // queued datagrams) straight to `sink` without spawning a blocking reader thread.
    virtual bool set_datagram_sink(DatagramSinkFn sink) {
        (void)sink;
        return false;
    }
    // Non-blocking TCP helpers used by zero-thread in-process bridges (e.g. TransitTcpPep).
    virtual size_t try_read_nonblock(uint8_t* buffer, size_t capacity,
                                     bool& eof_out, bool& err_out) {
        (void)buffer;
        (void)capacity;
        eof_out = false;
        err_out = true;
        return 0;
    }
    virtual size_t try_write_nonblock(const uint8_t* data, size_t length, bool& err_out) {
        (void)data;
        (void)length;
        err_out = true;
        return 0;
    }
    virtual void set_event_callback(std::function<void()> cb) { (void)cb; }
    virtual void set_idle_timeout_sec(uint32_t sec) { (void)sec; }
    // Signals graceful downlink completion (sends TCP FIN|ACK on TCP flows).
    virtual void finish_downlink() = 0;
    void close_write() override { finish_downlink(); }
    // Immediately aborts the stream (used on peer removal, idle timeout, or node shutdown).
    void abort() override = 0;
};

// Completed workers can be reaped during service. Shutdown closes admission
// before joining the remaining workers without holding the worker list lock.
class WorkerReaper {
public:
    WorkerReaper() = default;
    ~WorkerReaper() { join_all(); }
    WorkerReaper(const WorkerReaper&) = delete;
    WorkerReaper& operator=(const WorkerReaper&) = delete;

    // Prevents new workers from spawning.
    void begin_shutdown();

    // Reaps finished workers and spawns `fn` if not shut down. Returns false if shut down.
    bool spawn(std::function<void()> fn);

    // Joins any workers that have already marked themselves finished.
    void reap_finished();

    // Shuts down and joins every tracked worker thread.
    void join_all();

private:
    struct Entry {
        std::thread thread;
        std::atomic<bool> done{false};
    };

    std::mutex mutex_;
    bool shutdown_{false};
    std::vector<std::shared_ptr<Entry>> workers_;
};

class UserSpaceStack {
public:
    static constexpr size_t kMaxTotalTcpConns = 2048;
    static constexpr size_t kMaxPerPeerTcpConns = 512;
    static constexpr size_t kMaxTotalUdpFlows = 2048;
    static constexpr size_t kMaxPerPeerUdpFlows = 512;

    using SendPacketFn = std::function<void(uint64_t peer_id, std::vector<uint8_t> ip_packet)>;
    using NewFlowFn = std::function<void(uint64_t peer_id,
                                         Destination destination,
                                         std::shared_ptr<TunnelStream> stream)>;

    UserSpaceStack(uint16_t mtu, SendPacketFn send_fn, NewFlowFn new_flow_fn = nullptr);
    ~UserSpaceStack();

    void set_mtu(uint16_t mtu);
    uint16_t mtu() const;
    void set_congestion_control(bool enabled);
    bool congestion_control() const;

    // Borrows the decrypted packet for this call. Packet and new-flow
    // callbacks may run synchronously and may close the stack.
    void receive_ip_packet(uint64_t peer_id, const uint8_t* data, size_t len);

    // Consume packets for live flows and late resets for recently retired
    // client tuples. Leave other packets for the host. A malformed segment
    // matching a live flow is dropped without a second lookup.
    bool consume_if_tracked(uint64_t peer_id, const uint8_t* data, size_t len);

    // Periodic timer tick (~25-50ms): handles TCP SYN/DATA/FIN retransmissions,
    // zero-window persist probes, and prunes closed/expired TCP and UDP sessions.
    void tick();
    void tick_at(std::chrono::steady_clock::time_point now);

    // Immediately aborts and removes all TCP/UDP flows belonging to `peer_id`.
    void remove_peer(uint64_t peer_id);

    // Aborts all flows across all peers (for clean shutdown).
    void close_all();

    size_t active_tcp_count() const;
    size_t active_udp_count() const;

    // Landing flows use peer zero and a locally assigned ephemeral port.
    std::shared_ptr<TunnelStream> dial_tcp(const IpAddr& local_ip,
                                           const IpAddr& target_ip,
                                           uint16_t target_port,
                                           int connect_timeout_ms = 5000);

    // Non-blocking active TCP open preserving an exact `(local_ip, local_port)` 4-tuple.
    // `on_connect(true)` fires once the peer SYN|ACK completes the handshake;
    // `on_connect(false)` fires on RST, SYN timeout, or abort.
    std::shared_ptr<TunnelStream> open_tcp_client_exact(
        const IpAddr& local_ip,
        uint16_t local_port,
        const IpAddr& target_ip,
        uint16_t target_port,
        std::function<void(bool connected)> on_connect,
        uint32_t idle_timeout_sec = 300);

    std::shared_ptr<TunnelStream> open_udp(const IpAddr& local_ip,
                                           const IpAddr& target_ip,
                                           uint16_t target_port);

private:
    struct StackCore;
    class TcpConn;
    class TcpFlowStream;
    class UdpFlow;
    class UdpFlowStream;

    std::shared_ptr<StackCore> core_;
};

}  // namespace kerlico::ip_stack
