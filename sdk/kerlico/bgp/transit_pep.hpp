#pragma once

/// Optional transparent transit Split-TCP Performance Enhancing Proxy (PEP).
/// Splits peer-to-peer transit TCP flows at an intermediate BGP router into two
/// independent high-window (`16 MiB` WS=8, RFC 2018 SACK) TCP control loops
/// while preserving exact original source/destination IP:port 4-tuples and
/// truthful upstream connection refusal semantics (deferred SYN-ACK).

#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace kerlico::bgp {

struct TransitTcpPepStats {
    uint64_t active_sessions{0};
    uint64_t sessions_created{0};
    uint64_t sessions_established{0};
    uint64_t sessions_failed{0};
    uint64_t packets_intercepted{0};
    uint64_t bytes_proxied{0};
};

class TransitTcpPep {
public:
    using EmitPacketFn = std::function<void(std::span<const uint8_t> ip_packet)>;

    TransitTcpPep(TransitTcpPepConfig config, uint16_t initial_mtu, EmitPacketFn emit_fn);
    ~TransitTcpPep();

    TransitTcpPep(const TransitTcpPep&) = delete;
    TransitTcpPep& operator=(const TransitTcpPep&) = delete;

    void start();
    void stop();

    /// Hot-updates PEP policy for subsequent new TCP flows. Existing active
    /// sessions continue cleanly unless `next.enabled` is turned off.
    void update_config(TransitTcpPepConfig next);

    bool enabled() const noexcept {
        return enabled_.load(std::memory_order_acquire);
    }

    bool only_on_transport_mismatch() const noexcept {
        return only_on_transport_mismatch_.load(std::memory_order_acquire);
    }

    uint32_t min_combined_rtt_ms() const noexcept {
        return min_combined_rtt_ms_.load(std::memory_order_acquire);
    }

    uint64_t active_session_count() const noexcept {
        return active_sessions_.load(std::memory_order_acquire);
    }

    /// Inspects a validated peer-to-peer transit IPv4/IPv6 packet. Returns `true`
    /// if the packet was consumed by the Split-TCP PEP, or `false` if the router
    /// should forward it via standard L3 IP forwarding.
    bool on_transit_packet(std::span<const uint8_t> pkt,
                           const ip_stack::IpAddr& src_ip,
                           const ip_stack::IpAddr& dst_ip,
                           uint16_t ingress_mtu,
                           uint16_t egress_mtu,
                           bool transport_mismatch = true,
                           uint32_t combined_rtt_ms = 0);

    TransitTcpPepStats stats() const noexcept;

private:
    struct PepKey {
        ip_stack::IpAddr client_ip{};
        uint16_t client_port{0};
        ip_stack::IpAddr server_ip{};
        uint16_t server_port{0};

        bool operator<(const PepKey& o) const noexcept {
            if (client_ip != o.client_ip) return client_ip < o.client_ip;
            if (client_port != o.client_port) return client_port < o.client_port;
            if (server_ip != o.server_ip) return server_ip < o.server_ip;
            return server_port < o.server_port;
        }
        bool operator==(const PepKey& o) const noexcept {
            return client_ip == o.client_ip && client_port == o.client_port &&
                   server_ip == o.server_ip && server_port == o.server_port;
        }
    };

    struct PepSession {
        enum class State : uint8_t {
            Connecting = 0,
            HandshakingClient = 1,
            Established = 2,
            Closed = 3,
        };

        uint64_t id{0};
        PepKey key{};
        uint32_t client_syn_seq{0};
        std::vector<uint8_t> saved_client_syn;
        std::chrono::steady_clock::time_point created_at{};
        std::chrono::steady_clock::time_point last_active{};
        uint32_t idle_timeout_sec{300};

        std::mutex state_mu;
        State state{State::Connecting};
        std::shared_ptr<ip_stack::TunnelStream> server_stream;
        std::shared_ptr<ip_stack::TunnelStream> client_stream;

        // Lock-free serialized pump state (accessed strictly by holder of `pumping`).
        std::atomic<bool> pumping{false};
        std::atomic<bool> dirty{false};
        std::vector<uint8_t> pending_c2s;
        size_t pending_c2s_off{0};
        std::vector<uint8_t> pending_s2c;
        size_t pending_s2c_off{0};
        bool c2s_eof{false};
        bool s2c_eof{false};
        std::atomic<bool> c2s_fin_sent{false};
        std::atomic<bool> s2c_fin_sent{false};
        std::atomic<bool> closed{false};
    };

    bool matches_policy_locked(const ip_stack::IpAddr& src_ip,
                               uint16_t src_port,
                               const ip_stack::IpAddr& dst_ip,
                               uint16_t dst_port) const noexcept;
    void on_server_connect_result(uint64_t session_id, bool connected);
    void on_client_established(uint64_t session_id,
                               std::shared_ptr<ip_stack::TunnelStream> client_stream);
    void pump_session(const std::shared_ptr<PepSession>& sess);
    void abort_and_erase_session(const std::shared_ptr<PepSession>& sess, bool send_rst_to_client);
    void erase_session_by_id(uint64_t session_id);
    void tick_loop();

    EmitPacketFn emit_fn_;
    std::atomic<bool> enabled_{false};
    std::atomic<bool> only_on_transport_mismatch_{false};
    std::atomic<uint32_t> min_combined_rtt_ms_{0};
    std::atomic<uint64_t> active_sessions_{0};
    std::atomic<bool> started_{false};
    std::atomic<bool> stopped_{false};
    std::atomic<uint64_t> next_session_id_{1};

    mutable std::mutex mu_;
    TransitTcpPepConfig config_;
    std::map<PepKey, std::shared_ptr<PepSession>> by_key_;
    std::map<uint64_t, std::shared_ptr<PepSession>> by_id_;

    std::unique_ptr<ip_stack::UserSpaceStack> client_stack_;
    std::unique_ptr<ip_stack::UserSpaceStack> server_stack_;

    std::mutex tick_mu_;
    std::condition_variable tick_cv_;
    bool tick_stop_{false};
    CompactThread tick_thread_;

    std::atomic<uint64_t> sessions_created_{0};
    std::atomic<uint64_t> sessions_established_{0};
    std::atomic<uint64_t> sessions_failed_{0};
    std::atomic<uint64_t> packets_intercepted_{0};
    std::atomic<uint64_t> bytes_proxied_{0};
};

}  // namespace kerlico::bgp
