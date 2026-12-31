#pragma once

/// Event-driven single-port, multi-port, and contiguous port-range forwarder
/// over the user-space MP-BGP overlay (`OverlayRouter`).

#include "config.hpp"
#include "kerlico/bgp/bgp.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unordered_map>
#include <vector>

namespace kerlico {

class PortForwardManager {
public:
    static constexpr size_t kMaxConcurrentTcpHandshakes = 512;
    static constexpr size_t kMaxUdpSessions = 4096;
    static constexpr int64_t kUdpIdleTimeoutNs = 300LL * 1'000'000'000LL;

    PortForwardManager(bgp::OverlayRouter& router,
                       std::shared_ptr<DnsResolver> dns,
                       Stats& stats);
    ~PortForwardManager();

    PortForwardManager(const PortForwardManager&) = delete;
    PortForwardManager& operator=(const PortForwardManager&) = delete;

    bool start(const std::vector<ForwardConfig>& rules, std::string& error);
    void stop();

    size_t bound_socket_count() const noexcept { return bindings_.size(); }

private:
    struct RuleState {
        std::string tag;
        std::string target;
        std::vector<std::string> literal_v4;
        std::vector<std::string> literal_v6;
        bool target_is_literal{false};
        TrafficCounters normal_counters;
        TrafficCounters adopted_tcp_counters;
    };

    struct Binding {
        int fd{-1};
        bool is_tcp{true};
        uint32_t rule_index{0};
        uint16_t local_port{0};
        uint16_t dst_port{0};
    };

    struct UdpSessionKey {
        uint32_t binding_index{0};
        uint8_t family{0};
        uint16_t port{0};
        uint32_t scope_id{0};
        uint8_t addr[16]{};

        bool operator==(const UdpSessionKey& o) const noexcept;
    };

    struct UdpSessionKeyHash {
        size_t operator()(const UdpSessionKey& k) const noexcept;
    };

    struct UdpSession {
        int listen_fd{-1};
        sockaddr_storage client_addr{};
        socklen_t client_len{0};
        TrafficCounters counters;
        std::shared_ptr<ip_stack::TunnelStream> tunnel;
        std::atomic<int64_t> last_active_ns{0};
        std::atomic<bool> active{true};
    };

    bool register_poll_read(int fd, uint32_t token);
    void close_all_fds() noexcept;
    void wake_loop() noexcept;
    void event_loop();
    void handle_tcp_accept(uint32_t binding_index);
    void handle_udp_readable(uint32_t binding_index, uint8_t* scratch, size_t scratch_cap);
    void resolve_rule_target(const RuleState& rule,
                             std::vector<std::string>& v4,
                             std::vector<std::string>& v6) const;
    void sweep_expired_udp_sessions(int64_t now_ns);

    bgp::OverlayRouter& router_;
    std::shared_ptr<DnsResolver> dns_;
    Stats& stats_;

    int poll_fd_{-1};
    int wake_pipe_[2]{-1, -1};
    std::vector<RuleState> rules_;
    std::vector<Binding> bindings_;
    std::unordered_map<UdpSessionKey, std::shared_ptr<UdpSession>, UdpSessionKeyHash> udp_sessions_;

    ip_stack::WorkerReaper worker_reaper_;
    std::atomic<size_t> in_flight_tcp_dials_{0};
    std::atomic<bool> started_{false};
    std::atomic<bool> stopping_{false};
    CompactThread loop_thread_;
};

}  // namespace kerlico
