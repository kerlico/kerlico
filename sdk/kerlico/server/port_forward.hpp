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
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <optional>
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

    // The router and stats are borrowed. Stop forwarding before stopping the
    // router so outstanding flows can release their callbacks and descriptors.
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
    struct PendingUdpDatagram {
        uint32_t binding_index{0};
        sockaddr_storage peer_addr{};
        socklen_t peer_len{0};
        std::vector<uint8_t> payload;
    };

    struct RuleState {
        std::string tag;
        std::string target;
        std::vector<std::string> literal_v4;
        std::vector<std::string> literal_v6;
        bool target_is_literal{false};
        TrafficCounters normal_counters;
        TrafficCounters adopted_tcp_counters;

        // Hold dns_mu after publishing the rule to the reactor and workers.
        void cache_answer(ResolvedAddresses result, int64_t now_ns);
        std::mutex dns_mu;
        std::vector<std::string> cached_v4;
        std::vector<std::string> cached_v6;
        int64_t cache_expires_ns{0};
        int64_t cache_refresh_ns{0};
        bool dns_resolving{false};
        std::vector<PendingUdpDatagram> waiting_udp;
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
        std::mutex send_mu;
        int listen_fd{-1};
        sockaddr_storage client_addr{};
        socklen_t client_len{0};
        TrafficCounters counters;
        std::shared_ptr<ip_stack::TunnelStream> tunnel;
        std::atomic<int64_t> last_active_ns{0};
        std::atomic<bool> active{true};
    };

    using UdpLruList = std::list<UdpSessionKey>;

    struct UdpSessionEntry {
        std::shared_ptr<UdpSession> session;
        UdpLruList::iterator lru_it;
        int64_t lru_ns{0};
    };

    struct WorkerEntry {
        CompactThread thread;
        std::atomic<bool> done{false};
    };

    static void retire_udp_session(UdpSession& sess) noexcept;

    bool prepare_bindings(const std::vector<ForwardConfig>& rules, std::string& error);
    bool bind_listener(const ForwardConfig& rule, const sockaddr_storage& addr,
                       socklen_t len, Binding binding, std::string& error);
    bool register_poll_read(int fd, uint32_t token);
    bool set_poll_read_enabled(int fd, uint32_t token, bool enabled) noexcept;
    void pause_tcp_accepts(int64_t resume_ns) noexcept;
    void resume_tcp_accepts() noexcept;
    void close_all_fds() noexcept;
    void wake_loop() noexcept;
    void event_loop();
    void handle_tcp_accept(uint32_t binding_index);
    void handle_udp_readable(uint32_t binding_index, uint8_t* scratch, size_t scratch_cap);
    void process_udp_datagram(uint32_t binding_index,
                              const sockaddr_storage& peer_ss,
                              socklen_t peer_len,
                              const uint8_t* data,
                              size_t len,
                              bool allow_async_dns);
    void drain_ready_udp_packets();
    void initialize_target(RuleState& rule, int64_t start_ns);
    ResolvedAddresses resolve_target(const std::string& target) const;
    void resolve_rule_target_blocking(RuleState& rule,
                                      std::vector<std::string>& v4,
                                      std::vector<std::string>& v6) const;
    bool try_get_cached_rule_target(RuleState& rule,
                                    int64_t now_ns,
                                    std::vector<std::string>& v4,
                                    std::vector<std::string>& v6,
                                    bool& should_refresh,
                                    bool& negative_cached) const;
    void schedule_async_dns_refresh(uint32_t rule_index,
                                    std::optional<PendingUdpDatagram> waiting_pkt);
    void evict_one_udp_session_lru(int64_t now_ns);
    void sweep_expired_udp_sessions(int64_t now_ns);

    void begin_workers_shutdown();
    bool spawn_worker(std::function<void()> fn);
    void reap_finished_workers();
    void join_all_workers();

    bgp::OverlayRouter& router_;
    std::shared_ptr<DnsResolver> dns_;
    Stats& stats_;

    int poll_fd_{-1};
    int wake_pipe_[2]{-1, -1};
    std::vector<std::unique_ptr<RuleState>> rules_;
    std::vector<Binding> bindings_;
    UdpLruList udp_lru_;
    std::unordered_map<UdpSessionKey, UdpSessionEntry, UdpSessionKeyHash> udp_sessions_;

    bool tcp_accept_paused_{false};
    int64_t accept_resume_ns_{0};

    std::mutex ready_udp_mu_;
    std::vector<PendingUdpDatagram> ready_udp_packets_;

    std::mutex workers_mu_;
    bool workers_shutdown_{false};
    std::vector<std::shared_ptr<WorkerEntry>> workers_;

    std::atomic<size_t> in_flight_tcp_dials_{0};
    std::atomic<size_t> in_flight_dns_jobs_{0};
    std::atomic<bool> started_{false};
    std::atomic<bool> stopping_{false};
    CompactThread loop_thread_;
};

}  // namespace kerlico
