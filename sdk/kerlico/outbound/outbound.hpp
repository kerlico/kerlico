#pragma once

/// Inbounds hand off authenticated flows here. Outbound owns route selection,
/// DNS, native sockets and ordered landing failover (docs/architecture.md §3).

#include "kerlico/core/domain.hpp"
#include "kerlico/dns/dns.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kerlico {

struct TrafficCounters {
    std::shared_ptr<std::atomic<uint64_t>> uplink[3];
    std::shared_ptr<std::atomic<uint64_t>> downlink[3];
    // A successful landing also binds the selected endpoint to this flow.
    std::shared_ptr<std::atomic<uint64_t>> endpoint_uplink;
    std::shared_ptr<std::atomic<uint64_t>> endpoint_downlink;
};

// Bound counters retain their storage even after the originating Stats is destroyed.
class Stats {
public:
    Stats();
    ~Stats();
    Stats(const Stats&) = delete;
    Stats& operator=(const Stats&) = delete;

    void add(const std::string& name, uint64_t bytes);
    uint64_t get(const std::string& name) const;
    std::map<std::string, uint64_t> snapshot(const std::string& pattern = "") const;
    TrafficCounters bind(const std::string& user, const std::string& node,
                         const std::string& exit_tag);
    std::shared_ptr<std::atomic<uint64_t>> counter_handle(const std::string& name);

private:
    friend class Outbound;
    void bind_endpoint(const std::string& name, TrafficCounters& counters);

    struct Table;
    std::unique_ptr<Table> table_;
};

/// The byte stream an inbound hands to the outbound. Blocking reads/writes;
/// UDP semantics are one read/write per datagram.
class InboundStream {
public:
    virtual ~InboundStream() = default;
    // Reads from the user connection. Returns 0 on EOF (TCP), throws
    // OpenError on failure.
    virtual size_t read(uint8_t* buffer, size_t capacity) = 0;
    // Writes to the user connection. Returns bytes accepted.
    virtual size_t write(const uint8_t* data, size_t length) = 0;
    // Signals TCP write half-close (EOF on outgoing direction) while keeping reads open.
    virtual void close_write() {}
    // Aborts both directions on idle timeout or transport error, waking any blocked read().
    virtual void abort() { close_write(); }
    // Return fd >= 0 for Linux splice() only when this TCP direction passes
    // bytes through unchanged and has no buffered user-space data.
    virtual int splice_read_fd() const { return -1; }
    virtual int splice_write_fd() const { return -1; }
    // Reports the dial result to the client protocol before copying starts.
    virtual void report_connect(bool ok) { (void)ok; }
    // Returns true if the protocol requires a connect-accepted reply before
    // the client will send initial payload bytes.
    virtual bool needs_connect_reply_before_sniff() const { return false; }
    // Timed read used by protocol sniffing (timeout_ms > 0).
    // Returns >0 bytes read, 0 on EOF, -1 on timeout (no data available yet),
    // or -2 when unimplemented (caller falls back to fd poll or mock read).
    virtual int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) {
        (void)buffer;
        (void)capacity;
        (void)timeout_ms;
        return -2;
    }
    // Optional zero-thread native TCP socket adoption hook: called by
    // `Outbound::dial_native` AFTER dialing `target_fd` and reporting connect
    // when `splice_*_fd() < 0`. Returning true transfers ownership of
    // `target_fd` (closing it on completion/error and crediting `counters`) to
    // an event-driven kqueue/epoll relay reactor without per-stream threads.
    virtual bool try_adopt_native_tcp_fd(int target_fd,
                                         const TrafficCounters& counters,
                                         int idle_timeout_sec,
                                         const uint8_t* initial_uplink = nullptr,
                                         size_t initial_uplink_len = 0) {
        (void)target_fd;
        (void)counters;
        (void)idle_timeout_sec;
        (void)initial_uplink;
        (void)initial_uplink_len;
        return false;
    }
    // Optional zero-thread native connected UDP socket adoption hook: called by
    // `Outbound::dial_native` for Transport::Udp AFTER connect() and report_connect.
    // Returning true transfers ownership of `target_fd` to an event-driven reactor
    // so uplink datagrams write directly to `target_fd` without per-leg threads or
    // futex wakeups.
    virtual bool try_adopt_native_udp_fd(int target_fd,
                                         const TrafficCounters& counters,
                                         int idle_timeout_sec,
                                         const uint8_t* initial_datagram = nullptr,
                                         size_t initial_datagram_len = 0) {
        (void)target_fd;
        (void)counters;
        (void)idle_timeout_sec;
        (void)initial_datagram;
        (void)initial_datagram_len;
        return false;
    }
};

enum class CarrierSharing : uint8_t {
    Dedicated = 0,
    Shared = 1,
    Unknown = 2,
};

/// Direct connected TCP socket implementing `InboundStream` while allowing
/// event-driven link reactors (`kqueue` / `epoll`) to inspect or adopt the
/// native file descriptor directly.
class RawTcpStream final : public InboundStream {
public:
    explicit RawTcpStream(int fd) noexcept;
    ~RawTcpStream() override;
    RawTcpStream(const RawTcpStream&) = delete;
    RawTcpStream& operator=(const RawTcpStream&) = delete;

    size_t read(uint8_t* buffer, size_t capacity) override;
    size_t write(const uint8_t* data, size_t length) override;
    void close_write() override;
    void abort() override;
    int splice_read_fd() const override;
    int splice_write_fd() const override;

    int raw_fd() const noexcept;
    int release_fd() noexcept;

private:
    std::atomic<int> fd_{-1};
};

struct DialedLinkStream {
    std::shared_ptr<InboundStream> stream;
    std::string endpoint_name;
    CarrierSharing sharing{CarrierSharing::Unknown};
};

/// One flow handed from an inbound node to the outbound module.
struct Handoff {
    std::string node;
    std::string user;
    Destination destination;
    std::shared_ptr<InboundStream> stream;
};

/// A landing endpoint: a remote proxy the outbound dials with this callback.
using LandFn = std::function<std::shared_ptr<InboundStream>(const Destination&)>;

struct LandingEndpoint {
    std::string name;
    LandFn dial;
};

/// An ordered landing policy: try endpoints in order until one lands.
struct LandingPolicy {
    std::string name;
    std::vector<std::string> endpoints;  // endpoint names, fixed order
};

/// The resolved target of a landing reference (bare `landing` or
/// `landing:<name>`): an ordered endpoint list to fail over.
struct LandingSelection {
    std::vector<const LandingEndpoint*> endpoints;
};

struct Rule {
    std::vector<std::string> lines;
    OutboundChoice choice{OutboundChoice::Default};
    // For `landing:<name>` rules: the named policy or endpoint.
    std::optional<std::string> landing_name;
};

/// Per-node routing and DNS configuration registered by Server at startup.
struct NodeRoute {
    std::vector<Rule> rules;
    OutboundChoice default_choice{OutboundChoice::Default};
    std::optional<std::string> landing_policy;
    bool sniff{false};
    // Optional node-specific DNS resolver; defaults to Outbound::dns().
    std::shared_ptr<DnsResolver> dns;
};

class Outbound {
public:
    Outbound();
    ~Outbound();

    // Routes without an override use the current default resolver.
    void set_dns(std::shared_ptr<DnsResolver> resolver);
    std::shared_ptr<DnsResolver> dns() const;

    // Reject private, loopback and link-local targets after selecting a landing
    // or WARP exit. Disabled on a bare Outbound and enabled by Server.
    void set_bypass_private_ip(bool enabled);
    bool bypass_private_ip() const;

    // Idle UDP route selections expire after 300 seconds by default.
    void set_udp_session_ttl(std::chrono::milliseconds ttl);

    // Sweeps expired UDP sticky sessions and expired DNS cache entries.
    size_t prune_expired();

    // per-node routing registration
    void set_node_route(const std::string& node_tag, NodeRoute route);
    void replace_node_routes(std::map<std::string, NodeRoute> routes);
    std::optional<NodeRoute> get_node_route(const std::string& node_tag) const;

    // landing registry
    void add_landing_endpoint(LandingEndpoint endpoint);
    void add_landing_policy(LandingPolicy policy);
    void set_default_landing_policy(const std::string& name);
    void replace_landings(std::vector<LandingEndpoint> endpoints,
                          std::vector<LandingPolicy> policies,
                          std::optional<std::string> default_policy);
    // Resolves `landing` (default policy) or `landing:<name>`.
    // Returns nullopt when the name is unknown or the default is unset.
    std::optional<LandingSelection> resolve_landing(const std::optional<std::string>& name) const;
    // Returns the ordered endpoint names resolved by a `via` reference (`"landing"` or `"landing:<name>"`).
    std::vector<std::string> list_landing_endpoints(const std::string& via_ref) const;

    // dispatch
    // Dispatches using the registered NodeRoute for `flow.node` (or defaults).
    bool dispatch_node(Handoff flow, Stats& stats);

    // Picks the exit via rules (then node default), dials once, and copies
    // until the flow ends. Returns false when the dial failed.
    bool dispatch(Handoff flow, const std::vector<Rule>& rules, OutboundChoice node_default,
                  Stats& stats, const std::optional<std::string>& node_landing_policy);

    // peer-link stream dialing
    // Dials a direct tuned TCP connection to `(host, port)`, resolving domains via `dns()`.
    // When `low_notsent_lowat` is true, caps `TCP_NOTSENT_LOWAT` at 64 KiB (where supported)
    // to bound kernel `SO_SNDBUF` queueing delay on single-stream links.
    DialedLinkStream dial_direct_tcp_stream(const std::string& host, uint16_t port,
                                            bool low_notsent_lowat, std::string& error) const;

    // Dials `destination` through an explicit link `via` (`"landing"` or `"landing:<name>"`).
    // The remote listener may be private or loopback relative to the landing.
    // A nonempty pin allows only that endpoint. Keep dial errors credential-free.
    DialedLinkStream dial_landing_stream(const std::string& via_ref,
                                         const Destination& destination,
                                         const std::string& pinned_endpoint,
                                         std::string& error) const;

private:
    struct RoutingState;
    struct CompiledRoute;
    bool dispatch_route(Handoff flow, Stats& stats, const CompiledRoute& route,
                        const DnsResolver& resolver);

    void attach_dns_hook(const std::shared_ptr<DnsResolver>& resolver);
    std::optional<std::vector<uint8_t>> exchange_dns_upstream(const DnsUpstream& upstream,
                                                              Transport transport,
                                                              const uint8_t* query,
                                                              size_t length) const;

    bool try_sniff_flow(Handoff& flow, bool& connect_already_reported,
                        std::optional<std::string>& rule_host) const;
    struct DnsHookState;
    std::optional<std::vector<LandingEndpoint>> resolve_landing_endpoints(
        const std::optional<std::string>& name) const;
    bool dial_native(const Destination& destination, Handoff& flow, Exit exit,
                     TrafficCounters& counters, const DnsResolver& resolver,
                     std::optional<ResolvedAddresses>& resolved_cache,
                     bool connect_already_reported,
                     const std::function<void()>& on_dial_succeeded = {},
                     bool* relay_failed_out = nullptr,
                     std::chrono::steady_clock::time_point* last_activity_out = nullptr) const;
    bool dial_landing(const std::vector<LandingEndpoint>& endpoints, Handoff& flow,
                      TrafficCounters& counters, Stats& stats, const Destination& destination,
                      bool connect_already_reported,
                      std::string* chosen_endpoint_out = nullptr,
                      const std::function<void(const std::string&)>& on_dial_succeeded = {},
                      bool* relay_failed_out = nullptr,
                      std::chrono::steady_clock::time_point* last_activity_out = nullptr) const;

    struct UdpSessionEntry {
        Exit exit{Exit::NativeV4};
        std::optional<std::string> requested_landing;
        std::optional<std::string> pinned_landing_endpoint;
        std::chrono::steady_clock::time_point last_used;
    };

    std::shared_ptr<DnsHookState> dns_hook_state_;
    std::unique_ptr<RoutingState> routes_;

    mutable std::mutex landing_mutex_;
    std::map<std::string, std::unique_ptr<LandingEndpoint>> endpoints_;
    std::vector<std::unique_ptr<LandingEndpoint>> retired_endpoints_;
    std::map<std::string, LandingPolicy> policies_;
    std::optional<std::string> default_policy_;

    std::atomic<bool> bypass_private_ip_{false};
    std::atomic<int64_t> udp_session_ttl_ms_{300'000};
    mutable std::mutex udp_sessions_mutex_;
    mutable std::unordered_map<std::string, UdpSessionEntry> udp_sessions_;
};

}  // namespace kerlico
