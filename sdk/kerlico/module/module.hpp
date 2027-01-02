#pragma once

/// Each protocol exports const ProtocolModule& kerlico::modules::<name>().
/// The server resolves configuration aliases through ModuleRegistry and
/// invokes the selected factory. See docs/architecture.md §5.

#include "kerlico/core/domain.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kerlico {

using json = nlohmann::json;

/// Node-level users take precedence over settings.users, settings.clients and
/// settings.peers. The fields object retains protocol-specific account data.
struct ModuleAccount {
    std::string email;
    std::string password;  // `password` or `pass`, when present
    json fields;
};

/// The server validates shared node fields. The inbound factory must validate
/// protocol-specific settings and accounts. Missing settings become an empty object.
struct InboundSpec {
    std::string tag;
    std::string protocol;  // the alias the node was configured with
    std::string listen;
    uint16_t port{};
    json settings;
    std::vector<ModuleAccount> accounts;
    bool accounts_external{false};  // true when accounts came from a top-level `users` array
};

/// User callbacks can borrow the running node. Stop dispatching them before node destruction.
struct UserOps {
    std::function<bool(const std::string& email, const Settings& settings)> add;
    std::function<bool(const std::string& email)> remove;
};

/// A running inbound node. Destroying it stops the node.
class InboundNode {
public:
    virtual ~InboundNode() = default;
    /// Empty when the node does not support dynamic users.
    virtual UserOps user_ops() { return {}; }
};

/// Landing settings may contain credentials. Keep them out of errors, logs and API responses.
struct LandingSpec {
    std::string name;
    std::string protocol;  // the alias the endpoint was configured with
    std::string address;
    uint16_t port{};
    json settings;
    std::shared_ptr<DnsResolver> dns;
};

enum class LinkMode : uint8_t {
    Dial = 0,
    Listen = 1,
    Both = 2,
};

enum class LinkActiveRole : uint8_t {
    None = 0,
    Dialer = 1,
    Listener = 2,
};

enum class LinkHealthState : uint8_t {
    Down = 0,
    Binding = 1,
    Ready = 2,
    NoData = 3,
    Recovering = 4,
};

enum class LinkReliabilityMode : uint8_t {
    Off = 0,
    Adaptive = 1,
    Fec = 2,
    Duplicate = 3,
};

struct LinkReliabilityConfig {
    bool enabled{false};
    LinkReliabilityMode mode{LinkReliabilityMode::Adaptive};
    uint32_t window_ms{5};            // Max receiver reorder / FEC playout hold (1..200 ms)
    uint32_t flush_ms{2};             // Max sender partial-block FEC parity flush delay (1..50 ms, <= window_ms)
    uint32_t jitter_buffer_ms{0};     // Optional constant playout smoothing delay (0..20 ms, <= window_ms)
    uint8_t data_shards{4};           // Systematic FEC data shards K (2..16)
    uint8_t parity_shards{1};         // Cauchy RS parity shards M (1..4)
    uint16_t small_packet_bytes{256}; // Adaptive mode threshold for instant 1+1 duplication (0..1500)
    bool stripe_landings{true};       // Stripe slots and fail over slot 0 across `via` policy endpoints
};

struct LinkMetrics {
    LinkHealthState state{LinkHealthState::Down};
    LinkActiveRole active_role{LinkActiveRole::None};
    bool control_up{false};
    bool data_ready{false};
    bool congested{false};
    CarrierSharing carrier_sharing{CarrierSharing::Unknown};
    uint16_t active_data_slots{0};
    uint32_t data_rtt_us{0};
    uint32_t control_rtt_us{0};
    uint64_t tx_packets{0};
    uint64_t rx_packets{0};
    uint64_t tx_queue_drops{0};
    uint64_t slot_stalls{0};
    uint64_t slot_rebinds{0};
    uint64_t fec_parity_tx_packets{0};
    uint64_t duplicate_tx_packets{0};
    uint64_t fec_recovered_packets{0};
    uint64_t duplicate_packets_dropped{0};
    uint64_t reorder_flushes{0};
    uint64_t rescued_queue_packets{0};
};

struct LinkDefaults {
    uint8_t streams{4};
    uint32_t probe_interval_ms{1000};
    uint32_t probe_timeout_ms{3000};
    uint32_t fast_failover_ms{1500};
    uint16_t bgp_keepalive_sec{60};
    uint16_t bgp_hold_time_sec{180};
};

using LinkDialFn = std::function<DialedLinkStream(const std::string& pinned_endpoint,
                                                  std::string& error)>;
using LinkAcceptFn = std::function<std::shared_ptr<InboundStream>(std::string& error)>;

/// Duplex reliable in-band BGP byte stream carried over a PeerLink's control slot.
class BgpByteChannel {
public:
    virtual ~BgpByteChannel() = default;
    /// Non-blocking enqueue into the link's bounded control ring. Returns bytes accepted.
    virtual size_t try_write(std::span<const uint8_t> bytes) = 0;
    /// Non-blocking drain of contiguous received BGP bytes. Returns bytes read.
    virtual size_t try_read(std::span<uint8_t> out) = 0;
    /// True while a peer session is active or within its control recovery grace window.
    virtual bool session_open() const = 0;
    /// Monotonic epoch incremented only when a fresh session opens (not on hitless rebind).
    virtual uint64_t session_epoch() const = 0;
    /// Resets control continuity (e.g. after BGP NOTIFICATION or HoldTimer expiry).
    virtual void reset_session() = 0;
    /// Asynchronous wakeup callback invoked on readable bytes, freed write space, or epoch change.
    virtual void set_event_callback(std::function<void()> on_event) = 0;
};

/// Scoped per-thread packet-drain wave allowing PeerLink modules to stage
/// bursts of packets received in one I/O readiness turn and flush them in a
/// single lock/wakeup pass on scope exit with zero timer hold delay.
class PeerLinkTxWave {
public:
    using FlushHookFn = void (*)() noexcept;

    PeerLinkTxWave() noexcept { ++tls_state().depth; }

    ~PeerLinkTxWave() noexcept {
        auto& st = tls_state();
        if (st.depth > 0 && --st.depth == 0 && st.count > 0) {
            const size_t n = st.count;
            st.count = 0;
            for (size_t i = 0; i < n; ++i) {
                FlushHookFn fn = st.hooks[i];
                st.hooks[i] = nullptr;
                if (fn != nullptr) fn();
            }
        }
    }

    PeerLinkTxWave(const PeerLinkTxWave&) = delete;
    PeerLinkTxWave& operator=(const PeerLinkTxWave&) = delete;

    static bool active() noexcept { return tls_state().depth > 0; }

    static bool register_flush_hook(FlushHookFn fn) noexcept {
        if (fn == nullptr) return false;
        auto& st = tls_state();
        if (st.depth == 0) return false;
        for (size_t i = 0; i < st.count; ++i) {
            if (st.hooks[i] == fn) return true;
        }
        if (st.count >= kMaxHooks) return false;
        st.hooks[st.count++] = fn;
        return true;
    }

private:
    static constexpr size_t kMaxHooks = 4;
    struct TlsState {
        uint32_t depth{0};
        size_t count{0};
        FlushHookFn hooks[kMaxHooks]{};
    };
    static TlsState& tls_state() noexcept {
        thread_local TlsState st{};
        return st;
    }
};

/// An authenticated router link carries IP packets and a BGP channel. A packet
/// span is borrowed only for the duration of send_ip_packet or a sink callback.
class PeerLink {
public:
    using PacketSinkFn = std::function<void(std::span<const uint8_t> ip_packet)>;
    using StateCallbackFn = std::function<void(const LinkMetrics& snapshot)>;

    virtual ~PeerLink() = default;
    virtual bool send_ip_packet(std::span<const uint8_t> ip_packet,
                                uint32_t flow_hash = 0) = 0;
    virtual uint16_t effective_mtu() const = 0;
    virtual void set_packet_sink(PacketSinkFn sink) = 0;
    virtual void set_state_callback(StateCallbackFn on_state) = 0;
    virtual BgpByteChannel& bgp_channel() = 0;
    virtual LinkMetrics metrics() const = 0;
    /// Lightweight hot-path liveness/congestion queries avoiding full LinkMetrics snapshot locks.
    virtual bool fast_data_ready() const noexcept { return metrics().data_ready; }
    virtual bool fast_congested() const noexcept { return metrics().congested; }
    /// Lock-free last measured data-plane RTT in microseconds (0 when unknown).
    virtual uint32_t fast_rtt_us() const noexcept { return 0; }
    /// True when the link carries packets over an unreliable datagram carrier (e.g. UDP or Fake-TCP
    /// WireGuard) rather than a reliable stream carrier (e.g. Nitrogen over TCP).
    virtual bool is_datagram_transport() const noexcept { return false; }
    virtual void set_telemetry_enabled(bool enabled) { (void)enabled; }
    virtual void stop() = 0;
};

struct LinkSpec {
    std::string name;
    std::string protocol;
    LinkMode mode{LinkMode::Dial};
    std::string address;
    std::string listen;
    uint16_t port{};
    uint16_t listen_port{};
    std::optional<std::string> via;
    uint8_t streams{0};
    bool streams_explicit{false};
    uint16_t mtu{1360};
    uint32_t probe_interval_ms{0};
    uint32_t probe_timeout_ms{0};
    uint32_t fast_failover_ms{0};
    bool fast_failover_explicit{false};
    bool p2p_enabled{false};
    std::optional<LinkReliabilityConfig> reliability;
    std::vector<std::string> allow_from;
    std::vector<std::string> via_endpoints;
    json settings;
    LinkDialFn dial;
    LinkAcceptFn accept;
    std::function<void()> cancel_io;
};

struct ProtocolModule {
    using InboundFactory =
        std::function<std::unique_ptr<InboundNode>(const InboundSpec&, Outbound&, Stats&,
                                                   std::string& error)>;
    using LandingFactory = std::function<LandFn(const LandingSpec&, std::string& error)>;
    using LinkValidator =
        std::function<bool(const LinkSpec&, LinkDefaults* defaults_out, std::string& error)>;
    using LinkFactory =
        std::function<std::unique_ptr<PeerLink>(const LinkSpec&, Stats&, std::string& error)>;

    /// Canonical module name matching the protocol repository name.
    const char* name{nullptr};
    /// Config `protocol` values this module answers to.
    std::vector<std::string> aliases;
    /// Starts one node. Returns nullptr and fills `error` on failure.
    InboundFactory make_inbound;
    /// Builds a landing dialer. Empty when the protocol has no landing role.
    LandingFactory make_landing;
    /// Pure validator for a `links.<name>` entry. Populates `defaults_out` when non-null.
    LinkValidator validate_link;
    /// Starts one authenticated peer link. Empty when the protocol has no link role.
    LinkFactory make_link;

    ProtocolModule() = default;
    ProtocolModule(const char* module_name,
                   std::vector<std::string> module_aliases,
                   InboundFactory inbound_fn,
                   LandingFactory landing_fn,
                   LinkValidator link_validator_fn = {},
                   LinkFactory link_fn = {})
        : name(module_name),
          aliases(std::move(module_aliases)),
          make_inbound(std::move(inbound_fn)),
          make_landing(std::move(landing_fn)),
          validate_link(std::move(link_validator_fn)),
          make_link(std::move(link_fn)) {}
};

/// Holds an owned inbound object and exposes it as an InboundNode.
template <typename T>
class OwnedInboundNode final : public InboundNode {
public:
    OwnedInboundNode(std::unique_ptr<T> inbound, UserOps ops)
        : inbound_(std::move(inbound)), ops_(std::move(ops)) {}
    UserOps user_ops() override { return ops_; }
    T* get() { return inbound_.get(); }

private:
    std::unique_ptr<T> inbound_;
    UserOps ops_;
};

/// The registry borrows each ProtocolModule. Registered modules must outlive
/// the registry and any server using it. Finish registration before concurrent lookups.
class ModuleRegistry {
public:
    void add(const ProtocolModule& module);
    const ProtocolModule* find(const std::string& alias) const;
    std::vector<std::string> names() const;

private:
    std::map<std::string, const ProtocolModule*> by_alias_;
    std::vector<const ProtocolModule*> modules_;
};

/// The registry of every module linked into this binary (generated by CMake).
const ModuleRegistry& builtin_modules();

namespace modjson {

/// Protocol factories use these helpers to read loosely typed JSON settings.
std::string str(const json& obj, const char* key, const char* alt = nullptr);
bool has_str(const json& obj, const char* key);
bool boolean(const json& obj, const char* key, bool fallback = false);
uint16_t u16(const json& obj, const char* key, uint16_t fallback);
std::vector<std::string> split_list(const std::string& text);
std::vector<std::string> str_list(const json& obj, const char* key, const char* alt = nullptr);
bool split_host_port(const std::string& target, std::string& host, uint16_t& port);
std::string strip_cidr_prefix(const std::string& ip_or_cidr);
/// Empty input and inline PEM pass through. A path must name a readable, nonempty
/// regular file of at most 16 MiB. File validation and read failures throw std::runtime_error.
std::string pem_or_file(const std::string& text);
/// Reads `key` (or `alt_key`) from a Users/Add settings map.
std::string setting(const Settings& s, const char* key, const char* alt_key = nullptr);
Transport transport(const json& settings);

}  // namespace modjson

}  // namespace kerlico
