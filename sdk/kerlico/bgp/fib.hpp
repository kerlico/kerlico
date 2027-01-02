#pragma once

/// Lock-free IPv4/IPv6 Longest-Prefix-Match FIB snapshot and user-space L3 router.

#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/bgp/tun.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/module/module.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace kerlico::bgp {

class TransitTcpPep;

enum class FibDisposition : uint8_t {
    Drop = 0,
    LocalTun = 1,
    HostGateway = 2,
    PeerLink = 3,
};

struct FibEcmpNextHop {
    std::string neighbor_name;
    std::shared_ptr<PeerLink> peer_link;
    std::shared_ptr<std::atomic<bool>> link_retired;
    uint64_t hash_seed{0};
};

struct FibRouteEntry {
    FibDisposition disposition{FibDisposition::Drop};
    ip_stack::IpCidr prefix{};
    std::string neighbor_name;
    std::shared_ptr<PeerLink> peer_link;
    std::shared_ptr<std::atomic<bool>> link_retired;
    std::vector<FibEcmpNextHop> ecmp_legs;
    std::optional<ip_stack::IpAddr> gateway;
};

/// Compact 16-way (4-bit nibble stride) multi-bit prefix trie for lock-free IPv4 (<= 8 loads)
/// and IPv6 (<= 32 loads) Longest-Prefix-Match lookup with bounded 144 B nodes.
class PrefixTrie {
public:
    PrefixTrie() { nodes_.resize(2); }

    void insert(const ip_stack::IpCidr& raw_cidr, int32_t entry_index);
    int32_t longest_prefix_match(const ip_stack::IpAddr& addr) const noexcept;
    bool contains(const ip_stack::IpAddr& addr) const noexcept {
        return longest_prefix_match(addr) >= 0;
    }

private:
    struct Node {
        std::array<int32_t, 16> child;
        std::array<int32_t, 16> match_idx;
        std::array<uint8_t, 16> match_plen;

        Node() noexcept {
            child.fill(-1);
            match_idx.fill(-1);
            match_plen.fill(0);
        }
    };
    int32_t v4_default_idx_{-1};
    int32_t v6_default_idx_{-1};
    std::vector<Node> nodes_;
};

/// Per-neighbor ingress source-address validation state baked into an immutable `FibSnapshot`.
struct NeighborIngressPolicy {
    bool strict_rpf{false};
    bool is_datagram_transport{false};
    uint16_t link_mtu{0};
    std::shared_ptr<PeerLink> peer_link;
    std::vector<PrefixRule> allow_in_prefixes;
    PrefixTrie accepted_v4;
    PrefixTrie accepted_v6;

    bool allows_prefix_and_accepted(const ip_stack::IpAddr& src_ip) const noexcept;
};

/// Immutable FIB snapshot published atomically by `BgpEngine` and cached per reader thread.
/// Holds `std::shared_ptr<PeerLink>` references so retired links remain valid in memory until
/// every reader thread advances past the snapshot's generation.
class FibSnapshot {
public:
    FibSnapshot() = default;

    void add_route(FibRouteEntry entry);
    void set_neighbor_ingress(std::string neighbor_name, NeighborIngressPolicy policy);
    void set_icmp_sources(std::optional<ip_stack::IpAddr> v4_src,
                          std::optional<ip_stack::IpAddr> v6_src) {
        icmp_source_v4_ = v4_src;
        icmp_source_v6_ = v6_src;
    }

    const FibRouteEntry* lookup(const ip_stack::IpAddr& dst) const noexcept;
    const NeighborIngressPolicy* neighbor_ingress(const std::string& neighbor_name) const noexcept;
    const NeighborIngressPolicy* validate_ingress_source_policy(
        const std::string& ingress_neighbor,
        const ip_stack::IpAddr& src_ip) const noexcept;
    bool validate_ingress_source(const std::string& ingress_neighbor,
                                 const ip_stack::IpAddr& src_ip) const noexcept {
        return validate_ingress_source_policy(ingress_neighbor, src_ip) != nullptr;
    }

    const std::optional<ip_stack::IpAddr>& icmp_source_v4() const noexcept {
        return icmp_source_v4_;
    }
    const std::optional<ip_stack::IpAddr>& icmp_source_v6() const noexcept {
        return icmp_source_v6_;
    }
    const std::vector<FibRouteEntry>& entries() const noexcept { return entries_; }

    uint64_t generation() const noexcept { return generation_; }
    void set_generation(uint64_t gen) noexcept { generation_ = gen; }

private:
    uint64_t generation_{0};
    std::vector<FibRouteEntry> entries_;
    PrefixTrie v4_trie_;
    PrefixTrie v6_trie_;
    std::unordered_map<std::string, NeighborIngressPolicy> neighbor_ingress_;
    std::optional<ip_stack::IpAddr> icmp_source_v4_;
    std::optional<ip_stack::IpAddr> icmp_source_v6_;
};

/// Computes a stable non-zero 32-bit flow hash:
/// - Non-fragmented TCP/UDP: `(src, dst, proto, sport, dport)`
/// - Fragmented IPv4 (`MF` or `offset != 0`) or IPv6 Fragment Header (`NextHdr == 44`):
///   `(src, dst, proto, frag_id)` across ALL fragments (including the first fragment)
/// - Bounded IPv6 extension-header walk (at most 6 extension headers).
uint32_t compute_flow_hash(std::span<const uint8_t> pkt) noexcept;

/// Computes the 16-bit ones'-complement IPv4 header checksum (returns 0 on a valid header).
uint16_t ipv4_header_checksum(const uint8_t* hdr, size_t ihl_bytes) noexcept;

/// Incrementally decrements IPv4 TTL by 1 and updates the header checksum in place per RFC 1624.
void decrement_ipv4_ttl_rfc1624(uint8_t* ip_hdr) noexcept;

struct FibStatsSnapshot {
    uint64_t forwarded_to_peer{0};
    uint64_t delivered_to_tun{0};
    uint64_t delivered_to_gateway{0};
    uint64_t ipv4_fragments_sent{0};
    uint64_t malformed_drops{0};
    uint64_t rpf_drops{0};
    uint64_t fib_drops{0};
    uint64_t ttl_expired_drops{0};
    uint64_t mtu_drops{0};
    uint64_t link_unavailable_drops{0};
    uint64_t icmp_errors_sent{0};
    uint64_t icmp_rate_limited{0};
};

/// Lock-free user-space IPv4/IPv6 packet forwarder with thread-local `FibSnapshot` generation
/// caching, ingress RPF/source policy, RFC 1624 TTL update, user-space IPv4 fragmentation,
/// and token-bucket rate-limited ICMPv4/ICMPv6 error generation.
class FibRouter {
public:
    using HostGatewaySinkFn = std::function<bool(std::span<const uint8_t> ip_packet,
                                                 const std::optional<ip_stack::IpAddr>& gateway)>;

    explicit FibRouter(double icmp_rate_per_sec = 100.0, double icmp_burst = 100.0);
    ~FibRouter();

    FibRouter(const FibRouter&) = delete;
    FibRouter& operator=(const FibRouter&) = delete;

    /// Atomically publishes a new immutable `FibSnapshot` and advances the generation epoch.
    void publish_snapshot(std::shared_ptr<const FibSnapshot> snapshot);

    /// Lock-free snapshot acquisition via thread-local generation cache.
    std::shared_ptr<const FibSnapshot> current_snapshot() const noexcept;

    void set_tun_device(std::shared_ptr<TunDevice> tun);
    void set_host_gateway_sink(HostGatewaySinkFn sink);
    void set_transit_pep(std::shared_ptr<TransitTcpPep> pep);

    /// Emits a locally generated Split-TCP PEP packet directly to its FIB egress
    /// without re-entering transit PEP interception.
    bool emit_pep_packet(std::span<const uint8_t> pkt);

    /// Handles an inbound IPv4/IPv6 packet received from `ingress_neighbor` (`PeerLink`).
    void on_peer_packet(const std::string& ingress_neighbor, std::span<const uint8_t> pkt);

    /// Handles an outbound IPv4/IPv6 packet received from the local `TunDevice`.
    void on_tun_packet(std::span<const uint8_t> pkt);

    /// Handles a transit IPv4/IPv6 packet arriving from an external host gateway.
    void on_host_gateway_packet(std::span<const uint8_t> pkt);

    FibStatsSnapshot stats() const noexcept;

private:
    struct DeviceBinding {
        std::shared_ptr<TunDevice> tun;
        HostGatewaySinkFn host_gateway_sink;
        std::shared_ptr<TransitTcpPep> transit_pep;
    };

    void forward_internal(const std::string* ingress_neighbor,
                          bool is_transit_from_gateway,
                          std::span<const uint8_t> pkt);

    bool emit_egress(const FibSnapshot& snap,
                     const DeviceBinding& devices,
                     const FibRouteEntry& route,
                     std::span<const uint8_t> orig_validated_pkt,
                     std::span<const uint8_t> working_pkt,
                     const ip_stack::IpAddr& src_ip,
                     const ip_stack::IpAddr& dst_ip,
                     PeerLink* preselected_peer = nullptr,
                     uint32_t precomputed_flow_hash = 0);

    bool fragment_and_emit_ipv4(const FibRouteEntry& route,
                                std::span<const uint8_t> pkt,
                                uint16_t egress_mtu,
                                const std::function<bool(std::span<const uint8_t>)>& send_fn);

    void maybe_send_icmp_time_exceeded(const FibSnapshot& snap,
                                       std::span<const uint8_t> offending_pkt,
                                       const ip_stack::IpAddr& offending_src,
                                       const ip_stack::IpAddr& offending_dst);

    void maybe_send_icmp_mtu_exceeded(const FibSnapshot& snap,
                                      std::span<const uint8_t> offending_pkt,
                                      const ip_stack::IpAddr& offending_src,
                                      const ip_stack::IpAddr& offending_dst,
                                      uint16_t next_hop_mtu);

    void dispatch_generated_icmp(const FibSnapshot& snap,
                                 const ip_stack::IpAddr& target_ip,
                                 const std::function<std::vector<uint8_t>(uint16_t)>& build_fn);

    bool consume_icmp_token() noexcept;

    std::shared_ptr<const FibSnapshot> load_published_slow(uint64_t& out_gen) const noexcept;
    std::shared_ptr<const DeviceBinding> load_devices_slow(uint64_t& out_gen) const noexcept;

    const uint64_t instance_id_;
    std::atomic<uint64_t> published_gen_{0};
    mutable std::atomic_flag snapshot_latch_ = ATOMIC_FLAG_INIT;
    std::shared_ptr<const FibSnapshot> published_snapshot_;

    std::atomic<uint64_t> device_gen_{1};
    mutable std::atomic_flag device_latch_ = ATOMIC_FLAG_INIT;
    std::shared_ptr<const DeviceBinding> published_devices_;
    std::atomic<bool> has_transit_pep_{false};

    std::atomic<uint16_t> next_ip_id_{1};

    // Lock-free atomic nanosecond token bucket for ICMP error rate limiting.
    const uint64_t ns_per_token_;
    const uint64_t max_burst_ns_;
    std::atomic<uint64_t> bucket_zero_ns_{0};

    std::atomic<uint64_t> forwarded_to_peer_{0};
    std::atomic<uint64_t> delivered_to_tun_{0};
    std::atomic<uint64_t> delivered_to_gateway_{0};
    std::atomic<uint64_t> ipv4_fragments_sent_{0};
    std::atomic<uint64_t> malformed_drops_{0};
    std::atomic<uint64_t> rpf_drops_{0};
    std::atomic<uint64_t> fib_drops_{0};
    std::atomic<uint64_t> ttl_expired_drops_{0};
    std::atomic<uint64_t> mtu_drops_{0};
    std::atomic<uint64_t> link_unavailable_drops_{0};
    std::atomic<uint64_t> icmp_errors_sent_{0};
    std::atomic<uint64_t> icmp_rate_limited_{0};
};

}  // namespace kerlico::bgp
