#pragma once

#include "kerlico/bgp/bgp.hpp"

#include <array>
#include <set>

namespace kerlico::bgp {

// State shared by session processing and route selection. Changes to a
// neighbor's RIB and pending exports are serialized by the engine lock.
inline constexpr size_t kMaxSessionTxBufferBytes = 4u * 1024u * 1024u;  // 4 MiB per-peer TX cap

inline bool is_link_data_usable(const LinkMetrics& m) noexcept {
    if (!m.data_ready) return false;
    if (m.state == LinkHealthState::Ready) return true;
    if (m.state == LinkHealthState::Recovering && m.active_data_slots > 0) return true;
    return false;
}

struct AdjRibKey {
    ip_stack::IpCidr prefix{};
    uint32_t path_id{0};

    bool operator==(const AdjRibKey& o) const noexcept {
        return prefix == o.prefix && path_id == o.path_id;
    }
};

struct AdjRibKeyLess {
    bool operator()(const AdjRibKey& a, const AdjRibKey& b) const noexcept {
        IpCidrLess cl;
        if (cl(a.prefix, b.prefix)) return true;
        if (cl(b.prefix, a.prefix)) return false;
        return a.path_id < b.path_id;
    }
};

struct BgpEngine::LearnedRoute {
    ip_stack::IpCidr prefix{};
    uint32_t remote_path_id{0};
    ip_stack::IpAddr next_hop{};
    std::string next_hop_link_scope;  // non-empty when `next_hop` is link-local on a PeerLink
    uint32_t local_pref{100};
    uint8_t origin{0};
    std::vector<BgpAsPathSegment> as_path;
    std::optional<uint32_t> med;
    std::optional<uint64_t> received_aigp;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;
    std::optional<uint32_t> otc;
    std::optional<ip_stack::IpAddr> originator_id;
    std::vector<ip_stack::IpAddr> cluster_list;
    ip_stack::IpAddr sender_router_id{};
    bool from_ebgp{true};
    bool from_rr_client{false};
};

struct BgpEngine::ResolvedCandidate {
    bool is_local_origin{false};
    ip_stack::IpCidr prefix{};
    uint32_t remote_path_id{0};
    uint32_t local_path_id{0};
    FibDisposition disposition{FibDisposition::Drop};
    std::string source_neighbor_id;
    std::string egress_link_name;
    std::shared_ptr<PeerLink> egress_peer_link;
    std::shared_ptr<std::atomic<bool>> egress_link_retired;
    std::optional<ip_stack::IpAddr> gateway;

    // Ranking attributes
    uint32_t local_pref{100};
    std::optional<uint64_t> received_aigp;
    std::optional<uint64_t> total_aigp;
    uint32_t as_path_len{0};
    std::vector<BgpAsPathSegment> as_path;
    uint8_t origin{0};
    std::optional<uint32_t> med;
    std::optional<uint32_t> first_as;
    bool from_ebgp{false};
    bool from_rr_client{false};
    uint64_t next_hop_cost_us{0};
    uint32_t tie_router_id{0};
    size_t cluster_list_len{0};
    std::string tie_neighbor_key;

    // Attributes preserved for export
    ip_stack::IpAddr original_next_hop{};
    std::string original_next_hop_scope;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;
    std::optional<uint32_t> otc;
    std::optional<ip_stack::IpAddr> originator_id;
    std::vector<ip_stack::IpAddr> cluster_list;
    ip_stack::IpAddr sender_router_id{};
};

struct ExportedRouteSignature {
    ip_stack::IpAddr next_hop{};
    uint8_t origin{0};
    std::vector<BgpAsPathSegment> as_path;
    std::optional<uint32_t> med;
    std::optional<uint32_t> local_pref;
    std::optional<uint64_t> aigp_metric;
    std::optional<ip_stack::IpAddr> originator_id;
    std::vector<ip_stack::IpAddr> cluster_list;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;
    std::optional<uint32_t> otc;
    bool via_mp_reach{false};

    bool operator==(const ExportedRouteSignature& o) const {
        if (next_hop != o.next_hop || origin != o.origin ||
            med != o.med || local_pref != o.local_pref ||
            aigp_metric != o.aigp_metric || originator_id != o.originator_id ||
            cluster_list != o.cluster_list || communities != o.communities ||
            large_communities != o.large_communities || otc != o.otc ||
            via_mp_reach != o.via_mp_reach || as_path.size() != o.as_path.size()) {
            return false;
        }
        for (size_t i = 0; i < as_path.size(); ++i) {
            if (as_path[i].segment_type != o.as_path[i].segment_type ||
                as_path[i].asns != o.as_path[i].asns) {
                return false;
            }
        }
        return true;
    }
};

struct BgpEngine::PendingChannelReset {
    std::shared_ptr<PeerLink> link;
    uint64_t expected_epoch{0};
};

struct BgpEngine::NeighborSession {
    struct CollidingTcpConn {
        int fd{-1};
        BgpFsmState state{BgpFsmState::Idle};
        std::optional<ip_stack::IpAddr> local_sock_ip;
        std::vector<uint8_t> rx_buf;
        std::vector<uint8_t> tx_buf;
        size_t tx_off{0};
        std::chrono::steady_clock::time_point opened_at{};
    };

    std::string id;
    std::string sort_key;
    bool is_link{true};
    bool multihop{false};

    // Link neighbor fields
    std::string link_name;
    std::shared_ptr<PeerLink> link;
    std::shared_ptr<std::atomic<bool>> link_retired{std::make_shared<std::atomic<bool>>(false)};
    LinkMetrics latest_metrics{};
    bool channel_bound{false};
    uint64_t bound_epoch{0};

    // External TCP neighbor fields
    ip_stack::IpAddr ext_peer_ip{};
    uint16_t ext_port{179};
    bool ext_passive{false};
    int tcp_fd{-1};
    bool tcp_connecting{false};
    bool tcp_is_outbound{false};
    std::optional<ip_stack::IpAddr> local_sock_ip;
    std::chrono::steady_clock::time_point connect_deadline{};
    std::chrono::steady_clock::time_point next_dial_at{};
    uint32_t dial_failures{0};
    CollidingTcpConn collision_conn{};

    // Common policy fields
    uint32_t remote_asn{0};
    uint16_t cfg_keepalive_sec{60};
    uint16_t cfg_hold_time_sec{180};
    std::vector<PrefixRule> allow_in_prefixes;
    std::vector<PrefixRule> allow_out_prefixes;
    uint32_t max_prefixes{2000};
    uint32_t local_pref{100};
    bool local_pref_explicit{false};
    std::optional<BgpRole> local_role;
    bool strict_role{false};
    bool route_reflector_client{false};
    BgpAddPathMode cfg_add_path{BgpAddPathMode::None};
    uint32_t add_path_max{4};
    std::optional<std::vector<RouteMapRule>> import_policy;
    std::optional<std::vector<RouteMapRule>> export_policy;
    bool aigp{false};
    bool telemetry_routing{false};
    bool strict_rpf{false};
    uint64_t link_cost_us{1000};
    std::optional<ip_stack::IpAddr> next_hop_v4;
    std::optional<ip_stack::IpAddr> next_hop_v6;

    // Smoothed data-plane RTT telemetry with hysteresis (never control_rtt_us)
    uint64_t ewma_data_rtt_us{0};
    uint64_t committed_data_rtt_us{0};
    std::optional<std::chrono::steady_clock::time_point> candidate_rtt_since;

    // Negotiated BGP FSM state
    BgpFsmState state{BgpFsmState::Idle};
    ip_stack::IpAddr peer_router_id{};
    uint16_t negotiated_hold_sec{180};
    uint16_t negotiated_keepalive_sec{60};
    bool neg_four_byte_asn{true};
    bool neg_extended_msg{false};
    bool neg_mp_ipv4{false};
    bool neg_mp_ipv6{false};
    bool neg_rfc8950{false};
    bool neg_link_local_nh{false};
    bool neg_add_path_rx_v4{false};
    bool neg_add_path_tx_v4{false};
    bool neg_add_path_rx_v6{false};
    bool neg_add_path_tx_v6{false};
    std::optional<BgpRole> neg_remote_role;

    std::chrono::steady_clock::time_point last_valid_bgp_rx{};
    std::chrono::steady_clock::time_point last_bgp_tx{};
    std::chrono::milliseconds keepalive_wait_dur{0};
    std::chrono::steady_clock::time_point idle_hold_until{};

    std::vector<uint8_t> rx_buf;
    std::vector<uint8_t> tx_buf;
    size_t tx_off{0};

    std::map<AdjRibKey, LearnedRoute, AdjRibKeyLess> adj_rib_in;
    size_t adj_in_v4_count{0};
    size_t adj_in_v6_count{0};
    std::map<AdjRibKey, ExportedRouteSignature, AdjRibKeyLess> adj_rib_out;

    uint64_t updates_received{0};
    uint64_t updates_sent{0};
    uint64_t notifications_sent{0};
    uint64_t notifications_received{0};
    uint64_t treat_as_withdraw_count{0};
    uint64_t attribute_discard_count{0};
    uint64_t route_leaks_rejected{0};
    uint64_t policy_rejects_in{0};
    uint64_t policy_rejects_out{0};

    uint64_t effective_hop_cost_us() const noexcept {
        if (aigp && telemetry_routing && committed_data_rtt_us > 0) {
            return committed_data_rtt_us;
        }
        return link_cost_us;
    }

    uint16_t max_message_size() const noexcept {
        return neg_extended_msg ? kBgpExtendedMaxMessage : kBgpStandardMaxMessage;
    }

    bool is_ebgp(uint32_t local_asn) const noexcept {
        return remote_asn != local_asn;
    }
};

}  // namespace kerlico::bgp
