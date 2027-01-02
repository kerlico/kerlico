#include "kerlico/bgp/engine_state.hpp"
#include "kerlico/bgp/policy.hpp"
#include "kerlico/bgp/wire_internal.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <set>

namespace kerlico::bgp {

std::optional<BgpEngine::ResolvedCandidate> BgpEngine::resolve_candidate_locked(
    const NeighborSession& sess,
    const ip_stack::IpCidr& prefix,
    const LearnedRoute& route,
    const std::map<ip_stack::IpCidr, ResolvedCandidate, IpCidrLess>* direct_nh_rib) const {
    auto make_base = [&]() {
        ResolvedCandidate rc;
        rc.is_local_origin = false;
        rc.prefix = prefix;
        rc.remote_path_id = route.remote_path_id;
        rc.source_neighbor_id = sess.id;
        rc.local_pref = route.local_pref;
        rc.received_aigp = route.received_aigp;
        rc.as_path_len = compute_as_path_length(route.as_path);
        rc.as_path = route.as_path;
        rc.origin = route.origin;
        rc.med = route.med;
        rc.first_as = first_neighbor_as(route.as_path);
        rc.from_ebgp = route.from_ebgp;
        rc.from_rr_client = route.from_rr_client;
        const ip_stack::IpAddr eff_rid = route.originator_id.value_or(route.sender_router_id);
        rc.tie_router_id = eff_rid.is_v4() ? eff_rid.to_v4_host_u32() : UINT32_MAX;
        rc.cluster_list_len = route.cluster_list.size();
        rc.tie_neighbor_key = sess.sort_key;
        rc.original_next_hop = route.next_hop;
        rc.original_next_hop_scope = route.next_hop_link_scope;
        rc.communities = route.communities;
        rc.large_communities = route.large_communities;
        rc.otc = route.otc;
        rc.originator_id = route.originator_id;
        rc.cluster_list = route.cluster_list;
        rc.sender_router_id = route.sender_router_id;
        return rc;
    };

    auto make_peer_link_candidate = [&](const NeighborSession& egress_sess)
        -> std::optional<ResolvedCandidate> {
        if (egress_sess.state != BgpFsmState::Established || !egress_sess.link ||
            egress_sess.link_retired->load(std::memory_order_acquire) ||
            !is_link_data_usable(egress_sess.latest_metrics)) {
            return std::nullopt;
        }
        auto rc = make_base();
        rc.disposition = FibDisposition::PeerLink;
        rc.egress_link_name = egress_sess.link_name;
        rc.egress_peer_link = egress_sess.link;
        rc.egress_link_retired = egress_sess.link_retired;
        rc.next_hop_cost_us = egress_sess.effective_hop_cost_us();
        if (rc.received_aigp.has_value()) {
            rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
        }
        return rc;
    };

    const bool single_hop_ebgp = sess.is_ebgp(config_.asn) && !sess.multihop;

    // A single-hop eBGP next hop must be reachable through the advertising
    // peer's link or its directly connected subnet. Do not resolve it recursively.
    if (single_hop_ebgp) {
        if (sess.is_link) {
            if (!route.next_hop_link_scope.empty() && route.next_hop_link_scope != sess.link_name) {
                return std::nullopt;
            }
            return make_peer_link_candidate(sess);
        }

        // External TCP single-hop eBGP neighbor:
        if (!route.next_hop_link_scope.empty() || !config_.tun.enabled) {
            return std::nullopt;
        }
        if (prefix.prefix > 0 && prefix.contains(route.next_hop)) {
            return std::nullopt;
        }
        if (route.next_hop != sess.ext_peer_ip) {
            // Third-party or cross-family next hop on single-hop eBGP is valid only when both
            // the peer and the advertised next hop reside directly on the same non-TUN L2
            // interface (no gateway).
            if (route_backend_ == nullptr) {
                return std::nullopt;
            }
            std::string err1;
            std::string err2;
            const auto peer_path =
                route_backend_->resolve_underlay_path(sess.ext_peer_ip, config_.tun.name, err1);
            const auto nh_path =
                route_backend_->resolve_underlay_path(route.next_hop, config_.tun.name, err2);
            if (!peer_path.has_value() || !nh_path.has_value() ||
                peer_path->gateway.has_value() || nh_path->gateway.has_value() ||
                peer_path->interface_name.empty() ||
                peer_path->interface_name != nh_path->interface_name) {
                return std::nullopt;
            }
        }
        auto rc = make_base();
        rc.disposition = FibDisposition::HostGateway;
        rc.gateway = route.next_hop;
        rc.next_hop_cost_us = sess.effective_hop_cost_us();
        if (rc.received_aigp.has_value()) {
            rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
        }
        return rc;
    }

    // Case 2: Interface-scoped link-local next hop on iBGP / multihop session.
    if (!route.next_hop_link_scope.empty()) {
        const auto lit = link_sessions_.find(route.next_hop_link_scope);
        if (lit == link_sessions_.end()) return std::nullopt;
        return make_peer_link_candidate(*lit->second);
    }

    // Case 3: iBGP / recursive numbered next-hop resolution.
    // 3a. Consult non-default (`prefix > 0`), non-self-covering prefixes legitimately accepted
    //     into the preliminary direct Loc-RIB through import policy and best-path selection.
    if (direct_nh_rib != nullptr && !(prefix.prefix > 0 && prefix.contains(route.next_hop))) {
        const ResolvedCandidate* best_nh = nullptr;
        int best_plen = 0;
        for (const auto& [nh_pfx, nh_cand] : *direct_nh_rib) {
            if (nh_cand.is_local_origin || nh_pfx.prefix <= 0 || nh_pfx == prefix) continue;
            if (nh_pfx.network.family != route.next_hop.family) continue;
            if (nh_pfx.prefix > best_plen && nh_pfx.contains(route.next_hop)) {
                best_plen = nh_pfx.prefix;
                best_nh = &nh_cand;
            }
        }
        if (best_nh != nullptr) {
            if (best_nh->disposition == FibDisposition::PeerLink && best_nh->egress_peer_link) {
                if (best_nh->egress_link_retired &&
                    best_nh->egress_link_retired->load(std::memory_order_acquire)) {
                    return std::nullopt;
                }
                auto rc = make_base();
                rc.disposition = FibDisposition::PeerLink;
                rc.egress_link_name = best_nh->egress_link_name;
                rc.egress_peer_link = best_nh->egress_peer_link;
                rc.egress_link_retired = best_nh->egress_link_retired;
                rc.next_hop_cost_us = best_nh->next_hop_cost_us;
                if (rc.received_aigp.has_value()) {
                    rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
                }
                return rc;
            }
            if (best_nh->disposition == FibDisposition::HostGateway && config_.tun.enabled) {
                auto rc = make_base();
                rc.disposition = FibDisposition::HostGateway;
                rc.gateway = best_nh->gateway;
                rc.next_hop_cost_us = best_nh->next_hop_cost_us;
                if (rc.received_aigp.has_value()) {
                    rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
                }
                return rc;
            }
        }
    }

    // Only an internal peer can establish ownership of a numbered next hop
    // by advertising it directly or by matching the router ID.
    if (!route.from_ebgp) {
        for (const auto& other_sp : sessions_) {
            if (other_sp.get() == &sess || !other_sp->is_link ||
                other_sp->is_ebgp(config_.asn) ||
                other_sp->state != BgpFsmState::Established) {
                continue;
            }
            bool matches_other_ibgp =
                (other_sp->peer_router_id.valid() && other_sp->peer_router_id == route.next_hop);
            if (!matches_other_ibgp) {
                for (const auto& [opfx, olr] : other_sp->adj_rib_in) {
                    (void)opfx;
                    if (olr.next_hop_link_scope.empty() &&
                        !olr.originator_id.has_value() &&
                        olr.cluster_list.empty() &&
                        olr.next_hop == route.next_hop) {
                        matches_other_ibgp = true;
                        break;
                    }
                }
            }
            if (matches_other_ibgp) {
                return make_peer_link_candidate(*other_sp);
            }
        }
    }

    // 3c. Direct iBGP PeerLink fallback (when no distinct downstream iBGP link owns `next_hop`).
    if (sess.is_link &&
        (!sess.next_hop_v4.has_value() || route.next_hop != *sess.next_hop_v4)) {
        // In Pass 1 (`direct_nh_rib == nullptr`), defer reflected routes (`originator_id` or
        // `cluster_list` present) until Pass 2 so direct routes populate `direct_nh_rib` first.
        if (direct_nh_rib == nullptr &&
            (route.originator_id.has_value() || !route.cluster_list.empty())) {
            return std::nullopt;
        }
        return make_peer_link_candidate(sess);
    }

    // Case 4: External BGP numbered next hop -> requires local TUN delivery (`tun.enabled`)
    // and an independent underlay host gateway (never resolving solely through the overlay).
    if (!config_.tun.enabled) {
        return std::nullopt;
    }
    if (prefix.prefix > 0 && prefix.contains(route.next_hop)) {
        return std::nullopt;
    }
    const bool is_direct_ext_peer = (!sess.is_link && route.next_hop == sess.ext_peer_ip);
    if (!is_direct_ext_peer) {
        if (direct_nh_rib == nullptr && !route.from_ebgp) {
            // Defer recursive external iBGP next-hop lookup until Pass 2 checks `direct_nh_rib`.
            return std::nullopt;
        }
        if (route_backend_ != nullptr) {
            std::string err;
            auto upath = route_backend_->resolve_underlay_path(
                route.next_hop, config_.tun.name, err);
            if (!upath.has_value()) return std::nullopt;
        } else {
            return std::nullopt;
        }
    }

    auto rc = make_base();
    rc.disposition = FibDisposition::HostGateway;
    rc.gateway = route.next_hop;
    rc.next_hop_cost_us = sess.effective_hop_cost_us();
    if (rc.received_aigp.has_value()) {
        rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
    }
    return rc;
}

namespace {

int compare_pre_med(const auto& a, const auto& b) noexcept {
    if (a.is_local_origin != b.is_local_origin) {
        return a.is_local_origin ? -1 : 1;  // -1 means `a` is better
    }
    if (a.local_pref != b.local_pref) {
        return (a.local_pref > b.local_pref) ? -1 : 1;  // higher LOCAL_PREF wins
    }
    if (a.total_aigp.has_value() != b.total_aigp.has_value()) {
        return a.total_aigp.has_value() ? -1 : 1;  // RFC 7311 §3.3.1: AIGP beats non-AIGP
    }
    if (a.total_aigp.has_value() && *a.total_aigp != *b.total_aigp) {
        return (*a.total_aigp < *b.total_aigp) ? -1 : 1;  // lower AIGP cost wins
    }
    if (a.as_path_len != b.as_path_len) {
        return (a.as_path_len < b.as_path_len) ? -1 : 1;  // shorter AS_PATH wins
    }
    if (a.origin != b.origin) {
        return (a.origin < b.origin) ? -1 : 1;  // lower ORIGIN (IGP < EGP < INCOMPLETE) wins
    }
    return 0;
}

bool better_post_med(const auto& a, const auto& b) noexcept {
    if (a.from_ebgp != b.from_ebgp) return a.from_ebgp;  // eBGP over iBGP
    if (a.next_hop_cost_us != b.next_hop_cost_us) {
        return a.next_hop_cost_us < b.next_hop_cost_us;  // lower next-hop cost
    }
    if (a.tie_router_id != b.tie_router_id) {
        return a.tie_router_id < b.tie_router_id;  // lower BGP Identifier / ORIGINATOR_ID
    }
    if (a.cluster_list_len != b.cluster_list_len) {
        return a.cluster_list_len < b.cluster_list_len;  // shorter CLUSTER_LIST
    }
    if (a.tie_neighbor_key != b.tie_neighbor_key) {
        return a.tie_neighbor_key < b.tie_neighbor_key;  // deterministic neighbor address
    }
    return a.remote_path_id < b.remote_path_id;  // deterministic ADD-PATH tie-break
}

}  // namespace

void BgpEngine::recompute_routing_locked() {
    routing_dirty_ = false;
    std::map<ip_stack::IpCidr, std::vector<ResolvedCandidate>, IpCidrLess> local_origins_by_prefix;

    // 1. Originate `config_.networks` while local delivery (`tun.enabled` or
    //    `forward_client_enabled`) is active.
    if (config_.has_local_delivery()) {
        for (const auto& raw_net : config_.networks) {
            const ip_stack::IpCidr net = canonicalize_cidr(raw_net);
            if (!net.network.valid() || is_bogon_or_reserved_nlri(net)) continue;
            ResolvedCandidate rc;
            rc.is_local_origin = true;
            rc.prefix = net;
            rc.remote_path_id = 0;
            rc.local_path_id = 1;
            rc.disposition = FibDisposition::LocalTun;
            rc.local_pref = UINT32_MAX;
            rc.received_aigp = 0;
            rc.total_aigp = 0;
            rc.as_path_len = 0;
            rc.origin = 0;  // IGP
            rc.from_ebgp = false;
            rc.next_hop_cost_us = 0;
            rc.tie_router_id = config_.router_id.to_v4_host_u32();
            local_origins_by_prefix[net].push_back(std::move(rc));
        }
    }

    auto extract_best_index = [](const std::vector<ResolvedCandidate>& pool,
                                 const std::vector<uint8_t>& used,
                                 std::map<uint32_t, uint32_t>* min_med_out) -> size_t {
        size_t best_pre = pool.size();
        for (size_t i = 0; i < pool.size(); ++i) {
            if (used[i]) continue;
            if (best_pre == pool.size() || compare_pre_med(pool[i], pool[best_pre]) < 0) {
                best_pre = i;
            }
        }
        if (best_pre == pool.size()) return pool.size();

        std::vector<size_t> tied_idx;
        for (size_t i = 0; i < pool.size(); ++i) {
            if (!used[i] && compare_pre_med(pool[i], pool[best_pre]) == 0) {
                tied_idx.push_back(i);
            }
        }

        // Order-independent same-neighbor-AS MED filtering (RFC 4271 §9.1.2.2: missing MED == 0).
        std::map<uint32_t, uint32_t> min_med_by_as;
        for (size_t idx : tied_idx) {
            const auto& c = pool[idx];
            if (c.first_as.has_value()) {
                const uint32_t m = c.med.value_or(0);
                const auto it = min_med_by_as.find(*c.first_as);
                if (it == min_med_by_as.end() || m < it->second) {
                    min_med_by_as[*c.first_as] = m;
                }
            }
        }
        if (min_med_out != nullptr) {
            *min_med_out = min_med_by_as;
        }

        size_t win_idx = pool.size();
        for (size_t idx : tied_idx) {
            const auto& c = pool[idx];
            if (c.first_as.has_value() && c.med.value_or(0) > min_med_by_as[*c.first_as]) {
                continue;
            }
            if (win_idx == pool.size() || better_post_med(c, pool[win_idx])) {
                win_idx = idx;
            }
        }
        return win_idx;
    };

    // 2a. Pass 1: build direct non-default Loc-RIB winners so recursive iBGP next hops can only
    //     resolve onto an eBGP PeerLink if that covering prefix legitimately won Loc-RIB.
    std::map<ip_stack::IpCidr, std::vector<ResolvedCandidate>, IpCidrLess> direct_cands =
        local_origins_by_prefix;
    std::set<std::pair<std::string, uint32_t>> active_path_keys;
    for (const auto& sp : sessions_) {
        if (sp->state != BgpFsmState::Established) continue;
        for (const auto& [akey, lr] : sp->adj_rib_in) {
            active_path_keys.emplace(sp->id, lr.remote_path_id);
            auto resolved = resolve_candidate_locked(*sp, akey.prefix, lr, nullptr);
            if (resolved.has_value()) {
                direct_cands[akey.prefix].push_back(std::move(*resolved));
            }
        }
    }

    // Prune retired `(source_neighbor_id, remote_path_id)` entries so ADD-PATH `remote_path_id`
    // churn cannot accumulate unbounded memory past `max_prefixes`.
    for (auto it = local_path_ids_.begin(); it != local_path_ids_.end();) {
        if (active_path_keys.find(it->first) == active_path_keys.end()) {
            it = local_path_ids_.erase(it);
        } else {
            ++it;
        }
    }
    if (local_path_ids_.empty()) {
        next_local_path_id_ = 2;
        local_path_id_wrapped_ = false;
    }

    std::map<ip_stack::IpCidr, ResolvedCandidate, IpCidrLess> direct_nh_rib;
    for (const auto& [pfx, pool] : direct_cands) {
        if (pool.empty() || pfx.prefix <= 0) continue;
        std::vector<uint8_t> used(pool.size(), 0);
        const size_t win = extract_best_index(pool, used, nullptr);
        if (win < pool.size() && !pool[win].is_local_origin) {
            direct_nh_rib.emplace(pfx, pool[win]);
        }
    }

    // 2b. Pass 2: resolve all learned routes across Established sessions using `direct_nh_rib`.
    std::map<ip_stack::IpCidr, std::vector<ResolvedCandidate>, IpCidrLess> candidates_by_prefix =
        std::move(local_origins_by_prefix);
    for (const auto& sp : sessions_) {
        if (sp->state != BgpFsmState::Established) continue;
        for (const auto& [akey, lr] : sp->adj_rib_in) {
            auto resolved = resolve_candidate_locked(*sp, akey.prefix, lr, &direct_nh_rib);
            if (resolved.has_value()) {
                resolved->local_path_id = allocate_local_path_id_locked(sp->id, lr.remote_path_id);
                candidates_by_prefix[akey.prefix].push_back(std::move(*resolved));
            }
        }
    }

    // 3. Best-path ranking + Multi-Peer ECMP (`config_.max_paths`) selection per prefix.
    loc_rib_.clear();
    ranked_rib_.clear();
    ecmp_links_rib_.clear();
    std::map<ip_stack::IpCidr, std::vector<FibEcmpNextHop>, IpCidrLess> ecmp_legs_by_prefix;

    const uint32_t eff_max_paths = std::clamp<uint32_t>(config_.max_paths, 1, 64);

    for (auto& [pfx, cands] : candidates_by_prefix) {
        if (cands.empty()) continue;

        std::vector<uint8_t> used(cands.size(), 0);
        std::map<uint32_t, uint32_t> top_tier_min_med;
        std::vector<ResolvedCandidate> ranked;
        ranked.reserve(cands.size());

        for (size_t step = 0; step < cands.size(); ++step) {
            const size_t win =
                extract_best_index(cands, used, (step == 0) ? &top_tier_min_med : nullptr);
            if (win == cands.size()) break;
            used[win] = 1;
            ranked.push_back(cands[win]);
        }
        if (ranked.empty()) continue;

        const ResolvedCandidate& winner = ranked.front();
        loc_rib_.emplace(pfx, winner);

        if (winner.disposition == FibDisposition::PeerLink && winner.egress_peer_link) {
            std::vector<FibEcmpNextHop> legs;
            std::vector<std::string> leg_names;
            std::set<std::string> seen_links;
            for (const auto& cand : ranked) {
                if (legs.size() >= eff_max_paths) break;
                if (cand.disposition != FibDisposition::PeerLink || !cand.egress_peer_link) {
                    continue;
                }
                if (compare_pre_med(cand, winner) != 0) continue;
                if (cand.from_ebgp != winner.from_ebgp) continue;
                if (cand.next_hop_cost_us != winner.next_hop_cost_us) continue;
                if (cand.first_as.has_value()) {
                    const auto mit = top_tier_min_med.find(*cand.first_as);
                    if (mit != top_tier_min_med.end() && cand.med.value_or(0) > mit->second) {
                        continue;
                    }
                }
                if (!seen_links.insert(cand.egress_link_name).second) continue;

                FibEcmpNextHop leg;
                leg.neighbor_name = cand.egress_link_name;
                leg.peer_link = cand.egress_peer_link;
                leg.link_retired = cand.egress_link_retired;
                legs.push_back(std::move(leg));
                leg_names.push_back(cand.egress_link_name);
            }
            ecmp_legs_by_prefix.emplace(pfx, std::move(legs));
            ecmp_links_rib_.emplace(pfx, std::move(leg_names));
        }

        ranked_rib_.emplace(pfx, std::move(ranked));
    }

    // 4. Build and atomically publish immutable `FibSnapshot`.
    auto snap = std::make_shared<FibSnapshot>();

    std::optional<ip_stack::IpAddr> icmp_v4;
    std::optional<ip_stack::IpAddr> icmp_v6;
    if (config_.has_local_delivery()) {
        for (const auto& addr_cidr : config_.effective_local_addresses()) {
            if (!addr_cidr.network.valid()) continue;
            if (addr_cidr.network.is_v4() && !icmp_v4.has_value()) {
                icmp_v4 = addr_cidr.network;
            } else if (addr_cidr.network.is_v6() &&
                       !is_link_local_v6(addr_cidr.network) &&
                       !icmp_v6.has_value()) {
                icmp_v6 = addr_cidr.network;
            }

            // Local interface host `/32` or `/128` route + connected subnet.
            FibRouteEntry host_entry;
            host_entry.disposition = FibDisposition::LocalTun;
            host_entry.prefix =
                ip_stack::IpCidr{addr_cidr.network, addr_cidr.network.is_v4() ? 32 : 128};
            snap->add_route(std::move(host_entry));

            const ip_stack::IpCidr sub = canonicalize_cidr(addr_cidr);
            if (sub.prefix < (sub.network.is_v4() ? 32 : 128)) {
                FibRouteEntry sub_entry;
                sub_entry.disposition = FibDisposition::LocalTun;
                sub_entry.prefix = sub;
                snap->add_route(std::move(sub_entry));
            }
        }
    }
    snap->set_icmp_sources(icmp_v4, icmp_v6);

    std::vector<DesiredOverlayRoute> desired_host_routes;
    for (const auto& [pfx, best] : loc_rib_) {
        FibRouteEntry fe;
        fe.disposition = best.disposition;
        fe.prefix = pfx;
        fe.neighbor_name = best.egress_link_name;
        fe.peer_link = best.egress_peer_link;
        fe.link_retired = best.egress_link_retired;
        if (const auto lit = ecmp_legs_by_prefix.find(pfx); lit != ecmp_legs_by_prefix.end()) {
            fe.ecmp_legs = lit->second;
        }
        fe.gateway = best.gateway;
        snap->add_route(std::move(fe));

        // Export non-default learned routes to KernelRouteSync; 0.0.0.0/0 and ::/0 remain inside
        // user-space FibSnapshot without ever touching the host OS default gateway.
        if (!best.is_local_origin && pfx.prefix > 0) {
            DesiredOverlayRoute dor;
            dor.prefix = pfx;
            dor.resolves_to_peer = (best.disposition == FibDisposition::PeerLink);
            dor.gateway = (best.disposition == FibDisposition::HostGateway)
                              ? best.gateway
                              : std::nullopt;
            dor.egress_interface =
                (best.disposition == FibDisposition::PeerLink) ? config_.tun.name : std::string{};
            desired_host_routes.push_back(std::move(dor));
        }
    }

    // Populate per-neighbor ingress source-address validation tables (including accepted
    // alternate paths in `adj_rib_in` so asymmetric routing works when `strict_rpf == false`).
    for (const auto& sp : sessions_) {
        if (!sp->is_link) continue;
        NeighborIngressPolicy pol;
        pol.strict_rpf = sp->strict_rpf;
        pol.allow_in_prefixes = sp->allow_in_prefixes;
        if (sp->link) {
            pol.is_datagram_transport = sp->link->is_datagram_transport();
            pol.link_mtu = sp->link->effective_mtu();
            pol.peer_link = sp->link;
        }
        if (sp->state == BgpFsmState::Established && sp->link &&
            !sp->link_retired->load(std::memory_order_acquire) &&
            is_link_data_usable(sp->latest_metrics)) {
            int32_t idx = 0;
            std::optional<ip_stack::IpCidr> prev_pfx;
            for (const auto& [akey, alr] : sp->adj_rib_in) {
                (void)alr;
                if (prev_pfx.has_value() && *prev_pfx == akey.prefix) continue;
                prev_pfx = akey.prefix;
                if (akey.prefix.network.is_v4()) {
                    pol.accepted_v4.insert(akey.prefix, idx++);
                } else if (akey.prefix.network.is_v6()) {
                    pol.accepted_v6.insert(akey.prefix, idx++);
                }
            }
        }
        snap->set_neighbor_ingress(sp->link_name, std::move(pol));
    }

    fib_router_->publish_snapshot(std::move(snap));

    if (route_sync_ != nullptr) {
        (void)route_sync_->reconcile(desired_host_routes);
    }
}

void BgpEngine::sync_all_exports_locked() {
    for (auto& sp : sessions_) {
        if (sp->state == BgpFsmState::Established) {
            sync_neighbor_exports_locked(*sp);
        }
    }
}

void BgpEngine::sync_neighbor_exports_locked(NeighborSession& target) {
    if (target.state != BgpFsmState::Established) return;

    // Do not advertise reachability across a PeerLink that lacks usable data capacity.
    const bool target_link_usable =
        !target.is_link ||
        (target.link && !target.link_retired->load(std::memory_order_acquire) &&
         is_link_data_usable(target.latest_metrics));

    const bool target_is_ebgp = (target.remote_asn != config_.asn);
    std::map<AdjRibKey, ExportedRouteSignature, AdjRibKeyLess> desired_out;

    if (target_link_usable && !target.allow_out_prefixes.empty()) {
        for (const auto& [pfx, ranked_cands] : ranked_rib_) {
            if (ranked_cands.empty()) continue;

            // Family capability guard.
            if (pfx.network.is_v6() && !target.neg_mp_ipv6) continue;

            // Explicit export allowlist & bogon guard.
            if (!prefix_list_allows(target.allow_out_prefixes, pfx)) continue;
            if (is_bogon_or_reserved_nlri(pfx)) continue;

            const bool use_add_path_tx =
                pfx.network.is_v4() ? target.neg_add_path_tx_v4 : target.neg_add_path_tx_v6;
            const size_t max_candidates_to_inspect =
                use_add_path_tx ? ranked_cands.size() : size_t(1);
            const size_t max_paths_to_export =
                use_add_path_tx ? static_cast<size_t>(std::clamp<uint32_t>(target.add_path_max, 1, 64))
                                : size_t(1);
            size_t exported_for_prefix = 0;

            for (size_t cidx = 0;
                 cidx < max_candidates_to_inspect && exported_for_prefix < max_paths_to_export;
                 ++cidx) {
                const ResolvedCandidate& best = ranked_cands[cidx];

                // Pure transit router suppresses any route it cannot forward.
                if (best.disposition == FibDisposition::Drop) continue;
                if (!config_.has_local_delivery() &&
                    best.disposition != FibDisposition::PeerLink) {
                    continue;
                }

                // Split horizon: never export a route back to the neighbor it was learned from.
                if (!best.is_local_origin && best.source_neighbor_id == target.id) continue;

                // iBGP mesh & RFC 4456 Route Reflection rules.
                const bool learned_from_ibgp = (!best.is_local_origin && !best.from_ebgp);
                const bool is_reflecting = (learned_from_ibgp && !target_is_ebgp);
                if (learned_from_ibgp && !target_is_ebgp) {
                    if (!best.from_rr_client && !target.route_reflector_client) {
                        continue;  // non-client iBGP -> non-client iBGP: do not reflect
                    }
                }

                // RFC 1997 (NO_EXPORT / NO_ADVERTISE / NO_EXPORT_SUBCONFED) & RFC 3765 (NOPEER).
                bool suppress_by_community = false;
                for (uint32_t comm : best.communities) {
                    if (comm == kBgpCommunityNoAdvertise) {
                        suppress_by_community = true;
                        break;
                    }
                    if (target_is_ebgp &&
                        (comm == kBgpCommunityNoExport ||
                         comm == kBgpCommunityNoExportSubconfed)) {
                        suppress_by_community = true;
                        break;
                    }
                    if (target_is_ebgp && comm == kBgpCommunityNoPeer &&
                        target.local_role.has_value()) {
                        const BgpRole target_remote = implied_remote_bgp_role(*target.local_role);
                        if (target_remote == BgpRole::Peer ||
                            target_remote == BgpRole::Rs ||
                            target_remote == BgpRole::RsClient) {
                            suppress_by_community = true;
                            break;
                        }
                    }
                }
                if (suppress_by_community) continue;

                // RFC 9234 §5 Egress OTC leak prevention and stamping (IPv4/IPv6 Unicast).
                std::optional<uint32_t> export_otc = best.otc;
                if (target_is_ebgp && target.local_role.has_value()) {
                    const BgpRole target_remote = implied_remote_bgp_role(*target.local_role);
                    // Egress (2): never propagate an OTC-marked route to Providers, Peers, or RSes.
                    if (export_otc.has_value() &&
                        (target_remote == BgpRole::Provider ||
                         target_remote == BgpRole::Peer ||
                         target_remote == BgpRole::Rs)) {
                        continue;
                    }
                    // Egress (1): stamp OTC = local ASN when advertising to Customer, Peer, or RS-Client.
                    if (!export_otc.has_value() &&
                        (target_remote == BgpRole::Customer ||
                         target_remote == BgpRole::Peer ||
                         target_remote == BgpRole::RsClient)) {
                        export_otc = config_.asn;
                    }
                }

                // Determine export Next Hop & whether next-hop-self rewrite applies:
                // Never export an interface-scoped / link-local next hop unchanged to another peer.
                const bool orig_nh_is_scoped =
                    !best.original_next_hop_scope.empty() ||
                    is_link_local_v6(best.original_next_hop);
                const bool rewrite_nh_to_self =
                    best.is_local_origin || target_is_ebgp || orig_nh_is_scoped ||
                    (pfx.network.is_v4() && target.next_hop_v4.has_value()) ||
                    (pfx.network.is_v6() && target.next_hop_v6.has_value());

                std::optional<ip_stack::IpAddr> export_nh;
                bool via_mp_reach = pfx.network.is_v6();

                if (!rewrite_nh_to_self) {
                    // Preserving numbered original next hop on iBGP / route reflection:
                    if (pfx.network.is_v4() && best.original_next_hop.is_v6()) {
                        if (!target.neg_rfc8950) continue;
                        via_mp_reach = true;
                    }
                    export_nh = best.original_next_hop;
                } else if (pfx.network.is_v4()) {
                    if (target.next_hop_v4.has_value()) {
                        export_nh = *target.next_hop_v4;
                        via_mp_reach = false;
                    } else if (target.is_link && target.neg_rfc8950) {
                        if (target.next_hop_v6.has_value() &&
                            (!is_link_local_v6(*target.next_hop_v6) || target.neg_link_local_nh)) {
                            export_nh = *target.next_hop_v6;
                            via_mp_reach = true;
                        } else if (target.neg_link_local_nh && local_vll_.valid()) {
                            export_nh = local_vll_;
                            via_mp_reach = true;
                        }
                    } else if (!target.is_link && target.local_sock_ip.has_value() &&
                               target.local_sock_ip->is_v4()) {
                        export_nh = *target.local_sock_ip;
                        via_mp_reach = false;
                    } else if (target.next_hop_v6.has_value() && target.neg_rfc8950 &&
                               (!is_link_local_v6(*target.next_hop_v6) ||
                                target.neg_link_local_nh)) {
                        export_nh = *target.next_hop_v6;
                        via_mp_reach = true;
                    } else if (!target.is_link && target.neg_rfc8950 &&
                               target.local_sock_ip.has_value() &&
                               target.local_sock_ip->is_v6() &&
                               (!is_link_local_v6(*target.local_sock_ip) ||
                                target.neg_link_local_nh)) {
                        export_nh = *target.local_sock_ip;
                        via_mp_reach = true;
                    }
                } else {  // IPv6 NLRI
                    if (target.next_hop_v6.has_value()) {
                        if (!is_link_local_v6(*target.next_hop_v6) || target.neg_link_local_nh) {
                            export_nh = *target.next_hop_v6;
                        }
                    } else if (target.is_link && target.neg_link_local_nh && local_vll_.valid()) {
                        export_nh = local_vll_;
                    } else if (!target.is_link && target.local_sock_ip.has_value() &&
                               target.local_sock_ip->is_v6() &&
                               (!is_link_local_v6(*target.local_sock_ip) ||
                                target.neg_link_local_nh)) {
                        export_nh = *target.local_sock_ip;
                    }
                    via_mp_reach = true;
                }

                // Suppress advertisement if no valid next hop exists for this family on `target`.
                if (!export_nh.has_value() || is_invalid_bgp_next_hop_addr(*export_nh)) {
                    continue;
                }

                // RFC 4456 Route Reflection loop check before policy evaluation
                std::optional<ip_stack::IpAddr> export_orig_id;
                std::vector<ip_stack::IpAddr> export_cluster_list;
                if (is_reflecting) {
                    const ip_stack::IpAddr orig_id =
                        best.originator_id.value_or(best.sender_router_id);
                    if (target.peer_router_id.valid() && orig_id == target.peer_router_id) {
                        continue;  // Do not reflect back to the route's originator.
                    }
                    export_orig_id = orig_id;
                    export_cluster_list.push_back(config_.router_id);
                    export_cluster_list.insert(export_cluster_list.end(),
                                               best.cluster_list.begin(),
                                               best.cluster_list.end());
                } else if (!target_is_ebgp && !best.is_local_origin) {
                    export_orig_id = best.originator_id;
                    export_cluster_list = best.cluster_list;
                }

                // Base AIGP before policy mutation
                std::optional<uint64_t> base_aigp;
                if (target.aigp) {
                    if (best.is_local_origin) {
                        base_aigp = 0;
                    } else if (rewrite_nh_to_self && best.total_aigp.has_value()) {
                        base_aigp = *best.total_aigp;
                    } else if (!rewrite_nh_to_self && best.received_aigp.has_value()) {
                        base_aigp = *best.received_aigp;
                    }
                }

                RouteMapMutableRoute mut;
                mut.local_pref = best.is_local_origin ? uint32_t(100) : best.local_pref;
                mut.med = best.med;
                mut.med_explicitly_set = false;
                mut.origin = best.origin;
                mut.as_path = best.as_path;
                mut.communities = best.communities;
                mut.large_communities = best.large_communities;
                mut.aigp_metric = base_aigp;
                mut.otc = export_otc;

                if (target.export_policy.has_value()) {
                    if (!apply_route_map(*target.export_policy, RouteMapDirection::Export,
                                         config_.asn, target.remote_asn, pfx, mut)) {
                        ++target.policy_rejects_out;
                        continue;
                    }
                }

                ExportedRouteSignature sig;
                sig.next_hop = *export_nh;
                sig.via_mp_reach = via_mp_reach;
                sig.origin = mut.origin;
                sig.communities = std::move(mut.communities);
                sig.large_communities = std::move(mut.large_communities);
                sig.otc = export_otc;
                sig.originator_id = export_orig_id;
                sig.cluster_list = std::move(export_cluster_list);

                // AS_PATH construction (policy prepends + standard 1-hop eBGP prepend)
                sig.as_path = std::move(mut.as_path);
                if (target_is_ebgp) {
                    if (!sig.as_path.empty() && sig.as_path.front().segment_type == 2 &&
                        sig.as_path.front().asns.size() < 255) {
                        sig.as_path.front().asns.insert(sig.as_path.front().asns.begin(),
                                                        config_.asn);
                    } else {
                        BgpAsPathSegment lead;
                        lead.segment_type = 2;
                        lead.asns.push_back(config_.asn);
                        sig.as_path.insert(sig.as_path.begin(), std::move(lead));
                    }
                }

                // LOCAL_PREF & MED
                if (!target_is_ebgp) {
                    sig.local_pref = mut.local_pref;
                    sig.med = mut.med;
                } else if (mut.med_explicitly_set) {
                    // Explicit outbound `setMed` emits MED on eBGP for inbound TE toward peer AS.
                    sig.med = mut.med;
                }

                // RFC 7311 AIGP export: suppress when disabled on target neighbor.
                if (target.aigp) {
                    sig.aigp_metric = mut.aigp_metric;
                }

                const uint32_t wire_path_id = use_add_path_tx ? best.local_path_id : uint32_t(0);
                desired_out.emplace(AdjRibKey{pfx, wire_path_id}, std::move(sig));
                ++exported_for_prefix;
            }
        }
    }

    BgpSessionEncodeParams enc_params;
    enc_params.is_ebgp = target_is_ebgp;
    enc_params.four_byte_asn = target.neg_four_byte_asn;
    enc_params.extended_message = target.neg_extended_msg;
    enc_params.add_path_ipv4 = target.neg_add_path_tx_v4;
    enc_params.add_path_ipv6 = target.neg_add_path_tx_v6;

    // 1. Emit withdrawals for `(prefix, path_id)` entries in `target.adj_rib_out` missing from `desired_out`.
    std::vector<BgpNlriEntry> withdraw_classic_v4;
    std::vector<BgpNlriEntry> withdraw_mp_v4;
    std::vector<BgpNlriEntry> withdraw_mp_v6;

    for (auto it = target.adj_rib_out.begin(); it != target.adj_rib_out.end();) {
        if (desired_out.find(it->first) == desired_out.end()) {
            const BgpNlriEntry entry{it->first.path_id, it->first.prefix};
            if (it->first.prefix.network.is_v6()) {
                withdraw_mp_v6.push_back(entry);
            } else if (it->second.via_mp_reach) {
                withdraw_mp_v4.push_back(entry);
            } else {
                withdraw_classic_v4.push_back(entry);
            }
            it = target.adj_rib_out.erase(it);
        } else {
            ++it;
        }
    }

    auto append_withdraw_batches = [&](const std::vector<BgpNlriEntry>& classic_v4,
                                       const std::vector<BgpNlriEntry>& mp_v4,
                                       const std::vector<BgpNlriEntry>& mp_v6) {
        if (!classic_v4.empty() || !mp_v6.empty()) {
            const auto frames =
                encode_bgp_withdraw_updates(classic_v4, mp_v6, kAfiIpv6, enc_params);
            const auto now_tx = std::chrono::steady_clock::now();
            for (const auto& msg : frames) {
                target.tx_buf.insert(target.tx_buf.end(), msg.begin(), msg.end());
                target.last_bgp_tx = now_tx;
                ++target.updates_sent;
            }
        }
        if (!mp_v4.empty()) {
            const auto frames = encode_bgp_withdraw_updates({}, mp_v4, kAfiIpv4, enc_params);
            const auto now_tx = std::chrono::steady_clock::now();
            for (const auto& msg : frames) {
                target.tx_buf.insert(target.tx_buf.end(), msg.begin(), msg.end());
                target.last_bgp_tx = now_tx;
                ++target.updates_sent;
            }
        }
    };

    append_withdraw_batches(withdraw_classic_v4, withdraw_mp_v4, withdraw_mp_v6);

    // 2. Emit announcements for new or changed `(prefix, path_id)` entries in `desired_out`.
    //    If a replacement UPDATE exceeds `target.max_message_size()` (or `4096 B` standard limit)
    //    and cannot be advertised, withdraw the previously advertised `adj_rib_out` entry so
    //    stale routes never linger on the peer.
    std::vector<BgpNlriEntry> fallback_withdraw_classic_v4;
    std::vector<BgpNlriEntry> fallback_withdraw_mp_v4;
    std::vector<BgpNlriEntry> fallback_withdraw_mp_v6;

    for (const auto& [key, sig] : desired_out) {
        if (target.tx_buf.size() - target.tx_off > kMaxSessionTxBufferBytes) {
            flush_session_tx(target);
            if (target.state != BgpFsmState::Established) {
                return;
            }
        }
        const auto prev = target.adj_rib_out.find(key);
        if (prev != target.adj_rib_out.end() && prev->second == sig) {
            continue;
        }

        BgpUpdateAttributes attrs;
        attrs.origin = sig.origin;
        attrs.as_path = sig.as_path;
        attrs.med = sig.med;
        attrs.local_pref = sig.local_pref;
        attrs.communities = sig.communities;
        attrs.large_communities = sig.large_communities;
        attrs.otc = sig.otc;
        attrs.originator_id = sig.originator_id;
        attrs.cluster_list = sig.cluster_list;
        attrs.aigp_metric = sig.aigp_metric;
        attrs.nlri_path_id = key.path_id;

        std::vector<ip_stack::IpCidr> classic_nlri;
        if (sig.via_mp_reach) {
            attrs.mp_next_hop = sig.next_hop;
            attrs.mp_reach_afi = key.prefix.network.is_v4() ? kAfiIpv4 : kAfiIpv6;
            attrs.mp_reach_nlri.push_back(key.prefix);
            attrs.mp_reach_paths.push_back(BgpNlriEntry{key.path_id, key.prefix});
        } else {
            attrs.next_hop_v4 = sig.next_hop;
            classic_nlri.push_back(key.prefix);
        }

        const auto msg = encode_bgp_update({}, {}, 0, attrs, classic_nlri, enc_params);
        if (!msg.empty() && msg.size() <= target.max_message_size()) {
            target.tx_buf.insert(target.tx_buf.end(), msg.begin(), msg.end());
            target.last_bgp_tx = std::chrono::steady_clock::now();
            ++target.updates_sent;
            target.adj_rib_out[key] = sig;
        } else if (prev != target.adj_rib_out.end()) {
            const BgpNlriEntry entry{key.path_id, key.prefix};
            if (key.prefix.network.is_v6()) {
                fallback_withdraw_mp_v6.push_back(entry);
            } else if (prev->second.via_mp_reach) {
                fallback_withdraw_mp_v4.push_back(entry);
            } else {
                fallback_withdraw_classic_v4.push_back(entry);
            }
            target.adj_rib_out.erase(prev);
        }
    }

    append_withdraw_batches(fallback_withdraw_classic_v4,
                            fallback_withdraw_mp_v4,
                            fallback_withdraw_mp_v6);
}

std::vector<NeighborStatusSnapshot> BgpEngine::neighbor_snapshots() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NeighborStatusSnapshot> out;
    out.reserve(sessions_.size());
    for (const auto& sp : sessions_) {
        NeighborStatusSnapshot ns;
        ns.id = sp->id;
        ns.link_name = sp->link_name;
        ns.remote_address = sp->is_link ? std::string{} : sp->ext_peer_ip.to_string();
        ns.remote_asn = sp->remote_asn;
        ns.fsm_state = sp->state;
        ns.is_link_neighbor = sp->is_link;
        ns.link_data_ready = sp->is_link && is_link_data_usable(sp->latest_metrics);
        ns.local_role = sp->local_role;
        ns.negotiated_remote_role = sp->neg_remote_role;
        ns.strict_role = sp->strict_role;
        ns.add_path_rx_v4 = sp->neg_add_path_rx_v4;
        ns.add_path_tx_v4 = sp->neg_add_path_tx_v4;
        ns.add_path_rx_v6 = sp->neg_add_path_rx_v6;
        ns.add_path_tx_v6 = sp->neg_add_path_tx_v6;
        ns.channel_epoch = sp->bound_epoch;
        ns.effective_hop_cost_us = sp->effective_hop_cost_us();
        ns.accepted_prefixes_v4 = sp->adj_in_v4_count;
        ns.accepted_prefixes_v6 = sp->adj_in_v6_count;
        ns.exported_prefixes = sp->adj_rib_out.size();
        ns.updates_received = sp->updates_received;
        ns.updates_sent = sp->updates_sent;
        ns.notifications_sent = sp->notifications_sent;
        ns.notifications_received = sp->notifications_received;
        ns.treat_as_withdraw_count = sp->treat_as_withdraw_count;
        ns.attribute_discard_count = sp->attribute_discard_count;
        ns.route_leaks_rejected = sp->route_leaks_rejected;
        ns.policy_rejects_in = sp->policy_rejects_in;
        ns.policy_rejects_out = sp->policy_rejects_out;
        out.push_back(std::move(ns));
    }
    return out;
}

std::vector<LocRibEntrySnapshot> BgpEngine::loc_rib_snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<LocRibEntrySnapshot> out;
    out.reserve(loc_rib_.size());
    for (const auto& [pfx, rc] : loc_rib_) {
        LocRibEntrySnapshot e;
        e.prefix = pfx;
        e.disposition = rc.disposition;
        e.source_neighbor = rc.source_neighbor_id;
        e.egress_link = rc.egress_link_name;
        if (const auto eit = ecmp_links_rib_.find(pfx); eit != ecmp_links_rib_.end()) {
            e.ecmp_links = eit->second;
        } else if (!rc.egress_link_name.empty()) {
            e.ecmp_links = {rc.egress_link_name};
        }
        e.next_hop = rc.is_local_origin ? std::nullopt
                                        : std::optional<ip_stack::IpAddr>(rc.original_next_hop);
        e.local_pref = rc.local_pref;
        e.total_aigp = rc.total_aigp;
        e.as_path_len = rc.as_path_len;
        e.origin = rc.origin;
        e.med = rc.med;
        e.otc = rc.otc;
        e.from_ebgp = rc.from_ebgp;
        out.push_back(std::move(e));
    }
    return out;
}

}  // namespace kerlico::bgp
