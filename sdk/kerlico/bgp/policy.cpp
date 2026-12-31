#include "kerlico/bgp/policy.hpp"

#include <algorithm>
#include <set>

namespace kerlico::bgp {

uint32_t compute_as_path_length(const std::vector<BgpAsPathSegment>& segments) noexcept {
    uint32_t len = 0;
    for (const auto& seg : segments) {
        if (seg.segment_type == 1 || seg.segment_type == 4) {  // AS_SET / AS_CONFED_SET
            if (!seg.asns.empty()) len += 1;
        } else if (seg.segment_type == 2 || seg.segment_type == 3) {  // AS_SEQUENCE / CONFED_SEQ
            len += static_cast<uint32_t>(seg.asns.size());
        }
    }
    return len;
}

bool as_path_contains(const std::vector<BgpAsPathSegment>& segments,
                      uint32_t target_asn) noexcept {
    for (const auto& seg : segments) {
        for (uint32_t asn : seg.asns) {
            if (asn == target_asn) return true;
        }
    }
    return false;
}

std::optional<uint32_t> first_neighbor_as(const std::vector<BgpAsPathSegment>& segments) noexcept {
    for (const auto& seg : segments) {
        if (seg.asns.empty()) continue;
        if (seg.segment_type == 2) {
            return seg.asns.front();
        }
        return std::nullopt;
    }
    return std::nullopt;
}

bool apply_route_map(const std::vector<RouteMapRule>& rules,
                     RouteMapDirection direction,
                     uint32_t local_asn,
                     uint32_t remote_asn,
                     const ip_stack::IpCidr& raw_prefix,
                     RouteMapMutableRoute& route) {
    const ip_stack::IpCidr prefix = canonicalize_cidr(raw_prefix);

    auto has_comm = [&](uint32_t c) noexcept {
        return std::find(route.communities.begin(), route.communities.end(), c) !=
               route.communities.end();
    };
    auto has_lcomm = [&](const BgpLargeCommunity& lc) noexcept {
        return std::find(route.large_communities.begin(), route.large_communities.end(), lc) !=
               route.large_communities.end();
    };

    for (const auto& rule : rules) {
        if (!rule.match_prefixes.empty() && !prefix_list_allows(rule.match_prefixes, prefix)) {
            continue;
        }
        bool all_comm_ok = true;
        for (uint32_t c : rule.match_communities_all) {
            if (!has_comm(c)) {
                all_comm_ok = false;
                break;
            }
        }
        if (!all_comm_ok) continue;

        if (!rule.match_communities_any.empty()) {
            bool any_comm_ok = false;
            for (uint32_t c : rule.match_communities_any) {
                if (has_comm(c)) {
                    any_comm_ok = true;
                    break;
                }
            }
            if (!any_comm_ok) continue;
        }

        bool all_lcomm_ok = true;
        for (const auto& lc : rule.match_large_communities_all) {
            if (!has_lcomm(lc)) {
                all_lcomm_ok = false;
                break;
            }
        }
        if (!all_lcomm_ok) continue;

        if (!rule.match_large_communities_any.empty()) {
            bool any_lcomm_ok = false;
            for (const auto& lc : rule.match_large_communities_any) {
                if (has_lcomm(lc)) {
                    any_lcomm_ok = true;
                    break;
                }
            }
            if (!any_lcomm_ok) continue;
        }

        bool as_contains_ok = true;
        for (uint32_t asn : rule.match_as_path_contains) {
            if (!as_path_contains(route.as_path, asn)) {
                as_contains_ok = false;
                break;
            }
        }
        if (!as_contains_ok) continue;

        if (rule.match_first_as.has_value() &&
            first_neighbor_as(route.as_path) != rule.match_first_as) {
            continue;
        }

        if (rule.match_min_as_path_len.has_value() || rule.match_max_as_path_len.has_value()) {
            const uint32_t plen = compute_as_path_length(route.as_path);
            if (rule.match_min_as_path_len.has_value() && plen < *rule.match_min_as_path_len) {
                continue;
            }
            if (rule.match_max_as_path_len.has_value() && plen > *rule.match_max_as_path_len) {
                continue;
            }
        }

        if (rule.match_origin.has_value() && route.origin != *rule.match_origin) {
            continue;
        }
        if (rule.match_has_otc.has_value() && route.otc.has_value() != *rule.match_has_otc) {
            continue;
        }

        if (rule.action == RouteMapAction::Deny) {
            return false;
        }

        // Apply Permit mutations in deterministic order.
        if (rule.set_local_pref.has_value()) {
            route.local_pref = *rule.set_local_pref;
        }
        if (rule.clear_med) {
            route.med.reset();
            route.med_explicitly_set = false;
        }
        if (rule.set_med.has_value()) {
            route.med = *rule.set_med;
            route.med_explicitly_set = true;
        }
        if (rule.set_origin.has_value()) {
            route.origin = *rule.set_origin;
        }

        if (!rule.prepend_asns.empty() || rule.prepend_count > 0) {
            std::vector<uint32_t> to_prepend;
            to_prepend.reserve(rule.prepend_asns.size() + rule.prepend_count);
            for (uint32_t asn : rule.prepend_asns) {
                to_prepend.push_back(asn);
            }
            const uint32_t auto_asn =
                (direction == RouteMapDirection::Import) ? remote_asn : local_asn;
            if (auto_asn != 0) {
                for (uint8_t i = 0; i < rule.prepend_count; ++i) {
                    to_prepend.push_back(auto_asn);
                }
            }
            if (!to_prepend.empty()) {
                if (!route.as_path.empty() && route.as_path.front().segment_type == 2 &&
                    route.as_path.front().asns.size() + to_prepend.size() <= 255) {
                    route.as_path.front().asns.insert(route.as_path.front().asns.begin(),
                                                      to_prepend.begin(), to_prepend.end());
                } else {
                    BgpAsPathSegment seg;
                    seg.segment_type = 2;
                    seg.asns = std::move(to_prepend);
                    route.as_path.insert(route.as_path.begin(), std::move(seg));
                }
            }
        }

        if (rule.clear_communities) {
            route.communities.clear();
        }
        if (rule.set_communities.has_value()) {
            route.communities.clear();
            for (uint32_t c : *rule.set_communities) {
                if (!has_comm(c)) route.communities.push_back(c);
            }
        }
        if (!rule.remove_communities.empty()) {
            route.communities.erase(
                std::remove_if(route.communities.begin(), route.communities.end(),
                               [&](uint32_t c) {
                                   return std::find(rule.remove_communities.begin(),
                                                    rule.remove_communities.end(),
                                                    c) != rule.remove_communities.end();
                               }),
                route.communities.end());
        }
        for (uint32_t c : rule.add_communities) {
            if (!has_comm(c)) route.communities.push_back(c);
        }

        if (rule.clear_large_communities) {
            route.large_communities.clear();
        }
        if (rule.set_large_communities.has_value()) {
            route.large_communities.clear();
            for (const auto& lc : *rule.set_large_communities) {
                if (!has_lcomm(lc)) route.large_communities.push_back(lc);
            }
        }
        if (!rule.remove_large_communities.empty()) {
            route.large_communities.erase(
                std::remove_if(route.large_communities.begin(), route.large_communities.end(),
                               [&](const BgpLargeCommunity& lc) {
                                   return std::find(rule.remove_large_communities.begin(),
                                                    rule.remove_large_communities.end(),
                                                    lc) != rule.remove_large_communities.end();
                               }),
                route.large_communities.end());
        }
        for (const auto& lc : rule.add_large_communities) {
            if (!has_lcomm(lc)) route.large_communities.push_back(lc);
        }

        if (rule.add_aigp_us.has_value()) {
            route.aigp_metric = sat_add_u64(route.aigp_metric.value_or(0), *rule.add_aigp_us);
        }

        if (!rule.continue_next) {
            return true;
        }
    }
    return false;  // Implicit end-of-map deny
}

}  // namespace kerlico::bgp
