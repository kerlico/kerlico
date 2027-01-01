#include "kerlico/server/port_forward.hpp"
#include "kerlico/server/forward/common.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <utility>

namespace kerlico {

using forward_detail::steady_now_ns;

namespace {

constexpr int64_t kDnsPositiveCacheNs = 30LL * 1'000'000'000LL;
constexpr int64_t kDnsRefreshAheadNs = 24LL * 1'000'000'000LL;
constexpr int64_t kDnsNegativeCacheNs = 1LL * 1'000'000'000LL;
constexpr size_t kMaxPendingDnsUdpPerRule = 32;
constexpr size_t kMaxReadyDnsUdpQueue = 256;
constexpr size_t kMaxConcurrentDnsJobs = 16;

}  // namespace

void PortForwardManager::RuleState::cache_answer(ResolvedAddresses result, int64_t now_ns) {
    const bool negative = result.empty();
    cached_v4 = std::move(result.v4);
    cached_v6 = std::move(result.v6);
    cache_expires_ns = now_ns + (negative ? kDnsNegativeCacheNs : kDnsPositiveCacheNs);
    cache_refresh_ns = negative ? cache_expires_ns : now_ns + kDnsRefreshAheadNs;
}

ResolvedAddresses PortForwardManager::resolve_target(const std::string& target) const {
    if (!dns_) return {};
    try {
        return dns_->resolve(target);
    } catch (...) {
        // An upstream exception follows the same completion path as an empty
        // answer. Pending datagrams are discarded and a later lookup can run.
        return {};
    }
}

void PortForwardManager::initialize_target(RuleState& rule, int64_t start_ns) {
    in_addr target_v4{};
    in6_addr target_v6{};
    if (::inet_pton(AF_INET, rule.target.c_str(), &target_v4) == 1) {
        rule.literal_v4.push_back(rule.target);
        rule.target_is_literal = true;
    } else if (::inet_pton(AF_INET6, rule.target.c_str(), &target_v6) == 1) {
        rule.literal_v6.push_back(rule.target);
        rule.target_is_literal = true;
    } else if (dns_) {
        // Static DNS entries can serve the first request without a network lookup.
        const std::string norm = dns_wire::normalize_host(rule.target);
        const auto& hosts = dns_->config().hosts;
        if (hosts.find(norm) != hosts.end()) {
            ResolvedAddresses seeded = resolve_target(rule.target);
            if (!seeded.empty()) {
                rule.cache_answer(std::move(seeded), start_ns);
            }
        }
    }
}

bool PortForwardManager::try_get_cached_rule_target(RuleState& rule,
                                                    int64_t now_ns,
                                                    std::vector<std::string>& v4,
                                                    std::vector<std::string>& v6,
                                                    bool& should_refresh,
                                                    bool& negative_cached) const {
    should_refresh = false;
    negative_cached = false;
    if (rule.target_is_literal) {
        v4 = rule.literal_v4;
        v6 = rule.literal_v6;
        return true;
    }
    std::lock_guard<std::mutex> lock(rule.dns_mu);
    if (rule.cached_v4.empty() && rule.cached_v6.empty()) {
        negative_cached = now_ns < rule.cache_expires_ns;
        return false;
    }
    // UDP can use a stale address while one worker refreshes it. Respect
    // the retry deadline even after the original positive entry expires.
    v4 = rule.cached_v4;
    v6 = rule.cached_v6;
    should_refresh = !rule.dns_resolving && now_ns >= rule.cache_refresh_ns;
    return true;
}

void PortForwardManager::resolve_rule_target_blocking(RuleState& rule,
                                                      std::vector<std::string>& v4,
                                                      std::vector<std::string>& v6) const {
    if (rule.target_is_literal) {
        v4 = rule.literal_v4;
        v6 = rule.literal_v6;
        return;
    }
    const int64_t now_ns = steady_now_ns();
    {
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        if (now_ns < rule.cache_expires_ns) {
            v4 = rule.cached_v4;
            v6 = rule.cached_v6;
            return;
        }
    }
    if (!dns_) return;
    ResolvedAddresses res = resolve_target(rule.target);
    const int64_t done_ns = steady_now_ns();
    {
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        if (!res.empty()) {
            rule.cache_answer(res, done_ns);
        } else if (done_ns < rule.cache_expires_ns &&
                   (!rule.cached_v4.empty() || !rule.cached_v6.empty())) {
            v4 = rule.cached_v4;
            v6 = rule.cached_v6;
            return;
        } else if (rule.cached_v4.empty() && rule.cached_v6.empty()) {
            rule.cache_answer({}, done_ns);
        } else {
            rule.cache_refresh_ns =
                std::max(rule.cache_refresh_ns, done_ns + kDnsNegativeCacheNs);
        }
    }
    v4 = std::move(res.v4);
    v6 = std::move(res.v6);
}

void PortForwardManager::schedule_async_dns_refresh(
    uint32_t rule_index,
    std::optional<PendingUdpDatagram> waiting_pkt) {
    if (!dns_ || rule_index >= rules_.size() || stopping_.load(std::memory_order_acquire)) {
        return;
    }
    RuleState& rule = *rules_[rule_index];
    {
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        if (waiting_pkt.has_value() && rule.waiting_udp.size() < kMaxPendingDnsUdpPerRule) {
            rule.waiting_udp.push_back(std::move(*waiting_pkt));
        }
        if (rule.dns_resolving) return;
        const size_t prev = in_flight_dns_jobs_.fetch_add(1, std::memory_order_acq_rel);
        if (prev >= kMaxConcurrentDnsJobs) {
            in_flight_dns_jobs_.fetch_sub(1, std::memory_order_acq_rel);
            rule.waiting_udp.clear();
            return;
        }
        rule.dns_resolving = true;
    }

    const bool spawned = spawn_worker([this, rule_index]() {
        forward_detail::ActiveJob guard{in_flight_dns_jobs_};

        if (stopping_.load(std::memory_order_acquire) || rule_index >= rules_.size() || !dns_) {
            return;
        }
        RuleState& r = *rules_[rule_index];
        ResolvedAddresses res = resolve_target(r.target);
        const int64_t done_ns = steady_now_ns();

        std::vector<PendingUdpDatagram> released;
        {
            std::lock_guard<std::mutex> lock(r.dns_mu);
            r.dns_resolving = false;
            if (!res.empty()) {
                r.cache_answer(std::move(res), done_ns);
                released.swap(r.waiting_udp);
            } else if (r.cached_v4.empty() && r.cached_v6.empty()) {
                r.cache_answer({}, done_ns);
                r.waiting_udp.clear();
            } else {
                r.cache_refresh_ns =
                    std::max(r.cache_refresh_ns, done_ns + kDnsNegativeCacheNs);
                if (done_ns < r.cache_expires_ns) {
                    released.swap(r.waiting_udp);
                } else {
                    r.waiting_udp.clear();
                }
            }
        }

        if (!released.empty() && !stopping_.load(std::memory_order_acquire)) {
            bool queued_any = false;
            {
                std::lock_guard<std::mutex> qlock(ready_udp_mu_);
                for (auto& pkt : released) {
                    if (ready_udp_packets_.size() >= kMaxReadyDnsUdpQueue) break;
                    ready_udp_packets_.push_back(std::move(pkt));
                    queued_any = true;
                }
            }
            if (queued_any) wake_loop();
        }
    });

    if (!spawned) {
        in_flight_dns_jobs_.fetch_sub(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lock(rule.dns_mu);
        rule.dns_resolving = false;
        rule.waiting_udp.clear();
    }
}

}  // namespace kerlico
