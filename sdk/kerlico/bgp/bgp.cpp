#include "kerlico/bgp/engine_state.hpp"
#include "kerlico/bgp/wire_internal.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <random>
#include <set>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico::bgp {

namespace {

bool set_nonblock_cloexec(int fd) noexcept {
    const int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return false;
    const int fdfl = ::fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return true;
}

constexpr auto kTcpConnectRetryTimeout = std::chrono::seconds(10);
constexpr uint8_t kBgpCeaseSubcodeCollisionResolution = 7;

void send_raw_tcp_best_effort(int fd, std::span<const uint8_t> bytes) noexcept {
    if (fd < 0 || bytes.empty()) return;
    size_t off = 0;
    while (off < bytes.size()) {
        const ssize_t w = ::send(fd, bytes.data() + off, bytes.size() - off,
#ifdef MSG_NOSIGNAL
                                 MSG_NOSIGNAL
#else
                                 0
#endif
        );
        if (w > 0) {
            off += static_cast<size_t>(w);
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

std::optional<ip_stack::IpAddr> query_local_socket_ip(int fd) noexcept {
    if (fd < 0) return std::nullopt;
    sockaddr_storage local_ss{};
    socklen_t local_len = sizeof(local_ss);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local_ss), &local_len) != 0) {
        return std::nullopt;
    }
    ip_stack::IpAddr lip;
    if (local_ss.ss_family == AF_INET) {
        lip.family = 4;
        std::memcpy(lip.bytes.data(),
                    &reinterpret_cast<sockaddr_in*>(&local_ss)->sin_addr, 4);
        return lip;
    }
    if (local_ss.ss_family == AF_INET6) {
        lip.family = 6;
        std::memcpy(lip.bytes.data(),
                    &reinterpret_cast<sockaddr_in6*>(&local_ss)->sin6_addr, 16);
        return lip;
    }
    return std::nullopt;
}

}  // namespace

BgpEngine::BgpEngine(RouterConfig config,
                     std::shared_ptr<FibRouter> fib_router,
                     KernelRouteSync* route_sync,
                     RouteBackend* route_backend)
    : config_(std::move(config)),
      local_vll_(derive_virtual_link_local(config_.router_id).value_or(ip_stack::IpAddr{})),
      fib_router_(fib_router ? std::move(fib_router) : std::make_shared<FibRouter>()),
      route_sync_(route_sync),
      route_backend_(route_backend) {
    for (const auto& lnc : config_.neighbors) {
        auto s = std::make_unique<NeighborSession>();
        s->id = "link:" + lnc.link;
        s->sort_key = "0:" + lnc.link;
        s->is_link = true;
        s->link_name = lnc.link;
        s->remote_asn = lnc.remote_asn;
        s->cfg_keepalive_sec = lnc.keepalive_sec;
        s->cfg_hold_time_sec = lnc.hold_time_sec;
        s->allow_in_prefixes = lnc.allow_in_prefixes;
        s->allow_out_prefixes = lnc.allow_out_prefixes;
        s->max_prefixes = lnc.max_prefixes;
        s->local_pref = lnc.local_pref;
        s->local_pref_explicit = lnc.local_pref_explicit;
        s->local_role = lnc.local_role;
        s->strict_role = lnc.strict_role;
        s->route_reflector_client = lnc.route_reflector_client;
        s->cfg_add_path = lnc.add_path;
        s->add_path_max = lnc.add_path_max;
        s->import_policy = lnc.import_policy;
        s->export_policy = lnc.export_policy;
        s->aigp = lnc.aigp;
        s->telemetry_routing = lnc.telemetry_routing;
        s->strict_rpf = lnc.strict_rpf;
        s->link_cost_us = lnc.link_cost_us;
        s->next_hop_v4 = lnc.next_hop_v4;
        s->next_hop_v6 = lnc.next_hop_v6;
        link_sessions_[lnc.link] = s.get();
        sessions_.push_back(std::move(s));
    }

    for (const auto& enc : config_.external_neighbors) {
        auto ip = ip_stack::IpAddr::parse(enc.address);
        if (!ip.has_value()) continue;
        auto s = std::make_unique<NeighborSession>();
        s->id = "ext:" + ip->to_string() + ":" + std::to_string(enc.port);
        s->sort_key = "1:" + ip->to_string();
        s->is_link = false;
        s->ext_peer_ip = *ip;
        s->ext_port = enc.port;
        s->ext_passive = enc.passive;
        s->remote_asn = enc.remote_asn;
        s->cfg_keepalive_sec = enc.keepalive_sec;
        s->cfg_hold_time_sec = enc.hold_time_sec;
        s->allow_in_prefixes = enc.allow_in_prefixes;
        s->allow_out_prefixes = enc.allow_out_prefixes;
        s->max_prefixes = enc.max_prefixes;
        s->local_pref = enc.local_pref;
        s->local_pref_explicit = enc.local_pref_explicit;
        s->local_role = enc.local_role;
        s->strict_role = enc.strict_role;
        s->route_reflector_client = enc.route_reflector_client;
        s->cfg_add_path = enc.add_path;
        s->add_path_max = enc.add_path_max;
        s->import_policy = enc.import_policy;
        s->export_policy = enc.export_policy;
        s->aigp = enc.aigp;
        s->telemetry_routing = enc.telemetry_routing;
        s->strict_rpf = enc.strict_rpf;
        s->link_cost_us = enc.link_cost_us;
        s->next_hop_v4 = enc.next_hop_v4;
        s->next_hop_v6 = enc.next_hop_v6;
        sessions_.push_back(std::move(s));
    }
}

uint32_t BgpEngine::allocate_local_path_id_locked(const std::string& source_neighbor_id,
                                                  uint32_t remote_path_id) {
    if (source_neighbor_id.empty()) {
        return 1;  // Reserved local-origin Path Identifier
    }
    const auto key = std::make_pair(source_neighbor_id, remote_path_id);
    const auto it = local_path_ids_.find(key);
    if (it != local_path_ids_.end()) {
        return it->second;
    }
    uint32_t allocated = next_local_path_id_++;
    if (next_local_path_id_ < 2) {
        next_local_path_id_ = 2;
    }
    if (allocated < 2) {
        allocated = next_local_path_id_++;
    }
    local_path_ids_.emplace(key, allocated);
    return allocated;
}

size_t BgpEngine::local_path_id_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return local_path_ids_.size();
}

BgpEngine::~BgpEngine() {
    stop();
}

void BgpEngine::set_telemetry_hysteresis_hold(std::chrono::milliseconds hold) {
    std::lock_guard<std::mutex> lock(mutex_);
    telemetry_hold_ = hold;
}

bool BgpEngine::attach_peer_link(const std::string& link_name,
                                 std::shared_ptr<PeerLink> link,
                                 std::string& error) {
    if (!link) {
        error = "cannot attach null PeerLink for '" + link_name + "'";
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = link_sessions_.find(link_name);
    if (it == link_sessions_.end()) {
        error = "unknown BGP link neighbor '" + link_name + "'";
        return false;
    }
    NeighborSession* sess = it->second;
    if (sess->link && sess->link_retired) {
        sess->link_retired->store(true, std::memory_order_release);
    }
    sess->link_retired = std::make_shared<std::atomic<bool>>(false);
    sess->link = std::move(link);
    sess->latest_metrics = sess->link->metrics();
    sess->link->set_telemetry_enabled(sess->aigp && sess->telemetry_routing);
    routing_dirty_ = true;
    return true;
}

bool BgpEngine::reload_config(const RouterConfig& next,
                              const std::map<std::string, std::shared_ptr<PeerLink>>& links,
                              bool& requires_restart,
                              std::string& error) {
    requires_restart = false;
    error.clear();

    std::vector<PendingChannelReset> resets;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (next.asn != config_.asn || next.router_id != config_.router_id ||
            next.tun.enabled != config_.tun.enabled || next.tun.mtu != config_.tun.mtu ||
            next.tun.initcwnd != config_.tun.initcwnd ||
            next.tun.initrwnd != config_.tun.initrwnd ||
            next.tun.addresses != config_.tun.addresses ||
            next.forward_client_enabled != config_.forward_client_enabled ||
            next.listen != config_.listen || next.listen_port != config_.listen_port ||
            (!next.tun.name.empty() && !config_.tun.name.empty() &&
             next.tun.name != config_.tun.name)) {
            requires_restart = true;
            error = "changing bgp.asn, routerId, tun, or listen requires restart";
            return false;
        }

        // Verify all link neighbors have live PeerLink instances before mutating.
        for (const auto& lnc : next.neighbors) {
            auto lit = links.find(lnc.link);
            if (lit == links.end() || !lit->second) {
                error = "missing PeerLink for BGP neighbor '" + lnc.link + "'";
                return false;
            }
        }

        const auto now = std::chrono::steady_clock::now();

        // Index desired link and external neighbors.
        std::map<std::string, const LinkNeighborConfig*> next_link_map;
        for (const auto& lnc : next.neighbors) {
            next_link_map[lnc.link] = &lnc;
        }
        std::map<std::string, std::pair<ip_stack::IpAddr, const ExternalNeighborConfig*>>
            next_ext_map;
        for (const auto& enc : next.external_neighbors) {
            auto ip = ip_stack::IpAddr::parse(enc.address);
            if (!ip.has_value()) continue;
            const std::string id = "ext:" + ip->to_string() + ":" + std::to_string(enc.port);
            next_ext_map.emplace(id, std::make_pair(*ip, &enc));
        }

        // Update existing sessions or tear down removed ones.
        std::vector<std::unique_ptr<NeighborSession>> kept;
        kept.reserve(next.neighbors.size() + next.external_neighbors.size());
        std::set<std::string> seen_links;
        std::set<std::string> seen_exts;

        auto erase_neighbor_path_ids = [&](const std::string& neighbor_id) {
            for (auto pit = local_path_ids_.begin(); pit != local_path_ids_.end();) {
                if (pit->first.first == neighbor_id) {
                    pit = local_path_ids_.erase(pit);
                } else {
                    ++pit;
                }
            }
        };

        for (auto& sess : sessions_) {
            if (sess->is_link) {
                auto it = next_link_map.find(sess->link_name);
                if (it == next_link_map.end()) {
                    if (sess->state != BgpFsmState::Idle) {
                        send_notification_and_reset(*sess, BgpErrorCode::Cease, 6, {}, now);
                    }
                    teardown_session(*sess, false, now);
                    if (sess->link_retired) {
                        sess->link_retired->store(true, std::memory_order_release);
                    }
                    erase_neighbor_path_ids(sess->id);
                    continue;
                }
                const LinkNeighborConfig& lnc = *it->second;
                seen_links.insert(lnc.link);
                const auto& new_link = links.at(lnc.link);
                const bool open_changed =
                    sess->remote_asn != lnc.remote_asn ||
                    sess->local_role != lnc.local_role ||
                    sess->strict_role != lnc.strict_role ||
                    sess->cfg_add_path != lnc.add_path ||
                    sess->cfg_keepalive_sec != lnc.keepalive_sec ||
                    sess->cfg_hold_time_sec != lnc.hold_time_sec ||
                    sess->link.get() != new_link.get();

                sess->remote_asn = lnc.remote_asn;
                sess->cfg_keepalive_sec = lnc.keepalive_sec;
                sess->cfg_hold_time_sec = lnc.hold_time_sec;
                sess->allow_in_prefixes = lnc.allow_in_prefixes;
                sess->allow_out_prefixes = lnc.allow_out_prefixes;
                sess->max_prefixes = lnc.max_prefixes;
                sess->local_pref = lnc.local_pref;
                sess->local_pref_explicit = lnc.local_pref_explicit;
                sess->local_role = lnc.local_role;
                sess->strict_role = lnc.strict_role;
                sess->route_reflector_client = lnc.route_reflector_client;
                sess->cfg_add_path = lnc.add_path;
                sess->add_path_max = lnc.add_path_max;
                sess->import_policy = lnc.import_policy;
                sess->export_policy = lnc.export_policy;
                sess->aigp = lnc.aigp;
                sess->telemetry_routing = lnc.telemetry_routing;
                sess->strict_rpf = lnc.strict_rpf;
                sess->link_cost_us = lnc.link_cost_us;
                sess->next_hop_v4 = lnc.next_hop_v4;
                sess->next_hop_v6 = lnc.next_hop_v6;

                if (sess->link.get() != new_link.get()) {
                    if (sess->link_retired) {
                        sess->link_retired->store(true, std::memory_order_release);
                    }
                    sess->link_retired = std::make_shared<std::atomic<bool>>(false);
                    sess->link = new_link;
                    sess->latest_metrics = sess->link->metrics();
                }
                if (sess->link) {
                    sess->link->set_telemetry_enabled(sess->aigp && sess->telemetry_routing);
                }
                if (open_changed && sess->state != BgpFsmState::Idle) {
                    send_notification_and_reset(*sess, BgpErrorCode::Cease, 6, {}, now);
                    teardown_session(*sess, true, now);
                }
                kept.push_back(std::move(sess));
            } else {
                auto it = next_ext_map.find(sess->id);
                if (it == next_ext_map.end()) {
                    if (sess->state != BgpFsmState::Idle) {
                        send_notification_and_reset(*sess, BgpErrorCode::Cease, 6, {}, now);
                    }
                    teardown_session(*sess, true, now);
                    erase_neighbor_path_ids(sess->id);
                    continue;
                }
                const ExternalNeighborConfig& enc = *it->second.second;
                seen_exts.insert(sess->id);
                const bool open_changed =
                    sess->remote_asn != enc.remote_asn ||
                    sess->ext_passive != enc.passive ||
                    sess->local_role != enc.local_role ||
                    sess->strict_role != enc.strict_role ||
                    sess->cfg_add_path != enc.add_path ||
                    sess->cfg_keepalive_sec != enc.keepalive_sec ||
                    sess->cfg_hold_time_sec != enc.hold_time_sec;

                sess->ext_passive = enc.passive;
                sess->remote_asn = enc.remote_asn;
                sess->cfg_keepalive_sec = enc.keepalive_sec;
                sess->cfg_hold_time_sec = enc.hold_time_sec;
                sess->allow_in_prefixes = enc.allow_in_prefixes;
                sess->allow_out_prefixes = enc.allow_out_prefixes;
                sess->max_prefixes = enc.max_prefixes;
                sess->local_pref = enc.local_pref;
                sess->local_pref_explicit = enc.local_pref_explicit;
                sess->local_role = enc.local_role;
                sess->strict_role = enc.strict_role;
                sess->route_reflector_client = enc.route_reflector_client;
                sess->cfg_add_path = enc.add_path;
                sess->add_path_max = enc.add_path_max;
                sess->import_policy = enc.import_policy;
                sess->export_policy = enc.export_policy;
                sess->aigp = enc.aigp;
                sess->telemetry_routing = enc.telemetry_routing;
                sess->strict_rpf = enc.strict_rpf;
                sess->link_cost_us = enc.link_cost_us;
                sess->next_hop_v4 = enc.next_hop_v4;
                sess->next_hop_v6 = enc.next_hop_v6;

                if (open_changed && sess->state != BgpFsmState::Idle) {
                    send_notification_and_reset(*sess, BgpErrorCode::Cease, 6, {}, now);
                    teardown_session(*sess, true, now);
                }
                kept.push_back(std::move(sess));
            }
        }

        // Create newly added link neighbors.
        for (const auto& lnc : next.neighbors) {
            if (seen_links.count(lnc.link) != 0) continue;
            auto s = std::make_unique<NeighborSession>();
            s->id = "link:" + lnc.link;
            s->sort_key = "0:" + lnc.link;
            s->is_link = true;
            s->link_name = lnc.link;
            s->remote_asn = lnc.remote_asn;
            s->cfg_keepalive_sec = lnc.keepalive_sec;
            s->cfg_hold_time_sec = lnc.hold_time_sec;
            s->allow_in_prefixes = lnc.allow_in_prefixes;
            s->allow_out_prefixes = lnc.allow_out_prefixes;
            s->max_prefixes = lnc.max_prefixes;
            s->local_pref = lnc.local_pref;
            s->local_pref_explicit = lnc.local_pref_explicit;
            s->local_role = lnc.local_role;
            s->strict_role = lnc.strict_role;
            s->route_reflector_client = lnc.route_reflector_client;
            s->cfg_add_path = lnc.add_path;
            s->add_path_max = lnc.add_path_max;
            s->import_policy = lnc.import_policy;
            s->export_policy = lnc.export_policy;
            s->aigp = lnc.aigp;
            s->telemetry_routing = lnc.telemetry_routing;
            s->strict_rpf = lnc.strict_rpf;
            s->link_cost_us = lnc.link_cost_us;
            s->next_hop_v4 = lnc.next_hop_v4;
            s->next_hop_v6 = lnc.next_hop_v6;
            s->link_retired = std::make_shared<std::atomic<bool>>(false);
            s->link = links.at(lnc.link);
            s->latest_metrics = s->link->metrics();
            s->link->set_telemetry_enabled(s->aigp && s->telemetry_routing);
            kept.push_back(std::move(s));
        }

        // Create newly added external neighbors.
        for (const auto& enc : next.external_neighbors) {
            auto ip = ip_stack::IpAddr::parse(enc.address);
            if (!ip.has_value()) continue;
            const std::string id = "ext:" + ip->to_string() + ":" + std::to_string(enc.port);
            if (seen_exts.count(id) != 0) continue;
            auto s = std::make_unique<NeighborSession>();
            s->id = id;
            s->sort_key = "1:" + ip->to_string();
            s->is_link = false;
            s->ext_peer_ip = *ip;
            s->ext_port = enc.port;
            s->ext_passive = enc.passive;
            s->remote_asn = enc.remote_asn;
            s->cfg_keepalive_sec = enc.keepalive_sec;
            s->cfg_hold_time_sec = enc.hold_time_sec;
            s->allow_in_prefixes = enc.allow_in_prefixes;
            s->allow_out_prefixes = enc.allow_out_prefixes;
            s->max_prefixes = enc.max_prefixes;
            s->local_pref = enc.local_pref;
            s->local_pref_explicit = enc.local_pref_explicit;
            s->local_role = enc.local_role;
            s->strict_role = enc.strict_role;
            s->route_reflector_client = enc.route_reflector_client;
            s->cfg_add_path = enc.add_path;
            s->add_path_max = enc.add_path_max;
            s->import_policy = enc.import_policy;
            s->export_policy = enc.export_policy;
            s->aigp = enc.aigp;
            s->telemetry_routing = enc.telemetry_routing;
            s->strict_rpf = enc.strict_rpf;
            s->link_cost_us = enc.link_cost_us;
            s->next_hop_v4 = enc.next_hop_v4;
            s->next_hop_v6 = enc.next_hop_v6;
            kept.push_back(std::move(s));
        }

        sessions_ = std::move(kept);
        link_sessions_.clear();
        for (auto& sess : sessions_) {
            if (sess->is_link) {
                link_sessions_[sess->link_name] = sess.get();
            }
        }

        config_.networks = next.networks;
        config_.max_paths = next.max_paths;
        config_.route_maps = next.route_maps;
        config_.neighbors = next.neighbors;
        config_.external_neighbors = next.external_neighbors;

        recompute_routing_locked();
        sync_all_exports_locked();
        routing_dirty_ = true;
        resets.swap(pending_channel_resets_);
    }

    execute_pending_channel_resets(resets);
    wake_loop();
    return true;
}

bool BgpEngine::setup_tcp_listener(std::string& error) {
    if (!config_.listen.has_value()) return true;
    auto bind_ip = ip_stack::IpAddr::parse(*config_.listen);
    if (!bind_ip.has_value()) {
        error = "invalid BGP listen address: " + *config_.listen;
        return false;
    }

    const int af = bind_ip->is_v4() ? AF_INET : AF_INET6;
    int fd = ::socket(af, SOCK_STREAM, 0);
    if (fd < 0) {
        error = std::string("socket(BGP listen) failed: ") + std::strerror(errno);
        return false;
    }
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (af == AF_INET6) {
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    if (!set_nonblock_cloexec(fd)) {
        error = "failed to configure nonblocking BGP listener";
        ::close(fd);
        return false;
    }

    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (bind_ip->is_v4()) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(config_.listen_port);
        std::memcpy(&sin->sin_addr, bind_ip->bytes.data(), 4);
        slen = sizeof(sockaddr_in);
    } else {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(config_.listen_port);
        std::memcpy(&sin6->sin6_addr, bind_ip->bytes.data(), 16);
        slen = sizeof(sockaddr_in6);
    }

    if (::bind(fd, reinterpret_cast<sockaddr*>(&ss), slen) < 0) {
        error = std::string("bind(BGP listen) failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }
    if (::listen(fd, 32) < 0) {
        error = std::string("listen(BGP listen) failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }

    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        if (bound.ss_family == AF_INET) {
            bound_listen_port_.store(
                ntohs(reinterpret_cast<sockaddr_in*>(&bound)->sin_port),
                std::memory_order_release);
        } else if (bound.ss_family == AF_INET6) {
            bound_listen_port_.store(
                ntohs(reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port),
                std::memory_order_release);
        }
    }
    listen_fd_ = fd;
    return true;
}

bool BgpEngine::start(std::string& error) {
    if (!validate_router_config(config_, error)) return false;
    if (running_.load(std::memory_order_acquire)) return true;

    int fds[2]{-1, -1};
    if (::pipe(fds) < 0 || !set_nonblock_cloexec(fds[0]) || !set_nonblock_cloexec(fds[1])) {
        if (fds[0] >= 0) ::close(fds[0]);
        if (fds[1] >= 0) ::close(fds[1]);
        error = "failed to create BGP event wakeup pipe";
        return false;
    }
    wake_read_fd_.store(fds[0], std::memory_order_release);
    wake_write_fd_.store(fds[1], std::memory_order_release);

    if (!setup_tcp_listener(error)) {
        const int rfd = wake_read_fd_.exchange(-1, std::memory_order_acq_rel);
        const int wfd = wake_write_fd_.exchange(-1, std::memory_order_acq_rel);
        if (rfd >= 0) ::close(rfd);
        if (wfd >= 0) ::close(wfd);
        return false;
    }

    stop_requested_.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        recompute_routing_locked();
    }

    running_.store(true, std::memory_order_release);
    loop_thread_ = CompactThread([this] { event_loop(); });
    wake_loop();
    return true;
}

void BgpEngine::execute_pending_channel_resets(
    const std::vector<PendingChannelReset>& resets) noexcept {
    for (const auto& item : resets) {
        if (item.link && item.link->bgp_channel().session_epoch() == item.expected_epoch) {
            item.link->bgp_channel().reset_session();
        }
    }
}

void BgpEngine::stop() {
    stop_requested_.store(true, std::memory_order_release);
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    wake_loop();
    if (loop_thread_.joinable()) {
        loop_thread_.join();
    }

    std::vector<PendingChannelReset> resets;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        for (auto& sp : sessions_) {
            if (sp->state == BgpFsmState::Established ||
                sp->state == BgpFsmState::OpenSent ||
                sp->state == BgpFsmState::OpenConfirm) {
                const auto cease = encode_bgp_notification(BgpErrorCode::Cease, 6);
                if (sp->tx_off == 0) {
                    sp->tx_buf.clear();
                }
                sp->tx_buf.insert(sp->tx_buf.end(), cease.begin(), cease.end());
                flush_session_tx(*sp, /*allow_teardown=*/false);
            }
            if (sp->link_retired) {
                sp->link_retired->store(true, std::memory_order_release);
            }
            close_collision_tcp_conn(*sp, /*send_collision_cease=*/false);
            teardown_session(*sp, /*reset_transport=*/false, now);
            if (sp->tcp_fd >= 0) {
                ::close(sp->tcp_fd);
                sp->tcp_fd = -1;
            }
        }
        loc_rib_.clear();
        ranked_rib_.clear();
        ecmp_links_rib_.clear();
        local_path_ids_.clear();
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        const int rfd = wake_read_fd_.exchange(-1, std::memory_order_acq_rel);
        if (rfd >= 0) {
            ::close(rfd);
        }
        const int wfd = wake_write_fd_.exchange(-1, std::memory_order_acq_rel);
        if (wfd >= 0) {
            ::close(wfd);
        }
        resets.swap(pending_channel_resets_);
    }
    execute_pending_channel_resets(resets);
}

void BgpEngine::wake_loop() noexcept {
    const int wfd = wake_write_fd_.load(std::memory_order_acquire);
    if (wfd < 0) return;
    if (!wake_pending_.exchange(true, std::memory_order_acq_rel)) {
        const uint8_t b = 1;
        if (::write(wfd, &b, 1) < 0) {}
    }
}

void BgpEngine::drain_wakeup_pipe() noexcept {
    wake_pending_.store(false, std::memory_order_release);
    const int rfd = wake_read_fd_.load(std::memory_order_acquire);
    if (rfd < 0) return;
    uint8_t scratch[64];
    while (::read(rfd, scratch, sizeof(scratch)) > 0) {
    }
}

void BgpEngine::on_link_state_change(const std::string& link_name,
                                     const LinkMetrics& snapshot) {
    if (stop_requested_.load(std::memory_order_acquire)) return;
    std::vector<PendingChannelReset> resets;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stop_requested_.load(std::memory_order_acquire)) return;
        const auto it = link_sessions_.find(link_name);
        if (it == link_sessions_.end()) return;
        NeighborSession* sess = it->second;
        const bool was_usable = is_link_data_usable(sess->latest_metrics);
        const bool now_usable = is_link_data_usable(snapshot);
        sess->latest_metrics = snapshot;

        const auto now = std::chrono::steady_clock::now();
        const bool cost_changed = update_telemetry_locked(*sess, snapshot, now);
        if (was_usable != now_usable || cost_changed) {
            routing_dirty_ = true;
            // Synchronously recompute Loc-RIB -> FibSnapshot -> KernelRouteSync and flush
            // BGP withdrawals/updates so both local and upstream failover complete immediately.
            recompute_routing_locked();
            sync_all_exports_locked();
            for (auto& sp : sessions_) {
                flush_session_tx(*sp);
            }
        }
        resets.swap(pending_channel_resets_);
    }
    execute_pending_channel_resets(resets);
    wake_loop();
}

void BgpEngine::notify_channel_event(const std::string& link_name) {
    (void)link_name;
    if (stop_requested_.load(std::memory_order_acquire)) return;
    wake_loop();
}

bool BgpEngine::update_telemetry_locked(NeighborSession& sess,
                                        const LinkMetrics& metrics,
                                        std::chrono::steady_clock::time_point now) {
    // Never inspect `control_rtt_us`; only `data_rtt_us` on AIGP+telemetry sessions is used.
    if (!sess.aigp || !sess.telemetry_routing || metrics.data_rtt_us == 0) {
        return false;
    }
    const uint64_t sample = metrics.data_rtt_us;
    if (sess.ewma_data_rtt_us == 0) {
        sess.ewma_data_rtt_us = sample;
    } else {
        sess.ewma_data_rtt_us = (sess.ewma_data_rtt_us * 7 + sample) / 8;
    }

    if (sess.committed_data_rtt_us == 0) {
        sess.committed_data_rtt_us = sess.ewma_data_rtt_us;
        sess.candidate_rtt_since.reset();
        return true;
    }

    const uint64_t diff =
        (sess.ewma_data_rtt_us > sess.committed_data_rtt_us)
            ? (sess.ewma_data_rtt_us - sess.committed_data_rtt_us)
            : (sess.committed_data_rtt_us - sess.ewma_data_rtt_us);

    const bool exceeds_threshold =
        (diff >= 5000ULL) && (diff * 5ULL >= sess.committed_data_rtt_us);
    if (!exceeds_threshold) {
        sess.candidate_rtt_since.reset();
        return false;
    }

    if (!sess.candidate_rtt_since.has_value()) {
        sess.candidate_rtt_since = now;
    }
    if (now - *sess.candidate_rtt_since >= telemetry_hold_) {
        sess.committed_data_rtt_us = sess.ewma_data_rtt_us;
        sess.candidate_rtt_since.reset();
        return true;
    }
    return false;
}

void BgpEngine::event_loop() {
    std::vector<pollfd> pfds;
    while (!stop_requested_.load(std::memory_order_acquire)) {
        pfds.clear();
        const int rfd = wake_read_fd_.load(std::memory_order_acquire);
        if (rfd >= 0) {
            pfds.push_back(pollfd{rfd, POLLIN, 0});
        }
        if (listen_fd_ >= 0) {
            pfds.push_back(pollfd{listen_fd_, POLLIN, 0});
        }

        int timeout_ms = 50;
        std::vector<PendingChannelReset> resets;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto now = std::chrono::steady_clock::now();

            if (listen_fd_ >= 0) {
                accept_pending_tcp_peers(now);
            }

            for (auto& sp : sessions_) {
                if (sp->is_link) {
                    drive_link_channel_session(*sp, now);
                } else {
                    drive_external_tcp_session(*sp, now);
                    drive_collision_tcp_conn(*sp, now);
                    if (sp->tcp_fd >= 0) {
                        short ev = POLLIN;
                        if (sp->tcp_connecting || sp->tx_off < sp->tx_buf.size()) {
                            ev = static_cast<short>(ev | POLLOUT);
                        }
                        pfds.push_back(pollfd{sp->tcp_fd, ev, 0});
                    }
                    if (sp->collision_conn.fd >= 0) {
                        short ev = POLLIN;
                        if (sp->collision_conn.tx_off < sp->collision_conn.tx_buf.size()) {
                            ev = static_cast<short>(ev | POLLOUT);
                        }
                        pfds.push_back(pollfd{sp->collision_conn.fd, ev, 0});
                    }
                }
                check_session_timers(*sp, now);
            }

            if (routing_dirty_) {
                recompute_routing_locked();
            }
            sync_all_exports_locked();
            for (auto& sp : sessions_) {
                flush_session_tx(*sp);
            }
            resets.swap(pending_channel_resets_);
        }
        execute_pending_channel_resets(resets);

        if (stop_requested_.load(std::memory_order_acquire)) break;
        if (!pfds.empty()) {
            const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
            if (rc > 0 && !pfds.empty() && pfds[0].fd == rfd &&
                (pfds[0].revents & POLLIN) != 0) {
                drain_wakeup_pipe();
            }
        }
    }
}

void BgpEngine::close_collision_tcp_conn(NeighborSession& sess,
                                         bool send_collision_cease) noexcept {
    if (sess.collision_conn.fd >= 0) {
        if (send_collision_cease) {
            const auto cease =
                encode_bgp_notification(BgpErrorCode::Cease, kBgpCeaseSubcodeCollisionResolution);
            send_raw_tcp_best_effort(sess.collision_conn.fd, cease);
        }
        ::close(sess.collision_conn.fd);
        sess.collision_conn.fd = -1;
    }
    sess.collision_conn.state = BgpFsmState::Idle;
    sess.collision_conn.local_sock_ip.reset();
    sess.collision_conn.rx_buf.clear();
    sess.collision_conn.tx_buf.clear();
    sess.collision_conn.tx_off = 0;
}

bool BgpEngine::promote_collision_tcp_conn(NeighborSession& sess,
                                           std::chrono::steady_clock::time_point now) {
    if (sess.is_link || sess.collision_conn.fd < 0) return false;
    if (sess.tcp_fd >= 0) {
        ::close(sess.tcp_fd);
        sess.tcp_fd = -1;
    }
    sess.tcp_fd = sess.collision_conn.fd;
    sess.collision_conn.fd = -1;
    sess.tcp_connecting = false;
    sess.tcp_is_outbound = false;
    sess.dial_failures = 0;
    sess.local_sock_ip = sess.collision_conn.local_sock_ip;
    sess.state = sess.collision_conn.state;
    sess.rx_buf = std::move(sess.collision_conn.rx_buf);
    sess.tx_buf = std::move(sess.collision_conn.tx_buf);
    sess.tx_off = sess.collision_conn.tx_off;
    sess.negotiated_hold_sec = (sess.cfg_hold_time_sec > 0) ? sess.cfg_hold_time_sec : 180;
    sess.negotiated_keepalive_sec = sess.cfg_keepalive_sec;
    sess.neg_extended_msg = false;
    sess.neg_add_path_rx_v4 = false;
    sess.neg_add_path_tx_v4 = false;
    sess.neg_add_path_rx_v6 = false;
    sess.neg_add_path_tx_v6 = false;
    sess.last_valid_bgp_rx = now;
    sess.last_bgp_tx = now;
    close_collision_tcp_conn(sess, /*send_collision_cease=*/false);

    flush_session_tx(sess);
    process_session_rx(sess, now);
    return true;
}

void BgpEngine::accept_pending_tcp_peers(std::chrono::steady_clock::time_point now) {
    while (listen_fd_ >= 0) {
        sockaddr_storage peer_ss{};
        socklen_t peer_len = sizeof(peer_ss);
        int cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }

        ip_stack::IpAddr src_ip;
        if (peer_ss.ss_family == AF_INET) {
            src_ip.family = 4;
            std::memcpy(src_ip.bytes.data(),
                        &reinterpret_cast<sockaddr_in*>(&peer_ss)->sin_addr, 4);
        } else if (peer_ss.ss_family == AF_INET6) {
            src_ip.family = 6;
            std::memcpy(src_ip.bytes.data(),
                        &reinterpret_cast<sockaddr_in6*>(&peer_ss)->sin6_addr, 16);
        }

        // Strict source-IP filtering against configured externalNeighbors.
        NeighborSession* matched = nullptr;
        for (auto& sp : sessions_) {
            if (!sp->is_link && sp->ext_peer_ip == src_ip) {
                matched = sp.get();
                break;
            }
        }
        if (matched == nullptr || !set_nonblock_cloexec(cfd)) {
            ::close(cfd);
            continue;
        }
        if (matched->state == BgpFsmState::Established) {
            // RFC 4271 §6.8: an already-Established session always wins over a new connection.
            const auto cease =
                encode_bgp_notification(BgpErrorCode::Cease, kBgpCeaseSubcodeCollisionResolution);
            send_raw_tcp_best_effort(cfd, cease);
            ::close(cfd);
            continue;
        }

        tune_tcp_socket(cfd);
        const auto accepted_local_ip = query_local_socket_ip(cfd);

        if (matched->tcp_fd < 0) {
            matched->tcp_fd = cfd;
            matched->tcp_connecting = false;
            matched->tcp_is_outbound = false;
            matched->local_sock_ip = accepted_local_ip;
            matched->rx_buf.clear();
            matched->tx_buf.clear();
            matched->tx_off = 0;
            start_bgp_open(*matched, now);
            continue;
        }

        // Existing non-Established TCP attempt is in flight: stage incoming connection for
        // Resolve simultaneous connections on OPEN (RFC 4271 §6.8, RFC 6286 §2.3).
        close_collision_tcp_conn(*matched, /*send_collision_cease=*/true);

        BgpOpenMessage open;
        open.version = kBgpVersion;
        open.hold_time_sec = matched->cfg_hold_time_sec;
        open.bgp_identifier = config_.router_id;
        open.capabilities.mp_ipv4_unicast = true;
        open.capabilities.mp_ipv6_unicast = true;
        open.capabilities.ext_nexthop_ipv4_via_ipv6 = true;
        open.capabilities.extended_message = true;
        open.capabilities.four_octet_asn = config_.asn;
        open.capabilities.add_path_ipv4 = matched->cfg_add_path;
        open.capabilities.add_path_ipv6 = matched->cfg_add_path;
        open.capabilities.link_local_nexthop = false;
        if (matched->remote_asn != config_.asn && matched->local_role.has_value()) {
            open.capabilities.bgp_role = matched->local_role;
        }

        matched->collision_conn.fd = cfd;
        matched->collision_conn.state = BgpFsmState::OpenSent;
        matched->collision_conn.local_sock_ip = accepted_local_ip;
        matched->collision_conn.rx_buf.clear();
        matched->collision_conn.tx_buf = encode_bgp_open(open);
        matched->collision_conn.tx_off = 0;
        matched->collision_conn.opened_at = now;
        drive_collision_tcp_conn(*matched, now);
    }
}

void BgpEngine::drive_collision_tcp_conn(NeighborSession& sess,
                                         std::chrono::steady_clock::time_point now) {
    if (sess.is_link || sess.collision_conn.fd < 0) return;

    if (sess.state == BgpFsmState::Established) {
        close_collision_tcp_conn(sess, /*send_collision_cease=*/true);
        return;
    }

    const auto hold_limit =
        std::chrono::seconds(sess.cfg_hold_time_sec > 0 ? sess.cfg_hold_time_sec : 30);
    if (now - sess.collision_conn.opened_at >= hold_limit) {
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }

    // 1. Flush pending OPEN bytes on the staged inbound collision socket.
    while (sess.collision_conn.tx_off < sess.collision_conn.tx_buf.size()) {
        const uint8_t* ptr = sess.collision_conn.tx_buf.data() + sess.collision_conn.tx_off;
        const size_t rem = sess.collision_conn.tx_buf.size() - sess.collision_conn.tx_off;
        const ssize_t w = ::send(sess.collision_conn.fd, ptr, rem,
#ifdef MSG_NOSIGNAL
                                 MSG_NOSIGNAL
#else
                                 0
#endif
        );
        if (w > 0) {
            sess.collision_conn.tx_off += static_cast<size_t>(w);
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        }
    }
    if (sess.collision_conn.tx_off >= sess.collision_conn.tx_buf.size()) {
        sess.collision_conn.tx_buf.clear();
        sess.collision_conn.tx_off = 0;
    }

    // 2. Read inbound bytes waiting for the remote speaker's OPEN message.
    uint8_t chunk[4096];
    for (;;) {
        if (sess.collision_conn.fd < 0) return;
        const ssize_t n = ::recv(sess.collision_conn.fd, chunk, sizeof(chunk), 0);
        if (n > 0) {
            sess.collision_conn.rx_buf.insert(sess.collision_conn.rx_buf.end(), chunk, chunk + n);
            if (sess.collision_conn.rx_buf.size() > 2 * kBgpStandardMaxMessage) {
                close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
                return;
            }
        } else if (n == 0) {
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        }
    }

    if (sess.collision_conn.rx_buf.size() < kBgpHeaderSize) return;

    BgpErrorCode err_code = BgpErrorCode::MessageHeaderError;
    uint8_t err_sub = 1;
    std::vector<uint8_t> err_data;
    auto hdr = peek_bgp_frame_header(sess.collision_conn.rx_buf,
                                     /*extended_message_enabled=*/false,
                                     err_code, err_sub, err_data);
    if (!hdr.has_value()) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(err_code, err_sub, err_data));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (sess.collision_conn.rx_buf.size() < hdr->length) return;

    if (hdr->type != BgpMessageType::Open) {
        if (hdr->type != BgpMessageType::Notification) {
            send_raw_tcp_best_effort(
                sess.collision_conn.fd,
                encode_bgp_notification(BgpErrorCode::FiniteStateMachineError, 1));
        }
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }

    std::span<const uint8_t> open_frame(sess.collision_conn.rx_buf.data(), hdr->length);
    auto open = decode_bgp_open(open_frame, err_code, err_sub, err_data);
    if (!open.has_value()) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(err_code, err_sub, err_data));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (open->effective_asn() != sess.remote_asn) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(BgpErrorCode::OpenMessageError, 2));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (sess.remote_asn == config_.asn && open->bgp_identifier == config_.router_id) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(BgpErrorCode::OpenMessageError, 3));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (sess.remote_asn != config_.asn && sess.local_role.has_value()) {
        if (open->capabilities.bgp_role_raw.has_value()) {
            if (!are_bgp_roles_compatible(*sess.local_role, *open->capabilities.bgp_role_raw)) {
                send_raw_tcp_best_effort(
                    sess.collision_conn.fd,
                    encode_bgp_notification(BgpErrorCode::OpenMessageError,
                                            kBgpOpenSubcodeRoleMismatch));
                close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
                return;
            }
        } else if (sess.strict_role) {
            send_raw_tcp_best_effort(
                sess.collision_conn.fd,
                encode_bgp_notification(BgpErrorCode::OpenMessageError,
                                        kBgpOpenSubcodeRoleMismatch));
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        }
    }

    // If primary outbound socket finished TCP handshake in kernel during this tick, advance it
    // from Connect to OpenSent before evaluating RFC 4271 §6.8 collision rules.
    if (sess.tcp_fd >= 0 && sess.tcp_connecting) {
        pollfd pfd{sess.tcp_fd, POLLOUT, 0};
        if (::poll(&pfd, 1, 0) > 0) {
            int so_err = 0;
            socklen_t elen = sizeof(so_err);
            if (::getsockopt(sess.tcp_fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) == 0 &&
                so_err == 0) {
                sess.tcp_connecting = false;
                sess.dial_failures = 0;
                sess.local_sock_ip = query_local_socket_ip(sess.tcp_fd);
                start_bgp_open(sess, now);
            } else {
                ::close(sess.tcp_fd);
                sess.tcp_fd = -1;
                sess.tcp_connecting = false;
            }
        }
    }

    // RFC 4271 §6.8 / RFC 6286 §2.3 collision resolution:
    // - If primary is absent, still stuck in Connect, or also an inbound socket: inbound wins.
    // - If primary is outbound (in OpenSent/OpenConfirm) and collision_conn is inbound:
    //   keep the connection initiated by the speaker with the higher 4-octet BGP Identifier
    //   (tie-breaking on higher ASN per RFC 6286 §2.3).
    bool keep_primary_outbound = false;
    if (sess.tcp_fd >= 0 && !sess.tcp_connecting && sess.tcp_is_outbound) {
        const uint32_t local_id = config_.router_id.to_v4_host_u32();
        const uint32_t remote_id = open->bgp_identifier.to_v4_host_u32();
        keep_primary_outbound =
            (local_id != remote_id) ? (local_id > remote_id) : (config_.asn >= sess.remote_asn);
    }

    if (keep_primary_outbound) {
        close_collision_tcp_conn(sess, /*send_collision_cease=*/true);
        return;
    }

    // Inbound `collision_conn` wins: notify and close old primary socket, then promote
    // `collision_conn` (whose `rx_buf` begins with the validated OPEN frame).
    if (sess.tcp_fd >= 0 && !sess.tcp_connecting) {
        const auto cease =
            encode_bgp_notification(BgpErrorCode::Cease, kBgpCeaseSubcodeCollisionResolution);
        send_raw_tcp_best_effort(sess.tcp_fd, cease);
    }
    (void)promote_collision_tcp_conn(sess, now);
}

void BgpEngine::drive_external_tcp_session(NeighborSession& sess,
                                           std::chrono::steady_clock::time_point now) {
    if (sess.tcp_fd < 0) {
        if (sess.collision_conn.fd >= 0) {
            (void)promote_collision_tcp_conn(sess, now);
            return;
        }
        if (sess.ext_passive || now < sess.idle_hold_until || now < sess.next_dial_at) {
            return;
        }
        const int af = sess.ext_peer_ip.is_v4() ? AF_INET : AF_INET6;
        int fd = ::socket(af, SOCK_STREAM, 0);
        if (fd < 0 || !set_nonblock_cloexec(fd)) {
            if (fd >= 0) ::close(fd);
            sess.next_dial_at = now + std::chrono::milliseconds(500);
            return;
        }
        tune_tcp_socket(fd);

        sockaddr_storage ss{};
        socklen_t slen = 0;
        if (sess.ext_peer_ip.is_v4()) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(sess.ext_port);
            std::memcpy(&sin->sin_addr, sess.ext_peer_ip.bytes.data(), 4);
            slen = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(sess.ext_port);
            std::memcpy(&sin6->sin6_addr, sess.ext_peer_ip.bytes.data(), 16);
            slen = sizeof(sockaddr_in6);
        }

        const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&ss), slen);
        if (rc < 0 && errno != EINPROGRESS) {
            ::close(fd);
            const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
            sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
            return;
        }

        sess.tcp_fd = fd;
        sess.tcp_connecting = (rc < 0);
        sess.tcp_is_outbound = true;
        sess.connect_deadline = now + kTcpConnectRetryTimeout;
        sess.state = BgpFsmState::Connect;
        sess.rx_buf.clear();
        sess.tx_buf.clear();
        sess.tx_off = 0;
        if (!sess.tcp_connecting) {
            sess.local_sock_ip = query_local_socket_ip(fd);
            start_bgp_open(sess, now);
        }
        return;
    }

    if (sess.tcp_connecting) {
        pollfd pfd{sess.tcp_fd, POLLOUT, 0};
        if (::poll(&pfd, 1, 0) <= 0) {
            if (now >= sess.connect_deadline) {
                if (!promote_collision_tcp_conn(sess, now)) {
                    teardown_session(sess, /*reset_transport=*/true, now);
                    const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
                    sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
                }
            }
            return;
        }
        int so_err = 0;
        socklen_t elen = sizeof(so_err);
        if (::getsockopt(sess.tcp_fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) < 0 || so_err != 0) {
            if (!promote_collision_tcp_conn(sess, now)) {
                teardown_session(sess, /*reset_transport=*/true, now);
                const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
                sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
            }
            return;
        }
        sess.tcp_connecting = false;
        sess.dial_failures = 0;
        sess.local_sock_ip = query_local_socket_ip(sess.tcp_fd);
        start_bgp_open(sess, now);
    }

    flush_session_tx(sess);

    uint8_t chunk[8192];
    for (;;) {
        if (sess.tcp_fd < 0) break;
        const ssize_t n = ::recv(sess.tcp_fd, chunk, sizeof(chunk), 0);
        if (n > 0) {
            sess.rx_buf.insert(sess.rx_buf.end(), chunk, chunk + n);
            process_session_rx(sess, now);
            if (sess.rx_buf.size() > 2 * kBgpExtendedMaxMessage) {
                if (sess.state != BgpFsmState::Established &&
                    promote_collision_tcp_conn(sess, now)) {
                    break;
                }
                teardown_session(sess, /*reset_transport=*/true, now);
                break;
            }
        } else if (n == 0) {
            if (sess.state != BgpFsmState::Established &&
                promote_collision_tcp_conn(sess, now)) {
                break;
            }
            teardown_session(sess, /*reset_transport=*/true, now);
            break;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (sess.state != BgpFsmState::Established &&
                promote_collision_tcp_conn(sess, now)) {
                break;
            }
            teardown_session(sess, /*reset_transport=*/true, now);
            break;
        }
    }
}

void BgpEngine::drive_link_channel_session(NeighborSession& sess,
                                           std::chrono::steady_clock::time_point now) {
    if (!sess.link) return;
    const bool was_usable = is_link_data_usable(sess.latest_metrics);
    sess.latest_metrics = sess.link->metrics();
    const bool now_usable = is_link_data_usable(sess.latest_metrics);
    if (was_usable != now_usable || update_telemetry_locked(sess, sess.latest_metrics, now)) {
        routing_dirty_ = true;
    }

    BgpByteChannel& ch = sess.link->bgp_channel();
    const bool open = ch.session_open();
    const uint64_t epoch = ch.session_epoch();

    if (!open) {
        if (sess.channel_bound || sess.state != BgpFsmState::Idle) {
            // Immediate BGP session teardown and route withdrawal when session_open() is false.
            teardown_session(sess, /*reset_transport=*/false, now);
        }
        return;
    }

    if (!sess.channel_bound) {
        if (now < sess.idle_hold_until) return;
        sess.channel_bound = true;
        sess.bound_epoch = epoch;
        sess.rx_buf.clear();
        sess.tx_buf.clear();
        sess.tx_off = 0;
        start_bgp_open(sess, now);
    } else if (epoch != sess.bound_epoch) {
        // A new channel epoch invalidates both buffered messages and learned routes.
        teardown_session(sess, /*reset_transport=*/false, now);
        sess.channel_bound = true;
        sess.bound_epoch = epoch;
        start_bgp_open(sess, now);
    }
    // Within the same epoch, keep the parser buffers and RIB. Transport
    // continuity alone does not restart the BGP hold timer.
    flush_session_tx(sess);

    uint8_t chunk[8192];
    for (;;) {
        if (!sess.channel_bound) break;
        const size_t n = ch.try_read(chunk);
        if (n == 0) break;
        sess.rx_buf.insert(sess.rx_buf.end(), chunk, chunk + n);
        process_session_rx(sess, now);
    }
}

void BgpEngine::flush_session_tx(NeighborSession& sess, bool allow_teardown) {
    if (sess.tx_off >= sess.tx_buf.size()) {
        sess.tx_buf.clear();
        sess.tx_off = 0;
        return;
    }

    bool fatal_send_error = false;
    if (sess.is_link) {
        if (sess.link && (sess.channel_bound || !allow_teardown)) {
            BgpByteChannel& ch = sess.link->bgp_channel();
            while (sess.tx_off < sess.tx_buf.size()) {
                const uint8_t* ptr = sess.tx_buf.data() + sess.tx_off;
                const size_t rem = sess.tx_buf.size() - sess.tx_off;
                const size_t w = ch.try_write(std::span<const uint8_t>(ptr, rem));
                if (w == 0) break;
                sess.tx_off += w;
            }
        }
    } else if (sess.tcp_fd >= 0 && !sess.tcp_connecting) {
        while (sess.tx_off < sess.tx_buf.size()) {
            const uint8_t* ptr = sess.tx_buf.data() + sess.tx_off;
            const size_t rem = sess.tx_buf.size() - sess.tx_off;
            const ssize_t w = ::send(sess.tcp_fd, ptr, rem,
#ifdef MSG_NOSIGNAL
                                     MSG_NOSIGNAL
#else
                                     0
#endif
            );
            if (w > 0) {
                sess.tx_off += static_cast<size_t>(w);
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else if (w < 0) {
                fatal_send_error = true;
                break;
            } else {
                break;
            }
        }
    }

    if (sess.tx_off >= sess.tx_buf.size()) {
        sess.tx_buf.clear();
        sess.tx_off = 0;
    } else if (sess.tx_off > 32768) {
        sess.tx_buf.erase(sess.tx_buf.begin(),
                          sess.tx_buf.begin() + static_cast<std::ptrdiff_t>(sess.tx_off));
        sess.tx_off = 0;
    }

    const size_t pending_bytes = sess.tx_buf.size() - sess.tx_off;
    if (allow_teardown && (fatal_send_error || pending_bytes > kMaxSessionTxBufferBytes)) {
        const auto now = std::chrono::steady_clock::now();
        teardown_session(sess, /*reset_transport=*/true, now);
        sess.idle_hold_until = now + std::chrono::milliseconds(500);
    }
}

void BgpEngine::start_bgp_open(NeighborSession& sess,
                               std::chrono::steady_clock::time_point now) {
    BgpOpenMessage open;
    open.version = kBgpVersion;
    open.hold_time_sec = sess.cfg_hold_time_sec;
    open.bgp_identifier = config_.router_id;
    open.capabilities.mp_ipv4_unicast = true;
    open.capabilities.mp_ipv6_unicast = true;
    open.capabilities.ext_nexthop_ipv4_via_ipv6 = true;
    open.capabilities.extended_message = true;
    open.capabilities.four_octet_asn = config_.asn;
    open.capabilities.add_path_ipv4 = sess.cfg_add_path;
    open.capabilities.add_path_ipv6 = sess.cfg_add_path;
    open.capabilities.link_local_nexthop = sess.is_link;
    if (sess.remote_asn != config_.asn && sess.local_role.has_value()) {
        open.capabilities.bgp_role = sess.local_role;
    }

    const auto frame = encode_bgp_open(open);
    sess.tx_buf.insert(sess.tx_buf.end(), frame.begin(), frame.end());

    sess.state = BgpFsmState::OpenSent;
    sess.negotiated_hold_sec = (sess.cfg_hold_time_sec > 0) ? sess.cfg_hold_time_sec : 180;
    sess.negotiated_keepalive_sec = sess.cfg_keepalive_sec;
    sess.neg_extended_msg = false;
    sess.neg_add_path_rx_v4 = false;
    sess.neg_add_path_tx_v4 = false;
    sess.neg_add_path_rx_v6 = false;
    sess.neg_add_path_tx_v6 = false;
    sess.last_valid_bgp_rx = now;
    sess.last_bgp_tx = now;
    flush_session_tx(sess);
}

void BgpEngine::process_session_rx(NeighborSession& sess,
                                   std::chrono::steady_clock::time_point now) {
    while (sess.rx_buf.size() >= kBgpHeaderSize) {
        BgpErrorCode err_code = BgpErrorCode::MessageHeaderError;
        uint8_t err_sub = 1;
        std::vector<uint8_t> err_data;
        auto hdr = peek_bgp_frame_header(sess.rx_buf, sess.neg_extended_msg,
                                         err_code, err_sub, err_data);
        if (!hdr.has_value()) {
            send_notification_and_reset(sess, err_code, err_sub, err_data, now);
            return;
        }
        if (sess.rx_buf.size() < hdr->length) {
            // Incomplete message: retain parser state across stream rebinds.
            return;
        }

        std::vector<uint8_t> frame(sess.rx_buf.begin(),
                                   sess.rx_buf.begin() + static_cast<std::ptrdiff_t>(hdr->length));
        sess.rx_buf.erase(sess.rx_buf.begin(),
                          sess.rx_buf.begin() + static_cast<std::ptrdiff_t>(hdr->length));

        if (hdr->type == BgpMessageType::Open) {
            handle_open_frame(sess, frame, now);
            if (sess.state == BgpFsmState::Idle) return;
        } else if (hdr->type == BgpMessageType::Keepalive) {
            if (sess.state == BgpFsmState::OpenConfirm) {
                sess.last_valid_bgp_rx = now;  // Valid BGP message refreshes HoldTimer
                sess.state = BgpFsmState::Established;
                close_collision_tcp_conn(sess, /*send_collision_cease=*/true);
                routing_dirty_ = true;
                recompute_routing_locked();
                sync_all_exports_locked();
            } else if (sess.state == BgpFsmState::Established) {
                sess.last_valid_bgp_rx = now;
            } else {
                send_notification_and_reset(sess, BgpErrorCode::FiniteStateMachineError,
                                            1, {}, now);
                return;
            }
        } else if (hdr->type == BgpMessageType::Update) {
            if (sess.state != BgpFsmState::Established) {
                send_notification_and_reset(sess, BgpErrorCode::FiniteStateMachineError,
                                            2, {}, now);
                return;
            }
            handle_update_frame(sess, frame, now);
            if (sess.state == BgpFsmState::Idle) return;
        } else if (hdr->type == BgpMessageType::Notification) {
            ++sess.notifications_received;
            const bool is_collision_cease =
                (frame.size() >= 21 &&
                 frame[19] == static_cast<uint8_t>(BgpErrorCode::Cease) &&
                 frame[20] == kBgpCeaseSubcodeCollisionResolution);
            if (sess.state != BgpFsmState::Established &&
                (is_collision_cease || sess.collision_conn.fd >= 0) &&
                promote_collision_tcp_conn(sess, now)) {
                return;
            }
            teardown_session(sess, /*reset_transport=*/true, now);
            sess.idle_hold_until = now + std::chrono::milliseconds(500);
            return;
        }
    }
}

void BgpEngine::handle_open_frame(NeighborSession& sess,
                                  std::span<const uint8_t> frame,
                                  std::chrono::steady_clock::time_point now) {
    if (sess.state != BgpFsmState::OpenSent) {
        send_notification_and_reset(sess, BgpErrorCode::FiniteStateMachineError, 1, {}, now);
        return;
    }

    BgpErrorCode err_code = BgpErrorCode::OpenMessageError;
    uint8_t err_sub = 0;
    std::vector<uint8_t> err_data;
    auto open = decode_bgp_open(frame, err_code, err_sub, err_data);
    if (!open.has_value()) {
        send_notification_and_reset(sess, err_code, err_sub, err_data, now);
        return;
    }

    if (open->effective_asn() != sess.remote_asn) {
        send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                    2 /* Bad Peer AS */, {}, now);
        return;
    }
    if (sess.remote_asn == config_.asn && open->bgp_identifier == config_.router_id) {
        send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                    3 /* Bad BGP Identifier */, {}, now);
        return;
    }

    // RFC 9234 §4.2: BGP Role capability agreement on eBGP sessions.
    sess.neg_remote_role.reset();
    if (sess.remote_asn != config_.asn) {
        if (sess.local_role.has_value()) {
            if (open->capabilities.bgp_role_raw.has_value()) {
                if (!are_bgp_roles_compatible(*sess.local_role,
                                              *open->capabilities.bgp_role_raw)) {
                    send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                                kBgpOpenSubcodeRoleMismatch, {}, now);
                    return;
                }
                sess.neg_remote_role = open->capabilities.bgp_role;
            } else if (sess.strict_role) {
                send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                            kBgpOpenSubcodeRoleMismatch, {}, now);
                return;
            }
        } else if (open->capabilities.bgp_role.has_value()) {
            sess.neg_remote_role = open->capabilities.bgp_role;
        }
    }

    sess.peer_router_id = open->bgp_identifier;
    sess.negotiated_hold_sec = std::min(sess.cfg_hold_time_sec, open->hold_time_sec);
    if (sess.negotiated_hold_sec == 0) {
        sess.negotiated_keepalive_sec = 0;
    } else {
        const uint16_t third = std::max<uint16_t>(1, sess.negotiated_hold_sec / 3);
        sess.negotiated_keepalive_sec = std::min(sess.cfg_keepalive_sec, third);
    }

    sess.neg_four_byte_asn = open->capabilities.four_octet_asn.has_value();
    sess.neg_extended_msg = open->capabilities.extended_message;
    sess.neg_mp_ipv4 = open->capabilities.mp_ipv4_unicast;
    sess.neg_mp_ipv6 = open->capabilities.mp_ipv6_unicast;
    sess.neg_rfc8950 = sess.neg_mp_ipv4 && open->capabilities.ext_nexthop_ipv4_via_ipv6;
    sess.neg_link_local_nh = sess.is_link && open->capabilities.link_local_nexthop;
    // RFC 7911 §4 directional negotiation: RX requires local Receive + peer Send;
    // TX requires local Send + peer Receive.
    sess.neg_add_path_rx_v4 = add_path_allows_rx(sess.cfg_add_path) &&
                              add_path_allows_tx(open->capabilities.add_path_ipv4);
    sess.neg_add_path_tx_v4 = add_path_allows_tx(sess.cfg_add_path) &&
                              add_path_allows_rx(open->capabilities.add_path_ipv4);
    sess.neg_add_path_rx_v6 = sess.neg_mp_ipv6 &&
                              add_path_allows_rx(sess.cfg_add_path) &&
                              add_path_allows_tx(open->capabilities.add_path_ipv6);
    sess.neg_add_path_tx_v6 = sess.neg_mp_ipv6 &&
                              add_path_allows_tx(sess.cfg_add_path) &&
                              add_path_allows_rx(open->capabilities.add_path_ipv6);

    sess.last_valid_bgp_rx = now;
    sess.state = BgpFsmState::OpenConfirm;

    const auto ka = encode_bgp_keepalive();
    sess.tx_buf.insert(sess.tx_buf.end(), ka.begin(), ka.end());
    sess.last_bgp_tx = now;
    sess.keepalive_wait_dur = std::chrono::milliseconds(0);
    flush_session_tx(sess);
}

void BgpEngine::handle_update_frame(NeighborSession& sess,
                                    std::span<const uint8_t> frame,
                                    std::chrono::steady_clock::time_point now) {
    BgpSessionEncodeParams params;
    params.is_ebgp = (sess.remote_asn != config_.asn);
    params.four_byte_asn = sess.neg_four_byte_asn;
    params.extended_message = sess.neg_extended_msg;
    params.add_path_ipv4 = sess.neg_add_path_rx_v4;
    params.add_path_ipv6 = sess.neg_add_path_rx_v6;

    DecodedBgpUpdate dec = decode_bgp_update(frame, params);
    if (dec.action == UpdateErrorAction::SessionReset) {
        send_notification_and_reset(sess, dec.notify_code, dec.notify_subcode,
                                    dec.notify_data, now);
        return;
    }

    // Valid (or RFC 7606 handled) BGP UPDATE refreshes HoldTimer.
    sess.last_valid_bgp_rx = now;
    ++sess.updates_received;
    sess.attribute_discard_count += dec.discarded_attributes;
    if (dec.action == UpdateErrorAction::TreatAsWithdraw) {
        ++sess.treat_as_withdraw_count;
    }

    bool rib_changed = false;

    // 1. Apply withdrawals first so replacement routes don't double-count against `max_prefixes`.
    for (const auto& wp : dec.withdrawn_paths) {
        const ip_stack::IpCidr w = canonicalize_cidr(wp.prefix);
        const AdjRibKey key{w, wp.path_id};
        const auto it = sess.adj_rib_in.find(key);
        if (it != sess.adj_rib_in.end()) {
            if (w.network.is_v4()) {
                if (sess.adj_in_v4_count > 0) --sess.adj_in_v4_count;
            } else {
                if (sess.adj_in_v6_count > 0) --sess.adj_in_v6_count;
            }
            sess.adj_rib_in.erase(it);
            rib_changed = true;
        }
    }

    // 2. Process reachable NLRIs (both classic IPv4 and MP_REACH_NLRI).
    auto admit_prefix = [&](const BgpNlriEntry& raw_entry,
                            const ip_stack::IpAddr& nh) -> bool {
        const ip_stack::IpCidr p = canonicalize_cidr(raw_entry.prefix);
        const AdjRibKey key{p, raw_entry.path_id};

        LearnedRoute lr;
        lr.prefix = p;
        lr.remote_path_id = raw_entry.path_id;
        lr.next_hop = nh;
        if (is_link_local_v6(nh)) {
            if (!sess.is_link) {
                // Reject link-local next hop on an unscoped external TCP session unless Cap 71.
                if (!sess.neg_link_local_nh) return true;
            }
            lr.next_hop_link_scope = sess.is_link ? sess.link_name : sess.id;
        }
        lr.from_ebgp = (sess.remote_asn != config_.asn);
        lr.from_rr_client = (!lr.from_ebgp && sess.route_reflector_client);
        const uint32_t eff_sess_lp = effective_neighbor_local_pref(
            sess.local_pref, sess.local_pref_explicit, sess.local_role);
        lr.local_pref = lr.from_ebgp
                            ? eff_sess_lp
                            : ((sess.local_pref_explicit || sess.local_pref != 100)
                                   ? sess.local_pref
                                   : dec.attrs.local_pref.value_or(100));
        lr.origin = dec.attrs.origin;
        lr.as_path = dec.attrs.as_path;
        lr.med = dec.attrs.med;
        if (sess.aigp && dec.attrs.aigp_metric.has_value()) {
            lr.received_aigp = dec.attrs.aigp_metric;
        }
        lr.communities = dec.attrs.communities;
        lr.large_communities = dec.attrs.large_communities;
        lr.otc = dec.attrs.otc;
        lr.originator_id = dec.attrs.originator_id;
        lr.cluster_list = dec.attrs.cluster_list;
        lr.sender_router_id = sess.peer_router_id;

        // RFC 9234 §5 Ingress OTC leak detection and missing-OTC stamping (IPv4/IPv6 Unicast).
        bool otc_leak = false;
        if (lr.from_ebgp && sess.local_role.has_value()) {
            const BgpRole remote_role = implied_remote_bgp_role(*sess.local_role);
            if (remote_role == BgpRole::Customer || remote_role == BgpRole::RsClient) {
                if (lr.otc.has_value()) {
                    otc_leak = true;
                }
            } else if (remote_role == BgpRole::Peer) {
                if (lr.otc.has_value() && *lr.otc != sess.remote_asn) {
                    otc_leak = true;
                } else if (!lr.otc.has_value()) {
                    lr.otc = sess.remote_asn;
                }
            } else if (remote_role == BgpRole::Provider || remote_role == BgpRole::Rs) {
                if (!lr.otc.has_value()) {
                    lr.otc = sess.remote_asn;
                }
            }
        }

        auto withdraw_existing_key = [&]() {
            const auto existing = sess.adj_rib_in.find(key);
            if (existing != sess.adj_rib_in.end()) {
                if (p.network.is_v4()) --sess.adj_in_v4_count;
                else --sess.adj_in_v6_count;
                sess.adj_rib_in.erase(existing);
                rib_changed = true;
            }
        };

        if (otc_leak || !validate_import_route_locked(sess, p, lr)) {
            if (otc_leak) {
                ++sess.route_leaks_rejected;
            }
            // A rejected replacement withdraws the accepted path with the same key.
            withdraw_existing_key();
            return true;
        }

        if (sess.import_policy.has_value()) {
            RouteMapMutableRoute mut;
            mut.local_pref = lr.local_pref;
            mut.med = lr.med;
            mut.origin = lr.origin;
            mut.as_path = lr.as_path;
            mut.communities = lr.communities;
            mut.large_communities = lr.large_communities;
            mut.aigp_metric = lr.received_aigp;
            mut.otc = lr.otc;
            if (!apply_route_map(*sess.import_policy, RouteMapDirection::Import,
                                 config_.asn, sess.remote_asn, p, mut) ||
                as_path_contains(mut.as_path, config_.asn)) {
                ++sess.policy_rejects_in;
                withdraw_existing_key();
                return true;
            }
            lr.local_pref = mut.local_pref;
            lr.med = mut.med;
            lr.origin = mut.origin;
            lr.as_path = std::move(mut.as_path);
            lr.communities = std::move(mut.communities);
            lr.large_communities = std::move(mut.large_communities);
            if (sess.aigp || mut.aigp_metric.has_value()) {
                lr.received_aigp = mut.aigp_metric;
            }
        }

        const auto existing = sess.adj_rib_in.find(key);
        if (existing == sess.adj_rib_in.end()) {
            const size_t new_fam_count =
                (p.network.is_v4() ? sess.adj_in_v4_count : sess.adj_in_v6_count) + 1;
            if (sess.max_prefixes > 0 && new_fam_count > sess.max_prefixes) {
                // Reject the excess prefix before publishing it to the RIB.
                const auto cease_data = encode_max_prefix_cease_data(
                    p.network.is_v4() ? kAfiIpv4 : kAfiIpv6, sess.max_prefixes);
                send_notification_and_reset(sess, BgpErrorCode::Cease,
                                            1 /* Max Prefixes Reached */, cease_data, now);
                return false;
            }
            if (p.network.is_v4()) ++sess.adj_in_v4_count;
            else ++sess.adj_in_v6_count;
        }

        sess.adj_rib_in[key] = std::move(lr);
        rib_changed = true;
        return true;
    };

    if (!dec.classic_nlri_v4_paths.empty() && dec.attrs.next_hop_v4.has_value()) {
        for (const auto& entry : dec.classic_nlri_v4_paths) {
            if (!admit_prefix(entry, *dec.attrs.next_hop_v4)) return;
        }
    }

    if (!dec.attrs.mp_reach_paths.empty() && dec.attrs.mp_next_hop.has_value()) {
        const ip_stack::IpAddr& mp_nh = *dec.attrs.mp_next_hop;
        for (const auto& entry : dec.attrs.mp_reach_paths) {
            // IPv4 NLRI with IPv6 next hop requires negotiated RFC 8950.
            if (entry.prefix.network.is_v4() && mp_nh.is_v6() && !sess.neg_rfc8950) {
                continue;
            }
            if (entry.prefix.network.is_v6() && !sess.neg_mp_ipv6) {
                continue;
            }
            if (!admit_prefix(entry, mp_nh)) return;
        }
    }

    if (rib_changed) {
        routing_dirty_ = true;
        recompute_routing_locked();
        sync_all_exports_locked();
    }
}

void BgpEngine::check_session_timers(NeighborSession& sess,
                                     std::chrono::steady_clock::time_point now) {
    if (sess.state == BgpFsmState::Idle) return;
    if (sess.state == BgpFsmState::Connect) {
        if (!sess.is_link && sess.tcp_connecting && now >= sess.connect_deadline) {
            if (!promote_collision_tcp_conn(sess, now)) {
                teardown_session(sess, /*reset_transport=*/true, now);
                const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
                sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
            }
        }
        return;
    }

    if (sess.negotiated_hold_sec > 0) {
        const auto hold_dur = std::chrono::seconds(sess.negotiated_hold_sec);
        if (now - sess.last_valid_bgp_rx >= hold_dur) {
            send_notification_and_reset(sess, BgpErrorCode::HoldTimerExpired, 0, {}, now);
            return;
        }
    }

    if (sess.state == BgpFsmState::Established && sess.negotiated_keepalive_sec > 0) {
        // RFC 4271 §10: jitter each Keepalive interval uniformly in [0.75, 1.00] * KeepaliveTime
        // to prevent periodic heartbeat synchronization across idle links.
        if (sess.keepalive_wait_dur.count() <= 0) {
            thread_local std::mt19937_64 rng{std::random_device{}()};
            const int64_t base_ms = int64_t(sess.negotiated_keepalive_sec) * 1000;
            const int64_t lo_ms = std::max<int64_t>(1, (base_ms * 75) / 100);
            std::uniform_int_distribution<int64_t> dist(lo_ms, std::max<int64_t>(lo_ms, base_ms));
            sess.keepalive_wait_dur = std::chrono::milliseconds(dist(rng));
        }
        if (now - sess.last_bgp_tx >= sess.keepalive_wait_dur) {
            const auto ka = encode_bgp_keepalive();
            sess.tx_buf.insert(sess.tx_buf.end(), ka.begin(), ka.end());
            sess.last_bgp_tx = now;
            sess.keepalive_wait_dur = std::chrono::milliseconds(0);
            flush_session_tx(sess);
        }
    }
}

void BgpEngine::send_notification_and_reset(NeighborSession& sess,
                                            BgpErrorCode code,
                                            uint8_t subcode,
                                            std::span<const uint8_t> data,
                                            std::chrono::steady_clock::time_point now) {
    const auto notif = encode_bgp_notification(code, subcode, data);
    // If no partial frame has been transmitted yet, discard queued outbound UPDATEs so the
    // fatal NOTIFICATION fits into the channel/socket send buffer immediately before reset.
    if (sess.tx_off == 0) {
        sess.tx_buf.clear();
    }
    sess.tx_buf.insert(sess.tx_buf.end(), notif.begin(), notif.end());
    ++sess.notifications_sent;
    flush_session_tx(sess, /*allow_teardown=*/false);
    teardown_session(sess, /*reset_transport=*/true, now);
    sess.idle_hold_until = now + std::chrono::milliseconds(500);
}

void BgpEngine::teardown_session(NeighborSession& sess,
                                 bool reset_transport,
                                 std::chrono::steady_clock::time_point now) {
    (void)now;
    const bool had_routes = !sess.adj_rib_in.empty() || sess.state == BgpFsmState::Established;

    if (sess.is_link) {
        if (reset_transport && sess.link) {
            // Flush any queued bytes (such as NOTIFICATION) before scheduling the epoch-bound
            // channel reset, and bind the reset to the current channel epoch so a delayed reset
            // can never kill an already-reconnected session.
            flush_session_tx(sess, /*allow_teardown=*/false);
            const uint64_t expected_ep =
                sess.channel_bound ? sess.bound_epoch : sess.link->bgp_channel().session_epoch();
            pending_channel_resets_.push_back(PendingChannelReset{sess.link, expected_ep});
        }
        sess.channel_bound = false;
    } else {
        if (sess.tcp_fd >= 0) {
            flush_session_tx(sess, /*allow_teardown=*/false);
            ::close(sess.tcp_fd);
            sess.tcp_fd = -1;
        }
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        sess.tcp_connecting = false;
        sess.tcp_is_outbound = false;
        sess.local_sock_ip.reset();
    }

    sess.state = BgpFsmState::Idle;
    sess.neg_remote_role.reset();
    sess.neg_add_path_rx_v4 = false;
    sess.neg_add_path_tx_v4 = false;
    sess.neg_add_path_rx_v6 = false;
    sess.neg_add_path_tx_v6 = false;
    sess.rx_buf.clear();
    sess.tx_buf.clear();
    sess.tx_off = 0;
    sess.adj_rib_in.clear();
    sess.adj_in_v4_count = 0;
    sess.adj_in_v6_count = 0;
    sess.adj_rib_out.clear();

    if (had_routes && !stop_requested_.load(std::memory_order_acquire)) {
        routing_dirty_ = true;
        recompute_routing_locked();
        sync_all_exports_locked();
    }
}

bool BgpEngine::validate_import_route_locked(const NeighborSession& sess,
                                             const ip_stack::IpCidr& prefix,
                                             const LearnedRoute& route) const {
    // 1. Default-deny `allow_in_prefixes` (empty denies all; `/0` requires exact `/0` rule).
    if (!prefix_list_allows(sess.allow_in_prefixes, prefix)) {
        return false;
    }
    // 2. Reject bogon and reserved destination NLRIs (`127.0.0.0/8`, `224.0.0.0/4`,
    //    `ff00::/8`, `fe80::/10`, `::/1..::/128`, etc.) and invalid next-hop addresses.
    if (is_bogon_or_reserved_nlri(prefix) || is_invalid_bgp_next_hop_addr(route.next_hop)) {
        return false;
    }
    // 3. Reject AS_PATH loops (`local_asn` in AS_PATH) and on eBGP verify first AS == remote_asn
    //    (unless peering as an RS-Client with a transparent Route Server).
    if (as_path_contains(route.as_path, config_.asn)) {
        return false;
    }
    if (route.from_ebgp) {
        const bool remote_is_route_server =
            (sess.local_role == BgpRole::RsClient) ||
            (sess.neg_remote_role == BgpRole::Rs);
        if (!remote_is_route_server) {
            const auto lead_as = first_neighbor_as(route.as_path);
            if (!lead_as.has_value() || *lead_as != sess.remote_asn) {
                return false;
            }
        }
    }
    // 4. Reject RFC 4456 Route Reflector loops (`ORIGINATOR_ID` or `CLUSTER_LIST`).
    if (route.originator_id.has_value() && *route.originator_id == config_.router_id) {
        return false;
    }
    for (const auto& cid : route.cluster_list) {
        if (cid == config_.router_id) return false;
    }
    // 5. Reject next hops equal to our own local addresses.
    if (local_vll_.valid() && route.next_hop == local_vll_) {
        return false;
    }
    for (const auto& local_cidr : config_.effective_local_addresses()) {
        if (route.next_hop == local_cidr.network) return false;
        // Reject learned prefixes that hijack a local interface address (except `/0` default).
        if (prefix.prefix > 0 && prefix.network.family == local_cidr.network.family) {
            const ip_stack::IpCidr local_net = canonicalize_cidr(local_cidr);
            if (prefix == local_net ||
                (prefix.prefix >= local_net.prefix && prefix.contains(local_cidr.network))) {
                return false;
            }
        }
    }
    // 6. Reject conflicting local origins (`cfg.networks`).
    for (const auto& local_orig : config_.networks) {
        if (canonicalize_cidr(local_orig) == prefix) {
            return false;
        }
    }
    return true;
}

}  // namespace kerlico::bgp
