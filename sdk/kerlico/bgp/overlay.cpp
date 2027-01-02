#include "kerlico/bgp/bgp.hpp"

#include <algorithm>
#include <cstring>
#include <set>

namespace kerlico::bgp {

struct OverlayRouter::CallbackGate {
    std::atomic<bool> active{true};
    std::shared_ptr<FibRouter> fib;
    std::shared_ptr<RouteBackend> route_backend;
    std::shared_ptr<KernelRouteSync> route_sync;
    std::shared_ptr<BgpEngine> engine;
};

/// Client-only user-space L3/L4 adapter (`new_flow_fn = nullptr`) allowing `PortForwardManager`
/// to inject forwarded TCP/UDP packets directly into `FibRouter` without crossing the host OS
/// `TUN` descriptor. Intercepts return packets matching tracked port-forward 5-tuples while
/// passing all other `LocalTun` packets straight through to `inner_tun_`.
class OverlayRouter::OverlayForwardClientTun final : public TunDevice {
public:
    OverlayForwardClientTun(std::string name,
                            uint16_t mtu,
                            std::shared_ptr<TunDevice> inner_tun)
        : name_(std::move(name)),
          mtu_(mtu),
          inner_tun_(std::move(inner_tun)) {
        stack_ = std::make_unique<ip_stack::UserSpaceStack>(
            mtu_,
            [this](uint64_t, std::vector<uint8_t> ip_pkt) {
                this->emit_to_router(ip_pkt);
            },
            nullptr);

        tick_thread_ = CompactThread([this]() { this->tick_loop(); });
    }

    ~OverlayForwardClientTun() override {
        stop();
    }

    uint16_t mtu() const override { return inner_tun_ ? inner_tun_->mtu() : mtu_; }

    size_t read_packet(std::span<uint8_t> out) override {
        return inner_tun_ ? inner_tun_->read_packet(out) : 0;
    }

    bool write_packet(std::span<const uint8_t> ip_packet) override {
        if (stopped_.load(std::memory_order_acquire) || ip_packet.empty()) return false;
        if (stack_->consume_if_tracked(0, ip_packet.data(), ip_packet.size())) {
            return true;
        }
        if (inner_tun_) {
            return inner_tun_->write_packet(ip_packet);
        }
        // Handle ICMP Echo ping replies when `tun.enabled == false` while rejecting unsolicited L4.
        stack_->receive_ip_packet(0, ip_packet.data(), ip_packet.size());
        return true;
    }

    void set_packet_sink(PacketSinkFn sink) override {
        {
            std::lock_guard<std::mutex> lock(sink_mutex_);
            router_sink_ = sink;
        }
        if (inner_tun_) {
            inner_tun_->set_packet_sink(std::move(sink));
        }
    }

    std::string interface_name() const override {
        return inner_tun_ ? inner_tun_->interface_name() : name_;
    }

    void stop() override {
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
        {
            std::lock_guard<std::mutex> lock(sink_mutex_);
            router_sink_ = {};
        }
        {
            std::lock_guard<std::mutex> lock(tick_mutex_);
            tick_stop_ = true;
        }
        tick_cv_.notify_all();
        if (tick_thread_.joinable()) {
            tick_thread_.join();
        }
        if (stack_) {
            stack_->close_all();
        }
        if (inner_tun_) {
            inner_tun_->stop();
        }
    }

    std::shared_ptr<ip_stack::TunnelStream> dial_tcp(const ip_stack::IpAddr& local_ip,
                                                     const ip_stack::IpAddr& target_ip,
                                                     uint16_t target_port,
                                                     int connect_timeout_ms) {
        if (stopped_.load(std::memory_order_acquire) || !stack_) return nullptr;
        return stack_->dial_tcp(local_ip, target_ip, target_port, connect_timeout_ms);
    }

    std::shared_ptr<ip_stack::TunnelStream> open_udp(const ip_stack::IpAddr& local_ip,
                                                     const ip_stack::IpAddr& target_ip,
                                                     uint16_t target_port) {
        if (stopped_.load(std::memory_order_acquire) || !stack_) return nullptr;
        return stack_->open_udp(local_ip, target_ip, target_port);
    }

private:
    void emit_to_router(std::span<const uint8_t> pkt) {
        PacketSinkFn sink;
        {
            std::lock_guard<std::mutex> lock(sink_mutex_);
            sink = router_sink_;
        }
        if (sink) {
            sink(pkt);
        }
    }

    void tick_loop() {
        std::unique_lock<std::mutex> lock(tick_mutex_);
        while (!tick_stop_) {
            tick_cv_.wait_for(lock, std::chrono::milliseconds(10),
                              [this]() { return tick_stop_; });
            if (tick_stop_) break;
            lock.unlock();
            if (stack_) stack_->tick();
            lock.lock();
        }
    }

    std::string name_;
    uint16_t mtu_{1360};
    std::shared_ptr<TunDevice> inner_tun_;
    std::unique_ptr<ip_stack::UserSpaceStack> stack_;

    std::mutex sink_mutex_;
    PacketSinkFn router_sink_;

    std::mutex tick_mutex_;
    std::condition_variable tick_cv_;
    bool tick_stop_{false};
    CompactThread tick_thread_;
    std::atomic<bool> stopped_{false};
};

OverlayRouter::OverlayRouter(RouterConfig config)
    : OverlayRouter(std::move(config), Options{}) {}

OverlayRouter::OverlayRouter(RouterConfig config, Options options)
    : config_(std::move(config)),
      options_(std::move(options)),
      fib_router_(std::make_shared<FibRouter>(options_.icmp_rate_per_sec, options_.icmp_burst)) {}

OverlayRouter::~OverlayRouter() {
    stop();
}

std::shared_ptr<ip_stack::TunnelStream> OverlayRouter::dial_overlay_tcp(
    const ip_stack::IpAddr& target_ip,
    uint16_t target_port,
    int connect_timeout_ms) {
    if (!started_.load(std::memory_order_acquire) ||
        stopped_.load(std::memory_order_acquire) ||
        !forward_tun_ || !target_ip.valid() || target_port == 0) {
        return nullptr;
    }
    const auto& src = target_ip.is_v4() ? local_v4_ : local_v6_;
    if (!src.has_value()) return nullptr;
    return forward_tun_->dial_tcp(*src, target_ip, target_port, connect_timeout_ms);
}

std::shared_ptr<ip_stack::TunnelStream> OverlayRouter::open_overlay_udp(
    const ip_stack::IpAddr& target_ip,
    uint16_t target_port) {
    if (!started_.load(std::memory_order_acquire) ||
        stopped_.load(std::memory_order_acquire) ||
        !forward_tun_ || !target_ip.valid() || target_port == 0) {
        return nullptr;
    }
    const auto& src = target_ip.is_v4() ? local_v4_ : local_v6_;
    if (!src.has_value()) return nullptr;
    return forward_tun_->open_udp(*src, target_ip, target_port);
}

std::shared_ptr<ip_stack::TunnelStream> OverlayRouter::dial_overlay_candidates(
    const std::vector<std::string>& v4_ips,
    const std::vector<std::string>& v6_ips,
    uint16_t target_port,
    Transport transport,
    int connect_timeout_ms) {
    if (!started_.load(std::memory_order_acquire) ||
        stopped_.load(std::memory_order_acquire) ||
        !forward_tun_ || target_port == 0) {
        return nullptr;
    }
    auto fib = current_fib();
    if (!fib) return nullptr;

    std::vector<ip_stack::IpAddr> candidates;
    auto push_candidates = [&](const std::vector<std::string>& list, bool want_v4) {
        const auto& local_src = want_v4 ? local_v4_ : local_v6_;
        if (!local_src.has_value()) return;
        for (const auto& s : list) {
            auto ip = ip_stack::IpAddr::parse(s);
            if (!ip.has_value() || ip->is_v4() != want_v4) continue;
            if (is_unspecified_addr(*ip) || is_loopback_addr(*ip) ||
                is_multicast_or_broadcast_addr(*ip) || is_link_local_v6(*ip)) {
                continue;
            }
            const FibRouteEntry* route = fib->lookup(*ip);
            // Forward strictly to remote BGP peer routes (`PeerLink`), never local/drop.
            if (!route || route->disposition != FibDisposition::PeerLink) continue;
            candidates.push_back(*ip);
        }
    };
    push_candidates(v4_ips, true);
    push_candidates(v6_ips, false);

    for (const auto& dst_ip : candidates) {
        if (transport == Transport::Tcp) {
            auto s = dial_overlay_tcp(dst_ip, target_port, connect_timeout_ms);
            if (s) return s;
        } else {
            auto s = open_overlay_udp(dst_ip, target_port);
            if (s) return s;
        }
    }
    return nullptr;
}

bool OverlayRouter::add_peer_link(const std::string& link_name,
                                  std::shared_ptr<PeerLink> link,
                                  std::string& error) {
    if (started_.load(std::memory_order_acquire)) {
        error = "cannot add PeerLink after OverlayRouter::start()";
        return false;
    }
    if (!link) {
        error = "PeerLink is null";
        return false;
    }
    bool configured = false;
    for (const auto& n : config_.neighbors) {
        if (n.link == link_name) {
            configured = true;
            break;
        }
    }
    if (!configured) {
        error = "no BGP neighbor configured for link '" + link_name + "'";
        return false;
    }
    attached_links_[link_name] = std::move(link);
    return true;
}

bool OverlayRouter::start(std::string& error) {
    if (started_.load(std::memory_order_acquire)) return true;
    if (!validate_router_config(config_, error)) return false;

    local_v4_.reset();
    local_v6_.reset();
    for (const auto& cidr : config_.effective_local_addresses()) {
        if (!cidr.network.valid()) continue;
        if (cidr.network.is_v4() && !local_v4_.has_value()) {
            local_v4_ = cidr.network;
        } else if (cidr.network.is_v6() && !is_link_local_v6(cidr.network) &&
                   !local_v6_.has_value()) {
            local_v6_ = cidr.network;
        }
    }

    if (config_.forward_client_enabled && !local_v4_.has_value() && !local_v6_.has_value()) {
        error = "BGP port forwarding requires at least one local BGP interface or network address";
        return false;
    }

    std::shared_ptr<TunDevice> base_tun;
    if (options_.custom_tun) {
        base_tun = options_.custom_tun;
        memory_tun_ = std::dynamic_pointer_cast<MemoryTunDevice>(base_tun);
    } else if (config_.tun.enabled) {
        auto os_tun = create_os_tun(config_.tun, error);
        if (!os_tun) return false;
        base_tun = std::shared_ptr<TunDevice>(std::move(os_tun));
        config_.tun.name = base_tun->interface_name();
    } else if (!config_.forward_client_enabled) {
        memory_tun_ = std::make_shared<MemoryTunDevice>(
            config_.tun.name.empty() ? "memtun0" : config_.tun.name, config_.tun.mtu);
        base_tun = memory_tun_;
    }

    if (config_.forward_client_enabled) {
        forward_tun_ = std::make_shared<OverlayForwardClientTun>(
            config_.tun.name.empty() ? "fwd0" : config_.tun.name,
            config_.tun.mtu,
            base_tun);
        tun_ = forward_tun_;
    } else {
        tun_ = base_tun;
    }

    if (config_.tun.name.empty() && tun_) {
        config_.tun.name = tun_->interface_name();
    }

    fib_router_->set_tun_device(tun_);

    // A custom TUN must opt into host route changes with its own backend.
    if (options_.custom_route_backend) {
        route_backend_ = options_.custom_route_backend;
    } else if (config_.tun.enabled && !options_.custom_tun) {
        route_backend_ = create_os_route_backend(error);
        if (!route_backend_) {
            tun_->stop();
            return false;
        }
    }

    if (route_backend_) {
        route_sync_ = std::make_shared<KernelRouteSync>(route_backend_, tun_->interface_name());
        if (config_.tun.initcwnd > 0 || config_.tun.initrwnd > 0) {
            route_sync_->set_overlay_route_metrics(config_.tun.initcwnd, config_.tun.initrwnd);
        }
        std::vector<ip_stack::IpAddr> endpoints = options_.protected_endpoints;
        for (const auto& ext : config_.external_neighbors) {
            if (auto eip = ip_stack::IpAddr::parse(ext.address); eip.has_value()) {
                endpoints.push_back(*eip);
            }
        }
        (void)route_sync_->set_protected_endpoints(endpoints);
    }

    if (config_.transit_tcp_pep.enabled) {
        auto fib = fib_router_;
        transit_pep_ = std::make_shared<TransitTcpPep>(
            config_.transit_tcp_pep,
            config_.tun.mtu,
            [fib](std::span<const uint8_t> pkt) { (void)fib->emit_pep_packet(pkt); });
        transit_pep_->start();
        fib_router_->set_transit_pep(transit_pep_);
    }

    engine_ = std::make_shared<BgpEngine>(config_, fib_router_,
                                          route_sync_.get(), route_backend_.get());
    for (const auto& [name, link] : attached_links_) {
        if (!engine_->attach_peer_link(name, link, error)) {
            if (route_sync_) route_sync_->stop_before_tun_close();
            if (tun_) tun_->stop();
            return false;
        }
    }

    // Callbacks may signal the engine as soon as they are installed.
    if (!engine_->start(error)) {
        if (route_sync_) route_sync_->stop_before_tun_close();
        if (tun_) tun_->stop();
        return false;
    }

    auto gate = std::make_shared<CallbackGate>();
    gate->active.store(true, std::memory_order_release);
    gate->fib = fib_router_;
    gate->route_backend = route_backend_;
    gate->route_sync = route_sync_;
    gate->engine = engine_;
    callback_gate_ = gate;

    if (tun_) {
        tun_->set_packet_sink([gate](std::span<const uint8_t> pkt) {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->fib->on_tun_packet(pkt);
        });
    }

    for (const auto& [name, link] : attached_links_) {
        link->set_packet_sink([gate, name](std::span<const uint8_t> pkt) {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->fib->on_peer_packet(name, pkt);
        });
        link->set_state_callback([gate, name](const LinkMetrics& m) {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->engine->on_link_state_change(name, m);
        });
        link->bgp_channel().set_event_callback([gate, name]() {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->engine->notify_channel_event(name);
        });
        engine_->notify_channel_event(name);
    }

    started_.store(true, std::memory_order_release);
    return true;
}

void OverlayRouter::stop() {
    if (!started_.load(std::memory_order_acquire)) return;
    if (stopped_.exchange(true, std::memory_order_acq_rel)) return;

    // In-flight callbacks may outlive registration. Close the gate before
    // clearing the sinks so a late callback cannot republish withdrawn routes.
    if (callback_gate_) {
        callback_gate_->active.store(false, std::memory_order_release);
    }
    if (tun_) {
        tun_->set_packet_sink({});
    }
    for (const auto& [name, link] : attached_links_) {
        (void)name;
        if (!link) continue;
        link->set_packet_sink({});
        link->set_state_callback({});
        link->bgp_channel().set_event_callback({});
    }

    if (engine_) {
        engine_->stop();
    }

    if (transit_pep_) {
        fib_router_->set_transit_pep(nullptr);
        transit_pep_->stop();
        transit_pep_.reset();
    }

    // The backend needs the live interface to identify the routes it owns.
    if (route_sync_) {
        route_sync_->stop_before_tun_close();
    }

    if (tun_) {
        tun_->stop();
    }
}

bool OverlayRouter::reload(const RouterConfig& next,
                           const std::map<std::string, std::shared_ptr<PeerLink>>& next_links,
                           const std::vector<ip_stack::IpAddr>& protected_endpoints,
                           bool& requires_restart,
                           std::string& error) {
    requires_restart = false;
    error.clear();
    if (!started_.load(std::memory_order_acquire) ||
        stopped_.load(std::memory_order_acquire) || !engine_) {
        error = "overlay router is not running";
        return false;
    }
    if (!validate_router_config(next, error)) return false;

    std::map<std::string, std::shared_ptr<PeerLink>> neighbor_links;
    for (const auto& nb : next.neighbors) {
        auto it = next_links.find(nb.link);
        if (it == next_links.end() || !it->second) {
            error = "missing PeerLink for BGP neighbor '" + nb.link + "'";
            return false;
        }
        neighbor_links[nb.link] = it->second;
    }

    if (!engine_->reload_config(next, neighbor_links, requires_restart, error)) {
        return false;
    }

    // Detach callbacks from removed or replaced PeerLinks.
    for (const auto& [name, old_link] : attached_links_) {
        auto it = neighbor_links.find(name);
        if (old_link && (it == neighbor_links.end() || it->second.get() != old_link.get())) {
            old_link->set_packet_sink({});
            old_link->set_state_callback({});
            old_link->bgp_channel().set_event_callback({});
        }
    }

    // Attach callbacks to newly added or replaced PeerLinks.
    auto gate = callback_gate_;
    for (const auto& [name, link] : neighbor_links) {
        auto old_it = attached_links_.find(name);
        if (old_it == attached_links_.end() || old_it->second.get() != link.get()) {
            link->set_packet_sink([gate, name](std::span<const uint8_t> pkt) {
                if (!gate->active.load(std::memory_order_acquire)) return;
                gate->fib->on_peer_packet(name, pkt);
            });
            link->set_state_callback([gate, name](const LinkMetrics& m) {
                if (!gate->active.load(std::memory_order_acquire)) return;
                gate->engine->on_link_state_change(name, m);
            });
            link->bgp_channel().set_event_callback([gate, name]() {
                if (!gate->active.load(std::memory_order_acquire)) return;
                gate->engine->notify_channel_event(name);
            });
            engine_->notify_channel_event(name);
        }
    }

    attached_links_ = std::move(neighbor_links);
    config_.networks = next.networks;
    config_.max_paths = next.max_paths;
    config_.route_maps = next.route_maps;
    config_.neighbors = next.neighbors;
    config_.external_neighbors = next.external_neighbors;
    config_.transit_tcp_pep = next.transit_tcp_pep;
    if (transit_pep_) {
        transit_pep_->update_config(next.transit_tcp_pep);
    } else if (next.transit_tcp_pep.enabled) {
        auto fib = fib_router_;
        transit_pep_ = std::make_shared<TransitTcpPep>(
            next.transit_tcp_pep,
            config_.tun.mtu,
            [fib](std::span<const uint8_t> pkt) { (void)fib->emit_pep_packet(pkt); });
        transit_pep_->start();
        fib_router_->set_transit_pep(transit_pep_);
    }
    (void)set_protected_endpoints(protected_endpoints);
    return true;
}

bool OverlayRouter::set_protected_endpoints(const std::vector<ip_stack::IpAddr>& endpoints) {
    if (!route_sync_) return true;
    std::vector<ip_stack::IpAddr> merged = endpoints;
    for (const auto& ext : config_.external_neighbors) {
        if (auto eip = ip_stack::IpAddr::parse(ext.address); eip.has_value()) {
            merged.push_back(*eip);
        }
    }
    return route_sync_->set_protected_endpoints(merged);
}

}  // namespace kerlico::bgp
