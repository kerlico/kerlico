#include "kerlico/ip_stack/ip_stack.hpp"

#include "kerlico/ip_stack/packet.hpp"
#include "kerlico/ip_stack/stack_core.hpp"
#include "kerlico/ip_stack/tcp.hpp"
#include "kerlico/ip_stack/udp.hpp"

#include <algorithm>
#include <cstring>
#include <iterator>

namespace kerlico::ip_stack {

namespace {

constexpr size_t kMaxRecentClientTuples = 2048;

}  // namespace

void WorkerReaper::begin_shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    shutdown_ = true;
}

bool WorkerReaper::spawn(std::function<void()> fn) {
    reap_finished();
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutdown_) return false;
    try {
        auto entry = std::make_shared<Entry>();
        workers_.push_back(entry);
        try {
            entry->thread = std::thread([entry, task = std::move(fn)]() mutable {
                try {
                    task();
                } catch (...) {
                    // Mark failed worker finished so reap_finished() and join_all() remain healthy.
                }
                entry->done.store(true, std::memory_order_release);
            });
        } catch (...) {
            workers_.pop_back();
            return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

void WorkerReaper::reap_finished() {
    std::vector<std::shared_ptr<Entry>> finished;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                finished.push_back(std::move(*it));
                it = workers_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& e : finished) {
        if (e->thread.joinable()) {
            e->thread.join();
        }
    }
}

void WorkerReaper::join_all() {
    std::vector<std::shared_ptr<Entry>> remaining;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        shutdown_ = true;
        remaining.swap(workers_);
    }
    for (auto& e : remaining) {
        if (e->thread.joinable()) {
            e->thread.join();
        }
    }
}

struct UserSpaceStack::StackCore::CallbackGuard {
    explicit CallbackGuard(StackCore* owner) : self(owner) {
        ReentrantDepthTracker<StackCallbackTag>::enter(self);
    }

    ~CallbackGuard() {
        ReentrantDepthTracker<StackCallbackTag>::leave(self);
        std::lock_guard<std::mutex> lock(self->sink_mu);
        --self->inflight_callbacks;
        self->sink_cv.notify_all();
    }

    StackCore* self;
};

bool UserSpaceStack::StackCore::ensure_reactor_locked() {
    if (!reactor) {
        try {
            reactor = IpStackRelayReactor::acquire(this);
        } catch (const std::system_error&) {
            return false;
        }
    }
    return true;
}

void UserSpaceStack::StackCore::send_packet(uint64_t peer_id, std::vector<uint8_t> pkt) {
    if (is_closed()) return;
    std::shared_ptr<const SendPacketFn> fn;
    {
        std::lock_guard<std::mutex> lock(sink_mu);
        if (is_closed() || sinks_detached || !send_fn) return;
        fn = send_fn;
        ++inflight_callbacks;
    }
    CallbackGuard guard{this};
    (*fn)(peer_id, std::move(pkt));
}

void UserSpaceStack::StackCore::dispatch_new_flow(
    uint64_t peer_id, Destination dest, std::shared_ptr<TunnelStream> stream) {
    if (is_closed()) {
        if (stream) stream->abort();
        return;
    }
    std::shared_ptr<const NewFlowFn> fn;
    {
        std::lock_guard<std::mutex> lock(sink_mu);
        if (is_closed() || sinks_detached || !new_flow_fn) {
            fn.reset();
        } else {
            fn = new_flow_fn;
            ++inflight_callbacks;
        }
    }
    if (!fn) {
        if (stream) stream->abort();
        return;
    }
    CallbackGuard guard{this};
    (*fn)(peer_id, std::move(dest), std::move(stream));
}

void UserSpaceStack::StackCore::detach_sinks_and_wait() {
    std::unique_lock<std::mutex> lock(sink_mu);
    sinks_detached = true;
    send_fn.reset();
    new_flow_fn.reset();
    const uint32_t self_depth = ReentrantDepthTracker<StackCallbackTag>::current(this);
    sink_cv.wait(lock, [&] { return inflight_callbacks <= self_depth; });
}

void UserSpaceStack::StackCore::prune_recent_client_tcp_locked(std::chrono::steady_clock::time_point now) {
    while (!recent_tcp_tuples.empty() &&
           (now - recent_tcp_tuples.front().second) >= std::chrono::milliseconds(kTimeWaitMs)) {
        recent_tcp_tuples.pop_front();
    }
}

void UserSpaceStack::StackCore::record_recent_client_tcp_locked(const FlowTuple& tuple) {
    if (tuple.peer_id != 0) return;
    const auto now = std::chrono::steady_clock::now();
    prune_recent_client_tcp_locked(now);
    if (recent_tcp_tuples.size() >= kMaxRecentClientTuples) {
        recent_tcp_tuples.pop_front();
    }
    recent_tcp_tuples.emplace_back(tuple, now);
}

bool UserSpaceStack::StackCore::is_recent_client_tcp_locked(const FlowTuple& tuple) const {
    for (const auto& entry : recent_tcp_tuples) {
        if (entry.first == tuple) return true;
    }
    return false;
}

void UserSpaceStack::StackCore::erase_tcp_locked(std::map<FlowTuple, std::shared_ptr<TcpConn>>::iterator it) {
    const uint64_t pid = it->first.peer_id;
    if (pid == 0) {
        record_recent_client_tcp_locked(it->first);
    }
    tcp_conns.erase(it);
    auto cit = tcp_count_by_peer.find(pid);
    if (cit != tcp_count_by_peer.end()) {
        if (cit->second <= 1) {
            tcp_count_by_peer.erase(cit);
        } else {
            --cit->second;
        }
    }
}

void UserSpaceStack::StackCore::erase_udp_locked(std::map<FlowTuple, std::shared_ptr<UdpFlow>>::iterator it) {
    const uint64_t pid = it->first.peer_id;
    udp_flows.erase(it);
    auto cit = udp_count_by_peer.find(pid);
    if (cit != udp_count_by_peer.end()) {
        if (cit->second <= 1) {
            udp_count_by_peer.erase(cit);
        } else {
            --cit->second;
        }
    }
}

void UserSpaceStack::StackCore::erase_tcp_if_same(const FlowTuple& tuple, const TcpConn* expected) {
    std::lock_guard<std::mutex> lock(mutex);
    auto it = tcp_conns.find(tuple);
    if (it != tcp_conns.end() && it->second.get() == expected) {
        erase_tcp_locked(it);
    }
}

void UserSpaceStack::StackCore::erase_udp_if_same(const FlowTuple& tuple, const UdpFlow* expected) {
    std::lock_guard<std::mutex> lock(mutex);
    auto it = udp_flows.find(tuple);
    if (it != udp_flows.end() && it->second.get() == expected) {
        erase_udp_locked(it);
    }
}

uint16_t UserSpaceStack::StackCore::allocate_ephemeral_port_locked(
    const IpAddr& local_ip, const IpAddr& target_ip, uint16_t target_port, bool is_tcp) {
    if (is_tcp) {
        prune_recent_client_tcp_locked(std::chrono::steady_clock::now());
    }
    for (int pass = 0; pass < (is_tcp ? 2 : 1); ++pass) {
        for (uint32_t tries = 0; tries < 32768; ++tries) {
            const uint16_t port = next_ephemeral;
            next_ephemeral = (next_ephemeral == 65535)
                                 ? uint16_t(32768)
                                 : static_cast<uint16_t>(next_ephemeral + 1);
            const FlowTuple tuple{0, target_ip, target_port, local_ip, port};
            if (is_tcp) {
                if (tcp_conns.find(tuple) != tcp_conns.end()) continue;
                if (pass == 0 && is_recent_client_tcp_locked(tuple)) continue;
                return port;
            } else {
                if (udp_flows.find(tuple) == udp_flows.end()) return port;
            }
        }
    }
    return 0;
}

class UserSpaceStack::UdpFlowStream : public TunnelStream {
public:
    UdpFlowStream(std::shared_ptr<UdpFlow> flow, bool close_on_destroy)
        : flow_(std::move(flow)), close_on_destroy_(close_on_destroy) {}

    ~UdpFlowStream() override {
        auto flow = flow_;
        if (close_on_destroy_ && flow && !flow->is_adopted()) {
            flow->close(false);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        auto flow = flow_;
        return flow->read(buffer, capacity);
    }
    size_t write(const uint8_t* data, size_t length) override {
        auto flow = flow_;
        return flow->write(data, length);
    }
    void report_connect(bool ok) override {
        if (!ok) {
            auto flow = flow_;
            flow->close(true);
        }
    }
    bool is_adopted() const override {
        auto flow = flow_;
        return flow->is_adopted();
    }
    bool set_datagram_sink(DatagramSinkFn sink) override {
        auto flow = flow_;
        return flow->set_datagram_sink(std::move(sink));
    }
    bool try_adopt_native_udp_fd(int fd, const TrafficCounters& stats, int idle,
                                  const uint8_t* first, size_t size) override {
        auto flow = flow_;
        return flow->adopt(flow, fd, stats, idle, first, size);
    }
    void finish_downlink() override {
        auto flow = flow_;
        if (flow->is_adopted()) return;
        flow->close(false);
    }
    void abort() override {
        auto flow = flow_;
        flow->close(true);
    }

private:
    std::shared_ptr<UdpFlow> flow_;
    bool close_on_destroy_{false};
};

class UserSpaceStack::TcpFlowStream : public TunnelStream {
public:
    TcpFlowStream(std::shared_ptr<TcpConn> conn, bool finish_on_destroy)
        : conn_(std::move(conn)), finish_on_destroy_(finish_on_destroy) {}

    ~TcpFlowStream() override {
        auto conn = conn_;
        if (finish_on_destroy_ && conn && !conn->is_adopted()) {
            conn->finish_downlink();
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        auto conn = conn_;
        return conn->read(buffer, capacity);
    }
    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        auto conn = conn_;
        return conn->read_sniff(buffer, capacity, timeout_ms);
    }
    size_t write(const uint8_t* data, size_t length) override {
        auto conn = conn_;
        return conn->write(data, length);
    }
    void report_connect(bool ok) override {
        auto conn = conn_;
        conn->report_connect(ok);
    }
    bool is_adopted() const override {
        auto conn = conn_;
        return conn->is_adopted();
    }
    bool try_adopt_native_tcp_fd(int fd, const TrafficCounters& stats, int idle,
                                  const uint8_t* first, size_t size) override {
        auto conn = conn_;
        return conn->adopt(conn, fd, stats, idle, first, size);
    }
    void finish_downlink() override {
        auto conn = conn_;
        if (conn->is_adopted()) return;
        conn->finish_downlink();
    }
    void abort() override {
        auto conn = conn_;
        conn->abort(true);
    }
    size_t try_read_nonblock(uint8_t* buffer, size_t capacity,
                             bool& eof_out, bool& err_out) override {
        auto conn = conn_;
        return conn->try_read_nonblock(buffer, capacity, eof_out, err_out);
    }
    size_t try_write_nonblock(const uint8_t* data, size_t length, bool& err_out) override {
        auto conn = conn_;
        return conn->try_write_nonblock(data, length, err_out);
    }
    void set_event_callback(std::function<void()> cb) override {
        auto conn = conn_;
        conn->set_event_callback(std::move(cb));
    }
    void set_idle_timeout_sec(uint32_t sec) override {
        auto conn = conn_;
        conn->set_idle_timeout_sec(sec);
    }

private:
    std::shared_ptr<TcpConn> conn_;
    bool finish_on_destroy_{false};
};

void UserSpaceStack::StackCore::reclaim_tcp_slot_locked(std::optional<uint64_t> peer_id) {
    auto oldest_tw = tcp_conns.end();
    std::chrono::steady_clock::time_point oldest_tw_at{};
    auto oldest_peer_tw = tcp_conns.end();
    std::chrono::steady_clock::time_point oldest_peer_tw_at{};
    for (auto it = tcp_conns.begin(); it != tcp_conns.end();) {
        if (it->second->is_closed_state()) {
            auto next_it = std::next(it);
            erase_tcp_locked(it);
            it = next_it;
            continue;
        }
        std::chrono::steady_clock::time_point tw_at{};
        if (it->second->is_timewait_state(&tw_at)) {
            if (oldest_tw == tcp_conns.end() || tw_at < oldest_tw_at) {
                oldest_tw = it;
                oldest_tw_at = tw_at;
            }
            if (peer_id.has_value() && it->first.peer_id == *peer_id &&
                (oldest_peer_tw == tcp_conns.end() || tw_at < oldest_peer_tw_at)) {
                oldest_peer_tw = it;
                oldest_peer_tw_at = tw_at;
            }
        }
        ++it;
    }
    if (peer_id.has_value() && oldest_peer_tw != tcp_conns.end()) {
        auto cit = tcp_count_by_peer.find(*peer_id);
        if (cit != tcp_count_by_peer.end() && cit->second >= kMaxPerPeerTcpConns) {
            erase_tcp_locked(oldest_peer_tw);
            return;
        }
    }
    if (tcp_conns.size() >= kMaxTotalTcpConns && oldest_tw != tcp_conns.end()) {
        erase_tcp_locked(oldest_tw);
    }
}

void UserSpaceStack::StackCore::reclaim_udp_slot_locked(
    SmallVec<std::shared_ptr<UdpFlow>, 8>& evicted) {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = udp_flows.begin(); it != udp_flows.end();) {
        if (it->second->is_expired(now)) {
            evicted.push_back(it->second);
            auto next_it = std::next(it);
            erase_udp_locked(it);
            it = next_it;
        } else {
            ++it;
        }
    }
}

UserSpaceStack::UserSpaceStack(uint16_t mtu, SendPacketFn send_fn, NewFlowFn new_flow_fn)
    : core_(std::make_shared<StackCore>(mtu, std::move(send_fn), std::move(new_flow_fn))) {}

UserSpaceStack::~UserSpaceStack() {
    close_all();
    if (core_) {
        core_->detach_sinks_and_wait();
    }
}

void UserSpaceStack::set_mtu(uint16_t mtu) {
    core_->mtu.store(mtu, std::memory_order_relaxed);
}

uint16_t UserSpaceStack::mtu() const {
    return core_->mtu.load(std::memory_order_relaxed);
}

void UserSpaceStack::set_congestion_control(bool enabled) {
    core_->congestion_control.store(enabled, std::memory_order_relaxed);
}

bool UserSpaceStack::congestion_control() const {
    return core_->congestion_control.load(std::memory_order_relaxed);
}

size_t UserSpaceStack::active_tcp_count() const {
    auto core = core_;
    std::lock_guard<std::mutex> lock(core->mutex);
    return core->tcp_conns.size();
}

size_t UserSpaceStack::active_udp_count() const {
    auto core = core_;
    std::lock_guard<std::mutex> lock(core->mutex);
    return core->udp_flows.size();
}

void UserSpaceStack::StackCore::deliver_tcp(const std::shared_ptr<TcpConn>& conn,
                                            const FlowTuple& tuple,
                                            const ParsedTcpSegment& seg) {
    std::vector<std::vector<uint8_t>> out_pkts;
    bool became_established = false;
    std::function<void()> event_cb;
    std::function<void(bool)> connect_cb;
    bool connect_ok = false;
    conn->on_segment(seg, out_pkts, became_established, &event_cb, &connect_cb, &connect_ok);
    if (conn->is_closed_state()) {
        erase_tcp_if_same(tuple, conn.get());
    }
    for (auto& pkt : out_pkts) {
        send_packet(tuple.peer_id, std::move(pkt));
    }
    if (connect_cb) {
        connect_cb(connect_ok);
    }
    if (became_established && accepts_passive_flows()) {
        auto new_stream = std::make_shared<TcpFlowStream>(conn, false);
        Destination dest{tuple.dst_ip.to_string(), tuple.dst_port, Transport::Tcp};
        dispatch_new_flow(tuple.peer_id, std::move(dest), std::move(new_stream));
    }
    if (event_cb) {
        event_cb();
    }
}

void UserSpaceStack::StackCore::answer_echo(uint64_t peer_id, const ParsedIpPacket& ip) {
    if (ip.l4 == nullptr || ip.l4_len < 8) return;
    if (!is_icmp_echo_addr_allowed(ip.src, ip.dst)) return;
    const size_t ip_hdr_len = ip.src.is_v4() ? 20u : 40u;
    const uint16_t cur_mtu = current_mtu();
    const size_t max_pkt =
        cur_mtu > ip_hdr_len ? static_cast<size_t>(cur_mtu) : (ip_hdr_len + 1200u);
    if (ip_hdr_len + ip.l4_len > max_pkt) return;

    if (ip.proto == kProtoIcmpV4 && ip.src.is_v4()) {
        if (ip.l4[0] != 8 || ip.l4[1] != 0) return;
        if (fold_and_complement(ones_complement_add(ip.l4, ip.l4_len)) != 0) return;
        uint16_t ip_id = next_ip_id.fetch_add(1, std::memory_order_relaxed);
        std::vector<uint8_t> pkt;
        pkt.reserve(20 + ip.l4_len);
        pkt.resize(20);
        pkt.insert(pkt.end(), ip.l4, ip.l4 + ip.l4_len);
        write_ip_header_in_place(pkt.data(), ip.dst, ip.src, kProtoIcmpV4, ip.l4_len, ip_id);
        uint8_t* reply = pkt.data() + 20;
        reply[0] = 0;  // Echo Reply
        reply[2] = 0;
        reply[3] = 0;
        uint16_t csum = fold_and_complement(ones_complement_add(reply, ip.l4_len));
        reply[2] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
        reply[3] = static_cast<uint8_t>(csum & 0xFFu);
        send_packet(peer_id, std::move(pkt));
    } else if (ip.proto == kProtoIcmpV6 && ip.src.is_v6()) {
        if (ip.l4[0] != 128 || ip.l4[1] != 0) return;
        if (pseudo_header_checksum(ip.src, ip.dst, kProtoIcmpV6, ip.l4, ip.l4_len) != 0) {
            return;
        }
        uint16_t ip_id = next_ip_id.fetch_add(1, std::memory_order_relaxed);
        std::vector<uint8_t> pkt;
        pkt.reserve(40 + ip.l4_len);
        pkt.resize(40);
        pkt.insert(pkt.end(), ip.l4, ip.l4 + ip.l4_len);
        write_ip_header_in_place(pkt.data(), ip.dst, ip.src, kProtoIcmpV6, ip.l4_len, ip_id);
        uint8_t* reply = pkt.data() + 40;
        reply[0] = 129;  // ICMPv6 Echo Reply
        reply[2] = 0;
        reply[3] = 0;
        uint16_t csum =
            pseudo_header_checksum(ip.dst, ip.src, kProtoIcmpV6, reply, ip.l4_len);
        reply[2] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
        reply[3] = static_cast<uint8_t>(csum & 0xFFu);
        send_packet(peer_id, std::move(pkt));
    }
}

void UserSpaceStack::StackCore::receive_udp(
    const std::shared_ptr<StackCore>& core, uint64_t peer_id, const ParsedIpPacket& ip) {
    if (ip.l4 == nullptr || ip.l4_len < 8) return;
    const uint16_t src_port = static_cast<uint16_t>((uint16_t(ip.l4[0]) << 8) | ip.l4[1]);
    const uint16_t dst_port = static_cast<uint16_t>((uint16_t(ip.l4[2]) << 8) | ip.l4[3]);
    if (src_port == 0 || dst_port == 0) return;
    const auto payload = udp_payload(ip);
    if (!payload) return;

    const FlowTuple tuple{peer_id, ip.src, src_port, ip.dst, dst_port};
    std::shared_ptr<UdpFlow> flow;
    SmallVec<std::shared_ptr<UdpFlow>, 8> expired_flows;
    std::shared_ptr<TunnelStream> new_stream;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        if (core->is_closed()) return;
        const auto now = std::chrono::steady_clock::now();
        auto it = core->udp_flows.find(tuple);
        if (it != core->udp_flows.end() && !it->second->is_expired(now)) {
            flow = it->second;
        } else {
            if (!core->accepts_passive_flows()) {
                if (it != core->udp_flows.end()) {
                    expired_flows.push_back(it->second);
                    core->erase_udp_locked(it);
                }
            } else {
                if (it != core->udp_flows.end()) {
                    expired_flows.push_back(it->second);
                    core->erase_udp_locked(it);
                }
                auto peer_it = core->udp_count_by_peer.find(peer_id);
                size_t peer_udp = (peer_it == core->udp_count_by_peer.end()) ? 0 : peer_it->second;
                if (core->udp_flows.size() >= kMaxTotalUdpFlows ||
                    peer_udp >= kMaxPerPeerUdpFlows) {
                    core->reclaim_udp_slot_locked(expired_flows);
                    peer_it = core->udp_count_by_peer.find(peer_id);
                    peer_udp = (peer_it == core->udp_count_by_peer.end()) ? 0 : peer_it->second;
                }
                if (core->udp_flows.size() < kMaxTotalUdpFlows &&
                    peer_udp < kMaxPerPeerUdpFlows) {
                    flow = std::make_shared<UdpFlow>(core, tuple);
                    core->udp_flows[tuple] = flow;
                    core->udp_count_by_peer[peer_id] = peer_udp + 1;
                    new_stream = std::make_shared<UdpFlowStream>(flow, false);
                }
            }
        }
    }

    for (auto& ef : expired_flows) {
        ef->close(true, /*unregister_from_table=*/false);
    }
    if (!flow) return;

    flow->enqueue(payload->data(), payload->size());

    if (new_stream) {
        Destination dest{ip.dst.to_string(), dst_port, Transport::Udp};
        core->dispatch_new_flow(peer_id, std::move(dest), std::move(new_stream));
    }
}

void UserSpaceStack::StackCore::receive_tcp(
    const std::shared_ptr<StackCore>& core, uint64_t peer_id, const ParsedIpPacket& ip) {
    auto seg = parse_tcp_segment(ip.src, ip.dst, ip.l4, ip.l4_len);
    if (!seg.has_value()) return;

    const FlowTuple tuple{peer_id, ip.src, seg->src_port, ip.dst, seg->dst_port};
    std::shared_ptr<TcpConn> conn;
    std::vector<uint8_t> immediate_pkt;
    const bool is_pure_syn =
        ((seg->flags & (kTcpSyn | kTcpFin | kTcpAck | kTcpRst)) == kTcpSyn);

    {
        std::lock_guard<std::mutex> lock(core->mutex);
        if (core->is_closed()) return;
        auto it = core->tcp_conns.find(tuple);
        if (it != core->tcp_conns.end()) {
            if (is_pure_syn && core->accepts_passive_flows() &&
                it->second->is_closed_or_timewait()) {
                core->erase_tcp_locked(it);
                it = core->tcp_conns.end();
            } else {
                conn = it->second;
            }
        }
        if (!conn) {
            if (is_pure_syn && core->accepts_passive_flows()) {
                auto peer_it = core->tcp_count_by_peer.find(peer_id);
                size_t peer_tcp = (peer_it == core->tcp_count_by_peer.end()) ? 0 : peer_it->second;
                if (core->tcp_conns.size() >= kMaxTotalTcpConns ||
                    peer_tcp >= kMaxPerPeerTcpConns) {
                    core->reclaim_tcp_slot_locked(peer_id);
                    peer_it = core->tcp_count_by_peer.find(peer_id);
                    peer_tcp = (peer_it == core->tcp_count_by_peer.end()) ? 0 : peer_it->second;
                }
                if (core->tcp_conns.size() >= kMaxTotalTcpConns ||
                    peer_tcp >= kMaxPerPeerTcpConns) {
                    return;
                }
                conn = TcpConn::create_server(core, tuple, *seg, immediate_pkt);
                core->tcp_conns[tuple] = conn;
                core->tcp_count_by_peer[peer_id] = peer_tcp + 1;
                // Keep the half-open connection in the table until its ACK arrives.
                conn.reset();
            } else if (!(seg->flags & kTcpRst)) {
                uint16_t ip_id = core->next_ip_id.fetch_add(1, std::memory_order_relaxed);
                if (seg->flags & kTcpAck) {
                    immediate_pkt = build_tcp_ip_packet_raw(ip.dst, seg->dst_port,
                                                            ip.src, seg->src_port,
                                                            seg->ack, 0, kTcpRst, 0,
                                                            nullptr, 0, nullptr, 0, ip_id);
                } else {
                    uint32_t ack = seg->seq + static_cast<uint32_t>(seg->payload_len) +
                                   ((seg->flags & kTcpSyn) ? 1u : 0u) +
                                   ((seg->flags & kTcpFin) ? 1u : 0u);
                    immediate_pkt = build_tcp_ip_packet_raw(ip.dst, seg->dst_port,
                                                            ip.src, seg->src_port,
                                                            0, ack, kTcpRst | kTcpAck, 0,
                                                            nullptr, 0, nullptr, 0, ip_id);
                }
            }
        }
    }

    if (!immediate_pkt.empty()) {
        core->send_packet(peer_id, std::move(immediate_pkt));
        return;
    }

    if (conn) {
        core->deliver_tcp(conn, tuple, *seg);
    }
}

void UserSpaceStack::receive_ip_packet(uint64_t peer_id, const uint8_t* data, size_t len) {
    auto core = core_;
    if (core->is_closed()) return;
    auto ip = parse_ip_packet(data, len);
    if (!ip.has_value()) return;

    switch (ip->proto) {
        case kProtoIcmpV4:
        case kProtoIcmpV6:
            core->answer_echo(peer_id, *ip);
            break;
        case kProtoUdp:
            StackCore::receive_udp(core, peer_id, *ip);
            break;
        case kProtoTcp:
            StackCore::receive_tcp(core, peer_id, *ip);
            break;
    }
}

bool UserSpaceStack::consume_if_tracked(uint64_t peer_id, const uint8_t* data, size_t len) {
    auto core = core_;
    if (core->is_closed()) return false;
    auto ip = parse_ip_packet(data, len);
    if (!ip.has_value() || ip->l4 == nullptr) return false;

    if (ip->proto == kProtoTcp) {
        if (ip->l4_len < 20) return false;
        const uint16_t src_port = static_cast<uint16_t>((uint16_t(ip->l4[0]) << 8) | ip->l4[1]);
        const uint16_t dst_port = static_cast<uint16_t>((uint16_t(ip->l4[2]) << 8) | ip->l4[3]);
        if (src_port == 0 || dst_port == 0) return false;
        const FlowTuple tuple{peer_id, ip->src, src_port, ip->dst, dst_port};
        std::shared_ptr<TcpConn> conn;
        {
            // Pin this connection before unlocking. A second lookup after
            // removal could misclassify the segment and send an unwanted RST.
            std::lock_guard<std::mutex> lock(core->mutex);
            if (core->is_closed()) return false;
            auto it = core->tcp_conns.find(tuple);
            if (it == core->tcp_conns.end()) {
                // A forwarded connection may retire before the peer's final
                // reset arrives. Only that tuple's resets belong to the stack
                // during the tuple reuse delay. Other traffic goes to TUN.
                const auto flags = ip->l4[13];
                if (peer_id != 0 || (flags & kTcpRst) == 0 || (flags & kTcpSyn) != 0) {
                    return false;
                }
                core->prune_recent_client_tcp_locked(std::chrono::steady_clock::now());
                return core->is_recent_client_tcp_locked(tuple);
            }
            conn = it->second;
        }
        auto seg = parse_tcp_segment(ip->src, ip->dst, ip->l4, ip->l4_len);
        if (!seg.has_value()) {
            return true;  // Corrupt TCP segment on a tracked tuple: consume and drop.
        }
        core->deliver_tcp(conn, tuple, *seg);
        return true;
    }

    if (ip->proto == kProtoUdp) {
        if (ip->l4_len < 8) return false;
        const uint16_t src_port = static_cast<uint16_t>((uint16_t(ip->l4[0]) << 8) | ip->l4[1]);
        const uint16_t dst_port = static_cast<uint16_t>((uint16_t(ip->l4[2]) << 8) | ip->l4[3]);
        if (src_port == 0 || dst_port == 0) return false;
        const FlowTuple tuple{peer_id, ip->src, src_port, ip->dst, dst_port};
        std::shared_ptr<UdpFlow> flow;
        std::shared_ptr<UdpFlow> expired_flow;
        {
            std::lock_guard<std::mutex> lock(core->mutex);
            if (core->is_closed()) return false;
            auto it = core->udp_flows.find(tuple);
            if (it == core->udp_flows.end()) return false;
            if (it->second->is_expired(std::chrono::steady_clock::now())) {
                expired_flow = it->second;
                core->erase_udp_locked(it);
            } else {
                flow = it->second;
            }
        }
        if (expired_flow) {
            expired_flow->close(true, /*unregister_from_table=*/false);
            return false;
        }
        // A malformed datagram for a tracked tuple is consumed and dropped.
        const auto payload = udp_payload(*ip);
        if (payload) flow->enqueue(payload->data(), payload->size());
        return true;
    }

    return false;
}

void UserSpaceStack::tick() {
    tick_at(std::chrono::steady_clock::now());
}

void UserSpaceStack::tick_at(std::chrono::steady_clock::time_point now) {
    auto core = core_;
    if (core->is_closed()) return;
    std::vector<std::pair<FlowTuple, std::shared_ptr<TcpConn>>> tcp_list;
    std::vector<std::pair<FlowTuple, std::shared_ptr<UdpFlow>>> udp_list;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        core->prune_recent_client_tcp_locked(now);
        if (core->tcp_conns.empty() && core->udp_flows.empty()) return;
        tcp_list.reserve(core->tcp_conns.size());
        for (const auto& kv : core->tcp_conns) tcp_list.push_back(kv);
        udp_list.reserve(core->udp_flows.size());
        for (const auto& kv : core->udp_flows) udp_list.push_back(kv);
    }

    std::vector<std::pair<FlowTuple, const TcpConn*>> dead_tcp;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> out_pkts;
    std::vector<std::function<void()>> event_cbs;
    std::vector<std::pair<std::function<void(bool)>, bool>> connect_cbs;
    for (auto& [key, conn] : tcp_list) {
        std::vector<std::vector<uint8_t>> pkts;
        std::function<void()> ecb;
        std::function<void(bool)> ccb;
        bool cok = false;
        if (conn->on_tick(now, pkts, &ecb, &ccb, &cok)) {
            dead_tcp.emplace_back(key, conn.get());
        }
        for (auto& p : pkts) {
            out_pkts.emplace_back(key.peer_id, std::move(p));
        }
        if (ccb) connect_cbs.emplace_back(std::move(ccb), cok);
        if (ecb) event_cbs.push_back(std::move(ecb));
    }

    std::vector<std::pair<FlowTuple, const UdpFlow*>> dead_udp;
    for (auto& [key, flow] : udp_list) {
        if (flow->should_prune(now)) {
            dead_udp.emplace_back(key, flow.get());
        }
    }

    if (!dead_tcp.empty() || !dead_udp.empty()) {
        std::lock_guard<std::mutex> lock(core->mutex);
        for (const auto& [k, conn_ptr] : dead_tcp) {
            auto it = core->tcp_conns.find(k);
            if (it != core->tcp_conns.end() && it->second.get() == conn_ptr) {
                core->erase_tcp_locked(it);
            }
        }
        for (const auto& [k, flow_ptr] : dead_udp) {
            auto it = core->udp_flows.find(k);
            if (it != core->udp_flows.end() && it->second.get() == flow_ptr) {
                core->erase_udp_locked(it);
            }
        }
    }

    for (auto& [pid, pkt] : out_pkts) {
        core->send_packet(pid, std::move(pkt));
    }
    for (auto& [ccb, ok] : connect_cbs) {
        ccb(ok);
    }
    for (auto& ecb : event_cbs) {
        ecb();
    }
}

void UserSpaceStack::remove_peer(uint64_t peer_id) {
    auto core = core_;
    std::shared_ptr<IpStackRelayReactor> reactor;
    std::vector<std::shared_ptr<TcpConn>> tcps;
    std::vector<std::shared_ptr<UdpFlow>> udps;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        reactor = core->reactor;
        for (auto it = core->tcp_conns.begin(); it != core->tcp_conns.end();) {
            if (it->first.peer_id == peer_id) {
                tcps.push_back(it->second);
                auto next_it = std::next(it);
                core->erase_tcp_locked(it);
                it = next_it;
            } else {
                ++it;
            }
        }
        for (auto it = core->udp_flows.begin(); it != core->udp_flows.end();) {
            if (it->first.peer_id == peer_id) {
                udps.push_back(it->second);
                auto next_it = std::next(it);
                core->erase_udp_locked(it);
                it = next_it;
            } else {
                ++it;
            }
        }
    }
    for (auto& c : tcps) c->abort(false, /*unregister_from_table=*/false);
    for (auto& u : udps) u->close(true, /*unregister_from_table=*/false);
    if (reactor) reactor->close_owner_sync(core.get(), peer_id);
}

void UserSpaceStack::close_all() {
    auto core = core_;
    core->closed.store(true, std::memory_order_release);
    std::shared_ptr<IpStackRelayReactor> reactor;
    std::vector<std::shared_ptr<TcpConn>> tcps;
    std::vector<std::shared_ptr<UdpFlow>> udps;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        reactor = core->reactor;
        for (auto& kv : core->tcp_conns) tcps.push_back(kv.second);
        for (auto& kv : core->udp_flows) udps.push_back(kv.second);
        core->tcp_conns.clear();
        core->udp_flows.clear();
        core->tcp_count_by_peer.clear();
        core->udp_count_by_peer.clear();
        core->recent_tcp_tuples.clear();
    }
    for (auto& c : tcps) c->abort(false, /*unregister_from_table=*/false);
    for (auto& u : udps) u->close(true, /*unregister_from_table=*/false);
    if (reactor) {
        reactor->close_owner_sync(core.get());
        // A carrier callback can close its own stack. Leave the shard pinned
        // until an external close or the stack destructor can join it.
        if (reactor->on_shard()) return;
    }
    std::lock_guard lock(core->mutex);
    core->reactor.reset();
}

std::shared_ptr<TunnelStream> UserSpaceStack::dial_tcp(const IpAddr& local_ip,
                                                       const IpAddr& target_ip,
                                                       uint16_t target_port,
                                                       int connect_timeout_ms) {
    auto core = core_;
    if (core->is_closed() ||
        !local_ip.valid() || local_ip.family != target_ip.family || target_port == 0) {
        return nullptr;
    }

    FlowTuple tuple{};
    std::shared_ptr<TcpConn> conn;
    std::vector<uint8_t> syn_pkt;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        if (core->is_closed()) return nullptr;
        if (core->tcp_conns.size() >= kMaxTotalTcpConns) {
            core->reclaim_tcp_slot_locked();
        }
        if (core->tcp_conns.size() >= kMaxTotalTcpConns) return nullptr;
        uint16_t local_port = core->allocate_ephemeral_port_locked(local_ip, target_ip,
                                                                   target_port, true);
        if (local_port == 0) return nullptr;
        tuple = FlowTuple{0, target_ip, target_port, local_ip, local_port};
        conn = TcpConn::create_client(core, tuple, syn_pkt);
        core->tcp_conns[tuple] = conn;
        ++core->tcp_count_by_peer[0];
    }

    if (!syn_pkt.empty()) {
        core->send_packet(0, std::move(syn_pkt));
    }

    if (!conn->wait_client_connected(connect_timeout_ms)) {
        core->erase_tcp_if_same(tuple, conn.get());
        return nullptr;
    }
    return std::make_shared<TcpFlowStream>(conn, true);
}

std::shared_ptr<TunnelStream> UserSpaceStack::open_tcp_client_exact(
    const IpAddr& local_ip,
    uint16_t local_port,
    const IpAddr& target_ip,
    uint16_t target_port,
    std::function<void(bool connected)> on_connect,
    uint32_t idle_timeout_sec) {
    auto core = core_;
    if (core->is_closed() || !local_ip.valid() || local_ip.family != target_ip.family ||
        local_port == 0 || target_port == 0) {
        return nullptr;
    }

    const FlowTuple tuple{0, target_ip, target_port, local_ip, local_port};
    std::shared_ptr<TcpConn> conn;
    std::vector<uint8_t> syn_pkt;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        if (core->is_closed()) return nullptr;
        auto existing = core->tcp_conns.find(tuple);
        if (existing != core->tcp_conns.end()) {
            if (!existing->second->is_closed_or_timewait()) {
                return nullptr;
            }
            core->erase_tcp_locked(existing);
        }
        if (core->tcp_conns.size() >= kMaxTotalTcpConns) {
            core->reclaim_tcp_slot_locked();
        }
        if (core->tcp_conns.size() >= kMaxTotalTcpConns) return nullptr;
        conn = TcpConn::create_client(core, tuple, syn_pkt);
        conn->set_idle_timeout_sec(idle_timeout_sec);
        if (on_connect) {
            conn->set_connect_callback(std::move(on_connect));
        }
        core->tcp_conns[tuple] = conn;
        ++core->tcp_count_by_peer[0];
    }

    if (!syn_pkt.empty()) {
        core->send_packet(0, std::move(syn_pkt));
    }
    return std::make_shared<TcpFlowStream>(conn, false);
}

std::shared_ptr<TunnelStream> UserSpaceStack::open_udp(const IpAddr& local_ip,
                                                       const IpAddr& target_ip,
                                                       uint16_t target_port) {
    auto core = core_;
    if (core->is_closed() ||
        !local_ip.valid() || local_ip.family != target_ip.family || target_port == 0) {
        return nullptr;
    }

    std::shared_ptr<UdpFlow> flow;
    SmallVec<std::shared_ptr<UdpFlow>, 8> expired_flows;
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        if (core->is_closed()) return nullptr;
        if (core->udp_flows.size() >= kMaxTotalUdpFlows) {
            core->reclaim_udp_slot_locked(expired_flows);
        }
        if (core->udp_flows.size() >= kMaxTotalUdpFlows) {
            // Release lock before closing any reclaimed flows.
            flow.reset();
        } else {
            uint16_t local_port = core->allocate_ephemeral_port_locked(local_ip, target_ip,
                                                                       target_port, false);
            if (local_port != 0) {
                FlowTuple tuple{0, target_ip, target_port, local_ip, local_port};
                flow = std::make_shared<UdpFlow>(core, tuple);
                core->udp_flows[tuple] = flow;
                ++core->udp_count_by_peer[0];
            }
        }
    }
    for (auto& ef : expired_flows) {
        ef->close(true, /*unregister_from_table=*/false);
    }
    if (!flow) return nullptr;
    return std::make_shared<UdpFlowStream>(flow, true);
}

}  // namespace kerlico::ip_stack
