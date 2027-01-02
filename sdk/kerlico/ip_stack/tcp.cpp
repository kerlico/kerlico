#include "kerlico/ip_stack/tcp.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstring>
#include <sys/socket.h>
#include <utility>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

namespace kerlico::ip_stack {

namespace {

uint16_t compute_max_mss(uint16_t mtu, bool is_v4) {
    const size_t hdr = (is_v4 ? 20u : 40u) + 20u;
    const uint16_t raw = (mtu > hdr) ? static_cast<uint16_t>(mtu - hdr) : uint16_t(1200);
    return std::max<uint16_t>(128u, raw);
}

uint32_t random_u32() {
    uint32_t v = 0;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v)) != 1) {
        v = 0x12345678u;
    }
    return v;
}

}  // namespace

std::shared_ptr<UserSpaceStack::TcpConn> UserSpaceStack::TcpConn::create_server(
    std::shared_ptr<StackCore> core, const FlowTuple& tuple, const ParsedTcpSegment& syn,
    std::vector<uint8_t>& out_syn_ack_pkt) {
    const uint16_t cur_mtu = core->current_mtu();
    auto conn = std::shared_ptr<TcpConn>(new TcpConn(std::move(core), tuple));
    const uint16_t max_mss = compute_max_mss(cur_mtu, tuple.dst_ip.is_v4());
    conn->local_mss_ = max_mss;
    conn->peer_mss_ = syn.mss.has_value()
                          ? clamp_peer_mss(*syn.mss, max_mss)
                          : max_mss;
    if (syn.ws_shift.has_value()) {
        conn->use_ws_ = true;
        conn->snd_ws_ = *syn.ws_shift;
        conn->rcv_ws_ = kDefaultRcvWsShift;
    }
    conn->use_sack_ = syn.sack_permitted;
    conn->irs_ = syn.seq;
    conn->rcv_nxt_ = syn.seq + 1;
    conn->iss_ = random_u32();
    conn->snd_una_ = conn->iss_;
    conn->snd_nxt_ = conn->iss_ + 1;
    conn->snd_wl1_ = syn.seq;
    conn->snd_wl2_ = conn->iss_;
    conn->has_snd_wl_ = false;
    conn->peer_wnd_ = std::max<uint32_t>(syn.window, conn->peer_mss_);
    conn->state_ = State::SynReceived;
    conn->dispatched_ = false;
    auto now = std::chrono::steady_clock::now();
    conn->syn_created_at_ = now;
    conn->syn_sent_at_ = now;
    conn->syn_rto_ms_ = kInitialRtoMs;
    conn->syn_retries_ = 0;
    out_syn_ack_pkt = conn->build_syn_packet_locked(true);
    return conn;
}

std::shared_ptr<UserSpaceStack::TcpConn> UserSpaceStack::TcpConn::create_client(
    std::shared_ptr<StackCore> core, const FlowTuple& tuple, std::vector<uint8_t>& out_syn_pkt) {
    const uint16_t cur_mtu = core->current_mtu();
    auto conn = std::shared_ptr<TcpConn>(new TcpConn(std::move(core), tuple));
    const uint16_t max_mss = compute_max_mss(cur_mtu, tuple.dst_ip.is_v4());
    conn->local_mss_ = max_mss;
    conn->peer_mss_ = max_mss;
    conn->use_ws_ = true;
    conn->rcv_ws_ = kDefaultRcvWsShift;
    conn->snd_ws_ = 0;
    conn->use_sack_ = true;
    conn->iss_ = random_u32();
    conn->snd_una_ = conn->iss_;
    conn->snd_nxt_ = conn->iss_ + 1;
    conn->state_ = State::SynSent;
    conn->dispatched_ = true;
    auto now = std::chrono::steady_clock::now();
    conn->syn_created_at_ = now;
    conn->syn_sent_at_ = now;
    conn->syn_rto_ms_ = 250;
    conn->syn_retries_ = 0;
    out_syn_pkt = conn->build_syn_packet_locked(false);
    return conn;
}

bool UserSpaceStack::TcpConn::is_closed_state() {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_ == State::Closed;
}

bool UserSpaceStack::TcpConn::is_timewait_state(std::chrono::steady_clock::time_point* out_closed_at) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != State::TimeWait) return false;
    if (out_closed_at != nullptr) *out_closed_at = closed_at_;
    return true;
}

bool UserSpaceStack::TcpConn::is_closed_or_timewait() {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_ == State::Closed || state_ == State::TimeWait;
}

bool UserSpaceStack::TcpConn::wait_client_connected(int timeout_ms) {
    std::unique_lock<std::mutex> lock(mutex_);
    connect_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [&] {
        return state_ == State::Established || state_ == State::CloseWait ||
               state_ == State::Closed || aborted_ || core_->is_closed();
    });
    if ((state_ == State::Established || state_ == State::CloseWait) &&
        !aborted_ && !core_->is_closed()) {
        return true;
    }
    mark_aborted_locked();
    return false;
}

void UserSpaceStack::TcpConn::report_connect(bool ok) {
    if (ok) return;  // 3-way handshake already completed before Outbound dispatch.
    abort(/*send_rst=*/true, /*unregister_from_table=*/true);
}

bool UserSpaceStack::TcpConn::adopt(
    const std::shared_ptr<TcpConn>& self, int fd, const TrafficCounters& stats, int idle,
    const uint8_t* initial, size_t size) {
    std::lock_guard table_lock(core_->mutex);
    auto it = core_->tcp_conns.find(tuple_);
    if (core_->is_closed() || it == core_->tcp_conns.end() || it->second != self) {
        return false;
    }
    std::lock_guard lock(mutex_);
    if (aborted_ || is_adopted() ||
        (state_ != State::Established && state_ != State::CloseWait) ||
        !core_->ensure_reactor_locked() || !Reactor::nonblocking(fd)) {
        return false;
    }
    counters.handles = stats;
    const int eff_idle = (idle > 0) ? idle : kTcpIdleSeconds;
    timeout_ns = int64_t(eff_idle) * 1000000000LL;
    idle_timeout_ = std::chrono::seconds(eff_idle);
    if (size) {
        std::vector<uint8_t> queued(rcv_buf_.size());
        if (!queued.empty()) rcv_buf_.pop(queued.data(), queued.size());
        rcv_buf_.append(initial, size);
        rcv_buf_.append(queued.data(), queued.size());
    }
    adopted_fd_ = fd;
    drain_locked();
    adopted.store(true, std::memory_order_release);
    core_->reactor->add(core_.get(), tuple_.peer_id, fd, self);
    return true;
}

void UserSpaceStack::TcpConn::deliver_locked(const uint8_t* p, size_t n) {
    if (adopted_fd_ >= 0 && rcv_buf_.empty() && !io_error_) {
        ssize_t sent;
        do sent = ::send(adopted_fd_, p, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        while (sent < 0 && errno == EINTR);
        if (sent > 0) {
            counters.add_up(sent);
            p += sent;
            n -= sent;
        } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            io_error_ = true;
            return;
        }
    } else if (parked_ && rcv_buf_.empty()) {
        auto direct = std::min(n, parked_cap_ - parked_n_);
        std::memcpy(parked_ + parked_n_, p, direct);
        parked_n_ += direct;
        p += direct;
        n -= direct;
    }
    rcv_buf_.append(p, n);
}

void UserSpaceStack::TcpConn::shutdown_if_drained_locked() {
    if (!write_eof_ && peer_eof_ && rcv_buf_.empty()) {
        ::shutdown(adopted_fd_, SHUT_WR);
        write_eof_ = true;
    }
}

void UserSpaceStack::TcpConn::drain_locked() {
    while (!rcv_buf_.empty()) {
        iovec spans[2];
        msghdr msg{};
        msg.msg_iov = spans;
        msg.msg_iovlen = rcv_buf_.readable_iov(spans);
        ssize_t n = ::sendmsg(adopted_fd_, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            counters.add_up(n);
            rcv_buf_.consume(n);
            last_active_ = std::chrono::steady_clock::now();
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) io_error_ = true;
            break;
        }
    }
    shutdown_if_drained_locked();
}

size_t UserSpaceStack::TcpConn::effective_mss_locked() const {
    return std::max<size_t>(1u, std::min<size_t>(peer_mss_, local_mss_));
}

bool UserSpaceStack::TcpConn::can_coalesce_tail_locked() const {
    if (tx_unacked_.empty()) return false;
    const auto& tail = tx_unacked_.back();
    return !(tail.flags & kTcpFin) && !tail.sacked && tail.retries == 0 &&
           tail.seq + static_cast<uint32_t>(tail.payload_len()) == snd_nxt_ &&
           tail.payload_len() < effective_mss_locked();
}

size_t UserSpaceStack::TcpConn::tx_segment_capacity_bytes_locked() const {
    const size_t eff_mss = effective_mss_locked();
    if (tx_unacked_.size() < kMaxTxSegments) {
        const size_t free_segs = kMaxTxSegments - tx_unacked_.size();
        if (free_segs > kMaxSndBuffer / eff_mss) return kMaxSndBuffer;
        return std::min<size_t>(kMaxSndBuffer, free_segs * eff_mss);
    }
    if (can_coalesce_tail_locked()) {
        return eff_mss - tx_unacked_.back().payload_len();
    }
    return 0;
}

size_t UserSpaceStack::TcpConn::available_locked() const {
    const size_t rem = send_remaining_locked();
    if (fin_queued_ || rem == 0) return 0;
    const size_t seg_cap = tx_segment_capacity_bytes_locked();
    if (seg_cap == 0) return 0;
    const size_t avail = std::min(rem, seg_cap);
    // With no outstanding ACK, allow a short advertised window or one persist byte.
    if (avail < effective_mss_locked() && in_flight_bytes_) return 0;
    return std::min<size_t>(avail, kReactorReadQuantum);
}

void UserSpaceStack::TcpConn::refresh_locked() {
    if (adopted_fd_ < 0 || refresh_pending_ || core_->is_closed() || !core_->reactor) return;
    if (aborted_ || io_error_ || (write_eof_ && fin_queued_) ||
        (!watch_write_ && !rcv_buf_.empty()) || (!watch_read_ && available_locked())) {
        refresh_pending_ = true;
        core_->reactor->refresh(token);
    }
}

void UserSpaceStack::TcpConn::emit(const Pending& packets) {
    if (core_->is_closed()) return;
    for (const auto& p : packets) {
        auto id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
        auto packet = build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                              tuple_.src_ip, tuple_.src_port,
                                              p.seq, p.ack, kTcpPsh | kTcpAck, p.window,
                                              nullptr, 0, p.data, p.length, id);
        core_->send_packet(tuple_.peer_id, std::move(packet));
    }
}

int UserSpaceStack::TcpConn::ready(int events, int64_t, AlignedRawBuf& scratch) {
    Pending packets;
    std::vector<uint8_t> window_update;
    bool eof = false;
    bool failed_after_emit = false;
    {
        std::lock_guard lock(mutex_);
        refresh_pending_ = false;
        if (aborted_ || core_->is_closed()) return Reactor::Done;
        if (io_error_ || relay_ns() - relay_ns(last_active_) >= timeout_ns) {
            return Reactor::Failed;
        }
        if ((events & Reactor::Write) && !rcv_buf_.empty() && !(events & Reactor::Failed)) {
            const size_t before = available_rcv_window_locked();
            drain_locked();
            const size_t after = available_rcv_window_locked();
            if (should_send_window_update_locked(before, after)) {
                window_update = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
            }
        }
        const size_t budget = available_locked();
        if ((events & Reactor::Read) && budget && !io_error_) {
            scratch.ensure_capacity(kReactorReadQuantum);
            ssize_t n = ::recv(adopted_fd_, scratch.data(), budget, MSG_DONTWAIT);
            if (n > 0) {
                stage_locked(scratch.data(), size_t(n), packets);
                counters.add_down(n);
                if ((events & Reactor::Failed) &&
                    (size_t(n) < budget || available_locked() == 0)) {
                    failed_after_emit = true;
                }
            } else if (!n) {
                eof = true;
                if (events & Reactor::Failed) failed_after_emit = true;
            } else {
                if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                    io_error_ = true;
                }
                if (events & Reactor::Failed) {
                    io_error_ = true;
                }
            }
        } else if (events & Reactor::Failed) {
            io_error_ = true;
        }
    }
    if (!window_update.empty()) core_->send_packet(tuple_.peer_id, std::move(window_update));
    emit(packets);
    if (eof && !failed_after_emit) finish_downlink_from_reactor();
    std::lock_guard lock(mutex_);
    if (failed_after_emit) io_error_ = true;
    if (io_error_) return Reactor::Failed;
    if (aborted_ || core_->is_closed() || (write_eof_ && fin_queued_)) return Reactor::Done;
    watch_read_ = available_locked() > 0;
    watch_write_ = !rcv_buf_.empty();
    return (watch_read_ ? Reactor::Read : 0) | (watch_write_ ? Reactor::Write : 0);
}

void UserSpaceStack::TcpConn::retire(bool error) {
    {
        std::lock_guard lock(mutex_);
        adopted_fd_ = -1;
    }
    if (error) abort_from_reactor();
}

size_t UserSpaceStack::TcpConn::read(uint8_t* buffer, size_t capacity) {
    std::vector<uint8_t> wnd_update_ack;
    size_t n = 0;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        struct ParkedGuard {
            TcpConn* self;
            uint8_t* buf;
            ~ParkedGuard() {
                if (self->parked_ == buf) {
                    self->parked_ = nullptr;
                    self->parked_cap_ = 0;
                    self->parked_n_ = 0;
                }
            }
        } parked_guard{this, buffer};
        if (rcv_buf_.empty() && !parked_ && buffer && capacity) {
            parked_ = buffer;
            parked_cap_ = capacity;
            parked_n_ = 0;
        }
        read_cv_.wait(lock, [&] {
            return (parked_ == buffer && parked_n_) || unread_bytes_locked() > 0 ||
                   peer_eof_ || aborted_ || state_ == State::Closed || core_->is_closed();
        });
        if (parked_ == buffer) {
            parked_ = nullptr;
            parked_cap_ = 0;
            if (parked_n_) return std::exchange(parked_n_, 0);
        }
        size_t unread = unread_bytes_locked();
        if (unread > 0) {
            size_t prev_wnd = available_rcv_window_locked();
            n = rcv_buf_.pop(buffer, std::min(capacity, unread));
            if (rcv_buf_.empty() &&
                (peer_eof_ || aborted_ || state_ == State::Closed || core_->is_closed())) {
                rcv_buf_.release();
            }
            size_t new_wnd = available_rcv_window_locked();
            if (should_send_window_update_locked(prev_wnd, new_wnd)) {
                wnd_update_ack = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
            }
        } else if (aborted_ || (!peer_eof_ && (state_ == State::Closed || core_->is_closed()))) {
            rcv_buf_.release();
            throw OpenError(OpenError::Kind::Transport);
        } else {
            rcv_buf_.release();
            return 0;  // Clean TCP EOF
        }
    }
    if (!wnd_update_ack.empty()) {
        core_->send_packet(tuple_.peer_id, std::move(wnd_update_ack));
    }
    return n;
}

int64_t UserSpaceStack::TcpConn::read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) {
    std::vector<uint8_t> wnd_update_ack;
    int64_t result = -1;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        auto pred = [&] {
            return unread_bytes_locked() > 0 || peer_eof_ || aborted_ ||
                   state_ == State::Closed || core_->is_closed();
        };
        bool ready = (timeout_ms <= 0)
                         ? pred()
                         : read_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), pred);
        size_t unread = unread_bytes_locked();
        if (unread > 0) {
            size_t prev_wnd = available_rcv_window_locked();
            size_t n = rcv_buf_.pop(buffer, std::min(capacity, unread));
            if (rcv_buf_.empty() &&
                (peer_eof_ || aborted_ || state_ == State::Closed || core_->is_closed())) {
                rcv_buf_.release();
            }
            size_t new_wnd = available_rcv_window_locked();
            if (should_send_window_update_locked(prev_wnd, new_wnd)) {
                wnd_update_ack = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
            }
            result = static_cast<int64_t>(n);
        } else if (!ready) {
            return -1;
        } else if (aborted_ || (!peer_eof_ && (state_ == State::Closed || core_->is_closed()))) {
            rcv_buf_.release();
            throw OpenError(OpenError::Kind::Transport);
        } else {
            rcv_buf_.release();
            return 0;
        }
    }
    if (!wnd_update_ack.empty()) {
        core_->send_packet(tuple_.peer_id, std::move(wnd_update_ack));
    }
    return result;
}

void UserSpaceStack::TcpConn::set_event_callback(std::function<void()> cb) {
    std::lock_guard<std::mutex> lock(mutex_);
    event_cb_ = std::move(cb);
}

void UserSpaceStack::TcpConn::set_connect_callback(std::function<void(bool)> cb) {
    std::lock_guard<std::mutex> lock(mutex_);
    connect_cb_ = std::move(cb);
}

void UserSpaceStack::TcpConn::set_idle_timeout_sec(uint32_t sec) {
    if (sec == 0) return;
    std::lock_guard<std::mutex> lock(mutex_);
    idle_timeout_ = std::chrono::seconds(sec);
    timeout_ns = int64_t(sec) * 1000000000LL;
}

size_t UserSpaceStack::TcpConn::try_read_nonblock(uint8_t* buffer, size_t capacity,
                                                  bool& eof_out, bool& err_out) {
    eof_out = false;
    err_out = false;
    std::vector<uint8_t> wnd_update_ack;
    size_t n = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const size_t unread = unread_bytes_locked();
        if (unread > 0 && buffer != nullptr && capacity > 0) {
            const size_t prev_wnd = available_rcv_window_locked();
            n = rcv_buf_.pop(buffer, std::min(capacity, unread));
            if (rcv_buf_.empty() &&
                (peer_eof_ || aborted_ || state_ == State::Closed || core_->is_closed())) {
                rcv_buf_.release();
            }
            const size_t new_wnd = available_rcv_window_locked();
            if (should_send_window_update_locked(prev_wnd, new_wnd)) {
                wnd_update_ack = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
            }
        }
        if (rcv_buf_.empty()) {
            if (aborted_ || (!peer_eof_ && (state_ == State::Closed || core_->is_closed()))) {
                rcv_buf_.release();
                err_out = true;
            } else if (peer_eof_) {
                rcv_buf_.release();
                eof_out = true;
            }
        }
    }
    if (!wnd_update_ack.empty()) {
        core_->send_packet(tuple_.peer_id, std::move(wnd_update_ack));
    }
    return n;
}

size_t UserSpaceStack::TcpConn::try_write_nonblock(const uint8_t* data, size_t length,
                                                   bool& err_out) {
    err_out = false;
    if (length == 0) {
        if (core_->is_closed()) err_out = true;
        return 0;
    }
    Pending batch;
    size_t sent = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (aborted_ || fin_queued_ || state_ == State::Closed || core_->is_closed()) {
            err_out = true;
            return 0;
        }
        if (state_ != State::Established && state_ != State::CloseWait) {
            return 0;
        }
        if (in_flight_bytes_ < send_budget_locked() &&
            tx_segment_capacity_bytes_locked() > 0) {
            sent = stage_locked(data, length, batch, kMaxWriteBatchSegments);
        }
    }
    if (!batch.empty()) {
        emit(batch);
    }
    return sent;
}

size_t UserSpaceStack::TcpConn::stage_locked(
    const uint8_t* data, size_t length, Pending& batch, size_t max_packets) {
    size_t sent = 0;
    auto now = std::chrono::steady_clock::now();
    last_active_ = now;
    const bool was_empty = tx_unacked_.empty();
    if (peer_wnd_ == 0 && was_empty) {
        persist_sent_at_ = now;
        persist_rto_ms_ = kInitialPersistMs;
    }
    const size_t eff_mss = effective_mss_locked();
    const bool use_cc = cc_enabled();
    if (use_cc) {
        cc_ensure_init_locked(now);
        cc_refill_pacing_locked(now);
    }
    while (sent < length && send_remaining_locked() > 0) {
        if (max_packets > 0 && batch.size() >= max_packets) break;
        if (use_cc && cc_pacing_tokens_ < static_cast<double>(eff_mss) && in_flight_bytes_ > 0) {
            cc_pacing_throttled_ = true;
            break;
        }
        const bool coalesce = can_coalesce_tail_locked();
        if (!coalesce && tx_unacked_.size() >= kMaxTxSegments) break;

        size_t budget = send_remaining_locked();
        size_t chunk = std::min({length - sent,
                                 eff_mss,
                                 budget});
        if (tx_unacked_.size() >= kMaxTxSegments) {
            // Only coalescing into `tx_unacked_.back()` is permitted at the segment cap.
            chunk = std::min(chunk, eff_mss - tx_unacked_.back().payload_len());
        }
        if (chunk == 0) break;

        const uint32_t wire_seq = snd_nxt_;
        snd_nxt_ += static_cast<uint32_t>(chunk);
        in_flight_bytes_ += chunk;
        if (use_cc) {
            cc_pacing_tokens_ = std::max(0.0, cc_pacing_tokens_ - static_cast<double>(chunk));
            cc_pacing_throttled_ = false;
        }

        batch.push_back({data + sent, wire_seq, rcv_nxt_, uint16_t(chunk),
                         advertise_rcv_window_locked()});
        delayed_ack_pending_ = false;
        delayed_ack_segs_ = 0;

        if (coalesce && tx_unacked_.back().payload_len() + chunk <= eff_mss) {
            auto& tail = tx_unacked_.back();
            if (tail.offset > 0 && tail.payload.size() + chunk > tail.payload.capacity()) {
                tail.payload.erase(
                    tail.payload.begin(),
                    tail.payload.begin() + static_cast<std::ptrdiff_t>(tail.offset));
                tail.offset = 0;
            }
            tail.payload.insert(tail.payload.end(), data + sent, data + sent + chunk);
            tail.sent_at = now;
            tail.delivered_at_send = cc_delivered_;
            tail.delivered_time_at_send = (cc_delivered_ > 0) ? cc_delivered_time_ : now;
            tail.rto_ms = rto_ms_;
            tail.coalesced = true;
        } else {
            TxSeg seg;
            seg.seq = wire_seq;
            seg.flags = kTcpPsh | kTcpAck;
            seg.payload.assign(data + sent, data + sent + chunk);
            seg.sent_at = now;
            seg.delivered_at_send = cc_delivered_;
            seg.delivered_time_at_send = (cc_delivered_ > 0) ? cc_delivered_time_ : now;
            seg.rto_ms = rto_ms_;
            seg.retries = 0;
            tx_unacked_.push_back(std::move(seg));
        }
        sent += chunk;
    }
    if (peer_wnd_ == 0 && !tx_unacked_.empty() && !zero_wnd_active_) {
        zero_wnd_active_ = true;
        zero_wnd_since_ = now;
    }
    return sent;
}

size_t UserSpaceStack::TcpConn::write(const uint8_t* data, size_t length) {
    if (length == 0) {
        if (core_->is_closed()) throw OpenError(OpenError::Kind::Transport);
        return 0;
    }
    size_t sent = 0;
    while (sent < length) {
        Pending batch;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            write_cv_.wait(lock, [&] {
                if (aborted_ || fin_queued_ || state_ == State::Closed || core_->is_closed()) {
                    return true;
                }
                if (state_ != State::Established && state_ != State::CloseWait) return false;
                return send_remaining_locked() > 0 &&
                       tx_segment_capacity_bytes_locked() > 0;
            });
            if (aborted_ || fin_queued_ || state_ == State::Closed || core_->is_closed()) {
                throw OpenError(OpenError::Kind::Transport);
            }

            sent += stage_locked(data + sent, length - sent, batch, kMaxWriteBatchSegments);
        }
        emit(batch);
    }
    return length;
}

void UserSpaceStack::TcpConn::finish_downlink() {
    std::vector<uint8_t> fin_pkt;
    bool became_aborted = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (aborted_ || fin_queued_ || state_ == State::Closed || core_->is_closed()) return;
        if (state_ != State::Established && state_ != State::CloseWait) {
            mark_aborted_locked();
            became_aborted = true;
        } else {
            fin_queued_ = true;
            auto now = std::chrono::steady_clock::now();
            TxSeg fin_seg;
            fin_seg.seq = snd_nxt_;
            fin_seg.flags = kTcpFin | kTcpAck;
            fin_seg.sent_at = now;
            fin_seg.rto_ms = rto_ms_;
            fin_seg.retries = 0;
            snd_nxt_ += 1;

            fin_pkt = build_data_packet_locked(fin_seg);
            tx_unacked_.push_back(std::move(fin_seg));

            if (state_ == State::CloseWait) {
                state_ = State::LastAck;
            } else {
                state_ = State::FinWait;
            }
            write_cv_.notify_all();
        }
    }
    if (became_aborted) {
        core_->erase_tcp_if_same(tuple_, this);
        return;
    }
    if (!fin_pkt.empty()) {
        core_->send_packet(tuple_.peer_id, std::move(fin_pkt));
    }
}

void UserSpaceStack::TcpConn::abort(bool send_rst, bool unregister_from_table) {
    std::vector<uint8_t> rst_pkt;
    std::function<void(bool)> pending_connect_cb;
    std::function<void()> pending_event_cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != State::Closed) {
            if (send_rst && !core_->is_closed() &&
                state_ != State::SynReceived && state_ != State::TimeWait) {
                rst_pkt = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpRst | kTcpAck);
            }
            if (state_ == State::SynSent && connect_cb_) {
                pending_connect_cb = std::move(connect_cb_);
            }
            pending_event_cb = std::move(event_cb_);
            mark_aborted_locked();
        } else {
            connect_cb_ = {};
            event_cb_ = {};
        }
    }
    if (unregister_from_table) {
        core_->erase_tcp_if_same(tuple_, this);
    }
    if (!rst_pkt.empty()) {
        core_->send_packet(tuple_.peer_id, std::move(rst_pkt));
    }
    if (pending_connect_cb) {
        pending_connect_cb(false);
    }
    if (pending_event_cb) {
        pending_event_cb();
    }
}

bool UserSpaceStack::TcpConn::on_tick(
    std::chrono::steady_clock::time_point now, std::vector<std::vector<uint8_t>>& out_pkts,
    std::function<void()>* out_event_cb,
    std::function<void(bool)>* out_connect_cb,
    bool* out_connect_ok) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto emit_abort_cbs = [&]() {
        if (connect_cb_) {
            if (out_connect_cb) *out_connect_cb = std::move(connect_cb_);
            if (out_connect_ok) *out_connect_ok = false;
            connect_cb_ = {};
        }
        if (event_cb_) {
            if (out_event_cb) *out_event_cb = std::move(event_cb_);
            event_cb_ = {};
        }
    };
    if (state_ == State::Closed || core_->is_closed()) {
        emit_abort_cbs();
        return true;
    }
    if (state_ == State::TimeWait) {
        if ((now - closed_at_) >= std::chrono::milliseconds(kTimeWaitMs)) {
            if (rcv_buf_.empty()) rcv_buf_.release();
            clear_ooo_locked();
            std::deque<TxSeg>().swap(tx_unacked_);
            emit_abort_cbs();
            return true;
        }
        return false;
    }
    if (now - last_active_ > idle_timeout_) {
        mark_aborted_locked();
        emit_abort_cbs();
        return true;
    }

    // Retransmit SYN or SYN|ACK if unacknowledged.
    if (state_ == State::SynReceived) {
        if ((now - syn_created_at_) >= std::chrono::seconds(kSynReceivedTimeoutSec)) {
            mark_aborted_locked();
            emit_abort_cbs();
            return true;
        }
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           now - syn_sent_at_)
                           .count();
        if (elapsed >= static_cast<int64_t>(syn_rto_ms_)) {
            if (syn_retries_ >= kMaxSynReceivedRetries) {
                mark_aborted_locked();
                emit_abort_cbs();
                return true;
            }
            ++syn_retries_;
            syn_rto_ms_ = std::min<uint32_t>(syn_rto_ms_ * 2, 4000u);
            syn_sent_at_ = now;
            out_pkts.push_back(build_syn_packet_locked(true));
        }
        return false;
    }
    if (state_ == State::SynSent) {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           now - syn_sent_at_)
                           .count();
        if (elapsed >= static_cast<int64_t>(syn_rto_ms_)) {
            if (syn_retries_ >= kMaxTcpRetries) {
                mark_aborted_locked();
                emit_abort_cbs();
                return true;
            }
            ++syn_retries_;
            syn_rto_ms_ = std::min<uint32_t>(syn_rto_ms_ * 2, 3000u);
            syn_sent_at_ = now;
            out_pkts.push_back(build_syn_packet_locked(false));
        }
        return false;
    }

    // RFC 9293 §3.8.6.1: Zero-window persist probing with bounded lifetime
    // (`kMaxZeroWindowSeconds`) so zero-window tar-pit peers cannot leak forever.
    if (peer_wnd_ == 0 && !tx_unacked_.empty()) {
        if (!zero_wnd_active_) {
            zero_wnd_active_ = true;
            zero_wnd_since_ = now;
        }
        if ((now - zero_wnd_since_) >= std::chrono::seconds(kMaxZeroWindowSeconds)) {
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpRst | kTcpAck));
            mark_aborted_locked();
            emit_abort_cbs();
            return true;
        }
        auto persist_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   now - persist_sent_at_)
                                   .count();
        if (persist_elapsed >= static_cast<int64_t>(persist_rto_ms_)) {
            persist_rto_ms_ = std::min<uint32_t>(persist_rto_ms_ * 2, kMaxPersistMs);
            persist_sent_at_ = now;
            const auto& front = tx_unacked_.front();
            if (front.payload_len() > 0) {
                out_pkts.push_back(build_probe_packet_locked(front.seq, front.payload_data()));
            } else {
                out_pkts.push_back(build_data_packet_locked(front));
            }
        }
        return false;
    }

    // Retransmit unacknowledged data / FIN segments.
    size_t resent = 0;
    for (size_t idx = 0; idx < tx_unacked_.size(); ++idx) {
        auto& seg = tx_unacked_[idx];
        if (seg.sacked && idx > 0) continue;
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           now - seg.sent_at)
                           .count();
        if (elapsed >= static_cast<int64_t>(seg.rto_ms)) {
            if (seg.retries >= kMaxTcpRetries) {
                mark_aborted_locked();
                emit_abort_cbs();
                return true;
            }
            if (idx == 0) {
                // RFC 2018 §5.1: clear SACK scoreboard on RTO in case peer reneged.
                for (auto& s : tx_unacked_) s.sacked = false;
                sacked_bytes_ = 0;
                in_fast_recovery_ = false;
                dup_ack_count_ = 0;
                if (cc_enabled()) {
                    cc_on_rto_locked(now);
                }
            }
            ++seg.retries;
            seg.rto_ms = std::min<uint32_t>(seg.rto_ms * 2, kMaxRtoMs);
            seg.sent_at = now;
            out_pkts.push_back(build_data_packet_locked(seg));
            if (++resent >= 16) break;
        }
    }

    // Flush pending delayed ACK after `kDelayedAckMaxMs`.
    if (delayed_ack_pending_ &&
        (state_ == State::Established || state_ == State::CloseWait ||
         state_ == State::FinWait)) {
        const auto ack_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     now - delayed_ack_since_)
                                     .count();
        if (ack_elapsed >= kDelayedAckMaxMs) {
            delayed_ack_pending_ = false;
            delayed_ack_segs_ = 0;
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        }
    }

    // Wake paced writers once token-bucket pacing permits another burst.
    if (cc_enabled() && cc_pacing_throttled_ && !fin_queued_ &&
        (state_ == State::Established || state_ == State::CloseWait) &&
        send_remaining_locked() > 0) {
        cc_refill_pacing_locked(now);
        if (cc_pacing_tokens_ >= static_cast<double>(effective_mss_locked())) {
            cc_pacing_throttled_ = false;
            if (out_event_cb && event_cb_) {
                *out_event_cb = event_cb_;
            }
            write_cv_.notify_all();
        }
    }
    return false;
}

UserSpaceStack::TcpConn::TcpConn(std::shared_ptr<StackCore> core, FlowTuple tuple)
    : core_(std::move(core)),
      tuple_(tuple),
      last_active_(std::chrono::steady_clock::now()),
      persist_sent_at_(last_active_) {
    timeout_ns = int64_t(kTcpIdleSeconds) * 1000000000LL;
}

void UserSpaceStack::TcpConn::update_rtt_locked(double rtt_ms) {
    if (rtt_ms < 1.0) rtt_ms = 1.0;
    if (!has_rtt_) {
        has_rtt_ = true;
        srtt_ms_ = rtt_ms;
        rttvar_ms_ = rtt_ms / 2.0;
    } else {
        rttvar_ms_ = 0.75 * rttvar_ms_ + 0.25 * std::abs(srtt_ms_ - rtt_ms);
        srtt_ms_ = 0.875 * srtt_ms_ + 0.125 * rtt_ms;
    }
    double computed = srtt_ms_ + std::max(50.0, 4.0 * rttvar_ms_);
    rto_ms_ = static_cast<uint32_t>(
        std::clamp(computed, static_cast<double>(kMinRtoMs), static_cast<double>(kMaxRtoMs)));
}

size_t UserSpaceStack::TcpConn::unread_bytes_locked() const {
    return rcv_buf_.size();
}

size_t UserSpaceStack::TcpConn::available_rcv_window_locked() const {
    size_t used = unread_bytes_locked();
    return used < kMaxRcvBuffer ? (kMaxRcvBuffer - used) : 0;
}

uint16_t UserSpaceStack::TcpConn::scaled_rcv_window_locked() const {
    size_t avail = available_rcv_window_locked();
    size_t scaled = avail >> rcv_ws_;
    return static_cast<uint16_t>(std::min<size_t>(scaled, 65535));
}

uint16_t UserSpaceStack::TcpConn::advertise_rcv_window_locked() {
    uint16_t wnd = scaled_rcv_window_locked();
    last_advertised_wnd_ = static_cast<size_t>(wnd) << rcv_ws_;
    return wnd;
}

bool UserSpaceStack::TcpConn::should_send_window_update_locked(size_t prev_wnd, size_t new_wnd) const {
    if (aborted_ || peer_eof_ || state_ == State::Closed || state_ == State::TimeWait ||
        core_->is_closed()) {
        return false;
    }
    if (new_wnd <= prev_wnd) return false;
    const size_t two_mss = 2u * static_cast<size_t>(local_mss_);
    const size_t quarter_cap = kMaxRcvBuffer / 4u;
    if ((prev_wnd < two_mss || last_advertised_wnd_ < two_mss) && new_wnd >= two_mss) {
        return true;
    }
    if ((prev_wnd < quarter_cap || last_advertised_wnd_ < quarter_cap) && new_wnd >= quarter_cap) {
        return true;
    }
    if (new_wnd > last_advertised_wnd_ && (new_wnd - last_advertised_wnd_) >= quarter_cap) {
        return true;
    }
    return false;
}

size_t UserSpaceStack::TcpConn::send_budget_locked() const {
    // Permit 1 byte (zero-window probe) when peer_wnd_ == 0, else peer_wnd_ up to kMaxSndBuffer.
    size_t wnd = peer_wnd_ > 0 ? static_cast<size_t>(peer_wnd_) : 1u;
    return std::min<size_t>(kMaxSndBuffer, wnd);
}

size_t UserSpaceStack::TcpConn::send_remaining_locked() const {
    const size_t wnd_limit = send_budget_locked();
    if (in_flight_bytes_ >= wnd_limit) return 0;
    size_t rem = wnd_limit - in_flight_bytes_;
    if (cc_enabled()) {
        const size_t eff_cwnd =
            cc_inited_ ? cc_cwnd_ : std::max<size_t>(32u * effective_mss_locked(), 32768u);
        // RFC 6675 pipe excludes SACKed bytes already buffered at the receiver.
        const size_t pipe =
            (in_flight_bytes_ > sacked_bytes_) ? (in_flight_bytes_ - sacked_bytes_) : 0u;
        if (pipe >= eff_cwnd) return 0;
        rem = std::min(rem, eff_cwnd - pipe);
    }
    return rem;
}

void UserSpaceStack::TcpConn::cc_ensure_init_locked(Time now) {
    if (cc_inited_) return;
    cc_inited_ = true;
    const size_t eff_mss = effective_mss_locked();
    const size_t init_cwnd = std::clamp<size_t>(44u * 1024u, 10u * eff_mss, 32u * eff_mss);
    cc_cwnd_ = std::min<size_t>(init_cwnd, kMaxSndBuffer);
    cc_min_rtt_ms_ = has_rtt_ ? std::max(1.0, srtt_ms_) : 50.0;
    cc_min_rtt_stamp_ = now;
    cc_delivered_time_ = now;
    cc_cycle_stamp_ = now;
    cc_last_refill_ = now;
    cc_btlbw_ring_.fill(0.0);
    const double init_bw = static_cast<double>(cc_cwnd_) / (cc_min_rtt_ms_ / 1000.0);
    cc_btlbw_bps_ = init_bw;
    cc_pacing_rate_bps_ = std::max(128.0 * 1024.0, init_bw * 2.89);
    cc_pacing_tokens_ = static_cast<double>(cc_cwnd_);
}

void UserSpaceStack::TcpConn::cc_refill_pacing_locked(Time now) {
    if (!cc_inited_) cc_ensure_init_locked(now);
    const double dt = std::chrono::duration<double>(now - cc_last_refill_).count();
    cc_last_refill_ = now;
    if (dt <= 0.0) return;
    const size_t eff_mss = effective_mss_locked();
    const double min_burst = std::max<double>(static_cast<double>(4u * eff_mss), 16384.0);
    const double max_burst = std::clamp<double>(
        cc_pacing_rate_bps_ * 0.005,
        min_burst,
        std::min<double>(static_cast<double>(cc_cwnd_), 262144.0));
    cc_pacing_tokens_ = std::min(max_burst, cc_pacing_tokens_ + dt * cc_pacing_rate_bps_);
}

void UserSpaceStack::TcpConn::cc_on_ack_locked(Time now,
                                               size_t acked_bytes,
                                               bool has_sample,
                                               uint64_t sample_delivered,
                                               Time sample_time,
                                               double rtt_sample_ms) {
    if (acked_bytes == 0) return;
    cc_ensure_init_locked(now);
    const size_t eff_mss = effective_mss_locked();

    cc_delivered_ += acked_bytes;
    cc_delivered_time_ = now;

    if (rtt_sample_ms >= 1.0) {
        const bool min_expired = (now - cc_min_rtt_stamp_) >= std::chrono::seconds(10);
        if (rtt_sample_ms <= cc_min_rtt_ms_ || min_expired) {
            cc_min_rtt_ms_ = rtt_sample_ms;
            cc_min_rtt_stamp_ = now;
        }
    }

    bool round_advanced = false;
    if (has_sample) {
        if (sample_delivered > 0 && sample_delivered >= cc_next_round_delivered_) {
            cc_next_round_delivered_ = cc_delivered_;
            ++cc_round_;
            round_advanced = true;
            cc_btlbw_ring_[cc_round_ % cc_btlbw_ring_.size()] = 0.0;
        } else if (cc_next_round_delivered_ == 0 && cc_delivered_ > 0) {
            cc_next_round_delivered_ = cc_delivered_;
        }
        if (cc_delivered_ > sample_delivered) {
            const double raw_dt = std::chrono::duration<double>(now - sample_time).count();
            const double min_rtt_sec = std::max(0.001, cc_min_rtt_ms_ / 1000.0);
            const double dt = std::max(raw_dt, min_rtt_sec * 0.5);
            const double rate = static_cast<double>(cc_delivered_ - sample_delivered) / dt;
            const size_t slot = static_cast<size_t>(cc_round_ % cc_btlbw_ring_.size());
            if (rate > cc_btlbw_ring_[slot]) cc_btlbw_ring_[slot] = rate;
            double best = 0.0;
            for (double v : cc_btlbw_ring_) {
                if (v > best) best = v;
            }
            if (best > 0.0) cc_btlbw_bps_ = best;
        }
    }

    if (cc_startup_) {
        if (round_advanced && cc_round_ >= 2) {
            if (cc_btlbw_bps_ >= cc_full_bw_ * 1.25) {
                cc_full_bw_ = cc_btlbw_bps_;
                cc_full_bw_cnt_ = 0;
            } else if (++cc_full_bw_cnt_ >= 3) {
                cc_startup_ = false;
                cc_cycle_idx_ = 0;
                cc_cycle_stamp_ = now;
            }
        }
    } else {
        const auto cycle_dur = std::chrono::milliseconds(
            std::max<int64_t>(5, static_cast<int64_t>(cc_min_rtt_ms_)));
        if ((now - cc_cycle_stamp_) >= cycle_dur) {
            cc_cycle_idx_ = (cc_cycle_idx_ + 1u) % 8u;
            cc_cycle_stamp_ = now;
        }
    }

    static constexpr double kProbeBwGains[8] = {1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0};
    const double min_rtt_sec = std::max(0.001, cc_min_rtt_ms_ / 1000.0);
    const double bdp = cc_btlbw_bps_ * min_rtt_sec;
    const double pacing_gain = cc_startup_ ? 2.89 : kProbeBwGains[cc_cycle_idx_];
    const size_t min_cwnd = std::clamp<size_t>(44u * 1024u, 10u * eff_mss, 32u * eff_mss);
    const double target_cwnd = std::max(bdp * 2.0, static_cast<double>(min_cwnd));

    if (cc_startup_) {
        const size_t grown = std::min<size_t>(kMaxSndBuffer, cc_cwnd_ + acked_bytes);
        cc_cwnd_ = std::clamp<size_t>(
            std::max<size_t>(grown, static_cast<size_t>(target_cwnd)),
            min_cwnd, kMaxSndBuffer);
    } else {
        cc_cwnd_ = std::clamp<size_t>(
            static_cast<size_t>(target_cwnd), min_cwnd, kMaxSndBuffer);
    }

    const double floor_rate = static_cast<double>(cc_cwnd_) / min_rtt_sec;
    cc_pacing_rate_bps_ = std::max(128.0 * 1024.0,
                                   std::max(cc_btlbw_bps_ * pacing_gain,
                                            cc_startup_ ? floor_rate * 2.0 : 0.0));
}

void UserSpaceStack::TcpConn::cc_on_rto_locked(Time now) {
    cc_ensure_init_locked(now);
    const size_t eff_mss = effective_mss_locked();
    cc_startup_ = false;
    cc_cycle_idx_ = 1;  // Drain phase (0.75x) after RTO.
    cc_cycle_stamp_ = now;
    cc_cwnd_ = std::max<size_t>(16u * eff_mss, cc_cwnd_ / 2u);
    const double min_rtt_sec = std::max(0.001, cc_min_rtt_ms_ / 1000.0);
    cc_pacing_rate_bps_ = std::max(128.0 * 1024.0,
                                   static_cast<double>(cc_cwnd_) / min_rtt_sec * 0.75);
    cc_pacing_tokens_ = std::min(cc_pacing_tokens_, static_cast<double>(8u * eff_mss));
}

void UserSpaceStack::TcpConn::clear_ooo_locked() {
    std::vector<OooSeg>().swap(ooo_segs_);
    ooo_bytes_ = 0;
    has_last_ooo_ = false;
}

void UserSpaceStack::TcpConn::enter_timewait_locked(std::chrono::steady_clock::time_point now) {
    state_ = State::TimeWait;
    closed_at_ = now;
    clear_ooo_locked();
    std::deque<TxSeg>().swap(tx_unacked_);
    in_flight_bytes_ = 0;
    sacked_bytes_ = 0;
    zero_wnd_active_ = false;
    delayed_ack_pending_ = false;
    delayed_ack_segs_ = 0;
    if (rcv_buf_.empty()) {
        rcv_buf_.release();
    }
    refresh_locked();
    read_cv_.notify_all();
    write_cv_.notify_all();
}

void UserSpaceStack::TcpConn::enter_closed_cleanly_locked(std::chrono::steady_clock::time_point now) {
    state_ = State::Closed;
    closed_at_ = now;
    clear_ooo_locked();
    std::deque<TxSeg>().swap(tx_unacked_);
    in_flight_bytes_ = 0;
    sacked_bytes_ = 0;
    zero_wnd_active_ = false;
    delayed_ack_pending_ = false;
    delayed_ack_segs_ = 0;
    if (rcv_buf_.empty()) {
        rcv_buf_.release();
    }
    refresh_locked();
    read_cv_.notify_all();
    write_cv_.notify_all();
}

void UserSpaceStack::TcpConn::mark_aborted_locked() {
    aborted_ = true;
    state_ = State::Closed;
    closed_at_ = std::chrono::steady_clock::now();
    parked_ = nullptr;
    parked_cap_ = 0;
    parked_n_ = 0;
    rcv_buf_.release();
    std::deque<TxSeg>().swap(tx_unacked_);
    clear_ooo_locked();
    in_flight_bytes_ = 0;
    zero_wnd_active_ = false;
    delayed_ack_pending_ = false;
    delayed_ack_segs_ = 0;
    refresh_locked();
    connect_cv_.notify_all();
    read_cv_.notify_all();
    write_cv_.notify_all();
}

std::vector<uint8_t> UserSpaceStack::TcpConn::build_syn_packet_locked(bool is_ack) {
    // Note per RFC 7323 §2.2: SYN / SYN-ACK window field is never scaled.
    const size_t avail = available_rcv_window_locked();
    uint16_t syn_wnd = static_cast<uint16_t>(std::min<size_t>(avail, 65535));
    last_advertised_wnd_ = avail;
    uint8_t opts[12]{};
    opts[0] = 2;
    opts[1] = 4;
    opts[2] = static_cast<uint8_t>((local_mss_ >> 8) & 0xFFu);
    opts[3] = static_cast<uint8_t>(local_mss_ & 0xFFu);
    size_t opts_len = 4;
    if (use_ws_) {
        opts[opts_len++] = 1;
        opts[opts_len++] = 3;
        opts[opts_len++] = 3;
        opts[opts_len++] = rcv_ws_;
    }
    if (use_sack_) {
        opts[opts_len++] = 4;
        opts[opts_len++] = 2;
    }
    uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
    uint8_t flags = is_ack ? (kTcpSyn | kTcpAck) : kTcpSyn;
    uint32_t ack = is_ack ? rcv_nxt_ : 0;
    return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                   tuple_.src_ip, tuple_.src_port,
                                   iss_, ack, flags, syn_wnd,
                                   opts, opts_len, nullptr, 0, ip_id);
}

std::vector<uint8_t> UserSpaceStack::TcpConn::build_ctrl_packet_locked(uint32_t seq, uint32_t ack, uint8_t flags) {
    if ((flags & kTcpAck) && !(flags & kTcpRst)) {
        delayed_ack_pending_ = false;
        delayed_ack_segs_ = 0;
    }
    uint16_t wnd = (flags & kTcpRst) ? 0 : advertise_rcv_window_locked();
    uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
    return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                   tuple_.src_ip, tuple_.src_port,
                                   seq, ack, flags, wnd,
                                   nullptr, 0, nullptr, 0, ip_id);
}

std::vector<uint8_t> UserSpaceStack::TcpConn::build_data_packet_locked(const TxSeg& seg) {
    delayed_ack_pending_ = false;
    delayed_ack_segs_ = 0;
    uint16_t wnd = advertise_rcv_window_locked();
    uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
    return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                   tuple_.src_ip, tuple_.src_port,
                                   seg.seq, rcv_nxt_, seg.flags, wnd,
                                   nullptr, 0, seg.payload_data(), seg.payload_len(), ip_id);
}

std::vector<uint8_t> UserSpaceStack::TcpConn::build_probe_packet_locked(uint32_t seq, const uint8_t* one_byte) {
    uint16_t wnd = advertise_rcv_window_locked();
    uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
    return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                   tuple_.src_ip, tuple_.src_port,
                                   seq, rcv_nxt_, kTcpAck, wnd,
                                   nullptr, 0, one_byte, 1, ip_id);
}

}  // namespace kerlico::ip_stack
