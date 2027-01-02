#include "kerlico/ip_stack/tcp.hpp"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstring>
#include <sys/socket.h>

namespace kerlico::ip_stack {

void UserSpaceStack::TcpConn::on_segment(
    const ParsedTcpSegment& seg, std::vector<std::vector<uint8_t>>& out_pkts,
    bool& became_established,
    std::function<void()>* out_event_cb,
    std::function<void(bool)>* out_connect_cb,
    bool* out_connect_ok) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto now = std::chrono::steady_clock::now();
    last_active_ = now;
    if (state_ == State::Closed) return;

    if (state_ == State::SynSent) {
        handle_syn_sent_locked(seg, now, out_pkts);
        if (state_ == State::Established && connect_cb_) {
            if (out_connect_cb) *out_connect_cb = std::move(connect_cb_);
            if (out_connect_ok) *out_connect_ok = true;
            connect_cb_ = {};
        } else if (state_ == State::Closed && connect_cb_) {
            if (out_connect_cb) *out_connect_cb = std::move(connect_cb_);
            if (out_connect_ok) *out_connect_ok = false;
            connect_cb_ = {};
        }
        return;
    }

    if ((seg.flags & (kTcpSyn | kTcpFin | kTcpAck | kTcpRst)) == kTcpSyn &&
        state_ == State::SynReceived && seg.seq == irs_) {
        out_pkts.push_back(build_syn_packet_locked(true));
        return;
    }

    // A retransmitted SYN|ACK can mean the last handshake ACK was lost.
    if (state_ != State::SynReceived && !(seg.flags & kTcpRst) &&
        (seg.flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck) &&
        seg.seq == irs_) {
        out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        return;
    }

    // RFC 9293 §3.10.7.4 requires sequence validation before completing
    // passive open or accepting any advertised window update.
    if (!acceptable_sequence_locked(seg)) {
        if (!(seg.flags & kTcpRst)) {
            if (peer_eof_ && !(seg.flags & kTcpSyn) &&
                (seg.flags & (kTcpFin | kTcpAck)) == (kTcpFin | kTcpAck) &&
                seg.seq + static_cast<uint32_t>(seg.payload_len) + 1u == rcv_nxt_) {
                if (seq_gt(seg.ack, snd_una_) && seq_le(seg.ack, snd_nxt_)) {
                    handle_ack_locked(seg, now, false, out_pkts);
                }
                if (state_ == State::TimeWait) {
                    closed_at_ = now;
                }
            }
            out_pkts.push_back(build_dup_ack_packet_locked());
        }
        return;
    }

    // RFC 5961 §§3.2 and 4.2 require a challenge ACK for non-exact resets and SYNs.
    if (seg.flags & kTcpRst) {
        if (seg.seq == rcv_nxt_) {
            mark_aborted_locked();
            if (out_event_cb && event_cb_) {
                *out_event_cb = event_cb_;
                event_cb_ = {};
            }
        } else {
            emit_challenge_ack_locked(now, out_pkts);
        }
        return;
    }
    if (seg.flags & kTcpSyn) {
        emit_challenge_ack_locked(now, out_pkts);
        return;
    }

    if (!(seg.flags & kTcpAck)) return;

    bool just_established = false;
    if (state_ == State::SynReceived) {
        if (seq_gt(seg.ack, iss_) && seq_le(seg.ack, snd_nxt_)) {
            snd_una_ = seg.ack;
            peer_wnd_ = static_cast<uint32_t>(seg.window) << snd_ws_;
            snd_wl1_ = seg.seq;
            snd_wl2_ = seg.ack;
            has_snd_wl_ = true;
            if (peer_wnd_ == 0) {
                persist_sent_at_ = now;
                persist_rto_ms_ = kInitialPersistMs;
            }
            if (syn_retries_ == 0) {
                auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  now - syn_sent_at_)
                                  .count();
                update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
            }
            state_ = State::Established;
            just_established = true;
            if (!dispatched_) {
                dispatched_ = true;
                became_established = true;
            }
            connect_cv_.notify_all();
            write_cv_.notify_all();
        } else {
            out_pkts.push_back(build_ctrl_packet_locked(seg.ack, 0, kTcpRst));
            return;
        }
    }

    if (seq_gt(seg.ack, snd_nxt_)) {
        // ACK for unsent data: reply with current ACK per RFC 9293.
        out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        return;
    }

    const size_t prev_unread = unread_bytes_locked();
    const bool prev_eof = peer_eof_;
    const size_t prev_inflight = in_flight_bytes_;
    const size_t prev_sacked = sacked_bytes_;
    const uint32_t prev_peer_wnd = peer_wnd_;

    handle_ack_locked(seg, now, just_established, out_pkts);
    handle_payload_locked(seg, now, out_pkts);

    if (out_event_cb && event_cb_) {
        const bool readable_changed = (unread_bytes_locked() > prev_unread) ||
                                      (peer_eof_ && !prev_eof) ||
                                      aborted_ || state_ == State::Closed;
        const bool writable_changed = (in_flight_bytes_ < prev_inflight) ||
                                      (sacked_bytes_ > prev_sacked) ||
                                      (peer_wnd_ > prev_peer_wnd);
        if (readable_changed || writable_changed) {
            *out_event_cb = event_cb_;
        }
    }
}

void UserSpaceStack::TcpConn::handle_syn_sent_locked(
    const ParsedTcpSegment& seg, Time now, Replies& out_pkts) {
    if (seg.flags & kTcpAck) {
        if (seq_le(seg.ack, iss_) || seq_gt(seg.ack, snd_nxt_)) {
            // RFC 9293 §3.10.7.3: in SYN-SENT only ISS < SEG.ACK <= SND.NXT is acceptable;
            // drop unacceptable RST segments and reply with RST otherwise.
            if (!(seg.flags & kTcpRst)) {
                out_pkts.push_back(build_ctrl_packet_locked(seg.ack, 0, kTcpRst));
            }
            return;
        }
    }
    if (seg.flags & kTcpRst) {
        if (seg.flags & kTcpAck) {
            mark_aborted_locked();
        }
        return;
    }
    if ((seg.flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck) &&
        seg.ack == snd_nxt_) {
        irs_ = seg.seq;
        rcv_nxt_ = seg.seq + 1;
        snd_una_ = seg.ack;
        if (seg.mss.has_value()) {
            peer_mss_ = clamp_peer_mss(*seg.mss, local_mss_);
        }
        if (seg.ws_shift.has_value()) {
            snd_ws_ = *seg.ws_shift;
        } else {
            // Per RFC 7323 §2.2: both sides must send WS in SYN to enable scaling.
            use_ws_ = false;
            snd_ws_ = 0;
            rcv_ws_ = 0;
        }
        use_sack_ = seg.sack_permitted;
        peer_wnd_ = std::max<uint32_t>(seg.window, peer_mss_);
        snd_wl1_ = seg.seq;
        snd_wl2_ = seg.ack;
        has_snd_wl_ = true;
        if (syn_retries_ == 0) {
            auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                              now - syn_sent_at_)
                              .count();
            update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
        }
        state_ = State::Established;
        out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        connect_cv_.notify_all();
        write_cv_.notify_all();
    }
}

bool UserSpaceStack::TcpConn::acceptable_sequence_locked(const ParsedTcpSegment& seg) const {
    const size_t length = seg.payload_len + ((seg.flags & kTcpSyn) ? 1u : 0u) +
                          ((seg.flags & kTcpFin) ? 1u : 0u);
    const uint32_t window = peer_eof_ ? 0u : static_cast<uint32_t>(available_rcv_window_locked());
    if (window == 0) return length == 0 && seg.seq == rcv_nxt_;
    const uint32_t right = rcv_nxt_ + window;
    if (length == 0) return seq_le(rcv_nxt_, seg.seq) && seq_lt(seg.seq, right);
    return seq_lt(seg.seq, right) && seq_gt(seg.seq + static_cast<uint32_t>(length), rcv_nxt_);
}

void UserSpaceStack::TcpConn::handle_ack_locked(
    const ParsedTcpSegment& seg, Time now, bool just_established, Replies& out_pkts) {
    const bool ack_in_range = seq_le(snd_una_, seg.ack) && seq_le(seg.ack, snd_nxt_);
    // Keep SND.WL1 and SND.WL2 ordered even when ACKs arrive out of order.
    const bool window_newer = !has_snd_wl_ ||
                              seq_lt(snd_wl1_, seg.seq) ||
                              (snd_wl1_ == seg.seq && seq_le(snd_wl2_, seg.ack));
    const uint32_t prev_wnd = peer_wnd_;
    bool zero_wnd_opened = false;
    if (!just_established && ack_in_range && window_newer) {
        peer_wnd_ = static_cast<uint32_t>(seg.window) << snd_ws_;
        snd_wl1_ = seg.seq;
        snd_wl2_ = seg.ack;
        has_snd_wl_ = true;
        if (prev_wnd > 0 && peer_wnd_ == 0) {
            persist_sent_at_ = now;
            persist_rto_ms_ = kInitialPersistMs;
            if (!tx_unacked_.empty() && !zero_wnd_active_) {
                zero_wnd_active_ = true;
                zero_wnd_since_ = now;
            }
        } else if (prev_wnd == 0 && peer_wnd_ > 0) {
            zero_wnd_active_ = false;
            persist_rto_ms_ = kInitialPersistMs;
            zero_wnd_opened = true;
        }
    }

    if (seq_gt(seg.ack, snd_una_)) {
        snd_una_ = seg.ack;
        bool sampled_rtt = false;
        double rtt_sample_ms = 0.0;
        size_t total_acked_bytes = 0;
        bool has_cc_sample = false;
        uint64_t cc_sample_delivered = 0;
        Time cc_sample_time{};
        while (!tx_unacked_.empty()) {
            auto& front = tx_unacked_.front();
            uint32_t end_seq = front.seq + static_cast<uint32_t>(front.seq_len());
            if (seq_le(end_seq, snd_una_)) {
                // Karn's algorithm: update SRTT/RTTVAR only from non-retransmitted,
                // un-coalesced segments.
                if (!sampled_rtt && front.retries == 0 && !front.coalesced) {
                    auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      now - front.sent_at)
                                      .count();
                    rtt_sample_ms = static_cast<double>(std::max<int64_t>(1, sample));
                    update_rtt_locked(rtt_sample_ms);
                    sampled_rtt = true;
                }
                if (front.retries == 0) {
                    has_cc_sample = true;
                    cc_sample_delivered = front.delivered_at_send;
                    cc_sample_time = front.delivered_time_at_send;
                }
                size_t plen = front.payload_len();
                if (front.sacked) {
                    sacked_bytes_ = (sacked_bytes_ >= plen) ? (sacked_bytes_ - plen) : 0;
                }
                total_acked_bytes += plen;
                in_flight_bytes_ = (in_flight_bytes_ >= plen) ? (in_flight_bytes_ - plen) : 0;
                tx_unacked_.pop_front();
            } else if (seq_gt(snd_una_, front.seq) && front.payload_len() > 0) {
                size_t acked = static_cast<size_t>(snd_una_ - front.seq);
                if (acked < front.payload_len()) {
                    if (front.sacked) {
                        const size_t old_plen = front.payload_len();
                        sacked_bytes_ = (sacked_bytes_ >= old_plen) ? (sacked_bytes_ - old_plen) : 0;
                    }
                    if (front.retries == 0) {
                        has_cc_sample = true;
                        cc_sample_delivered = front.delivered_at_send;
                        cc_sample_time = front.delivered_time_at_send;
                    }
                    total_acked_bytes += acked;
                    front.offset += acked;
                    front.seq = snd_una_;
                    front.sacked = false;
                    front.retries = 0;
                    in_flight_bytes_ =
                        (in_flight_bytes_ >= acked) ? (in_flight_bytes_ - acked) : 0;
                }
                break;
            } else {
                break;
            }
        }
        if (tx_unacked_.empty()) {
            sacked_bytes_ = 0;
        }
        if (cc_enabled() && total_acked_bytes > 0) {
            cc_on_ack_locked(now, total_acked_bytes, has_cc_sample,
                             cc_sample_delivered, cc_sample_time, rtt_sample_ms);
        }
        if (tx_unacked_.empty()) {
            zero_wnd_active_ = false;
        }
        uint32_t highest_sacked = snd_una_;
        if (use_sack_ && !tx_unacked_.empty()) {
            if (seg.sack_block_count > 0) {
                highest_sacked = apply_sack_blocks_locked(
                    std::span<const SackBlock>(seg.sack_blocks.data(), seg.sack_block_count));
            } else {
                highest_sacked = highest_sacked_seq_locked();
            }
        }
        if (in_fast_recovery_) {
            if (tx_unacked_.empty() || seq_ge(snd_una_, recover_seq_)) {
                in_fast_recovery_ = false;
                dup_ack_count_ = 0;
            } else {
                // RFC 6582 / RFC 6675 Partial ACK: advance retransmission to remaining
                // missing head and any newly exposed SACK holes.
                dup_ack_count_ = 0;
                retransmit_missing_locked(now, highest_sacked, /*max_burst=*/16,
                                          /*allow_retried_head=*/false, out_pkts);
            }
        } else {
            dup_ack_count_ = 0;
        }
        if (fin_queued_ && tx_unacked_.empty()) {
            std::deque<TxSeg>().swap(tx_unacked_);
        }
        write_cv_.notify_all();
    } else if (!just_established && seg.ack == snd_una_ && !tx_unacked_.empty()) {
        uint32_t highest_sacked = snd_una_;
        bool newly_sacked = false;
        if (use_sack_) {
            if (seg.sack_block_count > 0) {
                highest_sacked = apply_sack_blocks_locked(
                    std::span<const SackBlock>(seg.sack_blocks.data(), seg.sack_block_count),
                    &newly_sacked);
            } else {
                highest_sacked = highest_sacked_seq_locked();
            }
        }
        const bool is_pure_dup_ack =
            seg.payload_len == 0 && !(seg.flags & (kTcpSyn | kTcpFin)) &&
            peer_wnd_ == prev_wnd;
        if (is_pure_dup_ack) {
            ++dup_ack_count_;
        }
        const bool sack_proves_loss =
            use_sack_ && newly_sacked &&
            (seq_gt(highest_sacked, snd_una_ + uint32_t(2u * peer_mss_)) ||
             sacked_segment_count_locked() >= 3);
        if (!in_fast_recovery_ && (dup_ack_count_ >= 3 || sack_proves_loss)) {
            in_fast_recovery_ = true;
            recover_seq_ = snd_nxt_;
            retransmit_missing_locked(now, highest_sacked, /*max_burst=*/16,
                                      /*allow_retried_head=*/true, out_pkts);
        } else if (in_fast_recovery_ && (newly_sacked || is_pure_dup_ack)) {
            retransmit_missing_locked(now, highest_sacked, /*max_burst=*/8,
                                      /*allow_retried_head=*/false, out_pkts);
        }
    }

    if (zero_wnd_opened) {
        // Peer opened its receive window from 0: immediately transmit/retransmit
        // pending unacknowledged data within the newly opened window instead of
        // waiting for RTO/persist backoff, and wake blocked writers.
        size_t resent = 0;
        const uint32_t wnd_right = snd_una_ + peer_wnd_;
        for (auto& seg_tx : tx_unacked_) {
            seg_tx.retries = 0;
            seg_tx.rto_ms = rto_ms_;
            seg_tx.sent_at = now;
            const uint32_t seg_end = seg_tx.seq + static_cast<uint32_t>(seg_tx.seq_len());
            if (resent < 8 && !seg_tx.sacked && seq_le(seg_end, wnd_right)) {
                out_pkts.push_back(build_data_packet_locked(seg_tx));
                ++resent;
            }
        }
        write_cv_.notify_all();
    } else if (peer_wnd_ > prev_wnd && ack_in_range && window_newer) {
        write_cv_.notify_all();
    }

    refresh_locked();

    if (fin_queued_ && tx_unacked_.empty()) {
        if (state_ == State::LastAck) {
            enter_closed_cleanly_locked(now);
        } else if (state_ == State::FinWait && peer_eof_) {
            enter_timewait_locked(now);
        }
    }
}

void UserSpaceStack::TcpConn::handle_payload_locked(
    const ParsedTcpSegment& seg, Time now, Replies& out_pkts) {
    bool has_fin = (seg.flags & kTcpFin) != 0;
    if (seg.payload_len == 0 && !has_fin) {
        return;
    }
    if (peer_eof_) {
        // Already received FIN; re-ACK in case previous ACK was lost.
        out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        return;
    }

    uint32_t seg_seq = seg.seq;
    const uint8_t* pay = seg.payload;
    size_t pay_len = seg.payload_len;

    if (seq_lt(seg_seq, rcv_nxt_)) {
        uint32_t overlap = rcv_nxt_ - seg_seq;
        if (overlap >= pay_len) {
            if (has_fin && seg_seq + static_cast<uint32_t>(pay_len) == rcv_nxt_) {
                pay_len = 0;
                seg_seq = rcv_nxt_;
            } else {
                // Pure duplicate segment: immediately ACK current `rcv_nxt_`.
                out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
                return;
            }
        } else {
            pay += overlap;
            pay_len -= overlap;
            seg_seq = rcv_nxt_;
        }
    }

    size_t avail_wnd = available_rcv_window_locked();
    if (seg_seq == rcv_nxt_) {
        size_t accept_len = std::min(pay_len, avail_wnd);
        if (accept_len < pay_len) {
            // Truncated by receive window: cannot accept trailing FIN yet.
            has_fin = false;
        }
        if (accept_len > 0) {
            deliver_locked(pay, accept_len);
            rcv_nxt_ += static_cast<uint32_t>(accept_len);
        }
        const bool had_ooo = !ooo_segs_.empty();
        if (has_fin) {
            accept_peer_fin_locked();
        } else {
            drain_ooo_locked();
        }
        const bool immediate_ack =
            !cc_enabled() || has_fin || peer_eof_ || had_ooo || !ooo_segs_.empty() ||
            accept_len < pay_len || accept_len < effective_mss_locked() ||
            (++delayed_ack_segs_ >= kDelayedAckMaxSegs);
        if (immediate_ack) {
            delayed_ack_pending_ = false;
            delayed_ack_segs_ = 0;
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        } else if (!delayed_ack_pending_) {
            delayed_ack_pending_ = true;
            delayed_ack_since_ = now;
        }
        if (adopted_fd_ >= 0) {
            shutdown_if_drained_locked();
            refresh_locked();
        } else {
            read_cv_.notify_all();
        }
    } else if (seq_gt(seg_seq, rcv_nxt_)) {
        uint32_t distance = seg_seq - rcv_nxt_;
        if (distance < avail_wnd) {
            size_t keep = std::min(pay_len, avail_wnd - distance);
            bool keep_fin = has_fin && (keep == pay_len);
            if (keep > 0 || keep_fin) {
                insert_ooo_locked(seg_seq, pay, keep, keep_fin);
            }
        }
        // Send duplicate ACK (with RFC 2018 SACK blocks when negotiated) so sender knows `rcv_nxt_`.
        out_pkts.push_back(build_dup_ack_packet_locked());
    }
}

void UserSpaceStack::TcpConn::accept_peer_fin_locked() {
    if (peer_eof_) return;
    peer_eof_ = true;
    rcv_nxt_ += 1;
    clear_ooo_locked();
    if (rcv_buf_.empty()) {
        rcv_buf_.release();
    }
    if (state_ == State::Established) {
        state_ = State::CloseWait;
    } else if (state_ == State::FinWait && tx_unacked_.empty()) {
        enter_timewait_locked(std::chrono::steady_clock::now());
    }
}

void UserSpaceStack::TcpConn::insert_ooo_locked(uint32_t seg_seq, const uint8_t* pay, size_t keep, bool keep_fin) {
    last_ooo_seq_ = seg_seq;
    has_last_ooo_ = true;

    if (keep == 0) {
        if (!keep_fin) return;
        for (auto& existing : ooo_segs_) {
            const uint32_t e_end = existing.seq + static_cast<uint32_t>(existing.payload.size());
            if (e_end == seg_seq) {
                existing.has_fin = true;
                return;
            }
            if (seq_le(existing.seq, seg_seq) && seq_gt(e_end, seg_seq)) {
                return;
            }
        }
        if (ooo_segs_.size() >= kMaxOooSegments) return;
        auto pos = std::lower_bound(
            ooo_segs_.begin(), ooo_segs_.end(), seg_seq,
            [](const OooSeg& a, uint32_t s) { return seq_lt(a.seq, s); });
        OooSeg fin_only;
        fin_only.seq = seg_seq;
        fin_only.has_fin = true;
        ooo_segs_.insert(pos, std::move(fin_only));
        return;
    }

    const uint32_t in_left = seg_seq;
    const uint32_t in_right = seg_seq + static_cast<uint32_t>(keep);

    // `ooo_segs_` is kept sorted by `seq` and strictly disjoint (even adjacent
    // blocks are coalesced). Find all existing intervals touching `[in_left, in_right]`.
    size_t first = ooo_segs_.size();
    size_t last = 0;
    size_t insert_at = ooo_segs_.size();
    for (size_t i = 0; i < ooo_segs_.size(); ++i) {
        const uint32_t e_left = ooo_segs_[i].seq;
        const uint32_t e_right = e_left + static_cast<uint32_t>(ooo_segs_[i].payload.size());
        if (insert_at == ooo_segs_.size() && seq_gt(e_left, in_left)) {
            insert_at = i;
        }
        if (seq_le(e_left, in_right) && seq_ge(e_right, in_left)) {
            if (first == ooo_segs_.size()) first = i;
            last = i + 1;
        }
    }

    if (first == ooo_segs_.size()) {
        OooSeg ooo;
        ooo.seq = in_left;
        ooo.payload.assign(pay, pay + keep);
        ooo.has_fin = keep_fin;
        ooo_bytes_ += keep;
        ooo_segs_.insert(ooo_segs_.begin() + static_cast<std::ptrdiff_t>(insert_at),
                         std::move(ooo));
    } else if (last == first + 1 && seq_ge(in_left, ooo_segs_[first].seq)) {
        // O(1) amortized fast path: append / extend tail of an existing contiguous OOO block
        // instead of allocating and copying the entire block on every out-of-order segment.
        auto& ex = ooo_segs_[first];
        const uint32_t ex_right = ex.seq + static_cast<uint32_t>(ex.payload.size());
        if (seq_gt(in_right, ex_right)) {
            const size_t skip = static_cast<size_t>(ex_right - in_left);
            const size_t add = keep - skip;
            ex.payload.insert(ex.payload.end(), pay + skip, pay + keep);
            ooo_bytes_ += add;
            if (keep_fin) ex.has_fin = true;
        } else if (in_right == ex_right && keep_fin) {
            ex.has_fin = true;
        }
    } else {
        const uint32_t merged_left =
            seq_lt(ooo_segs_[first].seq, in_left) ? ooo_segs_[first].seq : in_left;
        const auto& last_seg = ooo_segs_[last - 1];
        const uint32_t last_right =
            last_seg.seq + static_cast<uint32_t>(last_seg.payload.size());
        const uint32_t merged_right = seq_gt(last_right, in_right) ? last_right : in_right;
        const bool merged_fin = (merged_right == in_right && keep_fin) ||
                                (merged_right == last_right && last_seg.has_fin);
        const size_t merged_len = static_cast<size_t>(merged_right - merged_left);

        std::vector<uint8_t> merged_buf(merged_len);
        std::memcpy(merged_buf.data() + static_cast<size_t>(in_left - merged_left),
                    pay, keep);
        for (size_t i = first; i < last; ++i) {
            const auto& ex = ooo_segs_[i];
            if (!ex.payload.empty()) {
                std::memcpy(merged_buf.data() + static_cast<size_t>(ex.seq - merged_left),
                            ex.payload.data(), ex.payload.size());
                ooo_bytes_ = (ooo_bytes_ >= ex.payload.size())
                                 ? (ooo_bytes_ - ex.payload.size())
                                 : 0;
            }
        }

        ooo_segs_[first].seq = merged_left;
        ooo_segs_[first].payload = std::move(merged_buf);
        ooo_segs_[first].has_fin = merged_fin;
        ooo_bytes_ += merged_len;
        if (last > first + 1) {
            ooo_segs_.erase(ooo_segs_.begin() + static_cast<std::ptrdiff_t>(first + 1),
                            ooo_segs_.begin() + static_cast<std::ptrdiff_t>(last));
        }
    }

    // Enforce segment-count and total-byte caps by trimming highest-sequence
    // tail segments first so holes near `rcv_nxt_` can always still converge.
    while (!ooo_segs_.empty() &&
           (ooo_segs_.size() > kMaxOooSegments || ooo_bytes_ > kMaxOooBytes)) {
        if (ooo_segs_.size() == 1 && ooo_bytes_ > kMaxOooBytes) {
            auto& only = ooo_segs_.front();
            const size_t trim_to = kMaxOooBytes;
            only.payload.resize(trim_to);
            only.has_fin = false;
            ooo_bytes_ = trim_to;
            break;
        }
        auto& tail = ooo_segs_.back();
        ooo_bytes_ = (ooo_bytes_ >= tail.payload.size())
                         ? (ooo_bytes_ - tail.payload.size())
                         : 0;
        ooo_segs_.pop_back();
    }
}

void UserSpaceStack::TcpConn::drain_ooo_locked() {
    while (!peer_eof_ && !ooo_segs_.empty()) {
        auto& front = ooo_segs_.front();
        if (!seq_le(front.seq, rcv_nxt_)) break;

        const uint32_t overlap = rcv_nxt_ - front.seq;
        const size_t seg_size = front.payload.size();
        bool consumed_all = true;
        if (overlap < seg_size) {
            const size_t rem = seg_size - overlap;
            const size_t avail = available_rcv_window_locked();
            const size_t take = std::min(rem, avail);
            if (take > 0) {
                deliver_locked(front.payload.data() + overlap, take);
                rcv_nxt_ += static_cast<uint32_t>(take);
            }
            if (take < rem) {
                consumed_all = false;
            }
        }
        if (!consumed_all) {
            // Trim already-delivered prefix in place if `rcv_buf_` reached `kMaxRcvBuffer`.
            const size_t new_overlap = static_cast<size_t>(rcv_nxt_ - front.seq);
            front.payload.erase(
                front.payload.begin(),
                front.payload.begin() + static_cast<std::ptrdiff_t>(new_overlap));
            front.seq = rcv_nxt_;
            ooo_bytes_ = (ooo_bytes_ >= new_overlap) ? (ooo_bytes_ - new_overlap) : 0;
            break;
        }
        const bool fin = front.has_fin &&
                         (front.seq + static_cast<uint32_t>(seg_size) == rcv_nxt_);
        ooo_bytes_ = (ooo_bytes_ >= seg_size) ? (ooo_bytes_ - seg_size) : 0;
        ooo_segs_.erase(ooo_segs_.begin());
        if (fin) {
            accept_peer_fin_locked();
        }
    }
    if (ooo_segs_.empty()) {
        ooo_bytes_ = 0;
        has_last_ooo_ = false;
    }
}

void UserSpaceStack::TcpConn::emit_challenge_ack_locked(
    std::chrono::steady_clock::time_point now, std::vector<std::vector<uint8_t>>& out_pkts) {
    if (!has_challenge_window_ ||
        (now - challenge_ack_window_start_) >= std::chrono::seconds(1)) {
        has_challenge_window_ = true;
        challenge_ack_window_start_ = now;
        challenge_ack_count_ = 0;
    }
    if (challenge_ack_count_ < 2) {
        ++challenge_ack_count_;
        out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
    }
}

uint32_t UserSpaceStack::TcpConn::highest_sacked_seq_locked() const {
    uint32_t highest = snd_una_;
    for (const auto& tx : tx_unacked_) {
        const size_t plen = tx.payload_len();
        if (plen == 0 || !tx.sacked) continue;
        const uint32_t tx_end = tx.seq + static_cast<uint32_t>(plen);
        if (seq_gt(tx_end, highest)) highest = tx_end;
    }
    return highest;
}

size_t UserSpaceStack::TcpConn::sacked_segment_count_locked() const {
    size_t n = 0;
    for (const auto& tx : tx_unacked_) {
        if (tx.sacked && tx.payload_len() > 0) ++n;
    }
    return n;
}

uint32_t UserSpaceStack::TcpConn::apply_sack_blocks_locked(
    std::span<const SackBlock> blocks, bool* newly_sacked) {
    if (newly_sacked) *newly_sacked = false;
    SmallVec<SackBlock, 4> valid_blocks;
    for (const auto& blk : blocks) {
        if (seq_lt(snd_una_, blk.left) &&
            seq_lt(blk.left, blk.right) &&
            seq_le(blk.right, snd_nxt_)) {
            valid_blocks.push_back(blk);
        }
    }
    uint32_t highest = snd_una_;
    for (auto& tx : tx_unacked_) {
        const size_t plen = tx.payload_len();
        if (plen == 0) continue;
        const uint32_t tx_end = tx.seq + static_cast<uint32_t>(plen);
        for (const auto& blk : valid_blocks) {
            if (seq_ge(tx.seq, blk.left) && seq_le(tx_end, blk.right)) {
                if (!tx.sacked) {
                    tx.sacked = true;
                    sacked_bytes_ += plen;
                    if (newly_sacked) *newly_sacked = true;
                }
                break;
            }
        }
        if (tx.sacked && seq_gt(tx_end, highest)) {
            highest = tx_end;
        }
    }
    return highest;
}

void UserSpaceStack::TcpConn::retransmit_missing_locked(
    std::chrono::steady_clock::time_point now, uint32_t highest_sacked, size_t max_burst,
    bool allow_retried_head, std::vector<std::vector<uint8_t>>& out_pkts) {
    size_t sent = 0;
    for (size_t i = 0; i < tx_unacked_.size() && sent < max_burst; ++i) {
        auto& tx = tx_unacked_[i];
        if (tx.sacked) continue;
        if (tx.retries > 0 && (i > 0 || !allow_retried_head)) continue;
        const uint32_t tx_end = tx.seq + static_cast<uint32_t>(tx.seq_len());
        if (i > 0 && (!seq_gt(highest_sacked, snd_una_) ||
                      !seq_le(tx_end, highest_sacked))) {
            continue;
        }
        if (tx.retries >= kMaxTcpRetries) break;
        ++tx.retries;
        tx.sent_at = now;
        tx.rto_ms = std::min<uint32_t>(
            std::max<uint32_t>(tx.rto_ms, rto_ms_) * 2u, kMaxRtoMs);
        out_pkts.push_back(build_data_packet_locked(tx));
        ++sent;
    }
}

std::vector<uint8_t> UserSpaceStack::TcpConn::build_dup_ack_packet_locked() {
    delayed_ack_pending_ = false;
    delayed_ack_segs_ = 0;
    if (!use_sack_ || ooo_segs_.empty()) {
        return build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
    }
    // RFC 2018 §4: first SACK block reports the contiguous range containing the
    // most recently arrived out-of-order segment (`last_ooo_seq_`).
    SmallVec<SackBlock, 8> coalesced;
    for (const auto& seg : ooo_segs_) {
        if (seg.payload.empty()) continue;
        coalesced.push_back(SackBlock{
            seg.seq,
            seg.seq + static_cast<uint32_t>(seg.payload.size()),
        });
    }
    if (coalesced.empty()) {
        return build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
    }
    size_t first_idx = coalesced.size() - 1;
    if (has_last_ooo_) {
        for (size_t i = 0; i < coalesced.size(); ++i) {
            if (seq_le(coalesced[i].left, last_ooo_seq_) &&
                seq_gt(coalesced[i].right, last_ooo_seq_)) {
                first_idx = i;
                break;
            }
        }
    }
    if (first_idx != 0) {
        std::swap(coalesced[0], coalesced[first_idx]);
    }
    const size_t count = std::min<size_t>(coalesced.size(), 3);
    uint8_t opts[28]{};
    opts[0] = 1;  // NOP
    opts[1] = 1;  // NOP
    opts[2] = 5;  // SACK
    opts[3] = static_cast<uint8_t>(2 + count * 8);
    for (size_t i = 0; i < count; ++i) {
        uint8_t* p = opts + 4 + i * 8;
        const uint32_t l = coalesced[i].left;
        const uint32_t r = coalesced[i].right;
        p[0] = static_cast<uint8_t>((l >> 24) & 0xFFu);
        p[1] = static_cast<uint8_t>((l >> 16) & 0xFFu);
        p[2] = static_cast<uint8_t>((l >> 8) & 0xFFu);
        p[3] = static_cast<uint8_t>(l & 0xFFu);
        p[4] = static_cast<uint8_t>((r >> 24) & 0xFFu);
        p[5] = static_cast<uint8_t>((r >> 16) & 0xFFu);
        p[6] = static_cast<uint8_t>((r >> 8) & 0xFFu);
        p[7] = static_cast<uint8_t>(r & 0xFFu);
    }
    const uint16_t wnd = advertise_rcv_window_locked();
    const uint16_t ip_id = core_->next_ip_id.fetch_add(1, std::memory_order_relaxed);
    return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                   tuple_.src_ip, tuple_.src_port,
                                   snd_nxt_, rcv_nxt_, kTcpAck, wnd,
                                   opts, 4 + count * 8, nullptr, 0, ip_id);
}

}  // namespace kerlico::ip_stack
