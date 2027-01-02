#pragma once

#include "kerlico/ip_stack/packet.hpp"
#include "kerlico/ip_stack/stack_core.hpp"

#include <algorithm>

namespace kerlico::ip_stack {

inline constexpr size_t kMaxRcvBuffer = 16 * 1024 * 1024;
inline constexpr size_t kMaxSndBuffer = 16 * 1024 * 1024;
inline constexpr uint8_t kDefaultRcvWsShift = 8;  // 65535 << 8 (~16 MiB) RFC 7323 window scale
inline constexpr size_t kReactorReadQuantum = 256 * 1024;
inline constexpr size_t kMaxOooSegments = 512;
inline constexpr size_t kMaxOooBytes = 8 * 1024 * 1024;
inline constexpr size_t kMaxTxSegments = 16384;
inline constexpr size_t kMaxWriteBatchSegments = 256;
inline constexpr int kMaxTcpRetries = 8;
inline constexpr int kMaxSynReceivedRetries = 3;
inline constexpr int kSynReceivedTimeoutSec = 10;
inline constexpr int kTcpIdleSeconds = 300;
inline constexpr int kMaxZeroWindowSeconds = 120;

// RFC 6298 initial RTO = 1000ms, clamped to [60ms, 60000ms].
inline constexpr uint32_t kInitialRtoMs = 1000;
inline constexpr uint32_t kMinRtoMs = 60;
inline constexpr uint32_t kMaxRtoMs = 60000;

// RFC 9293 §3.8.6.1 zero-window persist probe backoff: 500ms -> 5000ms cap.
inline constexpr uint32_t kInitialPersistMs = 500;
inline constexpr uint32_t kMaxPersistMs = 5000;

// Delayed ACK coalescing thresholds when congestion control is active (WAN PEP):
// coalesce up to 4 full in-order segments or flush within 2 ms on tick.
inline constexpr uint32_t kDelayedAckMaxSegs = 4;
inline constexpr int64_t kDelayedAckMaxMs = 2;

inline uint16_t clamp_peer_mss(uint16_t peer_mss, uint16_t max_mss) {
    const uint16_t safe_max = std::max<uint16_t>(128u, max_mss);
    const uint16_t min_mss = std::min<uint16_t>(536u, safe_max);
    return std::clamp<uint16_t>(peer_mss, min_mss, safe_max);
}

class UserSpaceStack::TcpConn : public IpStackRelayReactor::Flow {
public:
    enum class State {
        SynReceived,
        SynSent,
        Established,
        CloseWait,
        FinWait,
        LastAck,
        TimeWait,
        Closed,
    };

    struct TxSeg {
        uint32_t seq{0};
        uint8_t flags{0};
        std::vector<uint8_t> payload;
        size_t offset{0};
        std::chrono::steady_clock::time_point sent_at{};
        uint64_t delivered_at_send{0};
        std::chrono::steady_clock::time_point delivered_time_at_send{};
        uint32_t rto_ms{kInitialRtoMs};
        int retries{0};
        bool sacked{false};
        bool coalesced{false};

        const uint8_t* payload_data() const { return payload.data() + offset; }
        size_t payload_len() const { return payload.size() - offset; }
        size_t seq_len() const {
            return payload_len() + ((flags & kTcpFin) ? 1u : 0u);
        }
    };

    struct OooSeg {
        uint32_t seq{0};
        std::vector<uint8_t> payload;
        bool has_fin{false};
    };

    // Passive open returns a SYN|ACK. The connection stays in SynReceived
    // until the peer acknowledges it. Only then may Outbound receive the flow.
    static std::shared_ptr<TcpConn> create_server(std::shared_ptr<StackCore> core,
                                                  const FlowTuple& tuple,
                                                  const ParsedTcpSegment& syn,
                                                  std::vector<uint8_t>& out_syn_ack_pkt);

    static std::shared_ptr<TcpConn> create_client(std::shared_ptr<StackCore> core,
                                                  const FlowTuple& tuple,
                                                  std::vector<uint8_t>& out_syn_pkt);

    bool is_closed_state();
    bool is_timewait_state(std::chrono::steady_clock::time_point* out_closed_at = nullptr);
    bool is_closed_or_timewait();
    bool wait_client_connected(int timeout_ms);
    void report_connect(bool ok);

    using Reactor = IpStackRelayReactor;
    bool adopt(const std::shared_ptr<TcpConn>& self, int fd, const TrafficCounters& stats,
               int idle, const uint8_t* initial, size_t size);
    void deliver_locked(const uint8_t* p, size_t n);
    void shutdown_if_drained_locked();
    void drain_locked();
    size_t effective_mss_locked() const;
    bool can_coalesce_tail_locked() const;
    size_t tx_segment_capacity_bytes_locked() const;
    size_t available_locked() const;
    void refresh_locked();

    // Only the immutable retransmission copy and the borrowed source need to
    // coexist. Finish one owned packet at a time after releasing the flow lock.
    struct PendingSegment {
        const uint8_t* data;
        uint32_t seq, ack;
        uint16_t length, window;
    };
    using Pending = SmallVec<PendingSegment, 256>;
    void emit(const Pending& packets);

    int ready(int events, int64_t, AlignedRawBuf& scratch) override;
    void finish_downlink_from_reactor() { finish_downlink(); }
    void abort_from_reactor() { abort(true, /*unregister_from_table=*/true); }
    void retire(bool error) override;

    void on_segment(const ParsedTcpSegment& seg,
                    std::vector<std::vector<uint8_t>>& out_pkts,
                    bool& became_established,
                    std::function<void()>* out_event_cb = nullptr,
                    std::function<void(bool)>* out_connect_cb = nullptr,
                    bool* out_connect_ok = nullptr);
    size_t read(uint8_t* buffer, size_t capacity);
    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms);
    size_t try_read_nonblock(uint8_t* buffer, size_t capacity, bool& eof_out, bool& err_out);
    size_t try_write_nonblock(const uint8_t* data, size_t length, bool& err_out);
    void set_event_callback(std::function<void()> cb);
    void set_connect_callback(std::function<void(bool)> cb);
    void set_idle_timeout_sec(uint32_t sec);
    size_t stage_locked(const uint8_t* data, size_t length, Pending& batch,
                        size_t max_packets = 0);
    size_t write(const uint8_t* data, size_t length);
    void finish_downlink();
    void abort(bool send_rst, bool unregister_from_table = true);

    // Returns true if this connection should be removed from the stack table.
    bool on_tick(std::chrono::steady_clock::time_point now,
                 std::vector<std::vector<uint8_t>>& out_pkts,
                 std::function<void()>* out_event_cb = nullptr,
                 std::function<void(bool)>* out_connect_cb = nullptr,
                 bool* out_connect_ok = nullptr);

private:
    TcpConn(std::shared_ptr<StackCore> core, FlowTuple tuple);

    // The reader holds mutex_ across validation, ACK processing and delivery.
    // Replies are collected for emission after the connection lock is released.
    using Replies = std::vector<std::vector<uint8_t>>;
    using Time = std::chrono::steady_clock::time_point;
    void handle_syn_sent_locked(const ParsedTcpSegment& seg, Time now, Replies& out_pkts);
    bool acceptable_sequence_locked(const ParsedTcpSegment& seg) const;
    void handle_ack_locked(const ParsedTcpSegment& seg, Time now,
                           bool just_established, Replies& out_pkts);
    void handle_payload_locked(const ParsedTcpSegment& seg, Time now, Replies& out_pkts);

    void update_rtt_locked(double rtt_ms);
    bool cc_enabled() const noexcept {
        return core_->congestion_control.load(std::memory_order_relaxed);
    }
    void cc_ensure_init_locked(Time now);
    void cc_refill_pacing_locked(Time now);
    void cc_on_ack_locked(Time now, size_t acked_bytes,
                          bool has_sample, uint64_t sample_delivered,
                          Time sample_time, double rtt_sample_ms);
    void cc_on_rto_locked(Time now);
    size_t unread_bytes_locked() const;
    size_t available_rcv_window_locked() const;
    uint16_t scaled_rcv_window_locked() const;
    uint16_t advertise_rcv_window_locked();
    bool should_send_window_update_locked(size_t prev_wnd, size_t new_wnd) const;
    size_t send_budget_locked() const;
    size_t send_remaining_locked() const;
    void clear_ooo_locked();
    void enter_timewait_locked(std::chrono::steady_clock::time_point now);
    void enter_closed_cleanly_locked(std::chrono::steady_clock::time_point now);
    void accept_peer_fin_locked();
    void insert_ooo_locked(uint32_t seg_seq, const uint8_t* pay, size_t keep, bool keep_fin);
    void drain_ooo_locked();
    void mark_aborted_locked();
    void emit_challenge_ack_locked(std::chrono::steady_clock::time_point now,
                                   std::vector<std::vector<uint8_t>>& out_pkts);
    uint32_t highest_sacked_seq_locked() const;
    size_t sacked_segment_count_locked() const;
    uint32_t apply_sack_blocks_locked(std::span<const SackBlock> blocks,
                                      bool* newly_sacked = nullptr);
    void retransmit_missing_locked(std::chrono::steady_clock::time_point now,
                                   uint32_t highest_sacked,
                                   size_t max_burst,
                                   bool allow_retried_head,
                                   std::vector<std::vector<uint8_t>>& out_pkts);
    std::vector<uint8_t> build_syn_packet_locked(bool is_ack);
    std::vector<uint8_t> build_dup_ack_packet_locked();
    std::vector<uint8_t> build_ctrl_packet_locked(uint32_t seq, uint32_t ack, uint8_t flags);
    std::vector<uint8_t> build_data_packet_locked(const TxSeg& seg);
    std::vector<uint8_t> build_probe_packet_locked(uint32_t seq, const uint8_t* one_byte);

    std::shared_ptr<StackCore> core_;
    FlowTuple tuple_;

    std::mutex mutex_;
    std::condition_variable connect_cv_;
    std::condition_variable read_cv_;
    std::condition_variable write_cv_;
    std::function<void()> event_cb_;
    std::function<void(bool)> connect_cb_;

    State state_{State::Closed};
    bool dispatched_{false};
    uint16_t local_mss_{1380};
    uint16_t peer_mss_{1380};
    bool use_ws_{false};
    bool use_sack_{false};
    uint8_t rcv_ws_{0};
    uint8_t snd_ws_{0};
    uint32_t dup_ack_count_{0};
    bool in_fast_recovery_{false};
    uint32_t recover_seq_{0};

    uint32_t iss_{0};
    uint32_t irs_{0};
    uint32_t snd_una_{0};
    uint32_t snd_nxt_{0};
    uint32_t rcv_nxt_{0};
    uint32_t peer_wnd_{65535};
    size_t last_advertised_wnd_{kMaxRcvBuffer};
    uint32_t snd_wl1_{0};
    uint32_t snd_wl2_{0};
    bool has_snd_wl_{false};

    bool has_rtt_{false};
    double srtt_ms_{0.0};
    double rttvar_ms_{0.0};
    uint32_t rto_ms_{kInitialRtoMs};

    std::chrono::steady_clock::time_point syn_created_at_{};
    std::chrono::steady_clock::time_point syn_sent_at_{};
    uint32_t syn_rto_ms_{kInitialRtoMs};
    int syn_retries_{0};

    ContiguousByteRing rcv_buf_;
    int adopted_fd_{-1};
    bool write_eof_{false}, io_error_{false};
    bool watch_write_{false}, watch_read_{false}, refresh_pending_{false};

    // A blocked reader lends its buffer until it regains mutex_ and clears
    // parked_. A concurrent segment may fill that buffer under the same lock.
    uint8_t* parked_{nullptr};
    size_t parked_cap_{0}, parked_n_{0};

    std::vector<OooSeg> ooo_segs_;
    size_t ooo_bytes_{0};
    uint32_t last_ooo_seq_{0};
    bool has_last_ooo_{false};
    std::deque<TxSeg> tx_unacked_;
    size_t in_flight_bytes_{0};
    size_t sacked_bytes_{0};

    // FIN closes one direction only. Drain received bytes before forwarding
    // peer EOF, and retain the local FIN for retransmission until acknowledged.
    bool peer_eof_{false};
    bool fin_queued_{false};
    bool aborted_{false};
    std::chrono::seconds idle_timeout_{kTcpIdleSeconds};
    std::chrono::steady_clock::time_point last_active_{};
    std::chrono::steady_clock::time_point persist_sent_at_{};
    uint32_t persist_rto_ms_{kInitialPersistMs};
    bool zero_wnd_active_{false};
    std::chrono::steady_clock::time_point zero_wnd_since_{};
    bool has_challenge_window_{false};
    std::chrono::steady_clock::time_point challenge_ack_window_start_{};
    uint32_t challenge_ack_count_{0};
    std::chrono::steady_clock::time_point closed_at_{};

    // BBR-style delivery-rate congestion control and token-bucket pacing (active when
    // `core_->congestion_control` is enabled, e.g. for WAN-facing TransitTcpPep).
    bool cc_inited_{false};
    bool cc_startup_{true};
    bool cc_pacing_throttled_{false};
    size_t cc_cwnd_{65536};
    uint64_t cc_delivered_{0};
    uint64_t cc_next_round_delivered_{0};
    uint64_t cc_round_{0};
    std::array<double, 10> cc_btlbw_ring_{};
    double cc_btlbw_bps_{0.0};
    double cc_full_bw_{0.0};
    uint32_t cc_full_bw_cnt_{0};
    double cc_min_rtt_ms_{0.0};
    Time cc_min_rtt_stamp_{};
    Time cc_delivered_time_{};
    Time cc_cycle_stamp_{};
    size_t cc_cycle_idx_{0};
    double cc_pacing_rate_bps_{0.0};
    double cc_pacing_tokens_{0.0};
    Time cc_last_refill_{};
    uint32_t delayed_ack_segs_{0};
    bool delayed_ack_pending_{false};
    Time delayed_ack_since_{};
};

}  // namespace kerlico::ip_stack
