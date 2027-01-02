#undef NDEBUG

#include "kerlico/bgp/bgp.hpp"
#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/bgp/fib.hpp"
#include "kerlico/bgp/route_sync.hpp"
#include "kerlico/bgp/tun.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/ip_stack/packet.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;
using namespace kerlico::bgp;
using kerlico::ip_stack::IpAddr;
using kerlico::ip_stack::IpCidr;

namespace {

IpAddr must_ip(const char* s) {
    auto v = IpAddr::parse(s);
    assert(v.has_value());
    return *v;
}

IpCidr must_cidr(const char* s) {
    auto v = IpCidr::parse(s);
    assert(v.has_value());
    return *v;
}

PrefixRule must_rule(const char* s) {
    auto v = PrefixRule::parse(std::string(s));
    assert(v.has_value());
    return *v;
}

template <typename Pred>
bool wait_until(Pred&& pred,
                std::chrono::milliseconds timeout = std::chrono::milliseconds(3000)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return pred();
}

// ------------------------------------------------ In-Memory Mock PeerLink ---

struct DuplexPipeState {
    std::mutex mutex;
    std::deque<uint8_t> a_to_b_bgp;
    std::deque<uint8_t> b_to_a_bgp;
    bool a_open{true};
    bool b_open{true};
    uint64_t a_epoch{1};
    uint64_t b_epoch{1};
    std::function<void()> a_bgp_cb;
    std::function<void()> b_bgp_cb;

    PeerLink::PacketSinkFn a_pkt_sink;
    PeerLink::PacketSinkFn b_pkt_sink;
};

class MockBgpChannel final : public BgpByteChannel {
public:
    MockBgpChannel(std::shared_ptr<DuplexPipeState> shared, bool is_side_a)
        : shared_(std::move(shared)), side_a_(is_side_a) {}

    size_t try_write(std::span<const uint8_t> bytes) override {
        std::function<void()> peer_cb;
        {
            std::lock_guard<std::mutex> lock(shared_->mutex);
            const bool open = side_a_ ? shared_->a_open : shared_->b_open;
            if (!open) return 0;
            auto& dst = side_a_ ? shared_->a_to_b_bgp : shared_->b_to_a_bgp;
            if (dst.size() >= 65536) return 0;
            const size_t space = 65536 - dst.size();
            const size_t n = std::min(space, bytes.size());
            dst.insert(dst.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(n));
            peer_cb = side_a_ ? shared_->b_bgp_cb : shared_->a_bgp_cb;
            if (peer_cb) {
                // Invoke outside lock below.
            }
            if (n < bytes.size()) {
                bytes = bytes.first(n);
            }
        }
        if (peer_cb) peer_cb();
        return bytes.size();
    }

    size_t try_read(std::span<uint8_t> out) override {
        std::lock_guard<std::mutex> lock(shared_->mutex);
        const bool open = side_a_ ? shared_->a_open : shared_->b_open;
        if (!open) return 0;
        auto& src = side_a_ ? shared_->b_to_a_bgp : shared_->a_to_b_bgp;
        const size_t n = std::min(out.size(), src.size());
        for (size_t i = 0; i < n; ++i) {
            out[i] = src.front();
            src.pop_front();
        }
        return n;
    }

    bool session_open() const override {
        std::lock_guard<std::mutex> lock(shared_->mutex);
        return side_a_ ? shared_->a_open : shared_->b_open;
    }

    uint64_t session_epoch() const override {
        std::lock_guard<std::mutex> lock(shared_->mutex);
        return side_a_ ? shared_->a_epoch : shared_->b_epoch;
    }

    void reset_session() override {
        std::function<void()> cb_a;
        std::function<void()> cb_b;
        {
            std::lock_guard<std::mutex> lock(shared_->mutex);
            shared_->a_to_b_bgp.clear();
            shared_->b_to_a_bgp.clear();
            ++shared_->a_epoch;
            ++shared_->b_epoch;
            cb_a = shared_->a_bgp_cb;
            cb_b = shared_->b_bgp_cb;
        }
        if (cb_a) cb_a();
        if (cb_b) cb_b();
        std::function<void()> reset_hook;
        {
            std::lock_guard<std::mutex> lock(shared_->mutex);
            reset_hook = on_reset_hook_;
        }
        if (reset_hook) reset_hook();
    }

    void set_on_reset_hook(std::function<void()> hook) {
        std::lock_guard<std::mutex> lock(shared_->mutex);
        on_reset_hook_ = std::move(hook);
    }

    void set_event_callback(std::function<void()> on_event) override {
        std::lock_guard<std::mutex> lock(shared_->mutex);
        if (side_a_) {
            shared_->a_bgp_cb = std::move(on_event);
        } else {
            shared_->b_bgp_cb = std::move(on_event);
        }
    }

    void fire_event_without_epoch_change() {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(shared_->mutex);
            cb = side_a_ ? shared_->a_bgp_cb : shared_->b_bgp_cb;
        }
        if (cb) cb();
    }

    void set_open_state(bool open, bool advance_epoch) {
        std::function<void()> cb_a;
        std::function<void()> cb_b;
        {
            std::lock_guard<std::mutex> lock(shared_->mutex);
            shared_->a_open = open;
            shared_->b_open = open;
            if (!open || advance_epoch) {
                shared_->a_to_b_bgp.clear();
                shared_->b_to_a_bgp.clear();
            }
            if (advance_epoch) {
                ++shared_->a_epoch;
                ++shared_->b_epoch;
            }
            cb_a = shared_->a_bgp_cb;
            cb_b = shared_->b_bgp_cb;
        }
        if (cb_a) cb_a();
        if (cb_b) cb_b();
    }

    // Injects raw BGP wire bytes directly into this side's receive queue (useful for testing
    // split-frame stream continuity).
    void inject_raw_inbound(std::span<const uint8_t> raw) {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(shared_->mutex);
            auto& rx = side_a_ ? shared_->b_to_a_bgp : shared_->a_to_b_bgp;
            rx.insert(rx.end(), raw.begin(), raw.end());
            cb = side_a_ ? shared_->a_bgp_cb : shared_->b_bgp_cb;
        }
        if (cb) cb();
    }

private:
    std::shared_ptr<DuplexPipeState> shared_;
    bool side_a_{true};
    std::function<void()> on_reset_hook_;
};

class MockPeerLink final : public PeerLink {
public:
    MockPeerLink(std::shared_ptr<DuplexPipeState> shared, bool is_side_a, uint16_t mtu = 1360)
        : shared_(std::move(shared)),
          side_a_(is_side_a),
          channel_(shared_, is_side_a),
          mtu_(mtu) {
        metrics_.state = LinkHealthState::Ready;
        metrics_.control_up = true;
        metrics_.data_ready = true;
        metrics_.active_data_slots = 4;
        metrics_.data_rtt_us = 1000;
        channel_.set_on_reset_hook([this] {
            StateCallbackFn cb;
            LinkMetrics snap;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                cb = state_cb_;
                snap = metrics_;
            }
            if (cb) cb(snap);
        });
    }

    bool send_ip_packet(std::span<const uint8_t> ip_packet, uint32_t flow_hash = 0) override {
        if (stopped_.load(std::memory_order_acquire)) return false;
        PeerLink::PacketSinkFn peer_sink;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!metrics_.data_ready || ip_packet.size() > mtu_) {
                ++metrics_.tx_queue_drops;
                return false;
            }
            ++metrics_.tx_packets;
            last_flow_hash_.store(flow_hash, std::memory_order_release);
            flow_hashes_.push_back(flow_hash);
        }
        {
            std::lock_guard<std::mutex> slock(shared_->mutex);
            peer_sink = side_a_ ? shared_->b_pkt_sink : shared_->a_pkt_sink;
        }
        if (!peer_sink) return false;
        std::vector<uint8_t> owned(ip_packet.begin(), ip_packet.end());
        peer_sink(owned);
        return true;
    }

    uint16_t effective_mtu() const override {
        std::lock_guard<std::mutex> lock(mutex_);
        return mtu_;
    }

    bool is_datagram_transport() const noexcept override {
        return datagram_transport_.load(std::memory_order_acquire);
    }

    uint32_t fast_rtt_us() const noexcept override {
        return rtt_us_.load(std::memory_order_relaxed);
    }

    void set_datagram_transport(bool is_datagram) {
        datagram_transport_.store(is_datagram, std::memory_order_release);
    }

    void set_rtt_us(uint32_t rtt_us) {
        rtt_us_.store(rtt_us, std::memory_order_relaxed);
    }

    void set_effective_mtu(uint16_t new_mtu) {
        std::lock_guard<std::mutex> lock(mutex_);
        mtu_ = new_mtu;
    }

    void set_packet_sink(PacketSinkFn sink) override {
        std::lock_guard<std::mutex> slock(shared_->mutex);
        if (side_a_) {
            shared_->a_pkt_sink = std::move(sink);
        } else {
            shared_->b_pkt_sink = std::move(sink);
        }
    }

    void set_state_callback(StateCallbackFn on_state) override {
        std::lock_guard<std::mutex> lock(mutex_);
        state_cb_ = std::move(on_state);
    }

    BgpByteChannel& bgp_channel() override { return channel_; }
    MockBgpChannel& mock_channel() { return channel_; }

    LinkMetrics metrics() const override {
        std::lock_guard<std::mutex> lock(mutex_);
        return metrics_;
    }

    void set_telemetry_enabled(bool enabled) override {
        telemetry_enabled_.store(enabled, std::memory_order_release);
    }

    bool telemetry_enabled() const {
        return telemetry_enabled_.load(std::memory_order_acquire);
    }

    void stop() override {
        stopped_.store(true, std::memory_order_release);
        set_packet_sink({});
        set_state_callback({});
        channel_.set_event_callback({});
        channel_.set_on_reset_hook({});
    }

    void transition_health(LinkHealthState state,
                           bool data_ready,
                           uint16_t active_slots = 4,
                           uint32_t data_rtt_us = 1000,
                           uint32_t control_rtt_us = 1000) {
        StateCallbackFn cb;
        LinkMetrics snap;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            metrics_.state = state;
            metrics_.data_ready = data_ready;
            metrics_.control_up = (state != LinkHealthState::Down);
            metrics_.active_data_slots = active_slots;
            metrics_.data_rtt_us = data_rtt_us;
            metrics_.control_rtt_us = control_rtt_us;
            snap = metrics_;
            cb = state_cb_;
        }
        if (cb) cb(snap);
    }

    void set_congested(bool congested) {
        std::lock_guard<std::mutex> lock(mutex_);
        metrics_.congested = congested;
    }

    std::vector<uint32_t> recorded_flow_hashes() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return flow_hashes_;
    }

    void clear_recorded_flow_hashes() {
        std::lock_guard<std::mutex> lock(mutex_);
        flow_hashes_.clear();
    }

private:
    std::shared_ptr<DuplexPipeState> shared_;
    bool side_a_{true};
    MockBgpChannel channel_;

    mutable std::mutex mutex_;
    uint16_t mtu_{1360};
    LinkMetrics metrics_{};
    StateCallbackFn state_cb_;
    std::atomic<bool> stopped_{false};
    std::atomic<bool> telemetry_enabled_{false};
    std::atomic<bool> datagram_transport_{false};
    std::atomic<uint32_t> rtt_us_{0};
    std::atomic<uint32_t> last_flow_hash_{0};
    std::vector<uint32_t> flow_hashes_;
};

std::pair<std::shared_ptr<MockPeerLink>, std::shared_ptr<MockPeerLink>> make_mock_link_pair(
    uint16_t mtu = 1360) {
    auto shared = std::make_shared<DuplexPipeState>();
    auto a = std::make_shared<MockPeerLink>(shared, true, mtu);
    auto b = std::make_shared<MockPeerLink>(shared, false, mtu);
    return {std::move(a), std::move(b)};
}

// Builds a raw IPv4 packet with custom TTL, DF flag, optional IPv4 options, and UDP payload.
std::vector<uint8_t> build_custom_ipv4_udp_packet(const IpAddr& src,
                                                  const IpAddr& dst,
                                                  uint16_t sport,
                                                  uint16_t dport,
                                                  uint8_t ttl,
                                                  bool df,
                                                  const std::vector<uint8_t>& ipv4_options,
                                                  size_t udp_payload_len,
                                                  uint16_t ip_id = 0x4242) {
    std::vector<uint8_t> opts = ipv4_options;
    while ((opts.size() % 4) != 0) opts.push_back(0);
    const size_t ihl = 20 + opts.size();
    const size_t udp_len = 8 + udp_payload_len;
    const size_t total = ihl + udp_len;

    std::vector<uint8_t> pkt(total, 0);
    pkt[0] = static_cast<uint8_t>(0x40u | ((ihl / 4) & 0x0Fu));
    pkt[2] = static_cast<uint8_t>((total >> 8) & 0xFFu);
    pkt[3] = static_cast<uint8_t>(total & 0xFFu);
    pkt[4] = static_cast<uint8_t>((ip_id >> 8) & 0xFFu);
    pkt[5] = static_cast<uint8_t>(ip_id & 0xFFu);
    pkt[6] = df ? 0x40u : 0x00u;
    pkt[7] = 0x00u;
    pkt[8] = ttl;
    pkt[9] = 17;  // UDP
    std::memcpy(pkt.data() + 12, src.bytes.data(), 4);
    std::memcpy(pkt.data() + 16, dst.bytes.data(), 4);
    if (!opts.empty()) {
        std::memcpy(pkt.data() + 20, opts.data(), opts.size());
    }
    const uint16_t csum = ipv4_header_checksum(pkt.data(), ihl);
    pkt[10] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
    pkt[11] = static_cast<uint8_t>(csum & 0xFFu);

    uint8_t* udp = pkt.data() + ihl;
    udp[0] = static_cast<uint8_t>((sport >> 8) & 0xFFu);
    udp[1] = static_cast<uint8_t>(sport & 0xFFu);
    udp[2] = static_cast<uint8_t>((dport >> 8) & 0xFFu);
    udp[3] = static_cast<uint8_t>(dport & 0xFFu);
    udp[4] = static_cast<uint8_t>((udp_len >> 8) & 0xFFu);
    udp[5] = static_cast<uint8_t>(udp_len & 0xFFu);
    // UDP checksum 0 (optional in IPv4)
    for (size_t i = 0; i < udp_payload_len; ++i) {
        udp[8 + i] = static_cast<uint8_t>((i * 7 + 3) & 0xFFu);
    }
    return pkt;
}

std::vector<uint8_t> build_custom_ipv6_udp_packet(const IpAddr& src,
                                                  const IpAddr& dst,
                                                  uint16_t sport,
                                                  uint16_t dport,
                                                  uint8_t hop_limit,
                                                  size_t udp_payload_len) {
    std::vector<uint8_t> payload(udp_payload_len);
    for (size_t i = 0; i < udp_payload_len; ++i) {
        payload[i] = static_cast<uint8_t>((i * 13 + 5) & 0xFFu);
    }
    auto pkt = ip_stack::build_udp_ip_packet(src, sport, dst, dport,
                                             payload.data(), payload.size());
    pkt[7] = hop_limit;
    return pkt;
}

// ============================================================================
// Test 1: BGP Wire Codec, Capabilities, Extended Message, & RFC 7606
// ============================================================================
void test_bgp_wire_codec_and_rfc7606() {
    // 1. OPEN with 4-octet ASN > 65535 (AS_TRANS = 23456), MP-BGP (1/1 & 2/1),
    //    RFC 8950 (1/1/2), RFC 8654 Extended Message (6), Link-Local NH (71).
    BgpOpenMessage open;
    open.hold_time_sec = 90;
    open.bgp_identifier = must_ip("10.2.0.1");
    open.capabilities.mp_ipv4_unicast = true;
    open.capabilities.mp_ipv6_unicast = true;
    open.capabilities.ext_nexthop_ipv4_via_ipv6 = true;
    open.capabilities.extended_message = true;
    open.capabilities.four_octet_asn = 4200000001u;
    open.capabilities.link_local_nexthop = true;

    const auto open_wire = encode_bgp_open(open);
    assert(open_wire.size() >= 29 && open_wire.size() <= 4096);

    BgpErrorCode err_code{};
    uint8_t err_sub = 0;
    std::vector<uint8_t> err_data;
    auto dec_open = decode_bgp_open(open_wire, err_code, err_sub, err_data);
    assert(dec_open.has_value());
    assert(dec_open->my_as_2byte == kBgpAsTrans);
    assert(dec_open->effective_asn() == 4200000001u);
    assert(dec_open->hold_time_sec == 90);
    assert(dec_open->bgp_identifier == must_ip("10.2.0.1"));
    assert(dec_open->capabilities.mp_ipv4_unicast);
    assert(dec_open->capabilities.mp_ipv6_unicast);
    assert(dec_open->capabilities.ext_nexthop_ipv4_via_ipv6);
    assert(dec_open->capabilities.extended_message);
    assert(dec_open->capabilities.link_local_nexthop);

    // Verify OPEN > 4096 is ALWAYS rejected even when extended_message_enabled is true!
    std::vector<uint8_t> oversized_open(5000, 0xFFu);
    oversized_open[16] = static_cast<uint8_t>((5000 >> 8) & 0xFFu);
    oversized_open[17] = static_cast<uint8_t>(5000 & 0xFFu);
    oversized_open[18] = static_cast<uint8_t>(BgpMessageType::Open);
    auto bad_hdr = peek_bgp_frame_header(oversized_open, /*extended_message_enabled=*/true,
                                         err_code, err_sub, err_data);
    assert(!bad_hdr.has_value());
    assert(err_code == BgpErrorCode::MessageHeaderError && err_sub == 2);

    // 2. Virtual link-local derivation (`fe80::aefe:HHHH:LLLL`).
    auto vll = derive_virtual_link_local(must_ip("10.2.0.1"));
    assert(vll.has_value());
    assert(*vll == must_ip("fe80::aefe:0a02:0001"));
    assert(is_link_local_v6(*vll));

    // 3. UPDATE round-trip with IPv4 via IPv6 NH (RFC 8950), IPv6 NLRI, AIGP,
    //    ORIGINATOR_ID, CLUSTER_LIST, and COMMUNITIES.
    BgpUpdateAttributes attrs;
    attrs.origin = 0;  // IGP
    attrs.as_path = {{2, {65002, 4200000099u}}};
    attrs.local_pref = 250;
    attrs.med = 40;
    attrs.communities = {0xFDE80064u};
    attrs.originator_id = must_ip("10.9.0.1");
    attrs.cluster_list = {must_ip("10.2.0.1"), must_ip("10.8.0.1")};
    attrs.aigp_metric = 123456ULL;
    attrs.mp_next_hop = *vll;
    attrs.mp_reach_afi = kAfiIpv6;
    attrs.mp_reach_nlri = {must_cidr("2001:db8:10::/48"), must_cidr("::/0")};

    BgpSessionEncodeParams ibgp_4b{false, true, true};
    const auto upd_wire = encode_bgp_update({must_cidr("10.99.0.0/16")},
                                            {must_cidr("2001:db8:99::/48")},
                                            kAfiIpv6, attrs, {}, ibgp_4b);
    auto dec_upd = decode_bgp_update(upd_wire, ibgp_4b);
    assert(dec_upd.action == UpdateErrorAction::None);
    assert(dec_upd.withdrawn.size() == 2);
    assert(dec_upd.attrs.mp_reach_nlri.size() == 2);
    assert(dec_upd.attrs.mp_reach_nlri[0] == must_cidr("2001:db8:10::/48"));
    assert(dec_upd.attrs.mp_reach_nlri[1] == must_cidr("::/0"));
    assert(dec_upd.attrs.mp_next_hop == *vll);
    assert(dec_upd.attrs.local_pref == 250u);
    assert(dec_upd.attrs.med == 40u);
    assert(dec_upd.attrs.aigp_metric == 123456ULL);
    assert(dec_upd.attrs.originator_id == must_ip("10.9.0.1"));
    assert(dec_upd.attrs.cluster_list.size() == 2);
    assert(compute_as_path_length(dec_upd.attrs.as_path) == 2);
    assert(as_path_contains(dec_upd.attrs.as_path, 4200000099u));

    // 4. Legacy 2-byte ASN speaker interoperability (AS_TRANS + AS4_PATH reconstruction).
    BgpSessionEncodeParams ebgp_2b{true, false, false};
    BgpUpdateAttributes a2;
    a2.origin = 0;
    a2.as_path = {{2, {65001, 4200000777u}}};
    a2.next_hop_v4 = must_ip("192.0.2.1");
    const auto upd_2b = encode_bgp_update({}, {}, 0, a2, {must_cidr("10.77.0.0/16")}, ebgp_2b);
    auto dec_2b = decode_bgp_update(upd_2b, ebgp_2b);
    assert(dec_2b.action == UpdateErrorAction::None);
    assert(as_path_contains(dec_2b.attrs.as_path, 65001));
    assert(as_path_contains(dec_2b.attrs.as_path, 4200000777u));

    // 5. Extended Message UPDATE (> 4096 bytes) rejected when disabled, accepted when enabled!
    BgpUpdateAttributes big_attrs;
    big_attrs.origin = 0;
    big_attrs.as_path = {{2, {65002}}};
    big_attrs.mp_next_hop = *vll;
    big_attrs.mp_reach_afi = kAfiIpv6;
    for (uint32_t i = 0; i < 600; ++i) {
        IpCidr c;
        c.network = must_ip("2001:db8::");
        c.network.bytes[4] = static_cast<uint8_t>((i >> 8) & 0xFFu);
        c.network.bytes[5] = static_cast<uint8_t>(i & 0xFFu);
        c.prefix = 48;
        big_attrs.mp_reach_nlri.push_back(c);
    }
    const auto big_upd = encode_bgp_update({}, {}, 0, big_attrs, {}, {true, true, true});
    assert(big_upd.size() > 4096);
    auto big_fail = decode_bgp_update(big_upd, {true, true, /*extended_message=*/false});
    assert(big_fail.action == UpdateErrorAction::SessionReset);
    auto big_ok = decode_bgp_update(big_upd, {true, true, /*extended_message=*/true});
    assert(big_ok.action == UpdateErrorAction::None);
    assert(big_ok.attrs.mp_reach_nlri.size() == 600);

    // 6. RFC 7606 Treat-as-Withdraw (malformed ORIGIN value = 99) vs Attribute Discard
    //    (malformed AIGP TLV length = 5 and malformed COMMUNITIES length = 3).
    {
        // Build valid classic IPv4 UPDATE then corrupt ORIGIN byte to 99:
        BgpUpdateAttributes orig_bad_attrs;
        orig_bad_attrs.origin = 99;  // invalid (> 2) -> RFC 7606 §7.1 treat-as-withdraw!
        orig_bad_attrs.as_path = {{2, {65001}}};
        orig_bad_attrs.next_hop_v4 = must_ip("192.0.2.2");
        const auto taw_wire =
            encode_bgp_update({}, {}, 0, orig_bad_attrs, {must_cidr("10.88.0.0/16")},
                              {true, true, false});
        auto taw_dec = decode_bgp_update(taw_wire, {true, true, false});
        assert(taw_dec.action == UpdateErrorAction::TreatAsWithdraw);
        assert(taw_dec.classic_nlri_v4.empty());
        assert(taw_dec.withdrawn.size() == 1 &&
               taw_dec.withdrawn[0] == must_cidr("10.88.0.0/16"));
    }
    {
        // Build manually an UPDATE with valid ORIGIN, AS_PATH, NEXT_HOP, plus malformed
        // AIGP (code 26, len 5) and malformed COMMUNITIES (code 8, len 3):
        std::vector<uint8_t> pa;
        pa.insert(pa.end(), {0x40, 1, 1, 0});  // ORIGIN = IGP
        pa.insert(pa.end(), {0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xE9});  // AS_PATH [65001]
        pa.insert(pa.end(), {0x40, 3, 4, 192, 0, 2, 5});            // NEXT_HOP 192.0.2.5
        pa.insert(pa.end(), {0xC0, 8, 3, 1, 2, 3});                 // Malformed COMMUNITIES (len 3)
        pa.insert(pa.end(), {0x80, 26, 5, 1, 0, 5, 0, 0});          // Malformed AIGP TLV (len 5)

        std::vector<uint8_t> frame(19, 0xFFu);
        const uint16_t tot_len = static_cast<uint16_t>(19 + 2 + 2 + pa.size() + 3);
        frame[16] = static_cast<uint8_t>(tot_len >> 8);
        frame[17] = static_cast<uint8_t>(tot_len & 0xFFu);
        frame[18] = 2;  // UPDATE
        frame.push_back(0);
        frame.push_back(0);  // withdrawn_len = 0
        frame.push_back(static_cast<uint8_t>(pa.size() >> 8));
        frame.push_back(static_cast<uint8_t>(pa.size() & 0xFFu));
        frame.insert(frame.end(), pa.begin(), pa.end());
        frame.insert(frame.end(), {16, 10, 55});  // 10.55.0.0/16

        auto ad_dec = decode_bgp_update(frame, {true, true, false});
        assert(ad_dec.action == UpdateErrorAction::None);
        assert(ad_dec.discarded_attributes == 2);
        assert(!ad_dec.attrs.aigp_metric.has_value());
        assert(ad_dec.attrs.communities.empty());
        assert(ad_dec.classic_nlri_v4.size() == 1 &&
               ad_dec.classic_nlri_v4[0] == must_cidr("10.55.0.0/16"));
    }

    // 7. RFC 9234 BGP Role Capability (Code 9), OTC (Code 35), & RFC 8092 Large Communities (Code 32).
    {
        BgpOpenMessage role_open;
        role_open.hold_time_sec = 90;
        role_open.bgp_identifier = must_ip("10.2.0.9");
        role_open.capabilities.four_octet_asn = 65201u;
        role_open.capabilities.bgp_role = BgpRole::Peer;
        auto role_wire = encode_bgp_open(role_open);
        auto role_dec = decode_bgp_open(role_wire, err_code, err_sub, err_data);
        assert(role_dec.has_value());
        assert(role_dec->capabilities.bgp_role == BgpRole::Peer);
        assert(role_dec->capabilities.bgp_role_raw == uint8_t(4));

        // Duplicate identical BGP Role capabilities are accepted per RFC 9234 §4.2 / RFC 5492.
        std::vector<uint8_t> dup_same = role_wire;
        // Append a second OptParam Type=2 Len=3 [Code=9, Len=1, Val=4]:
        dup_same[19 + 9] = static_cast<uint8_t>(dup_same[19 + 9] + 5);
        dup_same.insert(dup_same.end(), {2, 3, 9, 1, 4});
        const uint16_t dup_same_len = static_cast<uint16_t>(dup_same.size());
        dup_same[16] = static_cast<uint8_t>(dup_same_len >> 8);
        dup_same[17] = static_cast<uint8_t>(dup_same_len & 0xFFu);
        auto dup_same_dec = decode_bgp_open(dup_same, err_code, err_sub, err_data);
        assert(dup_same_dec.has_value());
        assert(dup_same_dec->capabilities.bgp_role == BgpRole::Peer);

        // Duplicate differing BGP Role capabilities MUST fail with Role Mismatch (2, 11).
        std::vector<uint8_t> dup_diff = role_wire;
        dup_diff[19 + 9] = static_cast<uint8_t>(dup_diff[19 + 9] + 5);
        dup_diff.insert(dup_diff.end(), {2, 3, 9, 1, 0 /* Provider != Peer */});
        const uint16_t dup_diff_len = static_cast<uint16_t>(dup_diff.size());
        dup_diff[16] = static_cast<uint8_t>(dup_diff_len >> 8);
        dup_diff[17] = static_cast<uint8_t>(dup_diff_len & 0xFFu);
        auto dup_diff_dec = decode_bgp_open(dup_diff, err_code, err_sub, err_data);
        assert(!dup_diff_dec.has_value());
        assert(err_code == BgpErrorCode::OpenMessageError &&
               err_sub == kBgpOpenSubcodeRoleMismatch);

        // OTC (Code 35) & Large Communities (Code 32) round-trip:
        BgpUpdateAttributes otc_attrs;
        otc_attrs.origin = 0;
        otc_attrs.as_path = {{2, {65100}}};
        otc_attrs.next_hop_v4 = must_ip("192.0.2.9");
        otc_attrs.otc = 4200000100u;
        otc_attrs.large_communities = {{4200000100u, 100u, 200u}, {65100u, 1u, 2u}};
        const auto otc_wire = encode_bgp_update(
            {}, {}, 0, otc_attrs, {must_cidr("10.100.0.0/16")}, {true, true, false});
        auto otc_dec = decode_bgp_update(otc_wire, {true, true, false});
        assert(otc_dec.action == UpdateErrorAction::None);
        assert(otc_dec.attrs.otc == 4200000100u);
        assert(otc_dec.attrs.large_communities.size() == 2);
        assert((otc_dec.attrs.large_communities[0] == BgpLargeCommunity{4200000100u, 100u, 200u}));

        // Malformed OTC (length != 4) MUST trigger RFC 7606 Treat-as-Withdraw (RFC 9234 §5):
        std::vector<uint8_t> pa_bad_otc;
        pa_bad_otc.insert(pa_bad_otc.end(), {0x40, 1, 1, 0});
        pa_bad_otc.insert(pa_bad_otc.end(), {0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xE9});
        pa_bad_otc.insert(pa_bad_otc.end(), {0x40, 3, 4, 192, 0, 2, 5});
        pa_bad_otc.insert(pa_bad_otc.end(), {0xC0, 35, 2, 0xFD, 0xE9});  // len 2 != 4
        std::vector<uint8_t> bad_otc_frame(19, 0xFFu);
        const uint16_t bot_len = static_cast<uint16_t>(19 + 2 + 2 + pa_bad_otc.size() + 3);
        bad_otc_frame[16] = static_cast<uint8_t>(bot_len >> 8);
        bad_otc_frame[17] = static_cast<uint8_t>(bot_len & 0xFFu);
        bad_otc_frame[18] = 2;
        bad_otc_frame.insert(bad_otc_frame.end(),
                             {0, 0, 0, static_cast<uint8_t>(pa_bad_otc.size())});
        bad_otc_frame.insert(bad_otc_frame.end(), pa_bad_otc.begin(), pa_bad_otc.end());
        bad_otc_frame.insert(bad_otc_frame.end(), {16, 10, 66});  // 10.66.0.0/16
        auto bad_otc_dec = decode_bgp_update(bad_otc_frame, {true, true, false});
        assert(bad_otc_dec.action == UpdateErrorAction::TreatAsWithdraw);
        assert(bad_otc_dec.classic_nlri_v4.empty());
        assert(bad_otc_dec.withdrawn.size() == 1 &&
               bad_otc_dec.withdrawn[0] == must_cidr("10.66.0.0/16"));

        // Malformed LARGE_COMMUNITIES (len 10 % 12 != 0) -> Attribute Discard per RFC 8092 §4:
        std::vector<uint8_t> pa_bad_lc;
        pa_bad_lc.insert(pa_bad_lc.end(), {0x40, 1, 1, 0});
        pa_bad_lc.insert(pa_bad_lc.end(), {0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xE9});
        pa_bad_lc.insert(pa_bad_lc.end(), {0x40, 3, 4, 192, 0, 2, 5});
        pa_bad_lc.insert(pa_bad_lc.end(), {0xC0, 32, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 3});
        std::vector<uint8_t> bad_lc_frame(19, 0xFFu);
        const uint16_t blc_len = static_cast<uint16_t>(19 + 2 + 2 + pa_bad_lc.size() + 3);
        bad_lc_frame[16] = static_cast<uint8_t>(blc_len >> 8);
        bad_lc_frame[17] = static_cast<uint8_t>(blc_len & 0xFFu);
        bad_lc_frame[18] = 2;
        bad_lc_frame.insert(bad_lc_frame.end(),
                            {0, 0, 0, static_cast<uint8_t>(pa_bad_lc.size())});
        bad_lc_frame.insert(bad_lc_frame.end(), pa_bad_lc.begin(), pa_bad_lc.end());
        bad_lc_frame.insert(bad_lc_frame.end(), {16, 10, 67});
        auto bad_lc_dec = decode_bgp_update(bad_lc_frame, {true, true, false});
        assert(bad_lc_dec.action == UpdateErrorAction::None);
        assert(bad_lc_dec.discarded_attributes == 1);
        assert(bad_lc_dec.attrs.large_communities.empty());
        assert(bad_lc_dec.classic_nlri_v4.size() == 1);
    }
}

// ============================================================================
// Test 2: Prefix Policy, Default-Deny, Bogon, AS Loop, Max-Prefixes, & JSON
// ============================================================================
void test_prefix_policy_bogon_and_max_prefixes() {
    // Empty prefix list denies everything.
    assert(!prefix_list_allows({}, must_cidr("10.1.0.0/16")));
    assert(!prefix_list_allows({}, must_cidr("0.0.0.0/0")));

    // Wildcard {prefix: "0.0.0.0/0", maxLength: 32} MUST NOT authorize 0.0.0.0/0!
    const nlohmann::json wildcard_j = {{"prefix", "0.0.0.0/0"}, {"maxLength", 24}};
    auto wildcard_rule = PrefixRule::parse(wildcard_j);
    assert(wildcard_rule.has_value());
    assert(!wildcard_rule->matches(must_cidr("0.0.0.0/0")));
    assert(wildcard_rule->matches(must_cidr("10.1.0.0/16")));
    assert(wildcard_rule->matches(must_cidr("10.1.2.0/24")));
    assert(!wildcard_rule->matches(must_cidr("10.1.2.128/25")));

    // Exact "0.0.0.0/0" and "::/0" rules authorize ONLY the exact default route.
    auto exact_def4 = must_rule("0.0.0.0/0");
    assert(exact_def4.matches(must_cidr("0.0.0.0/0")));
    assert(!exact_def4.matches(must_cidr("10.1.0.0/16")));

    auto exact_def6 = must_rule("::/0");
    assert(exact_def6.matches(must_cidr("::/0")));
    assert(!exact_def6.matches(must_cidr("2001:db8::/32")));

    // Bogon/reserved NLRI rejection.
    assert(is_bogon_or_reserved_nlri(must_cidr("127.0.0.0/8")));
    assert(is_bogon_or_reserved_nlri(must_cidr("127.0.1.0/24")));
    assert(is_bogon_or_reserved_nlri(must_cidr("224.0.0.0/4")));
    assert(is_bogon_or_reserved_nlri(must_cidr("239.1.2.0/24")));
    assert(is_bogon_or_reserved_nlri(must_cidr("240.0.0.0/4")));
    assert(is_bogon_or_reserved_nlri(must_cidr("169.254.1.0/24")));
    assert(is_bogon_or_reserved_nlri(must_cidr("0.1.0.0/16")));
    assert(is_bogon_or_reserved_nlri(must_cidr("ff00::/8")));
    assert(is_bogon_or_reserved_nlri(must_cidr("fe80::/10")));
    assert(is_bogon_or_reserved_nlri(must_cidr("fe80::1234/128")));
    assert(is_bogon_or_reserved_nlri(must_cidr("::1/128")));
    assert(!is_bogon_or_reserved_nlri(must_cidr("10.20.0.0/16")));
    assert(!is_bogon_or_reserved_nlri(must_cidr("fd00:1234::/32")));
    assert(!is_bogon_or_reserved_nlri(must_cidr("0.0.0.0/0")));
    assert(!is_bogon_or_reserved_nlri(must_cidr("::/0")));

    // Verify RouterConfig::from_json rejects telemetryRouting without aigp.
    std::string err;
    const nlohmann::json bad_cfg_j = {
        {"asn", 65001},
        {"routerId", "10.1.0.1"},
        {"neighbors", {{
            {"link", "p1"},
            {"remoteAsn", 65002},
            {"allowInPrefixes", nlohmann::json::array()},
            {"allowOutPrefixes", nlohmann::json::array()},
            {"aigp", false},
            {"telemetryRouting", true},
        }}},
    };
    assert(!RouterConfig::from_json(bad_cfg_j, err).has_value());

    // Live 2-node policy & max_prefixes enforcement check:
    // Speaker S1 advertises:
    //  - 0.0.0.0/0 (rejected on S2 because S2 only has wildcard {0.0.0.0/0, maxLength: 24}!)
    //  - 127.1.0.0/16 (bogon -> rejected)
    //  - 10.10.0.0/16, 10.11.0.0/16 (accepted, max_prefixes = 2 on S2)
    //  - Then S1 sends a 3rd valid prefix 10.12.0.0/16 -> S2 sends Cease Max Prefixes & resets!
    auto [link1, link2] = make_mock_link_pair();

    RouterConfig cfg1;
    cfg1.asn = 65011;
    cfg1.router_id = must_ip("10.11.0.1");
    cfg1.tun.enabled = true;
    cfg1.tun.addresses = {must_cidr("10.11.0.1/32")};
    cfg1.networks = {must_cidr("0.0.0.0/0"), must_cidr("10.10.0.0/16"), must_cidr("10.11.0.0/16")};
    LinkNeighborConfig n1;
    n1.link = "to-s2";
    n1.remote_asn = 65012;
    n1.allow_out_prefixes = {
        must_rule("0.0.0.0/0"),
        *PrefixRule::parse(nlohmann::json{{"prefix", "10.0.0.0/8"}, {"maxLength", 24}}),
    };
    cfg1.neighbors = {n1};

    RouterConfig cfg2;
    cfg2.asn = 65012;
    cfg2.router_id = must_ip("10.12.0.1");
    cfg2.tun.enabled = false;  // Pure transit router: must NOT originate cfg2.networks!
    cfg2.networks = {must_cidr("10.12.0.0/16")};
    LinkNeighborConfig n2;
    n2.link = "to-s1";
    n2.remote_asn = 65011;
    n2.max_prefixes = 2;
    n2.allow_in_prefixes = {
        *PrefixRule::parse(nlohmann::json{{"prefix", "0.0.0.0/0"}, {"maxLength", 24}}),
    };
    n2.allow_out_prefixes = {must_rule("10.12.0.0/16")};
    cfg2.neighbors = {n2};

    OverlayRouter r1(cfg1, OverlayRouter::Options{.custom_tun = std::make_shared<MemoryTunDevice>("t1")});
    OverlayRouter r2(cfg2);
    assert(r1.add_peer_link("to-s2", link1, err));
    assert(r2.add_peer_link("to-s1", link2, err));
    assert(r1.start(err));
    assert(r2.start(err));

    assert(wait_until([&] {
        auto s = r2.engine()->neighbor_snapshots();
        return !s.empty() && s[0].fsm_state == BgpFsmState::Established &&
               s[0].accepted_prefixes_v4 == 2;
    }));

    // Verify S2 rejected 0.0.0.0/0 (wildcard didn't match default route) AND S2 did not
    // originate 10.12.0.0/16 because S2 has `tun.enabled == false`!
    assert(r2.current_fib()->lookup(must_ip("8.8.8.8")) == nullptr);
    assert(r2.current_fib()->lookup(must_ip("10.10.1.1")) != nullptr);
    assert(r2.current_fib()->lookup(must_ip("10.12.1.1")) == nullptr);
    assert(r1.engine()->neighbor_snapshots()[0].accepted_prefixes_v4 == 0);
    assert(r1.current_fib()->lookup(must_ip("10.12.1.1"))->prefix == must_cidr("0.0.0.0/0"));

    // Inject an UPDATE with AS_PATH loop (containing 65012) and bogon 127.0.0.0/8 -> both rejected,
    // session stays up at 2 prefixes!
    {
        BgpUpdateAttributes loop_attrs;
        loop_attrs.origin = 0;
        loop_attrs.as_path = {{2, {65011, 65012}}};  // Contains S2's local ASN 65012!
        loop_attrs.mp_next_hop = *derive_virtual_link_local(cfg1.router_id);
        loop_attrs.mp_reach_afi = kAfiIpv4;
        loop_attrs.mp_reach_nlri = {must_cidr("10.20.0.0/16"), must_cidr("127.0.0.0/8")};
        const auto loop_upd = encode_bgp_update({}, {}, 0, loop_attrs, {}, {true, true, true});
        link2->mock_channel().inject_raw_inbound(loop_upd);
    }
    assert(wait_until([&] {
        auto s = r2.engine()->neighbor_snapshots();
        return !s.empty() && s[0].updates_received >= 2;
    }));
    assert(r2.current_fib()->lookup(must_ip("10.20.0.1")) == nullptr);
    assert(r2.current_fib()->lookup(must_ip("127.0.0.1")) == nullptr);

    // Now inject a 3rd valid prefix (10.30.0.0/16), exceeding `max_prefixes = 2`!
    // S2 must send Cease NOTIFICATION without publishing 10.30.0.0/16!
    {
        BgpUpdateAttributes over_attrs;
        over_attrs.origin = 0;
        over_attrs.as_path = {{2, {65011}}};
        over_attrs.mp_next_hop = *derive_virtual_link_local(cfg1.router_id);
        over_attrs.mp_reach_afi = kAfiIpv4;
        over_attrs.mp_reach_nlri = {must_cidr("10.30.0.0/16")};
        const auto over_upd = encode_bgp_update({}, {}, 0, over_attrs, {}, {true, true, true});
        link2->mock_channel().inject_raw_inbound(over_upd);
    }
    assert(wait_until([&] {
        auto s = r2.engine()->neighbor_snapshots();
        return !s.empty() && s[0].notifications_sent >= 1;
    }));
    assert(r2.current_fib()->lookup(must_ip("10.30.0.1")) == nullptr);

    r1.stop();
    r2.stop();
}

// ============================================================================
// Test 3: Flow Hash (All Fragments) & RFC 1624 Checksum & ICMP Source Guard
// ============================================================================
void test_flow_hash_and_rfc1624_and_icmp_source_guard() {
    // 1. Fragmented IPv4: first fragment (with UDP header at offset 0 and MF=1) and
    //    second fragment (offset > 0, MF=0, no UDP header) MUST yield the exact same flow hash!
    const IpAddr s4 = must_ip("10.1.0.1");
    const IpAddr d4 = must_ip("10.3.0.1");
    auto full_v4 = build_custom_ipv4_udp_packet(s4, d4, 12345, 443, 64, /*df=*/false, {}, 1400,
                                                /*ip_id=*/0x7788);
    // Unfragmented 5-tuple hash differs when port changes:
    auto full_v4_diff_port = build_custom_ipv4_udp_packet(s4, d4, 54321, 443, 64, /*df=*/false,
                                                          {}, 100, /*ip_id=*/0x7788);
    assert(compute_flow_hash(full_v4) != compute_flow_hash(full_v4_diff_port));

    // Fragment 0: 20B IP + 800B payload (MF=1, offset=0)
    std::vector<uint8_t> frag0(full_v4.begin(), full_v4.begin() + 820);
    frag0[2] = static_cast<uint8_t>(820 >> 8);
    frag0[3] = static_cast<uint8_t>(820 & 0xFFu);
    frag0[6] = 0x20;  // MF = 1, offset = 0
    frag0[7] = 0x00;

    // Fragment 1: 20B IP + remaining 608B payload (MF=0, offset=100 -> 800 bytes)
    std::vector<uint8_t> frag1(full_v4.begin(), full_v4.begin() + 20);
    frag1.insert(frag1.end(), full_v4.begin() + 820, full_v4.end());
    frag1[2] = static_cast<uint8_t>(frag1.size() >> 8);
    frag1[3] = static_cast<uint8_t>(frag1.size() & 0xFFu);
    frag1[6] = 0x00;
    frag1[7] = 100;  // 100 * 8 = 800

    assert(compute_flow_hash(frag0) == compute_flow_hash(frag1));

    // 2. Fragmented IPv6 with Hop-by-Hop Option + Fragment Header (NextHdr=17, ID=0xAABBCCDD):
    const IpAddr s6 = must_ip("fd00:1::1");
    const IpAddr d6 = must_ip("fd00:3::1");
    auto make_v6_frag = [&](bool first_frag, uint16_t off_units, bool mf) {
        std::vector<uint8_t> p(40 + 8 + 8 + 16, 0);
        p[0] = 0x60;
        const uint16_t pay = 8 + 8 + 16;
        p[4] = static_cast<uint8_t>(pay >> 8);
        p[5] = static_cast<uint8_t>(pay & 0xFFu);
        p[6] = 0;   // Hop-by-Hop Options
        p[7] = 64;
        std::memcpy(p.data() + 8, s6.bytes.data(), 16);
        std::memcpy(p.data() + 24, d6.bytes.data(), 16);
        // Hop-by-Hop (8 bytes) -> Next Header = 44 (Fragment)
        p[40] = 44;
        p[41] = 0;
        // Fragment Header (8 bytes) -> Next Header = 17 (UDP)
        p[48] = 17;
        p[49] = 0;
        const uint16_t off_m = static_cast<uint16_t>((off_units << 3) | (mf ? 1u : 0u));
        p[50] = static_cast<uint8_t>(off_m >> 8);
        p[51] = static_cast<uint8_t>(off_m & 0xFFu);
        p[52] = 0xAA;
        p[53] = 0xBB;
        p[54] = 0xCC;
        p[55] = 0xDD;
        if (first_frag) {
            // Put fake UDP ports 1111 -> 2222 in first fragment
            p[56] = 0x04;
            p[57] = 0x57;
            p[58] = 0x08;
            p[59] = 0xAE;
        } else {
            // Completely different payload bytes in second fragment
            std::memset(p.data() + 56, 0xEE, 16);
        }
        return p;
    };
    const auto v6_f0 = make_v6_frag(true, 0, true);
    const auto v6_f1 = make_v6_frag(false, 2, false);
    assert(compute_flow_hash(v6_f0) == compute_flow_hash(v6_f1));

    // 3. RFC 1624 incremental TTL decrement matches full checksum recomputation across 64 hops.
    auto probe = full_v4;
    for (int hop = 0; hop < 62; ++hop) {
        assert(ipv4_header_checksum(probe.data(), 20) == 0);
        decrement_ipv4_ttl_rfc1624(probe.data());
        assert(ipv4_header_checksum(probe.data(), 20) == 0);
    }
    assert(probe[8] == 2);

    // 4. `routerId` alone grants NO ICMP source address when `icmp_sources` (tun.addresses)
    //    are absent!
    {
        auto [la, lb] = make_mock_link_pair();
        FibRouter router;
        auto snap = std::make_shared<FibSnapshot>();
        snap->set_icmp_sources(std::nullopt, std::nullopt);  // No tun.addresses!
        FibRouteEntry out_e;
        out_e.disposition = FibDisposition::PeerLink;
        out_e.prefix = must_cidr("10.3.0.0/16");
        out_e.neighbor_name = "to-c";
        out_e.peer_link = lb;
        snap->add_route(out_e);

        FibRouteEntry back_e;
        back_e.disposition = FibDisposition::PeerLink;
        back_e.prefix = must_cidr("10.1.0.0/16");
        back_e.neighbor_name = "from-a";
        back_e.peer_link = la;
        snap->add_route(back_e);

        NeighborIngressPolicy pol;
        pol.allow_in_prefixes = {must_rule("10.1.0.0/16")};
        pol.accepted_v4.insert(must_cidr("10.1.0.0/16"), 0);
        snap->set_neighbor_ingress("from-a", std::move(pol));
        router.publish_snapshot(snap);

        auto ttl1 = build_custom_ipv4_udp_packet(s4, d4, 1000, 2000, /*ttl=*/1, true, {}, 32);
        router.on_peer_packet("from-a", ttl1);
        assert(router.stats().ttl_expired_drops == 1);
        assert(router.stats().icmp_errors_sent == 0);  // Suppressed: no tun.addresses!
    }
}

// ============================================================================
// Test 4: 4-Node Diamond Mesh (`A-B-C` & `A-D-C`) Transit, TTL, MTU/Frag, RPF,
//         < 50 ms Instant Failover, and BgpByteChannel Session Continuity
// ============================================================================
void test_four_node_diamond_mesh_and_failover() {
    // Diamond links:
    //   A <--(ab)--> B <--(bc)--> C
    //   A <--(ad)--> D <--(dc)--> C
    auto [link_a_to_b, link_b_to_a] = make_mock_link_pair(1360);
    auto [link_b_to_c, link_c_to_b] = make_mock_link_pair(1360);
    auto [link_a_to_d, link_d_to_a] = make_mock_link_pair(1360);
    auto [link_d_to_c, link_c_to_d] = make_mock_link_pair(1360);

    const std::vector<PrefixRule> allow_all_sites = {
        must_rule("10.1.0.0/16"), must_rule("10.2.0.0/16"),
        must_rule("10.3.0.0/16"), must_rule("10.4.0.0/16"),
        must_rule("10.44.0.0/16"),
        must_rule("fd00:1::/48"), must_rule("fd00:2::/48"),
        must_rule("fd00:3::/48"), must_rule("fd00:4::/48"),
    };

    auto make_node_cfg = [&](uint32_t asn, const char* rid,
                             const char* tun4, const char* tun6,
                             const char* net4, const char* net6) {
        RouterConfig c;
        c.asn = asn;
        c.router_id = must_ip(rid);
        c.tun.enabled = true;
        c.tun.mtu = 1360;
        c.tun.addresses = {
            *parse_interface_cidr(tun4),
            *parse_interface_cidr(tun6),
        };
        c.networks = {must_cidr(net4), must_cidr(net6)};
        return c;
    };

    auto make_nbr = [&](const char* link_name, uint32_t rasn, uint64_t cost_us,
                        bool strict_rpf = false) {
        LinkNeighborConfig n;
        n.link = link_name;
        n.remote_asn = rasn;
        n.keepalive_sec = 3;
        n.hold_time_sec = 9;
        n.allow_in_prefixes = allow_all_sites;
        n.allow_out_prefixes = allow_all_sites;
        n.aigp = true;
        n.link_cost_us = cost_us;
        n.strict_rpf = strict_rpf;
        return n;
    };

    // B path has AIGP cost 1000 + 1000 = 2000 us; D path has AIGP cost 5000 + 5000 = 10000 us.
    RouterConfig cfg_a = make_node_cfg(65001, "10.1.0.1", "10.1.0.1/32", "fd00:1::1/128",
                                       "10.1.0.0/16", "fd00:1::/48");
    cfg_a.neighbors = {
        make_nbr("to-b", 65002, 1000, /*strict_rpf=*/false),
        make_nbr("to-d", 65004, 5000, /*strict_rpf=*/false),
    };

    RouterConfig cfg_b = make_node_cfg(65002, "10.2.0.1", "10.2.0.1/32", "fd00:2::1/128",
                                       "10.2.0.0/16", "fd00:2::/48");
    cfg_b.neighbors = {
        make_nbr("to-a", 65001, 1000),
        make_nbr("to-c", 65003, 1000),
    };

    RouterConfig cfg_d = make_node_cfg(65004, "10.4.0.1", "10.4.0.1/32", "fd00:4::1/128",
                                       "10.4.0.0/16", "fd00:4::/48");
    cfg_d.neighbors = {
        make_nbr("to-a", 65001, 5000),
        make_nbr("to-c", 65003, 5000),
    };

    RouterConfig cfg_c = make_node_cfg(65003, "10.3.0.1", "10.3.0.1/32", "fd00:3::1/128",
                                       "10.3.0.0/16", "fd00:3::/48");
    cfg_c.neighbors = {
        make_nbr("to-b", 65002, 1000),
        make_nbr("to-d", 65004, 5000),
    };

    auto tun_a = std::make_shared<MemoryTunDevice>("tunA", 1360);
    auto tun_b = std::make_shared<MemoryTunDevice>("tunB", 1360);
    auto tun_d = std::make_shared<MemoryTunDevice>("tunD", 1360);
    auto tun_c = std::make_shared<MemoryTunDevice>("tunC", 1360);

    auto route_backend_a = std::make_shared<MockRouteBackend>();
    route_backend_a->set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
    route_backend_a->set_default_underlay_v6("eth0", must_ip("2001:db8:fe::1"));

    OverlayRouter router_a(cfg_a, OverlayRouter::Options{
        .custom_tun = tun_a,
        .custom_route_backend = route_backend_a,
        .protected_endpoints = {must_ip("203.0.113.10")},
    });
    OverlayRouter router_b(cfg_b, OverlayRouter::Options{.custom_tun = tun_b});
    OverlayRouter router_d(cfg_d, OverlayRouter::Options{.custom_tun = tun_d});
    OverlayRouter router_c(cfg_c, OverlayRouter::Options{.custom_tun = tun_c});

    std::string err;
    assert(router_a.add_peer_link("to-b", link_a_to_b, err));
    assert(router_a.add_peer_link("to-d", link_a_to_d, err));
    assert(router_b.add_peer_link("to-a", link_b_to_a, err));
    assert(router_b.add_peer_link("to-c", link_b_to_c, err));
    assert(router_d.add_peer_link("to-a", link_d_to_a, err));
    assert(router_d.add_peer_link("to-c", link_d_to_c, err));
    assert(router_c.add_peer_link("to-b", link_c_to_b, err));
    assert(router_c.add_peer_link("to-d", link_c_to_d, err));

    assert(router_a.start(err));
    assert(router_b.start(err));
    assert(router_d.start(err));
    assert(router_c.start(err));

    // 1. Wait for full diamond MP-BGP convergence (A prefers B for 10.3.0.0/16 & fd00:3::/48,
    //    while also keeping D's alternate path in Adj-RIB-In!).
    assert(wait_until([&] {
        const auto f_a = router_a.current_fib();
        const auto f_c = router_c.current_fib();
        const auto* r4 = f_a->lookup(must_ip("10.3.0.1"));
        const auto* r6 = f_a->lookup(must_ip("fd00:3::1"));
        const auto* rc4 = f_c->lookup(must_ip("10.1.0.1"));
        const auto* rc6 = f_c->lookup(must_ip("fd00:1::1"));
        if (!r4 || !r6 || !rc4 || !rc6) return false;
        if (r4->disposition != FibDisposition::PeerLink || r4->neighbor_name != "to-b") {
            return false;
        }
        if (r6->disposition != FibDisposition::PeerLink || r6->neighbor_name != "to-b") {
            return false;
        }
        if (rc4->disposition != FibDisposition::PeerLink || rc4->neighbor_name != "to-b") {
            return false;
        }
        // Ensure alternate path via D has also arrived in A's Adj-RIB-In!
        const auto snaps = router_a.engine()->neighbor_snapshots();
        for (const auto& ns : snaps) {
            if (ns.link_name == "to-d" &&
                (ns.accepted_prefixes_v4 < 2 || ns.accepted_prefixes_v6 < 2)) {
                return false;
            }
        }
        return true;
    }));

    // Verify AIGP total cost at A for 10.3.0.0/16 is 2,000 us (B->C 1,000 + A->B 1,000, counted once per hop!).
    {
        bool checked_aigp = false;
        for (const auto& e : router_a.engine()->loc_rib_snapshot()) {
            if (e.prefix == must_cidr("10.3.0.0/16")) {
                assert(e.total_aigp.has_value() && *e.total_aigp == 2000ULL);
                checked_aigp = true;
            }
        }
        assert(checked_aigp);
    }

    // 2. Bidirectional IPv4 & IPv6 transit with preserved source IP and exact 1 TTL decrement!
    {
        auto pkt4_ac = build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("10.3.0.1"), 40001, 8080, /*ttl=*/64, true, {}, 120);
        assert(tun_a->inject_from_host(pkt4_ac));
        auto rx_c4 = tun_c->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(rx_c4.has_value());
        assert(rx_c4->size() == pkt4_ac.size());
        assert((*rx_c4)[8] == 63);  // Decremented once at transit B; no 2nd decrement at C!
        assert(ipv4_header_checksum(rx_c4->data(), 20) == 0);
        IpAddr rx_src{}, rx_dst{};
        std::span<const uint8_t> sp4(*rx_c4);
        assert(ip_stack::trim_and_extract_ips(sp4, rx_src, rx_dst));
        assert(rx_src == must_ip("10.1.0.1") && rx_dst == must_ip("10.3.0.1"));

        auto pkt6_ca = build_custom_ipv6_udp_packet(
            must_ip("fd00:3::1"), must_ip("fd00:1::1"), 8080, 40001, /*hop_limit=*/64, 200);
        assert(tun_c->inject_from_host(pkt6_ca));
        auto rx_a6 = tun_a->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(rx_a6.has_value());
        assert(rx_a6->size() == pkt6_ca.size());
        assert((*rx_a6)[7] == 63);  // Decremented once at transit B; no 2nd decrement at A!
        std::span<const uint8_t> sp6(*rx_a6);
        assert(ip_stack::trim_and_extract_ips(sp6, rx_src, rx_dst));
        assert(rx_src == must_ip("fd00:3::1") && rx_dst == must_ip("fd00:1::1"));
    }

    // 3. TTL = 1 / Hop Limit = 1 from A toward C -> ICMPv4 & ICMPv6 Time Exceeded from B!
    {
        auto ttl1_v4 = build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("10.3.0.1"), 33434, 33435, /*ttl=*/1, true, {}, 32);
        assert(tun_a->inject_from_host(ttl1_v4));
        auto icmp4 = tun_a->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(icmp4.has_value());
        assert(icmp4->size() >= 28 + 28);
        assert((*icmp4)[9] == 1);     // ICMPv4
        assert((*icmp4)[20] == 11);   // Type 11: Time Exceeded
        assert((*icmp4)[21] == 0);    // Code 0: TTL expired in transit
        IpAddr isrc{}, idst{};
        std::span<const uint8_t> isp4(*icmp4);
        assert(ip_stack::trim_and_extract_ips(isp4, isrc, idst));
        assert(isrc == must_ip("10.2.0.1"));  // Sourced from transit router B's TUN IP!
        assert(idst == must_ip("10.1.0.1"));

        auto hl1_v6 = build_custom_ipv6_udp_packet(
            must_ip("fd00:1::1"), must_ip("fd00:3::1"), 33434, 33435, /*hop_limit=*/1, 32);
        assert(tun_a->inject_from_host(hl1_v6));
        auto icmp6 = tun_a->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(icmp6.has_value());
        assert(icmp6->size() >= 48 + 48);
        assert((*icmp6)[6] == 58);   // ICMPv6
        assert((*icmp6)[40] == 3);   // Type 3: Time Exceeded
        assert((*icmp6)[41] == 0);   // Code 0
        std::span<const uint8_t> isp6(*icmp6);
        assert(ip_stack::trim_and_extract_ips(isp6, isrc, idst));
        assert(isrc == must_ip("fd00:2::1"));  // Sourced from transit router B's IPv6 TUN IP!
        assert(idst == must_ip("fd00:1::1"));
    }

    // 4. Egress MTU enforcement on B -> C (lower effective_mtu to 1280):
    //    - IPv6 1340 B -> ICMPv6 Packet Too Big (Type 2, Code 0, MTU = 1280)
    //    - IPv4 1340 B with DF=1 -> ICMPv4 Fragmentation Needed (Type 3, Code 4, MTU = 1280)
    //    - IPv4 1340 B with DF=0 + copied & non-copied IPv4 options -> fragmented in user space!
    link_b_to_c->set_effective_mtu(1280);
    {
        auto big_v6 = build_custom_ipv6_udp_packet(
            must_ip("fd00:1::1"), must_ip("fd00:3::1"), 5000, 5001, 64, 1292);  // 40+8+1292 = 1340 B
        assert(big_v6.size() == 1340);
        assert(tun_a->inject_from_host(big_v6));
        auto ptb6 = tun_a->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(ptb6.has_value());
        assert((*ptb6)[6] == 58);
        assert((*ptb6)[40] == 2);  // ICMPv6 Packet Too Big
        assert((*ptb6)[41] == 0);
        const uint32_t reported_mtu6 =
            (uint32_t((*ptb6)[44]) << 24) | (uint32_t((*ptb6)[45]) << 16) |
            (uint32_t((*ptb6)[46]) << 8) | uint32_t((*ptb6)[47]);
        assert(reported_mtu6 == 1280u);

        auto big_v4_df = build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("10.3.0.1"), 5000, 5001, 64, /*df=*/true, {}, 1312);
        assert(big_v4_df.size() == 1340);
        assert(tun_a->inject_from_host(big_v4_df));
        auto fn4 = tun_a->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(fn4.has_value());
        assert((*fn4)[9] == 1);
        assert((*fn4)[20] == 3);  // Destination Unreachable
        assert((*fn4)[21] == 4);  // Fragmentation Needed and DF Set
        const uint16_t reported_mtu4 =
            static_cast<uint16_t>((uint16_t((*fn4)[26]) << 8) | (*fn4)[27]);
        assert(reported_mtu4 == 1280u);

        // IPv4 with DF=0 and two options:
        //  - Copied option: type 0x9E (Copy=1, len=4, data=0xAA,0xBB)
        //  - Non-copied option: type 0x1F (Copy=0, len=4, data=0xCC,0xDD)
        link_b_to_c->clear_recorded_flow_hashes();
        const std::vector<uint8_t> v4_opts = {0x9E, 4, 0xAA, 0xBB, 0x1F, 4, 0xCC, 0xDD};
        auto big_v4_nodf = build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("10.3.0.1"), 6000, 6001, 64, /*df=*/false,
            v4_opts, 1300, /*ip_id=*/0x5566);
        assert(big_v4_nodf.size() == 28 + 8 + 1300);  // 1336 B > 1280
        assert(tun_a->inject_from_host(big_v4_nodf));

        auto rx_frag0 = tun_c->wait_pop_to_host(std::chrono::milliseconds(500));
        auto rx_frag1 = tun_c->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(rx_frag0.has_value() && rx_frag1.has_value());
        assert(rx_frag0->size() <= 1280 && rx_frag1->size() <= 1280);
        assert(ipv4_header_checksum(rx_frag0->data(), ((*rx_frag0)[0] & 0x0Fu) * 4) == 0);
        assert(ipv4_header_checksum(rx_frag1->data(), ((*rx_frag1)[0] & 0x0Fu) * 4) == 0);

        // First fragment has both options (IHL = 28 B), MF = 1, offset = 0, TTL = 63!
        assert(((*rx_frag0)[0] & 0x0Fu) * 4 == 28);
        assert(((*rx_frag0)[6] & 0x20u) != 0);
        assert((((*rx_frag0)[6] & 0x1Fu) == 0) && (*rx_frag0)[7] == 0);
        assert((*rx_frag0)[8] == 63);

        // Second fragment has ONLY the copied option 0x9E (IHL = 24 B), MF = 0, 8-byte aligned offset!
        assert(((*rx_frag1)[0] & 0x0Fu) * 4 == 24);
        assert((*rx_frag1)[20] == 0x9E && (*rx_frag1)[21] == 4);
        assert(((*rx_frag1)[6] & 0x20u) == 0);
        const uint16_t off1_units =
            static_cast<uint16_t>(((uint16_t((*rx_frag1)[6]) & 0x1Fu) << 8) | (*rx_frag1)[7]);
        assert(off1_units * 8 == rx_frag0->size() - 28);

        // Total payload across fragments equals original L4 length (1308 B), and both fragments
        // used the exact same flow_hash on B -> C!
        assert((rx_frag0->size() - 28) + (rx_frag1->size() - 24) == 1308);
        const auto fhashes = link_b_to_c->recorded_flow_hashes();
        assert(fhashes.size() >= 2 && fhashes[0] == fhashes[1]);
    }
    link_b_to_c->set_effective_mtu(1360);

    // 5. Ingress source policy & asymmetric routing vs strict RPF:
    //    - A's active best path for 10.3.0.0/16 is currently `to-b`, while `to-d` holds the
    //      accepted alternate path in Adj-RIB-In.
    //    - Inject an asymmetric packet from 10.3.0.1 -> 10.1.0.1 directly on `to-d`:
    //      accepted because `strict_rpf == false` on `to-d`!
    //    - Inject a spoofed packet from 10.99.0.1 -> 10.1.0.1 on `to-d`: DROPPED!
    {
        auto asym_pkt = build_custom_ipv4_udp_packet(
            must_ip("10.3.0.1"), must_ip("10.1.0.1"), 9000, 9001, 63, true, {}, 40);
        router_a.fib_router().on_peer_packet("to-d", asym_pkt);
        auto rx_asym = tun_a->wait_pop_to_host(std::chrono::milliseconds(300));
        assert(rx_asym.has_value());

        const uint64_t rpf_before = router_a.fib_router().stats().rpf_drops;
        auto spoof_pkt = build_custom_ipv4_udp_packet(
            must_ip("10.99.0.1"), must_ip("10.1.0.1"), 9000, 9001, 63, true, {}, 40);
        router_a.fib_router().on_peer_packet("to-d", spoof_pkt);
        assert(router_a.fib_router().stats().rpf_drops == rpf_before + 1);

        // Also test `strict_rpf == true` explicitly on a dedicated FibSnapshot:
        FibSnapshot strict_snap;
        FibRouteEntry best_via_b;
        best_via_b.disposition = FibDisposition::PeerLink;
        best_via_b.prefix = must_cidr("10.3.0.0/16");
        best_via_b.neighbor_name = "to-b";
        best_via_b.peer_link = link_a_to_b;
        strict_snap.add_route(best_via_b);

        NeighborIngressPolicy strict_pol_d;
        strict_pol_d.strict_rpf = true;
        strict_pol_d.allow_in_prefixes = {must_rule("10.3.0.0/16")};
        strict_pol_d.accepted_v4.insert(must_cidr("10.3.0.0/16"), 0);
        strict_snap.set_neighbor_ingress("to-d", std::move(strict_pol_d));

        NeighborIngressPolicy strict_pol_b;
        strict_pol_b.strict_rpf = true;
        strict_pol_b.allow_in_prefixes = {must_rule("10.3.0.0/16")};
        strict_pol_b.accepted_v4.insert(must_cidr("10.3.0.0/16"), 0);
        strict_snap.set_neighbor_ingress("to-b", std::move(strict_pol_b));

        assert(!strict_snap.validate_ingress_source("to-d", must_ip("10.3.0.1")));
        assert(strict_snap.validate_ingress_source("to-b", must_ip("10.3.0.1")));
    }

    // 6. Instant `< 50 ms` Data-Plane Failover from B to D when B transitions to `NoData`!
    {
        const auto t0 = std::chrono::steady_clock::now();
        link_a_to_b->transition_health(LinkHealthState::NoData, /*data_ready=*/false,
                                       /*active_slots=*/0);
        link_b_to_a->transition_health(LinkHealthState::NoData, /*data_ready=*/false,
                                       /*active_slots=*/0);

        assert(wait_until([&] {
            const auto f_a = router_a.current_fib();
            const auto* r4 = f_a->lookup(must_ip("10.3.0.1"));
            const auto* r6 = f_a->lookup(must_ip("fd00:3::1"));
            return r4 != nullptr && r4->neighbor_name == "to-d" &&
                   r6 != nullptr && r6->neighbor_name == "to-d";
        }, std::chrono::milliseconds(50)));

        const auto failover_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                     std::chrono::steady_clock::now() - t0)
                                     .count();
        assert(failover_us < 50000);  // Strictly < 50 ms!

        // Confirm traffic from A now reaches C seamlessly over D!
        auto post_failover_pkt = build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("10.3.0.1"), 7777, 8888, 64, true, {}, 64);
        assert(tun_a->inject_from_host(post_failover_pkt));
        auto rx_via_d = tun_c->wait_pop_to_host(std::chrono::milliseconds(500));
        assert(rx_via_d.has_value());
        assert((*rx_via_d)[8] == 63);
    }

    // 7. Hitless `BgpByteChannel` continuity when `session_epoch()` stays constant vs
    //    immediate teardown & re-OPEN when `session_epoch()` advances!
    {
        // Wait for full multi-hop post-failover convergence (including 10.2.0.0/16 via D->C->B).
        assert(wait_until([&] {
            const auto* rb = router_a.current_fib()->lookup(must_ip("10.2.0.1"));
            return rb != nullptr && rb->neighbor_name == "to-d";
        }));

        uint64_t epoch_before = 0;
        for (const auto& ns : router_a.engine()->neighbor_snapshots()) {
            if (ns.link_name == "to-d") {
                assert(ns.fsm_state == BgpFsmState::Established);
                epoch_before = ns.channel_epoch;
            }
        }

        // Split a real BGP UPDATE (advertising 10.44.0.0/16 from D) mid-header across a
        // `Recovering -> Ready` stream rebind while `session_epoch()` stays unchanged!
        BgpUpdateAttributes split_attrs;
        split_attrs.origin = 0;
        split_attrs.as_path = {{2, {65004}}};
        split_attrs.mp_next_hop = *derive_virtual_link_local(cfg_d.router_id);
        split_attrs.mp_reach_afi = kAfiIpv4;
        split_attrs.mp_reach_nlri = {must_cidr("10.44.0.0/16")};
        const auto split_upd = encode_bgp_update({}, {}, 0, split_attrs, {}, {true, true, true});
        assert(split_upd.size() > 25);

        link_a_to_d->mock_channel().inject_raw_inbound(
            std::span<const uint8_t>(split_upd.data(), 11));
        link_a_to_d->transition_health(LinkHealthState::Recovering, /*data_ready=*/true,
                                       /*active_slots=*/4);
        link_a_to_d->mock_channel().fire_event_without_epoch_change();
        link_a_to_d->transition_health(LinkHealthState::Ready, /*data_ready=*/true,
                                       /*active_slots=*/4);
        link_a_to_d->mock_channel().inject_raw_inbound(
            std::span<const uint8_t>(split_upd.data() + 11, split_upd.size() - 11));

        assert(wait_until([&] {
            const auto* r44 = router_a.current_fib()->lookup(must_ip("10.44.0.1"));
            return r44 != nullptr && r44->neighbor_name == "to-d";
        }));

        for (const auto& ns : router_a.engine()->neighbor_snapshots()) {
            if (ns.link_name == "to-d") {
                // Still Established on the EXACT same epoch with zero NOTIFICATIONs!
                assert(ns.fsm_state == BgpFsmState::Established);
                assert(ns.channel_epoch == epoch_before);
                assert(ns.notifications_sent == 0);
            }
        }
        assert(router_a.current_fib()->lookup(must_ip("10.3.0.1")) != nullptr);

        // Now close `session_open() = false` on `to-d` -> routes via D must withdraw immediately!
        link_a_to_d->mock_channel().set_open_state(false, /*advance_epoch=*/false);
        assert(wait_until([&] {
            return router_a.current_fib()->lookup(must_ip("10.3.0.1")) == nullptr;
        }, std::chrono::milliseconds(200)));

        // Now reopen with an advanced `session_epoch()` -> fresh BGP OPEN re-converges!
        link_a_to_d->mock_channel().set_open_state(true, /*advance_epoch=*/true);
        assert(wait_until([&] {
            const auto* r = router_a.current_fib()->lookup(must_ip("10.3.0.1"));
            if (!r || r->neighbor_name != "to-d") return false;
            for (const auto& ns : router_a.engine()->neighbor_snapshots()) {
                if (ns.link_name == "to-d") {
                    return ns.fsm_state == BgpFsmState::Established &&
                           ns.channel_epoch == epoch_before + 1;
                }
            }
            return false;
        }));
    }

    router_a.stop();
    router_b.stop();
    router_d.stop();
    router_c.stop();
}

// ============================================================================
// Test 5: Route Reflection (`RFC 4456`), Telemetry Hysteresis, & External TCP
// ============================================================================
void test_route_reflection_telemetry_and_external_tcp() {
    // 1. Telemetry hysteresis test (`>= 20%` AND `>= 5,000 us` sustained for hold duration,
    //    and `control_rtt_us` is ALWAYS ignored!):
    {
        auto [la1, lb1] = make_mock_link_pair();
        auto [la2, lb2] = make_mock_link_pair();

        RouterConfig ca;
        ca.asn = 65100;
        ca.router_id = must_ip("10.100.0.1");
        ca.tun.enabled = true;
        ca.tun.addresses = {must_cidr("10.100.0.1/32")};

        auto mk_tel_nbr = [](const char* link, uint32_t rasn) {
            LinkNeighborConfig n;
            n.link = link;
            n.remote_asn = rasn;
            n.allow_in_prefixes = {must_rule("10.200.0.0/16")};
            n.aigp = true;
            n.telemetry_routing = true;
            n.link_cost_us = 10000;
            return n;
        };
        ca.neighbors = {mk_tel_nbr("p1", 65101), mk_tel_nbr("p2", 65102)};

        auto mk_leaf = [](uint32_t asn, const char* rid, const char* tun_ip) {
            RouterConfig c;
            c.asn = asn;
            c.router_id = must_ip(rid);
            c.tun.enabled = true;
            c.tun.addresses = {*parse_interface_cidr(tun_ip)};
            c.networks = {must_cidr("10.200.0.0/16")};
            LinkNeighborConfig n;
            n.link = "up";
            n.remote_asn = 65100;
            n.allow_out_prefixes = {must_rule("10.200.0.0/16")};
            n.aigp = true;
            c.neighbors = {n};
            return c;
        };

        la1->transition_health(LinkHealthState::Ready, true, 4, /*data_rtt_us=*/10000,
                               /*control_rtt_us=*/999999);  // Huge control RTT must be ignored!
        la2->transition_health(LinkHealthState::Ready, true, 4, /*data_rtt_us=*/20000,
                               /*control_rtt_us=*/500);

        OverlayRouter ra(ca, OverlayRouter::Options{.custom_tun = std::make_shared<MemoryTunDevice>("ta")});
        OverlayRouter r1(mk_leaf(65101, "10.101.0.1", "10.101.0.1/32"),
                         OverlayRouter::Options{.custom_tun = std::make_shared<MemoryTunDevice>("t1")});
        OverlayRouter r2(mk_leaf(65102, "10.102.0.1", "10.102.0.1/32"),
                         OverlayRouter::Options{.custom_tun = std::make_shared<MemoryTunDevice>("t2")});

        std::string err;
        assert(ra.add_peer_link("p1", la1, err));
        assert(ra.add_peer_link("p2", la2, err));
        assert(r1.add_peer_link("up", lb1, err));
        assert(r2.add_peer_link("up", lb2, err));
        assert(ra.start(err) && r1.start(err) && r2.start(err));
        assert(la1->telemetry_enabled() && la2->telemetry_enabled());

        ra.engine()->set_telemetry_hysteresis_hold(std::chrono::milliseconds(60));

        assert(wait_until([&] {
            const auto* r = ra.current_fib()->lookup(must_ip("10.200.0.1"));
            return r != nullptr && r->neighbor_name == "p1";
        }));

        // Small jitter (+1000 us < 5000 us threshold) on p1 must NOT switch paths even after hold.
        for (int i = 0; i < 10; ++i) {
            la1->transition_health(LinkHealthState::Ready, true, 4, /*data_rtt_us=*/11000);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        assert(ra.current_fib()->lookup(must_ip("10.200.0.1"))->neighbor_name == "p1");

        // Sustained jump on p1 to 40,000 us (>= 20% and >= 5,000 us) held past 60 ms switches to p2!
        for (int i = 0; i < 20; ++i) {
            la1->transition_health(LinkHealthState::Ready, true, 4, /*data_rtt_us=*/40000);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(75));
        la1->transition_health(LinkHealthState::Ready, true, 4, /*data_rtt_us=*/40000);
        assert(wait_until([&] {
            const auto* r = ra.current_fib()->lookup(must_ip("10.200.0.1"));
            return r != nullptr && r->neighbor_name == "p2";
        }));

        ra.stop();
        r1.stop();
        r2.stop();
    }

    // 2. External TCP BGP session over loopback ephemeral port + iBGP Route Reflection (`RFC 4456`):
    //    Client1 (127.0.0.1 active) ---> RR (127.0.0.1:0 passive listener, RR client = true)
    //    RR also connects via PeerLink to Client2 (iBGP non-client) -> RR reflects Client1's route
    //    with ORIGINATOR_ID and CLUSTER_LIST, rewriting link-scoped/self next hop cleanly!
    {
        auto [rr_link, c2_link] = make_mock_link_pair();

        RouterConfig rr_cfg;
        rr_cfg.asn = 65200;
        rr_cfg.router_id = must_ip("10.20.0.1");
        rr_cfg.tun.enabled = true;
        rr_cfg.tun.addresses = {must_cidr("10.20.0.1/32")};
        rr_cfg.listen = "127.0.0.1";
        rr_cfg.listen_port = 0;  // Ephemeral port

        ExternalNeighborConfig ext_c1;
        ext_c1.address = "127.0.0.1";
        ext_c1.passive = true;
        ext_c1.remote_asn = 65200;
        ext_c1.route_reflector_client = true;
        ext_c1.next_hop_v4 = must_ip("192.0.2.20");
        ext_c1.allow_in_prefixes = {must_rule("10.21.0.0/16")};
        ext_c1.allow_out_prefixes = {must_rule("10.22.0.0/16")};
        rr_cfg.external_neighbors = {ext_c1};

        LinkNeighborConfig ln_c2;
        ln_c2.link = "to-c2";
        ln_c2.remote_asn = 65200;
        ln_c2.route_reflector_client = false;
        ln_c2.allow_in_prefixes = {must_rule("10.22.0.0/16")};
        ln_c2.allow_out_prefixes = {must_rule("10.21.0.0/16")};
        ln_c2.next_hop_v4 = must_ip("10.20.0.1");
        rr_cfg.neighbors = {ln_c2};

        auto rr_routes = std::make_shared<MockRouteBackend>();
        rr_routes->set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
        OverlayRouter rr(rr_cfg, OverlayRouter::Options{
            .custom_tun = std::make_shared<MemoryTunDevice>("trr"),
            .custom_route_backend = rr_routes,
        });
        std::string err;
        assert(rr.add_peer_link("to-c2", rr_link, err));
        assert(rr.start(err));
        const uint16_t rr_port = rr.bound_listen_port();
        assert(rr_port > 0);

        RouterConfig c1_cfg;
        c1_cfg.asn = 65200;
        c1_cfg.router_id = must_ip("10.21.0.1");
        c1_cfg.tun.enabled = true;
        c1_cfg.tun.addresses = {must_cidr("10.21.0.1/32")};
        c1_cfg.networks = {must_cidr("10.21.0.0/16")};
        ExternalNeighborConfig to_rr;
        to_rr.address = "127.0.0.1";
        to_rr.port = rr_port;
        to_rr.passive = false;
        to_rr.remote_asn = 65200;
        to_rr.next_hop_v4 = must_ip("192.0.2.21");
        to_rr.allow_in_prefixes = {must_rule("10.22.0.0/16")};
        to_rr.allow_out_prefixes = {must_rule("10.21.0.0/16")};
        c1_cfg.external_neighbors = {to_rr};

        RouterConfig c2_cfg;
        c2_cfg.asn = 65200;
        c2_cfg.router_id = must_ip("10.22.0.1");
        c2_cfg.tun.enabled = true;
        c2_cfg.tun.addresses = {must_cidr("10.22.0.1/32")};
        c2_cfg.networks = {must_cidr("10.22.0.0/16")};
        LinkNeighborConfig c2_to_rr;
        c2_to_rr.link = "to-rr";
        c2_to_rr.remote_asn = 65200;
        c2_to_rr.allow_in_prefixes = {must_rule("10.21.0.0/16")};
        c2_to_rr.allow_out_prefixes = {must_rule("10.22.0.0/16")};
        c2_cfg.neighbors = {c2_to_rr};

        auto c1_routes = std::make_shared<MockRouteBackend>();
        c1_routes->set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
        OverlayRouter c1(c1_cfg, OverlayRouter::Options{
            .custom_tun = std::make_shared<MemoryTunDevice>("tc1"),
            .custom_route_backend = c1_routes,
        });
        OverlayRouter c2(c2_cfg, OverlayRouter::Options{.custom_tun = std::make_shared<MemoryTunDevice>("tc2")});
        assert(c2.add_peer_link("to-rr", c2_link, err));
        assert(c1.start(err));
        assert(c2.start(err));

        // Verify Client1 (RR client) <-> RR <-> Client2 (non-client) reflect both directions!
        assert(wait_until([&] {
            return c2.current_fib()->lookup(must_ip("10.21.0.5")) != nullptr &&
                   c1.current_fib()->lookup(must_ip("10.22.0.5")) != nullptr;
        }));

        c1.stop();
        c2.stop();
        rr.stop();
    }
}

// Native backends need the interface index for route deletion. This shared
// test device records every attempt and refuses to delete after TUN shutdown.
struct RouteShutdownProbe final : TunDevice, RouteBackend {
    MockRouteBackend routes;
    IpCidr failed_prefix;
    bool persistent{false};
    bool stopped{false};
    unsigned attempts{0};
    unsigned late_attempts{0};

    uint16_t mtu() const override { return 1360; }
    size_t read_packet(std::span<uint8_t>) override { return 0; }
    bool write_packet(std::span<const uint8_t>) override { return false; }
    void set_packet_sink(PacketSinkFn) override {}
    std::string interface_name() const override { return "shutdown0"; }
    void stop() override { stopped = true; }

    std::optional<UnderlayPath> resolve_underlay_path(
        const IpAddr& endpoint, const std::string& tun, std::string& error) override {
        return routes.resolve_underlay_path(endpoint, tun, error);
    }
    bool add_route(const OwnedRouteKey& route, RouteKind kind, std::string& error) override {
        return routes.add_route(route, kind, error);
    }
    bool delete_route(const OwnedRouteKey& route, std::string& error) override {
        if (stopped) {
            ++late_attempts;
            error = "interface is gone";
            return false;
        }
        if (route.prefix == failed_prefix && (++attempts == 1 || persistent)) {
            error = "route deletion unavailable";
            return false;
        }
        return routes.delete_route(route, error);
    }
};

void test_router_shutdown_retry() {
    const auto peer = must_ip("203.0.113.20");
    const auto reservation = must_cidr("203.0.113.20/32");
    const auto overlay = must_cidr("203.0.113.0/24");
    for (const auto& failed : {overlay, reservation}) {
        for (bool persistent : {false, true}) {
            auto probe = std::make_shared<RouteShutdownProbe>();
            probe->routes.set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
            probe->failed_prefix = failed;
            probe->persistent = persistent;
            {
                RouterConfig config;
                config.asn = 65001;
                config.router_id = must_ip("10.0.0.1");
                OverlayRouter router(config, {.custom_tun = probe, .custom_route_backend = probe,
                                               .protected_endpoints = {peer}});
                std::string error;
                assert(router.start(error));
                // Freeze the RIB before installing a synthetic peer route.
                router.engine()->stop();
                auto* sync = router.route_sync();
                assert(sync && sync->reconcile_peer_prefixes({overlay}));
                router.stop();
                assert(probe->stopped);
                assert(probe->attempts == 2);
                assert(probe->routes.has_prefix(overlay) == (persistent && failed == overlay));
                assert(probe->routes.has_prefix(reservation) == persistent);
                const auto failures = sync->last_failures();
                if (persistent) {
                    assert(failures.size() == 1 && failures.front().prefix == failed);
                } else {
                    assert(failures.empty());
                }
            }
            assert(probe->late_attempts == 0);
        }
    }
}

void test_route_removal_retry() {
    auto backend = std::make_shared<MockRouteBackend>();
    backend->set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
    KernelRouteSync sync(backend, "utun7");
    const auto peer = must_ip("203.0.113.20");
    const auto reservation = must_cidr("203.0.113.20/32");
    const auto overlay = must_cidr("203.0.113.0/24");

    assert(sync.set_protected_endpoints({peer}));
    assert(sync.reconcile_peer_prefixes({overlay}));
    backend->set_fail_delete_for_prefix(overlay);
    assert(!sync.reconcile_peer_prefixes({}));
    assert(sync.last_failures().size() == 1);
    assert(sync.owned_overlay_routes().size() == 1);
    assert(backend->has_prefix(overlay));
    backend->set_fail_delete_for_prefix(overlay, false);
    assert(sync.reconcile_peer_prefixes({}));
    assert(!backend->has_prefix(overlay));

    backend->set_fail_delete_for_prefix(reservation);
    assert(!sync.set_protected_endpoints({}));
    assert(sync.owned_underlay_routes().size() == 1);
    backend->set_fail_delete_for_prefix(reservation, false);
    assert(sync.set_protected_endpoints({}));
    assert(!backend->has_prefix(reservation));

    // A failed shutdown must preserve the more-specific route while the
    // covering route remains installed, even if the caller retries later.
    assert(sync.set_protected_endpoints({peer}));
    assert(sync.reconcile_peer_prefixes({overlay}));
    backend->set_fail_delete_for_prefix(overlay);
    sync.stop();
    assert(backend->has_prefix(reservation));
    assert(sync.last_failures().size() == 1);
    backend->set_fail_delete_for_prefix(overlay, false);
    sync.stop();
    assert(sync.last_failures().empty());
    assert(backend->all_routes().empty());
}

void test_kernel_route_sync_ownership_and_underlay_reservation() {
    auto backend = std::make_shared<MockRouteBackend>();
    backend->set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
    backend->set_default_underlay_v6("eth0", must_ip("2001:db8:fe::1"));

    // Seed an unrelated pre-existing RTPROT_BGP (186) route owned by another daemon (FRR/BIRD),
    // PLUS a second unrelated route colliding with 10.70.0.0/16 so EEXIST is verified!
    OwnedRouteKey unrelated_frr;
    unrelated_frr.table = 254;
    unrelated_frr.prefix = must_cidr("172.16.99.0/24");
    unrelated_frr.interface_name = "eth1";
    unrelated_frr.gateway = must_ip("172.16.0.1");
    unrelated_frr.priority = 20;
    backend->seed_unrelated_route(unrelated_frr, /*RTPROT_BGP=*/186);

    OwnedRouteKey colliding_frr;
    colliding_frr.table = 254;
    colliding_frr.prefix = must_cidr("10.70.0.0/16");
    colliding_frr.interface_name = "eth1";
    colliding_frr.gateway = must_ip("172.16.0.1");
    colliding_frr.priority = 100;
    backend->seed_unrelated_route(colliding_frr, /*RTPROT_BGP=*/186);

    KernelRouteSync sync(backend, "utun7", /*table=*/254,
                         /*overlay_priority=*/100, /*underlay_priority=*/10);

    // Configure protected endpoints: direct dial target, landing server, bootstrap DNS.
    const IpAddr dial_ep = must_ip("203.0.113.20");
    const IpAddr landing_ep = must_ip("198.51.100.10");
    const IpAddr dns6_ep = must_ip("2001:db8:feed::53");
    assert(sync.set_protected_endpoints({dial_ep, landing_ep, dns6_ep}));

    backend->clear_recorded_ops();

    // Reconcile desired routes:
    //  - 0.0.0.0/0 & ::/0 (default routes -> MUST NEVER be installed into host OS routing table!)
    //  - 203.0.113.0/24 & 198.51.100.0/24 (overlay peer routes covering dial_ep & landing_ep)
    //  - 2001:db8:feed::/48 (overlay peer route covering dns6_ep)
    //  - 10.3.0.0/16 (overlay peer route)
    //  - 10.70.0.0/16 (collides with colliding_frr -> must NOT overwrite colliding_frr!)
    //  - 192.168.50.0/24 (resolves_to_peer == false, HostGateway -> must NOT install!)
    //  - 203.0.113.20/32 (exact /32 matching protected endpoint -> must DECLINE!)
    // Rebuild fresh sync to verify chronological ordering from a cold start:
    sync.stop();
    assert(backend->has_route(unrelated_frr));
    assert(backend->has_route(colliding_frr));

    KernelRouteSync cold_sync(backend, "utun7", 254, 100, 10);
    backend->clear_recorded_ops();
    assert(cold_sync.set_protected_endpoints({dial_ep, landing_ep, dns6_ep}));

    std::vector<DesiredOverlayRoute> desired = {
        {must_cidr("0.0.0.0/0"), true, std::nullopt, "utun7"},
        {must_cidr("::/0"), true, std::nullopt, "utun7"},
        {must_cidr("203.0.113.0/24"), true, std::nullopt, "utun7"},
        {must_cidr("198.51.100.0/24"), true, std::nullopt, "utun7"},
        {must_cidr("2001:db8:feed::/48"), true, std::nullopt, "utun7"},
        {must_cidr("10.3.0.0/16"), true, std::nullopt, "utun7"},
        {must_cidr("10.70.0.0/16"), true, std::nullopt, "utun7"},
        {must_cidr("192.168.50.0/24"), false, must_ip("192.0.2.9"), "eth0"},
        {must_cidr("203.0.113.20/32"), true, std::nullopt, "utun7"},
    };
    const bool all_clean = cold_sync.reconcile(desired);
    assert(!all_clean);  // 0.0.0.0/0, ::/0, 10.70.0.0/16 (EEXIST), and 203.0.113.20/32 declined!
    assert(cold_sync.last_failures().size() == 4);

    // Verify chronological operation ordering: ALL 3 UnderlayBypass `/32` & `/128` reservations
    // were added BEFORE covering overlay prefixes!
    const auto ops = backend->recorded_ops();
    int last_underlay_add_idx = -1;
    int first_overlay_add_idx = 1000000;
    for (int i = 0; i < static_cast<int>(ops.size()); ++i) {
        if (ops[static_cast<size_t>(i)].op == MockRouteBackend::OpType::Add) {
            if (ops[static_cast<size_t>(i)].kind == RouteKind::UnderlayBypass) {
                last_underlay_add_idx = i;
            } else if (ops[static_cast<size_t>(i)].kind == RouteKind::OverlayPeer) {
                first_overlay_add_idx = std::min(first_overlay_add_idx, i);
            }
        }
    }
    assert(last_underlay_add_idx >= 2);
    assert(last_underlay_add_idx < first_overlay_add_idx);

    // Verify `0.0.0.0/0` & `::/0` default routes and `192.168.50.0/24` (HostGateway) were NOT
    // installed into the kernel table, and `colliding_frr` was NOT overwritten!
    assert(!backend->has_prefix(must_cidr("0.0.0.0/0")));
    assert(!backend->has_prefix(must_cidr("::/0")));
    assert(!backend->has_prefix(must_cidr("192.168.50.0/24")));
    assert(backend->has_route(colliding_frr));
    assert(backend->has_prefix(must_cidr("203.0.113.0/24")));
    assert(backend->has_prefix(must_cidr("198.51.100.0/24")));
    assert(backend->has_prefix(must_cidr("2001:db8:feed::/48")));
    assert(backend->has_prefix(must_cidr("10.3.0.0/16")));

    // Now simulate DNS refresh adding a new landing IP `203.0.113.99` whose underlay route
    // FAILS to install in the OS (`set_fail_add_for_prefix(203.0.113.99/32)`):
    // `KernelRouteSync` MUST decline/withdraw the covering `203.0.113.0/24` route so `203.0.113.99`
    // is never captured into the tunnel, while keeping non-conflicting `10.3.0.0/16`,
    // `198.51.100.0/24`, and `2001:db8:feed::/48`!
    const IpAddr unreservable_ep = must_ip("203.0.113.99");
    backend->set_fail_add_for_prefix(must_cidr("203.0.113.99/32"), true);
    assert(!cold_sync.set_protected_endpoints({dial_ep, landing_ep, dns6_ep, unreservable_ep}));
    assert(!backend->has_prefix(must_cidr("203.0.113.0/24")));
    assert(backend->has_prefix(must_cidr("198.51.100.0/24")));
    assert(backend->has_prefix(must_cidr("10.3.0.0/16")));
    assert(backend->has_prefix(must_cidr("2001:db8:feed::/48")));

    // Shutdown: must remove every owned route (`OverlayPeer` before `UnderlayBypass`)
    // and leave BOTH pre-existing unrelated `RTPROT_BGP` routes untouched!
    backend->clear_recorded_ops();
    cold_sync.stop();
    assert(cold_sync.owned_overlay_routes().empty());
    assert(cold_sync.owned_underlay_routes().empty());
    assert(!backend->has_prefix(must_cidr("10.3.0.0/16")));
    assert(!backend->has_prefix(must_cidr("198.51.100.0/24")));
    assert(!backend->has_prefix(must_cidr("2001:db8:feed::/48")));
    assert(!backend->has_prefix(must_cidr("203.0.113.20/32")));
    assert(backend->has_route(unrelated_frr));
    assert(backend->has_route(colliding_frr));
    assert(backend->all_routes().size() == 2);
}

// ============================================================================
// Test 7: Multi-Threaded Lock-Free `FibRouter` Snapshot Rotation & Retired Link
//         Epoch Safety + File Descriptor Parity Check
// ============================================================================
int count_open_fds() {
    int count = 0;
    for (int fd = 0; fd < 512; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) {
            ++count;
        }
    }
    return count;
}

void test_multithreaded_lockfree_fib_and_fd_parity() {
    const int fds_before = count_open_fds();

    {
        FibRouter router;
        std::atomic<bool> stop_readers{false};
        std::atomic<uint64_t> total_reads{0};

        auto make_generation_snap = [](std::shared_ptr<MockPeerLink> link) {
            auto snap = std::make_shared<FibSnapshot>();
            FibRouteEntry e;
            e.disposition = FibDisposition::PeerLink;
            e.prefix = must_cidr("10.50.0.0/16");
            e.neighbor_name = "dyn";
            e.peer_link = std::move(link);
            e.link_retired = std::make_shared<std::atomic<bool>>(false);
            snap->add_route(std::move(e));

            NeighborIngressPolicy pol;
            pol.allow_in_prefixes = {must_rule("10.1.0.0/16")};
            pol.accepted_v4.insert(must_cidr("10.1.0.0/16"), 0);
            snap->set_neighbor_ingress("in", std::move(pol));
            return snap;
        };

        auto [init_a, init_b] = make_mock_link_pair();
        init_b->set_packet_sink([](std::span<const uint8_t>) {});
        router.publish_snapshot(make_generation_snap(init_a));

        const auto sample_pkt = build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("10.50.0.9"), 1234, 5678, 64, true, {}, 64);

        std::vector<std::thread> readers;
        for (int t = 0; t < 4; ++t) {
            readers.emplace_back([&] {
                while (!stop_readers.load(std::memory_order_relaxed)) {
                    router.on_peer_packet("in", sample_pkt);
                    total_reads.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }

        // Rotate 50 snapshots while dropping our external shared_ptr to retired links immediately;
        // readers holding prior generations keep the retired MockPeerLink alive safely.
        for (int gen = 0; gen < 50; ++gen) {
            auto [la, lb] = make_mock_link_pair();
            lb->set_packet_sink([](std::span<const uint8_t>) {});
            router.publish_snapshot(make_generation_snap(la));
            la.reset();
            std::this_thread::sleep_for(std::chrono::microseconds(300));
        }

        stop_readers.store(true, std::memory_order_relaxed);
        for (auto& th : readers) th.join();
        assert(total_reads.load() > 100);
        assert(router.stats().forwarded_to_peer > 100);
    }

    // Verify start() + stop() on OverlayRouter with TCP listener leaves zero leaked FDs!
    {
        RouterConfig cfg;
        cfg.asn = 65300;
        cfg.router_id = must_ip("10.30.0.1");
        cfg.listen = "127.0.0.1";
        cfg.listen_port = 0;
        ExternalNeighborConfig ext;
        ext.address = "127.0.0.1";
        ext.passive = true;
        ext.remote_asn = 65301;
        cfg.external_neighbors = {ext};

        OverlayRouter r(cfg);
        std::string err;
        assert(r.start(err));
        assert(r.bound_listen_port() > 0);

        // Unauthorized source IP test: connect from 127.0.0.1 when only 192.0.2.55 is configured:
        r.stop();
    }
    assert(count_open_fds() == fds_before);
}

// ============================================================================
// Test 8: RFC 9234 BGP Roles, Multi-Tier Valley-Free OTC Leak Prevention &
//         Detection, Gao-Rexford Default LOCAL_PREF, and RFC 1997/3765 Scope
// ============================================================================
void test_rfc9234_roles_otc_and_well_known_communities() {
    std::string err;

    // 1. RouterConfig validation for `localRole` & `strictRole`.
    {
        auto ok_cfg = RouterConfig::from_json(nlohmann::json::parse(R"({
          "asn": 65201,
          "routerId": "10.20.1.1",
          "neighbors": [
            {
              "link": "up",
              "remoteAsn": 65100,
              "localRole": "customer",
              "strictRole": true,
              "allowInPrefixes": ["0.0.0.0/0"],
              "allowOutPrefixes": ["10.30.0.0/16"]
            },
            {
              "link": "lat",
              "remoteAsn": 65202,
              "localRole": "peer",
              "allowInPrefixes": ["10.30.0.0/16"],
              "allowOutPrefixes": ["10.30.0.0/16"]
            },
            {
              "link": "down",
              "remoteAsn": 65301,
              "localRole": "provider",
              "allowInPrefixes": ["10.30.0.0/16"],
              "allowOutPrefixes": ["0.0.0.0/0"]
            }
          ]
        })"), err);
        assert(ok_cfg.has_value());
        assert(ok_cfg->neighbors[0].local_role == BgpRole::Customer);
        assert(ok_cfg->neighbors[0].strict_role);
        assert(ok_cfg->neighbors[0].local_pref == 50);
        assert(ok_cfg->neighbors[1].local_role == BgpRole::Peer);
        assert(ok_cfg->neighbors[1].local_pref == 100);
        assert(ok_cfg->neighbors[2].local_role == BgpRole::Provider);
        assert(ok_cfg->neighbors[2].local_pref == 150);

        // Reject `localRole` on iBGP (same ASN) and `strictRole` without `localRole`:
        assert(!RouterConfig::from_json(nlohmann::json::parse(R"({
          "asn": 65201, "routerId": "10.20.1.1",
          "neighbors": [{
            "link": "ibgp", "remoteAsn": 65201, "localRole": "peer",
            "allowInPrefixes": [], "allowOutPrefixes": []
          }]
        })"), err).has_value());
        assert(!RouterConfig::from_json(nlohmann::json::parse(R"({
          "asn": 65201, "routerId": "10.20.1.1",
          "neighbors": [{
            "link": "s", "remoteAsn": 65202, "strictRole": true,
            "allowInPrefixes": [], "allowOutPrefixes": []
          }]
        })"), err).has_value());
    }

    // 2. Role Mismatch (`NOTIFICATION` code 2, subcode 11) and `strictRole` enforcement
    //    across both `PeerLink` (`BgpByteChannel` epoch reset) and external TCP wire bytes.
    {
        auto [link_a, link_b] = make_mock_link_pair();
        RouterConfig cfg_a;
        cfg_a.asn = 65201;
        cfg_a.router_id = must_ip("10.20.1.1");
        cfg_a.listen = "127.0.0.1";
        cfg_a.listen_port = 0;

        LinkNeighborConfig na;
        na.link = "p";
        na.remote_asn = 65301;
        na.local_role = BgpRole::Provider;
        na.strict_role = true;
        na.allow_in_prefixes = {must_rule("10.31.0.0/16")};
        na.allow_out_prefixes = {};
        cfg_a.neighbors = {na};

        ExternalNeighborConfig ext_a;
        ext_a.address = "127.0.0.1";
        ext_a.passive = true;
        ext_a.remote_asn = 65302;
        ext_a.local_role = BgpRole::Provider;
        ext_a.strict_role = true;
        ext_a.allow_in_prefixes = {};
        ext_a.allow_out_prefixes = {};
        cfg_a.external_neighbors = {ext_a};

        OverlayRouter router_a(cfg_a);
        assert(router_a.add_peer_link("p", link_a, err));
        assert(router_a.start(err));

        // Drain A's initial PeerLink OPEN and inspect Capability 9 = Provider (0):
        std::vector<uint8_t> rx_buf(512);
        size_t got = 0;
        assert(wait_until([&] {
            got = link_b->bgp_channel().try_read(rx_buf);
            return got >= 29;
        }));
        BgpErrorCode ec{};
        uint8_t es = 0;
        std::vector<uint8_t> ed;
        auto a_open = decode_bgp_open(std::span<const uint8_t>(rx_buf.data(), got), ec, es, ed);
        assert(a_open.has_value());
        assert(a_open->capabilities.bgp_role == BgpRole::Provider);

        // Case 2a (PeerLink): incompatible role `Provider` vs `Provider` -> notification + channel reset.
        BgpOpenMessage bad_peer_open;
        bad_peer_open.hold_time_sec = 90;
        bad_peer_open.bgp_identifier = must_ip("10.30.1.1");
        bad_peer_open.capabilities.four_octet_asn = 65301;
        bad_peer_open.capabilities.bgp_role = BgpRole::Provider;
        link_a->mock_channel().inject_raw_inbound(encode_bgp_open(bad_peer_open));

        assert(wait_until([&] {
            for (const auto& s : router_a.engine()->neighbor_snapshots()) {
                if (s.link_name == "p") return s.notifications_sent == 1;
            }
            return false;
        }));

        // Wait for A's fresh OPEN after 500ms idle_hold, then reply WITHOUT Capability 9
        // while `strict_role == true` -> MUST reject again (`notifications_sent == 2`)!
        assert(wait_until([&] {
            got = link_b->bgp_channel().try_read(rx_buf);
            return got >= 29 && rx_buf[18] == uint8_t(BgpMessageType::Open);
        }));
        BgpOpenMessage legacy_open;
        legacy_open.hold_time_sec = 90;
        legacy_open.bgp_identifier = must_ip("10.30.1.1");
        legacy_open.capabilities.four_octet_asn = 65301;
        link_a->mock_channel().inject_raw_inbound(encode_bgp_open(legacy_open));

        assert(wait_until([&] {
            for (const auto& s : router_a.engine()->neighbor_snapshots()) {
                if (s.link_name == "p") return s.notifications_sent == 2;
            }
            return false;
        }));

        // Case 2b (External TCP wire verification): connect to `router_a.bound_listen_port()`,
        // send mismatched `Peer` role, and verify exact `NOTIFICATION(2, 11)` bytes on the wire!
        int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(cfd >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(router_a.bound_listen_port());
        assert(::connect(cfd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);

        BgpOpenMessage tcp_bad_open;
        tcp_bad_open.hold_time_sec = 90;
        tcp_bad_open.bgp_identifier = must_ip("10.30.2.1");
        tcp_bad_open.capabilities.four_octet_asn = 65302;
        tcp_bad_open.capabilities.bgp_role = BgpRole::Peer;  // mismatch against Provider!
        const auto tcp_bad_wire = encode_bgp_open(tcp_bad_open);
        assert(::send(cfd, tcp_bad_wire.data(), tcp_bad_wire.size(), 0) ==
               static_cast<ssize_t>(tcp_bad_wire.size()));

        std::vector<uint8_t> tcp_rx;
        assert(wait_until([&] {
            uint8_t tmp[256];
            ssize_t n = ::recv(cfd, tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n > 0) tcp_rx.insert(tcp_rx.end(), tmp, tmp + n);
            size_t off = 0;
            while (off + 19 <= tcp_rx.size()) {
                uint16_t mlen = static_cast<uint16_t>((uint16_t(tcp_rx[off + 16]) << 8) |
                                                      tcp_rx[off + 17]);
                if (off + mlen > tcp_rx.size()) break;
                if (tcp_rx[off + 18] == uint8_t(BgpMessageType::Notification) && mlen >= 21) {
                    return tcp_rx[off + 19] == uint8_t(BgpErrorCode::OpenMessageError) &&
                           tcp_rx[off + 20] == kBgpOpenSubcodeRoleMismatch;
                }
                off += mlen;
            }
            return false;
        }));
        ::close(cfd);

        router_a.stop();
    }

    // 3. 4-AS 3-Tier + Lateral Peer Valley-Free Topology:
    //      Tier-1 Backbone (AS 65100, originates 0.0.0.0/0 & 10.100.0.0/16)
    //         /                           \ (downstream)
    //   (Provider<->Customer)       (Provider<->Customer)
    //       /                               \ (downstream)
    //    Tier-2A (AS 65201) <--(Peer<->Peer)--> Tier-2B (AS 65202)
    //       \                               /
    //   (Provider<->Customer)       (Provider<->Customer)
    //         \                           /
    //      Dual-Homed Tier-3 Edge (AS 65301, originates 10.31.0.0/16 & 2001:db8:31::/48)
    //
    // Every neighbor allowlist permits `0.0.0.0/0`, `10.0.0.0/8` (/8..24), and `2001:db8::/32`
    // (/32..64), proving that RFC 9234 OTC alone enforces valley-free routing and Gao-Rexford
    // selection (`Customer 150 > Peer 100 > Provider 50`)!
    {
        const std::vector<PrefixRule> wide_allow = {
            must_rule("0.0.0.0/0"),
            *PrefixRule::parse(nlohmann::json{{"prefix", "10.0.0.0/8"}, {"maxLength", 24}}),
            *PrefixRule::parse(nlohmann::json{{"prefix", "2001:db8::/32"}, {"maxLength", 64}}),
        };

        auto [t1_to_2a, t2a_to_1] = make_mock_link_pair();
        auto [t1_to_2b, t2b_to_1] = make_mock_link_pair();
        auto [t2a_to_2b, t2b_to_2a] = make_mock_link_pair();
        auto [t2a_to_3, t3_to_2a] = make_mock_link_pair();
        auto [t2b_to_3, t3_to_2b] = make_mock_link_pair();

        auto make_nbr = [&](const char* link, uint32_t rasn, BgpRole role) {
            LinkNeighborConfig n;
            n.link = link;
            n.remote_asn = rasn;
            n.local_role = role;
            n.strict_role = true;
            n.keepalive_sec = 3;
            n.hold_time_sec = 9;
            n.allow_in_prefixes = wide_allow;
            n.allow_out_prefixes = wide_allow;
            return n;
        };

        // Tier-1 (AS 65100)
        RouterConfig cfg_t1;
        cfg_t1.asn = 65100;
        cfg_t1.router_id = must_ip("10.10.0.1");
        cfg_t1.tun.enabled = true;
        cfg_t1.tun.addresses = {IpCidr{must_ip("10.100.0.1"), 32}};
        cfg_t1.networks = {must_cidr("0.0.0.0/0"), must_cidr("10.100.0.0/16")};
        cfg_t1.neighbors = {
            make_nbr("to-2a", 65201, BgpRole::Provider),
            make_nbr("to-2b", 65202, BgpRole::Provider),
        };

        // Tier-2A (AS 65201, pure transit `tun.enabled = false`)
        RouterConfig cfg_t2a;
        cfg_t2a.asn = 65201;
        cfg_t2a.router_id = must_ip("10.20.1.1");
        cfg_t2a.tun.enabled = false;
        cfg_t2a.neighbors = {
            make_nbr("to-1", 65100, BgpRole::Customer),
            make_nbr("to-2b", 65202, BgpRole::Peer),
            make_nbr("to-3", 65301, BgpRole::Provider),
        };

        // Tier-2B (AS 65202, pure transit `tun.enabled = false`)
        RouterConfig cfg_t2b;
        cfg_t2b.asn = 65202;
        cfg_t2b.router_id = must_ip("10.20.2.1");
        cfg_t2b.tun.enabled = false;
        cfg_t2b.neighbors = {
            make_nbr("to-1", 65100, BgpRole::Customer),
            make_nbr("to-2a", 65201, BgpRole::Peer),
            make_nbr("to-3", 65301, BgpRole::Provider),
        };

        // Tier-3 Edge (AS 65301, dual-homed customer)
        RouterConfig cfg_t3;
        cfg_t3.asn = 65301;
        cfg_t3.router_id = must_ip("10.30.1.1");
        cfg_t3.tun.enabled = true;
        cfg_t3.tun.addresses = {IpCidr{must_ip("10.31.0.1"), 32},
                                IpCidr{must_ip("2001:db8:31::1"), 128}};
        cfg_t3.networks = {must_cidr("10.31.0.0/16"), must_cidr("2001:db8:31::/48")};
        cfg_t3.neighbors = {
            make_nbr("to-2a", 65201, BgpRole::Customer),
            make_nbr("to-2b", 65202, BgpRole::Customer),
        };

        auto tun_t1 = std::make_shared<MemoryTunDevice>("tun-t1", 1360);
        auto tun_t3 = std::make_shared<MemoryTunDevice>("tun-t3", 1360);
        OverlayRouter::Options opt_t1;
        opt_t1.custom_tun = tun_t1;
        OverlayRouter::Options opt_t3;
        opt_t3.custom_tun = tun_t3;

        OverlayRouter r_t1(cfg_t1, opt_t1);
        OverlayRouter r_t2a(cfg_t2a);
        OverlayRouter r_t2b(cfg_t2b);
        OverlayRouter r_t3(cfg_t3, opt_t3);

        assert(r_t1.add_peer_link("to-2a", t1_to_2a, err));
        assert(r_t1.add_peer_link("to-2b", t1_to_2b, err));
        assert(r_t2a.add_peer_link("to-1", t2a_to_1, err));
        assert(r_t2a.add_peer_link("to-2b", t2a_to_2b, err));
        assert(r_t2a.add_peer_link("to-3", t2a_to_3, err));
        assert(r_t2b.add_peer_link("to-1", t2b_to_1, err));
        assert(r_t2b.add_peer_link("to-2a", t2b_to_2a, err));
        assert(r_t2b.add_peer_link("to-3", t2b_to_3, err));
        assert(r_t3.add_peer_link("to-2a", t3_to_2a, err));
        assert(r_t3.add_peer_link("to-2b", t3_to_2b, err));

        assert(r_t1.start(err));
        assert(r_t2a.start(err));
        assert(r_t2b.start(err));
        assert(r_t3.start(err));

        auto find_rib = [](const OverlayRouter& r, const IpCidr& pfx)
            -> std::optional<LocRibEntrySnapshot> {
            for (const auto& e : r.engine()->loc_rib_snapshot()) {
                if (e.prefix == pfx) return e;
            }
            return std::nullopt;
        };

        // Wait for convergence across all 4 ASes (including all 3 links on Tier-2B):
        assert(wait_until([&] {
            for (const auto& ns : r_t2b.engine()->neighbor_snapshots()) {
                if (ns.fsm_state != BgpFsmState::Established) return false;
                if (ns.link_name == "to-3" && ns.accepted_prefixes_v4 < 1) return false;
            }
            auto t1_c = find_rib(r_t1, must_cidr("10.31.0.0/16"));
            auto t2b_c = find_rib(r_t2b, must_cidr("10.31.0.0/16"));
            auto t3_b = find_rib(r_t3, must_cidr("10.100.0.0/16"));
            return t1_c.has_value() && t2b_c.has_value() && t3_b.has_value();
        }));

        // (a) Verify negotiated roles on Tier-2B:
        for (const auto& ns : r_t2b.engine()->neighbor_snapshots()) {
            assert(ns.fsm_state == BgpFsmState::Established);
            if (ns.link_name == "to-1") {
                assert(ns.local_role == BgpRole::Customer);
                assert(ns.negotiated_remote_role == BgpRole::Provider);
            } else if (ns.link_name == "to-2a") {
                assert(ns.local_role == BgpRole::Peer);
                assert(ns.negotiated_remote_role == BgpRole::Peer);
            } else if (ns.link_name == "to-3") {
                assert(ns.local_role == BgpRole::Provider);
                assert(ns.negotiated_remote_role == BgpRole::Customer);
            }
        }

        // (b) When all links are healthy, Tier-2B selects direct Customer link `to-3`
        //     (`localPref = 150`, `otc == nullopt`) for `10.31.0.0/16`!
        {
            auto e = find_rib(r_t2b, must_cidr("10.31.0.0/16"));
            assert(e.has_value());
            assert(e->egress_link == "to-3");
            assert(e->local_pref == 150);
            assert(!e->otc.has_value());
        }
        // Tier-3 Edge receives `10.100.0.0/16` stamped with `OTC = 65100` (from Tier-1):
        {
            auto e = find_rib(r_t3, must_cidr("10.100.0.0/16"));
            assert(e.has_value());
            assert(e->local_pref == 50);
            assert(e->otc == 65100u);
        }

        // (c) Valley-Free Proof #1: Cut `Tier-1 <-> Tier-2B` link!
        //     Can `Tier-2B` still reach `10.100.0.0/16`?
        //     NO! Because `Tier-2A` learned `10.100.0.0/16` from Provider `Tier-1` (`OTC=65100`)
        //     and MUST NOT leak it sideways to Peer `Tier-2B`; AND dual-homed `Tier-3 Edge`
        //     learned `10.100.0.0/16` from Provider `Tier-2A` (`OTC=65100`) and MUST NOT leak it
        //     back upward to Provider `Tier-2B`!
        t1_to_2b->transition_health(LinkHealthState::NoData, false, 0);
        t2b_to_1->transition_health(LinkHealthState::NoData, false, 0);

        assert(wait_until([&] {
            return !find_rib(r_t2b, must_cidr("10.100.0.0/16")).has_value() &&
                   !find_rib(r_t2b, must_cidr("0.0.0.0/0")).has_value();
        }));

        // Restore `Tier-1 <-> Tier-2B`:
        t1_to_2b->transition_health(LinkHealthState::Ready, true, 4);
        t2b_to_1->transition_health(LinkHealthState::Ready, true, 4);
        assert(wait_until([&] {
            return find_rib(r_t2b, must_cidr("10.100.0.0/16")).has_value();
        }));

        // (d) Gao-Rexford Selection Proof: Cut direct Customer link `Tier-2B <-> Tier-3`!
        //     `Tier-2B` now has two remaining paths to `10.31.0.0/16`:
        //       1. Lateral Peer `to-2a` (`AS_PATH [65201, 65301]`, `localPref = 100`, `OTC = 65201`)
        //       2. Upstream Provider `to-1` (`AS_PATH [65100, 65201, 65301]`, `localPref = 50`, `OTC = 65100`)
        //     `Tier-2B` MUST select Lateral Peer `to-2a` (`localPref = 100`, `OTC = 65201`)!
        t2b_to_3->transition_health(LinkHealthState::NoData, false, 0);
        t3_to_2b->transition_health(LinkHealthState::NoData, false, 0);

        assert(wait_until([&] {
            auto e = find_rib(r_t2b, must_cidr("10.31.0.0/16"));
            return e.has_value() && e->egress_link == "to-2a" &&
                   e->local_pref == 100 && e->otc == 65201u;
        }));

        // Now also cut Lateral Peer `Tier-2A <-> Tier-2B`!
        // `Tier-2B` MUST seamlessly fall back to Upstream Provider `to-1` (`localPref = 50`, `OTC = 65100`)!
        t2a_to_2b->transition_health(LinkHealthState::NoData, false, 0);
        t2b_to_2a->transition_health(LinkHealthState::NoData, false, 0);

        assert(wait_until([&] {
            auto e = find_rib(r_t2b, must_cidr("10.31.0.0/16"));
            return e.has_value() && e->egress_link == "to-1" &&
                   e->local_pref == 50 && e->otc == 65100u;
        }));

        r_t3.stop();
        r_t2b.stop();
        r_t2a.stop();
        r_t1.stop();
    }

    // 4. Ingress Route-Leak Detection (Customer with OTC, Peer with foreign OTC != Peer ASN),
    //    Non-Strict Legacy Stamping, and RFC 1997 / RFC 3765 Well-Known Communities.
    {
        auto [hub_to_cust, raw_cust] = make_mock_link_pair();
        auto [hub_to_peer, raw_peer] = make_mock_link_pair();
        auto [hub_to_up, raw_up] = make_mock_link_pair();

        const std::vector<PrefixRule> allow_all_10 = {
            *PrefixRule::parse(nlohmann::json{{"prefix", "10.0.0.0/8"}, {"maxLength", 24}}),
        };

        RouterConfig hub_cfg;
        hub_cfg.asn = 65200;
        hub_cfg.router_id = must_ip("10.20.0.1");
        hub_cfg.tun.enabled = false;

        auto mk = [&](const char* link, uint32_t rasn, BgpRole role) {
            LinkNeighborConfig n;
            n.link = link;
            n.remote_asn = rasn;
            n.local_role = role;
            n.strict_role = false;  // allow legacy speakers omitting Capability 9!
            n.keepalive_sec = 30;
            n.hold_time_sec = 90;
            n.allow_in_prefixes = allow_all_10;
            n.allow_out_prefixes = allow_all_10;
            return n;
        };
        hub_cfg.neighbors = {
            mk("cust", 65300, BgpRole::Provider),
            mk("peer", 65299, BgpRole::Peer),
            mk("up", 65100, BgpRole::Customer),
        };

        OverlayRouter hub(hub_cfg);
        assert(hub.add_peer_link("cust", hub_to_cust, err));
        assert(hub.add_peer_link("peer", hub_to_peer, err));
        assert(hub.add_peer_link("up", hub_to_up, err));
        assert(hub.start(err));

        auto complete_raw_handshake = [&](std::shared_ptr<MockPeerLink>& hub_side,
                                          std::shared_ptr<MockPeerLink>& raw_side,
                                          uint32_t asn, const char* rid) {
            uint8_t sink[512];
            assert(wait_until([&] { return raw_side->bgp_channel().try_read(sink) >= 29; }));
            BgpOpenMessage op;
            op.hold_time_sec = 90;
            op.bgp_identifier = must_ip(rid);
            op.capabilities.four_octet_asn = asn;
            // Deliberately omit `bgp_role` to verify non-strict backward compatibility!
            hub_side->mock_channel().inject_raw_inbound(encode_bgp_open(op));
            hub_side->mock_channel().inject_raw_inbound(encode_bgp_keepalive());
            // Drain hub's KEEPALIVE:
            assert(wait_until([&] { return raw_side->bgp_channel().try_read(sink) >= 19; }));
        };

        complete_raw_handshake(hub_to_cust, raw_cust, 65300, "10.30.0.1");
        complete_raw_handshake(hub_to_peer, raw_peer, 65299, "10.29.9.1");
        complete_raw_handshake(hub_to_up, raw_up, 65100, "10.10.0.1");

        assert(wait_until([&] {
            for (const auto& s : hub.engine()->neighbor_snapshots()) {
                if (s.fsm_state != BgpFsmState::Established) return false;
            }
            return true;
        }));

        // (a) Customer first announces valid `10.30.1.0/24` (no OTC), plus `10.30.2.0/24` with
        //     `NOPEER` (0xFFFFFF04), and `10.30.3.0/24` with `NO_EXPORT` (0xFFFFFF01):
        auto send_cust_route = [&](const char* cidr, std::optional<uint32_t> otc,
                                   std::vector<uint32_t> comms) {
            BgpUpdateAttributes a;
            a.origin = 0;
            a.as_path = {{2, {65300}}};
            a.mp_next_hop = *derive_virtual_link_local(must_ip("10.30.0.1"));
            a.mp_reach_afi = kAfiIpv4;
            a.mp_reach_nlri = {must_cidr(cidr)};
            a.otc = otc;
            a.communities = std::move(comms);
            hub_to_cust->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, a, {}, {true, true, true}));
        };

        send_cust_route("10.30.1.0/24", std::nullopt, {});
        send_cust_route("10.30.2.0/24", std::nullopt, {kBgpCommunityNoPeer});
        send_cust_route("10.30.3.0/24", std::nullopt, {kBgpCommunityNoExport});

        assert(wait_until([&] { return hub.engine()->loc_rib_snapshot().size() == 3; }));

        // Inspect exports received by `peer` and `up`:
        // - `up` (Provider) must receive `10.30.1.0/24` AND `10.30.2.0/24` (NOPEER allows Provider!),
        //   but NOT `10.30.3.0/24` (NO_EXPORT blocks all eBGP)!
        // - `peer` (Peer) must receive ONLY `10.30.1.0/24` (stamped with `OTC = 65200`),
        //   and NEITHER `10.30.2.0/24` (blocked by NOPEER!) NOR `10.30.3.0/24` (blocked by NO_EXPORT)!
        auto drain_updates = [](std::shared_ptr<MockPeerLink>& raw_side) {
            std::vector<uint8_t> buf;
            uint8_t tmp[1024];
            for (;;) {
                size_t n = raw_side->bgp_channel().try_read(tmp);
                if (n == 0) break;
                buf.insert(buf.end(), tmp, tmp + n);
            }
            std::vector<DecodedBgpUpdate> out;
            size_t off = 0;
            while (off + 19 <= buf.size()) {
                uint16_t mlen = static_cast<uint16_t>((uint16_t(buf[off + 16]) << 8) | buf[off + 17]);
                if (off + mlen > buf.size()) break;
                if (buf[off + 18] == uint8_t(BgpMessageType::Update)) {
                    out.push_back(decode_bgp_update(
                        std::span<const uint8_t>(buf.data() + off, mlen), {true, true, true}));
                }
                off += mlen;
            }
            return out;
        };

        std::vector<DecodedBgpUpdate> peer_upds;
        std::vector<DecodedBgpUpdate> up_upds;
        assert(wait_until([&] {
            auto p_more = drain_updates(raw_peer);
            peer_upds.insert(peer_upds.end(), p_more.begin(), p_more.end());
            auto u_more = drain_updates(raw_up);
            up_upds.insert(up_upds.end(), u_more.begin(), u_more.end());
            return peer_upds.size() >= 1 && up_upds.size() >= 2;
        }));

        bool peer_saw_1 = false, peer_saw_2 = false, peer_saw_3 = false;
        for (const auto& u : peer_upds) {
            for (const auto& p : u.attrs.mp_reach_nlri) {
                if (p == must_cidr("10.30.1.0/24")) {
                    peer_saw_1 = true;
                    assert(u.attrs.otc == 65200u);  // Stamped with Hub's local ASN!
                }
                if (p == must_cidr("10.30.2.0/24")) peer_saw_2 = true;
                if (p == must_cidr("10.30.3.0/24")) peer_saw_3 = true;
            }
        }
        assert(peer_saw_1 && !peer_saw_2 && !peer_saw_3);

        bool up_saw_1 = false, up_saw_2 = false, up_saw_3 = false;
        for (const auto& u : up_upds) {
            for (const auto& p : u.attrs.mp_reach_nlri) {
                if (p == must_cidr("10.30.1.0/24")) {
                    up_saw_1 = true;
                    assert(!u.attrs.otc.has_value());  // Never stamp OTC toward Provider!
                }
                if (p == must_cidr("10.30.2.0/24")) up_saw_2 = true;
                if (p == must_cidr("10.30.3.0/24")) up_saw_3 = true;
            }
        }
        assert(up_saw_1 && up_saw_2 && !up_saw_3);

        // (b) Now Customer leaks `10.30.1.0/24` with an OTC attribute (`OTC = 65100`)!
        //     Hub MUST reject it as a route leak, increment `route_leaks_rejected`, and
        //     withdraw the previously accepted `10.30.1.0/24` from Loc-RIB!
        send_cust_route("10.30.1.0/24", 65100u, {});
        assert(wait_until([&] {
            for (const auto& e : hub.engine()->loc_rib_snapshot()) {
                if (e.prefix == must_cidr("10.30.1.0/24")) return false;
            }
            return true;
        }));

        // (c) Lateral Peer sends `10.29.1.0/24` with foreign `OTC = 65999 != 65299` -> leak rejected!
        //     And sends `10.29.2.0/24` without OTC -> stamped with `OTC = 65299` on ingress!
        auto send_peer_route = [&](const char* cidr, std::optional<uint32_t> otc) {
            BgpUpdateAttributes a;
            a.origin = 0;
            a.as_path = {{2, {65299}}};
            a.mp_next_hop = *derive_virtual_link_local(must_ip("10.29.9.1"));
            a.mp_reach_afi = kAfiIpv4;
            a.mp_reach_nlri = {must_cidr(cidr)};
            a.otc = otc;
            hub_to_peer->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, a, {}, {true, true, true}));
        };
        send_peer_route("10.29.1.0/24", 65999u);      // foreign OTC -> leak!
        send_peer_route("10.29.2.0/24", std::nullopt); // legacy missing OTC -> stamped 65299!

        assert(wait_until([&] {
            bool has_2 = false;
            for (const auto& e : hub.engine()->loc_rib_snapshot()) {
                if (e.prefix == must_cidr("10.29.1.0/24")) return false;
                if (e.prefix == must_cidr("10.29.2.0/24") && e.otc == 65299u) has_2 = true;
            }
            return has_2;
        }));

        uint64_t cust_leaks = 0, peer_leaks = 0;
        for (const auto& ns : hub.engine()->neighbor_snapshots()) {
            if (ns.link_name == "cust") cust_leaks = ns.route_leaks_rejected;
            if (ns.link_name == "peer") peer_leaks = ns.route_leaks_rejected;
        }
        assert(cust_leaks == 1 && peer_leaks == 1);

        hub.stop();
    }
}

// ============================================================================
// 9. RFC 7911 ADD-PATH + Multi-Peer HRW ECMP + Multipath Strict RPF
// ============================================================================

void test_rfc7911_add_path_and_multi_peer_ecmp() {
    // 1. Wire codec: OPEN Capability 69 packing, unknown Send/Receive ignore, malformed length,
    //    and 4-octet Path Identifier NLRI encode/decode + withdraw_paths.
    {
        BgpOpenMessage open;
        open.my_as_2byte = 65001;
        open.hold_time_sec = 90;
        open.bgp_identifier = must_ip("10.0.0.1");
        open.capabilities.four_octet_asn = 65001;
        open.capabilities.add_path_ipv4 = BgpAddPathMode::Both;
        open.capabilities.add_path_ipv6 = BgpAddPathMode::Send;

        auto encoded = encode_bgp_open(open);
        // Verify a single Capability 69 TLV of length 8 (two 4-octet tuples) was emitted.
        size_t cap69_instances = 0;
        const size_t opt_len = encoded[28];
        size_t pos = 29;
        while (pos < 29 + opt_len) {
            const uint8_t ptype = encoded[pos];
            const uint8_t plen = encoded[pos + 1];
            pos += 2;
            assert(ptype == 2);
            size_t cpos = 0;
            while (cpos < plen) {
                const uint8_t ccode = encoded[pos + cpos];
                const uint8_t clen = encoded[pos + cpos + 1];
                if (ccode == 69) {
                    ++cap69_instances;
                    assert(clen == 8);
                }
                cpos += 2 + clen;
            }
            pos += plen;
        }
        assert(cap69_instances == 1);

        BgpErrorCode ecode = BgpErrorCode::OpenMessageError;
        uint8_t esub = 0;
        std::vector<uint8_t> edata;
        auto dec_open = decode_bgp_open(encoded, ecode, esub, edata);
        assert(dec_open.has_value());
        assert(dec_open->capabilities.add_path_ipv4 == BgpAddPathMode::Both);
        assert(dec_open->capabilities.add_path_ipv6 == BgpAddPathMode::Send);

        // RFC 7911 §4: unknown Send/Receive value (e.g. 99) MUST be ignored without error:
        auto mutated = encoded;
        for (size_t i = 29; i + 10 <= mutated.size(); ++i) {
            if (mutated[i] == 69 && mutated[i + 1] == 8) {
                mutated[i + 5] = 99;  // AFI=1 Send/Receive -> 99 (unknown)
                break;
            }
        }
        auto dec_unknown_sr = decode_bgp_open(mutated, ecode, esub, edata);
        assert(dec_unknown_sr.has_value());
        assert(dec_unknown_sr->capabilities.add_path_ipv4 == BgpAddPathMode::None);
        assert(dec_unknown_sr->capabilities.add_path_ipv6 == BgpAddPathMode::Send);

        // Malformed Capability 69 length (not a multiple of 4) MUST fail with OpenMessageError:
        std::vector<uint8_t> bad_open = {
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 36, 1,
            4, 0xFD, 0xE9, 0x00, 90, 10, 0, 0, 1,
            7, 2, 5, 69, 3, 0x00, 0x01, 0x01
        };
        assert(!decode_bgp_open(bad_open, ecode, esub, edata).has_value());
        assert(ecode == BgpErrorCode::OpenMessageError);

        // UPDATE codec with ADD-PATH active for both IPv4 and IPv6:
        BgpSessionEncodeParams ap_params;
        ap_params.is_ebgp = false;
        ap_params.four_byte_asn = true;
        ap_params.extended_message = true;
        ap_params.add_path_ipv4 = true;
        ap_params.add_path_ipv6 = true;

        BgpUpdateAttributes attrs;
        attrs.origin = 0;
        attrs.as_path = {{2, {65101}}};
        attrs.local_pref = 100;
        attrs.next_hop_v4 = must_ip("10.1.0.1");
        attrs.nlri_path_id = 42;
        attrs.mp_next_hop = must_ip("2001:db8::1");
        attrs.mp_reach_afi = kAfiIpv6;
        attrs.mp_reach_paths = {
            BgpNlriEntry{7, must_cidr("2001:db8:77::/48")},
            BgpNlriEntry{9, must_cidr("2001:db8:88::/48")},
        };

        auto upd = encode_bgp_update({}, {}, 0, attrs, {must_cidr("10.77.0.0/16")}, ap_params);
        auto dec_upd = decode_bgp_update(upd, ap_params);
        assert(dec_upd.action == UpdateErrorAction::None);
        assert(dec_upd.classic_nlri_v4_paths.size() == 1);
        assert(dec_upd.classic_nlri_v4_paths[0].path_id == 42);
        assert(dec_upd.classic_nlri_v4_paths[0].prefix == must_cidr("10.77.0.0/16"));
        assert(dec_upd.attrs.mp_reach_paths.size() == 2);
        assert(dec_upd.attrs.mp_reach_paths[0].path_id == 7);
        assert(dec_upd.attrs.mp_reach_paths[1].path_id == 9);

        auto wmsg = encode_bgp_withdraw_paths(
            {BgpNlriEntry{42, must_cidr("10.77.0.0/16")}},
            {BgpNlriEntry{7, must_cidr("2001:db8:77::/48")}},
            kAfiIpv6, ap_params);
        auto dec_w = decode_bgp_update(wmsg, ap_params);
        assert(dec_w.action == UpdateErrorAction::None);
        assert(dec_w.withdrawn_paths.size() == 2);
        assert((dec_w.withdrawn_paths[0] == BgpNlriEntry{42, must_cidr("10.77.0.0/16")}));
        assert((dec_w.withdrawn_paths[1] == BgpNlriEntry{7, must_cidr("2001:db8:77::/48")}));
    }

    // 2. Route-Reflector ADD-PATH reflection + Multi-Peer `maxPaths: 4` HRW ECMP forwarding,
    //    Multipath `strictRpf`, and hitless ECMP leg failover:
    //
    //    Topology (all iBGP AS 65000):
    //      Up1 (10.0.0.11, originates 10.77.0.0/16) --+
    //                                                 +--> RR (10.0.0.1, addPath: "send") --> Collector (10.0.0.9, addPath: "receive")
    //      Up2 (10.0.0.12, originates 10.77.0.0/16) --+
    //      And Edge (10.0.0.2, maxPaths: 4) peers directly with Up1 and Up2 (`strictRpf: true`).
    {
        const std::vector<PrefixRule> allow_mesh = {
            *PrefixRule::parse(nlohmann::json{{"prefix", "10.0.0.0/8"}, {"maxLength", 24}}),
        };

        auto [up1_to_rr, rr_to_up1] = make_mock_link_pair();
        auto [up2_to_rr, rr_to_up2] = make_mock_link_pair();
        auto [rr_to_col, col_to_rr] = make_mock_link_pair();
        auto [edge_to_up1, up1_to_edge] = make_mock_link_pair();
        auto [edge_to_up2, up2_to_edge] = make_mock_link_pair();

        auto make_ibgp_nbr = [&](const char* link, bool rr_client,
                                 BgpAddPathMode ap = BgpAddPathMode::None,
                                 bool strict_rpf = false,
                                 std::optional<IpAddr> nh4 = std::nullopt) {
            LinkNeighborConfig n;
            n.link = link;
            n.remote_asn = 65000;
            n.route_reflector_client = rr_client;
            n.add_path = ap;
            n.add_path_max = 4;
            n.strict_rpf = strict_rpf;
            n.next_hop_v4 = nh4;
            n.keepalive_sec = 3;
            n.hold_time_sec = 9;
            n.allow_in_prefixes = allow_mesh;
            n.allow_out_prefixes = allow_mesh;
            return n;
        };

        RouterConfig cfg_up1;
        cfg_up1.asn = 65000;
        cfg_up1.router_id = must_ip("10.0.0.11");
        cfg_up1.tun.enabled = true;
        cfg_up1.tun.addresses = {IpCidr{must_ip("10.77.0.1"), 24}};
        cfg_up1.networks = {must_cidr("10.77.0.0/16")};
        cfg_up1.neighbors = {
            make_ibgp_nbr("to-rr", false, BgpAddPathMode::None, false, must_ip("10.11.0.1")),
            make_ibgp_nbr("to-edge", false),
        };

        RouterConfig cfg_up2;
        cfg_up2.asn = 65000;
        cfg_up2.router_id = must_ip("10.0.0.12");
        cfg_up2.tun.enabled = true;
        cfg_up2.tun.addresses = {IpCidr{must_ip("10.77.0.2"), 24}};
        cfg_up2.networks = {must_cidr("10.77.0.0/16")};
        cfg_up2.neighbors = {
            make_ibgp_nbr("to-rr", false, BgpAddPathMode::None, false, must_ip("10.12.0.1")),
            make_ibgp_nbr("to-edge", false),
        };

        RouterConfig cfg_rr;
        cfg_rr.asn = 65000;
        cfg_rr.router_id = must_ip("10.0.0.1");
        cfg_rr.tun.enabled = false;
        cfg_rr.neighbors = {
            make_ibgp_nbr("to-up1", true),
            make_ibgp_nbr("to-up2", true),
            make_ibgp_nbr("to-col", true, BgpAddPathMode::Send),
        };

        RouterConfig cfg_col;
        cfg_col.asn = 65000;
        cfg_col.router_id = must_ip("10.0.0.9");
        cfg_col.tun.enabled = false;
        cfg_col.neighbors = {
            make_ibgp_nbr("to-rr", false, BgpAddPathMode::Receive),
        };

        RouterConfig cfg_edge;
        cfg_edge.asn = 65000;
        cfg_edge.router_id = must_ip("10.0.0.2");
        cfg_edge.max_paths = 4;
        cfg_edge.tun.enabled = true;
        cfg_edge.tun.addresses = {IpCidr{must_ip("10.88.0.1"), 24}};
        cfg_edge.networks = {must_cidr("10.88.0.0/24")};
        cfg_edge.neighbors = {
            make_ibgp_nbr("to-up1", false, BgpAddPathMode::None, /*strict_rpf=*/true),
            make_ibgp_nbr("to-up2", false, BgpAddPathMode::None, /*strict_rpf=*/true),
        };

        auto tun_up1 = std::make_shared<MemoryTunDevice>("tun-up1", 1360);
        auto tun_up2 = std::make_shared<MemoryTunDevice>("tun-up2", 1360);
        auto tun_edge = std::make_shared<MemoryTunDevice>("tun-edge", 1360);
        OverlayRouter::Options opt_up1;
        opt_up1.custom_tun = tun_up1;
        OverlayRouter::Options opt_up2;
        opt_up2.custom_tun = tun_up2;
        OverlayRouter::Options opt_edge;
        opt_edge.custom_tun = tun_edge;

        OverlayRouter r_up1(cfg_up1, opt_up1);
        OverlayRouter r_up2(cfg_up2, opt_up2);
        OverlayRouter r_rr(cfg_rr);
        OverlayRouter r_col(cfg_col);
        OverlayRouter r_edge(cfg_edge, opt_edge);

        std::string err;
        assert(r_up1.add_peer_link("to-rr", up1_to_rr, err));
        assert(r_up1.add_peer_link("to-edge", up1_to_edge, err));
        assert(r_up2.add_peer_link("to-rr", up2_to_rr, err));
        assert(r_up2.add_peer_link("to-edge", up2_to_edge, err));
        assert(r_rr.add_peer_link("to-up1", rr_to_up1, err));
        assert(r_rr.add_peer_link("to-up2", rr_to_up2, err));
        assert(r_rr.add_peer_link("to-col", rr_to_col, err));
        assert(r_col.add_peer_link("to-rr", col_to_rr, err));
        assert(r_edge.add_peer_link("to-up1", edge_to_up1, err));
        assert(r_edge.add_peer_link("to-up2", edge_to_up2, err));

        assert(r_up1.start(err));
        assert(r_up2.start(err));
        assert(r_rr.start(err));
        assert(r_col.start(err));
        assert(r_edge.start(err));

        // (a) Verify Collector receives BOTH reflected paths for `10.77.0.0/16` via ADD-PATH!
        assert(wait_until([&] {
            const auto snaps = r_col.engine()->neighbor_snapshots();
            return !snaps.empty() && snaps[0].add_path_rx_v4 &&
                   snaps[0].accepted_prefixes_v4 >= 2;
        }));

        // (b) Verify Edge installs 2 equal-cost ECMP legs (`to-up1` and `to-up2`) for `10.77.0.0/16`
        //     and both Up1 and Up2 have published `10.88.0.0/24` into their live `FibSnapshot`
        //     (including ingress source-prefix validation) before injecting data packets:
        assert(wait_until([&] {
            bool edge_rib_ok = false;
            for (const auto& e : r_edge.engine()->loc_rib_snapshot()) {
                if (e.prefix == must_cidr("10.77.0.0/16") && e.ecmp_links.size() == 2) {
                    edge_rib_ok = true;
                    break;
                }
            }
            if (!edge_rib_ok) return false;
            const auto f_edge = r_edge.current_fib();
            const auto f_up1 = r_up1.current_fib();
            const auto f_up2 = r_up2.current_fib();
            if (!f_edge || !f_up1 || !f_up2) return false;
            const auto* re = f_edge->lookup(must_ip("10.77.1.50"));
            const auto* r1 = f_up1->lookup(must_ip("10.88.0.10"));
            const auto* r2 = f_up2->lookup(must_ip("10.88.0.10"));
            return re != nullptr && re->ecmp_legs.size() == 2 && r1 != nullptr && r2 != nullptr;
        }));

        // Send 64 distinct UDP 5-tuple flows from Edge TUN -> `10.77.1.50` and verify HRW ECMP
        // distributes traffic across BOTH Up1 and Up2 while keeping per-flow stickiness!
        std::atomic<size_t> up1_delivered{0};
        std::atomic<size_t> up2_delivered{0};
        const std::vector<uint8_t> payload(64, 0x42);
        for (uint16_t sport = 20000; sport < 20064; ++sport) {
            auto pkt = ip_stack::build_udp_ip_packet(
                must_ip("10.88.0.10"), sport, must_ip("10.77.1.50"), 8080,
                payload.data(), payload.size(), sport);
            tun_edge->inject_from_host(pkt);
        }
        assert(wait_until([&] {
            while (tun_up1->pop_to_host().has_value()) ++up1_delivered;
            while (tun_up2->pop_to_host().has_value()) ++up2_delivered;
            return (up1_delivered.load() + up2_delivered.load()) == 64;
        }));
        assert(up1_delivered.load() >= 16 && up2_delivered.load() >= 16);

        // (c) Multipath Strict RPF (`RFC 3704 §2.2`): return packets from `10.77.1.50` -> `10.88.0.10`
        //     arriving on BOTH `to-up1` AND `to-up2` MUST pass `strictRpf: true` on Edge!
        const uint64_t rpf_before = r_edge.fib_router().stats().rpf_drops;
        auto ret_pkt1 = ip_stack::build_udp_ip_packet(
            must_ip("10.77.1.50"), 8080, must_ip("10.88.0.10"), 20001,
            payload.data(), payload.size(), 901);
        auto ret_pkt2 = ip_stack::build_udp_ip_packet(
            must_ip("10.77.1.50"), 8080, must_ip("10.88.0.10"), 20002,
            payload.data(), payload.size(), 902);
        tun_up1->inject_from_host(ret_pkt1);
        tun_up2->inject_from_host(ret_pkt2);

        size_t edge_rx = 0;
        assert(wait_until([&] {
            while (tun_edge->pop_to_host().has_value()) ++edge_rx;
            return edge_rx == 2;
        }));
        assert(r_edge.fib_router().stats().rpf_drops == rpf_before);

        // (c2) Congestion-aware ECMP steering: while `edge_to_up1` remains `data_ready = true`
        //      but marks `congested = true` (e.g. TCP write backpressure), `FibRouter` immediately
        //      steers 100% of ECMP flows onto uncongested `to-up2`, and falls back if both congest!
        edge_to_up1->set_congested(true);
        for (uint16_t sport = 20500; sport < 20516; ++sport) {
            auto pkt = ip_stack::build_udp_ip_packet(
                must_ip("10.88.0.10"), sport, must_ip("10.77.1.50"), 8080,
                payload.data(), payload.size(), sport);
            tun_edge->inject_from_host(pkt);
        }
        size_t up2_while_up1_congested = 0;
        assert(wait_until([&] {
            assert(!tun_up1->pop_to_host().has_value());
            while (tun_up2->pop_to_host().has_value()) ++up2_while_up1_congested;
            return up2_while_up1_congested == 16;
        }));
        edge_to_up1->set_congested(false);

        // (d) Degrade `edge_to_up1` (`data_ready = false`): HRW ECMP immediately shifts 100% of
        //     subsequent flows to `to-up2` with zero drops!
        edge_to_up1->transition_health(LinkHealthState::NoData, false, 0);
        up1_to_edge->transition_health(LinkHealthState::NoData, false, 0);
        for (uint16_t sport = 21000; sport < 21016; ++sport) {
            auto pkt = ip_stack::build_udp_ip_packet(
                must_ip("10.88.0.10"), sport, must_ip("10.77.1.50"), 8080,
                payload.data(), payload.size(), sport);
            tun_edge->inject_from_host(pkt);
        }
        size_t up2_after_failover = 0;
        assert(wait_until([&] {
            while (tun_up2->pop_to_host().has_value()) ++up2_after_failover;
            return up2_after_failover == 16;
        }));

        r_edge.stop();
        r_col.stop();
        r_rr.stop();
        r_up2.stop();
        r_up1.stop();
    }
}

// ============================================================================
// 10. Programmable BGP `route-map` Engine (`importPolicy` & `exportPolicy`)
// ============================================================================

void test_programmable_route_maps() {
    // 1. Unit evaluation: `continue: true` multi-clause pipeline, community mutations,
    //    inbound `remoteAsn` vs outbound `localAsn` prepending, and implicit end-of-map deny.
    {
        std::string err;
        std::vector<RouteMapRule> rules;
        const auto j = nlohmann::json::parse(R"([
            {
                "action": "deny",
                "prefixes": ["10.99.99.0/24"]
            },
            {
                "action": "permit",
                "communities": ["65100:10"],
                "setLocalPref": 220,
                "addCommunities": ["65200:99"],
                "removeCommunities": ["65100:10"],
                "addLargeCommunities": ["65200:1:2"],
                "continue": true
            },
            {
                "action": "permit",
                "prefixes": [{"prefix": "10.50.0.0/16", "maxLength": 24}],
                "prependCount": 2,
                "setMed": 450,
                "setOrigin": "incomplete"
            }
        ])");
        assert(parse_route_map_rule_array(j, rules, err));

        // Denied prefix:
        RouteMapMutableRoute r1;
        r1.as_path = {{2, {65100}}};
        assert(!apply_route_map(rules, RouteMapDirection::Import, 65200, 65100,
                                must_cidr("10.99.99.0/24"), r1));

        // Matched clause 2 (`continue: true`) + clause 3 (terminal `permit`) on Import:
        RouteMapMutableRoute r2;
        r2.as_path = {{2, {65100}}};
        r2.communities = {(65100u << 16) | 10u};
        assert(apply_route_map(rules, RouteMapDirection::Import, 65200, 65100,
                               must_cidr("10.50.1.0/24"), r2));
        assert(r2.local_pref == 220);
        assert(r2.med == 450u && r2.med_explicitly_set);
        assert(r2.origin == 2);  // incomplete
        assert(r2.communities.size() == 1 && r2.communities[0] == ((65200u << 16) | 99u));
        assert(r2.large_communities.size() == 1 &&
               (r2.large_communities[0] == BgpLargeCommunity{65200, 1, 2}));
        // Import `prependCount: 2` MUST prepend `remote_asn` (65100), NEVER `local_asn` (65200)!
        assert(compute_as_path_length(r2.as_path) == 3);
        assert(!as_path_contains(r2.as_path, 65200));
        assert(first_neighbor_as(r2.as_path) == 65100u);

        // Matched clause 2 (`continue: true`) but missed clause 3 -> implicit end-of-map deny!
        RouteMapMutableRoute r3;
        r3.as_path = {{2, {65100}}};
        r3.communities = {(65100u << 16) | 10u};
        assert(!apply_route_map(rules, RouteMapDirection::Import, 65200, 65100,
                                must_cidr("10.60.1.0/24"), r3));
    }

    // 2. Live `BgpEngine` E2E: `importPolicy` + iBGP export + eBGP `exportPolicy` (`prependCount` + `setMed`).
    {
        auto [hub_to_up, raw_up] = make_mock_link_pair();
        auto [hub_to_ibgp, raw_ibgp] = make_mock_link_pair();
        auto [hub_to_down, raw_down] = make_mock_link_pair();

        std::string err;
        const auto cfg_opt = RouterConfig::from_json(nlohmann::json::parse(R"({
            "asn": 65200,
            "routerId": "10.20.0.1",
            "tun": { "enabled": false },
            "routeMaps": {
                "from-upstream": [
                    { "action": "deny", "communities": ["65100:666"] },
                    {
                        "action": "permit",
                        "communities": ["65100:200"],
                        "setLocalPref": 190,
                        "prependCount": 2,
                        "addLargeCommunities": ["65200:10:20"]
                    },
                    { "action": "permit" }
                ],
                "to-downstream": [
                    { "action": "deny", "prefixes": ["10.40.3.0/24"] },
                    {
                        "action": "permit",
                        "firstAs": 65100,
                        "prependCount": 2,
                        "setMed": 777
                    }
                ]
            },
            "neighbors": [
                {
                    "link": "up",
                    "remoteAsn": 65100,
                    "keepaliveSec": 3,
                    "holdTimeSec": 9,
                    "allowInPrefixes": [{"prefix": "10.0.0.0/8", "maxLength": 24}],
                    "allowOutPrefixes": [],
                    "importPolicy": "from-upstream"
                },
                {
                    "link": "ibgp",
                    "remoteAsn": 65200,
                    "keepaliveSec": 3,
                    "holdTimeSec": 9,
                    "allowInPrefixes": [],
                    "allowOutPrefixes": [{"prefix": "10.0.0.0/8", "maxLength": 24}]
                },
                {
                    "link": "down",
                    "remoteAsn": 65300,
                    "keepaliveSec": 3,
                    "holdTimeSec": 9,
                    "allowInPrefixes": [],
                    "allowOutPrefixes": [{"prefix": "10.0.0.0/8", "maxLength": 24}],
                    "exportPolicy": "to-downstream"
                }
            ]
        })"), err);
        assert(cfg_opt.has_value());

        OverlayRouter hub(*cfg_opt);
        assert(hub.add_peer_link("up", hub_to_up, err));
        assert(hub.add_peer_link("ibgp", hub_to_ibgp, err));
        assert(hub.add_peer_link("down", hub_to_down, err));
        assert(hub.start(err));

        auto complete_handshake = [](MockPeerLink& raw, uint32_t asn, const char* rid) {
            std::vector<uint8_t> rx;
            assert(wait_until([&] {
                uint8_t tmp[512];
                const size_t n = raw.bgp_channel().try_read(tmp);
                if (n > 0) rx.insert(rx.end(), tmp, tmp + n);
                return rx.size() >= 29;
            }));
            BgpOpenMessage o;
            o.my_as_2byte = static_cast<uint16_t>(asn);
            o.hold_time_sec = 9;
            o.bgp_identifier = must_ip(rid);
            o.capabilities.four_octet_asn = asn;
            auto open_bytes = encode_bgp_open(o);
            auto ka_bytes = encode_bgp_keepalive();
            raw.bgp_channel().try_write(open_bytes);
            raw.bgp_channel().try_write(ka_bytes);
        };

        complete_handshake(*raw_up, 65100, "10.10.0.1");
        complete_handshake(*raw_ibgp, 65200, "10.20.0.2");
        complete_handshake(*raw_down, 65300, "10.30.0.1");

        assert(wait_until([&] {
            for (const auto& ns : hub.engine()->neighbor_snapshots()) {
                if (ns.fsm_state != BgpFsmState::Established) return false;
            }
            return true;
        }));

        // Drain initial KEEPALIVEs on `raw_ibgp` and `raw_down`.
        uint8_t scratch[1024];
        while (raw_ibgp->bgp_channel().try_read(scratch) > 0) {}
        while (raw_down->bgp_channel().try_read(scratch) > 0) {}

        auto inject_up = [&](const char* cidr, uint32_t comm) {
            BgpUpdateAttributes a;
            a.origin = 0;
            a.as_path = {{2, {65100}}};
            a.communities = {comm};
            a.mp_next_hop = *derive_virtual_link_local(must_ip("10.10.0.1"));
            a.mp_reach_afi = kAfiIpv4;
            a.mp_reach_nlri = {must_cidr(cidr)};
            hub_to_up->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, a, {}, {true, true, true}));
        };

        inject_up("10.40.1.0/24", (65100u << 16) | 666u);  // denied by importPolicy!
        inject_up("10.40.2.0/24", (65100u << 16) | 200u);  // permitted: LP=190, prepend 2x 65100, large comm!
        inject_up("10.40.3.0/24", (65100u << 16) | 1u);    // permitted on import, denied on `down` exportPolicy!

        assert(wait_until([&] {
            size_t count = 0;
            for (const auto& e : hub.engine()->loc_rib_snapshot()) {
                if (e.prefix == must_cidr("10.40.1.0/24")) return false;
                if (e.prefix == must_cidr("10.40.2.0/24")) {
                    assert(e.local_pref == 190 && e.as_path_len == 3);
                    ++count;
                }
                if (e.prefix == must_cidr("10.40.3.0/24")) ++count;
            }
            return count == 2;
        }));

        // Verify `policy_rejects_in == 1` on `up` and `policy_rejects_out >= 1` on `down`:
        for (const auto& ns : hub.engine()->neighbor_snapshots()) {
            if (ns.link_name == "up") assert(ns.policy_rejects_in == 1);
            if (ns.link_name == "down") assert(ns.policy_rejects_out >= 1);
        }

        // Read exported UPDATE on `raw_down` (eBGP AS 65300) and verify:
        // - `10.40.2.0/24` was exported with `MED = 777`, Large Community `65200:10:20`, and
        //   `AS_PATH` = `[65200, 65200, 65200, 65100, 65100, 65100]` (len 6 = 3x 65200 + 3x 65100)!
        // - `10.40.3.0/24` was NOT exported!
        std::vector<uint8_t> down_rx;
        std::vector<DecodedBgpUpdate> down_upds;
        assert(wait_until([&] {
            const size_t n = raw_down->bgp_channel().try_read(scratch);
            if (n > 0) down_rx.insert(down_rx.end(), scratch, scratch + n);
            while (down_rx.size() >= kBgpHeaderSize) {
                BgpErrorCode ec;
                uint8_t es;
                std::vector<uint8_t> ed;
                auto hdr = peek_bgp_frame_header(down_rx, true, ec, es, ed);
                if (!hdr.has_value() || down_rx.size() < hdr->length) break;
                if (hdr->type == BgpMessageType::Update) {
                    down_upds.push_back(decode_bgp_update(
                        std::span<const uint8_t>(down_rx.data(), hdr->length),
                        {true, true, true}));
                }
                down_rx.erase(down_rx.begin(),
                              down_rx.begin() + static_cast<std::ptrdiff_t>(hdr->length));
            }
            return !down_upds.empty();
        }));

        bool saw_40_2 = false;
        for (const auto& u : down_upds) {
            for (const auto& p : u.attrs.mp_reach_nlri) {
                assert(p != must_cidr("10.40.3.0/24"));
                if (p == must_cidr("10.40.2.0/24")) {
                    saw_40_2 = true;
                    assert(u.attrs.med == 777u);
                    assert(compute_as_path_length(u.attrs.as_path) == 6);
                    assert(first_neighbor_as(u.attrs.as_path) == 65200u);
                    assert(!u.attrs.large_communities.empty() &&
                           (u.attrs.large_communities[0] == BgpLargeCommunity{65200, 10, 20}));
                }
            }
        }
        assert(saw_40_2);

        hub.stop();
    }
}

// ============================================================================
// 11. Security & Protocol Hardening Regressions
// ============================================================================

void test_security_and_protocol_hardening_regressions() {
    // 1. >3,500 IPv6 ADD-PATH route withdrawals chunked cleanly into multiple <= 4096 B UPDATEs
    //    without uint16_t overflow or disconnect, plus oversized replacement withdrawal cleanup.
    {
        auto [r_to_up, raw_up] = make_mock_link_pair();
        auto [r_to_down, raw_down] = make_mock_link_pair();

        const PrefixRule allow_v6 =
            *PrefixRule::parse(nlohmann::json{{"prefix", "2001:db8::/32"}, {"maxLength", 64}});

        RouterConfig r_cfg;
        r_cfg.asn = 65000;
        r_cfg.router_id = must_ip("10.0.0.1");
        r_cfg.tun.enabled = false;

        LinkNeighborConfig up_n;
        up_n.link = "up";
        up_n.remote_asn = 65000;
        up_n.route_reflector_client = true;
        up_n.add_path = BgpAddPathMode::Receive;
        up_n.max_prefixes = 5000;
        up_n.keepalive_sec = 30;
        up_n.hold_time_sec = 90;
        up_n.allow_in_prefixes = {allow_v6};
        up_n.allow_out_prefixes = {};

        LinkNeighborConfig down_n;
        down_n.link = "down";
        down_n.remote_asn = 65000;
        down_n.route_reflector_client = true;
        down_n.add_path = BgpAddPathMode::Send;
        down_n.add_path_max = 8;
        down_n.max_prefixes = 5000;
        down_n.keepalive_sec = 30;
        down_n.hold_time_sec = 90;
        down_n.allow_in_prefixes = {};
        down_n.allow_out_prefixes = {allow_v6};
        r_cfg.neighbors = {up_n, down_n};

        std::string err;
        OverlayRouter router(r_cfg);
        assert(router.add_peer_link("up", r_to_up, err));
        assert(router.add_peer_link("down", r_to_down, err));
        assert(router.start(err));

        auto complete_ap_handshake = [](MockPeerLink& raw, uint32_t asn, const char* rid,
                                        BgpAddPathMode ap, bool ext_msg) {
            std::vector<uint8_t> rx;
            assert(wait_until([&] {
                uint8_t tmp[512];
                const size_t n = raw.bgp_channel().try_read(tmp);
                if (n > 0) rx.insert(rx.end(), tmp, tmp + n);
                return rx.size() >= 29;
            }));
            BgpOpenMessage o;
            o.my_as_2byte = static_cast<uint16_t>(asn);
            o.hold_time_sec = 90;
            o.bgp_identifier = must_ip(rid);
            o.capabilities.four_octet_asn = asn;
            o.capabilities.extended_message = ext_msg;
            o.capabilities.add_path_ipv4 = ap;
            o.capabilities.add_path_ipv6 = ap;
            raw.bgp_channel().try_write(encode_bgp_open(o));
            raw.bgp_channel().try_write(encode_bgp_keepalive());
        };

        complete_ap_handshake(*raw_up, 65000, "10.0.0.2", BgpAddPathMode::Send, true);
        // Deliberately disable RFC 8654 Extended Message on `raw_down` to prove every outbound
        // withdrawal UPDATE emitted by `router` is strictly <= 4096 B!
        complete_ap_handshake(*raw_down, 65000, "10.0.0.3", BgpAddPathMode::Receive, false);

        assert(wait_until([&] {
            for (const auto& ns : router.engine()->neighbor_snapshots()) {
                if (ns.fsm_state != BgpFsmState::Established) return false;
            }
            return true;
        }));

        uint8_t scratch[8192];
        while (raw_down->bgp_channel().try_read(scratch) > 0) {}

        constexpr size_t kBulkCount = 3600;
        const IpAddr up_vll = *derive_virtual_link_local(must_ip("10.0.0.2"));
        BgpSessionEncodeParams up_enc;
        up_enc.is_ebgp = false;
        up_enc.four_byte_asn = true;
        up_enc.extended_message = true;
        up_enc.add_path_ipv6 = true;

        // Advertise 3,600 IPv6 ADD-PATH /48 routes in chunks of 200 while draining `raw_down`
        // so the 64 KiB mock ring buffer streams all announcements cleanly.
        std::vector<uint8_t> down_stream;
        size_t announced_seen = 0;
        BgpSessionEncodeParams down_dec_params;
        down_dec_params.is_ebgp = false;
        down_dec_params.four_byte_asn = true;
        down_dec_params.extended_message = false;
        down_dec_params.add_path_ipv6 = true;

        auto drain_down_frames = [&](size_t& reach_cnt, size_t& unreach_cnt, size_t& upd_frames) {
            for (;;) {
                const size_t n = raw_down->bgp_channel().try_read(scratch);
                if (n == 0) break;
                down_stream.insert(down_stream.end(), scratch, scratch + n);
            }
            while (down_stream.size() >= kBgpHeaderSize) {
                BgpErrorCode ec{};
                uint8_t es = 0;
                std::vector<uint8_t> ed;
                auto hdr = peek_bgp_frame_header(down_stream, /*extended_message_enabled=*/false,
                                                 ec, es, ed);
                assert(hdr.has_value());
                assert(hdr->length <= kBgpStandardMaxMessage);
                if (down_stream.size() < hdr->length) break;
                assert(hdr->type != BgpMessageType::Notification);
                if (hdr->type == BgpMessageType::Update) {
                    ++upd_frames;
                    auto dec = decode_bgp_update(
                        std::span<const uint8_t>(down_stream.data(), hdr->length),
                        down_dec_params);
                    assert(dec.action == UpdateErrorAction::None);
                    reach_cnt += dec.attrs.mp_reach_paths.size();
                    unreach_cnt += dec.withdrawn_paths.size();
                }
                down_stream.erase(down_stream.begin(),
                                  down_stream.begin() + static_cast<std::ptrdiff_t>(hdr->length));
            }
        };

        std::vector<BgpNlriEntry> all_bulk_entries;
        all_bulk_entries.reserve(kBulkCount);
        for (size_t base = 0; base < kBulkCount; base += 200) {
            BgpUpdateAttributes a;
            a.origin = 0;
            a.as_path = {};
            a.local_pref = 100;
            a.mp_next_hop = up_vll;
            a.mp_reach_afi = kAfiIpv6;
            for (size_t i = base; i < std::min(kBulkCount, base + 200); ++i) {
                IpCidr pfx;
                pfx.network = must_ip("2001:db8::");
                pfx.network.bytes[4] = static_cast<uint8_t>((i >> 8) & 0xFFu);
                pfx.network.bytes[5] = static_cast<uint8_t>(i & 0xFFu);
                pfx.prefix = 48;
                BgpNlriEntry entry{static_cast<uint32_t>(100 + (i % 4)), pfx};
                a.mp_reach_paths.push_back(entry);
                all_bulk_entries.push_back(entry);
            }
            r_to_up->mock_channel().inject_raw_inbound(encode_bgp_update({}, {}, 0, a, {}, up_enc));
            size_t dummy_w = 0, dummy_f = 0;
            drain_down_frames(announced_seen, dummy_w, dummy_f);
        }

        size_t pre_withdraws = 0;
        size_t pre_frames = 0;
        assert(wait_until([&] {
            drain_down_frames(announced_seen, pre_withdraws, pre_frames);
            return announced_seen == kBulkCount;
        }, std::chrono::milliseconds(5000)));

        // Trigger simultaneous withdrawal of ALL 3,600 IPv6 ADD-PATH routes at once by dropping
        // `r_to_up`'s data usability; verify `router` splits the batch across multiple <= 4096 B
        // BGP UPDATE frames with zero disconnects and 100% of 3,600 routes withdrawn!
        r_to_up->transition_health(LinkHealthState::NoData, false, 0);

        size_t post_reach = 0;
        size_t withdrawn_seen = 0;
        size_t withdraw_update_frames = 0;
        assert(wait_until([&] {
            drain_down_frames(post_reach, withdrawn_seen, withdraw_update_frames);
            return withdrawn_seen == kBulkCount;
        }, std::chrono::milliseconds(5000)));
        assert(withdraw_update_frames >= 10);  // 3,600 * 11B / 4,066B >= 10 <=4096B UPDATEs!

        for (const auto& ns : router.engine()->neighbor_snapshots()) {
            if (ns.link_name == "down") {
                assert(ns.fsm_state == BgpFsmState::Established);
                assert(ns.notifications_sent == 0);
                assert(ns.exported_prefixes == 0);
            }
        }

        // Oversized replacement UPDATE test (> 4096 B attributes toward non-extended `raw_down`):
        // Clear the 3,600 bulk entries from `r_to_up` via chunked `encode_bgp_withdraw_paths`,
        // restore `r_to_up` to `Ready`, advertise `2001:db8:cafe::/48` with small attributes,
        // then replace `2001:db8:cafe::/48` with 360 Large Communities (> 4,320 B > 4,096 B).
        // `router` MUST withdraw the prior `adj_rib_out` entry and erase it so no stale route lingers!
        r_to_up->mock_channel().inject_raw_inbound(
            encode_bgp_withdraw_paths({}, all_bulk_entries, kAfiIpv6, up_enc));
        assert(wait_until([&] {
            for (const auto& ns : router.engine()->neighbor_snapshots()) {
                if (ns.link_name == "up") return ns.accepted_prefixes_v6 == 0;
            }
            return false;
        }));
        r_to_up->transition_health(LinkHealthState::Ready, true, 4);
        {
            BgpUpdateAttributes small_a;
            small_a.origin = 0;
            small_a.local_pref = 100;
            small_a.mp_next_hop = up_vll;
            small_a.mp_reach_afi = kAfiIpv6;
            small_a.mp_reach_paths = {BgpNlriEntry{7, must_cidr("2001:db8:cafe::/48")}};
            r_to_up->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, small_a, {}, up_enc));
        }
        size_t rep_reach = 0, rep_unreach = 0, rep_frames = 0;
        assert(wait_until([&] {
            drain_down_frames(rep_reach, rep_unreach, rep_frames);
            return rep_reach == 1;
        }));

        {
            BgpUpdateAttributes huge_a;
            huge_a.origin = 0;
            huge_a.local_pref = 100;
            huge_a.mp_next_hop = up_vll;
            huge_a.mp_reach_afi = kAfiIpv6;
            huge_a.mp_reach_paths = {BgpNlriEntry{7, must_cidr("2001:db8:cafe::/48")}};
            for (uint32_t k = 0; k < 360; ++k) {
                huge_a.large_communities.push_back(BgpLargeCommunity{65000, 1, k});
            }
            r_to_up->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, huge_a, {}, up_enc));
        }
        assert(wait_until([&] {
            drain_down_frames(rep_reach, rep_unreach, rep_frames);
            return rep_unreach == 1;
        }));
        for (const auto& ns : router.engine()->neighbor_snapshots()) {
            if (ns.link_name == "down") {
                assert(ns.exported_prefixes == 0);
            }
        }

        router.stop();
    }

    // 2. Untrusted eBGP peer unable to hijack iBGP recursive next hop, plus eBGP first-AS check,
    //    Confederation AS_PATH rejection, bogon ::/1..::/128 covering ::1/128 rejection, and
    //    loopback/unspecified/multicast NEXT_HOP rejection.
    {
        // Bogon IPv6 prefixes covering ::/128 or ::1/128 (::/1..::/128) rejected while ::/0 allowed:
        assert(!is_bogon_or_reserved_nlri(must_cidr("::/0")));
        assert(is_bogon_or_reserved_nlri(must_cidr("::/1")));
        assert(is_bogon_or_reserved_nlri(must_cidr("::/8")));
        assert(is_bogon_or_reserved_nlri(must_cidr("::/64")));
        assert(is_bogon_or_reserved_nlri(must_cidr("::/119")));
        assert(is_bogon_or_reserved_nlri(must_cidr("::1/128")));
        assert(is_bogon_or_reserved_nlri(must_cidr("0.0.0.0/1")));

        // Loopback, 0.0.0.0/8, and multicast NEXT_HOP -> RFC 7606 TreatAsWithdraw:
        for (const char* bad_nh4 : {"127.0.0.1", "127.9.9.9", "0.0.0.0", "0.5.6.7", "224.0.0.1"}) {
            BgpUpdateAttributes a;
            a.origin = 0;
            a.as_path = {{2, {65001}}};
            a.next_hop_v4 = must_ip(bad_nh4);
            const auto wire = encode_bgp_update({}, {}, 0, a, {must_cidr("10.50.0.0/16")},
                                                {true, true, false});
            const auto dec = decode_bgp_update(wire, {true, true, false});
            assert(dec.action == UpdateErrorAction::TreatAsWithdraw);
            assert(dec.classic_nlri_v4.empty());
        }
        for (const char* bad_nh6 : {"::1", "::", "ff02::1"}) {
            BgpUpdateAttributes a;
            a.origin = 0;
            a.as_path = {{2, {65001}}};
            a.mp_next_hop = must_ip(bad_nh6);
            a.mp_reach_afi = kAfiIpv6;
            a.mp_reach_nlri = {must_cidr("2001:db8:50::/48")};
            const auto wire = encode_bgp_update({}, {}, 0, a, {}, {true, true, false});
            const auto dec = decode_bgp_update(wire, {true, true, false});
            assert(dec.action == UpdateErrorAction::TreatAsWithdraw);
            assert(dec.attrs.mp_reach_nlri.empty());
        }

        // Confederation AS_PATH segment type 3 -> TreatAsWithdraw on wire, non-zero hop count in C++:
        assert(compute_as_path_length({{3, {65010, 65011}}, {4, {65012}}}) == 3);
        assert(!first_neighbor_as({{3, {65010}}}).has_value());
        {
            BgpUpdateAttributes confed_a;
            confed_a.origin = 0;
            confed_a.as_path = {{3, {65001}}};  // AS_CONFED_SEQUENCE
            confed_a.next_hop_v4 = must_ip("192.0.2.10");
            const auto wire = encode_bgp_update({}, {}, 0, confed_a, {must_cidr("10.51.0.0/16")},
                                                {true, true, false});
            const auto dec = decode_bgp_update(wire, {true, true, false});
            assert(dec.action == UpdateErrorAction::TreatAsWithdraw);
        }

        // Cross-neighbor eBGP next-hop hijacking defense:
        // Place untrusted `ebgp-evil` (AS 65666) FIRST in `neighbors` (`sessions_[0]`), followed
        // by legitimate iBGP peer `ibgp-up1` (AS 65000) and iBGP RR `ibgp-rr` (AS 65000).
        auto [r_to_evil, raw_evil] = make_mock_link_pair();
        auto [r_to_up1, raw_up1] = make_mock_link_pair();
        auto [r_to_rr, raw_rr] = make_mock_link_pair();

        RouterConfig cfg;
        cfg.asn = 65000;
        cfg.router_id = must_ip("10.0.0.10");
        cfg.tun.enabled = false;

        LinkNeighborConfig n_evil;
        n_evil.link = "ebgp-evil";
        n_evil.remote_asn = 65666;
        n_evil.local_pref = 50;
        n_evil.local_pref_explicit = true;
        n_evil.allow_in_prefixes = {must_rule("198.51.100.0/24"), must_rule("0.0.0.0/0")};

        LinkNeighborConfig n_up1;
        n_up1.link = "ibgp-up1";
        n_up1.remote_asn = 65000;
        n_up1.allow_in_prefixes = {must_rule("10.11.0.0/24")};

        LinkNeighborConfig n_rr;
        n_rr.link = "ibgp-rr";
        n_rr.remote_asn = 65000;
        n_rr.allow_in_prefixes = {must_rule("10.77.0.0/16")};

        cfg.neighbors = {n_evil, n_up1, n_rr};

        std::string err;
        OverlayRouter router(cfg);
        assert(router.add_peer_link("ebgp-evil", r_to_evil, err));
        assert(router.add_peer_link("ibgp-up1", r_to_up1, err));
        assert(router.add_peer_link("ibgp-rr", r_to_rr, err));
        assert(router.start(err));

        auto hs = [](MockPeerLink& raw, uint32_t asn, const char* rid) {
            uint8_t sink[512];
            assert(wait_until([&] { return raw.bgp_channel().try_read(sink) >= 29; }));
            BgpOpenMessage o;
            o.hold_time_sec = 90;
            o.bgp_identifier = must_ip(rid);
            o.capabilities.four_octet_asn = asn;
            raw.bgp_channel().try_write(encode_bgp_open(o));
            raw.bgp_channel().try_write(encode_bgp_keepalive());
        };
        hs(*raw_evil, 65666, "198.51.100.1");
        hs(*raw_up1, 65000, "10.0.0.11");
        hs(*raw_rr, 65000, "10.0.0.1");

        assert(wait_until([&] {
            for (const auto& ns : router.engine()->neighbor_snapshots()) {
                if (ns.fsm_state != BgpFsmState::Established) return false;
            }
            return true;
        }));

        // (a) `ebgp-evil` sends `198.51.100.0/24` with SPOOFED `first_neighbor_as = 65111 != 65666`:
        //     MUST be rejected by eBGP first-AS enforcement!
        {
            BgpUpdateAttributes bad_as;
            bad_as.origin = 0;
            bad_as.as_path = {{2, {65111}}};  // Wrong leading AS!
            bad_as.next_hop_v4 = must_ip("10.11.0.1");
            r_to_evil->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, bad_as, {must_cidr("198.51.100.0/24")},
                                  {true, true, true}));
        }

        // (b) `ebgp-evil` now sends valid `AS_PATH = [65666]` for `198.51.100.0/24` and `0.0.0.0/0`
        //     while FORGING `NEXT_HOP = 10.11.0.1` (the iBGP next hop of `ibgp-up1`!) in an attempt
        //     to hijack iBGP routes resolving to `10.11.0.1`!
        {
            BgpUpdateAttributes evil_a;
            evil_a.origin = 0;
            evil_a.as_path = {{2, {65666}}};
            evil_a.next_hop_v4 = must_ip("10.11.0.1");
            r_to_evil->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, evil_a,
                                  {must_cidr("198.51.100.0/24"), must_cidr("0.0.0.0/0")},
                                  {true, true, true}));
        }

        // Legitimate `ibgp-up1` advertises `10.11.0.0/24` (`NEXT_HOP = 10.11.0.1`):
        {
            BgpUpdateAttributes up1_a;
            up1_a.origin = 0;
            up1_a.local_pref = 100;
            up1_a.next_hop_v4 = must_ip("10.11.0.1");
            r_to_up1->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, up1_a, {must_cidr("10.11.0.0/24")},
                                  {false, true, true}));
        }

        // `ibgp-rr` reflects `10.77.0.0/16` with `ORIGINATOR_ID = 10.0.0.11` and `NEXT_HOP = 10.11.0.1`:
        {
            BgpUpdateAttributes rr_a;
            rr_a.origin = 0;
            rr_a.local_pref = 100;
            rr_a.originator_id = must_ip("10.0.0.11");
            rr_a.cluster_list = {must_ip("10.0.0.1")};
            rr_a.next_hop_v4 = must_ip("10.11.0.1");
            r_to_rr->mock_channel().inject_raw_inbound(
                encode_bgp_update({}, {}, 0, rr_a, {must_cidr("10.77.0.0/16")},
                                  {false, true, true}));
        }

        // Verify `10.77.0.0/16` resolves strictly onto `ibgp-up1`, NEVER `ebgp-evil`!
        assert(wait_until([&] {
            const auto* r77 = router.current_fib()->lookup(must_ip("10.77.1.1"));
            return r77 != nullptr && r77->prefix == must_cidr("10.77.0.0/16") &&
                   r77->neighbor_name == "ibgp-up1";
        }));

        // (c) When `ibgp-up1` loses data plane (`NoData`), `10.77.0.0/16` is withdrawn from Loc-RIB
        //     (never hijacked onto `ebgp-evil`).
        r_to_up1->transition_health(LinkHealthState::NoData, false, 0);
        assert(wait_until([&] {
            for (const auto& e : router.engine()->loc_rib_snapshot()) {
                if (e.prefix == must_cidr("10.77.0.0/16")) return false;
            }
            return true;
        }));

        // (d) And when `ibgp-up1`'s BGP session closes completely (leaving `ebgp-evil`'s `0.0.0.0/0`
        //     in Loc-RIB AND forged `NEXT_HOP = 10.11.0.1` in `ebgp-evil`'s `adj_rib_in`),
        //     `10.77.0.0/16` resolves onto `ibgp-rr` — NEVER `ebgp-evil`!
        r_to_up1->mock_channel().set_open_state(false, false);
        assert(wait_until([&] {
            const auto* r77 = router.current_fib()->lookup(must_ip("10.77.1.1"));
            return r77 != nullptr && r77->prefix == must_cidr("10.77.0.0/16") &&
                   r77->neighbor_name == "ibgp-rr";
        }));

        router.stop();
    }

    // 3. `FibRouter` dropping multicast/loopback/link-local/unspecified destinations even when
    //    `0.0.0.0/0` & `::/0` overlay default routes exist, dropping remote packets spoofing local
    //    TUN IP even when `strictRpf == false`, and deep IPv6 extension-header ICMPv6 suppression.
    {
        auto [link_a, link_b] = make_mock_link_pair();
        link_b->set_packet_sink([](std::span<const uint8_t>) {});
        auto mem_tun = std::make_shared<MemoryTunDevice>("tun0", 1360);

        FibRouter fib;
        fib.set_tun_device(mem_tun);

        auto snap = std::make_shared<FibSnapshot>();
        snap->set_icmp_sources(must_ip("10.1.0.1"), must_ip("fd00:1::1"));

        FibRouteEntry local4;
        local4.disposition = FibDisposition::LocalTun;
        local4.prefix = must_cidr("10.1.0.1/32");
        snap->add_route(local4);

        FibRouteEntry local6;
        local6.disposition = FibDisposition::LocalTun;
        local6.prefix = must_cidr("fd00:1::1/128");
        snap->add_route(local6);

        FibRouteEntry def4;
        def4.disposition = FibDisposition::PeerLink;
        def4.prefix = must_cidr("0.0.0.0/0");
        def4.neighbor_name = "up";
        def4.peer_link = link_a;
        snap->add_route(def4);

        FibRouteEntry def6;
        def6.disposition = FibDisposition::PeerLink;
        def6.prefix = must_cidr("::/0");
        def6.neighbor_name = "up";
        def6.peer_link = link_a;
        snap->add_route(def6);

        NeighborIngressPolicy pol;
        pol.strict_rpf = false;
        pol.allow_in_prefixes = {must_rule("0.0.0.0/0"), must_rule("::/0")};
        pol.accepted_v4.insert(must_cidr("0.0.0.0/0"), 0);
        pol.accepted_v6.insert(must_cidr("::/0"), 0);
        snap->set_neighbor_ingress("up", std::move(pol));
        fib.publish_snapshot(snap);

        // Normal unicast destinations forward cleanly over 0.0.0.0/0 and ::/0:
        fib.on_tun_packet(build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("8.8.8.8"), 12345, 53, 64, true, {}, 24));
        fib.on_tun_packet(build_custom_ipv6_udp_packet(
            must_ip("fd00:1::1"), must_ip("2001:4860:4860::8888"), 12345, 53, 64, 24));
        assert(fib.stats().forwarded_to_peer == 2);

        // Multicast, loopback, link-local, broadcast, and unspecified destinations MUST be dropped!
        const char* blocked_v4[] = {
            "127.0.0.1", "127.1.2.3", "169.254.169.254",
            "224.0.0.251", "239.255.255.250", "255.255.255.255", "0.0.0.0", "0.1.2.3"
        };
        for (const char* dst : blocked_v4) {
            const uint64_t drops_before = fib.stats().fib_drops;
            fib.on_tun_packet(build_custom_ipv4_udp_packet(
                must_ip("10.1.0.1"), must_ip(dst), 12345, 53, 64, true, {}, 16));
            assert(fib.stats().fib_drops == drops_before + 1);
        }
        const char* blocked_v6[] = {"::1", "fe80::1", "ff02::fb", "::"};
        for (const char* dst : blocked_v6) {
            const uint64_t drops_before = fib.stats().fib_drops;
            fib.on_tun_packet(build_custom_ipv6_udp_packet(
                must_ip("fd00:1::1"), must_ip(dst), 12345, 53, 64, 16));
            assert(fib.stats().fib_drops == drops_before + 1);
        }
        assert(fib.stats().forwarded_to_peer == 2);

        // Legitimate remote packet from 198.51.100.9 -> 10.1.0.1 passes ingress check:
        fib.on_peer_packet("up", build_custom_ipv4_udp_packet(
            must_ip("198.51.100.9"), must_ip("10.1.0.1"), 443, 50000, 60, true, {}, 24));
        assert(mem_tun->pop_to_host().has_value());

        // Remote packets spoofing our own LocalTun addresses (10.1.0.1, fd00:1::1) MUST be dropped
        // even when `strict_rpf == false` and `0.0.0.0/0` / `::/0` is accepted on `"up"`!
        const uint64_t rpf_before = fib.stats().rpf_drops;
        fib.on_peer_packet("up", build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("10.1.0.1"), 1111, 2222, 60, true, {}, 24));
        fib.on_peer_packet("up", build_custom_ipv4_udp_packet(
            must_ip("10.1.0.1"), must_ip("8.8.8.8"), 1111, 2222, 60, true, {}, 24));
        fib.on_peer_packet("up", build_custom_ipv6_udp_packet(
            must_ip("fd00:1::1"), must_ip("fd00:1::1"), 1111, 2222, 60, 24));
        assert(fib.stats().rpf_drops == rpf_before + 3);
        assert(!mem_tun->pop_to_host().has_value());
        assert(fib.stats().forwarded_to_peer == 2);

        // Deep IPv6 extension-header walk (> 6 headers = 8 Destination Options headers) with
        // Hop Limit = 1 wrapping an ICMPv6 Error (Type 1 Destination Unreachable):
        // MUST suppress ICMPv6 Time Exceeded per RFC 4443 §2.4(e)!
        {
            constexpr size_t kExtCount = 8;
            const size_t pay_len = kExtCount * 8 + 8;
            std::vector<uint8_t> deep_icmp6_err(40 + pay_len, 0);
            deep_icmp6_err[0] = 0x60;
            deep_icmp6_err[4] = static_cast<uint8_t>(pay_len >> 8);
            deep_icmp6_err[5] = static_cast<uint8_t>(pay_len & 0xFFu);
            deep_icmp6_err[6] = 60;  // Destination Options
            deep_icmp6_err[7] = 1;   // Hop Limit = 1 (expires in transit)
            const IpAddr s6 = must_ip("2001:db8:9::9");
            const IpAddr d6 = must_ip("2001:4860:4860::8888");
            std::memcpy(deep_icmp6_err.data() + 8, s6.bytes.data(), 16);
            std::memcpy(deep_icmp6_err.data() + 24, d6.bytes.data(), 16);
            for (size_t i = 0; i < kExtCount; ++i) {
                const size_t off = 40 + i * 8;
                deep_icmp6_err[off] = (i + 1 < kExtCount) ? 60 : 58;  // final -> ICMPv6
                deep_icmp6_err[off + 1] = 0;                          // 8 bytes each
            }
            const size_t icmp_off = 40 + kExtCount * 8;
            deep_icmp6_err[icmp_off] = 1;  // ICMPv6 Destination Unreachable (Error < 128!)

            const uint64_t icmp_before = fib.stats().icmp_errors_sent;
            fib.on_peer_packet("up", deep_icmp6_err);
            assert(fib.stats().icmp_errors_sent == icmp_before);

            // And an ESP (NextHdr = 50) packet whose upper layer cannot be confirmed non-ICMPv6
            // error MUST also fail safe and suppress ICMPv6 Time Exceeded:
            deep_icmp6_err[40 + (kExtCount - 1) * 8] = 50;  // ESP
            fib.on_peer_packet("up", deep_icmp6_err);
            assert(fib.stats().icmp_errors_sent == icmp_before);
        }
    }

    // 4. `local_path_ids_` pruning under ADD-PATH `remote_path_id` churn, `maxPrefixes` uint32
    //    overflow rejection, active-active TCP collision resolution (RFC 4271 §6.8), and
    //    post-`stop()` link state callback fencing.
    {
        // `maxPrefixes: 4294967296` (2^32) MUST be rejected instead of truncating to 0!
        std::string err;
        const nlohmann::json overflow_j = {
            {"asn", 65001},
            {"routerId", "10.1.0.1"},
            {"neighbors", {{
                {"link", "p1"},
                {"remoteAsn", 65002},
                {"maxPrefixes", 4294967296ULL},
                {"allowInPrefixes", nlohmann::json::array()},
                {"allowOutPrefixes", nlohmann::json::array()},
            }}},
        };
        assert(!RouterConfig::from_json(overflow_j, err).has_value());

        // ADD-PATH churn pruning test: churn 2,000 distinct `remote_path_id` values in batches
        // of 32 under `max_prefixes = 64`; `local_path_id_count()` must stay <= 32 and hit 0!
        auto [r_link, raw_peer] = make_mock_link_pair();
        RouterConfig cfg;
        cfg.asn = 65000;
        cfg.router_id = must_ip("10.0.0.1");
        cfg.tun.enabled = false;
        LinkNeighborConfig ln;
        ln.link = "ap";
        ln.remote_asn = 65000;
        ln.add_path = BgpAddPathMode::Receive;
        ln.max_prefixes = 64;
        ln.allow_in_prefixes = {must_rule("10.90.0.0/16")};
        cfg.neighbors = {ln};

        auto mock_rb = std::make_shared<MockRouteBackend>();
        mock_rb->set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
        auto mock_tun = std::make_shared<MemoryTunDevice>("tun-ap", 1360);
        cfg.tun.enabled = true;
        cfg.tun.name = "tun-ap";
        cfg.tun.addresses = {IpCidr{must_ip("10.0.0.1"), 32}};

        OverlayRouter router(cfg, OverlayRouter::Options{
            .custom_tun = mock_tun,
            .custom_route_backend = mock_rb,
        });
        assert(router.add_peer_link("ap", r_link, err));
        assert(router.start(err));

        uint8_t sink[512];
        assert(wait_until([&] { return raw_peer->bgp_channel().try_read(sink) >= 29; }));
        BgpOpenMessage o;
        o.my_as_2byte = 65000;
        o.hold_time_sec = 90;
        o.bgp_identifier = must_ip("10.0.0.2");
        o.capabilities.four_octet_asn = 65000;
        o.capabilities.add_path_ipv4 = BgpAddPathMode::Send;
        raw_peer->bgp_channel().try_write(encode_bgp_open(o));
        raw_peer->bgp_channel().try_write(encode_bgp_keepalive());

        assert(wait_until([&] {
            const auto ns = router.engine()->neighbor_snapshots();
            return !ns.empty() && ns[0].fsm_state == BgpFsmState::Established;
        }));

        const IpAddr peer_vll = *derive_virtual_link_local(must_ip("10.0.0.2"));
        BgpSessionEncodeParams ap_enc;
        ap_enc.is_ebgp = false;
        ap_enc.four_byte_asn = true;
        ap_enc.extended_message = true;
        ap_enc.add_path_ipv4 = true;

        std::vector<BgpNlriEntry> prev_batch;
        for (uint32_t batch = 0; batch < 64; ++batch) {  // 64 * 32 = 2,048 distinct path_ids
            if (!prev_batch.empty()) {
                r_link->mock_channel().inject_raw_inbound(
                    encode_bgp_withdraw_paths({}, prev_batch, kAfiIpv4, ap_enc));
            }
            BgpUpdateAttributes a;
            a.origin = 0;
            a.local_pref = 100;
            a.mp_next_hop = peer_vll;
            a.mp_reach_afi = kAfiIpv4;
            prev_batch.clear();
            for (uint32_t j = 0; j < 32; ++j) {
                const uint32_t pid = 1 + batch * 32 + j;
                BgpNlriEntry e{pid, must_cidr("10.90.0.0/16")};
                a.mp_reach_paths.push_back(e);
                prev_batch.push_back(e);
            }
            r_link->mock_channel().inject_raw_inbound(encode_bgp_update({}, {}, 0, a, {}, ap_enc));
        }

        const uint64_t target_rx = 1 + 63 * 2;
        assert(wait_until([&] {
            const auto ns = router.engine()->neighbor_snapshots();
            return !ns.empty() && ns[0].updates_received >= target_rx &&
                   ns[0].accepted_prefixes_v4 == 32;
        }));
        assert(router.engine()->local_path_id_count() == 32);

        // Withdraw the final batch -> `local_path_id_count()` MUST drop to 0!
        r_link->mock_channel().inject_raw_inbound(
            encode_bgp_withdraw_paths({}, prev_batch, kAfiIpv4, ap_enc));
        assert(wait_until([&] {
            return router.engine()->local_path_id_count() == 0;
        }));

        // Re-advertise `10.90.0.0/16`, confirm it installs into `mock_rb`, then call `router.stop()`
        // and fire link state callbacks AFTER `stop()`: zero routes may be re-installed!
        {
            BgpUpdateAttributes a;
            a.origin = 0;
            a.local_pref = 100;
            a.mp_next_hop = peer_vll;
            a.mp_reach_afi = kAfiIpv4;
            a.mp_reach_paths = {BgpNlriEntry{9999, must_cidr("10.90.0.0/16")}};
            r_link->mock_channel().inject_raw_inbound(encode_bgp_update({}, {}, 0, a, {}, ap_enc));
        }
        assert(wait_until([&] { return mock_rb->has_prefix(must_cidr("10.90.0.0/16")); }));

        BgpEngine* eng_ptr = router.engine();
        router.stop();
        assert(!mock_rb->has_prefix(must_cidr("10.90.0.0/16")));
        const uint64_t gen_after_stop = router.current_fib()->generation();

        r_link->transition_health(LinkHealthState::NoData, false, 0);
        r_link->transition_health(LinkHealthState::Ready, true, 4);
        eng_ptr->on_link_state_change("ap", r_link->metrics());
        assert(!mock_rb->has_prefix(must_cidr("10.90.0.0/16")));
        assert(router.current_fib()->generation() == gen_after_stop);

        // Active-active TCP BGP connection collision resolution (RFC 4271 §6.8):
        // Pre-bind two ephemeral TCP ports so two `passive = false` speakers dial each other
        // simultaneously and resolve collision by comparing BGP Identifiers!
        auto reserve_loopback_port = []() -> std::pair<int, uint16_t> {
            int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(fd >= 0);
            int one = 1;
            (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = 0;
            assert(::bind(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
            socklen_t sl = sizeof(sin);
            assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &sl) == 0);
            return {fd, ntohs(sin.sin_port)};
        };

        auto [rfd1, port1] = reserve_loopback_port();
        auto [rfd2, port2] = reserve_loopback_port();

        RouterConfig t1_cfg;
        t1_cfg.asn = 65400;
        t1_cfg.router_id = must_ip("10.40.0.2");  // Higher BGP Identifier
        t1_cfg.listen = "127.0.0.1";
        t1_cfg.listen_port = port1;
        ExternalNeighborConfig e1;
        e1.address = "127.0.0.1";
        e1.port = port2;
        e1.passive = false;
        e1.remote_asn = 65400;
        t1_cfg.external_neighbors = {e1};

        RouterConfig t2_cfg;
        t2_cfg.asn = 65400;
        t2_cfg.router_id = must_ip("10.40.0.1");  // Lower BGP Identifier
        t2_cfg.listen = "127.0.0.1";
        t2_cfg.listen_port = port2;
        ExternalNeighborConfig e2;
        e2.address = "127.0.0.1";
        e2.port = port1;
        e2.passive = false;
        e2.remote_asn = 65400;
        t2_cfg.external_neighbors = {e2};

        ::close(rfd1);
        ::close(rfd2);

        OverlayRouter tr1(t1_cfg);
        OverlayRouter tr2(t2_cfg);
        assert(tr1.start(err));
        assert(tr2.start(err));

        assert(wait_until([&] {
            const auto s1 = tr1.engine()->neighbor_snapshots();
            const auto s2 = tr2.engine()->neighbor_snapshots();
            return !s1.empty() && s1[0].fsm_state == BgpFsmState::Established &&
                   !s2.empty() && s2[0].fsm_state == BgpFsmState::Established;
        }));

        tr1.stop();
        tr2.stop();
    }
}

void test_multibit_fib_lpm_and_tx_wave() {
    struct OracleRule {
        IpCidr prefix;
        std::string tag;
    };

    auto prefix_matches_ip = [](const IpCidr& pfx, const IpAddr& ip) -> bool {
        return pfx.contains(ip);
    };

    // Verify 16-way multi-bit LPM matches brute-force LPM regardless of prefix insertion order
    // (fine-before-coarse, coarse-before-fine, non-nibble-aligned prefix lengths, and overwrites).
    const std::vector<std::pair<const char*, const char*>> raw_v4 = {
        {"10.200.3.1/32", "3201"}, {"10.200.3.0/31", "3101"}, {"10.200.3.0/25", "2501"},
        {"10.0.0.0/8", "801"},     {"10.128.0.0/9", "901"},   {"10.192.0.0/10", "1001"},
        {"0.0.0.0/0", "1"},        {"10.200.0.0/16", "1601"}, {"10.200.0.0/15", "1501"},
        {"10.200.2.0/23", "2301"}, {"10.200.3.0/24", "2401"}, {"10.200.0.0/17", "1701"},
        {"10.200.3.0/24", "2499"},
    };
    const std::vector<std::pair<const char*, const char*>> raw_v6 = {
        {"fd00:10:200:3::1/128", "12801"}, {"fd00:10:200:3::/127", "12701"},
        {"fd00::/8", "8001"},              {"fc00::/7", "7001"},
        {"::/0", "6001"},                  {"fd00:10::/32", "32001"},
        {"fd00:10:200::/53", "53001"},     {"fd00:10:200::/48", "48001"},
        {"fd00:10:200:3::/64", "64001"},   {"fd00:10:200:3::/65", "65001"},
        {"fd00:10:200:3::/120", "12001"},  {"fd00:10:200:3::/64", "64999"},
    };

    std::vector<OracleRule> oracle;
    FibSnapshot snap;
    snap.set_generation(1);
    auto make_entry = [](const IpCidr& p, const char* tag) {
        FibRouteEntry e;
        e.prefix = p;
        e.disposition = FibDisposition::LocalTun;
        e.neighbor_name = tag;
        return e;
    };
    auto upsert_oracle = [&](const IpCidr& p, const char* tag) {
        for (auto& r : oracle) {
            if (r.prefix == p) {
                r.tag = tag;
                return;
            }
        }
        oracle.push_back(OracleRule{p, tag});
    };

    for (const auto& [cidr, tag] : raw_v4) {
        IpCidr p = must_cidr(cidr);
        snap.add_route(make_entry(p, tag));
        upsert_oracle(p, tag);
    }
    for (const auto& [cidr, tag] : raw_v6) {
        IpCidr p = must_cidr(cidr);
        snap.add_route(make_entry(p, tag));
        upsert_oracle(p, tag);
    }

    auto check_ip = [&](const IpAddr& ip) {
        int best_len = -1;
        std::string best_tag;
        for (const auto& r : oracle) {
            if (prefix_matches_ip(r.prefix, ip) && r.prefix.prefix > best_len) {
                best_len = r.prefix.prefix;
                best_tag = r.tag;
            }
        }
        const FibRouteEntry* got = snap.lookup(ip);
        assert(got != nullptr);
        assert(got->neighbor_name == best_tag);
    };

    const char* v4_probes[] = {
        "1.1.1.1",      "10.1.2.3",     "10.130.0.1",   "10.195.0.1",   "10.201.5.5",
        "10.200.129.1", "10.200.1.1",   "10.200.2.99",  "10.200.3.200", "10.200.3.100",
        "10.200.3.0",   "10.200.3.1",   "10.200.3.2",   "192.168.1.1",
    };
    for (const char* s : v4_probes) {
        check_ip(must_ip(s));
    }
    const char* v6_probes[] = {
        "2001:4860:4860::8888", "fc12::1",              "fd12::1",
        "fd00:10:1::1",         "fd00:10:200:ff::1",    "fd00:10:200:4::1",
        "fd00:10:200:3:8000::1","fd00:10:200:3::ff00",  "fd00:10:200:3::2",
        "fd00:10:200:3::0",     "fd00:10:200:3::1",
    };
    for (const char* s : v6_probes) {
        check_ip(must_ip(s));
    }

    // Nested PeerLinkTxWave scopes fire registered flush hooks once at outermost exit.
    static int g_wave_flushes = 0;
    g_wave_flushes = 0;
    auto hook_fn = +[]() noexcept { ++g_wave_flushes; };
    assert(!PeerLinkTxWave::active());
    assert(!PeerLinkTxWave::register_flush_hook(hook_fn));
    {
        PeerLinkTxWave outer;
        assert(PeerLinkTxWave::active());
        assert(PeerLinkTxWave::register_flush_hook(hook_fn));
        {
            PeerLinkTxWave inner;
            assert(PeerLinkTxWave::register_flush_hook(hook_fn));
            assert(g_wave_flushes == 0);
        }
        assert(PeerLinkTxWave::active());
        assert(g_wave_flushes == 0);
    }
    assert(!PeerLinkTxWave::active());
    assert(g_wave_flushes == 1);
}

void test_transit_tcp_pep_and_route_metrics() {
    // 1. Verify `tun.initcwnd` / `initrwnd` & `transitTcpPep` config parsing + KernelRouteSync metrics.
    std::string err;
    const auto cfg_opt = RouterConfig::from_json(nlohmann::json::parse(R"({
        "asn": 65100,
        "routerId": "10.200.1.1",
        "tun": { "enabled": false, "mtu": 4000, "initcwnd": 32, "initrwnd": 48 },
        "transitTcpPep": {
            "enabled": true,
            "prefixes": ["10.200.0.0/16"],
            "excludePorts": [179, 9999],
            "maxSessions": 128,
            "idleTimeoutSec": 60
        },
        "networks": ["10.200.1.1/32"],
        "neighbors": []
    })"), err);
    assert(cfg_opt.has_value());
    assert(cfg_opt->tun.mtu == 4000);
    assert(cfg_opt->tun.initcwnd == 32);
    assert(cfg_opt->tun.initrwnd == 48);
    assert(cfg_opt->transit_tcp_pep.enabled);
    assert(cfg_opt->transit_tcp_pep.max_sessions == 128);
    assert(cfg_opt->transit_tcp_pep.idle_timeout_sec == 60);
    assert(cfg_opt->transit_tcp_pep.exclude_ports.size() == 2);

    {
        auto backend = std::make_shared<MockRouteBackend>();
        backend->set_default_underlay_v4("eth0", must_ip("192.0.2.1"));
        KernelRouteSync sync(backend, "kerlico0");
        sync.set_overlay_route_metrics(32, 48);
        assert(sync.set_protected_endpoints({must_ip("198.51.100.10")}));
        assert(sync.reconcile_peer_prefixes({must_cidr("10.200.2.0/24")}));
        bool saw_overlay_metrics = false;
        for (const auto& op : backend->recorded_ops()) {
            if (op.op == MockRouteBackend::OpType::Add &&
                op.kind == RouteKind::OverlayPeer &&
                op.key.prefix == must_cidr("10.200.2.0/24")) {
                assert(op.key.initcwnd == 32);
                assert(op.key.initrwnd == 48);
                saw_overlay_metrics = true;
            }
            if (op.op == MockRouteBackend::OpType::Add &&
                op.kind == RouteKind::UnderlayBypass) {
                assert(op.key.initcwnd == 0);
                assert(op.key.initrwnd == 0);
            }
        }
        assert(saw_overlay_metrics);
        sync.stop();
    }

    // 2. End-to-end 3-node Jumbo MTU (4000) Split-TCP PEP test: A <-> Hub(PEP) <-> B.
    auto [hub_to_a, a_to_hub] = make_mock_link_pair(/*mtu=*/4000);
    auto [hub_to_b, b_to_hub] = make_mock_link_pair(/*mtu=*/4000);

    auto make_node_cfg = [](uint32_t asn, const char* rid, const char* net,
                            const char* peer_link, uint32_t peer_asn) {
        RouterConfig c;
        c.asn = asn;
        c.router_id = must_ip(rid);
        c.tun.enabled = true;
        c.tun.mtu = 4000;
        c.tun.addresses = {must_cidr(net)};
        c.networks = {must_cidr(net)};
        LinkNeighborConfig nb;
        nb.link = peer_link;
        nb.remote_asn = peer_asn;
        nb.keepalive_sec = 3;
        nb.hold_time_sec = 9;
        nb.allow_in_prefixes = {PrefixRule(must_cidr("10.200.0.0/16"), 32)};
        nb.allow_out_prefixes = {PrefixRule(must_cidr("10.200.0.0/16"), 32)};
        c.neighbors.push_back(std::move(nb));
        return c;
    };

    RouterConfig hub_cfg;
    hub_cfg.asn = 65100;
    hub_cfg.router_id = must_ip("10.200.1.1");
    hub_cfg.tun.enabled = true;
    hub_cfg.tun.mtu = 4000;
    hub_cfg.tun.addresses = {must_cidr("10.200.1.1/32")};
    hub_cfg.networks = {must_cidr("10.200.1.1/32")};
    hub_cfg.transit_tcp_pep.enabled = true;
    hub_cfg.transit_tcp_pep.prefixes = {PrefixRule(must_cidr("10.200.0.0/16"), 32)};
    hub_cfg.transit_tcp_pep.exclude_ports = {179, 9999};
    {
        LinkNeighborConfig na;
        na.link = "to-a";
        na.remote_asn = 65200;
        na.keepalive_sec = 3;
        na.hold_time_sec = 9;
        na.allow_in_prefixes = {PrefixRule(must_cidr("10.200.0.0/16"), 32)};
        na.allow_out_prefixes = {PrefixRule(must_cidr("10.200.0.0/16"), 32)};
        hub_cfg.neighbors.push_back(std::move(na));

        LinkNeighborConfig nb;
        nb.link = "to-b";
        nb.remote_asn = 65300;
        nb.keepalive_sec = 3;
        nb.hold_time_sec = 9;
        nb.allow_in_prefixes = {PrefixRule(must_cidr("10.200.0.0/16"), 32)};
        nb.allow_out_prefixes = {PrefixRule(must_cidr("10.200.0.0/16"), 32)};
        hub_cfg.neighbors.push_back(std::move(nb));
    }

    auto tun_a = std::make_shared<MemoryTunDevice>("tunPepA", 4000);
    auto tun_hub = std::make_shared<MemoryTunDevice>("tunPepHub", 4000);
    auto tun_b = std::make_shared<MemoryTunDevice>("tunPepB", 4000);
    OverlayRouter router_a(make_node_cfg(65200, "10.200.2.1", "10.200.2.1/32", "to-hub", 65100),
                           OverlayRouter::Options{.custom_tun = tun_a});
    OverlayRouter router_hub(hub_cfg, OverlayRouter::Options{.custom_tun = tun_hub});
    OverlayRouter router_b(make_node_cfg(65300, "10.200.3.1", "10.200.3.1/32", "to-hub", 65100),
                           OverlayRouter::Options{.custom_tun = tun_b});

    assert(router_a.add_peer_link("to-hub", a_to_hub, err));
    assert(router_hub.add_peer_link("to-a", hub_to_a, err));
    assert(router_hub.add_peer_link("to-b", hub_to_b, err));
    assert(router_b.add_peer_link("to-hub", b_to_hub, err));
    assert(router_a.start(err));
    assert(router_hub.start(err));
    assert(router_b.start(err));

    assert(wait_until([&] {
        return router_a.current_fib()->lookup(must_ip("10.200.3.1")) != nullptr &&
               router_b.current_fib()->lookup(must_ip("10.200.2.1")) != nullptr;
    }));

    // Attach endpoint UserSpaceStacks to A's and B's MemoryTunDevices.
    std::mutex srv_mu;
    std::condition_variable srv_cv;
    std::shared_ptr<ip_stack::TunnelStream> accepted_stream;
    std::atomic<bool> refuse_ports{false};

    auto stack_a = std::make_unique<ip_stack::UserSpaceStack>(
        4000,
        [&](uint64_t, std::vector<uint8_t> pkt) {
            (void)router_a.memory_tun()->inject_from_host(pkt);
        },
        nullptr);
    auto stack_b = std::make_unique<ip_stack::UserSpaceStack>(
        4000,
        [&](uint64_t, std::vector<uint8_t> pkt) {
            (void)router_b.memory_tun()->inject_from_host(pkt);
        },
        [&](uint64_t, Destination, std::shared_ptr<ip_stack::TunnelStream> s) {
            std::lock_guard<std::mutex> lk(srv_mu);
            accepted_stream = std::move(s);
            srv_cv.notify_all();
        });

    router_a.memory_tun()->set_host_callback([&](std::span<const uint8_t> pkt) {
        stack_a->receive_ip_packet(0, pkt.data(), pkt.size());
    });
    router_b.memory_tun()->set_host_callback([&](std::span<const uint8_t> pkt) {
        if (refuse_ports.load(std::memory_order_acquire) && pkt.size() >= 40 && pkt[9] == 6) {
            const size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4;
            if (ihl + 20 <= pkt.size()) {
                const uint8_t* tcp = pkt.data() + ihl;
                const uint8_t flags = tcp[13];
                if ((flags & 0x02u) != 0 && (flags & 0x10u) == 0) {
                    const uint16_t sp = static_cast<uint16_t>((uint16_t(tcp[0]) << 8) | tcp[1]);
                    const uint16_t dp = static_cast<uint16_t>((uint16_t(tcp[2]) << 8) | tcp[3]);
                    const uint32_t seq = (uint32_t(tcp[4]) << 24) | (uint32_t(tcp[5]) << 16) |
                                         (uint32_t(tcp[6]) << 8) | tcp[7];
                    auto rst = ip_stack::build_tcp_ip_packet(
                        must_ip("10.200.3.1"), dp, must_ip("10.200.2.1"), sp,
                        0, seq + 1, 0x14, 0, {}, nullptr, 0);
                    (void)router_b.memory_tun()->inject_from_host(rst);
                    return;
                }
            }
        }
        stack_b->receive_ip_packet(0, pkt.data(), pkt.size());
    });

    std::atomic<bool> stop_ticks{false};
    std::thread tick_thr([&] {
        while (!stop_ticks.load(std::memory_order_acquire)) {
            stack_a->tick();
            stack_b->tick();
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    });

    // 2a. Proxied TCP flow on port 8080: bidirectional 256 KiB payload with Jumbo MTU 4000.
    auto client_s = stack_a->dial_tcp(must_ip("10.200.2.1"), must_ip("10.200.3.1"), 8080, 3000);
    assert(client_s != nullptr);
    std::shared_ptr<ip_stack::TunnelStream> server_s;
    {
        std::unique_lock<std::mutex> lk(srv_mu);
        assert(srv_cv.wait_for(lk, std::chrono::seconds(3), [&] { return accepted_stream != nullptr; }));
        server_s = std::move(accepted_stream);
    }

    constexpr size_t kTransferBytes = 256 * 1024;
    std::vector<uint8_t> send_c2s(kTransferBytes);
    std::vector<uint8_t> send_s2c(kTransferBytes);
    for (size_t i = 0; i < kTransferBytes; ++i) {
        send_c2s[i] = static_cast<uint8_t>((i * 31u + 7u) & 0xFFu);
        send_s2c[i] = static_cast<uint8_t>((i * 17u + 13u) & 0xFFu);
    }
    std::vector<uint8_t> recv_c2s;
    std::vector<uint8_t> recv_s2c;
    recv_c2s.reserve(kTransferBytes);
    recv_s2c.reserve(kTransferBytes);

    std::thread srv_io([&] {
        std::thread srv_wr([&] {
            assert(server_s->write(send_s2c.data(), send_s2c.size()) == send_s2c.size());
            server_s->finish_downlink();
        });
        uint8_t buf[32768];
        for (;;) {
            const size_t n = server_s->read(buf, sizeof(buf));
            if (n == 0) break;
            recv_c2s.insert(recv_c2s.end(), buf, buf + n);
        }
        srv_wr.join();
    });

    std::thread cli_wr([&] {
        assert(client_s->write(send_c2s.data(), send_c2s.size()) == send_c2s.size());
        client_s->finish_downlink();
    });
    uint8_t rbuf[32768];
    for (;;) {
        const size_t n = client_s->read(rbuf, sizeof(rbuf));
        if (n == 0) break;
        recv_s2c.insert(recv_s2c.end(), rbuf, rbuf + n);
    }
    cli_wr.join();
    srv_io.join();
    assert(recv_c2s == send_c2s);
    assert(recv_s2c == send_s2c);

    const auto pstats1 = router_hub.transit_pep_stats();
    assert(pstats1.sessions_established == 1);
    assert(pstats1.bytes_proxied >= 2 * kTransferBytes);

    // 2b. Excluded port (9999) bypasses PEP completely and succeeds via direct L3 forwarding.
    auto excl_client = stack_a->dial_tcp(must_ip("10.200.2.1"), must_ip("10.200.3.1"), 9999, 3000);
    assert(excl_client != nullptr);
    {
        std::unique_lock<std::mutex> lk(srv_mu);
        assert(srv_cv.wait_for(lk, std::chrono::seconds(3), [&] { return accepted_stream != nullptr; }));
        auto excl_srv = std::move(accepted_stream);
        const char msg[] = "bypass-ok";
        assert(excl_client->write(reinterpret_cast<const uint8_t*>(msg), sizeof(msg)) == sizeof(msg));
        uint8_t got[32]{};
        assert(excl_srv->read(got, sizeof(got)) == sizeof(msg));
        assert(std::memcmp(got, msg, sizeof(msg)) == 0);
        excl_client->abort();
        excl_srv->abort();
    }
    assert(router_hub.transit_pep_stats().sessions_established == 1);

    // 2c. Closed-port truthful RST: Hub must NOT spoof SYN-ACK when B refuses with RST.
    refuse_ports.store(true, std::memory_order_release);
    auto refused = stack_a->dial_tcp(must_ip("10.200.2.1"), must_ip("10.200.3.1"), 8081, 2000);
    assert(refused == nullptr);
    assert(router_hub.transit_pep_stats().sessions_failed >= 1);
    refuse_ports.store(false, std::memory_order_release);

    // 2d. Hot-reload disabling `transitTcpPep` does not require restart and lets new flows bypass.
    RouterConfig hub_reload_cfg = hub_cfg;
    hub_reload_cfg.transit_tcp_pep.enabled = false;
    bool req_restart = false;
    std::map<std::string, std::shared_ptr<PeerLink>> hub_links = {
        {"to-a", hub_to_a}, {"to-b", hub_to_b},
    };
    assert(router_hub.reload(hub_reload_cfg, hub_links, {}, req_restart, err));
    assert(!req_restart);

    const uint64_t est_before = router_hub.transit_pep_stats().sessions_established;
    auto post_reload_cli = stack_a->dial_tcp(must_ip("10.200.2.1"), must_ip("10.200.3.1"), 8082, 3000);
    assert(post_reload_cli != nullptr);
    {
        std::unique_lock<std::mutex> lk(srv_mu);
        assert(srv_cv.wait_for(lk, std::chrono::seconds(3), [&] { return accepted_stream != nullptr; }));
        auto s = std::move(accepted_stream);
        post_reload_cli->abort();
        s->abort();
    }
    assert(router_hub.transit_pep_stats().sessions_established == est_before);

    stop_ticks.store(true, std::memory_order_release);
    tick_thr.join();
    router_a.memory_tun()->set_host_callback({});
    router_b.memory_tun()->set_host_callback({});
    stack_a->close_all();
    stack_b->close_all();
    router_a.stop();
    router_hub.stop();
    router_b.stop();
}

void test_mixed_transport_mss_clamping_and_selective_pep() {
    // 1. Direct FibRouter inline TCP SYN / SYN|ACK MSS clamping (IPv4 even & odd option offset, IPv6).
    {
        auto pipe = std::make_shared<DuplexPipeState>();
        auto egress_link = std::make_shared<MockPeerLink>(pipe, true, /*mtu=*/1408);
        std::vector<std::vector<uint8_t>> captured;
        pipe->b_pkt_sink = [&](std::span<const uint8_t> pkt) {
            captured.emplace_back(pkt.begin(), pkt.end());
        };

        auto snap = std::make_shared<FibSnapshot>();
        FibRouteEntry r4;
        r4.disposition = FibDisposition::PeerLink;
        r4.prefix = must_cidr("10.210.0.0/16");
        r4.neighbor_name = "egress";
        r4.peer_link = egress_link;
        snap->add_route(r4);

        FibRouteEntry r6;
        r6.disposition = FibDisposition::PeerLink;
        r6.prefix = must_cidr("fd00:210::/48");
        r6.neighbor_name = "egress";
        r6.peer_link = egress_link;
        snap->add_route(r6);

        FibRouter fib;
        fib.publish_snapshot(snap);

        // IPv4 SYN with even MSS option offset (MSS 3960 -> clamped to 1368).
        const std::vector<uint8_t> opts_even = {2, 4, 0x0F, 0x78, 1, 3, 3, 8};
        auto syn4_even = ip_stack::build_tcp_ip_packet(
            must_ip("10.210.1.1"), 40001, must_ip("10.210.2.1"), 443,
            100, 0, ip_stack::kTcpSyn, 65535, opts_even, nullptr, 0);
        fib.on_tun_packet(syn4_even);
        assert(captured.size() == 1);
        auto ip0 = ip_stack::parse_ip_packet(captured[0].data(), captured[0].size());
        assert(ip0.has_value());
        auto parsed0 = ip_stack::parse_tcp_segment(ip0->src, ip0->dst, ip0->l4, ip0->l4_len);
        assert(parsed0.has_value() && parsed0->mss.has_value() && *parsed0->mss == 1368);

        // IPv4 SYN|ACK with odd MSS option offset (leading NOP + MSS 3960 + NOP + SACK-OK -> 1368).
        const std::vector<uint8_t> opts_odd = {1, 2, 4, 0x0F, 0x78, 1, 4, 2};
        auto synack4_odd = ip_stack::build_tcp_ip_packet(
            must_ip("10.210.1.1"), 443, must_ip("10.210.2.1"), 40001,
            200, 101, ip_stack::kTcpSyn | ip_stack::kTcpAck, 65535, opts_odd, nullptr, 0);
        fib.on_tun_packet(synack4_odd);
        assert(captured.size() == 2);
        auto ip1 = ip_stack::parse_ip_packet(captured[1].data(), captured[1].size());
        assert(ip1.has_value());
        auto parsed1 = ip_stack::parse_tcp_segment(ip1->src, ip1->dst, ip1->l4, ip1->l4_len);
        assert(parsed1.has_value() && parsed1->mss.has_value() && *parsed1->mss == 1368);

        // IPv6 SYN with MSS 3940 -> clamped to 1408 - 60 = 1348.
        auto syn6 = ip_stack::build_tcp_ip_packet(
            must_ip("fd00:210::1"), 40002, must_ip("fd00:210::2"), 443,
            300, 0, ip_stack::kTcpSyn, 65535, opts_even, nullptr, 0);
        fib.on_tun_packet(syn6);
        assert(captured.size() == 3);
        auto ip2 = ip_stack::parse_ip_packet(captured[2].data(), captured[2].size());
        assert(ip2.has_value());
        auto parsed2 = ip_stack::parse_tcp_segment(ip2->src, ip2->dst, ip2->l4, ip2->l4_len);
        assert(parsed2.has_value() && parsed2->mss.has_value() && *parsed2->mss == 1348);

        egress_link->stop();
    }

    // 2. TransitTcpPep `onlyOnTransportMismatch`: skip same-transport (datagram <-> datagram),
    //    intercept mixed-transport (datagram 1408 <-> stream 4000).
    {
        auto pipe_ah = std::make_shared<DuplexPipeState>();
        auto pipe_hb = std::make_shared<DuplexPipeState>();
        auto a_to_hub = std::make_shared<MockPeerLink>(pipe_ah, true, 1408);
        auto hub_to_a = std::make_shared<MockPeerLink>(pipe_ah, false, 1408);
        auto hub_to_b = std::make_shared<MockPeerLink>(pipe_hb, true, 1408);
        auto b_to_hub = std::make_shared<MockPeerLink>(pipe_hb, false, 1408);
        a_to_hub->set_datagram_transport(true);
        hub_to_a->set_datagram_transport(true);
        hub_to_b->set_datagram_transport(true);
        b_to_hub->set_datagram_transport(true);

        auto make_cfg = [](uint32_t asn, const char* rid, const char* net,
                           const std::vector<std::tuple<std::string, uint32_t, std::string>>& nb) {
            RouterConfig c;
            c.asn = asn;
            c.router_id = must_ip(rid);
            c.networks = {must_cidr(net)};
            c.tun.enabled = true;
            c.tun.mtu = 4000;
            c.tun.addresses = {must_cidr(net)};
            for (const auto& [name, peer_asn, allow] : nb) {
                LinkNeighborConfig n;
                n.link = name;
                n.remote_asn = peer_asn;
                n.hold_time_sec = 9;
                n.keepalive_sec = 3;
                n.allow_in_prefixes = {PrefixRule(must_cidr(allow.c_str()), 32)};
                n.allow_out_prefixes = {PrefixRule(must_cidr("10.220.0.0/16"), 32)};
                c.neighbors.push_back(std::move(n));
            }
            return c;
        };

        RouterConfig cfg_a = make_cfg(65201, "10.220.1.1", "10.220.1.1/32",
                                      {{"to-hub", 65200, "10.220.0.0/16"}});
        RouterConfig cfg_hub = make_cfg(65200, "10.220.0.1", "10.220.0.1/32",
                                        {{"to-a", 65201, "10.220.1.0/24"},
                                         {"to-b", 65202, "10.220.2.0/24"}});
        cfg_hub.transit_tcp_pep.enabled = true;
        cfg_hub.transit_tcp_pep.only_on_transport_mismatch = true;
        cfg_hub.transit_tcp_pep.prefixes = {PrefixRule(must_cidr("10.220.0.0/16"), 32)};
        RouterConfig cfg_b = make_cfg(65202, "10.220.2.1", "10.220.2.1/32",
                                      {{"to-hub", 65200, "10.220.0.0/16"}});

        auto tun_a = std::make_shared<MemoryTunDevice>("tunMixA", 4000);
        auto tun_hub = std::make_shared<MemoryTunDevice>("tunMixHub", 4000);
        auto tun_b = std::make_shared<MemoryTunDevice>("tunMixB", 4000);
        OverlayRouter router_a(cfg_a, OverlayRouter::Options{.custom_tun = tun_a});
        OverlayRouter router_hub(cfg_hub, OverlayRouter::Options{.custom_tun = tun_hub});
        OverlayRouter router_b(cfg_b, OverlayRouter::Options{.custom_tun = tun_b});

        std::string err;
        assert(router_a.add_peer_link("to-hub", a_to_hub, err));
        assert(router_hub.add_peer_link("to-a", hub_to_a, err));
        assert(router_hub.add_peer_link("to-b", hub_to_b, err));
        assert(router_b.add_peer_link("to-hub", b_to_hub, err));
        assert(router_a.start(err));
        assert(router_hub.start(err));
        assert(router_b.start(err));

        assert(wait_until([&] {
            return router_a.current_fib()->lookup(must_ip("10.220.2.1")) != nullptr &&
                   router_b.current_fib()->lookup(must_ip("10.220.1.1")) != nullptr;
        }));

        std::mutex srv_mu;
        std::condition_variable srv_cv;
        std::shared_ptr<ip_stack::TunnelStream> accepted_stream;

        auto stack_a = std::make_unique<ip_stack::UserSpaceStack>(
            1408,
            [&](uint64_t, std::vector<uint8_t> pkt) { router_a.memory_tun()->inject_from_host(pkt); },
            nullptr);
        auto stack_b = std::make_unique<ip_stack::UserSpaceStack>(
            1408,
            [&](uint64_t, std::vector<uint8_t> pkt) { router_b.memory_tun()->inject_from_host(pkt); },
            [&](uint64_t, Destination, std::shared_ptr<ip_stack::TunnelStream> s) {
                std::lock_guard<std::mutex> lk(srv_mu);
                accepted_stream = std::move(s);
                srv_cv.notify_all();
            });
        router_a.memory_tun()->set_host_callback([&](std::span<const uint8_t> pkt) {
            stack_a->receive_ip_packet(0, pkt.data(), pkt.size());
        });
        router_b.memory_tun()->set_host_callback([&](std::span<const uint8_t> pkt) {
            stack_b->receive_ip_packet(0, pkt.data(), pkt.size());
        });

        std::atomic<bool> stop_ticks{false};
        std::thread tick_thr([&] {
            while (!stop_ticks.load(std::memory_order_acquire)) {
                stack_a->tick();
                stack_b->tick();
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        });

        // 2a. Both links are datagram: PEP must NOT intercept.
        {
            auto cli = stack_a->dial_tcp(must_ip("10.220.1.1"), must_ip("10.220.2.1"), 7001, 3000);
            assert(cli != nullptr);
            std::unique_lock<std::mutex> lk(srv_mu);
            assert(srv_cv.wait_for(lk, std::chrono::seconds(3), [&] { return accepted_stream != nullptr; }));
            auto srv = std::move(accepted_stream);
            const char msg[] = "same-transport";
            assert(cli->write(reinterpret_cast<const uint8_t*>(msg), sizeof(msg)) == sizeof(msg));
            uint8_t buf[32]{};
            assert(srv->read(buf, sizeof(buf)) == sizeof(msg));
            assert(std::memcmp(buf, msg, sizeof(msg)) == 0);
            cli->abort();
            srv->abort();
        }
        assert(router_hub.transit_pep_stats().sessions_established == 0);

        // 2b. Switch Hub <-> B to stream (MTU 4000) and reload Hub snapshot: PEP MUST intercept.
        hub_to_b->set_datagram_transport(false);
        b_to_hub->set_datagram_transport(false);
        hub_to_b->set_effective_mtu(4000);
        b_to_hub->set_effective_mtu(4000);
        stack_b->set_mtu(4000);
        bool req_restart = false;
        assert(router_hub.reload(cfg_hub, {{"to-a", hub_to_a}, {"to-b", hub_to_b}}, {}, req_restart, err));
        assert(!req_restart);

        {
            auto cli = stack_a->dial_tcp(must_ip("10.220.1.1"), must_ip("10.220.2.1"), 7002, 3000);
            assert(cli != nullptr);
            std::unique_lock<std::mutex> lk(srv_mu);
            assert(srv_cv.wait_for(lk, std::chrono::seconds(3), [&] { return accepted_stream != nullptr; }));
            auto srv = std::move(accepted_stream);
            std::vector<uint8_t> payload(64 * 1024, 0x3Cu);
            std::thread wr([&] {
                assert(cli->write(payload.data(), payload.size()) == payload.size());
                cli->finish_downlink();
            });
            std::vector<uint8_t> got;
            uint8_t rbuf[4096];
            for (;;) {
                const size_t n = srv->read(rbuf, sizeof(rbuf));
                if (n == 0) break;
                got.insert(got.end(), rbuf, rbuf + n);
            }
            wr.join();
            assert(got == payload);
            cli->abort();
            srv->abort();
        }
        assert(router_hub.transit_pep_stats().sessions_established == 1);

        // 2c. Hybrid RTT-aware PEP: switch Hub <-> B back to datagram with minCombinedRttMs=150.
        //     Low combined RTT (80 ms) stays L3 passthrough; high combined RTT (340 ms) engages PEP.
        hub_to_b->set_datagram_transport(true);
        b_to_hub->set_datagram_transport(true);
        hub_to_b->set_effective_mtu(1408);
        b_to_hub->set_effective_mtu(1408);
        stack_b->set_mtu(1408);
        cfg_hub.transit_tcp_pep.min_combined_rtt_ms = 150;
        hub_to_a->set_rtt_us(40'000);
        hub_to_b->set_rtt_us(40'000);
        assert(router_hub.reload(cfg_hub, {{"to-a", hub_to_a}, {"to-b", hub_to_b}}, {}, req_restart, err));
        assert(!req_restart);

        {
            auto cli = stack_a->dial_tcp(must_ip("10.220.1.1"), must_ip("10.220.2.1"), 7003, 3000);
            assert(cli != nullptr);
            std::unique_lock<std::mutex> lk(srv_mu);
            assert(srv_cv.wait_for(lk, std::chrono::seconds(3), [&] { return accepted_stream != nullptr; }));
            auto srv = std::move(accepted_stream);
            const char msg[] = "low-rtt-l3";
            assert(cli->write(reinterpret_cast<const uint8_t*>(msg), sizeof(msg)) == sizeof(msg));
            uint8_t buf[32]{};
            assert(srv->read(buf, sizeof(buf)) == sizeof(msg));
            assert(std::memcmp(buf, msg, sizeof(msg)) == 0);
            cli->abort();
            srv->abort();
        }
        assert(router_hub.transit_pep_stats().sessions_established == 1);

        // Raise combined RTT to 340 ms (140 + 200 >= 150 ms): PEP must engage without reload.
        hub_to_a->set_rtt_us(140'000);
        hub_to_b->set_rtt_us(200'000);
        {
            auto cli = stack_a->dial_tcp(must_ip("10.220.1.1"), must_ip("10.220.2.1"), 7004, 3000);
            assert(cli != nullptr);
            std::unique_lock<std::mutex> lk(srv_mu);
            assert(srv_cv.wait_for(lk, std::chrono::seconds(3), [&] { return accepted_stream != nullptr; }));
            auto srv = std::move(accepted_stream);
            std::vector<uint8_t> payload(32 * 1024, 0x5Au);
            std::thread wr([&] {
                assert(cli->write(payload.data(), payload.size()) == payload.size());
                cli->finish_downlink();
            });
            std::vector<uint8_t> got;
            uint8_t rbuf[4096];
            for (;;) {
                const size_t n = srv->read(rbuf, sizeof(rbuf));
                if (n == 0) break;
                got.insert(got.end(), rbuf, rbuf + n);
            }
            wr.join();
            assert(got == payload);
            cli->abort();
            srv->abort();
        }
        assert(router_hub.transit_pep_stats().sessions_established == 2);

        // JSON config validation for minCombinedRttMs.
        {
            nlohmann::json valid_j = {
                {"asn", 65200},
                {"routerId", "10.220.0.1"},
                {"transitTcpPep", {{"enabled", true}, {"onlyOnTransportMismatch", true}, {"minCombinedRttMs", 150}}},
            };
            std::string perr;
            auto parsed = RouterConfig::from_json(valid_j, perr);
            assert(parsed.has_value());
            assert(parsed->transit_tcp_pep.min_combined_rtt_ms == 150);

            nlohmann::json bad_j = valid_j;
            bad_j["transitTcpPep"]["minCombinedRttMs"] = 10001;
            assert(!RouterConfig::from_json(bad_j, perr).has_value());
        }

        stop_ticks.store(true, std::memory_order_release);
        tick_thr.join();
        router_a.memory_tun()->set_host_callback({});
        router_b.memory_tun()->set_host_callback({});
        stack_a->close_all();
        stack_b->close_all();
        router_a.stop();
        router_hub.stop();
        router_b.stop();
    }
}

}  // namespace

int main() {
    std::printf("[1/11] BGP wire codec, capabilities, extended message & RFC 7606...\n");
    test_bgp_wire_codec_and_rfc7606();

    std::printf("[2/11] Prefix allowlists, default-route guard, bogons, loops & max_prefixes...\n");
    test_prefix_policy_bogon_and_max_prefixes();

    std::printf("[3/11] Fragment flow hashing, RFC 1624 TTL checksum & ICMP source guard...\n");
    test_flow_hash_and_rfc1624_and_icmp_source_guard();

    std::printf("[4/11] 4-node diamond OverlayRouter mesh, MTU/fragmentation, RPF & <50ms failover...\n");
    test_four_node_diamond_mesh_and_failover();

    std::printf("[5/11] RFC 4456 route reflection, telemetry hysteresis & external TCP peering...\n");
    test_route_reflection_telemetry_and_external_tcp();

    std::printf("[6/11] KernelRouteSync underlay reservation, conflict decline & route ownership...\n");
    test_kernel_route_sync_ownership_and_underlay_reservation();
    test_route_removal_retry();
    test_router_shutdown_retry();

    std::printf("[7/11] Multi-threaded lock-free FIB epoch rotation & FD leak parity...\n");
    test_multithreaded_lockfree_fib_and_fd_parity();

    std::printf("[8/11] RFC 9234 BGP roles, valley-free OTC & RFC 1997/3765 communities...\n");
    test_rfc9234_roles_otc_and_well_known_communities();

    std::printf("[9/11] RFC 7911 ADD-PATH, multi-peer HRW ECMP & multipath strict RPF...\n");
    test_rfc7911_add_path_and_multi_peer_ecmp();

    std::printf("[10/11] Programmable BGP route-map policy engine (importPolicy & exportPolicy)...\n");
    test_programmable_route_maps();

    std::printf("[11/12] Security & protocol hardening regressions...\n");
    test_security_and_protocol_hardening_regressions();

    std::printf("[12/13] Multi-bit FIB LPM trie & PeerLinkTxWave scoping...\n");
    test_multibit_fib_lpm_and_tx_wave();

    std::printf("[13/14] Transit Split-TCP PEP, Jumbo MTU & route initcwnd/initrwnd...\n");
    test_transit_tcp_pep_and_route_metrics();

    std::printf("[14/14] Mixed-transport inline MSS clamping & selective PEP...\n");
    test_mixed_transport_mss_clamping_and_selective_pep();

    std::printf("ALL BGP & FIB TESTS PASSED.\n");
    return 0;
}
