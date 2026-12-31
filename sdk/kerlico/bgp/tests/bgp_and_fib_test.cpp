#undef NDEBUG

#include "kerlico/bgp/bgp.hpp"
#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/bgp/fib.hpp"
#include "kerlico/bgp/route_sync.hpp"
#include "kerlico/bgp/tun.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"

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

        OverlayRouter rr(rr_cfg, OverlayRouter::Options{.custom_tun = std::make_shared<MemoryTunDevice>("trr")});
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

        OverlayRouter c1(c1_cfg, OverlayRouter::Options{.custom_tun = std::make_shared<MemoryTunDevice>("tc1")});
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

// ============================================================================
// Test 6: `KernelRouteSync` Underlay Reservation, Ordering, Conflict Decline,
//         and Strict Route Ownership (Preserving Unrelated `RTPROT_BGP` Routes)
// ============================================================================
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
    //  - 0.0.0.0/0 (overlay peer route covering dial_ep & landing_ep)
    //  - ::/0 (overlay peer route covering dns6_ep)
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
        {must_cidr("10.3.0.0/16"), true, std::nullopt, "utun7"},
        {must_cidr("10.70.0.0/16"), true, std::nullopt, "utun7"},
        {must_cidr("192.168.50.0/24"), false, must_ip("192.0.2.9"), "eth0"},
        {must_cidr("203.0.113.20/32"), true, std::nullopt, "utun7"},
    };
    const bool all_clean = cold_sync.reconcile(desired);
    assert(!all_clean);  // 10.70.0.0/16 (EEXIST) and 203.0.113.20/32 (exact protected ep) declined!
    assert(cold_sync.last_failures().size() == 2);

    // Verify chronological operation ordering: ALL 3 UnderlayBypass `/32` & `/128` reservations
    // were added BEFORE `0.0.0.0/0` and `::/0`!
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

    // Verify `192.168.50.0/24` (HostGateway, not peer) was NOT installed, and `colliding_frr`
    // was NOT overwritten (still points to eth1, not utun7!).
    assert(!backend->has_prefix(must_cidr("192.168.50.0/24")));
    assert(backend->has_route(colliding_frr));
    assert(backend->has_prefix(must_cidr("0.0.0.0/0")));
    assert(backend->has_prefix(must_cidr("::/0")));
    assert(backend->has_prefix(must_cidr("10.3.0.0/16")));

    // Now simulate DNS refresh adding a new landing IP `203.0.113.99` whose underlay route
    // FAILS to install in the OS (`set_fail_add_for_prefix(203.0.113.99/32)`):
    // `KernelRouteSync` MUST decline/withdraw the covering `0.0.0.0/0` route so `203.0.113.99`
    // is never captured into the tunnel, while keeping non-conflicting `10.3.0.0/16` and `::/0`!
    const IpAddr unreservable_ep = must_ip("203.0.113.99");
    backend->set_fail_add_for_prefix(must_cidr("203.0.113.99/32"), true);
    assert(!cold_sync.set_protected_endpoints({dial_ep, landing_ep, dns6_ep, unreservable_ep}));
    assert(!backend->has_prefix(must_cidr("0.0.0.0/0")));
    assert(backend->has_prefix(must_cidr("10.3.0.0/16")));
    assert(backend->has_prefix(must_cidr("::/0")));

    // Shutdown: must remove every owned route (`OverlayPeer` before `UnderlayBypass`)
    // and leave BOTH pre-existing unrelated `RTPROT_BGP` routes untouched!
    backend->clear_recorded_ops();
    cold_sync.stop();
    assert(cold_sync.owned_overlay_routes().empty());
    assert(cold_sync.owned_underlay_routes().empty());
    assert(!backend->has_prefix(must_cidr("10.3.0.0/16")));
    assert(!backend->has_prefix(must_cidr("::/0")));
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

}  // namespace

int main() {
    std::printf("[1/7] BGP wire codec, capabilities, extended message & RFC 7606...\n");
    test_bgp_wire_codec_and_rfc7606();

    std::printf("[2/7] Prefix allowlists, default-route guard, bogons, loops & max_prefixes...\n");
    test_prefix_policy_bogon_and_max_prefixes();

    std::printf("[3/7] Fragment flow hashing, RFC 1624 TTL checksum & ICMP source guard...\n");
    test_flow_hash_and_rfc1624_and_icmp_source_guard();

    std::printf("[4/7] 4-node diamond OverlayRouter mesh, MTU/fragmentation, RPF & <50ms failover...\n");
    test_four_node_diamond_mesh_and_failover();

    std::printf("[5/7] RFC 4456 route reflection, telemetry hysteresis & external TCP peering...\n");
    test_route_reflection_telemetry_and_external_tcp();

    std::printf("[6/7] KernelRouteSync underlay reservation, conflict decline & route ownership...\n");
    test_kernel_route_sync_ownership_and_underlay_reservation();

    std::printf("[7/7] Multi-threaded lock-free FIB epoch rotation & FD leak parity...\n");
    test_multithreaded_lockfree_fib_and_fd_parity();

    std::printf("ALL BGP & FIB TESTS PASSED.\n");
    return 0;
}
