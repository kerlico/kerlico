#include "kerlico/server/server.hpp"
#include "lshpack.h"

#undef NDEBUG
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <span>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

uint16_t free_loopback_port(int socktype = SOCK_STREAM) {
    int fd = ::socket(AF_INET, socktype, 0);
    assert(fd >= 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    const int brc = ::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin));
    assert(brc == 0);
    socklen_t len = sizeof(sin);
    const int grc = ::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &len);
    assert(grc == 0);
    const uint16_t port = ntohs(sin.sin_port);
    ::close(fd);
    assert(port != 0);
    return port;
}

// DNS needs the same port for TCP and UDP. A UDP-only probe can select a
// port still occupied by an earlier TCP connection, even in a serial run.
uint16_t free_dns_port(uint16_t excluded_port) {
    for (int attempt = 0; attempt < 16; ++attempt) {
        const uint16_t port = free_loopback_port(SOCK_STREAM);
        if (port == excluded_port) continue;
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        const int rc = ::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        const int error = errno;
        ::close(fd);
        if (rc == 0) return port;
        assert(error == EADDRINUSE);
    }
    assert(false && "no shared TCP and UDP port available");
    return 0;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 5000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

std::vector<uint8_t> h2_frame(uint8_t type, uint8_t flags, uint32_t sid,
                              const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out(9 + payload.size());
    const size_t len = payload.size();
    out[0] = static_cast<uint8_t>((len >> 16) & 0xFF);
    out[1] = static_cast<uint8_t>((len >> 8) & 0xFF);
    out[2] = static_cast<uint8_t>(len & 0xFF);
    out[3] = type;
    out[4] = flags;
    out[5] = static_cast<uint8_t>((sid >> 24) & 0x7F);
    out[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    out[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    out[8] = static_cast<uint8_t>(sid & 0xFF);
    if (!payload.empty()) std::memcpy(out.data() + 9, payload.data(), payload.size());
    return out;
}

void push_varint(std::vector<uint8_t>& out, uint64_t v) {
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        out.push_back(b);
    } while (v != 0);
}

std::vector<uint8_t> proto_str(uint32_t field, const std::string& s) {
    std::vector<uint8_t> out;
    push_varint(out, (uint64_t(field) << 3) | 2);
    push_varint(out, s.size());
    out.insert(out.end(), s.begin(), s.end());
    return out;
}

std::vector<uint8_t> wrap_grpc(const std::vector<uint8_t>& proto) {
    std::vector<uint8_t> out(5 + proto.size());
    out[0] = 0;
    const uint32_t n = static_cast<uint32_t>(proto.size());
    out[1] = static_cast<uint8_t>((n >> 24) & 0xFF);
    out[2] = static_cast<uint8_t>((n >> 16) & 0xFF);
    out[3] = static_cast<uint8_t>((n >> 8) & 0xFF);
    out[4] = static_cast<uint8_t>(n & 0xFF);
    if (!proto.empty()) std::memcpy(out.data() + 5, proto.data(), proto.size());
    return out;
}

bool send_bytes(int fd, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    size_t off = 0;
    while (off < len) {
#ifdef MSG_NOSIGNAL
        const ssize_t n = ::send(fd, p + off, len - off, MSG_NOSIGNAL);
#else
        const ssize_t n = ::send(fd, p + off, len - off, 0);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

int connect_h2_client(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    timeval tv{3, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin));
    assert(rc == 0);
    const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const bool p_ok = send_bytes(fd, preface, 24);
    assert(p_ok);
    const auto sf = h2_frame(4, 0, 0, {});
    const bool s_ok = send_bytes(fd, sf.data(), sf.size());
    assert(s_ok);
    return fd;
}

std::vector<uint8_t> encode_request_headers(lshpack_enc& enc, const std::string& path) {
    std::vector<uint8_t> hblock;
    auto add = [&](std::string_view k, std::string_view v) {
        std::string scratch;
        scratch.reserve(k.size() + v.size());
        scratch.append(k);
        scratch.append(v);
        lsxpack_header_t xhdr;
        lsxpack_header_set_offset2(&xhdr, scratch.data(), 0, k.size(), k.size(), v.size());
        uint8_t tmp[4096];
        unsigned char* end = lshpack_enc_encode(&enc, tmp, tmp + sizeof(tmp), &xhdr);
        assert(end > tmp);
        hblock.insert(hblock.end(), tmp, end);
    };
    add(":method", "POST");
    add(":path", path);
    add(":scheme", "http");
    add("content-type", "application/grpc");
    return hblock;
}

std::pair<std::string, std::vector<uint8_t>> unary_rpc(uint16_t port,
                                                       const std::string& path,
                                                       const std::vector<uint8_t>& raw_proto) {
    int fd = connect_h2_client(port);
    lshpack_enc enc;
    const int enc_rc = lshpack_enc_init(&enc);
    assert(enc_rc == 0);
    const auto hblock = encode_request_headers(enc, path);
    lshpack_enc_cleanup(&enc);

    const auto hf = h2_frame(1, 0x04, 1, hblock);
    const auto df = h2_frame(0, 0x01, 1, wrap_grpc(raw_proto));
    assert(send_bytes(fd, hf.data(), hf.size()));
    assert(send_bytes(fd, df.data(), df.size()));

    lshpack_dec dec;
    lshpack_dec_init(&dec);
    std::string status;
    std::vector<uint8_t> data;
    for (;;) {
        uint8_t hdr[9];
        if (::recv(fd, hdr, 9, MSG_WAITALL) != 9) break;
        const uint32_t flen = (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | hdr[2];
        const uint8_t ftype = hdr[3];
        std::vector<uint8_t> fpay(flen);
        if (flen > 0 &&
            ::recv(fd, fpay.data(), flen, MSG_WAITALL) != static_cast<ssize_t>(flen)) {
            break;
        }
        if (ftype == 1 && !fpay.empty()) {
            const unsigned char* src = fpay.data();
            const unsigned char* src_end = src + fpay.size();
            char dbuf[4096];
            while (src < src_end) {
                lsxpack_header_t xhdr;
                lsxpack_header_prepare_decode(&xhdr, dbuf, 0, sizeof(dbuf));
                if (lshpack_dec_decode(&dec, &src, src_end, &xhdr) != 0) break;
                std::string_view k(lsxpack_header_get_name(&xhdr), xhdr.name_len);
                std::string_view v(lsxpack_header_get_value(&xhdr), xhdr.val_len);
                if (k == "grpc-status") status.assign(v);
            }
        } else if (ftype == 0) {
            data.insert(data.end(), fpay.begin(), fpay.end());
        }
        if (!status.empty()) break;
    }
    lshpack_dec_cleanup(&dec);
    ::close(fd);
    std::vector<uint8_t> body;
    if (data.size() >= 5 && data[0] == 0) {
        body.assign(data.begin() + 5, data.end());
    }
    return {status, body};
}

bool wait_peer_closed(int fd) {
    uint8_t buf[1024];
    for (int i = 0; i < 512; ++i) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n == 0) return true;
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno != EAGAIN && errno != EWOULDBLOCK;
        }
    }
    return false;
}

void test_api_callback_failures() {
    Stats stats;
    GrpcApiServer api(
        stats,
        [](const auto&, const auto&, const auto&) -> bool { throw std::runtime_error("add"); },
        [](const auto&, const auto&) -> bool { throw std::runtime_error("remove"); });
    assert(api.start("127.0.0.1", 0));
    const auto port = api.bound_port();
    auto user = proto_str(1, "node-a");
    const auto email = proto_str(2, "test@example.org");
    user.insert(user.end(), email.begin(), email.end());
    for (const auto* name : {"/kerlico.Users/Add", "/kerlico.Users/Remove"}) {
        const auto [status, data] = unary_rpc(port, name, user);
        assert(status == "13" && data.empty());
    }
    const auto [status, data] = unary_rpc(port, "/kerlico.Stats/Get", proto_str(1, "requests"));
    assert(status == "0" && !data.empty());
}

void test_grpc_api_hardening() {
    Stats stats;
    stats.add("inbound>>>n1>>>traffic>>>uplink", 4096);
    GrpcApiServer api(
        stats,
        [](const std::string&, const std::string&, const Settings&) { return true; },
        [](const std::string&, const std::string&) { return true; });
    const bool started = api.start("127.0.0.1", 0);
    assert(started);
    const uint16_t port = api.bound_port();
    assert(port != 0);

    // 1. 64-bit integer wrap-around regression in `parse_unary_proto` (`slen->first = UINT64_MAX`).
    {
        std::vector<uint8_t> overflow_top;
        overflow_top.push_back(0x0A);  // field 1, wire type 2
        push_varint(overflow_top, 0xFFFFFFFFFFFFFFFFULL);
        auto [st, _] = unary_rpc(port, "/kerlico.Users/Add", overflow_top);
        assert(st == "3");
    }

    // 2. 64-bit integer wrap-around regression in `parse_kv_entry` (`field 3` nested kv).
    {
        std::vector<uint8_t> bad_kv;
        bad_kv.push_back(0x0A);  // key field 1, wire type 2
        push_varint(bad_kv, 0xFFFFFFFFFFFFFFFFULL);

        std::vector<uint8_t> overflow_nested = proto_str(1, "node-a");
        const auto f2 = proto_str(2, "user@test");
        overflow_nested.insert(overflow_nested.end(), f2.begin(), f2.end());
        overflow_nested.push_back(0x1A);  // field 3, wire type 2
        push_varint(overflow_nested, bad_kv.size());
        overflow_nested.insert(overflow_nested.end(), bad_kv.begin(), bad_kv.end());

        auto [st, _] = unary_rpc(port, "/kerlico.Users/Add", overflow_nested);
        assert(st == "3");
    }

    // 3. Decoded HPACK header list cap (`<= 64 KiB` against dynamic-table expansion bomb).
    {
        int fd = connect_h2_client(port);
        lshpack_enc enc;
        const int enc_rc = lshpack_enc_init(&enc);
        assert(enc_rc == 0);
        std::vector<uint8_t> bomb = encode_request_headers(enc, "/kerlico.Stats/Get");
        // Insert one 2048-byte custom header into dynamic table (index 62 = 0xBE).
        const std::string big_val(2048, 'x');
        std::string scratch = "x-pad" + big_val;
        lsxpack_header_t xhdr;
        lsxpack_header_set_offset2(&xhdr, scratch.data(), 0, 5, 5, big_val.size());
        uint8_t tmp[4096];
        unsigned char* end = lshpack_enc_encode(&enc, tmp, tmp + sizeof(tmp), &xhdr);
        assert(end > tmp);
        bomb.insert(bomb.end(), tmp, end);
        lshpack_enc_cleanup(&enc);
        // Repeat 1-byte indexed header `0xBE` 40 times (~82 KiB decoded in < 2.3 KiB compressed).
        bomb.insert(bomb.end(), 40, 0xBE);
        const auto hf = h2_frame(1, 0x05, 1, bomb);
        (void)send_bytes(fd, hf.data(), hf.size());
        assert(wait_peer_closed(fd));
        ::close(fd);
    }

    // 4. Consecutive padded-zero DATA frames without progress must close connection.
    {
        int fd = connect_h2_client(port);
        lshpack_enc enc;
        const int enc_rc = lshpack_enc_init(&enc);
        assert(enc_rc == 0);
        const auto hblock = encode_request_headers(enc, "/kerlico.Stats/Get");
        lshpack_enc_cleanup(&enc);
        const auto hf = h2_frame(1, 0x04, 1, hblock);  // END_HEADERS without END_STREAM
        assert(send_bytes(fd, hf.data(), hf.size()));
        const std::vector<uint8_t> pad_only = {4, 0, 0, 0, 0};
        const auto df = h2_frame(0, 0x08, 1, pad_only);  // PADDED, 0 data bytes
        for (int i = 0; i < 16; ++i) {
            if (!send_bytes(fd, df.data(), df.size())) break;
        }
        assert(wait_peer_closed(fd));
        ::close(fd);
    }

    // 5. Control-frame (`PING`) flood without stream progress must close connection.
    {
        int fd = connect_h2_client(port);
        const std::vector<uint8_t> ping_body(8, 0x42);
        const auto pf = h2_frame(6, 0x00, 0, ping_body);
        for (int i = 0; i < 160; ++i) {
            if (!send_bytes(fd, pf.data(), pf.size())) break;
        }
        assert(wait_peer_closed(fd));
        ::close(fd);
    }

    // 6. Peer setting `SETTINGS_INITIAL_WINDOW_SIZE = 0` and pipelining blocked responses
    //    cannot accumulate unbounded stalled streams.
    {
        int fd = connect_h2_client(port);
        const std::vector<uint8_t> zero_win = {0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
        const auto zsf = h2_frame(4, 0x00, 0, zero_win);
        assert(send_bytes(fd, zsf.data(), zsf.size()));

        lshpack_enc enc;
        const int enc_rc = lshpack_enc_init(&enc);
        assert(enc_rc == 0);
        const auto req_body = wrap_grpc(proto_str(1, "inbound>>>n1>>>traffic>>>uplink"));
        for (uint32_t sid = 1; sid <= 21; sid += 2) {
            const auto hb = encode_request_headers(enc, "/kerlico.Stats/Get");
            const auto hf = h2_frame(1, 0x04, sid, hb);
            const auto df = h2_frame(0, 0x01, sid, req_body);
            if (!send_bytes(fd, hf.data(), hf.size()) ||
                !send_bytes(fd, df.data(), df.size())) {
                break;
            }
        }
        lshpack_enc_cleanup(&enc);
        assert(wait_peer_closed(fd));
        ::close(fd);
    }

    // 7. Server remains healthy and returns exact non-empty Stats/Get protobuf body.
    {
        const std::string key = "inbound>>>n1>>>traffic>>>uplink";
        auto [st, body] = unary_rpc(port, "/kerlico.Stats/Get", proto_str(1, key));
        assert(st == "0");
        std::vector<uint8_t> expected = proto_str(1, key);
        expected.push_back(0x10);
        push_varint(expected, 4096);
        assert(body == expected);
    }

    // 8. Concurrent client bound (`kMaxConcurrentClients = 64`) + immediate `stop()` wakeup
    //    via `stop_pipe_` on both macOS and Linux.
    {
        std::vector<int> fds;
        fds.reserve(72);
        for (size_t i = 0; i < GrpcApiServer::kMaxConcurrentClients + 6; ++i) {
            int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) break;
            timeval tv{2, 0};
            (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = htons(port);
            if (::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
                ::close(fd);
                break;
            }
            const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            (void)send_bytes(fd, preface, 24);
            fds.push_back(fd);
        }
        assert(fds.size() > GrpcApiServer::kMaxConcurrentClients);

        // Excess client beyond 64 must be closed promptly without waiting for idle timeout.
        assert(wait_peer_closed(fds.back()));

        const auto t0 = std::chrono::steady_clock::now();
        api.stop();
        const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        assert(stop_ms < 2000);
        for (int fd : fds) ::close(fd);
    }
}

// ------------------------------------------------ In-Memory Loop PeerLink ---

struct LoopPipeState {
    std::mutex mu;
    std::deque<uint8_t> a_to_b_bgp;
    std::deque<uint8_t> b_to_a_bgp;
    std::function<void()> a_bgp_cb;
    std::function<void()> b_bgp_cb;
    PeerLink::PacketSinkFn a_pkt_sink;
    PeerLink::PacketSinkFn b_pkt_sink;
};

class LoopBgpChannel final : public BgpByteChannel {
public:
    LoopBgpChannel(std::shared_ptr<LoopPipeState> st, bool side_a)
        : st_(std::move(st)), side_a_(side_a) {}

    size_t try_write(std::span<const uint8_t> bytes) override {
        std::function<void()> peer_cb;
        {
            std::lock_guard<std::mutex> lock(st_->mu);
            auto& dst = side_a_ ? st_->a_to_b_bgp : st_->b_to_a_bgp;
            dst.insert(dst.end(), bytes.begin(), bytes.end());
            peer_cb = side_a_ ? st_->b_bgp_cb : st_->a_bgp_cb;
        }
        if (peer_cb) peer_cb();
        return bytes.size();
    }

    size_t try_read(std::span<uint8_t> out) override {
        std::lock_guard<std::mutex> lock(st_->mu);
        auto& src = side_a_ ? st_->b_to_a_bgp : st_->a_to_b_bgp;
        const size_t n = std::min(out.size(), src.size());
        for (size_t i = 0; i < n; ++i) {
            out[i] = src.front();
            src.pop_front();
        }
        return n;
    }

    bool session_open() const override { return true; }
    uint64_t session_epoch() const override { return 1; }
    void reset_session() override {}
    void set_event_callback(std::function<void()> on_event) override {
        std::lock_guard<std::mutex> lock(st_->mu);
        if (side_a_) {
            st_->a_bgp_cb = std::move(on_event);
        } else {
            st_->b_bgp_cb = std::move(on_event);
        }
    }

private:
    std::shared_ptr<LoopPipeState> st_;
    bool side_a_{true};
};

class LoopPeerLink final : public PeerLink {
public:
    LoopPeerLink(std::shared_ptr<LoopPipeState> st, bool side_a,
                 std::function<void()> on_stop = {})
        : st_(std::move(st)),
          side_a_(side_a),
          ch_(st_, side_a),
          on_stop_(std::move(on_stop)) {
        metrics_.state = LinkHealthState::Ready;
        metrics_.control_up = true;
        metrics_.data_ready = true;
        metrics_.active_data_slots = 1;
        metrics_.data_rtt_us = 500;
    }

    bool send_ip_packet(std::span<const uint8_t> ip_packet, uint32_t) override {
        if (stopped_.load(std::memory_order_acquire)) return false;
        PacketSinkFn sink;
        {
            std::lock_guard<std::mutex> lock(st_->mu);
            sink = side_a_ ? st_->b_pkt_sink : st_->a_pkt_sink;
        }
        if (sink) sink(ip_packet);
        return true;
    }

    uint16_t effective_mtu() const override { return 1360; }

    void set_packet_sink(PacketSinkFn sink) override {
        std::lock_guard<std::mutex> lock(st_->mu);
        if (side_a_) {
            st_->a_pkt_sink = std::move(sink);
        } else {
            st_->b_pkt_sink = std::move(sink);
        }
    }

    void set_state_callback(StateCallbackFn on_state) override {
        if (on_state) on_state(metrics_);
    }

    BgpByteChannel& bgp_channel() override { return ch_; }
    LinkMetrics metrics() const override { return metrics_; }

    void stop() override {
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
        {
            std::lock_guard<std::mutex> lock(st_->mu);
            if (side_a_) {
                st_->a_pkt_sink = {};
                st_->a_bgp_cb = {};
            } else {
                st_->b_pkt_sink = {};
                st_->b_bgp_cb = {};
            }
        }
        if (on_stop_) on_stop_();
    }

private:
    std::shared_ptr<LoopPipeState> st_;
    bool side_a_{true};
    LoopBgpChannel ch_;
    LinkMetrics metrics_{};
    std::atomic<bool> stopped_{false};
    std::function<void()> on_stop_;
};

std::optional<std::vector<uint8_t>> build_a_record_answer(const uint8_t* query, size_t len,
                                                          const char* ipv4) {
    if (len < 12) return std::nullopt;
    size_t pos = 12;
    while (pos < len && query[pos] != 0) {
        pos += 1 + static_cast<size_t>(query[pos]);
    }
    if (pos + 5 > len) return std::nullopt;
    const size_t qend = pos + 5;
    const uint16_t qtype = (uint16_t(query[pos + 1]) << 8) | query[pos + 2];

    std::vector<uint8_t> resp;
    resp.push_back(query[0]);
    resp.push_back(query[1]);
    resp.push_back(0x81);
    resp.push_back(0x80);
    resp.push_back(0x00);
    resp.push_back(0x01);  // QDCOUNT = 1
    resp.push_back(0x00);
    resp.push_back(qtype == dns_wire::kTypeA ? 0x01 : 0x00);  // ANCOUNT
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.insert(resp.end(), query + 12, query + qend);

    if (qtype == dns_wire::kTypeA) {
        in_addr a4{};
        const int ok = ::inet_pton(AF_INET, ipv4, &a4);
        assert(ok == 1);
        const uint8_t rr_hdr[] = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
                                  0x00, 0x00, 0x00, 0x3C, 0x00, 0x04};
        resp.insert(resp.end(), rr_hdr, rr_hdr + sizeof(rr_hdr));
        const auto* raw = reinterpret_cast<const uint8_t*>(&a4);
        resp.insert(resp.end(), raw, raw + 4);
    }
    return resp;
}

void test_forward_lookup_failure(bgp::OverlayRouter& router, const DnsConfig& config) {
    Stats stats;
    std::atomic<int> attempts{0};
    auto resolver = std::make_shared<DnsResolver>(config);
    resolver->set_exchange_fn([&](const DnsUpstream&, Transport, const uint8_t*, size_t)
                                  -> std::optional<std::vector<uint8_t>> {
        ++attempts;
        throw std::runtime_error("lookup unavailable");
    });

    PortForwardManager forwards(router, resolver, stats);
    ForwardConfig rule;
    rule.tag = "lookup";
    rule.listen = "127.0.0.1";
    rule.target = "unavailable.internal";
    rule.transport = ForwardTransport::Both;
    std::string error;
    // Reserve only UDP so the first TCP binding succeeds and must roll back.
    int occupied = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(occupied >= 0);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(::bind(occupied, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0);
    socklen_t local_len = sizeof(local);
    assert(::getsockname(occupied, reinterpret_cast<sockaddr*>(&local), &local_len) == 0);
    const auto busy = ntohs(local.sin_port);
    rule.port_ranges = {{busy, busy}};
    assert(!forwards.start({rule}, error));
    assert(forwards.bound_socket_count() == 0);
    ::close(occupied);
    error.clear();
    uint16_t port = 0;
    for (int i = 0; i < 8; ++i) {
        port = i == 0 ? busy : free_loopback_port();
        rule.port_ranges = {{port, port}};
        if (forwards.start({rule}, error)) break;
    }
    assert(forwards.bound_socket_count() == 2);

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer.sin_port = htons(port);
    const auto* to = reinterpret_cast<const sockaddr*>(&peer);

    // A failed TCP lookup must close the accepted descriptor before shutdown.
    int client = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(client >= 0 && ::connect(client, to, sizeof(peer)) == 0);
    pollfd event{client, POLLIN, 0};
    char byte;
    const bool closed = ::poll(&event, 1, 1500) == 1 &&
                        ::recv(client, &byte, 1, MSG_DONTWAIT) == 0;
    ::close(client);
    assert(attempts.load() == 1);

    // A failed refresh must release the pending state so another datagram can
    // start a new lookup once the one-second negative cache entry expires.
    int sender = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(sender >= 0);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (attempts.load() < 3 && std::chrono::steady_clock::now() < deadline) {
        assert(::sendto(sender, "x", 1, 0, to, sizeof(peer)) == 1);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ::close(sender);
    forwards.stop();
    assert(attempts.load() >= 3);
    assert(closed);
}

void test_port_forward_async_dns_and_shutdown_race() {
    auto pipe = std::make_shared<LoopPipeState>();
    auto link_a = std::make_shared<LoopPeerLink>(pipe, /*side_a=*/true);
    auto link_b = std::make_shared<LoopPeerLink>(pipe, /*side_a=*/false);

    auto tun_a = std::make_shared<bgp::MemoryTunDevice>("tun-a", 1360);
    auto tun_b = std::make_shared<bgp::MemoryTunDevice>("tun-b", 1360);

    bgp::RouterConfig rcfg_a;
    rcfg_a.asn = 65101;
    rcfg_a.router_id = *ip_stack::IpAddr::parse("10.10.0.1");
    rcfg_a.forward_client_enabled = true;
    rcfg_a.networks.push_back(*bgp::parse_strict_cidr("10.10.0.1/32"));
    bgp::LinkNeighborConfig nb_a;
    nb_a.link = "ab";
    nb_a.remote_asn = 65102;
    nb_a.allow_in_prefixes.push_back(*bgp::PrefixRule::parse(std::string("10.30.0.1/32")));
    nb_a.allow_out_prefixes.push_back(*bgp::PrefixRule::parse(std::string("10.10.0.1/32")));
    rcfg_a.neighbors.push_back(nb_a);

    bgp::RouterConfig rcfg_b;
    rcfg_b.asn = 65102;
    rcfg_b.router_id = *ip_stack::IpAddr::parse("10.30.0.1");
    rcfg_b.tun.enabled = true;
    rcfg_b.tun.addresses.push_back(*bgp::parse_interface_cidr("10.30.0.1/32"));
    rcfg_b.networks.push_back(*bgp::parse_strict_cidr("10.30.0.1/32"));
    bgp::LinkNeighborConfig nb_b;
    nb_b.link = "ba";
    nb_b.remote_asn = 65101;
    nb_b.allow_in_prefixes.push_back(*bgp::PrefixRule::parse(std::string("10.10.0.1/32")));
    nb_b.allow_out_prefixes.push_back(*bgp::PrefixRule::parse(std::string("10.30.0.1/32")));
    rcfg_b.neighbors.push_back(nb_b);

    bgp::OverlayRouter::Options opts_a;
    opts_a.custom_tun = tun_a;
    opts_a.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
    bgp::OverlayRouter router_a(rcfg_a, std::move(opts_a));

    bgp::OverlayRouter::Options opts_b;
    opts_b.custom_tun = tun_b;
    opts_b.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
    bgp::OverlayRouter router_b(rcfg_b, std::move(opts_b));

    std::string err;
    const bool add_a = router_a.add_peer_link("ab", link_a, err);
    assert(add_a);
    const bool add_b = router_b.add_peer_link("ba", link_b, err);
    assert(add_b);
    const bool start_b = router_b.start(err);
    assert(start_b);
    const bool start_a = router_a.start(err);
    assert(start_a);

    const auto ip_a = *ip_stack::IpAddr::parse("10.10.0.1");
    const auto ip_b = *ip_stack::IpAddr::parse("10.30.0.1");
    assert(wait_until([&] {
        const auto fib_a = router_a.current_fib();
        const auto fib_b = router_b.current_fib();
        if (!fib_a || !fib_b) return false;
        const auto* r_ab = fib_a->lookup(ip_b);
        const auto* r_ba = fib_b->lookup(ip_a);
        return r_ab != nullptr && r_ab->disposition == bgp::FibDisposition::PeerLink &&
               r_ba != nullptr && r_ba->disposition == bgp::FibDisposition::PeerLink;
    }));

    // Reflect raw IPv4 UDP packets arriving at `tun_b` back toward `10.10.0.1`.
    std::atomic<bool> stop_reflector{false};
    std::atomic<uint16_t> last_client_ephemeral_port{0};
    std::thread reflector([&]() {
        while (!stop_reflector.load(std::memory_order_acquire)) {
            auto pkt = tun_b->wait_pop_to_host(std::chrono::milliseconds(10));
            if (!pkt.has_value() || pkt->size() < 28) continue;
            const size_t ihl = static_cast<size_t>((*pkt)[0] & 0x0Fu) * 4;
            if (((*pkt)[0] >> 4) != 4 || (*pkt)[9] != 17 || pkt->size() < ihl + 8) continue;
            ip_stack::IpAddr src_ip{}, dst_ip{};
            std::span<const uint8_t> sp(*pkt);
            if (!ip_stack::trim_and_extract_ips(sp, src_ip, dst_ip)) continue;
            const uint8_t* udp = sp.data() + ihl;
            const uint16_t src_port = (uint16_t(udp[0]) << 8) | udp[1];
            const uint16_t dst_port = (uint16_t(udp[2]) << 8) | udp[3];
            last_client_ephemeral_port.store(src_port, std::memory_order_release);
            const std::string reply_str =
                "ECHO:" + std::string(reinterpret_cast<const char*>(udp + 8), sp.size() - ihl - 8);
            auto reply_ip = ip_stack::build_udp_ip_packet(
                dst_ip, dst_port, src_ip, src_port,
                reinterpret_cast<const uint8_t*>(reply_str.data()), reply_str.size(), 42);
            (void)tun_b->inject_from_host(std::move(reply_ip));
        }
    });

    // Configure DnsResolver with a 400ms simulated upstream DNS lookup to prove the
    // PortForwardManager reactor never blocks on cold-cache UDP domain resolution.
    DnsConfig dcfg;
    dcfg.strategy = QueryStrategy::UseIPv4;
    DnsUpstream up;
    up.address = "198.51.100.53";
    up.port = 53;
    dcfg.servers.push_back(up);
    test_forward_lookup_failure(router_a, dcfg);
    auto dns = std::make_shared<DnsResolver>(dcfg);
    std::atomic<int> dns_queries{0};
    dns->set_exchange_fn([&](const DnsUpstream&, Transport, const uint8_t* q, size_t qlen) {
        dns_queries.fetch_add(1, std::memory_order_acq_rel);
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        return build_a_record_answer(q, qlen, "10.30.0.1");
    });

    uint16_t port_dns = 0;
    uint16_t port_lit = 0;
    Stats stats;
    PortForwardManager pfm(router_a, dns, stats);
    bool pfm_ok = false;
    for (int bind_attempt = 0; bind_attempt < 8 && !pfm_ok; ++bind_attempt) {
        port_dns = free_loopback_port(SOCK_DGRAM);
        port_lit = free_loopback_port(SOCK_DGRAM);
        if (port_lit == port_dns) continue;

        ForwardConfig fwd_dns;
        fwd_dns.tag = "fwd-dns";
        fwd_dns.listen = "127.0.0.1";
        fwd_dns.port_ranges.push_back(PortRange{port_dns, port_dns});
        fwd_dns.transport = ForwardTransport::Udp;
        fwd_dns.target = "slow-target.internal";
        fwd_dns.target_port = 9000;
        fwd_dns.target_port_mode = ForwardTargetPortMode::Fixed;

        ForwardConfig fwd_lit;
        fwd_lit.tag = "fwd-lit";
        fwd_lit.listen = "127.0.0.1";
        fwd_lit.port_ranges.push_back(PortRange{port_lit, port_lit});
        fwd_lit.transport = ForwardTransport::Udp;
        fwd_lit.target = "10.30.0.1";
        fwd_lit.target_port = 9001;
        fwd_lit.target_port_mode = ForwardTargetPortMode::Fixed;

        err.clear();
        pfm_ok = pfm.start({fwd_dns, fwd_lit}, err);
    }
    assert(pfm_ok);

    int cfd_dns = ::socket(AF_INET, SOCK_DGRAM, 0);
    int cfd_lit = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(cfd_dns >= 0 && cfd_lit >= 0);
    timeval rtv{2, 0};
    (void)::setsockopt(cfd_dns, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    (void)::setsockopt(cfd_lit, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    sockaddr_in dst_dns{};
    dst_dns.sin_family = AF_INET;
    dst_dns.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst_dns.sin_port = htons(port_dns);

    sockaddr_in dst_lit{};
    dst_lit.sin_family = AF_INET;
    dst_lit.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst_lit.sin_port = htons(port_lit);

    // 1. Trigger cold-cache async DNS on `port_dns`, then immediately send on `port_lit`.
    const char msg_dns1[] = "cold-dns";
    const ssize_t s1 = ::sendto(cfd_dns, msg_dns1, std::strlen(msg_dns1), 0,
                                reinterpret_cast<const sockaddr*>(&dst_dns), sizeof(dst_dns));
    assert(s1 == static_cast<ssize_t>(std::strlen(msg_dns1)));
    assert(wait_until([&] { return dns_queries.load(std::memory_order_acquire) >= 1; }, 1000));

    const auto lit_t0 = std::chrono::steady_clock::now();
    const char msg_lit[] = "fast-literal";
    const ssize_t s2 = ::sendto(cfd_lit, msg_lit, std::strlen(msg_lit), 0,
                                reinterpret_cast<const sockaddr*>(&dst_lit), sizeof(dst_lit));
    assert(s2 == static_cast<ssize_t>(std::strlen(msg_lit)));
    char rx_buf[256];
    const ssize_t n_lit = ::recv(cfd_lit, rx_buf, sizeof(rx_buf), 0);
    const auto lit_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - lit_t0)
                            .count();
    assert(n_lit > 0);
    assert(std::string(rx_buf, static_cast<size_t>(n_lit)) == "ECHO:fast-literal");
    // Reactor served `port_lit` while the 400ms DNS query on `port_dns` was still sleeping!
    assert(lit_ms < 300);

    // Cold-cache UDP packet on `port_dns` is also delivered once off-reactor DNS finishes.
    const ssize_t n_dns1 = ::recv(cfd_dns, rx_buf, sizeof(rx_buf), 0);
    assert(n_dns1 > 0);
    assert(std::string(rx_buf, static_cast<size_t>(n_dns1)) == "ECHO:cold-dns");

    // Subsequent packet from a second UDP socket to `port_dns` hits the rule's TTL cache
    // without invoking upstream DNS again.
    const int queries_before = dns_queries.load(std::memory_order_acquire);
    int cfd_dns2 = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(cfd_dns2 >= 0);
    (void)::setsockopt(cfd_dns2, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    const char msg_dns2[] = "cached-dns";
    const ssize_t s3 = ::sendto(cfd_dns2, msg_dns2, std::strlen(msg_dns2), 0,
                                reinterpret_cast<const sockaddr*>(&dst_dns), sizeof(dst_dns));
    assert(s3 == static_cast<ssize_t>(std::strlen(msg_dns2)));
    const ssize_t n_dns2 = ::recv(cfd_dns2, rx_buf, sizeof(rx_buf), 0);
    assert(n_dns2 > 0);
    assert(std::string(rx_buf, static_cast<size_t>(n_dns2)) == "ECHO:cached-dns");
    assert(dns_queries.load(std::memory_order_acquire) == queries_before);

    // 2. Burst > 520 distinct UDP client sessions (exceeding UserSpaceStack per-peer 512-flow
    //    budget) and verify client #0 still forwards seamlessly (re-opening a fresh UdpFlow
    //    whenever an older cached UdpFlow was closed/evicted).
    {
        std::vector<int> burst_fds;
        burst_fds.reserve(528);
        for (int i = 0; i < 528; ++i) {
            int bfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(bfd >= 0);
            const std::string m = "b" + std::to_string(i);
            const ssize_t bs = ::sendto(bfd, m.data(), m.size(), 0,
                                        reinterpret_cast<const sockaddr*>(&dst_lit),
                                        sizeof(dst_lit));
            assert(bs == static_cast<ssize_t>(m.size()));
            burst_fds.push_back(bfd);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        const char retry_msg[] = "after-burst";
        const ssize_t rs = ::sendto(cfd_lit, retry_msg, std::strlen(retry_msg), 0,
                                    reinterpret_cast<const sockaddr*>(&dst_lit), sizeof(dst_lit));
        assert(rs == static_cast<ssize_t>(std::strlen(retry_msg)));
        bool got_retry = false;
        for (int attempt = 0; attempt < 8; ++attempt) {
            const ssize_t rn = ::recv(cfd_lit, rx_buf, sizeof(rx_buf), 0);
            if (rn > 0 && std::string(rx_buf, static_cast<size_t>(rn)) == "ECHO:after-burst") {
                got_retry = true;
                break;
            }
        }
        assert(got_retry);
        for (int bfd : burst_fds) ::close(bfd);
    }

    // 3. Concurrent return-datagram flood during `pfm.stop()` to verify `listen_fd`
    //    synchronization prevents any use-after-close `::sendto`.
    const uint16_t tracked_ephem = last_client_ephemeral_port.load(std::memory_order_acquire);
    assert(tracked_ephem != 0);
    std::atomic<bool> stop_flood{false};
    std::thread flood([&]() {
        const auto src_b = *ip_stack::IpAddr::parse("10.30.0.1");
        const auto dst_a = *ip_stack::IpAddr::parse("10.10.0.1");
        const uint8_t payload[16] = {'r', 'a', 'c', 'e'};
        while (!stop_flood.load(std::memory_order_acquire)) {
            auto pkt = ip_stack::build_udp_ip_packet(
                src_b, 9000, dst_a, tracked_ephem, payload, sizeof(payload), 99);
            (void)tun_b->inject_from_host(std::move(pkt));
        }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    pfm.stop();
    stop_flood.store(true, std::memory_order_release);
    flood.join();

    ::close(cfd_dns2);
    ::close(cfd_dns);
    ::close(cfd_lit);

    stop_reflector.store(true, std::memory_order_release);
    reflector.join();
    router_a.stop();
    router_b.stop();
    link_a->stop();
    link_b->stop();
}

void test_server_start_stop_ordering() {
    std::mutex ev_mu;
    std::vector<std::string> events;
    auto push_ev = [&](const std::string& e) {
        std::lock_guard<std::mutex> lock(ev_mu);
        events.push_back(e);
    };

    struct TrackingNode final : public InboundNode {
        std::function<void()> on_destroy;
        explicit TrackingNode(std::function<void()> fn) : on_destroy(std::move(fn)) {}
        ~TrackingNode() override {
            if (on_destroy) on_destroy();
        }
    };

    auto pipe = std::make_shared<LoopPipeState>();
    Server* srv_ptr = nullptr;

    ProtocolModule mock_mod;
    mock_mod.name = "mock";
    mock_mod.aliases = {"mock"};
    mock_mod.validate_link = [](const LinkSpec&, LinkDefaults* defs, std::string&) {
        if (defs) defs->streams = 1;
        return true;
    };
    mock_mod.make_link = [&](const LinkSpec&, Stats&, std::string&) -> std::unique_ptr<PeerLink> {
        // Links start before OverlayRouter.
        assert(srv_ptr != nullptr && srv_ptr->overlay_router() == nullptr);
        push_ev("link_start");
        return std::make_unique<LoopPeerLink>(pipe, /*side_a=*/true,
                                              [&]() { push_ev("link_stop"); });
    };
    mock_mod.make_inbound = [&](const InboundSpec&, Outbound&, Stats&,
                                std::string&) -> std::unique_ptr<InboundNode> {
        // OverlayRouter MUST already be started before proxy inbound nodes open!
        assert(srv_ptr != nullptr && srv_ptr->overlay_router() != nullptr);
        push_ev("node_start");
        return std::make_unique<TrackingNode>([&]() { push_ev("node_stop"); });
    };

    ModuleRegistry reg;
    reg.add(mock_mod);
    Server server(reg);
    srv_ptr = &server;

    bgp::OverlayRouter::Options opts;
    opts.custom_tun = std::make_shared<bgp::MemoryTunDevice>("tun-order", 1360);
    opts.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
    server.set_overlay_options(std::move(opts));

    const uint16_t in_port = free_loopback_port(SOCK_STREAM);
    const uint16_t dns_port = free_dns_port(in_port);
    const std::string cfg = R"({
      "dns": { "listen": "127.0.0.1", "port": )" + std::to_string(dns_port) + R"( },
      "inbounds": [
        { "tag": "in-1", "protocol": "mock", "listen": "127.0.0.1", "port": )" +
                            std::to_string(in_port) + R"( }
      ],
      "links": {
        "l1": { "protocol": "mock", "mode": "dial", "address": "198.51.100.2", "port": 14500 }
      },
      "bgp": {
        "asn": 65101,
        "routerId": "10.10.0.1",
        "tun": { "enabled": true, "addresses": ["10.10.0.1/32"], "mtu": 1360 },
        "networks": ["10.10.0.1/32"],
        "neighbors": [
          {
            "link": "l1",
            "remoteAsn": 65102,
            "allowInPrefixes": ["10.30.0.0/16"],
            "allowOutPrefixes": ["10.10.0.1/32"]
          }
        ]
      }
    })";

    std::string err;
    const bool ok = server.run(cfg, err);
    if (!ok || !err.empty()) std::fprintf(stderr, "Server startup failed: %s\n", err.c_str());
    assert(ok && err.empty());
    server.stop();

    const std::vector<std::string> expected = {
        "link_start",
        "node_start",
        "node_stop",
        "link_stop",
    };
    assert(events == expected);
}

void test_server_both_link_mode_and_status() {
    auto pipe = std::make_shared<LoopPipeState>();
    std::vector<LinkSpec> seen_specs;

    ProtocolModule mock_mod;
    mock_mod.name = "mock";
    mock_mod.aliases = {"mock"};
    mock_mod.validate_link = [](const LinkSpec&, LinkDefaults* defs, std::string&) {
        if (defs) defs->streams = 2;
        return true;
    };
    mock_mod.make_link = [&](const LinkSpec& spec, Stats&, std::string&) -> std::unique_ptr<PeerLink> {
        seen_specs.push_back(spec);
        return std::make_unique<LoopPeerLink>(pipe, /*side_a=*/true);
    };

    ModuleRegistry reg;
    reg.add(mock_mod);
    Server server(reg);

    bgp::OverlayRouter::Options opts;
    opts.custom_tun = std::make_shared<bgp::MemoryTunDevice>("tun-both", 1360);
    opts.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
    server.set_overlay_options(std::move(opts));

    const std::string cfg1 = R"({
      "inbounds": [],
      "links": {
        "peer-a": {
          "protocol": "mock",
          "listen": "127.0.0.1",
          "listenPort": 14601,
          "address": "127.0.0.1",
          "port": 14602,
          "allowFrom": ["127.0.0.1"]
        }
      },
      "bgp": {
        "asn": 65111,
        "routerId": "10.11.0.1",
        "tun": { "enabled": true, "addresses": ["10.11.0.1/32"], "mtu": 1360 },
        "networks": ["10.11.0.1/32"],
        "neighbors": [
          {
            "link": "peer-a",
            "remoteAsn": 65112,
            "allowInPrefixes": ["10.12.0.0/16"],
            "allowOutPrefixes": ["10.11.0.1/32"]
          }
        ]
      }
    })";

    std::string err;
    assert(server.run(cfg1, err) && err.empty());
    assert(seen_specs.size() == 1);
    assert(seen_specs[0].mode == LinkMode::Both);
    assert(seen_specs[0].listen == "127.0.0.1" && seen_specs[0].listen_port == 14601);
    assert(seen_specs[0].address == "127.0.0.1" && seen_specs[0].port == 14602);
    assert(static_cast<bool>(seen_specs[0].dial));

    const auto status = json::parse(server.status_json("links"));
    assert(status.contains("links") && status["links"].size() == 1);
    assert(status["links"][0]["mode"] == "both");
    assert(status["links"][0]["activeRole"] == "none");

    // Identical reload keeps the running link untouched.
    auto same_reload = server.reload(cfg1);
    assert(same_reload.ok && !same_reload.requires_restart);
    assert(seen_specs.size() == 1);

    // Changing `listenPort` recreates the link with the updated bind port.
    const std::string cfg2 = R"({
      "inbounds": [],
      "links": {
        "peer-a": {
          "protocol": "mock",
          "listen": "127.0.0.1",
          "listenPort": 14603,
          "address": "127.0.0.1",
          "port": 14602,
          "allowFrom": ["127.0.0.1"]
        }
      },
      "bgp": {
        "asn": 65111,
        "routerId": "10.11.0.1",
        "tun": { "enabled": true, "addresses": ["10.11.0.1/32"], "mtu": 1360 },
        "networks": ["10.11.0.1/32"],
        "neighbors": [
          {
            "link": "peer-a",
            "remoteAsn": 65112,
            "allowInPrefixes": ["10.12.0.0/16"],
            "allowOutPrefixes": ["10.11.0.1/32"]
          }
        ]
      }
    })";
    auto port_reload = server.reload(cfg2);
    assert(port_reload.ok && !port_reload.requires_restart);
    assert(seen_specs.size() == 2);
    assert(seen_specs[1].listen_port == 14603);

    server.stop();
}

}  // namespace

int main() {
    test_api_callback_failures();
    test_grpc_api_hardening();
    test_port_forward_async_dns_and_shutdown_race();
    test_server_start_stop_ordering();
    test_server_both_link_mode_and_status();
    std::printf("server runtime tests ok\n");
    return 0;
}
