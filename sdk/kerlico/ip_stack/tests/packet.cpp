#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/ip_stack/packet.hpp"

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

using namespace kerlico::ip_stack;

static void check_valid(const std::vector<uint8_t>& packet, size_t length,
                        const IpAddr& src, const IpAddr& dst) {
    // Seed all bytes so stale IPv6 bytes in an IPv4 address would be visible.
    IpAddr from, to;
    from.bytes.fill(0xff);
    to.bytes.fill(0xff);
    const auto original = packet;
    std::span<const uint8_t> view(packet);
    assert(trim_and_extract_ips(view, from, to));
    assert(view.data() == packet.data() && view.size() == length);
    assert(from == src && to == dst);
    assert(packet == original);

    auto owned = packet;
    from = to = {};
    assert(inspect_ip_packet(owned, from, to));
    assert(from == src && to == dst);
    assert(std::equal(owned.begin(), owned.end(), view.begin(), view.end()));
}

static void check_invalid(const std::vector<uint8_t>& packet) {
    const auto src = IpAddr::from_v4_host_u32(1);
    const auto dst = IpAddr::from_v4_host_u32(2);
    IpAddr from = src, to = dst;
    std::span<const uint8_t> view(packet);
    assert(!trim_and_extract_ips(view, from, to));
    assert(view.data() == packet.data() && view.size() == packet.size());
    assert(from == src && to == dst);
    auto owned = packet;
    assert(!trim_and_extract_ips(owned, from, to));
    assert(owned == packet && from == src && to == dst);
}

static void check_adopted(bool udp, bool remove) {
    using namespace kerlico;
    int fd[2];
    assert(::socketpair(AF_UNIX, udp ? SOCK_DGRAM : SOCK_STREAM, 0, fd) == 0);
    int small = 4096;
    assert(::setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    timeval tv{3, 0};
    assert(::setsockopt(fd[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
    const auto a = *IpAddr::parse("192.0.2.2"), b = *IpAddr::parse("198.51.100.3");
    std::shared_ptr<TunnelStream> stream;
    uint32_t seq = 2, ack = 0;
    std::mutex mu;
    std::condition_variable cv;
    bool down = false, fin = false;
    UserSpaceStack stack(1400, [&](uint64_t peer, std::vector<uint8_t> p) {
        assert(peer == 5);
        std::lock_guard lock(mu);
        if (udp) {
            assert(p.size() == 29 && p[28] == 42);
            down = true;
        } else if (p[33] & 2) {
            ack = 1 + ((uint32_t(p[24]) << 24) | (uint32_t(p[25]) << 16) |
                       (uint32_t(p[26]) << 8) | p[27]);
        } else {
            assert(!(p[33] & 4));
            if (p[33] & 1) fin = true;
            if (p.size() > 40) {
                assert(p.size() == 41 && p[40] == 42);
                down = true;
            }
        }
        cv.notify_all();
    }, [&](uint64_t, auto, auto s) { stream = std::move(s); });
    auto inject = [&](uint8_t flags, const uint8_t* data, size_t n) {
        auto p = udp ? build_udp_ip_packet(a, 5000, b, 9000, data, n)
                     : build_tcp_ip_packet(a, 5000, b, 9000, seq, ack, flags, 65535, {}, data, n);
        stack.receive_ip_packet(5, p.data(), p.size());
        seq += n + !!(flags & 3);
    };
    uint8_t first = 1, second = 2;
    if (!udp) {
        inject(2, nullptr, 0);
        inject(16, nullptr, 0);
    }
    inject(16, &second, 1);
    TrafficCounters stats;
    stats.uplink[0] = std::make_shared<std::atomic<uint64_t>>(0);
    stats.downlink[0] = std::make_shared<std::atomic<uint64_t>>(0);
    assert(stream);
    assert(udp ? stream->try_adopt_native_udp_fd(fd[0], stats, 60, &first, 1)
               : stream->try_adopt_native_tcp_fd(fd[0], stats, 60, &first, 1));
    assert(stream->is_adopted());
    stream->finish_downlink();
    stream.reset();
    uint8_t byte = 42;
    assert(::send(fd[1], &byte, 1, 0) == 1);
    if (!udp) assert(::shutdown(fd[1], SHUT_WR) == 0);
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(3), [&]{ return down && (udp || fin); }));
    }
    for (int i = 1; i <= 2; ++i) assert(::recv(fd[1], &byte, 1, 0) == 1 && byte == i);
    if (!udp) ack += 2;
    std::vector<uint8_t> payload(udp ? 1000 : 160000);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = uint8_t(7*i);
    for (size_t i = 0; i < payload.size(); i += 1000) inject(16, payload.data()+i, 1000);
    if (!udp) inject(17, nullptr, 0);
    std::vector<uint8_t> got(payload.size());
    for (size_t i = 0; i < got.size();) {
        ssize_t n = ::recv(fd[1], got.data()+i, got.size()-i, 0);
        assert(n > 0);
        i += n;
    }
    assert(got == payload);
    if (!udp) assert(::recv(fd[1], &byte, 1, 0) == 0);
    if (remove) stack.remove_peer(5);
    else stack.close_all();
    assert(::fcntl(fd[0], F_GETFD) == -1 && errno == EBADF);
    assert(*stats.uplink[0] == payload.size() + 2 && *stats.downlink[0] == 1);
    ::close(fd[1]);
}

// The carrier can shut down the stack synchronously from a reply callback.
// The worker must survive the callback and an external close must join it.
static void check_close_from_reply() {
    int fd[2];
    assert(::socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) == 0);
    const auto a = *IpAddr::parse("192.0.2.2"), b = *IpAddr::parse("198.51.100.3");
    std::mutex mu;
    std::condition_variable cv;
    bool stopped = false;
    UserSpaceStack stack(1400, [&](uint64_t, std::vector<uint8_t>) {
        stack.close_all();
        std::lock_guard lock(mu);
        stopped = true;
        cv.notify_all();
    }, [&](uint64_t, auto, auto stream) {
        assert(stream->try_adopt_native_udp_fd(fd[0], {}, 60));
    });
    uint8_t byte = 42;
    auto pkt = build_udp_ip_packet(a, 5000, b, 9000, &byte, 1);
    stack.receive_ip_packet(5, pkt.data(), pkt.size());
    assert(::send(fd[1], &byte, 1, 0) == 1);
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(3), [&] { return stopped; }));
    }
    stack.close_all();
    assert(::fcntl(fd[0], F_GETFD) == -1 && errno == EBADF);
    ::close(fd[1]);
}

// Verifies RFC 7323 window scaling (`WS = 8`, `16 MiB` buffer cap) on `dial_tcp`
// allows `> 1 MiB` of unacknowledged TCP data in flight without stalling at `64 KiB` / `256 KiB`.
static void check_window_scaling_high_bdp() {
    const auto local_ip = *IpAddr::parse("10.10.0.1");
    const auto remote_ip = *IpAddr::parse("10.30.0.1");
    constexpr uint16_t kRemotePort = 9100;

    std::mutex mu;
    std::condition_variable cv;
    uint16_t client_port = 0;
    uint32_t client_iss = 0;
    bool syn_has_ws7 = false;
    bool syn_has_sack_perm = false;
    bool handshake_acked = false;
    size_t rx_payload_bytes = 0;
    std::vector<uint8_t> rx_bytes;
    constexpr size_t kTotalBytes = 1024 * 1024;  // 1 MiB single burst without intermediate ACKs
    rx_bytes.resize(kTotalBytes);

    UserSpaceStack* stack_ptr = nullptr;
    UserSpaceStack stack(
        1400,
        [&](uint64_t peer, std::vector<uint8_t> p) {
            assert(peer == 0 && p.size() >= 40);
            const size_t ihl = static_cast<size_t>(p[0] & 0x0Fu) * 4;
            const uint8_t* tcp = p.data() + ihl;
            const size_t tcp_hdr_len = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4;
            const uint16_t sport = static_cast<uint16_t>((uint16_t(tcp[0]) << 8) | tcp[1]);
            const uint32_t seq = (uint32_t(tcp[4]) << 24) | (uint32_t(tcp[5]) << 16) |
                                 (uint32_t(tcp[6]) << 8) | tcp[7];
            const uint8_t flags = tcp[13];
            const size_t pay_len = p.size() - ihl - tcp_hdr_len;

            if ((flags & 0x02u) && !(flags & 0x10u)) {
                // Outbound SYN: verify WS=8 (Kind 3, Len 3, Shift 8) and SACK-Permitted (Kind 4, Len 2).
                for (size_t pos = 20; pos < tcp_hdr_len;) {
                    const uint8_t kind = tcp[pos];
                    if (kind == 0) break;
                    if (kind == 1) {
                        ++pos;
                        continue;
                    }
                    const uint8_t olen = tcp[pos + 1];
                    if (kind == 3 && olen == 3 && tcp[pos + 2] == 8) syn_has_ws7 = true;
                    if (kind == 4 && olen == 2) syn_has_sack_perm = true;
                    pos += olen;
                }
                {
                    std::lock_guard lock(mu);
                    client_port = sport;
                    client_iss = seq;
                }
                // Reply with SYN|ACK carrying MSS=1360, SACK-Permitted, and WS=7,
                // followed by a window-update ACK advertising scaled window `16384 << 7 = 2 MiB`.
                const std::vector<uint8_t> synack_opts = {
                    2, 4, 0x05, 0x50,
                    4, 2,
                    1, 3, 3, 7,
                };
                auto synack = build_tcp_ip_packet(
                    remote_ip, kRemotePort, local_ip, sport,
                    /*seq=*/5000, /*ack=*/seq + 1, /*flags=*/0x12,
                    /*window=*/65535, synack_opts, nullptr, 0);
                std::thread([stack_ptr, pkt = std::move(synack)]() {
                    stack_ptr->receive_ip_packet(0, pkt.data(), pkt.size());
                }).detach();
                return;
            }

            if ((flags & 0x10u) && pay_len == 0 && !handshake_acked) {
                {
                    std::lock_guard lock(mu);
                    handshake_acked = true;
                }
                // Send non-SYN ACK opening scaled peer window to `16384 << 7 = 2,097,152` bytes.
                auto win_open = build_tcp_ip_packet(
                    remote_ip, kRemotePort, local_ip, sport,
                    /*seq=*/5001, /*ack=*/client_iss + 1, /*flags=*/0x10,
                    /*window=*/16384, {}, nullptr, 0);
                std::thread([stack_ptr, pkt = std::move(win_open), &mu, &cv]() {
                    stack_ptr->receive_ip_packet(0, pkt.data(), pkt.size());
                    std::lock_guard lock(mu);
                    cv.notify_all();
                }).detach();
                return;
            }

            if (pay_len > 0) {
                std::lock_guard lock(mu);
                const size_t offset = static_cast<size_t>(seq - (client_iss + 1));
                assert(offset + pay_len <= kTotalBytes);
                std::memcpy(rx_bytes.data() + offset, tcp + tcp_hdr_len, pay_len);
                rx_payload_bytes += pay_len;
                cv.notify_all();
            }
        },
        nullptr);
    stack_ptr = &stack;

    auto conn = stack.dial_tcp(local_ip, remote_ip, kRemotePort, 3000);
    assert(conn != nullptr);
    assert(syn_has_ws7 && syn_has_sack_perm);
    (void)client_port;
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(2), [&] { return handshake_acked; }));
    }
    // Let the detached window-open ACK complete before writing 1 MiB without further ACKs.
    std::this_thread::sleep_for(std::chrono::milliseconds(15));

    std::vector<uint8_t> tx(kTotalBytes);
    for (size_t i = 0; i < tx.size(); ++i) tx[i] = static_cast<uint8_t>((i * 131u) & 0xFFu);
    assert(conn->write(tx.data(), tx.size()) == tx.size());

    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(3),
                           [&] { return rx_payload_bytes == kTotalBytes; }));
        assert(rx_bytes == tx);
    }
    conn->abort();
    stack.close_all();
}

// Verifies RFC 2018 SACK + 3x DupACK Fast Retransmit immediately retransmits ONLY the
// missing hole segments without any `stack.tick()` RTO wait and skips already-SACKed segments.
static void check_sack_fast_retransmit() {
    const auto local_ip = *IpAddr::parse("10.10.0.1");
    const auto remote_ip = *IpAddr::parse("10.30.0.1");
    constexpr uint16_t kRemotePort = 9101;
    constexpr size_t kSegSize = 1000;

    std::mutex mu;
    std::condition_variable cv;
    uint16_t client_port = 0;
    uint32_t base_seq = 0;
    std::vector<uint32_t> observed_data_seqs;

    UserSpaceStack* stack_ptr = nullptr;
    UserSpaceStack stack(
        1400,
        [&](uint64_t peer, std::vector<uint8_t> p) {
            assert(peer == 0 && p.size() >= 40);
            const size_t ihl = static_cast<size_t>(p[0] & 0x0Fu) * 4;
            const uint8_t* tcp = p.data() + ihl;
            const size_t tcp_hdr_len = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4;
            const uint16_t sport = static_cast<uint16_t>((uint16_t(tcp[0]) << 8) | tcp[1]);
            const uint32_t seq = (uint32_t(tcp[4]) << 24) | (uint32_t(tcp[5]) << 16) |
                                 (uint32_t(tcp[6]) << 8) | tcp[7];
            const uint8_t flags = tcp[13];
            const size_t pay_len = p.size() - ihl - tcp_hdr_len;

            if ((flags & 0x02u) && !(flags & 0x10u)) {
                {
                    std::lock_guard lock(mu);
                    client_port = sport;
                    base_seq = seq + 1;
                }
                const std::vector<uint8_t> synack_opts = {
                    2, 4, 0x03, 0xE8,  // MSS = 1000
                    4, 2,              // SACK-Permitted
                    1, 3, 3, 7,        // WS = 7
                };
                auto synack = build_tcp_ip_packet(
                    remote_ip, kRemotePort, local_ip, sport,
                    /*seq=*/9000, /*ack=*/seq + 1, /*flags=*/0x12,
                    /*window=*/65535, synack_opts, nullptr, 0);
                std::thread([stack_ptr, pkt = std::move(synack)]() {
                    stack_ptr->receive_ip_packet(0, pkt.data(), pkt.size());
                }).detach();
                return;
            }

            if (pay_len > 0) {
                std::lock_guard lock(mu);
                observed_data_seqs.push_back(seq);
                cv.notify_all();
            }
        },
        nullptr);
    stack_ptr = &stack;

    auto conn = stack.dial_tcp(local_ip, remote_ip, kRemotePort, 3000);
    assert(conn != nullptr);

    // Send 6 segments (`[0..6000)`): pretend segment #1 (`[1000..2000)`) was dropped on the wire
    // while #0 and #2, #3, #4 arrived at the receiver.
    std::vector<uint8_t> payload(6 * kSegSize, 0x5A);
    assert(conn->write(payload.data(), payload.size()) == payload.size());
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(2),
                           [&] { return observed_data_seqs.size() == 6; }));
        observed_data_seqs.clear();
    }

    auto make_sack_opt = [](uint32_t left, uint32_t right) {
        return std::vector<uint8_t>{
            1, 1, 5, 10,
            uint8_t(left >> 24), uint8_t(left >> 16), uint8_t(left >> 8), uint8_t(left),
            uint8_t(right >> 24), uint8_t(right >> 16), uint8_t(right >> 8), uint8_t(right),
        };
    };

    // Cumulative ACK for segment #0 (`base_seq + 1000`).
    const uint32_t hole_seq = base_seq + 1000;
    auto ack0 = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                    9001, hole_seq, 0x10, 16384, {}, nullptr, 0);
    stack.receive_ip_packet(0, ack0.data(), ack0.size());

    // Duplicate ACKs for `hole_seq` carrying SACK blocks `[2000, 3000)`, `[2000, 4000)`, `[2000, 5000)`.
    // Notice we NEVER call `stack.tick()` — retransmission must come purely from SACK / 3x DupACK!
    for (uint32_t right_off : {3000u, 4000u, 5000u}) {
        auto dup = build_tcp_ip_packet(
            remote_ip, kRemotePort, local_ip, client_port,
            9001, hole_seq, 0x10, 16384,
            make_sack_opt(base_seq + 2000, base_seq + right_off),
            nullptr, 0);
        stack.receive_ip_packet(0, dup.data(), dup.size());
    }

    {
        std::lock_guard lock(mu);
        // Exactly the missing hole segment `base_seq + 1000` must be fast-retransmitted,
        // and SACKed segments `base_seq + 2000..4000` must NOT be retransmitted!
        assert(observed_data_seqs.size() == 1);
        assert(observed_data_seqs[0] == hole_seq);
    }

    conn->abort();
    stack.close_all();
}

struct ParsedOutTcp {
    uint16_t sport{0};
    uint16_t dport{0};
    uint32_t seq{0};
    uint32_t ack{0};
    uint8_t flags{0};
    uint16_t window{0};
    size_t payload_len{0};
    const uint8_t* payload{nullptr};
};

static ParsedOutTcp parse_out_v4_tcp(const std::vector<uint8_t>& p) {
    assert(p.size() >= 40);
    const size_t ihl = static_cast<size_t>(p[0] & 0x0Fu) * 4;
    assert(ihl >= 20 && p.size() >= ihl + 20);
    const uint8_t* tcp = p.data() + ihl;
    const size_t tcp_hdr_len = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4;
    assert(tcp_hdr_len >= 20 && p.size() >= ihl + tcp_hdr_len);
    ParsedOutTcp out;
    out.sport = static_cast<uint16_t>((uint16_t(tcp[0]) << 8) | tcp[1]);
    out.dport = static_cast<uint16_t>((uint16_t(tcp[2]) << 8) | tcp[3]);
    out.seq = (uint32_t(tcp[4]) << 24) | (uint32_t(tcp[5]) << 16) |
              (uint32_t(tcp[6]) << 8) | tcp[7];
    out.ack = (uint32_t(tcp[8]) << 24) | (uint32_t(tcp[9]) << 16) |
              (uint32_t(tcp[10]) << 8) | tcp[11];
    out.flags = tcp[13];
    out.window = static_cast<uint16_t>((uint16_t(tcp[14]) << 8) | tcp[15]);
    out.payload_len = p.size() - ihl - tcp_hdr_len;
    out.payload = tcp + tcp_hdr_len;
    return out;
}

// 1. Out-of-window SEG.SEQ in SynReceived and Established must emit a duplicate ACK
//    and be dropped without transitioning SynReceived -> Established or zeroing peer_wnd_.
static void check_out_of_window_seq_preserves_peer_wnd() {
    const auto client_ip = *IpAddr::parse("192.0.2.10");
    const auto server_ip = *IpAddr::parse("198.51.100.20");
    constexpr uint16_t kClientPort = 41000;
    constexpr uint16_t kServerPort = 443;

    uint32_t server_iss = 0;
    size_t dup_acks = 0;
    size_t tx_bytes = 0;
    bool closing = false;
    std::shared_ptr<TunnelStream> accepted;

    UserSpaceStack stack(
        1400,
        [&](uint64_t peer, std::vector<uint8_t> p) {
            assert(peer == 1);
            auto t = parse_out_v4_tcp(p);
            if (!closing) {
                assert(!(t.flags & 0x04u));
            }
            if ((t.flags & 0x12u) == 0x12u) {
                server_iss = t.seq;
            } else if ((t.flags & 0x10u) && !(t.flags & 0x04u) && t.payload_len == 0) {
                assert(t.ack == 1001);
                ++dup_acks;
            } else if (t.payload_len > 0) {
                tx_bytes += t.payload_len;
            }
        },
        [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) {
            accepted = std::move(s);
        });

    const std::vector<uint8_t> syn_opts = {2, 4, 0x05, 0x50, 1, 3, 3, 7};
    auto syn = build_tcp_ip_packet(client_ip, kClientPort, server_ip, kServerPort,
                                   /*seq=*/1000, /*ack=*/0, /*flags=*/0x02,
                                   /*window=*/65535, syn_opts, nullptr, 0);
    stack.receive_ip_packet(1, syn.data(), syn.size());
    assert(server_iss != 0 && !accepted);

    // Out-of-window ACKs with window=0 in SynReceived (before rcv_nxt_ and past rcv_nxt_+rcv_wnd_).
    for (uint32_t bad_seq : {1000u, 1001u + 20u * 1024u * 1024u}) {
        auto bad_ack = build_tcp_ip_packet(client_ip, kClientPort, server_ip, kServerPort,
                                           bad_seq, server_iss + 1, /*flags=*/0x10,
                                           /*window=*/0, {}, nullptr, 0);
        stack.receive_ip_packet(1, bad_ack.data(), bad_ack.size());
    }
    assert(!accepted && dup_acks == 2);

    // Legitimate 3rd-handshake ACK transitions to Established with open scaled window (512 << 7 = 64 KiB).
    auto good_ack = build_tcp_ip_packet(client_ip, kClientPort, server_ip, kServerPort,
                                        /*seq=*/1001, server_iss + 1, /*flags=*/0x10,
                                        /*window=*/512, {}, nullptr, 0);
    stack.receive_ip_packet(1, good_ack.data(), good_ack.size());
    assert(accepted != nullptr);

    // Spoofed/stale out-of-window ACKs with window=0 in Established MUST NOT freeze peer_wnd_.
    dup_acks = 0;
    for (uint32_t bad_seq : {1000u, 1001u + 16u * 1024u * 1024u}) {
        auto spoof_zero = build_tcp_ip_packet(client_ip, kClientPort, server_ip, kServerPort,
                                              bad_seq, server_iss + 1, /*flags=*/0x10,
                                              /*window=*/0, {}, nullptr, 0);
        stack.receive_ip_packet(1, spoof_zero.data(), spoof_zero.size());
    }
    assert(dup_acks == 2);

    // Writing 16 KiB must transmit all 16 KiB immediately (not stall at 1-byte zero-window probe).
    std::vector<uint8_t> body(16384, 0x7B);
    assert(accepted->write(body.data(), body.size()) == body.size());
    assert(tx_bytes == body.size());

    closing = true;
    accepted->abort();
    stack.close_all();
}

// 2. SynSent rejects ACK-less or out-of-range RST (RFC 9293 §3.10.7.3), and Established
//    requires exact seg.seq == rcv_nxt_ for RST while sending rate-limited Challenge ACKs
//    on in-window non-exact RSTs (RFC 5961 §3.2).
static void check_blind_rst_protection() {
    const auto local_ip = *IpAddr::parse("10.10.0.1");
    const auto remote_ip = *IpAddr::parse("10.30.0.1");
    constexpr uint16_t kRemotePort = 9102;

    std::mutex mu;
    std::condition_variable cv;
    uint16_t client_port = 0;
    uint32_t client_iss = 0;
    bool syn_seen = false;
    size_t challenge_acks = 0;

    UserSpaceStack stack(
        1400,
        [&](uint64_t peer, std::vector<uint8_t> p) {
            assert(peer == 0);
            auto t = parse_out_v4_tcp(p);
            std::lock_guard lock(mu);
            if ((t.flags & 0x02u) && !(t.flags & 0x10u)) {
                client_port = t.sport;
                client_iss = t.seq;
                syn_seen = true;
                cv.notify_all();
            } else if ((t.flags & 0x10u) && !(t.flags & 0x04u) && t.payload_len == 0) {
                ++challenge_acks;
                cv.notify_all();
            }
        },
        nullptr);

    std::shared_ptr<TunnelStream> conn;
    std::thread dialer([&] {
        conn = stack.dial_tcp(local_ip, remote_ip, kRemotePort, 3000);
    });

    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(2), [&] { return syn_seen; }));
    }

    // Inject ACK-less blind RST and out-of-range RST|ACKs while in SynSent.
    auto rst_no_ack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                          /*seq=*/5000, /*ack=*/0, /*flags=*/0x04,
                                          /*window=*/0, {}, nullptr, 0);
    stack.receive_ip_packet(0, rst_no_ack.data(), rst_no_ack.size());

    auto rst_low_ack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                           /*seq=*/5000, /*ack=*/client_iss - 1, /*flags=*/0x14,
                                           /*window=*/0, {}, nullptr, 0);
    stack.receive_ip_packet(0, rst_low_ack.data(), rst_low_ack.size());

    auto rst_eq_iss_ack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                              /*seq=*/5000, /*ack=*/client_iss, /*flags=*/0x14,
                                              /*window=*/0, {}, nullptr, 0);
    stack.receive_ip_packet(0, rst_eq_iss_ack.data(), rst_eq_iss_ack.size());

    auto rst_high_ack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                            /*seq=*/5000, /*ack=*/client_iss + 2, /*flags=*/0x14,
                                            /*window=*/0, {}, nullptr, 0);
    stack.receive_ip_packet(0, rst_high_ack.data(), rst_high_ack.size());

    // Connection must still be alive in SynSent and complete on valid SYN|ACK.
    auto synack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                      /*seq=*/7000, /*ack=*/client_iss + 1, /*flags=*/0x12,
                                      /*window=*/65535, {}, nullptr, 0);
    stack.receive_ip_packet(0, synack.data(), synack.size());
    dialer.join();
    assert(conn != nullptr);

    {
        std::lock_guard lock(mu);
        challenge_acks = 0;
    }

    // Out-of-window RST in Established is silently dropped.
    auto oow_rst = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                       /*seq=*/7001 + 16u * 1024u * 1024u, /*ack=*/0,
                                       /*flags=*/0x04, /*window=*/0, {}, nullptr, 0);
    stack.receive_ip_packet(0, oow_rst.data(), oow_rst.size());
    {
        std::lock_guard lock(mu);
        assert(challenge_acks == 0);
    }

    // In-window non-exact RSTs trigger rate-limited Challenge ACKs without aborting.
    for (int i = 0; i < 6; ++i) {
        auto inw_rst = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                           /*seq=*/7001 + 100, /*ack=*/0,
                                           /*flags=*/0x04, /*window=*/0, {}, nullptr, 0);
        stack.receive_ip_packet(0, inw_rst.data(), inw_rst.size());
    }
    {
        std::lock_guard lock(mu);
        assert(challenge_acks >= 1 && challenge_acks <= 2);
    }

    // Connection remains usable after blind RST attempts.
    const uint8_t msg = 0x42;
    auto data_pkt = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                        /*seq=*/7001, /*ack=*/client_iss + 1,
                                        /*flags=*/0x18, /*window=*/65535, {}, &msg, 1);
    stack.receive_ip_packet(0, data_pkt.data(), data_pkt.size());
    uint8_t got = 0;
    assert(conn->read(&got, 1) == 1 && got == 0x42);

    // Exact seg.seq == rcv_nxt_ (7002) RST tears down the connection immediately.
    auto exact_rst = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                         /*seq=*/7002, /*ack=*/0,
                                         /*flags=*/0x04, /*window=*/0, {}, nullptr, 0);
    stack.receive_ip_packet(0, exact_rst.data(), exact_rst.size());
    assert(stack.active_tcp_count() == 0);
    bool threw = false;
    try {
        (void)conn->read(&got, 1);
    } catch (const kerlico::OpenError&) {
        threw = true;
    }
    assert(threw);
    // A second close notification may still be in flight when the forwarder
    // retires the stream. The host keeps other peers and ordinary data.
    auto rst_ack_psh = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                           /*seq=*/7002, /*ack=*/client_iss + 1,
                                           /*flags=*/0x1C, /*window=*/0, {}, nullptr, 0);
    assert(stack.consume_if_tracked(0, exact_rst.data(), exact_rst.size()));
    assert(stack.consume_if_tracked(0, rst_ack_psh.data(), rst_ack_psh.size()));
    assert(!stack.consume_if_tracked(1, exact_rst.data(), exact_rst.size()));
    assert(!stack.consume_if_tracked(0, data_pkt.data(), data_pkt.size()));
    assert(stack.active_tcp_count() == 0);
    stack.tick_at(std::chrono::steady_clock::now() + std::chrono::seconds(3));
    assert(!stack.consume_if_tracked(0, exact_rst.data(), exact_rst.size()));
    stack.close_all();
}

// 3. Established active-open client re-ACKs a retransmitted SYN|ACK when the initial
//    3rd-handshake ACK was lost in transit.
static void check_established_reacks_retransmitted_synack() {
    const auto local_ip = *IpAddr::parse("10.10.0.1");
    const auto remote_ip = *IpAddr::parse("10.30.0.1");
    constexpr uint16_t kRemotePort = 9103;

    std::mutex mu;
    uint16_t client_port = 0;
    uint32_t client_iss = 0;
    std::vector<ParsedOutTcp> acks;
    std::thread handshake;

    UserSpaceStack* stack_ptr = nullptr;
    UserSpaceStack stack(
        1400,
        [&](uint64_t peer, std::vector<uint8_t> p) {
            assert(peer == 0);
            auto t = parse_out_v4_tcp(p);
            if ((t.flags & 0x02u) && !(t.flags & 0x10u)) {
                {
                    std::lock_guard lock(mu);
                    if (client_port != 0) return;  // Only the first SYN starts a reply worker.
                    client_port = t.sport;
                    client_iss = t.seq;
                }
                const std::vector<uint8_t> opts = {2, 4, 0x05, 0x50, 1, 3, 3, 7};
                auto synack = build_tcp_ip_packet(
                    remote_ip, kRemotePort, local_ip, t.sport,
                    /*seq=*/9500, /*ack=*/t.seq + 1, /*flags=*/0x12,
                    /*window=*/65535, opts, nullptr, 0);
                handshake = std::thread([stack_ptr, pkt = std::move(synack)] {
                    stack_ptr->receive_ip_packet(0, pkt.data(), pkt.size());
                });
                return;
            }
            if ((t.flags & 0x10u) && t.payload_len == 0 && !(t.flags & 0x04u)) {
                std::lock_guard lock(mu);
                acks.push_back(t);
            }
        },
        nullptr);
    stack_ptr = &stack;

    auto conn = stack.dial_tcp(local_ip, remote_ip, kRemotePort, 3000);
    assert(conn != nullptr);
    // The connect waiter can wake before the packet sink receives the ACK.
    // Join the simulated peer before inspecting or clearing the capture.
    handshake.join();
    {
        std::lock_guard lock(mu);
        assert(acks.size() == 1);
        assert(acks[0].seq == client_iss + 1 && acks[0].ack == 9501);
        acks.clear();
    }

    // Re-inject retransmitted SYN|ACK (seq == irs_ == 9500).
    const std::vector<uint8_t> opts = {2, 4, 0x05, 0x50, 1, 3, 3, 7};
    auto dup_synack = build_tcp_ip_packet(
        remote_ip, kRemotePort, local_ip, client_port,
        /*seq=*/9500, /*ack=*/client_iss + 1, /*flags=*/0x12,
        /*window=*/65535, opts, nullptr, 0);
    stack.receive_ip_packet(0, dup_synack.data(), dup_synack.size());

    {
        std::lock_guard lock(mu);
        assert(acks.size() == 1);
        assert(acks[0].seq == client_iss + 1 && acks[0].ack == 9501);
    }
    conn->abort();
    stack.close_all();
}

// 4. SACK blocks with left <= snd_una_ (e.g. D-SACK or spoofed block) or right > snd_nxt_
//    must be ignored without falsely marking the head segment SACKed, and SACK blocks on
//    data-carrying ACKs (`seg.payload_len > 0`) must still be parsed.
static void check_sack_validation_and_data_ack() {
    const auto local_ip = *IpAddr::parse("10.10.0.1");
    const auto remote_ip = *IpAddr::parse("10.30.0.1");
    constexpr uint16_t kRemotePort = 9104;
    constexpr size_t kSegSize = 1000;

    std::mutex mu;
    std::condition_variable cv;
    uint16_t client_port = 0;
    uint32_t base_seq = 0;
    std::vector<uint32_t> observed_data_seqs;

    UserSpaceStack* stack_ptr = nullptr;
    UserSpaceStack stack(
        1400,
        [&](uint64_t peer, std::vector<uint8_t> p) {
            assert(peer == 0);
            auto t = parse_out_v4_tcp(p);
            if ((t.flags & 0x02u) && !(t.flags & 0x10u)) {
                {
                    std::lock_guard lock(mu);
                    client_port = t.sport;
                    base_seq = t.seq + 1;
                }
                const std::vector<uint8_t> synack_opts = {
                    2, 4, 0x03, 0xE8,  // MSS = 1000
                    4, 2,              // SACK-Permitted
                    1, 3, 3, 7,        // WS = 7
                };
                auto synack = build_tcp_ip_packet(
                    remote_ip, kRemotePort, local_ip, t.sport,
                    /*seq=*/12000, /*ack=*/t.seq + 1, /*flags=*/0x12,
                    /*window=*/65535, synack_opts, nullptr, 0);
                std::thread([stack_ptr, pkt = std::move(synack)]() {
                    stack_ptr->receive_ip_packet(0, pkt.data(), pkt.size());
                }).detach();
                return;
            }
            if (t.payload_len > 0) {
                std::lock_guard lock(mu);
                observed_data_seqs.push_back(t.seq);
                cv.notify_all();
            }
        },
        nullptr);
    stack_ptr = &stack;

    auto conn = stack.dial_tcp(local_ip, remote_ip, kRemotePort, 3000);
    assert(conn != nullptr);

    std::vector<uint8_t> payload(4 * kSegSize, 0x3C);
    assert(conn->write(payload.data(), payload.size()) == payload.size());
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(2),
                           [&] { return observed_data_seqs.size() == 4; }));
        observed_data_seqs.clear();
    }

    auto make_two_sack_opts = [](uint32_t l1, uint32_t r1, uint32_t l2, uint32_t r2) {
        return std::vector<uint8_t>{
            1, 1, 5, 18,
            uint8_t(l1 >> 24), uint8_t(l1 >> 16), uint8_t(l1 >> 8), uint8_t(l1),
            uint8_t(r1 >> 24), uint8_t(r1 >> 16), uint8_t(r1 >> 8), uint8_t(r1),
            uint8_t(l2 >> 24), uint8_t(l2 >> 16), uint8_t(l2 >> 8), uint8_t(l2),
            uint8_t(r2 >> 24), uint8_t(r2 >> 16), uint8_t(r2 >> 8), uint8_t(r2),
        };
    };

    // DupACK 1: invalid SACK block `left == snd_una_` (`[base_seq, base_seq + 1000)`) and
    // invalid future block `right > snd_nxt_` (`[base_seq + 1000, base_seq + 9000)`).
    auto dup1 = build_tcp_ip_packet(
        remote_ip, kRemotePort, local_ip, client_port,
        12001, base_seq, 0x10, 16384,
        make_two_sack_opts(base_seq, base_seq + 1000, base_seq + 1000, base_seq + 9000),
        nullptr, 0);
    stack.receive_ip_packet(0, dup1.data(), dup1.size());

    // DupACK 2: D-SACK `left < snd_una_` (`[base_seq - 500, base_seq + 1000)`) + valid `[1000, 2000)`.
    auto dup2 = build_tcp_ip_packet(
        remote_ip, kRemotePort, local_ip, client_port,
        12001, base_seq, 0x10, 16384,
        make_two_sack_opts(base_seq - 500, base_seq + 1000, base_seq + 1000, base_seq + 2000),
        nullptr, 0);
    stack.receive_ip_packet(0, dup2.data(), dup2.size());

    // Packet 3: DATA-CARRYING ACK (`payload_len = 4`) carrying SACK `[base_seq + 1000, base_seq + 4000)`.
    // Must parse SACK despite `payload_len > 0` and fast-retransmit ONLY the unsacked head `base_seq`!
    const uint8_t peer_data[4] = {'p', 'o', 'n', 'g'};
    auto data_sack = build_tcp_ip_packet(
        remote_ip, kRemotePort, local_ip, client_port,
        12001, base_seq, 0x18, 16384,
        make_two_sack_opts(base_seq, base_seq + 1000, base_seq + 1000, base_seq + 4000),
        peer_data, sizeof(peer_data));
    stack.receive_ip_packet(0, data_sack.data(), data_sack.size());

    {
        std::lock_guard lock(mu);
        assert(observed_data_seqs.size() == 1);
        assert(observed_data_seqs[0] == base_seq);
    }
    conn->abort();
    stack.close_all();
}

// 5. ABA 5-tuple reuse: a stale `dial_tcp` handle or stale `TunnelStream` must never erase
//    a newly created connection occupying the same 5-tuple.
static void check_aba_tuple_reuse_not_erased() {
    const auto local_ip = *IpAddr::parse("10.10.0.1");
    const auto remote_ip = *IpAddr::parse("10.30.0.1");
    constexpr uint16_t kRemotePort = 9105;

    std::mutex mu;
    std::condition_variable cv;
    uint16_t client_port = 0;
    uint32_t client_iss = 0;
    uint32_t server_iss = 0;
    bool syn_seen = false;
    std::shared_ptr<TunnelStream> passive_replacement;

    UserSpaceStack stack(
        1400,
        [&](uint64_t peer, std::vector<uint8_t> p) {
            assert(peer == 0);
            auto t = parse_out_v4_tcp(p);
            std::lock_guard lock(mu);
            if ((t.flags & 0x02u) && !(t.flags & 0x10u)) {
                client_port = t.sport;
                client_iss = t.seq;
                syn_seen = true;
                cv.notify_all();
            } else if ((t.flags & 0x12u) == 0x12u) {
                server_iss = t.seq;
                cv.notify_all();
            }
        },
        [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) {
            std::lock_guard lock(mu);
            passive_replacement = std::move(s);
            cv.notify_all();
        });

    // Establish active-open `dial_tcp` handle #1 on `(0, remote_ip:kRemotePort, local_ip:client_port)`.
    std::shared_ptr<TunnelStream> stale_dial_handle;
    std::thread dialer([&] {
        stale_dial_handle = stack.dial_tcp(local_ip, remote_ip, kRemotePort, 3000);
    });
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(2), [&] { return syn_seen; }));
    }
    auto synack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                      /*seq=*/3000, /*ack=*/client_iss + 1, /*flags=*/0x12,
                                      /*window=*/65535, {}, nullptr, 0);
    stack.receive_ip_packet(0, synack.data(), synack.size());
    dialer.join();
    assert(stale_dial_handle != nullptr);

    // Gracefully transition connection #1 into TimeWait so a fresh SYN on the exact same
    // 5-tuple `(0, remote_ip:kRemotePort, local_ip:client_port)` replaces it in `tcp_conns_`,
    // while `stale_dial_handle` still holds a live reference to old `TcpConn` #1!
    stale_dial_handle->close_write();
    auto fin_ack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                       /*seq=*/3001, /*ack=*/client_iss + 2,
                                       /*flags=*/0x11, /*window=*/65535, {}, nullptr, 0);
    stack.receive_ip_packet(0, fin_ack.data(), fin_ack.size());

    auto new_syn = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                       /*seq=*/90000, /*ack=*/0,
                                       /*flags=*/0x02, /*window=*/65535, {}, nullptr, 0);
    stack.receive_ip_packet(0, new_syn.data(), new_syn.size());
    uint32_t new_srv_iss = 0;
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(2), [&] { return server_iss != 0; }));
        new_srv_iss = server_iss;
    }
    auto new_ack = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                       /*seq=*/90001, /*ack=*/new_srv_iss + 1,
                                       /*flags=*/0x10, /*window=*/65535, {}, nullptr, 0);
    stack.receive_ip_packet(0, new_ack.data(), new_ack.size());
    {
        std::unique_lock lock(mu);
        assert(cv.wait_for(lock, std::chrono::seconds(2),
                           [&] { return passive_replacement != nullptr; }));
    }
    assert(stack.active_tcp_count() == 1);

    // Calling abort() and destroying `stale_dial_handle` MUST NOT erase `passive_replacement`!
    stale_dial_handle->abort();
    stale_dial_handle.reset();
    stack.tick_at(std::chrono::steady_clock::now() + std::chrono::seconds(5));
    assert(stack.active_tcp_count() == 1);

    const uint8_t payload_byte = 0x99;
    auto data_for_new = build_tcp_ip_packet(remote_ip, kRemotePort, local_ip, client_port,
                                            /*seq=*/90001, /*ack=*/new_srv_iss + 1,
                                            /*flags=*/0x18, /*window=*/65535,
                                            {}, &payload_byte, 1);
    assert(stack.consume_if_tracked(0, data_for_new.data(), data_for_new.size()));
    uint8_t got = 0;
    assert(passive_replacement->read(&got, 1) == 1 && got == 0x99);

    passive_replacement->abort();
    stack.close_all();
}

// 6. Surviving TunnelStream handles (TCP & UDP) remain memory-safe after UserSpaceStack
//    destruction and never invoke detached stack callbacks.
static void check_tunnel_stream_safe_after_stack_destruction() {
    const auto local_ip = *IpAddr::parse("10.10.0.1");
    const auto remote_ip = *IpAddr::parse("10.30.0.1");

    std::shared_ptr<TunnelStream> tcp_stream;
    std::shared_ptr<TunnelStream> udp_stream;
    uint64_t callback_canary = 0xCAFEBABE12345678ULL;
    std::atomic<size_t> post_destroy_sends{0};
    bool destroyed = false;

    {
        UserSpaceStack* stack_ptr = nullptr;
        auto stack = std::make_unique<UserSpaceStack>(
            1400,
            [&](uint64_t, std::vector<uint8_t> p) {
                assert(callback_canary == 0xCAFEBABE12345678ULL);
                if (destroyed) {
                    post_destroy_sends.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (p.size() >= 40 && p[9] == 6) {
                    auto t = parse_out_v4_tcp(p);
                    if ((t.flags & 0x02u) && !(t.flags & 0x10u)) {
                        auto synack = build_tcp_ip_packet(
                            remote_ip, 9106, local_ip, t.sport,
                            /*seq=*/500, /*ack=*/t.seq + 1, /*flags=*/0x12,
                            /*window=*/65535, {}, nullptr, 0);
                        std::thread([stack_ptr, pkt = std::move(synack)]() {
                            stack_ptr->receive_ip_packet(0, pkt.data(), pkt.size());
                        }).detach();
                    }
                }
            },
            nullptr);
        stack_ptr = stack.get();

        tcp_stream = stack->dial_tcp(local_ip, remote_ip, 9106, 3000);
        udp_stream = stack->open_udp(local_ip, remote_ip, 9107);
        assert(tcp_stream != nullptr && udp_stream != nullptr);
        assert(udp_stream->set_datagram_sink([](const uint8_t*, size_t) {}));

        stack.reset();
        destroyed = true;
        callback_canary = 0xDEADDEADDEADDEADULL;
    }

    // Teardown / control methods must be clean no-ops after ~UserSpaceStack().
    tcp_stream->close_write();
    tcp_stream->finish_downlink();
    tcp_stream->report_connect(false);
    tcp_stream->abort();

    assert(!udp_stream->set_datagram_sink([](const uint8_t*, size_t) {}));
    assert(!udp_stream->set_datagram_sink({}));
    udp_stream->close_write();
    udp_stream->finish_downlink();
    udp_stream->report_connect(false);
    udp_stream->abort();

    // Data methods fail cleanly with OpenError without touching destroyed stack state.
    uint8_t byte = 1;
    for (auto* s : {tcp_stream.get(), udp_stream.get()}) {
        bool write_threw = false;
        try {
            (void)s->write(&byte, 1);
        } catch (const kerlico::OpenError&) {
            write_threw = true;
        }
        assert(write_threw);

        bool read_threw = false;
        try {
            (void)s->read(&byte, 1);
        } catch (const kerlico::OpenError&) {
            read_threw = true;
        }
        assert(read_threw);
    }
    assert(post_destroy_sends.load() == 0);
}

// 7. Additional coverage for DoS caps (`dial_tcp` max_tcp_conns, OOO overlap merging,
//    120s zero-window abort, immediate zero-window open retransmit, >= rcv_buf_cap/2
//    WINDOW_UPDATE, UdpFlow 300s default TTL + set_datagram_sink drain order/barrier,
//    IPv6 Routing Header Segments Left > 0 rejection, and ICMP multicast/oversized guards).
static void check_dos_caps_window_update_udp_and_l3_guards() {
    const auto a = *IpAddr::parse("192.0.2.25");
    const auto b = *IpAddr::parse("198.51.100.25");

    // 7a. Enforce kMaxTotalTcpConns on dial_tcp as well as passive SYNs.
    {
        UserSpaceStack cap_stack(
            1400,
            [](uint64_t, std::vector<uint8_t>) {},
            [](uint64_t, auto, std::shared_ptr<TunnelStream>) {});
        for (uint64_t peer = 1; peer <= 4; ++peer) {
            for (uint16_t p = 0; p < UserSpaceStack::kMaxPerPeerTcpConns; ++p) {
                auto syn = build_tcp_ip_packet(
                    a, static_cast<uint16_t>(10000 + p), b, 80,
                    /*seq=*/100, /*ack=*/0, /*flags=*/0x02, /*window=*/65535, {}, nullptr, 0);
                cap_stack.receive_ip_packet(peer, syn.data(), syn.size());
            }
        }
        assert(cap_stack.active_tcp_count() == UserSpaceStack::kMaxTotalTcpConns);
        assert(cap_stack.dial_tcp(b, a, 8080, 50) == nullptr);
        assert(cap_stack.active_tcp_count() == UserSpaceStack::kMaxTotalTcpConns);
        cap_stack.close_all();
    }

    // 7b. Overlapping OOO merge, >= rcv_buf_cap/2 WINDOW_UPDATE, zero-window open immediate
    //     retransmit, and 120s zero-window tar-pit timeout.
    {
        uint32_t srv_iss = 0;
        std::vector<ParsedOutTcp> out_segs;
        std::shared_ptr<TunnelStream> stream;
        UserSpaceStack stack(
            1400,
            [&](uint64_t, std::vector<uint8_t> p) {
                auto t = parse_out_v4_tcp(p);
                if ((t.flags & 0x12u) == 0x12u) srv_iss = t.seq;
                out_segs.push_back(t);
            },
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) { stream = std::move(s); });

        const std::vector<uint8_t> syn_opts = {2, 4, 0x05, 0x50, 4, 2, 1, 3, 3, 7};
        auto syn = build_tcp_ip_packet(a, 22222, b, 443, 1000, 0, 0x02, 65535, syn_opts, nullptr, 0);
        stack.receive_ip_packet(1, syn.data(), syn.size());
        auto ack = build_tcp_ip_packet(a, 22222, b, 443, 1001, srv_iss + 1, 0x10, 512, {}, nullptr, 0);
        stack.receive_ip_packet(1, ack.data(), ack.size());
        assert(stream != nullptr);

        // Inject overlapping OOO segments: `[1005, 1011)` ("567890"), `[1003, 1008)` ("34XYZ"),
        // then missing head `[1001, 1003)` ("12"). Already-accepted `[1005, 1011)` bytes must
        // be preserved when merged with `[1003, 1008)`.
        const uint8_t s1[6] = {'5', '6', '7', '8', '9', '0'};
        const uint8_t s2[5] = {'3', '4', 'X', 'Y', 'Z'};
        const uint8_t s0[2] = {'1', '2'};
        for (auto pkt : {
                 build_tcp_ip_packet(a, 22222, b, 443, 1005, srv_iss + 1, 0x18, 512, {}, s1, 6),
                 build_tcp_ip_packet(a, 22222, b, 443, 1003, srv_iss + 1, 0x18, 512, {}, s2, 5),
                 build_tcp_ip_packet(a, 22222, b, 443, 1001, srv_iss + 1, 0x18, 512, {}, s0, 2),
             }) {
            stack.receive_ip_packet(1, pkt.data(), pkt.size());
        }
        uint8_t merged[10]{};
        assert(stream->read(merged, sizeof(merged)) == 10);
        assert(std::memcmp(merged, "1234567890", 10) == 0);

        // Buffer 5 MiB so 3 MiB remains open (>= 2 * MSS, leaving the 2 * MSS threshold inactive),
        // then read all 5 MiB and verify a WINDOW_UPDATE ACK fires once window crosses >= 4 MiB.
        constexpr size_t kChunk = 1000;
        std::vector<uint8_t> blk(kChunk, 0xAB);
        uint32_t cur_seq = 1011;
        for (size_t sent = 0; sent < 5 * 1024 * 1024; sent += kChunk) {
            auto dp = build_tcp_ip_packet(a, 22222, b, 443, cur_seq, srv_iss + 1,
                                          0x10, 512, {}, blk.data(), blk.size());
            stack.receive_ip_packet(1, dp.data(), dp.size());
            cur_seq += kChunk;
        }
        out_segs.clear();
        std::vector<uint8_t> drain_buf(5 * 1024 * 1024);
        size_t got_total = 0;
        while (got_total < drain_buf.size()) {
            got_total += stream->read(drain_buf.data() + got_total, 256 * 1024);
        }
        assert(!out_segs.empty());
        assert((static_cast<size_t>(out_segs.back().window) << 8) >= 12 * 1024 * 1024);

        // Coalesce consecutive sub-MSS writes in `tx_unacked_`: 64 consecutive 1-byte writes
        // coalesce into a single 64-byte `TxSeg` on RTO retransmission, then get ACKed cleanly.
        for (uint8_t i = 0; i < 64; ++i) {
            assert(stream->write(&i, 1) == 1);
        }
        out_segs.clear();
        stack.tick_at(std::chrono::steady_clock::now() + std::chrono::seconds(2));
        assert(out_segs.size() == 1 && out_segs[0].payload_len == 64 &&
               out_segs[0].seq == srv_iss + 1);
        auto ack_coalesced = build_tcp_ip_packet(a, 22222, b, 443, cur_seq, srv_iss + 1 + 64,
                                                 0x10, 512, {}, nullptr, 0);
        stack.receive_ip_packet(1, ack_coalesced.data(), ack_coalesced.size());
        const uint32_t next_srv_seq = srv_iss + 1 + 64;

        // Close peer window to 0, write 1 probe byte (which peer drops while at window=0),
        // then open peer window > 0 and verify immediate retransmit without tick()!
        auto zw = build_tcp_ip_packet(a, 22222, b, 443, cur_seq, next_srv_seq, 0x10, 0, {}, nullptr, 0);
        stack.receive_ip_packet(1, zw.data(), zw.size());
        const uint8_t probe = 0xEE;
        assert(stream->write(&probe, 1) == 1);
        out_segs.clear();
        auto open_w = build_tcp_ip_packet(a, 22222, b, 443, cur_seq, next_srv_seq, 0x10, 128, {}, nullptr, 0);
        stack.receive_ip_packet(1, open_w.data(), open_w.size());
        assert(out_segs.size() == 1 && out_segs[0].payload_len == 1 && out_segs[0].seq == next_srv_seq);

        // Re-freeze at zero-window and verify bounded 120s zero-window persist abort.
        auto zw2 = build_tcp_ip_packet(a, 22222, b, 443, cur_seq, next_srv_seq, 0x10, 0, {}, nullptr, 0);
        stack.receive_ip_packet(1, zw2.data(), zw2.size());
        auto t0 = std::chrono::steady_clock::now();
        stack.tick_at(t0 + std::chrono::seconds(1));
        assert(stack.active_tcp_count() == 1);
        stack.tick_at(t0 + std::chrono::seconds(125));
        assert(stack.active_tcp_count() == 0);
        stack.close_all();
    }

    // 7c. UdpFlow 300s default idle TTL + set_datagram_sink initial drain FIFO order & barrier.
    {
        std::shared_ptr<TunnelStream> udp_s;
        UserSpaceStack stack(
            1400,
            [](uint64_t, std::vector<uint8_t>) {},
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) { udp_s = std::move(s); });
        const uint8_t p1 = 1, p2 = 2, p3 = 3;
        for (uint8_t v : {p1, p2}) {
            auto up = build_udp_ip_packet(a, 53000, b, 53, &v, 1);
            stack.receive_ip_packet(2, up.data(), up.size());
        }
        assert(udp_s != nullptr && stack.active_udp_count() == 1);

        // Default UDP idle timeout is 300s: flow survives at 200s and expires past 300s.
        const auto base_now = std::chrono::steady_clock::now();
        stack.tick_at(base_now + std::chrono::seconds(200));
        assert(stack.active_udp_count() == 1);

        std::vector<uint8_t> delivered;
        std::mutex d_mu;
        std::condition_variable d_cv;
        bool in_first_cb = false;
        bool allow_finish_first = false;
        std::thread concurrent_enq([&] {
            std::unique_lock lk(d_mu);
            d_cv.wait(lk, [&] { return in_first_cb; });
            lk.unlock();
            auto up3 = build_udp_ip_packet(a, 53000, b, 53, &p3, 1);
            stack.receive_ip_packet(2, up3.data(), up3.size());
            std::lock_guard lk2(d_mu);
            allow_finish_first = true;
            d_cv.notify_all();
        });

        assert(udp_s->set_datagram_sink([&](const uint8_t* data, size_t len) {
            assert(len == 1);
            std::unique_lock lk(d_mu);
            delivered.push_back(data[0]);
            if (data[0] == 1) {
                in_first_cb = true;
                d_cv.notify_all();
                d_cv.wait(lk, [&] { return allow_finish_first; });
            }
        }));
        concurrent_enq.join();
        assert((delivered == std::vector<uint8_t>{1, 2, 3}));

        // Verify set_datagram_sink({}) waits for an in-flight callback to complete.
        std::atomic<bool> cb_entered{false};
        std::atomic<bool> cb_finished{false};
        assert(udp_s->set_datagram_sink([&](const uint8_t*, size_t) {
            cb_entered.store(true, std::memory_order_release);
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            cb_finished.store(true, std::memory_order_release);
        }));
        std::thread sender([&] {
            const uint8_t v = 4;
            auto up4 = build_udp_ip_packet(a, 53000, b, 53, &v, 1);
            stack.receive_ip_packet(2, up4.data(), up4.size());
        });
        while (!cb_entered.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        (void)udp_s->set_datagram_sink({});
        assert(cb_finished.load(std::memory_order_acquire));
        sender.join();

        stack.tick_at(std::chrono::steady_clock::now() + std::chrono::seconds(305));
        assert(stack.active_udp_count() == 0);
        stack.close_all();
    }

    // 7d. O(1) amortized OOO tail append across >2 MiB (8 MiB cap) + BBR pacing smoke check.
    {
        uint32_t srv_iss = 0;
        std::vector<ParsedOutTcp> out_segs;
        std::shared_ptr<TunnelStream> stream;
        UserSpaceStack stack(
            1420,
            [&](uint64_t, std::vector<uint8_t> pkt) {
                auto t = parse_out_v4_tcp(pkt);
                if ((t.flags & 0x12u) == 0x12u) srv_iss = t.seq;
                out_segs.push_back(t);
            },
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) { stream = std::move(s); });
        stack.set_congestion_control(true);
        assert(stack.congestion_control());

        const std::vector<uint8_t> syn_opts = {2, 4, 0x05, 0x64, 3, 3, 8, 4, 2, 1, 1, 1};
        auto syn = build_tcp_ip_packet(a, 33333, b, 443, 5000, 0, 0x02, 65535, syn_opts, nullptr, 0);
        stack.receive_ip_packet(1, syn.data(), syn.size());
        assert(out_segs.size() == 1);
        out_segs.clear();

        auto ack = build_tcp_ip_packet(a, 33333, b, 443, 5001, srv_iss + 1, 0x10, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, ack.data(), ack.size());
        assert(stream != nullptr);

        // Hold back segment 0 (1,300 B) and deliver 2,000 contiguous OOO segments (2.6 MiB)
        // in order: exercises O(1) tail append and verifies kMaxOooBytes (8 MiB) preserves all bytes.
        constexpr size_t kSegBytes = 1300;
        constexpr size_t kOooCount = 2000;
        std::vector<uint8_t> seg_data(kSegBytes, 0x5A);
        for (size_t i = 1; i <= kOooCount; ++i) {
            const uint32_t seq = static_cast<uint32_t>(5001 + i * kSegBytes);
            auto dp = build_tcp_ip_packet(a, 33333, b, 443, seq, srv_iss + 1,
                                          0x10, 65535, {}, seg_data.data(), kSegBytes);
            stack.receive_ip_packet(1, dp.data(), dp.size());
        }
        // Now fill the single missing head hole; all 2,001 segments must drain cleanly.
        auto head = build_tcp_ip_packet(a, 33333, b, 443, 5001, srv_iss + 1,
                                        0x10, 65535, {}, seg_data.data(), kSegBytes);
        stack.receive_ip_packet(1, head.data(), head.size());

        std::vector<uint8_t> rbuf(65536);
        size_t total_read = 0;
        const size_t expected_total = (kOooCount + 1) * kSegBytes;
        while (total_read < expected_total) {
            bool eof = false, err = false;
            const size_t n = stream->try_read_nonblock(rbuf.data(), rbuf.size(), eof, err);
            assert(!err && n > 0);
            total_read += n;
        }
        assert(total_read == expected_total);

        // Verify congestion control caps initial burst to ~IW32 (32 * 1380 = 44,160 B)
        // instead of emitting the full 16 MiB peer_wnd in one call.
        out_segs.clear();
        std::vector<uint8_t> big_tx(256 * 1024, 0xA5);
        bool werr = false;
        const size_t w0 = stream->try_write_nonblock(big_tx.data(), big_tx.size(), werr);
        assert(!werr && w0 >= 32 * 1300 && w0 <= 64 * 1024);
        stack.close_all();
    }

    // 7d. Reject IPv6 Routing Header with Segments Left > 0 and multicast/broadcast/oversized ICMP.
    {
        size_t replies = 0;
        UserSpaceStack stack(
            200,
            [&](uint64_t, std::vector<uint8_t>) { ++replies; },
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) {
                ++replies;
                s->abort();
            });

        const auto src6 = *IpAddr::parse("2001:db8::10");
        const auto dst6 = *IpAddr::parse("2001:db8::20");
        const uint8_t udp_byte = 0x55;
        auto base_v6_udp = build_udp_ip_packet(src6, 12345, dst6, 8080, &udp_byte, 1);
        // Splice an 8-byte IPv6 Routing Header (NextHeader=17, HdrExtLen=0, Type=0, SegLeft=1 vs 0).
        auto make_rh_pkt = [&](uint8_t segments_left) {
            std::vector<uint8_t> pkt(base_v6_udp.begin(), base_v6_udp.begin() + 40);
            const uint16_t new_pay_len = static_cast<uint16_t>((base_v6_udp.size() - 40) + 8);
            pkt[4] = static_cast<uint8_t>(new_pay_len >> 8);
            pkt[5] = static_cast<uint8_t>(new_pay_len & 0xFFu);
            pkt[6] = 43;  // Routing Header
            pkt.insert(pkt.end(), {17, 0, 0, segments_left, 0, 0, 0, 0});
            pkt.insert(pkt.end(), base_v6_udp.begin() + 40, base_v6_udp.end());
            return pkt;
        };
        auto rh_bad = make_rh_pkt(1);
        stack.receive_ip_packet(1, rh_bad.data(), rh_bad.size());
        assert(replies == 0);

        auto rh_ok = make_rh_pkt(0);
        stack.receive_ip_packet(1, rh_ok.data(), rh_ok.size());
        assert(replies == 1);

        // Build ICMPv4 Echo Request helper.
        auto make_icmp4_echo = [](const IpAddr& s, const IpAddr& d, size_t body_len) {
            const size_t icmp_len = 8 + body_len;
            const size_t total = 20 + icmp_len;
            std::vector<uint8_t> pkt(total, 0);
            pkt[0] = 0x45;
            pkt[2] = uint8_t(total >> 8);
            pkt[3] = uint8_t(total & 0xFFu);
            pkt[8] = 64;
            pkt[9] = 1;  // ICMPv4
            std::memcpy(pkt.data() + 12, s.bytes.data(), 4);
            std::memcpy(pkt.data() + 16, d.bytes.data(), 4);
            auto csum16 = [](const uint8_t* p, size_t n) {
                uint32_t sum = 0;
                for (size_t i = 0; i + 1 < n; i += 2) {
                    sum += (uint32_t(p[i]) << 8) | p[i + 1];
                }
                if (n & 1) sum += uint32_t(p[n - 1]) << 8;
                while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
                return uint16_t(~sum & 0xFFFFu);
            };
            const uint16_t ip_cs = csum16(pkt.data(), 20);
            pkt[10] = uint8_t(ip_cs >> 8);
            pkt[11] = uint8_t(ip_cs & 0xFFu);
            pkt[20] = 8;  // Echo Request
            const uint16_t ic_cs = csum16(pkt.data() + 20, icmp_len);
            pkt[22] = uint8_t(ic_cs >> 8);
            pkt[23] = uint8_t(ic_cs & 0xFFu);
            return pkt;
        };

        replies = 0;
        auto ok_ping = make_icmp4_echo(a, b, 32);
        stack.receive_ip_packet(1, ok_ping.data(), ok_ping.size());
        assert(replies == 1);

        // Broadcast, multicast, 0.0.0.0/8 destination, and oversized (> stack MTU 200) pings must be ignored.
        auto bcast_ping = make_icmp4_echo(a, *IpAddr::parse("255.255.255.255"), 32);
        auto mcast_ping = make_icmp4_echo(a, *IpAddr::parse("224.0.0.1"), 32);
        auto zero8_ping = make_icmp4_echo(a, *IpAddr::parse("0.0.0.1"), 32);
        auto jumbo_ping = make_icmp4_echo(a, b, 250);
        stack.receive_ip_packet(1, bcast_ping.data(), bcast_ping.size());
        stack.receive_ip_packet(1, mcast_ping.data(), mcast_ping.size());
        stack.receive_ip_packet(1, zero8_ping.data(), zero8_ping.size());
        stack.receive_ip_packet(1, jumbo_ping.data(), jumbo_ping.size());
        assert(replies == 1);
        stack.close_all();
    }
}

// 8. Regression coverage for address/packet bounds, IPv6 extension header rules (RFC 8200 §§4.1-4.2),
//    SYN|FIN rejection, per-peer TimeWait reclamation, simultaneous close (CLOSING -> TIME-WAIT with
//    lost-ACK recovery), adopted TCP downlink staging at kMaxTxSegments - 1, and WorkerReaper safety.
static void check_address_l3_simultaneous_close_and_tx_cap_regressions() {
    // 8a. IpAddr::parse embedded NUL rejection & IpCidr::contains bounds + uncanonicalized host bits.
    {
        std::string nul_ip("192.0.2.1\0garbage", 17);
        assert(!IpAddr::parse(nul_ip).has_value());
        std::string nul_v6("2001:db8::1\0extra", 17);
        assert(!IpAddr::parse(nul_v6).has_value());

        const auto host_v4 = *IpAddr::parse("192.0.2.5");
        const auto peer_in_v4 = *IpAddr::parse("192.0.2.14");
        const auto peer_out_v4 = *IpAddr::parse("192.0.2.17");
        IpCidr uncanon_v4{host_v4, 28};
        assert(uncanon_v4.contains(host_v4));
        assert(uncanon_v4.contains(peer_in_v4));
        assert(!uncanon_v4.contains(peer_out_v4));

        IpCidr neg_prefix{host_v4, -8};
        IpCidr over_v4{host_v4, 33};
        IpCidr huge_v6{*IpAddr::parse("2001:db8::1"), 129};
        assert(!neg_prefix.contains(host_v4));
        assert(!over_v4.contains(host_v4));
        assert(!huge_v6.contains(*IpAddr::parse("2001:db8::1")));
    }

    // 8b. Checksum carry preservation with large accumulator, packet builder bounds, and IPv6 HBH/DestOpts.
    {
        const uint8_t word[2] = {0xFF, 0x00};
        const uint32_t s = ones_complement_add(word, sizeof(word), 0xFFFF8000u);
        assert(fold_and_complement(s) ==
               fold_and_complement(ones_complement_add(word, sizeof(word), 0x8000u)));

        const auto v4a = *IpAddr::parse("192.0.2.1");
        const auto v4b = *IpAddr::parse("192.0.2.2");
        const auto v6a = *IpAddr::parse("2001:db8::1");
        const auto v6b = *IpAddr::parse("2001:db8::2");
        assert(build_udp_ip_packet(v4a, 1000, v6b, 2000, nullptr, 0).empty());
        assert(build_udp_ip_packet(v4a, 1000, v4b, 2000, nullptr, 70000).empty());
        std::vector<uint8_t> too_many_opts(44, 1);
        assert(build_tcp_ip_packet(v4a, 1000, v4b, 2000, 1, 0, 0x02, 1024,
                                   too_many_opts, nullptr, 0).empty());

        const uint8_t udp_byte = 0x77;
        auto base_v6 = build_udp_ip_packet(v6a, 1234, v6b, 5678, &udp_byte, 1);

        // Valid Destination Options with PadN (opt=1, len=4) + skippable unknown option (opt=0x1E, action 00).
        {
            std::vector<uint8_t> pkt(base_v6.begin(), base_v6.begin() + 40);
            const uint16_t pay_len = static_cast<uint16_t>((base_v6.size() - 40) + 8);
            pkt[4] = uint8_t(pay_len >> 8);
            pkt[5] = uint8_t(pay_len & 0xFFu);
            pkt[6] = 60;  // Destination Options
            pkt.insert(pkt.end(), {17, 0, 0x1E, 2, 0xAA, 0xBB, 1, 0});
            pkt.insert(pkt.end(), base_v6.begin() + 40, base_v6.end());
            assert(parse_ip_packet(pkt.data(), pkt.size()).has_value());
        }
        // Invalid Destination Options with unrecognized mandatory-discard option (opt=0xC2, action 11).
        {
            std::vector<uint8_t> pkt(base_v6.begin(), base_v6.begin() + 40);
            const uint16_t pay_len = static_cast<uint16_t>((base_v6.size() - 40) + 8);
            pkt[4] = uint8_t(pay_len >> 8);
            pkt[5] = uint8_t(pay_len & 0xFFu);
            pkt[6] = 60;
            pkt.insert(pkt.end(), {17, 0, 0xC2, 4, 0, 1, 0, 0});
            pkt.insert(pkt.end(), base_v6.begin() + 40, base_v6.end());
            assert(!parse_ip_packet(pkt.data(), pkt.size()).has_value());
        }
        // Invalid non-initial Hop-by-Hop Options header after Destination Options (RFC 8200 §4.1).
        {
            std::vector<uint8_t> pkt(base_v6.begin(), base_v6.begin() + 40);
            const uint16_t pay_len = static_cast<uint16_t>((base_v6.size() - 40) + 16);
            pkt[4] = uint8_t(pay_len >> 8);
            pkt[5] = uint8_t(pay_len & 0xFFu);
            pkt[6] = 60;  // Destination Options -> Next Header = 0 (Hop-by-Hop)
            pkt.insert(pkt.end(), {0, 0, 1, 4, 0, 0, 0, 0});
            pkt.insert(pkt.end(), {17, 0, 1, 4, 0, 0, 0, 0});
            pkt.insert(pkt.end(), base_v6.begin() + 40, base_v6.end());
            assert(!parse_ip_packet(pkt.data(), pkt.size()).has_value());
        }
    }

    // 8c. SYN|FIN bogon rejection and per-peer TimeWait reclamation at kMaxPerPeerTcpConns.
    {
        const auto a = *IpAddr::parse("192.0.2.40");
        const auto b = *IpAddr::parse("198.51.100.40");
        uint32_t last_srv_iss = 0;
        size_t accepted_count = 0;
        std::vector<std::shared_ptr<TunnelStream>> streams;
        UserSpaceStack stack(
            1400,
            [&](uint64_t, std::vector<uint8_t> p) {
                auto t = parse_out_v4_tcp(p);
                if ((t.flags & 0x12u) == 0x12u) last_srv_iss = t.seq;
            },
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) {
                ++accepted_count;
                streams.push_back(std::move(s));
            });

        // SYN|FIN must not open a passive half-open connection.
        auto syn_fin = build_tcp_ip_packet(a, 30000, b, 443, 100, 0,
                                           kTcpSyn | kTcpFin, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(7, syn_fin.data(), syn_fin.size());
        assert(stack.active_tcp_count() == 0);

        // Open and gracefully enter TimeWait on all kMaxPerPeerTcpConns (512) flows for peer 7,
        // while total connections (512) remain well below kMaxTotalTcpConns (2048).
        for (uint16_t i = 0; i < UserSpaceStack::kMaxPerPeerTcpConns; ++i) {
            const uint16_t sport = static_cast<uint16_t>(31000 + i);
            last_srv_iss = 0;
            auto syn = build_tcp_ip_packet(a, sport, b, 443, 1000, 0, kTcpSyn, 65535, {}, nullptr, 0);
            stack.receive_ip_packet(7, syn.data(), syn.size());
            assert(last_srv_iss != 0);
            auto ack = build_tcp_ip_packet(a, sport, b, 443, 1001, last_srv_iss + 1,
                                           kTcpAck, 65535, {}, nullptr, 0);
            stack.receive_ip_packet(7, ack.data(), ack.size());
            streams.back()->close_write();
            auto fin_ack = build_tcp_ip_packet(a, sport, b, 443, 1001, last_srv_iss + 2,
                                               kTcpFin | kTcpAck, 65535, {}, nullptr, 0);
            stack.receive_ip_packet(7, fin_ack.data(), fin_ack.size());
        }
        assert(accepted_count == UserSpaceStack::kMaxPerPeerTcpConns);
        assert(stack.active_tcp_count() == UserSpaceStack::kMaxPerPeerTcpConns);

        // The 513th connection for peer 7 must evict peer 7's oldest TimeWait slot and succeed.
        last_srv_iss = 0;
        const uint16_t extra_port = 40000;
        auto syn513 = build_tcp_ip_packet(a, extra_port, b, 443, 2000, 0,
                                          kTcpSyn, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(7, syn513.data(), syn513.size());
        assert(last_srv_iss != 0);
        auto ack513 = build_tcp_ip_packet(a, extra_port, b, 443, 2001, last_srv_iss + 1,
                                          kTcpAck, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(7, ack513.data(), ack513.size());
        assert(accepted_count == UserSpaceStack::kMaxPerPeerTcpConns + 1);
        assert(stack.active_tcp_count() == UserSpaceStack::kMaxPerPeerTcpConns);
        stack.close_all();
    }

    // 8d. Simultaneous close (FIN-WAIT-1 -> CLOSING -> TIME-WAIT), including retransmitted
    //     FIN|ACK carrying the new ACK for our FIN.
    {
        const auto a = *IpAddr::parse("192.0.2.50");
        const auto b = *IpAddr::parse("198.51.100.50");
        uint32_t srv_iss = 0;
        std::vector<ParsedOutTcp> out;
        std::shared_ptr<TunnelStream> stream;
        UserSpaceStack stack(
            1400,
            [&](uint64_t, std::vector<uint8_t> p) {
                auto t = parse_out_v4_tcp(p);
                if ((t.flags & 0x12u) == 0x12u) srv_iss = t.seq;
                out.push_back(t);
            },
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) { stream = std::move(s); });

        auto syn = build_tcp_ip_packet(a, 45000, b, 443, 5000, 0, kTcpSyn, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, syn.data(), syn.size());
        auto ack = build_tcp_ip_packet(a, 45000, b, 443, 5001, srv_iss + 1,
                                       kTcpAck, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, ack.data(), ack.size());
        assert(stream != nullptr);

        // Local sends FIN (seq = srv_iss + 1), entering FinWait (FIN-WAIT-1).
        stream->close_write();
        // Peer simultaneously sends FIN (seq = 5001) BEFORE acknowledging our FIN (ack = srv_iss + 1).
        auto peer_fin = build_tcp_ip_packet(a, 45000, b, 443, 5001, srv_iss + 1,
                                            kTcpFin | kTcpAck, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, peer_fin.data(), peer_fin.size());
        assert(stack.active_tcp_count() == 1);

        // Peer's RTO retransmits FIN|ACK (seq = 5001) now acknowledging our FIN (ack = srv_iss + 2).
        // Connection must process the ACK, transition CLOSING -> TIME-WAIT (NOT Closed!), and re-ACK.
        out.clear();
        auto peer_retrans_fin_with_ack = build_tcp_ip_packet(
            a, 45000, b, 443, 5001, srv_iss + 2, kTcpFin | kTcpAck, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, peer_retrans_fin_with_ack.data(),
                                peer_retrans_fin_with_ack.size());
        assert(stack.active_tcp_count() == 1);
        assert(!out.empty() && !(out.back().flags & kTcpRst) && out.back().ack == 5002);

        // Retransmitting peer's FIN in TimeWait continues to get ACKed (never RST) until 2s expiry.
        out.clear();
        stack.receive_ip_packet(1, peer_retrans_fin_with_ack.data(),
                                peer_retrans_fin_with_ack.size());
        assert(!out.empty() && !(out.back().flags & kTcpRst) && out.back().ack == 5002);

        stack.tick_at(std::chrono::steady_clock::now() + std::chrono::seconds(3));
        assert(stack.active_tcp_count() == 0);
        stack.close_all();
    }

    // 8e. Adopted TCP downlink at kMaxTxSegments - 1 with a coalesceable tail segment must not
    //     drop bytes read from the adopted native socket.
    {
        int fd[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
        const auto a = *IpAddr::parse("192.0.2.60");
        const auto b = *IpAddr::parse("198.51.100.60");

        constexpr size_t kMss = 128;  // MTU 168 => IPv4(20) + TCP(20) + MSS(128)
        constexpr size_t kPreFill = 8190 * kMss + 64;  // 8191 segments (kMaxTxSegments - 1), tail=64B
        constexpr size_t kSocketExtra = 192;           // > 128B free slot, testing coalesce+slot cap
        constexpr size_t kTotalExpected = kPreFill + kSocketExtra;

        std::mutex mu;
        std::condition_variable cv;
        uint32_t srv_iss = 0;
        std::vector<uint8_t> rx(kTotalExpected, 0);
        size_t rx_contiguous = 0;
        bool fin_seen = false;
        std::shared_ptr<TunnelStream> stream;

        UserSpaceStack stack(
            168,
            [&](uint64_t, std::vector<uint8_t> p) {
                auto t = parse_out_v4_tcp(p);
                std::lock_guard lock(mu);
                if ((t.flags & 0x12u) == 0x12u) {
                    srv_iss = t.seq;
                    return;
                }
                assert(!(t.flags & kTcpRst));
                if (t.payload_len > 0) {
                    const size_t off = static_cast<size_t>(t.seq - (srv_iss + 1));
                    assert(off + t.payload_len <= kTotalExpected);
                    std::memcpy(rx.data() + off, t.payload, t.payload_len);
                    if (off == rx_contiguous) {
                        rx_contiguous += t.payload_len;
                    }
                }
                if ((t.flags & kTcpFin) &&
                    static_cast<size_t>(t.seq - (srv_iss + 1)) == kTotalExpected) {
                    fin_seen = true;
                }
                cv.notify_all();
            },
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) { stream = std::move(s); });

        const std::vector<uint8_t> syn_opts = {2, 4, 0x00, 0x80, 1, 3, 3, 7};
        auto syn = build_tcp_ip_packet(a, 46000, b, 443, 8000, 0,
                                       kTcpSyn, 65535, syn_opts, nullptr, 0);
        stack.receive_ip_packet(1, syn.data(), syn.size());
        // Advertise 65535 << 7 (~8 MiB) window so segment count, not window, caps available_locked().
        auto ack = build_tcp_ip_packet(a, 46000, b, 443, 8001, srv_iss + 1,
                                       kTcpAck, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, ack.data(), ack.size());
        assert(stream != nullptr);

        std::vector<uint8_t> expected(kTotalExpected);
        for (size_t i = 0; i < expected.size(); ++i) {
            expected[i] = static_cast<uint8_t>((i * 73u + 19u) & 0xFFu);
        }

        // Write 8190 full 128B segments + 1 partial 64B tail segment (8191 segments total).
        assert(stream->write(expected.data(), kPreFill) == kPreFill);

        // Queue 192 bytes + EOF on the native socket BEFORE adopting fd[0].
        assert(::send(fd[1], expected.data() + kPreFill, kSocketExtra, 0) ==
               static_cast<ssize_t>(kSocketExtra));
        assert(::shutdown(fd[1], SHUT_WR) == 0);
        assert(stream->try_adopt_native_tcp_fd(fd[0], {}, 60));

        // Wait for the first 128B slot (#8192) to be emitted, then cumulatively ACK to free slots.
        {
            std::unique_lock lock(mu);
            assert(cv.wait_for(lock, std::chrono::seconds(2),
                               [&] { return rx_contiguous >= kPreFill + kMss; }));
        }
        auto ack_prefill = build_tcp_ip_packet(
            a, 46000, b, 443, 8001,
            srv_iss + 1 + static_cast<uint32_t>(kPreFill + kMss),
            kTcpAck, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, ack_prefill.data(), ack_prefill.size());

        {
            std::unique_lock lock(mu);
            assert(cv.wait_for(lock, std::chrono::seconds(2),
                               [&] { return rx_contiguous == kTotalExpected && fin_seen; }));
            assert(rx == expected);
        }
        stack.close_all();
        ::close(fd[1]);
    }

    // 8f. WorkerReaper::spawn handles a throwing worker task without std::terminate() and reaps it.
    {
        WorkerReaper reaper;
        std::atomic<bool> ran{false};
        assert(reaper.spawn([&] {
            ran.store(true, std::memory_order_release);
            throw std::runtime_error("boom");
        }));
        reaper.join_all();
        assert(ran.load(std::memory_order_acquire));
        assert(!reaper.spawn([] {}));
    }

    // 8g. Delayed ACK coalescing under WAN congestion control: 8 full segments
    // coalesce into 1 ACK, partial segments ACK immediately, and tick_at flushes after 2 ms.
    {
        const auto a = *IpAddr::parse("192.0.2.50");
        const auto b = *IpAddr::parse("198.51.100.51");
        uint32_t srv_iss = 0;
        size_t ack_count = 0;
        uint32_t last_ack = 0;
        std::shared_ptr<TunnelStream> stream;
        UserSpaceStack stack(
            1400,
            [&](uint64_t, std::vector<uint8_t> pkt) {
                auto ip = parse_ip_packet(pkt.data(), pkt.size());
                assert(ip.has_value());
                auto t = parse_tcp_segment(ip->src, ip->dst, ip->l4, ip->l4_len);
                assert(t.has_value());
                if ((t->flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck)) {
                    srv_iss = t->seq;
                } else if ((t->flags & kTcpAck) && t->payload_len == 0) {
                    ++ack_count;
                    last_ack = t->ack;
                }
            },
            [&](uint64_t, auto, std::shared_ptr<TunnelStream> s) { stream = std::move(s); });
        stack.set_congestion_control(true);

        // MTU 1400 -> IPv4 MSS 1360.
        const std::vector<uint8_t> syn_opts = {2, 4, 0x05, 0x50};
        auto syn = build_tcp_ip_packet(a, 50000, b, 443, 1000, 0, kTcpSyn, 65535, syn_opts, nullptr, 0);
        stack.receive_ip_packet(1, syn.data(), syn.size());
        auto hs_ack = build_tcp_ip_packet(a, 50000, b, 443, 1001, srv_iss + 1, kTcpAck, 65535, {}, nullptr, 0);
        stack.receive_ip_packet(1, hs_ack.data(), hs_ack.size());
        assert(stream != nullptr);

        std::vector<uint8_t> full_seg(1360, 0x5Au);
        uint32_t seq = 1001;
        ack_count = 0;
        for (int i = 0; i < 3; ++i) {
            auto seg = build_tcp_ip_packet(a, 50000, b, 443, seq, srv_iss + 1, kTcpAck, 65535, {}, full_seg.data(), full_seg.size());
            stack.receive_ip_packet(1, seg.data(), seg.size());
            seq += 1360;
        }
        assert(ack_count == 0);

        // 4th full segment triggers one coalesced ACK covering all 4 segments.
        auto seg4 = build_tcp_ip_packet(a, 50000, b, 443, seq, srv_iss + 1, kTcpAck, 65535, {}, full_seg.data(), full_seg.size());
        stack.receive_ip_packet(1, seg4.data(), seg4.size());
        seq += 1360;
        assert(ack_count == 1);
        assert(last_ack == seq);

        // 2 full segments followed by a 3 ms tick flushes the delayed ACK.
        for (int i = 0; i < 2; ++i) {
            auto seg = build_tcp_ip_packet(a, 50000, b, 443, seq, srv_iss + 1, kTcpAck, 65535, {}, full_seg.data(), full_seg.size());
            stack.receive_ip_packet(1, seg.data(), seg.size());
            seq += 1360;
        }
        assert(ack_count == 1);
        stack.tick_at(std::chrono::steady_clock::now() + std::chrono::milliseconds(5));
        assert(ack_count == 2);
        assert(last_ack == seq);

        // A small (< MSS) segment ACKs immediately.
        const uint8_t small_byte = 0x77;
        auto small_seg = build_tcp_ip_packet(a, 50000, b, 443, seq, srv_iss + 1, kTcpPsh | kTcpAck, 65535, {}, &small_byte, 1);
        stack.receive_ip_packet(1, small_seg.data(), small_seg.size());
        seq += 1;
        assert(ack_count == 3);
        assert(last_ack == seq);

        stack.close_all();
    }
}

int main() {
    check_address_l3_simultaneous_close_and_tx_cap_regressions();
    check_out_of_window_seq_preserves_peer_wnd();
    check_blind_rst_protection();
    check_established_reacks_retransmitted_synack();
    check_sack_validation_and_data_ack();
    check_aba_tuple_reuse_not_erased();
    check_tunnel_stream_safe_after_stack_destruction();
    check_dos_caps_window_update_udp_and_l3_guards();
    check_close_from_reply();
    check_window_scaling_high_bdp();
    check_sack_fast_retransmit();
    for (bool remove : {false, true}) {
        check_adopted(true, remove);
        check_adopted(false, remove);
    }
    check_invalid({});
    check_invalid(std::vector<uint8_t>(40, 0x50));
    const auto src4 = IpAddr::parse("192.0.2.1").value();
    const auto dst4 = IpAddr::parse("198.51.100.7").value();
    // 24-byte IPv4 header with options, three payload bytes and two padding bytes.
    std::vector<uint8_t> v4{0x46, 0, 0, 27, 0, 0, 0, 0, 64, 17, 0, 0,
                            192, 0, 2, 1, 198, 51, 100, 7, 1, 1, 0, 0,
                            0x12, 0x34, 0x56, 0, 0xab};
    check_valid(v4, 27, src4, dst4);
    v4[3] = 30;
    check_invalid(v4);  // Total length exceeds the available bytes.
    v4[3] = 23;
    check_invalid(v4);  // Total length is shorter than the options header.
    v4[0] = 0x44;
    check_invalid(v4);  // IHL is shorter than the minimum header.
    v4[0] = 0x45;
    v4[3] = 20;
    v4.resize(20);
    check_valid(v4, 20, src4, dst4);
    v4.pop_back();
    check_invalid(v4);

    const auto src6 = IpAddr::parse("2001:db8::1").value();
    const auto dst6 = IpAddr::parse("2001:db8::2").value();
    std::vector<uint8_t> v6{0x60, 0, 0, 0, 0, 3, 17, 64};
    v6.insert(v6.end(), src6.bytes.begin(), src6.bytes.end());
    v6.insert(v6.end(), dst6.bytes.begin(), dst6.bytes.end());
    v6.insert(v6.end(), {0x12, 0x34, 0x56, 0, 0xab});
    check_valid(v6, 43, src6, dst6);
    v6[4] = 1;
    check_invalid(v6);  // The high byte of the payload length matters.
    v6[4] = v6[5] = 0;
    check_valid(v6, 40, src6, dst6);
    v6.resize(39);
    check_invalid(v6);
}
