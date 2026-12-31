#include "kerlico/ip_stack/ip_stack.hpp"

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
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

// Verifies RFC 7323 window scaling (`WS = 7`, `8 MiB` buffer cap) on `dial_tcp`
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
                // Outbound SYN: verify WS=7 (Kind 3, Len 3, Shift 7) and SACK-Permitted (Kind 4, Len 2).
                for (size_t pos = 20; pos < tcp_hdr_len;) {
                    const uint8_t kind = tcp[pos];
                    if (kind == 0) break;
                    if (kind == 1) {
                        ++pos;
                        continue;
                    }
                    const uint8_t olen = tcp[pos + 1];
                    if (kind == 3 && olen == 3 && tcp[pos + 2] == 7) syn_has_ws7 = true;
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

int main() {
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
