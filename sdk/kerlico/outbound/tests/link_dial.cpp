#include "kerlico/outbound/outbound.hpp"
#include "kerlico/outbound/p2p_assist.hpp"
#include "kerlico/outbound/p2p_internal.hpp"

#include <arpa/inet.h>
#include <atomic>
#undef NDEBUG
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

struct LoopbackServer {
    int listen_fd{-1};
    uint16_t port{0};

    explicit LoopbackServer(int family = AF_INET) {
        listen_fd = ::socket(family, SOCK_STREAM, 0);
        if (listen_fd < 0) return;
        int one = 1;
        (void)::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (family == AF_INET) {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = 0;
            if (::bind(listen_fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) < 0 ||
                ::listen(listen_fd, 16) < 0) {
                ::close(listen_fd);
                listen_fd = -1;
                return;
            }
            socklen_t len = sizeof(sin);
            if (::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&sin), &len) == 0) {
                port = ntohs(sin.sin_port);
            }
        } else {
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_addr = in6addr_loopback;
            sin6.sin6_port = 0;
            if (::bind(listen_fd, reinterpret_cast<const sockaddr*>(&sin6), sizeof(sin6)) < 0 ||
                ::listen(listen_fd, 16) < 0) {
                ::close(listen_fd);
                listen_fd = -1;
                return;
            }
            socklen_t len = sizeof(sin6);
            if (::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&sin6), &len) == 0) {
                port = ntohs(sin6.sin6_port);
            }
        }
    }

    ~LoopbackServer() {
        if (listen_fd >= 0) ::close(listen_fd);
    }
};

class MemoryStream final : public InboundStream {
public:
    explicit MemoryStream(int fake_splice_fd = -1) : fake_splice_fd_(fake_splice_fd) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (reply_pos_ >= reply_.size()) return 0;
        size_t n = std::min(capacity, reply_.size() - reply_pos_);
        std::memcpy(buffer, reply_.data() + reply_pos_, n);
        reply_pos_ += n;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        reply_.append(reinterpret_cast<const char*>(data), length);
        return length;
    }

    int splice_read_fd() const override { return fake_splice_fd_; }

private:
    int fake_splice_fd_{-1};
    std::string reply_;
    size_t reply_pos_{0};
};

class UserProbeStream final : public InboundStream {
public:
    size_t read(uint8_t*, size_t) override { return 0; }
    size_t write(const uint8_t*, size_t length) override { return length; }
    void report_connect(bool ok) override { connected = ok; }
    bool connected{false};
};

}  // namespace

int main() {
    // 1. RawTcpStream: blocking & non-blocking large transfer, half-close, release_fd, and abort().
    {
        int sv[2] = {-1, -1};
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        int flags0 = ::fcntl(sv[0], F_GETFL, 0);
        assert(flags0 >= 0 && ::fcntl(sv[0], F_SETFL, flags0 | O_NONBLOCK) == 0);

        RawTcpStream client(sv[0]);
        assert(client.raw_fd() == sv[0]);
        assert(client.splice_read_fd() == sv[0]);
        assert(client.splice_write_fd() == sv[0]);

        constexpr size_t kPayloadBytes = 512 * 1024;
        std::vector<uint8_t> tx(kPayloadBytes);
        for (size_t i = 0; i < tx.size(); ++i) tx[i] = static_cast<uint8_t>((i * 31u) & 0xFFu);

        std::vector<uint8_t> peer_rx;
        std::thread peer([&]() {
            uint8_t buf[16384];
            for (;;) {
                ssize_t r = ::recv(sv[1], buf, sizeof(buf), 0);
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                peer_rx.insert(peer_rx.end(), buf, buf + r);
            }
            const char ack[] = "done";
            (void)::send(sv[1], ack, 4, 0);
            ::close(sv[1]);
        });

        assert(client.write(tx.data(), tx.size()) == tx.size());
        client.close_write();

        uint8_t ack_buf[16]{};
        size_t got = client.read(ack_buf, sizeof(ack_buf));
        assert(got == 4 && std::memcmp(ack_buf, "done", 4) == 0);
        assert(client.read(ack_buf, sizeof(ack_buf)) == 0);
        peer.join();
        assert(peer_rx == tx);
    }

    // 2. RawTcpStream::release_fd() transfers ownership cleanly.
    {
        int sv[2] = {-1, -1};
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        int adopted = -1;
        {
            RawTcpStream stream(sv[0]);
            adopted = stream.release_fd();
            assert(adopted == sv[0]);
            assert(stream.raw_fd() == -1);
            assert(stream.splice_read_fd() == -1);
            bool threw = false;
            uint8_t b = 0;
            try {
                (void)stream.read(&b, 1);
            } catch (const OpenError&) {
                threw = true;
            }
            assert(threw);
        }
        // Destructor must not have closed `adopted`.
        assert(::fcntl(adopted, F_GETFD) >= 0);
        ::close(adopted);
        ::close(sv[1]);
    }

    // 3. RawTcpStream::abort() wakes a concurrent blocked read() without closing fd underneath it.
    {
        LoopbackServer srv(AF_INET);
        assert(srv.listen_fd >= 0 && srv.port > 0);

        Outbound outbound;
        std::string err;
        DialedLinkStream dialed =
            outbound.dial_direct_tcp_stream("127.0.0.1", srv.port, /*low_notsent_lowat=*/true, err);
        assert(dialed.stream != nullptr && err.empty());
        assert(dialed.sharing == CarrierSharing::Dedicated);
        assert(dialed.endpoint_name.empty());

        int peer_fd = ::accept(srv.listen_fd, nullptr, nullptr);
        assert(peer_fd >= 0);

        auto* raw = dynamic_cast<RawTcpStream*>(dialed.stream.get());
        assert(raw != nullptr && raw->raw_fd() >= 0);
#ifdef TCP_NOTSENT_LOWAT
        int lowat = 0;
        socklen_t lowat_len = sizeof(lowat);
        if (::getsockopt(raw->raw_fd(), IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, &lowat_len) == 0) {
            assert(lowat == 65536);
        }
#endif

        std::atomic<bool> reader_entered{false};
        std::atomic<bool> reader_exited{false};
        std::thread reader([&]() {
            reader_entered.store(true, std::memory_order_release);
            uint8_t buf[64];
            try {
                size_t n = dialed.stream->read(buf, sizeof(buf));
                assert(n == 0);
            } catch (const OpenError&) {
            }
            reader_exited.store(true, std::memory_order_release);
        });

        while (!reader_entered.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        dialed.stream->abort();
        reader.join();
        assert(reader_exited.load(std::memory_order_acquire));
        int owned_fd = raw->raw_fd();
        assert(owned_fd >= 0);
        dialed.stream.reset();
        ::close(peer_fd);
    }

    // 4. dial_direct_tcp_stream resolves domains via Outbound::dns() and handles IPv6 + failures.
    {
        LoopbackServer srv4(AF_INET);
        assert(srv4.listen_fd >= 0);

        std::string dns_err;
        auto dns_cfg = DnsConfig::parse(
            R"({ "hosts": { "peer-a.internal.test": "127.0.0.1" } })", dns_err);
        assert(dns_cfg.has_value());
        Outbound outbound;
        outbound.set_dns(std::make_shared<DnsResolver>(*dns_cfg));

        std::string err;
        DialedLinkStream dialed =
            outbound.dial_direct_tcp_stream("peer-a.internal.test", srv4.port, false, err);
        assert(dialed.stream != nullptr && err.empty());
        int peer_fd = ::accept(srv4.listen_fd, nullptr, nullptr);
        assert(peer_fd >= 0);
        const uint8_t msg[] = {'o', 'k'};
        assert(dialed.stream->write(msg, sizeof(msg)) == sizeof(msg));
        uint8_t rx[2]{};
        assert(::recv(peer_fd, rx, sizeof(rx), 0) == 2 && rx[0] == 'o' && rx[1] == 'k');
        ::close(peer_fd);
        dialed.stream.reset();

        LoopbackServer srv6(AF_INET6);
        if (srv6.listen_fd >= 0 && srv6.port > 0) {
            DialedLinkStream d6 =
                outbound.dial_direct_tcp_stream("[::1]", srv6.port, true, err);
            assert(d6.stream != nullptr && err.empty());
            int p6 = ::accept(srv6.listen_fd, nullptr, nullptr);
            assert(p6 >= 0);
            ::close(p6);
        }

        // Failure case returns empty DialedLinkStream with redacted error.
        DialedLinkStream failed = outbound.dial_direct_tcp_stream("", srv4.port, false, err);
        assert(failed.stream == nullptr && err == "direct link dial failed");
    }

    // 5. dial_landing_stream skips private-IP SSRF guard while preserving node rejection!
    {
        Outbound outbound;
        outbound.set_bypass_private_ip(true);

        std::vector<std::string> dialed_hosts;
        outbound.add_landing_endpoint(
            {"site-a", [&](const Destination& dst) -> std::shared_ptr<InboundStream> {
                 dialed_hosts.push_back(dst.host + ":" + std::to_string(dst.port));
                 return std::make_shared<MemoryStream>(-1);
             }});
        outbound.add_landing_policy({"mesh-pool", {"site-a"}});
        outbound.set_default_landing_policy("mesh-pool");

        // Regular node flow to 127.0.0.1:1 MUST be rejected without dialing the landing!
        {
            auto user = std::make_shared<UserProbeStream>();
            Handoff flow{"proxy-node", "u1", Destination{"127.0.0.1", 1, Transport::Tcp}, user};
            Stats stats;
            assert(!outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                      std::nullopt));
            assert(dialed_hosts.empty());
        }

        // Explicit link `via` MUST reach the landing for 127.0.0.1 and RFC1918 destinations!
        {
            std::string err;
            DialedLinkStream d1 = outbound.dial_landing_stream(
                "landing:site-a", Destination{"127.0.0.1", 14500, Transport::Tcp}, "", err);
            assert(d1.stream != nullptr && err.empty());
            assert(d1.endpoint_name == "site-a");
            assert(d1.sharing == CarrierSharing::Unknown);

            DialedLinkStream d2 = outbound.dial_landing_stream(
                "landing", Destination{"10.20.30.40", 4500, Transport::Tcp}, "", err);
            assert(d2.stream != nullptr && err.empty());
            assert(d2.endpoint_name == "site-a");
            assert(dialed_hosts.size() == 2);
            assert(dialed_hosts[0] == "127.0.0.1:14500");
            assert(dialed_hosts[1] == "10.20.30.40:4500");
        }
    }

    // 6. Ordered failover, endpoint pinning, CarrierSharing, recursion guard, and redaction.
    {
        Outbound outbound;
        int calls_a = 0;
        int calls_b = 0;
        int calls_c = 0;
        bool b_alive = true;

        outbound.add_landing_endpoint(
            {"ep-a", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                 ++calls_a;
                 throw std::runtime_error("auth failed: secret-token-hunter2@198.51.100.77");
             }});
        outbound.add_landing_endpoint(
            {"ep-b", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                 ++calls_b;
                 if (!b_alive) {
                     throw std::runtime_error("ep-b secret-key-leak");
                 }
                 return std::make_shared<MemoryStream>(/*fake_splice_fd=*/42);
             }});
        outbound.add_landing_endpoint(
            {"ep-c", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                 ++calls_c;
                 return std::make_shared<MemoryStream>(-1);
             }});
        outbound.add_landing_policy({"ordered", {"ep-a", "ep-b", "ep-c"}});

        // Unpinned: tries ep-a (throws), fails over to ep-b, does not touch ep-c.
        std::string err;
        DialedLinkStream first = outbound.dial_landing_stream(
            "landing:ordered", Destination{"10.0.0.2", 4500, Transport::Tcp}, "", err);
        assert(first.stream != nullptr && err.empty());
        assert(first.endpoint_name == "ep-b");
        assert(first.sharing == CarrierSharing::Dedicated);
        assert(calls_a == 1 && calls_b == 1 && calls_c == 0);

        // Pinned to ep-b: dials ep-b directly without retrying ep-a.
        DialedLinkStream second = outbound.dial_landing_stream(
            "landing:ordered", Destination{"10.0.0.2", 4500, Transport::Tcp}, "ep-b", err);
        assert(second.stream != nullptr && err.empty());
        assert(second.endpoint_name == "ep-b");
        assert(calls_a == 1 && calls_b == 2 && calls_c == 0);

        // Pinned to ep-b when ep-b goes down: MUST NOT silently fail over to ep-c!
        b_alive = false;
        DialedLinkStream third = outbound.dial_landing_stream(
            "landing:ordered", Destination{"10.0.0.2", 4500, Transport::Tcp}, "ep-b", err);
        assert(third.stream == nullptr);
        assert(err == "pinned landing endpoint dial failed");
        assert(err.find("secret") == std::string::npos);
        assert(calls_a == 1 && calls_b == 3 && calls_c == 0);

        // Pinned to an endpoint outside the policy: rejected immediately.
        DialedLinkStream wrong_pin = outbound.dial_landing_stream(
            "landing:ordered", Destination{"10.0.0.2", 4500, Transport::Tcp}, "unknown-ep", err);
        assert(wrong_pin.stream == nullptr && err == "pinned landing endpoint dial failed");

        // All fail: error string must redact exception details and credentials.
        outbound.add_landing_policy({"only-bad", {"ep-a"}});
        DialedLinkStream all_bad = outbound.dial_landing_stream(
            "landing:only-bad", Destination{"10.0.0.2", 4500, Transport::Tcp}, "", err);
        assert(all_bad.stream == nullptr);
        assert(err == "link via landing dial failed");
        assert(err.find("hunter2") == std::string::npos);
        assert(err.find("198.51.100.77") == std::string::npos);

        // Recursive landing dial inside a landing dialer must be rejected by LandingRecursionGuard.
        std::string inner_err;
        outbound.add_landing_endpoint(
            {"ep-recursive", [&](const Destination& dst) -> std::shared_ptr<InboundStream> {
                 DialedLinkStream nested =
                     outbound.dial_landing_stream("landing:ordered", dst, "", inner_err);
                 return nested.stream;
             }});
        DialedLinkStream rec = outbound.dial_landing_stream(
            "landing:ep-recursive", Destination{"10.0.0.2", 4500, Transport::Tcp}, "", err);
        assert(rec.stream == nullptr);
        assert(inner_err == "recursive landing dial rejected");
    }

    // 7. Opt-in P2pAssistServer & P2pPunchCoordinator: 0600 secret hygiene, external endpoint
    //    probe, wrong-secret rejection, hole-punch stream pairing, and directFallback.
    {
        const std::string good_secret_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        const std::string bad_secret_b64 = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=";
        const std::string good_path =
            "/tmp/kerlico_p2p_good_" + std::to_string(::getpid()) + ".key";
        const std::string bad_path =
            "/tmp/kerlico_p2p_bad_" + std::to_string(::getpid()) + ".key";
        const std::string perm_path =
            "/tmp/kerlico_p2p_perm_" + std::to_string(::getpid()) + ".key";

        auto write_key_file = [](const std::string& p, const std::string& body, mode_t mode) {
            ::unlink(p.c_str());
            int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
            assert(fd >= 0);
            assert(::fchmod(fd, mode) == 0);
            assert(::write(fd, body.data(), body.size()) == static_cast<ssize_t>(body.size()));
            ::close(fd);
        };
        write_key_file(good_path, good_secret_b64 + "\n", 0600);
        write_key_file(bad_path, bad_secret_b64 + "\n", 0600);
        write_key_file(perm_path, good_secret_b64 + "\n", 0644);

        // (a) 0644 permissions, non-canonical Base64 padding bits, interior whitespace, and FIFOs
        //     must be rejected without blocking or leaking file path or secret contents.
        {
            std::array<uint8_t, 32> key_out{};
            std::string kerr;
            assert(!load_p2p_secret_file(perm_path, key_out, kerr));
            assert(kerr.find(perm_path) == std::string::npos);
            assert(kerr.find(good_secret_b64) == std::string::npos);

            const std::string noncanon_path =
                "/tmp/kerlico_p2p_noncanon_" + std::to_string(::getpid()) + ".key";
            const std::string space_path =
                "/tmp/kerlico_p2p_space_" + std::to_string(::getpid()) + ".key";
            const std::string padded_ws_path =
                "/tmp/kerlico_p2p_padws_" + std::to_string(::getpid()) + ".key";
            const std::string fifo_path =
                "/tmp/kerlico_p2p_fifo_" + std::to_string(::getpid()) + ".fifo";

            // Non-canonical trailing padding bit ('B' = 0b000001 before '=') decodes to 32 zero
            // bytes in permissive PEM parsers; canonical RFC 4648 validation must reject it.
            const std::string noncanon_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=";
            write_key_file(noncanon_path, noncanon_b64 + "\n", 0600);
            assert(!load_p2p_secret_file(noncanon_path, key_out, kerr));
            assert(kerr.find(noncanon_path) == std::string::npos);
            assert(kerr.find(noncanon_b64) == std::string::npos);

            // Interior whitespace inside the Base64 token must be rejected, while surrounding
            // ASCII whitespace is trimmed cleanly.
            write_key_file(space_path, "AAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAAA=\n", 0600);
            assert(!load_p2p_secret_file(space_path, key_out, kerr));

            write_key_file(padded_ws_path, "  \t" + good_secret_b64 + " \r\n", 0600);
            kerr = "stale";
            assert(load_p2p_secret_file(padded_ws_path, key_out, kerr));
            assert(kerr.empty());

            // A FIFO without a writer must fail immediately via O_NONBLOCK + fstat(!S_ISREG)
            // instead of blocking inside open().
            ::unlink(fifo_path.c_str());
            if (::mkfifo(fifo_path.c_str(), 0600) == 0) {
                assert(!load_p2p_secret_file(fifo_path, key_out, kerr));
                assert(kerr.find(fifo_path) == std::string::npos);
                ::unlink(fifo_path.c_str());
            }

            ::unlink(noncanon_path.c_str());
            ::unlink(space_path.c_str());
            ::unlink(padded_ws_path.c_str());
        }

        // (b) Start P2pAssistServer on 127.0.0.1:0 (ephemeral port).
        P2pAssistConfig acfg;
        acfg.enabled = true;
        acfg.listen = "127.0.0.1";
        acfg.port = 0;
        acfg.secret_file = good_path;
        P2pAssistServer broker(acfg);
        std::string err;
        assert(broker.start(err));
        const uint16_t assist_port = broker.bound_port();
        assert(assist_port > 0);

        // (c) External endpoint probe (`ProbeOnly`) and wrong-secret rejection:
        LinkP2pConfig pcfg_a;
        pcfg_a.enabled = true;
        pcfg_a.assist_address = "127.0.0.1";
        pcfg_a.assist_port = assist_port;
        pcfg_a.secret_file = good_path;
        pcfg_a.rendezvous_id_hex = "00112233445566778899aabbccddeeff";
        pcfg_a.bind_address = "127.0.0.1";
        pcfg_a.punch_timeout_ms = 3000;

        P2pPunchCoordinator coord_a(pcfg_a, P2pPunchRole::Dial);
        auto observed = coord_a.probe_external_endpoint(err);
        assert(observed.has_value());
        assert(observed->address == "127.0.0.1" && observed->port > 0);
        assert(broker.stats().probes_served == 1);

        LinkP2pConfig pcfg_wrong = pcfg_a;
        pcfg_wrong.secret_file = bad_path;
        P2pPunchCoordinator coord_wrong(pcfg_wrong, P2pPunchRole::Dial);
        assert(!coord_wrong.probe_external_endpoint(err).has_value());
        assert(broker.stats().auth_failures >= 1);

        // (d) Concurrent Dial + Listen hole-punch pairing & full-duplex stream verification:
        LinkP2pConfig pcfg_b = pcfg_a;
        P2pPunchCoordinator coord_b(pcfg_b, P2pPunchRole::Listen);

        std::shared_ptr<InboundStream> accepted_stream;
        std::thread listener_thr([&]() {
            std::string lerr;
            accepted_stream = coord_b.accept_stream(lerr);
        });

        std::string derr;
        DialedLinkStream dialed = coord_a.dial_stream(derr);
        listener_thr.join();

        assert(dialed.stream != nullptr && accepted_stream != nullptr);
        assert(dialed.endpoint_name == "p2p");
        assert(broker.stats().pairs_matched == 1);

        const char ping_msg[] = "p2p-nat1-hole-punch-hello";
        const char pong_msg[] = "p2p-nat1-hole-punch-world";
        assert(dialed.stream->write(reinterpret_cast<const uint8_t*>(ping_msg),
                                    sizeof(ping_msg)) == sizeof(ping_msg));
        uint8_t rbuf[64]{};
        assert(accepted_stream->read(rbuf, sizeof(ping_msg)) == sizeof(ping_msg));
        assert(std::memcmp(rbuf, ping_msg, sizeof(ping_msg)) == 0);

        assert(accepted_stream->write(reinterpret_cast<const uint8_t*>(pong_msg),
                                      sizeof(pong_msg)) == sizeof(pong_msg));
        std::memset(rbuf, 0, sizeof(rbuf));
        assert(dialed.stream->read(rbuf, sizeof(pong_msg)) == sizeof(pong_msg));
        assert(std::memcmp(rbuf, pong_msg, sizeof(pong_msg)) == 0);

        dialed.stream.reset();
        accepted_stream.reset();
        broker.stop();

        // (e) When assist server is offline and `directFallback` is enabled, coordinator falls back
        //     and clears any transient punch error when the fallback succeeds.
        bool fb_called = false;
        P2pPunchCoordinator coord_fb(
            pcfg_a, P2pPunchRole::Dial, nullptr, false,
            [&](std::string&) -> DialedLinkStream {
                fb_called = true;
                return DialedLinkStream{std::make_shared<MemoryStream>(-1), "direct-fb",
                                        CarrierSharing::Dedicated};
            });
        derr = "stale-error";
        DialedLinkStream fb_res = coord_fb.dial_stream(derr);
        assert(fb_called && fb_res.stream != nullptr && fb_res.endpoint_name == "direct-fb");
        assert(derr.empty());
        assert(coord_fb.stats().fallback_dials == 1);

        // Role guards reject mismatched dial_stream / accept_stream invocations.
        {
            std::string rerr;
            assert(coord_fb.accept_stream(rerr) == nullptr && !rerr.empty());
            P2pPunchCoordinator listen_only(pcfg_a, P2pPunchRole::Listen);
            assert(listen_only.dial_stream(rerr).stream == nullptr && !rerr.empty());
        }

        // (f) Endpoint host:port parser & IPv6 GUA / ULA / link-local / TUN-exclusion classifier:
        {
            std::string phost;
            uint16_t pport = 0;
            assert(split_p2p_endpoint_host_port("edge-b.dynv6.net:24500", phost, pport));
            assert(phost == "edge-b.dynv6.net" && pport == 24500);
            assert(split_p2p_endpoint_host_port("[240e:390:100::8]:24500", phost, pport));
            assert(phost == "240e:390:100::8" && pport == 24500);
            assert(split_p2p_endpoint_host_port("198.51.100.9:4500", phost, pport));
            assert(phost == "198.51.100.9" && pport == 4500);
            assert(!split_p2p_endpoint_host_port("240e:390:100::8:24500", phost, pport));
            assert(!split_p2p_endpoint_host_port("[::ffff:192.168.1.20]:24500", phost, pport));
            assert(!split_p2p_endpoint_host_port("[240e:390:100::8%lo0]:24500", phost, pport));
            assert(!split_p2p_endpoint_host_port("edge-b.dynv6.net:0", phost, pport));
            assert(!split_p2p_endpoint_host_port("edge-b.dynv6.net:70000", phost, pport));
            assert(!split_p2p_endpoint_host_port("edge-b.dynv6.net:02450", phost, pport));
            assert(!split_p2p_endpoint_host_port(":24500", phost, pport));

            // Wire IPv4 endpoints ignore trailing padding bytes for deduplication, and IPv4-mapped
            // IPv6 literals or wire family-6 slots are rejected rather than unwrapped to IPv4.
            assert(!p2p_detail::WireIpEndpoint::from_ip_port("::ffff:192.168.1.20", 24500)
                        .to_public()
                        .valid());
            uint8_t raw_v4_a[20]{4, 0, 198, 51, 100, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x94};
            uint8_t raw_v4_b[20]{4, 9, 198, 51, 100, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x11, 0x94};
            assert(p2p_detail::read_wire_ep(raw_v4_a) == p2p_detail::read_wire_ep(raw_v4_b));
            uint8_t raw_v6_mapped[20]{6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 168, 1, 20, 0x11, 0x94};
            assert(p2p_detail::read_wire_ep(raw_v6_mapped).family == 0);
            sockaddr_storage tmp_ss{};
            socklen_t tmp_slen = 0;
            int tmp_af = 0;
            assert(!p2p_detail::parse_ip_port_to_sockaddr("::ffff:127.0.0.1", 4500,
                                                          tmp_ss, tmp_slen, tmp_af));
            assert(!p2p_detail::parse_ip_port_to_sockaddr("fe80::1%-1", 4500,
                                                          tmp_ss, tmp_slen, tmp_af));
            assert(!p2p_detail::parse_ip_port_to_sockaddr("fe80::1%01", 4500,
                                                          tmp_ss, tmp_slen, tmp_af));
            assert(p2p_detail::parse_ip_port_to_sockaddr("fe80::1%1", 4500,
                                                         tmp_ss, tmp_slen, tmp_af));
            assert(tmp_af == AF_INET6 &&
                   reinterpret_cast<const sockaddr_in6*>(&tmp_ss)->sin6_scope_id == 1);

            const std::vector<std::string> tun_ips = {"10.88.1.1/24", "240e:390:100::99/64"};
            assert(classify_p2p_local_ip_candidate("240e:390:100::1", false, tun_ips) == 3);
            assert(classify_p2p_local_ip_candidate("240e:390:100::1%1", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("fd88:1234::1", false, tun_ips) == 2);
            assert(classify_p2p_local_ip_candidate("192.168.1.20", false, tun_ips) == 1);
            assert(classify_p2p_local_ip_candidate("fe80::1", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("::ffff:192.168.1.20", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("198.18.0.10", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("fc00::10", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("169.254.1.2", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("127.0.0.1", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("::1", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("127.0.0.1", true, tun_ips) == 1);
            assert(classify_p2p_local_ip_candidate("::1", true, tun_ips) == 2);
            // Overlay TUN addresses MUST be excluded even if they look like unicast / GUA IPs!
            assert(classify_p2p_local_ip_candidate("10.88.1.1", false, tun_ips) == 0);
            assert(classify_p2p_local_ip_candidate("240e:0390:0100::99", false, tun_ips) == 0);
        }

        // (g) IPv4-only P2pAssistServer (`127.0.0.1`) coordinating direct native IPv6 (`[::1]`)
        //     P2P hole punch via multi-candidate exchange + Happy-Eyeballs IPv6 preference,
        //     plus `enable_ipv6 = false` forcing IPv4!
        LoopbackServer v6_check(AF_INET6);
        const bool host_has_ipv6 = (v6_check.listen_fd >= 0);
        if (host_has_ipv6) {
            P2pAssistConfig v4_only_assist;
            v4_only_assist.enabled = true;
            v4_only_assist.listen = "127.0.0.1";
            v4_only_assist.port = 0;
            v4_only_assist.secret_file = good_path;
            P2pAssistServer v4_broker(v4_only_assist);
            assert(v4_broker.start(err));

            LinkP2pConfig p6_a;
            p6_a.enabled = true;
            p6_a.assist_address = "127.0.0.1";
            p6_a.assist_port = v4_broker.bound_port();
            p6_a.secret_file = good_path;
            p6_a.rendezvous_id_hex = "11223344556677889900aabbccddeeff";
            p6_a.enable_ipv6 = true;
            p6_a.punch_timeout_ms = 3000;

            LinkP2pConfig p6_b = p6_a;
            P2pPunchCoordinator c6_a(p6_a, P2pPunchRole::Dial);
            P2pPunchCoordinator c6_b(p6_b, P2pPunchRole::Listen);

            std::shared_ptr<InboundStream> acc6;
            std::thread thr6([&]() {
                std::string lerr;
                acc6 = c6_b.accept_stream(lerr);
            });
            DialedLinkStream dial6 = c6_a.dial_stream(derr);
            thr6.join();
            assert(dial6.stream != nullptr && acc6 != nullptr);
            assert(c6_a.stats().ipv6_succeeded == 1);
            assert(c6_b.stats().ipv6_succeeded == 1);
            assert(c6_a.last_peer_endpoint().has_value() &&
                   c6_a.last_peer_endpoint()->address == "::1");
            auto* raw6 = dynamic_cast<RawTcpStream*>(dial6.stream.get());
            assert(raw6 != nullptr);
            sockaddr_storage ss6{};
            socklen_t slen6 = sizeof(ss6);
            assert(::getsockname(raw6->raw_fd(), reinterpret_cast<sockaddr*>(&ss6), &slen6) == 0);
            assert(ss6.ss_family == AF_INET6);
            dial6.stream.reset();
            acc6.reset();

            // Now disable IPv6 (`enable_ipv6 = false`) and verify IPv4 (`AF_INET`) is used:
            LinkP2pConfig p4_a = p6_a;
            p4_a.enable_ipv6 = false;
            p4_a.rendezvous_id_hex = "ffeeddccbbaa00998877665544332211";
            LinkP2pConfig p4_b = p4_a;
            P2pPunchCoordinator c4_a(p4_a, P2pPunchRole::Dial);
            P2pPunchCoordinator c4_b(p4_b, P2pPunchRole::Listen);

            std::shared_ptr<InboundStream> acc4;
            std::thread thr4([&]() {
                std::string lerr;
                acc4 = c4_b.accept_stream(lerr);
            });
            DialedLinkStream dial4 = c4_a.dial_stream(derr);
            thr4.join();
            assert(dial4.stream != nullptr && acc4 != nullptr);
            assert(c4_a.stats().ipv6_succeeded == 0);
            auto* raw4 = dynamic_cast<RawTcpStream*>(dial4.stream.get());
            assert(raw4 != nullptr);
            sockaddr_storage ss4{};
            socklen_t slen4 = sizeof(ss4);
            assert(::getsockname(raw4->raw_fd(), reinterpret_cast<sockaddr*>(&ss4), &slen4) == 0);
            assert(ss4.ss_family == AF_INET);
            dial4.stream.reset();
            acc4.reset();
            v4_broker.stop();
        }

        // (h) Dual-stack P2pAssistServer (`listen: "::"`, `dualStack: true`) + DDNS
        //     `mappedEndpoints` with dynamic DDNS IP rotation & stale-TTL cache invalidation!
        if (host_has_ipv6) {
            P2pAssistConfig ds_assist;
            ds_assist.enabled = true;
            ds_assist.listen = "::";
            ds_assist.port = 0;
            ds_assist.secret_file = good_path;
            ds_assist.dual_stack = true;
            P2pAssistServer ds_broker(ds_assist);
            assert(ds_broker.start(err));
            const uint16_t ds_port = ds_broker.bound_port();
            assert(ds_port > 0);

            // Mock authoritative DDNS wire responder with a long 300s TTL that rotates from an
            // unreachable test address (`198.18.0.55`, filtered by FakeDNS pool guard) to `::1`!
            std::atomic<bool> ddns_rotated{false};
            std::atomic<int> aaaa_queries{0};

            DnsConfig dyn_dns_cfg;
            dyn_dns_cfg.hosts["assist-ds.ddns.test"] = {"::1", "127.0.0.1"};
            DnsUpstream mock_up;
            mock_up.address = "127.0.0.1";
            mock_up.port = 53535;
            dyn_dns_cfg.servers.push_back(mock_up);

            auto dyn_dns = std::make_shared<DnsResolver>(dyn_dns_cfg);
            dyn_dns->set_exchange_fn(
                [&](const DnsUpstream&, Transport, const uint8_t* q,
                    size_t qlen) -> std::optional<std::vector<uint8_t>> {
                    if (qlen < 12) return std::nullopt;
                    // Copy header + question section (`QDCOUNT=1`, strip EDNS ARCOUNT).
                    size_t pos = 12;
                    while (pos < qlen && q[pos] != 0) {
                        pos += 1 + q[pos];
                    }
                    if (pos + 5 > qlen) return std::nullopt;
                    const uint16_t qtype =
                        static_cast<uint16_t>((static_cast<uint16_t>(q[pos + 1]) << 8) | q[pos + 2]);
                    const size_t qend = pos + 5;

                    std::vector<uint8_t> pkt(q, q + qend);
                    pkt[2] = 0x81;
                    pkt[3] = 0x80;  // QR=1, RD=1, RA=1, NOERROR
                    pkt[10] = 0;
                    pkt[11] = 0;  // ARCOUNT = 0

                    const bool rotated = ddns_rotated.load(std::memory_order_acquire);
                    if (qtype == dns_wire::kTypeAAAA) {
                        aaaa_queries.fetch_add(1, std::memory_order_relaxed);
                        if (rotated) {
                            pkt[7] = 1;  // ANCOUNT = 1
                            pkt.push_back(0xC0);
                            pkt.push_back(0x0C);  // name pointer to offset 12
                            pkt.push_back(0x00);
                            pkt.push_back(28);    // AAAA
                            pkt.push_back(0x00);
                            pkt.push_back(1);     // IN
                            // TTL = 300 seconds
                            pkt.push_back(0x00);
                            pkt.push_back(0x00);
                            pkt.push_back(0x01);
                            pkt.push_back(0x2C);
                            pkt.push_back(0x00);
                            pkt.push_back(16);
                            in6_addr lo6 = in6addr_loopback;
                            pkt.insert(pkt.end(), lo6.s6_addr, lo6.s6_addr + 16);
                        }
                    } else if (qtype == dns_wire::kTypeA && !rotated) {
                        // Return 198.18.0.55 (filtered out) with 300s TTL before rotation.
                        pkt[7] = 1;
                        pkt.push_back(0xC0);
                        pkt.push_back(0x0C);
                        pkt.push_back(0x00);
                        pkt.push_back(1);
                        pkt.push_back(0x00);
                        pkt.push_back(1);
                        pkt.push_back(0x00);
                        pkt.push_back(0x00);
                        pkt.push_back(0x01);
                        pkt.push_back(0x2C);
                        pkt.push_back(0x00);
                        pkt.push_back(4);
                        pkt.push_back(198);
                        pkt.push_back(18);
                        pkt.push_back(0);
                        pkt.push_back(55);
                    }
                    return pkt;
                });

            // Dual-stack probe against single `::` broker returns BOTH observed IPv6 and IPv4!
            LinkP2pConfig ds_probe_cfg;
            ds_probe_cfg.enabled = true;
            ds_probe_cfg.assist_address = "assist-ds.ddns.test";
            ds_probe_cfg.assist_port = ds_port;
            ds_probe_cfg.secret_file = good_path;
            ds_probe_cfg.rendezvous_id_hex = "abcdef0123456789abcdef0123456789";
            P2pPunchCoordinator ds_prober(ds_probe_cfg, P2pPunchRole::Dial, dyn_dns);
            auto all_obs = ds_prober.probe_external_endpoints(err);
            assert(all_obs.size() == 2);
            assert(all_obs[0].address == "::1" && all_obs[1].address == "127.0.0.1");

            // Seed stale 300s DNS cache entry before rotation, verify `invalidate()` forces a
            // fresh wire lookup immediately after DDNS rotation, and punch via `mappedEndpoints`!
            (void)dyn_dns->resolve("peer-b.dynv6.test");
            assert(aaaa_queries.load() == 1);
            // Second resolve hits 300s cache (no new wire query):
            (void)dyn_dns->resolve("peer-b.dynv6.test");
            assert(aaaa_queries.load() == 1);

            ddns_rotated.store(true, std::memory_order_release);
            dyn_dns->invalidate("peer-b.dynv6.test");

            // Reserve an available local TCP port for Peer B's mapped DDNS port-forward test.
            uint16_t b_mapped_port = 0;
            {
                LoopbackServer port_probe(AF_INET6);
                b_mapped_port = port_probe.port;
            }
            assert(b_mapped_port > 0);

            LinkP2pConfig ddns_a = ds_probe_cfg;
            ddns_a.punch_timeout_ms = 3000;
            LinkP2pConfig ddns_b = ddns_a;
            ddns_b.bind_port = b_mapped_port;
            ddns_b.mapped_endpoints = {
                "peer-b.dynv6.test:" + std::to_string(b_mapped_port),
            };

            P2pPunchCoordinator coord_ddns_a(ddns_a, P2pPunchRole::Dial, dyn_dns);
            P2pPunchCoordinator coord_ddns_b(ddns_b, P2pPunchRole::Listen, dyn_dns);

            std::shared_ptr<InboundStream> ddns_acc;
            std::thread ddns_thr([&]() {
                std::string lerr;
                ddns_acc = coord_ddns_b.accept_stream(lerr);
            });
            DialedLinkStream ddns_dial = coord_ddns_a.dial_stream(derr);
            ddns_thr.join();

            assert(aaaa_queries.load() >= 2);
            assert(ddns_dial.stream != nullptr && ddns_acc != nullptr);
            assert(coord_ddns_a.stats().ipv6_succeeded == 1);
            ddns_dial.stream.reset();
            ddns_acc.reset();
            ds_broker.stop();
        }

        // (i) Failure cooldown circuit-breaker (`max_consecutive_failures` + `cooldown_ms`):
        {
            LinkP2pConfig cd_cfg = pcfg_a;
            cd_cfg.punch_timeout_ms = 500;
            cd_cfg.max_consecutive_failures = 2;
            cd_cfg.cooldown_ms = 800;
            cd_cfg.direct_fallback = true;

            P2pPunchCoordinator coord_cd(
                cd_cfg, P2pPunchRole::Dial, nullptr, false,
                [&](std::string&) -> DialedLinkStream {
                    return DialedLinkStream{std::make_shared<MemoryStream>(-1), "cd-fb",
                                            CarrierSharing::Dedicated};
                });

            // Attempts 1 & 2 attempt P2P (broker offline -> fail -> enter 800ms cooldown):
            assert(coord_cd.dial_stream(derr).stream != nullptr);
            assert(coord_cd.dial_stream(derr).stream != nullptr);
            assert(coord_cd.stats().attempts == 2);
            assert(coord_cd.stats().cooldown_skips == 0);

            // Attempt 3 while in cooldown skips P2P punch immediately (`attempts` stays 2!):
            DialedLinkStream cd3 = coord_cd.dial_stream(derr);
            assert(cd3.stream != nullptr && cd3.endpoint_name == "cd-fb");
            assert(coord_cd.stats().attempts == 2);
            assert(coord_cd.stats().cooldown_skips == 1);
            assert(coord_cd.stats().fallback_dials == 3);
        }

        // (j) IPv6-only `P2pAssistServer` (`listen: "::1"`) + `P2pPunchCoordinator` with IPv6
        //     `bind_address = "::1"` (no silent fallback to `0.0.0.0`), 256-slot unauthenticated
        //     idle DoS eviction, replay rejection, and concurrent `init()` / destructor safety!
        if (host_has_ipv6) {
            P2pAssistConfig v6_assist;
            v6_assist.enabled = true;
            v6_assist.listen = "::1";
            v6_assist.port = 0;
            v6_assist.secret_file = good_path;
            v6_assist.dual_stack = false;
            P2pAssistServer v6_broker(v6_assist);
            assert(v6_broker.start(err));
            const uint16_t v6_bport = v6_broker.bound_port();
            assert(v6_bport > 0);

            // Verify IPv4 127.0.0.1 is NOT bound on `listen: "::1"`:
            {
                int probe4 = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(probe4 >= 0);
                sockaddr_in sin4{};
                sin4.sin_family = AF_INET;
                sin4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin4.sin_port = htons(v6_bport);
                assert(::connect(probe4, reinterpret_cast<sockaddr*>(&sin4), sizeof(sin4)) != 0);
                ::close(probe4);
            }

            LinkP2pConfig v6_cfg_a;
            v6_cfg_a.enabled = true;
            v6_cfg_a.assist_address = "::1";
            v6_cfg_a.assist_port = v6_bport;
            v6_cfg_a.secret_file = good_path;
            v6_cfg_a.rendezvous_id_hex = "99887766554433221100ffeeddccbbaa";
            v6_cfg_a.bind_address = "::1";
            v6_cfg_a.punch_timeout_ms = 3000;

            P2pPunchCoordinator v6_coord_a(v6_cfg_a, P2pPunchRole::Dial);
            // Invalid `bind_address` or IPv6 `bind_address` with `enable_ipv6 = false`
            // must fail `init()` cleanly rather than silently falling back to `0.0.0.0`:
            {
                LinkP2pConfig bad_bind = v6_cfg_a;
                bad_bind.bind_address = "invalid-bind-host";
                P2pPunchCoordinator c_bad1(bad_bind, P2pPunchRole::Dial);
                std::string berr;
                assert(!c_bad1.init(berr) && !berr.empty());

                LinkP2pConfig v6_disabled = v6_cfg_a;
                v6_disabled.enable_ipv6 = false;
                P2pPunchCoordinator c_bad2(v6_disabled, P2pPunchRole::Dial);
                assert(!c_bad2.init(berr) && !berr.empty());

                LinkP2pConfig v4_mapped_bind = v6_cfg_a;
                v4_mapped_bind.bind_address = "::ffff:127.0.0.1";
                P2pPunchCoordinator c_bad3(v4_mapped_bind, P2pPunchRole::Dial);
                assert(!c_bad3.init(berr) && !berr.empty());

                LinkP2pConfig v4_mapped_bind6 = v6_cfg_a;
                v4_mapped_bind6.bind_address = "127.0.0.1";
                v4_mapped_bind6.bind_address_v6 = "::ffff:127.0.0.1";
                P2pPunchCoordinator c_bad4(v4_mapped_bind6, P2pPunchRole::Dial);
                assert(!c_bad4.init(berr) && !berr.empty());
            }
            // Concurrent lazy `init()` across threads must be race-free:
            {
                std::vector<std::thread> init_thrs;
                for (int i = 0; i < 4; ++i) {
                    init_thrs.emplace_back([&]() {
                        std::string ierr;
                        assert(v6_coord_a.init(ierr));
                    });
                }
                for (auto& t : init_thrs) t.join();
            }

            // Open 260 idle unauthenticated TCP connections (> 256 cap) and verify legitimate
            // `probe_external_endpoint` still succeeds immediately via FIFO idle eviction!
            {
                std::vector<int> idle_fds;
                idle_fds.reserve(260);
                sockaddr_in6 bsin6{};
                bsin6.sin6_family = AF_INET6;
                bsin6.sin6_addr = in6addr_loopback;
                bsin6.sin6_port = htons(v6_bport);
                for (int i = 0; i < 260; ++i) {
                    int s = ::socket(AF_INET6, SOCK_STREAM, 0);
                    if (s >= 0) {
                        (void)::fcntl(s, F_SETFL, O_NONBLOCK);
                        (void)::connect(s, reinterpret_cast<sockaddr*>(&bsin6), sizeof(bsin6));
                        idle_fds.push_back(s);
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
                auto obs6 = v6_coord_a.probe_external_endpoint(err);
                for (int s : idle_fds) ::close(s);
                assert(obs6.has_value() && obs6->address == "::1" && obs6->port > 0);
            }

            // Full hole-punch stream pairing with `bind_address = "::1"`:
            P2pPunchCoordinator v6_coord_b(v6_cfg_a, P2pPunchRole::Listen);
            std::shared_ptr<InboundStream> v6_acc;
            std::thread v6_lthr([&]() {
                std::string lerr;
                v6_acc = v6_coord_b.accept_stream(lerr);
            });
            DialedLinkStream v6_dial = v6_coord_a.dial_stream(derr);
            v6_lthr.join();
            assert(v6_dial.stream != nullptr && v6_acc != nullptr);
            auto* v6_raw = dynamic_cast<RawTcpStream*>(v6_dial.stream.get());
            assert(v6_raw != nullptr);
            sockaddr_storage v6_lss{};
            socklen_t v6_llen = sizeof(v6_lss);
            assert(::getsockname(v6_raw->raw_fd(), reinterpret_cast<sockaddr*>(&v6_lss),
                                 &v6_llen) == 0);
            assert(v6_lss.ss_family == AF_INET6);
            v6_dial.stream.reset();
            v6_acc.reset();

            // Replay filter verification: capture one valid 752-byte KP2R ProbeOnly frame,
            // forward it once (accepted), then replay the exact 752 bytes (rejected!).
            {
                LoopbackServer capture_proxy(AF_INET6);
                assert(capture_proxy.listen_fd >= 0);
                std::vector<uint8_t> captured_kp2r;
                std::thread proxy_thr([&]() {
                    int cfd = ::accept(capture_proxy.listen_fd, nullptr, nullptr);
                    if (cfd < 0) return;
                    captured_kp2r.resize(752);
                    size_t got = 0;
                    while (got < 752) {
                        ssize_t n = ::recv(cfd, captured_kp2r.data() + got, 752 - got, 0);
                        if (n <= 0) break;
                        got += static_cast<size_t>(n);
                    }
                    int ufd = ::socket(AF_INET6, SOCK_STREAM, 0);
                    sockaddr_in6 usin6{};
                    usin6.sin6_family = AF_INET6;
                    usin6.sin6_addr = in6addr_loopback;
                    usin6.sin6_port = htons(v6_bport);
                    if (got == 752 && ufd >= 0 &&
                        ::connect(ufd, reinterpret_cast<sockaddr*>(&usin6), sizeof(usin6)) == 0) {
                        (void)::send(ufd, captured_kp2r.data(), 752, 0);
                        uint8_t resp_buf[800];
                        size_t rgot = 0;
                        while (rgot < sizeof(resp_buf)) {
                            ssize_t rn = ::recv(ufd, resp_buf + rgot, sizeof(resp_buf) - rgot, 0);
                            if (rn <= 0) break;
                            rgot += static_cast<size_t>(rn);
                        }
                        if (rgot == sizeof(resp_buf)) {
                            (void)::send(cfd, resp_buf, rgot, 0);
                        }
                    }
                    if (ufd >= 0) ::close(ufd);
                    ::close(cfd);
                });

                LinkP2pConfig cap_cfg = v6_cfg_a;
                cap_cfg.assist_port = capture_proxy.port;
                P2pPunchCoordinator cap_coord(cap_cfg, P2pPunchRole::Dial);
                assert(cap_coord.probe_external_endpoint(err).has_value());
                proxy_thr.join();
                assert(captured_kp2r.size() == 752);

                const uint64_t before_replays = v6_broker.stats().replay_rejects;
                int rep_fd = ::socket(AF_INET6, SOCK_STREAM, 0);
                assert(rep_fd >= 0);
                sockaddr_in6 bsin6{};
                bsin6.sin6_family = AF_INET6;
                bsin6.sin6_addr = in6addr_loopback;
                bsin6.sin6_port = htons(v6_bport);
                assert(::connect(rep_fd, reinterpret_cast<sockaddr*>(&bsin6), sizeof(bsin6)) == 0);
                assert(::send(rep_fd, captured_kp2r.data(), 752, 0) == 752);
                uint8_t eof_probe = 0;
                assert(::recv(rep_fd, &eof_probe, 1, 0) == 0);
                ::close(rep_fd);
                assert(v6_broker.stats().replay_rejects == before_replays + 1);
            }

            // `~P2pPunchCoordinator()` waits safely for active `accept_stream()` callers
            // before closing FDs and cleansing `secret_`:
            {
                LinkP2pConfig wait_cfg = v6_cfg_a;
                wait_cfg.rendezvous_id_hex = "1234567890abcdef1234567890abcdef";
                auto live_coord =
                    std::make_unique<P2pPunchCoordinator>(wait_cfg, P2pPunchRole::Listen);
                std::atomic<bool> waiter_started{false};
                std::atomic<bool> waiter_exited{false};
                std::thread waiter([raw_ptr = live_coord.get(), &waiter_started, &waiter_exited]() {
                    waiter_started.store(true, std::memory_order_release);
                    std::string werr;
                    auto s = raw_ptr->accept_stream(werr);
                    assert(s == nullptr);
                    waiter_exited.store(true, std::memory_order_release);
                });
                while (!waiter_started.load(std::memory_order_acquire)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                live_coord.reset();
                assert(waiter_exited.load(std::memory_order_acquire));
                waiter.join();
            }

            // Immediate broker EOF on auth failure must trigger 200ms listener backoff without
            // spinning or inflating `timeouts`, while an unanswered Dial wait lease records a timeout.
            {
                LinkP2pConfig bad_listen_cfg = v6_cfg_a;
                bad_listen_cfg.secret_file = bad_path;
                bad_listen_cfg.rendezvous_id_hex = "abcdefabcdefabcdefabcdefabcdefab";
                P2pPunchCoordinator bad_listener(bad_listen_cfg, P2pPunchRole::Listen);
                std::thread bad_lthr([&]() {
                    std::string lerr;
                    assert(bad_listener.accept_stream(lerr) == nullptr);
                });
                std::this_thread::sleep_for(std::chrono::milliseconds(320));
                bad_listener.stop();
                bad_lthr.join();
                const auto bad_stats = bad_listener.stats();
                assert(bad_stats.attempts >= 1 && bad_stats.attempts <= 5);
                assert(bad_stats.timeouts == 0);
            }

            v6_broker.stop();

            {
                P2pAssistConfig short_lease = v6_assist;
                short_lease.wait_lease_ms = 500;
                P2pAssistServer short_broker(short_lease);
                assert(short_broker.start(err));

                LinkP2pConfig lone_dial_cfg = v6_cfg_a;
                lone_dial_cfg.assist_port = short_broker.bound_port();
                lone_dial_cfg.rendezvous_id_hex = "fedcbafedcbafedcbafedcbafedcbafe";
                lone_dial_cfg.punch_timeout_ms = 2500;
                lone_dial_cfg.direct_fallback = false;
                P2pPunchCoordinator lone_dial(lone_dial_cfg, P2pPunchRole::Dial);
                std::string lerr;
                assert(lone_dial.dial_stream(lerr).stream == nullptr);
                assert(lone_dial.stats().timeouts == 1);
                short_broker.stop();
            }
        }

        ::unlink(good_path.c_str());
        ::unlink(bad_path.c_str());
        ::unlink(perm_path.c_str());
    }

    std::printf("outbound link dial tests ok\n");
    return 0;
}
