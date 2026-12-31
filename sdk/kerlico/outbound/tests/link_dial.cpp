#include "kerlico/outbound/outbound.hpp"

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

    // 5. dial_landing_stream skips private_ip_native_override while preserving node bypass!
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

        // Regular node flow to 127.0.0.1:1 MUST still bypass the landing to Native!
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

    std::printf("outbound link dial tests ok\n");
    return 0;
}
