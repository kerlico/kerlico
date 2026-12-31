#include "kerlico/outbound/outbound.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>

using namespace kerlico;

namespace {

class EchoStream : public InboundStream {
public:
    explicit EchoStream(bool alive) : alive_(alive) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || !more_; });
        if (pending_.empty() && !more_) return 0;
        size_t n = std::min(capacity, pending_.size());
        std::memcpy(buffer, pending_.data(), n);
        pending_.erase(0, n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!alive_) throw OpenError(OpenError::Kind::Transport);
        received_.insert(received_.end(), data, data + length);
        pending_.insert(pending_.end(), data, data + length);
        ready_.notify_all();
        return length;
    }

    std::string received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(mutex_);
        more_ = false;
        ready_.notify_all();
    }

    void finish() {
        close_write();
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::string pending_;
    std::string received_;
    bool more_{true};
    bool alive_;
};

class UserStream : public InboundStream {
public:
    size_t read(uint8_t* buffer, size_t capacity) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (at_end_) return 0;
        std::string payload = "ping";
        size_t n = std::min(capacity, payload.size());
        std::memcpy(buffer, payload.data(), n);
        at_end_ = true;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        received_.insert(received_.end(), data, data + length);
        return length;
    }

    std::string received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    bool connected{false};

    void report_connect(bool ok) override { connected = ok; }

private:
    std::mutex mutex_;
    std::string received_;
    bool at_end_{false};
};

int g_dial_attempts = 0;

}  // namespace

int main() {
    // Policy [bad, good]: the first dial throws, failover reaches the second.
    {
        g_dial_attempts = 0;
        Outbound outbound;
        outbound.add_landing_endpoint({"bad", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            throw OpenError(OpenError::Kind::Transport);
        }});
        outbound.add_landing_endpoint({"good", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"bad", "good"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule landing_rule;
        landing_rule.lines = {"keyword:example"};
        landing_rule.choice = OutboundChoice::Landing;
        std::vector<Rule> rules{landing_rule};

        Stats stats;
        assert(outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(g_dial_attempts == 2);
        assert(user->connected);
        assert(user->received() == "ping");
    }

    // All endpoints fail: the dial fails once per endpoint, then the flow ends.
    {
        g_dial_attempts = 0;
        Outbound outbound;
        outbound.add_landing_endpoint({"a", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            return nullptr;
        }});
        outbound.add_landing_endpoint({"b", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            throw OpenError(OpenError::Kind::Transport);
        }});
        outbound.add_landing_policy({"pool", {"a", "b"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule landing_rule;
        landing_rule.lines = {"keyword:example"};
        landing_rule.choice = OutboundChoice::Landing;
        std::vector<Rule> rules{landing_rule};

        Stats stats;
        assert(!outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(g_dial_attempts == 2);
        assert(!user->connected);
    }

    // A named endpoint rule picks that endpoint exactly, not the whole policy.
    {
        Outbound outbound;
        int dialed_a = 0, dialed_b = 0;
        outbound.add_landing_endpoint({"a", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++dialed_a;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"b", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++dialed_b;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"a", "b"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule rule;
        rule.lines = {"keyword:example"};
        rule.choice = OutboundChoice::Landing;
        rule.landing_name = "b";
        std::vector<Rule> rules{rule};

        Stats stats;
        assert(outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(dialed_a == 0 && dialed_b == 1);
    }

    // The node default landing uses the node's own policy before the global one.
    {
        Outbound outbound;
        int global_dials = 0, node_dials = 0;
        outbound.add_landing_endpoint({"g", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++global_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"n", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++node_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"global-pool", {"g"}});
        outbound.add_landing_policy({"node-pool", {"n"}});
        outbound.set_default_landing_policy("global-pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        std::vector<Rule> no_rules;

        Stats stats;
        assert(outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Landing, stats,
                                 std::string("node-pool")));
        assert(global_dials == 0 && node_dials == 1);
    }

    // Sniffing deadlock prevention: needs_connect_reply_before_sniff() reports
    // connect(true) once BEFORE read_sniff(), and server-first timeout (-1)
    // falls through cleanly to dialing without deadlock.
    {
        class SniffMockStream : public InboundStream {
        public:
            explicit SniffMockStream(int64_t sniff_result, std::string payload = "")
                : sniff_result_(sniff_result), payload_(std::move(payload)) {}

            bool needs_connect_reply_before_sniff() const override { return true; }

            void report_connect(bool ok) override {
                ++connect_reports;
                last_ok = ok;
            }

            int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
                assert(connect_reports == 1 && last_ok);  // MUST be reported before sniffing!
                assert(timeout_ms > 0);
                if (sniff_result_ > 0) {
                    size_t n = std::min(capacity, payload_.size());
                    std::memcpy(buffer, payload_.data(), n);
                    payload_consumed_ = true;
                    return static_cast<int64_t>(n);
                }
                return sniff_result_;
            }

            size_t read(uint8_t* buffer, size_t capacity) override {
                if (payload_consumed_ || payload_.empty()) return 0;
                payload_consumed_ = true;
                size_t n = std::min(capacity, payload_.size());
                std::memcpy(buffer, payload_.data(), n);
                return n;
            }

            size_t write(const uint8_t* data, size_t length) override {
                received.append(reinterpret_cast<const char*>(data), length);
                return length;
            }

            int connect_reports{0};
            bool last_ok{false};
            std::string received;

        private:
            int64_t sniff_result_;
            std::string payload_;
            bool payload_consumed_{false};
        };

        Outbound outbound;
        std::string hit_ep;
        outbound.add_landing_endpoint({"ep-http", [&](const Destination&) {
            hit_ep = "ep-http";
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"ep-default", [&](const Destination&) {
            hit_ep = "ep-default";
            return std::make_shared<EchoStream>(true);
        }});
        NodeRoute nr;
        nr.sniff = true;
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep-default";
        nr.rules = {Rule{{"full:sniffed.example.test"}, OutboundChoice::Landing, "ep-http"}};
        outbound.set_node_route("sniff-node", nr);

        Stats stats;
        // 1) Client-first HTTP over IP literal: connects reported once before sniff, routes by Host.
        {
            const std::string req = "GET / HTTP/1.1\r\nHost: sniffed.example.test\r\n\r\n";
            auto st = std::make_shared<SniffMockStream>(static_cast<int64_t>(req.size()), req);
            Handoff flow{"sniff-node", "alice", Destination{"203.0.113.5", 80, Transport::Tcp}, st};
            assert(outbound.dispatch_node(std::move(flow), stats));
            assert(hit_ep == "ep-http");
            assert(st->connect_reports == 1 && st->last_ok);
            assert(st->received == req);
        }

        // 2) Server-first protocol (read_sniff returns -1 timeout): no deadlock, falls back to default.
        {
            hit_ep.clear();
            auto st = std::make_shared<SniffMockStream>(-1, "ssh-client-after-banner");
            Handoff flow{"sniff-node", "alice", Destination{"203.0.113.5", 22, Transport::Tcp}, st};
            assert(outbound.dispatch_node(std::move(flow), stats));
            assert(hit_ep == "ep-default");
            assert(st->connect_reports == 1 && st->last_ok);
            assert(st->received == "ssh-client-after-banner");
        }
    }

    // FakeDNS unmapped FakeIP rejection: stale 198.18.x.y / fc00::x must be rejected, not dialed.
    {
        std::string err;
        auto dns_cfg = DnsConfig::parse(R"({ "fakedns": true })", err);
        assert(dns_cfg.has_value());
        auto resolver = std::make_shared<DnsResolver>(*dns_cfg);

        int land_dials = 0;
        Outbound outbound;
        outbound.set_dns(resolver);
        outbound.add_landing_endpoint({"ep", [&](const Destination&) {
            ++land_dials;
            return std::make_shared<EchoStream>(true);
        }});
        NodeRoute nr;
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep";
        outbound.set_node_route("fake-node", nr);

        Stats stats;
        // Unmapped IPv4 FakeIP -> rejected before landing dial.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"fake-node", "alice", Destination{"198.18.12.34", 443, Transport::Tcp},
                         user};
            assert(!outbound.dispatch_node(std::move(flow), stats));
            assert(land_dials == 0 && !user->connected);
        }
        // Unmapped IPv6 FakeIP -> rejected before landing dial.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"fake-node", "alice", Destination{"fc00::99", 443, Transport::Tcp}, user};
            assert(!outbound.dispatch_node(std::move(flow), stats));
            assert(land_dials == 0 && !user->connected);
        }
        // Mapped FakeIP -> restored to real domain and dialed through landing.
        {
            std::string mapped_ip = resolver->fake_pool().allocate_v4("real.fake.test");
            auto user = std::make_shared<UserStream>();
            Handoff flow{"fake-node", "alice", Destination{mapped_ip, 443, Transport::Tcp}, user};
            assert(outbound.dispatch_node(std::move(flow), stats));
            assert(land_dials == 1 && user->connected);
        }
    }

    // Post-rule private-IP SSRF guard when enabled: private/loopback/link-local targets routed
    // to Landing are rejected (neither leaked to Landing NOR pivoted to an open local listener!).
    {
        int local_srv = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(local_srv >= 0);
        int yes = 1;
        ::setsockopt(local_srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        assert(::bind(local_srv, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        assert(::listen(local_srv, 8) == 0);
        socklen_t slen = sizeof(sin);
        assert(::getsockname(local_srv, reinterpret_cast<sockaddr*>(&sin), &slen) == 0);
        const uint16_t open_local_port = ntohs(sin.sin_port);
        assert(open_local_port > 0);

        std::string dns_err;
        auto dns_cfg = DnsConfig::parse(
            R"({ "hosts": { "rebind-loopback.test": "127.0.0.1" } })", dns_err);
        assert(dns_cfg.has_value());

        int land_dials = 0;
        Outbound outbound;
        outbound.set_dns(std::make_shared<DnsResolver>(*dns_cfg));
        outbound.set_bypass_private_ip(true);
        outbound.add_landing_endpoint({"ep", [&](const Destination&) {
            ++land_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"ep"}});
        outbound.set_default_landing_policy("pool");

        const char* blocked_hosts[] = {
            "127.0.0.1",
            "localhost",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.10.20",
            "0.0.0.0",
            "fc00::1",
            "fe80::1",
        };
        Stats stats;
        for (const char* h : blocked_hosts) {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"node", "alice", Destination{h, open_local_port, Transport::Tcp}, user};
            assert(!outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                      std::nullopt));
            assert(!user->connected);
            assert(land_dials == 0);
        }

        // DNS-resolved private target when an IP/geoip rule checks DNS and picks Landing:
        {
            NodeRoute nr;
            nr.default_choice = OutboundChoice::Landing;
            nr.landing_policy = "pool";
            nr.rules = {Rule{{"geoip:!cn"}, OutboundChoice::Landing, "pool"}};
            outbound.set_node_route("guarded-node", nr);

            auto user = std::make_shared<UserStream>();
            Handoff flow{"guarded-node", "alice",
                         Destination{"rebind-loopback.test", open_local_port, Transport::Tcp},
                         user};
            assert(!outbound.dispatch_node(std::move(flow), stats));
            assert(!user->connected);
            assert(land_dials == 0);
        }

        // Verify zero connections ever touched the open local listener!
        pollfd pfd{local_srv, POLLIN, 0};
        assert(::poll(&pfd, 1, 20) == 0);
        ::close(local_srv);
    }

    // UDP sticky session table: pins working landing endpoint until idle TTL resets.
    {
        int bad_dials = 0, good_dials = 0;
        Outbound outbound;
        outbound.set_udp_session_ttl(std::chrono::milliseconds(60));
        outbound.add_landing_endpoint({"bad", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++bad_dials;
            return nullptr;
        }});
        outbound.add_landing_endpoint({"good", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++good_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"udp-pool", {"bad", "good"}});
        outbound.set_default_landing_policy("udp-pool");

        Stats stats;
        // 1st UDP flow: tries bad (fail), then good (succeed), pins good.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"u-node", "alice", Destination{"dns.example.test", 53, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(bad_dials == 1 && good_dials == 1);
        }
        // 2nd UDP flow within TTL: skips bad, sticks directly to good!
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"u-node", "alice", Destination{"dns.example.test", 53, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(bad_dials == 1 && good_dials == 2);
        }
        // After TTL expires: `prune_expired()` actively reaps the stale UDP session entry!
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        assert(outbound.prune_expired() >= 1);
        assert(outbound.prune_expired() == 0);
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"u-node", "alice", Destination{"dns.example.test", 53, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(bad_dials == 2 && good_dials == 3);
        }
    }

    // UDP sticky session dead-landing eviction (both on relay failure and dial failure)
    // and no 600s zombie re-insertion when an idle UDP stream closes after TTL expiry.
    {
        bool ep1_dial_ok = true;
        bool ep1_relay_alive = true;
        int ep1_dials = 0;
        int ep2_dials = 0;

        Outbound outbound;
        outbound.set_udp_session_ttl(std::chrono::seconds(10));
        outbound.add_landing_endpoint(
            {"ep-1", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                 ++ep1_dials;
                 if (!ep1_dial_ok) return nullptr;
                 return std::make_shared<EchoStream>(ep1_relay_alive);
             }});
        outbound.add_landing_endpoint(
            {"ep-2", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                 ++ep2_dials;
                 return std::make_shared<EchoStream>(true);
             }});
        outbound.add_landing_policy({"udp-ha", {"ep-1", "ep-2"}});
        outbound.set_default_landing_policy("udp-ha");

        Stats stats;
        // 1) Pin ep-1.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"ha-node", "alice", Destination{"game.example.test", 9000, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(ep1_dials == 1 && ep2_dials == 0);
        }
        // 2) ep-1 fails mid-relay (`EchoStream(false)` throws OpenError on `write()`):
        //    pinned `udp_sessions_` entry must be evicted immediately!
        ep1_relay_alive = false;
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"ha-node", "alice", Destination{"game.example.test", 9000, Transport::Udp},
                         user};
            (void)outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                    std::nullopt);
            assert(ep1_dials == 2 && ep2_dials == 0);
        }
        // 3) ep-1 now also fails `dial()`: next UDP flow is NOT blackholed and fails over to ep-2!
        ep1_dial_ok = false;
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"ha-node", "alice", Destination{"game.example.test", 9000, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(ep1_dials == 3 && ep2_dials == 1);
        }
        // 4) Subsequent UDP flow within TTL stays pinned to healthy ep-2 without retrying dead ep-1.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"ha-node", "alice", Destination{"game.example.test", 9000, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(ep1_dials == 3 && ep2_dials == 2);
        }

        // 5) Idle-expired UDP flow must NOT re-insert itself on close for another TTL window.
        class SlowCloseUdpStream : public InboundStream {
        public:
            size_t read(uint8_t* buffer, size_t capacity) override {
                if (!sent_) {
                    sent_ = true;
                    const char msg[] = "hi";
                    size_t n = std::min<size_t>(capacity, 2);
                    std::memcpy(buffer, msg, n);
                    return n;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                return 0;
            }
            size_t write(const uint8_t*, size_t length) override { return length; }

        private:
            bool sent_{false};
        };

        outbound.set_udp_session_ttl(std::chrono::milliseconds(40));
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        (void)outbound.prune_expired();  // clear alice's earlier session before testing bob

        auto slow_user = std::make_shared<SlowCloseUdpStream>();
        Handoff slow_flow{"ha-node", "bob", Destination{"idle.example.test", 9001, Transport::Udp},
                          slow_user};
        assert(outbound.dispatch(std::move(slow_flow), {}, OutboundChoice::Landing, stats,
                                 std::nullopt));
        // Session was idle for 80ms (> 40ms TTL) before closing, so finalize_udp_session
        // must have evicted it rather than refreshing `last_used = close_now`!
        assert(outbound.prune_expired() == 0);
    }

    // `PrebufferedStream::abort()` wakes a blocked reader on `sniff: true` connections.
    {
        class AbortingLandingStream : public InboundStream {
        public:
            size_t read(uint8_t*, size_t) override {
                std::unique_lock<std::mutex> lock(mu_);
                cv_.wait(lock, [&] { return got_request_; });
                throw OpenError(OpenError::Kind::Transport);
            }
            size_t write(const uint8_t*, size_t length) override {
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    got_request_ = true;
                }
                cv_.notify_all();
                return length;
            }

        private:
            std::mutex mu_;
            std::condition_variable cv_;
            bool got_request_{false};
        };

        int lis = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(lis >= 0);
        int yes = 1;
        ::setsockopt(lis, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        assert(::bind(lis, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        assert(::listen(lis, 2) == 0);
        socklen_t slen = sizeof(sin);
        assert(::getsockname(lis, reinterpret_cast<sockaddr*>(&sin), &slen) == 0);

        int cli = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(cli >= 0);
        assert(::connect(cli, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        int srv = ::accept(lis, nullptr, nullptr);
        assert(srv >= 0);
        ::close(lis);

        const std::string http_req =
            "GET / HTTP/1.1\r\nHost: abort-sniff.example.test\r\n\r\n";
        assert(::send(cli, http_req.data(), http_req.size(), 0) ==
               static_cast<ssize_t>(http_req.size()));

        Outbound outbound;
        outbound.add_landing_endpoint({"ep-abort", [](const Destination&) {
            return std::make_shared<AbortingLandingStream>();
        }});
        NodeRoute nr;
        nr.sniff = true;
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep-abort";
        nr.rules = {Rule{{"full:abort-sniff.example.test"}, OutboundChoice::Landing, "ep-abort"}};
        outbound.set_node_route("abort-sniff-node", nr);

        std::atomic<bool> finished{false};
        std::thread worker([&]() {
            Stats stats;
            auto inbound = std::make_shared<RawTcpStream>(srv);
            Handoff flow{"abort-sniff-node", "alice",
                         Destination{"203.0.113.10", 80, Transport::Tcp}, inbound};
            (void)outbound.dispatch_node(std::move(flow), stats);
            finished.store(true, std::memory_order_release);
        });

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!finished.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        assert(finished.load(std::memory_order_acquire));
        worker.join();
        ::close(cli);
    }

    // `DnsResolver` outliving `Outbound` must not UAF on `invalidate()` + `resolve()`.
    {
        std::string err;
        auto dns_cfg = DnsConfig::parse(R"({
          "servers": [
            { "address": "8.8.8.8", "port": 53, "outbound": "landing:ephemeral-ep" }
          ]
        })", err);
        assert(dns_cfg.has_value());
        auto shared_resolver = std::make_shared<DnsResolver>(*dns_cfg);

        {
            Outbound ephemeral;
            ephemeral.add_landing_endpoint(
                {"ephemeral-ep", [](const Destination&) -> std::shared_ptr<InboundStream> {
                     return nullptr;
                 }});
            ephemeral.set_dns(shared_resolver);
            NodeRoute nr;
            nr.dns = shared_resolver;
            ephemeral.set_node_route("ephemeral-node", nr);
        }

        // `ephemeral` is now destroyed; invalidating and resolving through `shared_resolver`
        // invokes the attached exchange hook, which must be a safe no-op rather than UAF.
        shared_resolver->invalidate("post-destroy.example.test");
        ResolvedAddresses after = shared_resolver->resolve("post-destroy.example.test");
        assert(after.empty());
    }

    std::printf("landing failover tests ok\n");
    return 0;
}
