#include "kerlico/dns/dns.hpp"
#include "kerlico/dns/wire.hpp"
#include "kerlico/module/module.cpp"

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <latch>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

// Minimal mock DNS server supporting UDP (optional TC=1 truncation) and TCP.
struct MockUpstream {
    int udp_fd{-1};
    int tcp_fd{-1};
    uint16_t port{0};
    std::atomic<bool> stop{false};
    std::atomic<int> udp_queries{0};
    std::atomic<int> tcp_queries{0};
    bool force_udp_tc{false};
    std::thread udp_th;
    std::thread tcp_th;

    static std::vector<uint8_t> build_mock_reply(const uint8_t* req, size_t len, bool truncate) {
        assert(len >= 12);
        // Find end of first question.
        size_t pos = 12;
        while (pos < len && req[pos] != 0) {
            pos += 1 + req[pos];
        }
        assert(pos + 5 <= len);
        uint16_t qtype = static_cast<uint16_t>((uint16_t(req[pos + 1]) << 8) | req[pos + 2]);
        size_t qend = pos + 5;

        std::vector<uint8_t> resp;
        resp.push_back(req[0]);
        resp.push_back(req[1]);
        uint16_t flags = truncate ? 0x8380 : 0x8180;
        if (truncate) flags = 0x8380 & ~0x000Fu;  // QR=1, RD=1, TC=1, RA=1, RCODE=0
        resp.push_back(static_cast<uint8_t>(flags >> 8));
        resp.push_back(static_cast<uint8_t>(flags & 0xFF));
        resp.push_back(0);
        resp.push_back(1);  // QDCOUNT = 1
        if (truncate) {
            resp.insert(resp.end(), {0, 0, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
            return resp;
        }

        if (qtype == dns_wire::kTypeA) {
            // Answer with CNAME -> real.mock.test + A 203.0.113.42
            resp.insert(resp.end(), {0, 2, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
            // RR1: CNAME real.mock.test
            const uint8_t cname_rdata[] = {4, 'r', 'e', 'a', 'l', 4, 'm', 'o',
                                           'c', 'k', 4, 't', 'e', 's', 't', 0};
            size_t cname_pos = resp.size() + 12;
            resp.insert(resp.end(), {0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0,
                                     static_cast<uint8_t>(sizeof(cname_rdata))});
            resp.insert(resp.end(), cname_rdata, cname_rdata + sizeof(cname_rdata));
            // RR2: A 203.0.113.42 referencing cname_rdata via compression pointer
            resp.push_back(static_cast<uint8_t>(0xC0 | (cname_pos >> 8)));
            resp.push_back(static_cast<uint8_t>(cname_pos));
            resp.insert(resp.end(), {0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 42});
        } else if (qtype == dns_wire::kTypeAAAA) {
            resp.insert(resp.end(), {0, 1, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
            resp.insert(resp.end(), {0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16});
            in6_addr a6{};
            ::inet_pton(AF_INET6, "2001:db8::42", &a6);
            resp.insert(resp.end(), a6.s6_addr, a6.s6_addr + 16);
        } else {
            resp.insert(resp.end(), {0, 0, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
        }
        return resp;
    }

    void start(bool truncate_udp = false) {
        force_udp_tc = truncate_udp;
        udp_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        tcp_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        ::setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        assert(::bind(udp_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        socklen_t alen = sizeof(addr);
        assert(::getsockname(udp_fd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
        port = ntohs(addr.sin_port);
        assert(::bind(tcp_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(::listen(tcp_fd, 8) == 0);

        udp_th = std::thread([this]() {
            uint8_t buf[2048];
            while (!stop.load()) {
                pollfd pfd{udp_fd, POLLIN, 0};
                if (::poll(&pfd, 1, 100) <= 0) continue;
                sockaddr_in peer{};
                socklen_t plen = sizeof(peer);
                ssize_t n = ::recvfrom(udp_fd, buf, sizeof(buf), 0,
                                       reinterpret_cast<sockaddr*>(&peer), &plen);
                if (n <= 0) continue;
                udp_queries.fetch_add(1);
                auto reply = build_mock_reply(buf, static_cast<size_t>(n), force_udp_tc);
                ::sendto(udp_fd, reply.data(), reply.size(), 0,
                         reinterpret_cast<const sockaddr*>(&peer), plen);
            }
        });

        tcp_th = std::thread([this]() {
            while (!stop.load()) {
                pollfd pfd{tcp_fd, POLLIN, 0};
                if (::poll(&pfd, 1, 100) <= 0) continue;
                int c = ::accept(tcp_fd, nullptr, nullptr);
                if (c < 0) continue;
                uint8_t hdr[2];
                if (::recv(c, hdr, 2, MSG_WAITALL) == 2) {
                    uint16_t qlen = static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | hdr[1]);
                    std::vector<uint8_t> q(qlen);
                    if (::recv(c, q.data(), qlen, MSG_WAITALL) == qlen) {
                        tcp_queries.fetch_add(1);
                        auto reply = build_mock_reply(q.data(), q.size(), false);
                        uint8_t rhdr[2] = {static_cast<uint8_t>(reply.size() >> 8),
                                           static_cast<uint8_t>(reply.size() & 0xFF)};
                        ::send(c, rhdr, 2, 0);
                        ::send(c, reply.data(), reply.size(), 0);
                    }
                }
                ::close(c);
            }
        });
    }

    ~MockUpstream() {
        stop.store(true);
        if (udp_th.joinable()) udp_th.join();
        if (tcp_th.joinable()) tcp_th.join();
        if (udp_fd >= 0) {
            ::shutdown(udp_fd, SHUT_RDWR);
            ::close(udp_fd);
        }
        if (tcp_fd >= 0) {
            ::shutdown(tcp_fd, SHUT_RDWR);
            ::close(tcp_fd);
        }
    }
};

void test_listener_cache_ttl() {
    DnsConfig config;
    config.servers.push_back({"127.0.0.1"});
    DnsResolver resolver(config);
    int exchanges = 0;
    resolver.set_exchange_fn([&](const DnsUpstream&, Transport, const uint8_t* packet,
                                 size_t length) {
        ++exchanges;
        auto reply = MockUpstream::build_mock_reply(packet, length, false);
        // The last A record has a four-byte address and a two-byte RDLENGTH.
        reply[reply.size() - 7] = 17;
        return reply;
    });
    const auto first = resolver.resolve_for_listener("ttl.mock.test", dns_wire::kTypeA);
    assert(first.ttl == 17 && first.addresses.size() == 1);
    const auto cached = resolver.resolve_for_listener("ttl.mock.test", dns_wire::kTypeA);
    assert(exchanges == 1 && cached.addresses == first.addresses);
    assert(cached.ttl <= first.ttl);
}

void test_udp_hook_failure() {
    DnsConfig config;
    config.servers.push_back({"127.0.0.1"});
    auto resolver = std::make_shared<DnsResolver>(config);
    std::atomic<int> calls{0};
    resolver->set_exchange_fn([&](const DnsUpstream&, Transport, const uint8_t* packet,
                                  size_t length) {
        if (calls.fetch_add(1) == 0) throw std::runtime_error("unavailable upstream");
        return MockUpstream::build_mock_reply(packet, length, false);
    });
    DnsListener listener(resolver);
    assert(listener.start("127.0.0.1", 0));
    const auto query = dns_wire::build_query(123, "retry.mock.test", dns_wire::kTypeA);
    assert(query);
    for (int expected : {2, 0}) {
        auto raw = dns_wire::native_exchange("127.0.0.1", listener.bound_udp_port(),
                                             Transport::Udp, query->data(), query->size());
        assert(raw);
        auto answer = dns_wire::parse_response(raw->data(), raw->size(), 123,
                                               "retry.mock.test", dns_wire::kTypeA);
        assert(answer && answer->rcode == expected);
    }
    listener.stop();
    assert(calls.load() == 2);
}

}  // namespace

int main() {
    test_listener_cache_ttl();
    test_udp_hook_failure();
    std::string error;

    // 1. Baseline hosts + config validation.
    auto config = DnsConfig::parse(R"({
      "queryStrategy": "UseIP",
      "hosts": { "local.test": ["10.1.2.3", "fd00::1"], "alias.test": "192.0.2.9" },
      "servers": [ { "address": "1.1.1.1", "port": 53, "outbound": "default" } ]
    })", error);
    assert(config.has_value());
    auto addresses = config->lookup("local.test");
    assert(addresses.size() == 2 && addresses[0] == "10.1.2.3" && addresses[1] == "fd00::1");
    assert(config->lookup("Alias.Test.")[0] == "192.0.2.9");
    assert(config->lookup("127.0.0.1")[0] == "127.0.0.1");
    assert(!config->lookup("localhost").empty());

    assert(!DnsConfig::parse(R"({ "hosts": { "x.test": "not-an-ip" } })", error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": "1.1.1.1", "port": 0 } ] })",
                             error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": "name.test", "port": 53 } ] })",
                             error).has_value());
    assert(!DnsConfig::parse(R"({ "listen": "127.0.0.1", "port": 0 })", error).has_value());
    assert(!DnsConfig::parse(R"({ "queryStrategy": "Invalid" })", error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": 12345 } ] })", error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": "1.1.1.1", "outbound": false } ] })",
                             error).has_value());

    // 2. Malformed compression pointer loop rejection.
    {
        // Self-pointing compression pointer at offset 12 (0xC0 0x0C).
        const uint8_t loop_pkt[] = {0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
                                    0x00, 0x01, 0x00, 0x01};
        assert(!dns_wire::parse_response(loop_pkt, sizeof(loop_pkt), 1, "a.test",
                                         dns_wire::kTypeA).has_value());
    }

    // 3. Wire UDP upstream + CNAME chain + QueryStrategy + TTL cache.
    {
        MockUpstream mock;
        mock.start(/*truncate_udp=*/false);

        auto cfg = DnsConfig::parse(
            R"({ "queryStrategy": "UseIP", "servers": [{ "address": "127.0.0.1", "port": )" +
                std::to_string(mock.port) + R"( }] })",
            error);
        assert(cfg.has_value());
        DnsResolver resolver(*cfg);
        auto res = resolver.resolve("app.mock.test");
        assert(res.v4.size() == 1 && res.v4[0] == "203.0.113.42");
        assert(res.v6.size() == 1 && res.v6[0] == "2001:db8::42");
        int first_count = mock.udp_queries.load();
        assert(first_count == 2);

        // Second resolve hits TTL cache without new upstream packets.
        auto cached = resolver.resolve("APP.MOCK.TEST.");
        assert(cached.v4 == res.v4 && cached.v6 == res.v6);
        assert(mock.udp_queries.load() == first_count);

        // Strategy override UseIPv4 only returns A.
        auto v4_only = resolver.resolve("app.mock.test", QueryStrategy::UseIPv4);
        assert(v4_only.v4.size() == 1 && v4_only.v6.empty());

        // The final byte of the cache probe distinguishes A from AAAA at
        // the maximum legal host length. Longer input must never alias it.
        const std::string label(63, 'a');
        const std::string longest = label + "." + label + "." + label + "." + std::string(61, 'b');
        assert(longest.size() == 253);
        auto both = resolver.resolve(longest);
        assert(both.v4 == res.v4 && both.v6 == res.v6);
        auto v6 = resolver.resolve(longest + ".", QueryStrategy::UseIPv6);
        assert(v6.v4.empty() && v6.v6 == res.v6);
        assert(resolver.resolve_for_listener(longest, dns_wire::kTypeA).addresses == res.v4);
        assert(resolver.resolve(longest + "b").empty());
        assert(mock.udp_queries.load() == first_count + 2);

        // Static hosts precede wire validation, even for non-DNS names.
        cfg->hosts[longest + "b"] = {"192.0.2.8"};
        DnsResolver local(*cfg);
        auto from_hosts = local.resolve(longest + "b..");
        assert(from_hosts.v4 == cfg->hosts.at(longest + "b"));
        assert(local.resolve_for_listener(longest + "b.", dns_wire::kTypeA).addresses ==
               from_hosts.v4);
        assert(mock.udp_queries.load() == first_count + 2);
    }

    // 4. Truncated UDP response (TC=1) automatically retries over TCP.
    {
        MockUpstream mock;
        mock.start(/*truncate_udp=*/true);

        auto cfg = DnsConfig::parse(
            R"({ "queryStrategy": "UseIPv4", "servers": [{ "address": "127.0.0.1", "port": )" +
                std::to_string(mock.port) + R"( }] })",
            error);
        assert(cfg.has_value());
        DnsResolver resolver(*cfg);
        auto res = resolver.resolve("tc.mock.test");
        assert(res.v4.size() == 1 && res.v4[0] == "203.0.113.42");
        assert(mock.udp_queries.load() == 1);
        assert(mock.tcp_queries.load() == 1);
    }

    // 5. FakeDNS pool + DnsListener answering UDP and TCP queries.
    {
        auto cfg = DnsConfig::parse(R"({
          "fakedns": true,
          "hosts": { "static.test": "10.0.0.9" }
        })", error);
        assert(cfg.has_value());
        auto resolver = std::make_shared<DnsResolver>(*cfg);
        DnsListener listener(resolver);
        assert(listener.start("127.0.0.1", 0));
        uint16_t lport = listener.bound_udp_port();
        assert(lport != 0 && listener.bound_tcp_port() == lport);
        DnsListener other(resolver);
        assert(!other.start("127.0.0.1", lport));
        assert(other.bound_udp_port() == 0 && other.bound_tcp_port() == 0);
        assert(other.start("127.0.0.1", 0));
        other.stop();

        auto q4 = dns_wire::build_query(0x1234, "video.example.com", dns_wire::kTypeA);
        assert(q4.has_value());
        auto r4 = dns_wire::native_exchange("127.0.0.1", lport, Transport::Udp, q4->data(),
                                            q4->size());
        assert(r4.has_value());
        auto p4 = dns_wire::parse_response(r4->data(), r4->size(), 0x1234, "video.example.com",
                                           dns_wire::kTypeA);
        assert(p4.has_value() && p4->addresses.size() == 1);
        std::string fake_ip = p4->addresses[0];
        assert(fake_ip.rfind("198.18.", 0) == 0);
        assert(resolver->restore_fake_ip(fake_ip) == std::string("video.example.com"));

        // TCP query returns the same deterministic FakeDNS address.
        auto r4_tcp = dns_wire::native_exchange("127.0.0.1", lport, Transport::Tcp, q4->data(),
                                                q4->size());
        assert(r4_tcp.has_value());
        auto p4_tcp = dns_wire::parse_response(r4_tcp->data(), r4_tcp->size(), 0x1234,
                                               "video.example.com", dns_wire::kTypeA);
        assert(p4_tcp.has_value() && p4_tcp->addresses.size() == 1 &&
               p4_tcp->addresses[0] == fake_ip);

        // IPv6 FakeDNS allocation + case-insensitive / non-canonical IPv6 restore + fast-path rejects.
        std::string fake_v6 = resolver->fake_pool().allocate_v6("v6.example.com.");
        assert(fake_v6.rfind("fc00::", 0) == 0);
        assert(resolver->restore_fake_ip(fake_v6) == std::string("v6.example.com"));
        assert(resolver->restore_fake_ip("FC00:0000:0000:0000:0000:0000:0000:0001") ==
               std::string("v6.example.com"));
        assert(!resolver->restore_fake_ip("www.example.com").has_value());
        assert(!resolver->restore_fake_ip("facebook.com").has_value());
        assert(!resolver->restore_fake_ip("fcdn.example.net").has_value());
        assert(!resolver->restore_fake_ip("198.17.255.255").has_value());
        assert(!resolver->restore_fake_ip("198.20.0.1").has_value());
        assert(!resolver->restore_fake_ip("fd00::1").has_value());
        assert(!resolver->restore_fake_ip("fc00:4000::1").has_value());

        // Each reply proves the worker is active. Leave the next prefix incomplete.
        for (int round = 0; round < 4; ++round) {
            assert(listener.start("127.0.0.1", lport));
            assert(listener.bound_udp_port() == lport && listener.bound_tcp_port() == lport);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(listener.bound_tcp_port());
            std::vector<uint8_t> request{0, static_cast<uint8_t>(q4->size())};
            request.insert(request.end(), q4->begin(), q4->end());
            request.push_back(0);
            int sockets[4];
            for (int& fd : sockets) {
                fd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
                assert(::send(fd, request.data(), request.size(), 0) == ssize_t(request.size()));
                std::vector<uint8_t> reply(2 + r4_tcp->size());
                assert(::recv(fd, reply.data(), reply.size(), MSG_WAITALL) == ssize_t(reply.size()));
            }
            listener.stop();
            listener.stop();
            for (int fd : sockets) {
                pollfd pfd{fd, POLLIN, 0};
                assert(::poll(&pfd, 1, 500) == 1);
                char byte;
                ssize_t n = ::recv(fd, &byte, 1, MSG_DONTWAIT);
                assert(n == 0 || (n == -1 && errno == ECONNRESET));
                ::close(fd);
            }
        }
    }

    // 6. Random TXID (non-sequential), CNAME loop failover (not cached as NODATA).
    {
        std::vector<uint16_t> seen_ids;
        auto cfg = DnsConfig::parse(R"({
          "queryStrategy": "UseIPv4",
          "servers": [
            { "address": "198.51.100.1", "port": 53 },
            { "address": "198.51.100.2", "port": 53 }
          ]
        })", error);
        assert(cfg.has_value());
        DnsResolver resolver(*cfg);
        resolver.set_exchange_fn(
            [&](const DnsUpstream& up, Transport, const uint8_t* query,
                size_t len) -> std::optional<std::vector<uint8_t>> {
                assert(len >= 12);
                uint16_t qid = static_cast<uint16_t>((uint16_t(query[0]) << 8) | query[1]);
                seen_ids.push_back(qid);

                // Find end of first question.
                size_t pos = 12;
                while (pos < len && query[pos] != 0) pos += 1 + query[pos];
                size_t qend = pos + 5;

                if (up.address == "198.51.100.1") {
                    // Return a CNAME self-loop (owner == target == question name).
                    std::vector<uint8_t> resp;
                    resp.push_back(query[0]);
                    resp.push_back(query[1]);
                    resp.insert(resp.end(), {0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0});
                    resp.insert(resp.end(), query + 12, query + qend);
                    // Answer: CNAME pointing to 0xC00C (self-loop!)
                    resp.insert(resp.end(),
                                {0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C});
                    return resp;
                }
                // Second upstream returns a valid A record.
                std::vector<uint8_t> resp;
                resp.push_back(query[0]);
                resp.push_back(query[1]);
                resp.insert(resp.end(), {0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0});
                resp.insert(resp.end(), query + 12, query + qend);
                resp.insert(resp.end(),
                            {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 99});
                return resp;
            });

        // Must fail over past the CNAME self-loop on upstream 1 to upstream 2.
        auto res = resolver.resolve("loop.example.test");
        assert(res.v4.size() == 1 && res.v4[0] == "203.0.113.99");
        assert(seen_ids.size() == 2);

        // Query 10 more unique names and verify TXIDs are not sequential 1, 2, 3...
        for (int i = 0; i < 10; ++i) {
            auto r = resolver.resolve("rand" + std::to_string(i) + ".example.test");
            assert(r.v4.size() == 1);
        }
        bool all_sequential = true;
        for (size_t i = 1; i < seen_ids.size(); ++i) {
            if (static_cast<uint16_t>(seen_ids[i - 1] + 1) != seen_ids[i]) {
                all_sequential = false;
                break;
            }
        }
        assert(!all_sequential);
    }

    // 7. DnsListener: EDNS0 OPT RR echo, SERVFAIL on all upstreams failing,
    //    and FakeDNS `hosts` precedence + LRU eviction.
    {
        // 7a. FakeDNS hosts precedence + EDNS0 OPT RR echo.
        auto cfg = DnsConfig::parse(R"({
          "fakedns": true,
          "hosts": { "static.test": "10.0.0.9" }
        })", error);
        assert(cfg.has_value());
        auto resolver = std::make_shared<DnsResolver>(*cfg);
        DnsListener listener(resolver);
        assert(listener.start("127.0.0.1", 0));
        uint16_t lport = listener.bound_udp_port();

        // Query static.test with EDNS0=true: must return 10.0.0.9 (not FakeIP) AND echo OPT RR.
        auto q_edns = dns_wire::build_query(0x2345, "static.test", dns_wire::kTypeA, true);
        assert(q_edns.has_value());
        auto r_edns = dns_wire::native_exchange("127.0.0.1", lport, Transport::Udp,
                                                q_edns->data(), q_edns->size());
        assert(r_edns.has_value() && r_edns->size() >= 12);
        // ARCOUNT must be 1 (EDNS0 OPT RR included).
        uint16_t arcount = static_cast<uint16_t>((uint16_t((*r_edns)[10]) << 8) | (*r_edns)[11]);
        assert(arcount == 1);
        auto p_edns = dns_wire::parse_response(r_edns->data(), r_edns->size(), 0x2345,
                                               "static.test", dns_wire::kTypeA);
        assert(p_edns.has_value() && p_edns->rcode == 0 && p_edns->addresses.size() == 1 &&
               p_edns->addresses[0] == "10.0.0.9");

        // Query without EDNS0: ARCOUNT must be 0.
        auto q_noedns = dns_wire::build_query(0x2346, "static.test", dns_wire::kTypeA, false);
        assert(q_noedns.has_value());
        auto r_noedns = dns_wire::native_exchange("127.0.0.1", lport, Transport::Udp,
                                                  q_noedns->data(), q_noedns->size());
        assert(r_noedns.has_value() && r_noedns->size() >= 12);
        uint16_t arcount0 =
            static_cast<uint16_t>((uint16_t((*r_noedns)[10]) << 8) | (*r_noedns)[11]);
        assert(arcount0 == 0);
        listener.stop();

        // 7b. SERVFAIL (RCODE = 2) when all configured upstreams fail.
        auto fail_cfg = DnsConfig::parse(R"({
          "servers": [{ "address": "198.51.100.254", "port": 53 }]
        })", error);
        assert(fail_cfg.has_value());
        auto fail_resolver = std::make_shared<DnsResolver>(*fail_cfg);
        fail_resolver->set_exchange_fn(
            [](const DnsUpstream&, Transport, const uint8_t*, size_t) {
                return std::optional<std::vector<uint8_t>>{};
            });
        DnsListener fail_listener(fail_resolver);
        assert(fail_listener.start("127.0.0.1", 0));
        auto q_sf = dns_wire::build_query(0x3456, "down.example.test", dns_wire::kTypeA, true);
        assert(q_sf.has_value());
        auto r_sf = dns_wire::native_exchange("127.0.0.1", fail_listener.bound_udp_port(),
                                              Transport::Udp, q_sf->data(), q_sf->size());
        assert(r_sf.has_value());
        auto p_sf = dns_wire::parse_response(r_sf->data(), r_sf->size(), 0x3456,
                                             "down.example.test", dns_wire::kTypeA);
        assert(p_sf.has_value() && p_sf->rcode == 2 && p_sf->addresses.empty());
        fail_listener.stop();

        // 7c. FakeDNS LRU eviction preserves recently-used FakeIPs.
        FakeDnsPool lru_pool(/*max_entries=*/2);
        std::string ip_a = lru_pool.allocate_v4("a.lru.test");
        std::string ip_b = lru_pool.allocate_v4("b.lru.test");
        assert(FakeDnsPool::is_in_fake_pool(ip_a));
        assert(FakeDnsPool::is_in_fake_pool(ip_b));
        assert(!FakeDnsPool::is_in_fake_pool("203.0.113.1"));
        // Touch a.lru.test via restore() so b.lru.test becomes the LRU victim.
        assert(lru_pool.restore(ip_a) == std::string("a.lru.test"));
        std::string ip_c = lru_pool.allocate_v4("c.lru.test");
        assert(ip_c == ip_b);  // Evicted B, not A!
        assert(lru_pool.restore(ip_a) == std::string("a.lru.test"));
        assert(lru_pool.restore(ip_c) == std::string("c.lru.test"));
    }

    // 8. modjson::pem_or_file, split_host_port (unbracketed IPv6), and u16 (negative int).
    {
        assert(modjson::pem_or_file("").empty());
        const std::string inline_pem =
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        assert(modjson::pem_or_file(inline_pem) == inline_pem);

        auto expect_pem_throw = [](const std::string& arg) {
            bool threw = false;
            try {
                (void)modjson::pem_or_file(arg);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            assert(threw);
        };
        // Missing file, path embedding "-----BEGIN" mid-string, directory, and 0-byte file must throw.
        expect_pem_throw("/tmp/kerlico-missing-ca-file-987654.pem");
        expect_pem_throw("/tmp/kerlico-fake-----BEGIN-path.pem");
        expect_pem_throw("/tmp");

        const std::string empty_file =
            "/tmp/kerlico-empty-pem-" + std::to_string(::getpid()) + ".pem";
        const std::string valid_file =
            "/tmp/kerlico-valid-pem-" + std::to_string(::getpid()) + ".pem";
        {
            std::ofstream ofs(empty_file, std::ios::binary | std::ios::trunc);
        }
        expect_pem_throw(empty_file);
        ::unlink(empty_file.c_str());

        {
            std::ofstream ofs(valid_file, std::ios::binary | std::ios::trunc);
            ofs << inline_pem;
        }
        assert(modjson::pem_or_file(valid_file) == inline_pem);
        ::unlink(valid_file.c_str());

        std::string host = "untouched";
        uint16_t port = 777;
        assert(!modjson::split_host_port("2001:db8::1", host, port));
        assert(host == "untouched" && port == 777);
        assert(!modjson::split_host_port("::1", host, port));
        assert(modjson::split_host_port("[2001:db8::1]:8443", host, port));
        assert(host == "2001:db8::1" && port == 8443);
        assert(modjson::split_host_port("example.com:443", host, port));
        assert(host == "example.com" && port == 443);

        assert(modjson::u16(json::parse(R"({"port": -1})"), "port", 443) == 443);
        assert(modjson::u16(json{{"port", -42}}, "port", 443) == 443);
        assert(modjson::u16(json{{"port", "-1"}}, "port", 443) == 443);
        assert(modjson::u16(json{{"port", 8080}}, "port", 443) == 8080);
        assert(modjson::u16(json{{"port", 8080}}, nullptr, 443) == 443);
        assert(modjson::str(json{{"k", "v"}}, nullptr, "k") == "v");
        assert(!modjson::has_str(json{{"k", "v"}}, nullptr));
        assert(modjson::boolean(json{{"k", true}}, nullptr, false) == false);
        assert(modjson::str_list(json{{"k", "a,b"}}, nullptr, "k").size() == 2);
        assert(modjson::setting(Settings{{"alt", "ok"}}, nullptr, "alt") == "ok");

        assert(!modjson::split_host_port("bad]host:443", host, port));
        assert(!modjson::split_host_port("bad[host:443", host, port));
        assert(!modjson::split_host_port("bad host:443", host, port));
        assert(!modjson::split_host_port(std::string("example.com\0evil:443", 20), host, port));
        expect_pem_throw(std::string("/tmp/kerlico-nul\0path.pem", 25));

        ModuleRegistry reg;
        ProtocolModule unnamed{};
        ProtocolModule named{};
        named.name = "named";
        reg.add(unnamed);
        reg.add(named);
        assert(reg.names() == std::vector<std::string>{"named"});
    }

    // 9. RFC 1035 wire name limits (>253B, embedded '\0' / '.', ptr < 12, ancount = 65535).
    {
        // >253B domain name must be rejected by build_query, parse_response, and DnsListener.
        const std::string l63(63, 'x');
        const std::string over_253 = l63 + "." + l63 + "." + l63 + "." + std::string(62, 'y');
        assert(over_253.size() == 254);
        assert(!dns_wire::build_query(0x1111, over_253, dns_wire::kTypeA).has_value());

        // Hand-craft a >253B wire query (four 63B labels + 5B label = 260B domain).
        std::vector<uint8_t> over_wire = {0x11, 0x12, 0x01, 0x00, 0x00, 0x01,
                                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        for (int i = 0; i < 4; ++i) {
            over_wire.push_back(63);
            over_wire.insert(over_wire.end(), 63, 'a');
        }
        over_wire.insert(over_wire.end(), {5, 'b', 'c', 'd', 'e', 'f', 0, 0, 1, 0, 1});

        auto fcfg = DnsConfig::parse(R"({ "fakedns": true, "hosts": { "static.test": "10.0.0.9" } })",
                                     error);
        assert(fcfg.has_value());
        auto fres = std::make_shared<DnsResolver>(*fcfg);
        DnsListener flistener(fres);
        assert(flistener.start("127.0.0.1", 0));
        uint16_t fport = flistener.bound_udp_port();

        // >253B wire query to DnsListener over TCP must be rejected (connection closed, no reply).
        assert(!dns_wire::native_exchange("127.0.0.1", fport, Transport::Tcp,
                                          over_wire.data(), over_wire.size(), 300).has_value());

        // Embedded '\0' inside a wire label must be rejected by both DnsListener and parse_response.
        const uint8_t nul_label_q[] = {
            0x22, 0x33, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            5, 'a', 'b', '\0', 'c', 'd', 4, 't', 'e', 's', 't', 0,
            0, 1, 0, 1
        };
        assert(!dns_wire::native_exchange("127.0.0.1", fport, Transport::Tcp,
                                          nul_label_q, sizeof(nul_label_q), 300).has_value());
        const uint8_t nul_label_resp[] = {
            0x22, 0x33, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            5, 'a', 'b', '\0', 'c', 'd', 4, 't', 'e', 's', 't', 0,
            0, 1, 0, 1,
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 1
        };
        assert(!dns_wire::parse_response(nul_label_resp, sizeof(nul_label_resp), 0x2233,
                                         std::string("ab\0cd.test", 10),
                                         dns_wire::kTypeA).has_value());

        // Embedded '.' inside a single wire label (\x0bstatic.test\x00) must NOT spoof static.test.
        const uint8_t dot_label_q[] = {
            0x22, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            11, 's', 't', 'a', 't', 'i', 'c', '.', 't', 'e', 's', 't', 0,
            0, 1, 0, 1
        };
        assert(!dns_wire::native_exchange("127.0.0.1", fport, Transport::Tcp,
                                          dot_label_q, sizeof(dot_label_q), 300).has_value());
        flistener.stop();

        // Compression pointer ptr < 12 (0xC0 0x04 into 12B DNS header) must be rejected.
        const uint8_t hdr_ptr_resp[] = {
            0x33, 0x44, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
            0xC0, 0x04, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 2
        };
        assert(!dns_wire::parse_response(hdr_ptr_resp, sizeof(hdr_ptr_resp), 0x3344,
                                         "a.test", dns_wire::kTypeA).has_value());

        // ancount = 65535 on a short packet must reject cleanly without amplification.
        const uint8_t huge_ancount_resp[] = {
            0x33, 0x45, 0x81, 0x80, 0x00, 0x01, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
            1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1
        };
        assert(!dns_wire::parse_response(huge_ancount_resp, sizeof(huge_ancount_resp), 0x3345,
                                         "a.test", dns_wire::kTypeA).has_value());
    }

    // 10. EDNS0 12-bit Extended RCODE BADVERS (16) must not be treated as NOERROR or cached.
    {
        std::atomic<int> calls{0};
        auto cfg = DnsConfig::parse(R"({
          "queryStrategy": "UseIPv4",
          "servers": [{ "address": "198.51.100.10", "port": 53 }]
        })", error);
        assert(cfg.has_value());
        DnsResolver resolver(*cfg);
        resolver.set_exchange_fn(
            [&](const DnsUpstream&, Transport, const uint8_t* q,
                size_t len) -> std::optional<std::vector<uint8_t>> {
                int c = calls.fetch_add(1) + 1;
                size_t pos = 12;
                while (pos < len && q[pos] != 0) pos += 1 + q[pos];
                size_t qend = pos + 5;
                std::vector<uint8_t> resp;
                resp.push_back(q[0]);
                resp.push_back(q[1]);
                if (c == 1) {
                    // Header RCODE=0, ANCOUNT=0, ARCOUNT=1 with OPT ext_rcode=1 -> BADVERS (16).
                    resp.insert(resp.end(), {0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 1});
                    resp.insert(resp.end(), q + 12, q + qend);
                    resp.insert(resp.end(),
                                {0x00, 0x00, 0x29, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00});
                    return resp;
                }
                resp.insert(resp.end(), {0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0});
                resp.insert(resp.end(), q + 12, q + qend);
                resp.insert(resp.end(),
                            {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 77});
                return resp;
            });

        auto first = resolver.resolve("badvers.example.test");
        assert(first.empty());
        assert(calls.load() == 1);

        // Because BADVERS (16) was NOT cached as NODATA, the second resolve queries upstream again.
        auto second = resolver.resolve("badvers.example.test");
        assert(second.v4.size() == 1 && second.v4[0] == "203.0.113.77");
        assert(calls.load() == 2);
    }

    // 11. DnsResolver::invalidate() generation epoch prevents in-flight stale cache overwrite.
    {
        auto cfg = DnsConfig::parse(R"({
          "queryStrategy": "UseIPv4",
          "servers": [{ "address": "198.51.100.20", "port": 53 }]
        })", error);
        assert(cfg.has_value());
        DnsResolver resolver(*cfg);
        std::atomic<int> calls{0};
        std::latch in_flight(1);
        std::latch invalidated(1);

        resolver.set_exchange_fn(
            [&](const DnsUpstream&, Transport, const uint8_t* q,
                size_t len) -> std::optional<std::vector<uint8_t>> {
                int c = calls.fetch_add(1) + 1;
                size_t pos = 12;
                while (pos < len && q[pos] != 0) pos += 1 + q[pos];
                size_t qend = pos + 5;
                if (c == 1) {
                    in_flight.count_down();
                    invalidated.wait();
                }
                uint8_t last_octet = (c == 1) ? 10 : 20;
                std::vector<uint8_t> resp;
                resp.push_back(q[0]);
                resp.push_back(q[1]);
                resp.insert(resp.end(), {0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0});
                resp.insert(resp.end(), q + 12, q + qend);
                // 300s TTL
                resp.insert(resp.end(),
                            {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4,
                             198, 51, 100, last_octet});
                return resp;
            });

        std::thread inflight_worker([&]() {
            auto r = resolver.resolve("epoch.ddns.test");
            assert(r.v4.size() == 1 && r.v4[0] == "198.51.100.10");
        });
        in_flight.wait();
        resolver.invalidate("epoch.ddns.test");
        invalidated.count_down();
        inflight_worker.join();

        // Next resolve MUST NOT see stale 198.51.100.10 in cache; must fetch 198.51.100.20.
        auto fresh = resolver.resolve("epoch.ddns.test");
        assert(fresh.v4.size() == 1 && fresh.v4[0] == "198.51.100.20");
        assert(calls.load() == 2);
    }

    // 12. FakeDNS 5s wire TTL, unmapped 198.18.x.x / fc00::/18 / ::ffff:198.18.0.0/111 rejection,
    //     and IPv4-mapped IPv6 FakeIP normalization.
    {
        auto cfg = DnsConfig::parse(R"({
          "fakedns": true,
          "hosts": { "mapped.fake.test": "203.0.113.88" }
        })", error);
        assert(cfg.has_value());
        auto resolver = std::make_shared<DnsResolver>(*cfg);
        DnsListener listener(resolver);
        assert(listener.start("127.0.0.1", 0));
        uint16_t lport = listener.bound_udp_port();

        auto q = dns_wire::build_query(0x5566, "ttl5.fake.test", dns_wire::kTypeA, false);
        assert(q.has_value());
        auto raw = dns_wire::native_exchange("127.0.0.1", lport, Transport::Udp,
                                             q->data(), q->size());
        assert(raw.has_value() && raw->size() >= q->size() + 16);
        // Answer RR starts right after question (`q->size()`): 2B name ptr + 2B type + 2B class + 4B TTL.
        const size_t ttl_off = q->size() + 6;
        const uint32_t wire_ttl = (uint32_t((*raw)[ttl_off]) << 24) |
                                  (uint32_t((*raw)[ttl_off + 1]) << 16) |
                                  (uint32_t((*raw)[ttl_off + 2]) << 8) |
                                  uint32_t((*raw)[ttl_off + 3]);
        assert(wire_ttl == 5);
        listener.stop();

        // Pool membership & normalization for ::ffff:198.18.0.0/111.
        assert(FakeDnsPool::is_in_fake_pool("::ffff:198.18.0.1"));
        assert(FakeDnsPool::is_in_fake_pool("::FFFF:198.19.255.254"));
        assert(FakeDnsPool::is_in_fake_pool("0:0:0:0:0:ffff:198.18.1.2"));
        assert(!FakeDnsPool::is_in_fake_pool("::ffff:203.0.113.1"));

        // Unmapped FakeIPs in 198.18.0.0/15, fc00::/18, and ::ffff:198.18.0.0/111 must be rejected!
        assert(resolver->resolve("198.18.99.99").empty());
        assert(resolver->resolve("198.19.42.1").empty());
        assert(resolver->resolve("fc00::9999").empty());
        assert(resolver->resolve("::ffff:198.18.99.99").empty());

        // Mapped FakeIP resolves via both IPv4 and IPv4-mapped IPv6 forms.
        std::string mapped_v4 = resolver->fake_pool().allocate_v4("mapped.fake.test");
        assert(resolver->restore_fake_ip("::ffff:" + mapped_v4) ==
               std::string("mapped.fake.test"));
        auto r_v4 = resolver->resolve(mapped_v4);
        assert(r_v4.v4.size() == 1 && r_v4.v4[0] == "203.0.113.88");
        auto r_v4mapped = resolver->resolve("::ffff:" + mapped_v4);
        assert(r_v4mapped.v4.size() == 1 && r_v4mapped.v4[0] == "203.0.113.88");
    }

    // 13. /etc/hosts precedence / OS fallback even when upstream returns NXDOMAIN,
    //     and DnsListener bounded TCP client concurrency.
    {
        // Discover any non-localhost entry in /etc/hosts if present on this system.
        std::string etc_host;
        std::string etc_ip;
        {
            std::ifstream in("/etc/hosts");
            std::string line;
            while (std::getline(in, line)) {
                size_t h = line.find('#');
                if (h != std::string::npos) line.resize(h);
                std::istringstream iss(line);
                std::string ip, alias;
                if (!(iss >> ip) || dns_wire::ip_literal_family(ip) == 0) continue;
                while (iss >> alias) {
                    std::string norm = dns_wire::normalize_host(alias);
                    if (!norm.empty() && norm != "localhost") {
                        etc_host = norm;
                        etc_ip = ip;
                        break;
                    }
                }
                if (!etc_host.empty()) break;
            }
        }
        if (!etc_host.empty()) {
            DnsConfig cfg;
            DnsResolver resolver(cfg);
            std::atomic<int> wire_calls{0};
            resolver.set_exchange_fn(
                [&](const DnsUpstream&, Transport, const uint8_t* q,
                    size_t len) -> std::optional<std::vector<uint8_t>> {
                    wire_calls.fetch_add(1);
                    size_t pos = 12;
                    while (pos < len && q[pos] != 0) pos += 1 + q[pos];
                    size_t qend = pos + 5;
                    std::vector<uint8_t> resp;
                    resp.push_back(q[0]);
                    resp.push_back(q[1]);
                    // RCODE = 3 (NXDOMAIN)
                    resp.insert(resp.end(), {0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0});
                    resp.insert(resp.end(), q + 12, q + qend);
                    return resp;
                });
            auto resolved_etc = resolver.resolve(etc_host);
            assert(!resolved_etc.empty());
            assert(wire_calls.load() == 0);
        }

        // DnsListener overload cap (>64 idle TCP sockets): excess sockets are dropped
        // immediately without exhausting threads, and stop() joins cleanly.
        auto lcfg = DnsConfig::parse(R"({ "fakedns": true })", error);
        assert(lcfg.has_value());
        auto lres = std::make_shared<DnsResolver>(*lcfg);
        DnsListener listener(lres);
        assert(listener.start("127.0.0.1", 0));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(listener.bound_tcp_port());
        std::vector<int> fds;
        for (int i = 0; i < 80; ++i) {
            int s = ::socket(AF_INET, SOCK_STREAM, 0);
            if (s >= 0) {
                (void)::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
                fds.push_back(s);
            }
        }
        listener.stop();
        for (int s : fds) ::close(s);
    }

    // 14. Compression pointer targets must finish before the referencing pointer;
    //     non-QUERY opcodes return NOTIMP without allocating FakeDNS; embedded NUL
    //     IP strings are rejected; occupied UDP-only ports block DnsListener::start.
    {
        // At offset 18, pointer 0xC0 0x0E targets offset 14 (byte 0x04 inside the first
        // label), which would otherwise step across offset 18 into byte 19 (0x0E -> 14 B).
        const uint8_t escape_query[] = {
            0x44, 0x55, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            5, 'a', 4, 'b', 'c', 'd', 0xC0, 0x0E,
            0x00, 0x01, 0x00, 0x01,
            'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 0x00, 0x00, 0x01, 0x00, 0x01
        };
        assert(!dns_wire::parse_question(escape_query, sizeof(escape_query)).has_value());

        std::vector<uint8_t> escape_resp(escape_query, escape_query + sizeof(escape_query));
        escape_resp[2] = 0x81;
        escape_resp[3] = 0x80;
        assert(!dns_wire::parse_response(escape_resp.data(), escape_resp.size(), 0x4455,
                                         "any.test", dns_wire::kTypeA).has_value());

        // Embedded NUL bytes must never truncate via inet_pton into valid IP literals.
        assert(dns_wire::ip_literal_family(std::string("1.1.1.1\0.1", 10)) == 0);
        assert(dns_wire::ip_literal_family(std::string("::1\0evil", 8)) == 0);
        assert(!FakeDnsPool::is_in_fake_pool(std::string("198.18.0.1\0x", 12)));
        assert(!FakeDnsPool::is_in_fake_pool(std::string("fc00::1\0x", 9)));

        auto fcfg = DnsConfig::parse(R"({ "fakedns": true })", error);
        assert(fcfg.has_value());
        auto fres = std::make_shared<DnsResolver>(*fcfg);
        const std::string allocated = fres->fake_pool().allocate_v4("nul-check.fake.test");
        assert(!fres->restore_fake_ip(allocated + std::string("\0extra", 6)).has_value());

        DnsListener flistener(fres);
        assert(flistener.start("127.0.0.1", 0));
        const uint16_t fport = flistener.bound_udp_port();
        assert(!dns_wire::native_exchange(std::string("127.0.0.1\0x", 11), fport, Transport::Udp,
                                          escape_query, 12, 100).has_value());

        // Non-QUERY OPCODE (OPCODE = 4, NOTIFY) returns RCODE = 4 (NOTIMP), preserves
        // OPCODE, and leaves the listener's FakeDNS pool untouched.
        auto notify_q = dns_wire::build_query(0x6677, "notify-only.fake.test",
                                              dns_wire::kTypeA, false);
        assert(notify_q.has_value());
        (*notify_q)[2] = static_cast<uint8_t>(((*notify_q)[2] & ~0x78u) | 0x20u);  // OPCODE = 4
        auto notify_r = dns_wire::native_exchange("127.0.0.1", fport, Transport::Udp,
                                                  notify_q->data(), notify_q->size());
        assert(notify_r.has_value() && notify_r->size() >= 12);
        const uint16_t rflags =
            static_cast<uint16_t>((uint16_t((*notify_r)[2]) << 8) | (*notify_r)[3]);
        assert(((rflags >> 11) & 0x0Fu) == 4);
        assert((rflags & 0x0Fu) == 4);
        assert((*notify_r)[6] == 0 && (*notify_r)[7] == 0);
        assert(!fres->restore_fake_ip("198.18.0.2").has_value());
        flistener.stop();

        // An active UDP-only socket must prevent DnsListener::start on that port on both
        // macOS and Linux (where SO_REUSEADDR on UDP would otherwise shadow it).
        int occupied_udp = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(occupied_udp >= 0);
        sockaddr_in uaddr{};
        uaddr.sin_family = AF_INET;
        uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        uaddr.sin_port = 0;
        socklen_t ulen = sizeof(uaddr);
        assert(::bind(occupied_udp, reinterpret_cast<sockaddr*>(&uaddr), ulen) == 0);
        assert(::getsockname(occupied_udp, reinterpret_cast<sockaddr*>(&uaddr), &ulen) == 0);
        DnsListener blocked(fres);
        assert(!blocked.start("127.0.0.1", ntohs(uaddr.sin_port)));
        ::close(occupied_udp);
    }

    std::printf("dns tests ok\n");
    return 0;
}
