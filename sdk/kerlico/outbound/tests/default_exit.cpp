// The Default table: IPv4-capable targets use NativeV4, IPv6-only targets
// use NativeV6, and unreachable names fail the flow.

#include "kerlico/outbound/outbound.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <csignal>
#include <cstdio>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

class ReportingStream : public InboundStream {
public:
    void report_connect(bool ok) override { connected = ok; reported = true; }
    size_t read(uint8_t*, size_t) override { return 0; }
    size_t write(const uint8_t*, size_t) override { return 0; }
    bool connected{false};
    bool reported{false};
};

uint16_t start_v6_echo() {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    int only6 = 1;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only6, sizeof(only6));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    ::listen(fd, 1);
    sockaddr_in6 bound{};
    socklen_t length = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin6_port);

    std::thread([fd]() {
        int client = ::accept(fd, nullptr, nullptr);
        if (client < 0) {
            ::close(fd);
            return;
        }
        uint8_t buffer[256];
        for (;;) {
            ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            ::send(client, buffer, n, 0);
        }
        ::close(client);
        ::close(fd);
    }).detach();
    return port;
}

}  // namespace

int main() {
    Stats stats;
    Outbound outbound;

    // IPv6-only target (v6 loopback): the Default choice must dial NativeV6.
    uint16_t v6_port = start_v6_echo();
    {
        auto stream = std::make_shared<ReportingStream>();
        Handoff flow{"node", "alice", Destination{"::1", v6_port, Transport::Tcp}, stream};
        std::vector<Rule> no_rules;
        assert(outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                                 std::nullopt));
        assert(stream->reported && stream->connected);
    }

    // IPv4 target: Default dials NativeV4 (the loopback echo).
    {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        ::listen(fd, 1);
        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
        uint16_t port = ntohs(bound.sin_port);

        std::thread([fd]() {
            int client = ::accept(fd, nullptr, nullptr);
            if (client >= 0) {
                uint8_t buffer[256];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
                    if (n <= 0) break;
                    ::send(client, buffer, n, 0);
                }
                ::close(client);
            }
            ::close(fd);
        }).detach();

        auto stream = std::make_shared<ReportingStream>();
        Handoff flow{"node", "alice", Destination{"127.0.0.1", port, Transport::Tcp}, stream};
        std::vector<Rule> no_rules;
        assert(outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                                 std::nullopt));
        assert(stream->reported && stream->connected);
    }

    // A dial to a closed port fails the flow before any user data moves.
    {
        // Grab a free port and drop the listener so the dial is refused.
        int probe = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        ::bind(probe, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        ::getsockname(probe, reinterpret_cast<sockaddr*>(&bound), &length);
        uint16_t dead_port = ntohs(bound.sin_port);
        ::close(probe);

        auto stream = std::make_shared<ReportingStream>();
        Handoff flow{"node", "alice", Destination{"127.0.0.1", dead_port, Transport::Tcp},
                     stream};
        std::vector<Rule> no_rules;
        assert(!outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                                  std::nullopt));
        assert(stream->reported && !stream->connected);
    }

    // Cloud metadata IMDS (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`)
    // must ALWAYS be blocked on Default, NativeV4/V6, and Landing, including via DNS rebinding.
    {
        std::string dns_err;
        auto dns_cfg = DnsConfig::parse(R"({
          "hosts": {
            "imds-v4.rebind.test": "169.254.169.254",
            "imds-v6.rebind.test": "fd00:ec2::254",
            "imds-mapped.rebind.test": "::ffff:169.254.169.254",
            "imds-mixed.rebind.test": ["127.0.0.1", "169.254.169.254"]
          }
        })", dns_err);
        assert(dns_cfg.has_value());

        int land_dials = 0;
        Outbound guarded;
        guarded.set_dns(std::make_shared<DnsResolver>(*dns_cfg));
        guarded.add_landing_endpoint({"ep", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++land_dials;
            return std::make_shared<ReportingStream>();
        }});
        guarded.add_landing_policy({"pool", {"ep"}});
        guarded.set_default_landing_policy("pool");

        const char* imds_targets[] = {
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "[fd00:ec2::254]",
            "imds-v4.rebind.test",
            "imds-v6.rebind.test",
            "imds-mapped.rebind.test",
            "imds-mixed.rebind.test",
        };
        for (const char* host : imds_targets) {
            for (OutboundChoice choice :
                 {OutboundChoice::Default, OutboundChoice::NativeV4, OutboundChoice::NativeV6}) {
                auto st = std::make_shared<ReportingStream>();
                Handoff flow{"node", "alice", Destination{host, 80, Transport::Tcp}, st};
                assert(!guarded.dispatch(std::move(flow), {}, choice, stats, std::nullopt));
                assert(st->reported && !st->connected);
            }
        }

        // Literal IMDS targets are also rejected on Landing even when bypass_private_ip is false.
        for (const char* host : {"169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254"}) {
            auto st = std::make_shared<ReportingStream>();
            Handoff flow{"node", "alice", Destination{host, 80, Transport::Tcp}, st};
            assert(!guarded.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(st->reported && !st->connected);
            assert(land_dials == 0);
        }
    }

    std::printf("default exit selection tests ok\n");
    return 0;
}
