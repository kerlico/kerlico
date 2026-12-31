#include "kerlico/outbound/outbound.hpp"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <thread>

using namespace kerlico;

// A stream pair used in-memory for tests.
class LoopStream : public InboundStream {
public:
    explicit LoopStream(std::string initial = "") : pending_(std::move(initial)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || closed_; });
        if (pending_.empty() && closed_) return 0;
        size_t n = std::min(capacity, pending_.size());
        std::memcpy(buffer, pending_.data(), n);
        pending_.erase(0, n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        written_.insert(written_.end(), data, data + length);
        return length;
    }

    void push(std::string data) {
        std::lock_guard<std::mutex> lock(mutex_);
        pending_.insert(pending_.end(), data.begin(), data.end());
        ready_.notify_all();
    }

    void close_input() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        ready_.notify_all();
    }

    std::string take_written() {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::move(written_);
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::string pending_;
    bool closed_{false};
    std::string written_;
};

static void test_shared_counters() {
    Stats stats;
    const std::string user(400, 'x');
    const std::string key = "user>>>" + user + ">>>traffic>>>uplink";
    std::array<std::thread, 4> workers;
    for (auto& worker : workers) {
        worker = std::thread([&] {
            for (int i = 0; i < 200; ++i) {
                // More distinct bindings than the thread-local cache can hold.
                auto handles = stats.bind(user, "node-" + std::to_string(i % 12), "landing");
                handles.uplink[0]->fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (auto& worker : workers) worker.join();
    assert(stats.get(key) == 800);
    const auto filtered = stats.snapshot("user>>>");
    assert(filtered.size() == 2 && filtered.at(key) == 800);
    assert(stats.snapshot().size() == 28);
}

int main() {
    test_shared_counters();
    Stats stats;
    stats.add("user>>>alice>>>traffic>>>uplink", 12);
    stats.add("user>>>alice>>>traffic>>>uplink", 7);
    assert(stats.get("user>>>alice>>>traffic>>>uplink") == 19);
    assert(stats.get("user>>>bob>>>traffic>>>uplink") == 0);

    auto counters = stats.bind("alice", "node-a", "native-v4");
    counters.uplink[0]->fetch_add(5);
    counters.uplink[2]->fetch_add(5);
    assert(stats.get("user>>>alice>>>traffic>>>uplink") == 24);
    assert(stats.get("outbound>>>native-v4>>>traffic>>>uplink") == 5);
    assert(stats.get("inbound>>>node-a>>>traffic>>>uplink") == 0);

    // The landing registry resolves default and named policies.
    Outbound outbound;
    outbound.add_landing_endpoint({"e1", [](const Destination&) { return nullptr; }});
    outbound.add_landing_endpoint({"e2", [](const Destination&) { return nullptr; }});
    outbound.add_landing_policy({"pool", {"e1", "e2"}});
    outbound.set_default_landing_policy("pool");

    auto bare = outbound.resolve_landing(std::nullopt);
    assert(bare.has_value() && bare->endpoints.size() == 2);
    assert(bare->endpoints[0]->name == "e1" && bare->endpoints[1]->name == "e2");

    auto named = outbound.resolve_landing(std::string("e2"));
    assert(named.has_value() && named->endpoints.size() == 1 && named->endpoints[0]->name == "e2");

    auto missing = outbound.resolve_landing(std::string("nope"));
    assert(!missing.has_value());

    // A snapshot contains only user, node and exit counters.
    auto snap = stats.snapshot();
    assert(snap.size() == 6);
    assert(snap["user>>>alice>>>traffic>>>uplink"] == 24);
    assert(snap["outbound>>>native-v4>>>traffic>>>uplink"] == 5);
    assert(snap["inbound>>>node-a>>>traffic>>>uplink"] == 0);

    TrafficCounters retained;
    for (int round = 0; round < 3; ++round) {
        Stats scoped;
        auto c1 = scoped.bind("u1", "n1", "native-v4");
        assert(c1.uplink[0] != retained.uplink[0]);
        if (round > 0) assert(retained.uplink[0]->load() == 25);
        retained = c1;
        c1.uplink[0]->fetch_add(10);
        auto c2 = scoped.bind("u1", "n1", "native-v4");  // hits TLS MRU bind cache
        c2.uplink[0]->fetch_add(15);
        assert(scoped.get("user>>>u1>>>traffic>>>uplink") == 25);
        assert(scoped.snapshot().size() == 6);
    }

    // Pre-compiled NodeRoute evaluation: full/domain/keyword/regexp/geosite/geoip/CIDR + sniffing.
    {
        Outbound routed;
        std::string hit_endpoint;
        auto make_ep = [&](const std::string& name) {
            routed.add_landing_endpoint(
                {name, [&, name](const Destination&) -> std::shared_ptr<InboundStream> {
                     hit_endpoint = name;
                     auto s = std::make_shared<LoopStream>();
                     s->close_input();
                     return s;
                 }});
        };
        make_ep("ep-full");
        make_ep("ep-domain");
        make_ep("ep-kw");
        make_ep("ep-re");
        make_ep("ep-gs-cn");
        make_ep("ep-cidr4");
        make_ep("ep-cidr6");
        make_ep("ep-priv");
        make_ep("ep-default");

        std::string dns_err;
        auto dns_cfg = DnsConfig::parse(R"({
          "hosts": {
            "v4cidr.test": "198.51.100.77",
            "v6cidr.test": "2001:db8:abcd::9",
            "lanbox.test": "192.168.10.20",
            "nomatch.test": "203.0.113.99"
          }
        })", dns_err);
        assert(dns_cfg.has_value());

        NodeRoute nr;
        nr.dns = std::make_shared<DnsResolver>(*dns_cfg);
        nr.sniff = true;
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep-default";
        nr.rules = {
            Rule{{"  # comment line  ", "full:Exact.Example.com."}, OutboundChoice::Landing, "ep-full"},
            Rule{{"domain:sub.example.org"}, OutboundChoice::Landing, "ep-domain"},
            Rule{{"keyword:STREAM"}, OutboundChoice::Landing, "ep-kw"},
            Rule{{"regexp:[invalid(", "regexp:^api-[0-9]+\\.svc\\.test$"}, OutboundChoice::Landing, "ep-re"},
            Rule{{"geosite:cn"}, OutboundChoice::Landing, "ep-gs-cn"},
            Rule{{"198.51.100.0/24"}, OutboundChoice::Landing, "ep-cidr4"},
            Rule{{"ip:2001:db8::/32"}, OutboundChoice::Landing, "ep-cidr6"},
            Rule{{"geoip:private"}, OutboundChoice::Landing, "ep-priv"},
        };
        routed.set_node_route("n-fast", nr);

        auto check_route = [&](const std::string& host, const std::string& expected_ep,
                               const std::string& initial_payload = "") {
            hit_endpoint.clear();
            auto client = std::make_shared<LoopStream>(initial_payload);
            client->close_input();
            Handoff h{"n-fast", "alice", Destination{host, 443, Transport::Tcp}, client};
            assert(routed.dispatch_node(std::move(h), stats));
            assert(hit_endpoint == expected_ep);
        };

        check_route("exact.example.com", "ep-full");
        check_route("a.b.sub.example.org", "ep-domain");
        check_route("cdn.my-stream-node.net", "ep-kw");
        check_route("API-42.svc.test", "ep-re");
        check_route("news.baidu.com", "ep-gs-cn");
        check_route("v4cidr.test", "ep-cidr4");
        check_route("v6cidr.test", "ep-cidr6");
        check_route("lanbox.test", "ep-priv");
        check_route("nomatch.test", "ep-default");
        auto saved = routed.get_node_route("n-fast");
        assert(saved && saved->rules.size() == nr.rules.size());
        nr.rules.front().landing_name = "ep-domain";
        routed.set_node_route("n-fast", nr);
        check_route("exact.example.com", "ep-domain");
        assert(saved->rules.front().landing_name == "ep-full");
        routed.set_node_route("n-fast", std::move(*saved));
        // HTTP Host sniffing when destination is an IP literal:
        check_route("203.0.113.1", "ep-full",
                    "GET / HTTP/1.1\r\nHost: exact.example.com:8080\r\n\r\n");
    }

    // Regression: `geoip:!cn` vs `geoip:cn`, unknown `geoip:!<tag>` fail-closed behavior,
    // canonical 16-byte IPv6 `IpExact`, and label-boundary-anchored `GeositeGeneric`.
    {
        Outbound routed;
        std::string hit_endpoint;
        auto make_ep = [&](const std::string& name) {
            routed.add_landing_endpoint(
                {name, [&, name](const Destination&) -> std::shared_ptr<InboundStream> {
                     hit_endpoint = name;
                     auto s = std::make_shared<LoopStream>();
                     s->close_input();
                     return s;
                 }});
        };
        make_ep("ep-v6-exact");
        make_ep("ep-gs-ads");
        make_ep("ep-unknown-neg");
        make_ep("ep-non-cn");
        make_ep("ep-cn");

        std::string dns_err;
        auto dns_cfg = DnsConfig::parse(R"({
          "hosts": {
            "v6canon.test": "2001:db8::1",
            "downloads-myads.example": "223.5.5.5",
            "notads.example.com": "223.5.5.5",
            "alidns.cn.test": "223.5.5.5",
            "alidns6.cn.test": "2400:3200::1",
            "cf.global.test": "1.1.1.1",
            "goog.global.test": "8.8.8.8"
          }
        })", dns_err);
        assert(dns_cfg.has_value());

        NodeRoute nr;
        nr.dns = std::make_shared<DnsResolver>(*dns_cfg);
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep-cn";
        nr.rules = {
            Rule{{"ip:2001:0db8:0000:0000:0000:0000:0000:0001"},
                 OutboundChoice::Landing, "ep-v6-exact"},
            Rule{{"geosite:ads.example"}, OutboundChoice::Landing, "ep-gs-ads"},
            Rule{{"geoip:!nonexistent_tag"}, OutboundChoice::Landing, "ep-unknown-neg"},
            Rule{{"geoip:!cn"}, OutboundChoice::Landing, "ep-non-cn"},
        };
        routed.set_node_route("n-geo", nr);

        auto check_geo = [&](const std::string& host, const std::string& expected_ep) {
            hit_endpoint.clear();
            auto client = std::make_shared<LoopStream>();
            client->close_input();
            Handoff h{"n-geo", "alice", Destination{host, 443, Transport::Tcp}, client};
            assert(routed.dispatch_node(std::move(h), stats));
            assert(hit_endpoint == expected_ep);
        };

        // Canonical 16-byte IPv6 IpExact matches compressed literal and DNS-resolved host:
        check_geo("2001:db8::1", "ep-v6-exact");
        check_geo("v6canon.test", "ep-v6-exact");

        // GeositeGeneric matches exact domain and `.suffix`, NOT mid-label substring:
        check_geo("ads.example", "ep-gs-ads");
        check_geo("tracker.ads.example", "ep-gs-ads");
        check_geo("downloads-myads.example", "ep-cn");
        check_geo("notads.example.com", "ep-cn");

        // `geoip:!cn` rejects CN IPs (falling through to `ep-cn`) and matches non-CN public IPs
        // (also proving `geoip:!nonexistent_tag` above did NOT hijack all IPs!):
        check_geo("223.5.5.5", "ep-cn");
        check_geo("114.114.114.114", "ep-cn");
        check_geo("2400:3200::1", "ep-cn");
        check_geo("alidns.cn.test", "ep-cn");
        check_geo("alidns6.cn.test", "ep-cn");

        check_geo("1.1.1.1", "ep-non-cn");
        check_geo("8.8.8.8", "ep-non-cn");
        check_geo("2606:4700:4700::1111", "ep-non-cn");
        check_geo("cf.global.test", "ep-non-cn");
        check_geo("goog.global.test", "ep-non-cn");

        // Positive `geoip:cn` rule also matches CN IPs and skips non-CN public IPs:
        NodeRoute nr_pos;
        nr_pos.dns = nr.dns;
        nr_pos.default_choice = OutboundChoice::Landing;
        nr_pos.landing_policy = "ep-non-cn";
        nr_pos.rules = {Rule{{"geoip:cn"}, OutboundChoice::Landing, "ep-cn"}};
        routed.set_node_route("n-geo-pos", nr_pos);

        auto check_pos = [&](const std::string& host, const std::string& expected_ep) {
            hit_endpoint.clear();
            auto client = std::make_shared<LoopStream>();
            client->close_input();
            Handoff h{"n-geo-pos", "alice", Destination{host, 443, Transport::Tcp}, client};
            assert(routed.dispatch_node(std::move(h), stats));
            assert(hit_endpoint == expected_ep);
        };
        check_pos("223.5.5.5", "ep-cn");
        check_pos("2400:3200::1", "ep-cn");
        check_pos("1.1.1.1", "ep-non-cn");
        check_pos("8.8.8.8", "ep-non-cn");
    }

    std::printf("stats and landing registry tests ok\n");
    return 0;
}
