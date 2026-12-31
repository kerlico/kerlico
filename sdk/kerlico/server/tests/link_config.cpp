#include "kerlico/server/config.hpp"

#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <string>

using namespace kerlico;

namespace {

std::optional<ServerConfig> ok(const std::string& text) {
    std::string error;
    auto cfg = ServerConfig::parse(text, error);
    if (!cfg) {
        std::printf("unexpected parse error: %s\n", error.c_str());
    }
    return cfg;
}

bool rejected(const std::string& text) {
    std::string error;
    return !ServerConfig::parse(text, error).has_value();
}

}  // namespace

int main() {
    // 1. Complete valid link-only + BGP router configuration (`"inbounds": []`).
    {
        auto cfg = ok(R"({
          "landings": {
            "site-c": { "protocol": "mock-landing", "address": "198.51.100.20", "port": 443 }
          },
          "landingPolicies": {
            "cross-region": { "targets": ["site-c"] }
          },
          "defaultLandingPolicy": "cross-region",
          "inbounds": [],
          "links": {
            "from-north": {
              "protocol": "mock-link",
              "mode": "listen",
              "listen": "0.0.0.0",
              "port": 4500,
              "settings": { "linkId": "11223344556677889900aabbccddeeff" }
            },
            "to-east": {
              "protocol": "mock-link",
              "mode": "dial",
              "address": "127.0.0.1",
              "port": 14500,
              "via": "landing:site-c",
              "streams": 4,
              "mtu": 1360,
              "probeIntervalMs": 1000,
              "probeTimeoutMs": 3000,
              "fastFailoverMs": 0,
              "settings": { "linkId": "00112233445566778899aabbccddeeff" }
            },
            "to-west": {
              "protocol": "mock-link",
              "mode": "dial",
              "address": "203.0.113.50",
              "port": 4500,
              "via": "landing",
              "streams": 0,
              "mtu": 1400
            }
          },
          "bgp": {
            "asn": 4200000002,
            "routerId": "10.2.0.1",
            "tun": {
              "enabled": true,
              "name": "utun9",
              "addresses": ["10.2.0.1/32", "fd00:2::1/128"],
              "mtu": 1400
            },
            "networks": ["10.2.0.0/16", "fd00:2::/48"],
            "neighbors": [
              {
                "link": "from-north",
                "remoteAsn": 65001,
                "allowInPrefixes": ["10.1.0.0/16", "0.0.0.0/0"],
                "allowOutPrefixes": []
              },
              {
                "link": "to-east",
                "remoteAsn": 4200000003,
                "allowInPrefixes": [
                  { "prefix": "10.3.0.0/16", "maxLength": 24 },
                  { "prefix": "fd00:3::/48", "maxLength": 64 }
                ],
                "allowOutPrefixes": ["10.1.0.0/16", "10.2.0.0/16", "::/0"],
                "keepaliveSec": 5,
                "holdTimeSec": 15,
                "maxPrefixes": 500,
                "localPref": 200,
                "routeReflectorClient": true,
                "aigp": true,
                "telemetryRouting": true,
                "strictRpf": true,
                "linkCostUs": 2500,
                "nextHopV4": "10.2.0.1",
                "nextHopV6": "fd00:2::1"
              }
            ],
            "listen": "127.0.0.1",
            "listenPort": 1179,
            "externalNeighbors": [
              {
                "address": "127.0.0.2",
                "port": 1179,
                "passive": true,
                "remoteAsn": 65099,
                "allowInPrefixes": ["172.16.0.0/12"],
                "allowOutPrefixes": ["10.2.0.0/16"]
              }
            ]
          }
        })");
        assert(cfg.has_value());
        assert(cfg->nodes.empty());
        assert(cfg->links.size() == 3);

        // JSON object iteration is lexicographical by key: from-north, to-east, to-west.
        const auto& l0 = cfg->links[0];
        assert(l0.name == "from-north");
        assert(l0.mode == LinkMode::Listen);
        assert(l0.listen == "0.0.0.0" && l0.port == 4500);
        assert(!l0.via.has_value());
        assert(l0.streams == 0 && !l0.streams_explicit);
        assert(l0.mtu == 1360);
        assert(l0.probe_interval_ms == 0 && l0.probe_timeout_ms == 0);
        assert(l0.fast_failover_ms == 0 && !l0.fast_failover_explicit);

        const auto& l1 = cfg->links[1];
        assert(l1.name == "to-east");
        assert(l1.mode == LinkMode::Dial);
        assert(l1.address == "127.0.0.1" && l1.port == 14500);
        assert(l1.via == std::optional<std::string>("landing:site-c"));
        assert(l1.streams == 4 && l1.streams_explicit);
        assert(l1.probe_interval_ms == 1000 && l1.probe_timeout_ms == 3000);
        assert(l1.fast_failover_ms == 0 && l1.fast_failover_explicit);

        const auto& l2 = cfg->links[2];
        assert(l2.name == "to-west");
        assert(l2.via == std::optional<std::string>("landing"));
        assert(l2.streams == 0 && l2.streams_explicit);
        assert(l2.mtu == 1400);

        assert(cfg->bgp.has_value());
        assert(cfg->bgp->asn == 4200000002u);
        assert(cfg->bgp->router_id == "10.2.0.1");
        assert(cfg->bgp->tun.enabled);
        assert(cfg->bgp->tun.name == "utun9");
        assert(cfg->bgp->tun.mtu == 1400);
        assert(cfg->bgp->tun.addresses.size() == 2);
        assert(cfg->bgp->networks.size() == 2);
        assert(cfg->bgp->neighbors.size() == 2);

        const auto& n0 = cfg->bgp->neighbors[0];
        assert(n0.keepalive_sec == 0 && n0.hold_time_sec == 0);
        assert(n0.max_prefixes == 2000 && n0.local_pref == 100 && n0.link_cost_us == 1000);
        assert(n0.allow_in_prefixes.size() == 2);
        assert(n0.allow_in_prefixes[0].cidr == "10.1.0.0/16");
        assert(n0.allow_in_prefixes[0].max_length == 16);
        assert(n0.allow_in_prefixes[1].cidr == "0.0.0.0/0");
        assert(n0.allow_in_prefixes[1].max_length == 0);
        assert(n0.allow_out_prefixes.empty());

        const auto& n1 = cfg->bgp->neighbors[1];
        assert(n1.keepalive_sec == 5 && n1.hold_time_sec == 15);
        assert(n1.max_prefixes == 500 && n1.local_pref == 200);
        assert(n1.route_reflector_client && n1.aigp && n1.telemetry_routing && n1.strict_rpf);
        assert(n1.link_cost_us == 2500);
        assert(n1.next_hop_v4 == std::optional<std::string>("10.2.0.1"));
        assert(n1.next_hop_v6 == std::optional<std::string>("fd00:2::1"));
        assert(n1.allow_in_prefixes[0].max_length == 24);
        assert(n1.allow_in_prefixes[1].max_length == 64);

        assert(cfg->bgp->listen == std::optional<std::string>("127.0.0.1"));
        assert(cfg->bgp->listen_port == 1179);
        assert(cfg->bgp->external_neighbors.size() == 1);
        const auto& ext = cfg->bgp->external_neighbors[0];
        assert(ext.passive && ext.keepalive_sec == 60 && ext.hold_time_sec == 180);
    }

    // 2. Link mode, via, address/listen, port collision, streams, MTU, and probe validation.
    assert(rejected(R"({ "inbounds": [], "links": [] })"));
    assert(rejected(R"({ "inbounds": [], "links": { "": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "", "mode": "dial", "address": "1.1.1.1", "port": 4500 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "mesh", "address": "1.1.1.1", "port": 4500 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 0 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 65536 } } })"));

    // Dial link forbids `listen`, requires `address`, and validates `via`.
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "port": 4500 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "listen": "0.0.0.0", "port": 4500 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "via": "landing" } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "via": "landing:missing" } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "via": "native-v4" } } })"));

    // Listen link requires IP literal `listen`, rejects `address` and `via`.
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "listen", "listen": "peer.example.test", "port": 4500 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "listen", "listen": "0.0.0.0", "address": "1.1.1.1", "port": 4500 } } })"));
    assert(rejected(R"({
      "landings": { "s": { "protocol": "m", "address": "1.1.1.1", "port": 443 } },
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "listen", "listen": "0.0.0.0", "via": "landing:s", "port": 4500 } }
    })"));

    // Unique listening binds: exact duplicate, wildcard overlap, api/inbound collision.
    assert(rejected(R"({
      "inbounds": [],
      "links": {
        "a": { "protocol": "p", "mode": "listen", "listen": "127.0.0.1", "port": 4500 },
        "b": { "protocol": "p", "mode": "listen", "listen": "127.0.0.1", "port": 4500 }
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": {
        "a": { "protocol": "p", "mode": "listen", "listen": "0.0.0.0", "port": 4500 },
        "b": { "protocol": "p", "mode": "listen", "listen": "10.0.0.1", "port": 4500 }
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": {
        "a": { "protocol": "p", "mode": "listen", "listen": "0:0:0:0:0:0:0:1", "port": 4500 },
        "b": { "protocol": "p", "mode": "listen", "listen": "::1", "port": 4500 }
      }
    })"));
    assert(rejected(R"({
      "api": { "listen": "127.0.0.1", "port": 4500 },
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "listen", "listen": "0.0.0.0", "port": 4500 } }
    })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "n1", "protocol": "p", "listen": "0.0.0.0", "port": 4500 }],
      "links": { "a": { "protocol": "p", "mode": "listen", "listen": "127.0.0.1", "port": 4500 } }
    })"));
    // Non-overlapping binds (IPv4 + IPv6, or distinct specific IPs) are allowed.
    assert(ok(R"({
      "inbounds": [],
      "links": {
        "a": { "protocol": "p", "mode": "listen", "listen": "10.0.0.1", "port": 4500 },
        "b": { "protocol": "p", "mode": "listen", "listen": "10.0.0.2", "port": 4500 },
        "c": { "protocol": "p", "mode": "listen", "listen": "::1", "port": 4500 }
      }
    })").has_value());

    // Streams (0..16), MTU (1280..9000), probe timers, fastFailoverMs, settings.
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "streams": 17 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "streams": -1 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "mtu": 1279 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "mtu": 9001 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "probeIntervalMs": 0 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "probeTimeoutMs": 3000 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "probeIntervalMs": 3000, "probeTimeoutMs": 3000 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "fastFailoverMs": -5 } } })"));
    assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "settings": [] } } })"));
    assert(ok(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "streams": 16, "mtu": 9000, "probeIntervalMs": 2000 } } })").has_value());

    // 3. BGP ASN, routerId, TUN MTU ceiling, transit-only network origin, and neighbor validation.
    assert(rejected(R"({ "inbounds": [], "bgp": { "asn": 0, "routerId": "10.0.0.1" } })"));
    assert(rejected(R"({ "inbounds": [], "bgp": { "asn": 4294967296, "routerId": "10.0.0.1" } })"));
    assert(rejected(R"({ "inbounds": [], "bgp": { "asn": 65001, "routerId": "0.0.0.0" } })"));
    assert(rejected(R"({ "inbounds": [], "bgp": { "asn": 65001, "routerId": "fd00::1" } })"));

    // Attached TUN MTU ceiling: link MTU must never exceed enabled TUN MTU.
    assert(rejected(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "mtu": 1400 } },
      "bgp": {
        "asn": 65001,
        "routerId": "10.0.0.1",
        "tun": { "enabled": true, "addresses": ["10.0.0.1/32"], "mtu": 1360 }
      }
    })"));

    // Pure transit (`tun.enabled == false`) cannot originate `networks`, but may forward at higher link MTU.
    assert(rejected(R"({
      "inbounds": [],
      "bgp": {
        "asn": 65001,
        "routerId": "10.0.0.1",
        "tun": { "enabled": false },
        "networks": ["10.0.0.0/24"]
      }
    })"));
    assert(ok(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "mtu": 1500 } },
      "bgp": {
        "asn": 65001,
        "routerId": "10.0.0.1",
        "tun": { "enabled": false }
      }
    })").has_value());

    // Invalid TUN CIDR (`/0` or missing mask or out-of-range prefix length).
    assert(rejected(R"({
      "inbounds": [],
      "bgp": { "asn": 65001, "routerId": "10.0.0.1", "tun": { "enabled": true, "addresses": ["0.0.0.0/0"] } }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "bgp": { "asn": 65001, "routerId": "10.0.0.1", "tun": { "enabled": true, "addresses": ["10.0.0.1/33"] } }
    })"));

    // Neighbor link reference, duplicate link neighbor, prefix maxLength, timers, maxPrefixes, telemetryRouting.
    assert(rejected(R"({
      "inbounds": [],
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "neighbors": [{ "link": "missing", "remoteAsn": 65002, "allowInPrefixes": [], "allowOutPrefixes": [] }]
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 } },
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "neighbors": [
          { "link": "a", "remoteAsn": 65002, "allowInPrefixes": [], "allowOutPrefixes": [] },
          { "link": "a", "remoteAsn": 65003, "allowInPrefixes": [], "allowOutPrefixes": [] }
        ]
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 } },
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "neighbors": [{
          "link": "a", "remoteAsn": 65002,
          "allowInPrefixes": [{ "prefix": "10.0.0.0/16", "maxLength": 12 }],
          "allowOutPrefixes": []
        }]
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 } },
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "neighbors": [{
          "link": "a", "remoteAsn": 65002,
          "allowInPrefixes": [{ "prefix": "10.0.0.0/16", "maxLength": 33 }],
          "allowOutPrefixes": []
        }]
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 } },
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "neighbors": [{
          "link": "a", "remoteAsn": 65002,
          "allowInPrefixes": [], "allowOutPrefixes": [],
          "keepaliveSec": 10, "holdTimeSec": 10
        }]
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 } },
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "neighbors": [{
          "link": "a", "remoteAsn": 65002,
          "allowInPrefixes": [], "allowOutPrefixes": [],
          "maxPrefixes": 0
        }]
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 } },
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "neighbors": [{
          "link": "a", "remoteAsn": 65002,
          "allowInPrefixes": [], "allowOutPrefixes": [],
          "telemetryRouting": true
        }]
      }
    })"));

    // External BGP neighbors: passive requires bgp.listen; wildcard/domain address rejected.
    assert(rejected(R"({
      "inbounds": [],
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "externalNeighbors": [{
          "address": "192.0.2.10",
          "passive": true,
          "remoteAsn": 65099,
          "allowInPrefixes": [],
          "allowOutPrefixes": []
        }]
      }
    })"));
    assert(rejected(R"({
      "inbounds": [],
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "externalNeighbors": [{
          "address": "0.0.0.0",
          "remoteAsn": 65099,
          "allowInPrefixes": [],
          "allowOutPrefixes": []
        }]
      }
    })"));
    assert(ok(R"({
      "inbounds": [],
      "bgp": {
        "asn": 65001, "routerId": "10.0.0.1",
        "externalNeighbors": [{
          "address": "192.0.2.10",
          "remoteAsn": 65099,
          "allowInPrefixes": [],
          "allowOutPrefixes": []
        }]
      }
    })").has_value());

    std::printf("server link and bgp config tests ok\n");
    return 0;
}
