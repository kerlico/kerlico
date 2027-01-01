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
                "remoteAsn": 4200000002,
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

    // 4. RFC 9234 `localRole` and `strictRole` validation + Gao-Rexford default `localPref`.
    {
        auto role_cfg = ok(R"({
          "inbounds": [],
          "links": {
            "up":   { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500 },
            "lat":  { "protocol": "p", "mode": "dial", "address": "1.1.1.2", "port": 4500 },
            "down": { "protocol": "p", "mode": "dial", "address": "1.1.1.3", "port": 4500 },
            "over": { "protocol": "p", "mode": "dial", "address": "1.1.1.4", "port": 4500 }
          },
          "bgp": {
            "asn": 65200,
            "routerId": "10.20.0.1",
            "neighbors": [
              { "link": "up",   "remoteAsn": 65100, "localRole": "customer", "strictRole": true, "allowInPrefixes": [], "allowOutPrefixes": [] },
              { "link": "lat",  "remoteAsn": 65201, "localRole": "peer",     "allowInPrefixes": [], "allowOutPrefixes": [] },
              { "link": "down", "remoteAsn": 65300, "localRole": "provider", "allowInPrefixes": [], "allowOutPrefixes": [] },
              { "link": "over", "remoteAsn": 65101, "localRole": "customer", "localPref": 100, "allowInPrefixes": [], "allowOutPrefixes": [] }
            ],
            "externalNeighbors": [
              { "address": "192.0.2.20", "remoteAsn": 65400, "localRole": "rs-client", "strictRole": true, "allowInPrefixes": [], "allowOutPrefixes": [] },
              { "address": "192.0.2.21", "remoteAsn": 65401, "localRole": "rs", "allowInPrefixes": [], "allowOutPrefixes": [] }
            ]
          }
        })");
        assert(role_cfg.has_value());
        assert(role_cfg->bgp->neighbors[0].local_role == std::optional<std::string>("customer"));
        assert(role_cfg->bgp->neighbors[0].strict_role);
        assert(role_cfg->bgp->neighbors[0].local_pref == 50 && !role_cfg->bgp->neighbors[0].local_pref_explicit);
        assert(role_cfg->bgp->neighbors[1].local_pref == 100);
        assert(role_cfg->bgp->neighbors[2].local_pref == 150);
        assert(role_cfg->bgp->neighbors[3].local_pref == 100 && role_cfg->bgp->neighbors[3].local_pref_explicit);
        assert(role_cfg->bgp->external_neighbors[0].local_pref == 100 && role_cfg->bgp->external_neighbors[0].strict_role);
        assert(role_cfg->bgp->external_neighbors[1].local_pref == 150);

        // Unknown role, localRole on iBGP (remoteAsn == asn), and strictRole without localRole:
        assert(rejected(R"({
          "inbounds": [],
          "bgp": {
            "asn": 65200, "routerId": "10.20.0.1",
            "externalNeighbors": [{ "address": "192.0.2.10", "remoteAsn": 65099, "localRole": "tier1", "allowInPrefixes": [], "allowOutPrefixes": [] }]
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "bgp": {
            "asn": 65200, "routerId": "10.20.0.1",
            "externalNeighbors": [{ "address": "192.0.2.10", "remoteAsn": 65200, "localRole": "peer", "allowInPrefixes": [], "allowOutPrefixes": [] }]
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "bgp": {
            "asn": 65200, "routerId": "10.20.0.1",
            "externalNeighbors": [{ "address": "192.0.2.10", "remoteAsn": 65099, "strictRole": true, "allowInPrefixes": [], "allowOutPrefixes": [] }]
          }
        })"));
    }

    // 5. ECMP `maxPaths`, RFC 7911 `addPath`, `routeMaps`, and opt-in `p2pAssist` / `links.<name>.p2p`.
    {
        auto full_cfg = ok(R"({
          "inbounds": [
            { "tag": "s", "protocol": "p", "listen": "127.0.0.1", "port": 1080 }
          ],
          "p2pAssist": {
            "enabled": true,
            "listen": "::",
            "port": 19443,
            "secretFile": "/tmp/p2p.key",
            "waitLeaseMs": 12000,
            "dualStack": true
          },
          "links": {
            "nat-dial": {
              "protocol": "p",
              "mode": "dial",
              "settings": { "linkId": "00112233445566778899aabbccddeeff" },
              "p2p": {
                "assistAddress": "assist.ddns.example.com",
                "assistPort": 19443,
                "secretFile": "/tmp/p2p.key",
                "enableIpv6": true,
                "maxFailures": 3,
                "cooldownMs": 45000
              }
            },
            "nat-listen": {
              "protocol": "p",
              "mode": "listen",
              "p2p": {
                "assistAddress": "203.0.113.10",
                "assistPort": 19443,
                "secretFile": "/tmp/p2p.key",
                "rendezvousId": "fedcba98765432100123456789abcdef",
                "bindAddress": "0.0.0.0",
                "bindPort": 24500,
                "bindAddressV6": "::",
                "bindPortV6": 24500,
                "mappedEndpoints": [
                  "node-b.dynv6.net:24500",
                  "[2001:db8::8]:24500",
                  "198.51.100.8:24500"
                ]
              }
            }
          },
          "bgp": {
            "asn": 65200,
            "routerId": "10.20.0.1",
            "maxPaths": 8,
            "routeMaps": {
              "in-map": [
                { "action": "permit", "communities": ["no-export"], "setLocalPref": 180, "continue": true },
                { "action": "permit", "prependCount": 2 }
              ]
            },
            "neighbors": [
              {
                "link": "nat-dial",
                "remoteAsn": 65201,
                "localRole": "peer",
                "addPath": "both",
                "addPathMax": 8,
                "importPolicy": "in-map",
                "exportPolicy": [
                  { "action": "permit", "setMed": 120, "addLargeCommunities": ["65200:1:1"] }
                ],
                "allowInPrefixes": ["10.0.0.0/8"],
                "allowOutPrefixes": ["10.0.0.0/8"]
              }
            ]
          }
        })");
        assert(full_cfg.has_value());
        assert(full_cfg->p2p_assist.has_value() && full_cfg->p2p_assist->enabled);
        assert(full_cfg->bgp->max_paths == 8);
        assert(full_cfg->bgp->neighbors[0].add_path == bgp::BgpAddPathMode::Both);
        assert(full_cfg->bgp->neighbors[0].add_path_max == 8);
        assert(full_cfg->bgp->neighbors[0].import_policy.has_value());
        assert(full_cfg->bgp->neighbors[0].export_policy.has_value());
        // `nat-dial` inherited `rendezvousId` from `settings.linkId`, and `nat-listen` parsed
        // IPv6 + DDNS `mappedEndpoints`:
        assert(full_cfg->p2p_assist->listen == "::" && full_cfg->p2p_assist->dual_stack);
        for (const auto& l : full_cfg->links) {
            if (l.name == "nat-dial") {
                assert(l.p2p.has_value() &&
                       l.p2p->rendezvous_id_hex == "00112233445566778899aabbccddeeff" &&
                       l.p2p->enable_ipv6 &&
                       l.p2p->max_consecutive_failures == 3 &&
                       l.p2p->cooldown_ms == 45000);
            } else if (l.name == "nat-listen") {
                assert(l.p2p.has_value() &&
                       l.p2p->bind_address_v6 == "::" &&
                       l.p2p->bind_port_v6 == 24500 &&
                       l.p2p->mapped_endpoints.size() == 3 &&
                       l.p2p->mapped_endpoints[0] == "node-b.dynv6.net:24500");
            }
        }

        // Dual-stack `p2pAssist` (`listen: "::"`, `dualStack: true`) ALSO claims IPv4 `0.0.0.0:port`,
        // so an IPv4 inbound on the same port MUST be rejected unless `dualStack: false`:
        assert(rejected(R"({
          "inbounds": [{ "tag": "s4", "protocol": "p", "listen": "127.0.0.1", "port": 19443 }],
          "p2pAssist": { "enabled": true, "listen": "::", "port": 19443, "secretFile": "/tmp/k", "dualStack": true }
        })"));
        assert(ok(R"({
          "inbounds": [{ "tag": "s4", "protocol": "p", "listen": "127.0.0.1", "port": 19443 }],
          "p2pAssist": { "enabled": true, "listen": "::", "port": 19443, "secretFile": "/tmp/k", "dualStack": false }
        })").has_value());

        // Rejections for invalid `bindAddressV6`, invalid `mappedEndpoints` (unbracketed IPv6,
        // port 0, >4 entries), and out-of-range `cooldownMs`:
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "bad-v6": {
              "protocol": "p", "mode": "dial",
              "p2p": {
                "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k",
                "rendezvousId": "00112233445566778899aabbccddeeff",
                "bindAddressV6": "0.0.0.0"
              }
            }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "bad-map": {
              "protocol": "p", "mode": "listen",
              "p2p": {
                "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k",
                "rendezvousId": "00112233445566778899aabbccddeeff",
                "mappedEndpoints": ["2001:db8::1:24500"]
              }
            }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "too-many-map": {
              "protocol": "p", "mode": "listen",
              "p2p": {
                "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k",
                "rendezvousId": "00112233445566778899aabbccddeeff",
                "mappedEndpoints": ["a.test:1", "b.test:2", "c.test:3", "d.test:4", "e.test:5"]
              }
            }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "bad-cd": {
              "protocol": "p", "mode": "dial",
              "p2p": {
                "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k",
                "rendezvousId": "00112233445566778899aabbccddeeff",
                "cooldownMs": 100
              }
            }
          }
        })"));

        // Rejections: p2pAssist colliding with inbound port, unknown routeMap name,
        // maxPaths > 64, deny rule with mutations, and p2p link combined with `via`:
        assert(rejected(R"({
          "inbounds": [{ "tag": "s", "protocol": "p", "listen": "0.0.0.0", "port": 19443 }],
          "p2pAssist": { "enabled": true, "listen": "127.0.0.1", "port": 19443, "secretFile": "/tmp/k" }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "bgp": {
            "asn": 65200, "routerId": "10.20.0.1", "maxPaths": 65
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "bgp": {
            "asn": 65200, "routerId": "10.20.0.1",
            "externalNeighbors": [{
              "address": "192.0.2.10", "remoteAsn": 65099,
              "importPolicy": "missing-map",
              "allowInPrefixes": [], "allowOutPrefixes": []
            }]
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "bgp": {
            "asn": 65200, "routerId": "10.20.0.1",
            "routeMaps": {
              "bad": [{ "action": "deny", "setLocalPref": 200 }]
            }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "landings": { "e1": { "protocol": "p", "address": "1.2.3.4", "port": 443 } },
          "links": {
            "bad-p2p": {
              "protocol": "p", "mode": "dial", "via": "landing:e1",
              "p2p": {
                "assistAddress": "1.2.3.4", "assistPort": 19443,
                "secretFile": "/tmp/k", "rendezvousId": "00112233445566778899aabbccddeeff"
              }
            }
          }
        })"));

        // Link reliability (`links.<name>.reliability`) parsing and validation.
        auto rel_cfg = ok(R"({
          "inbounds": [],
          "links": {
            "rel-default": {
              "protocol": "p", "mode": "dial", "address": "1.2.3.4", "port": 4500,
              "reliability": {}
            },
            "rel-custom": {
              "protocol": "p", "mode": "dial", "address": "1.2.3.4", "port": 4501,
              "reliability": {
                "enabled": true,
                "mode": "fec",
                "windowMs": 5,
                "flushMs": 2,
                "jitterBufferMs": 1,
                "dataShards": 6,
                "parityShards": 2,
                "smallPacketBytes": 300,
                "stripeLandings": false
              }
            },
            "rel-off": {
              "protocol": "p", "mode": "listen", "listen": "127.0.0.1", "port": 4502,
              "reliability": { "mode": "off" }
            }
          }
        })");
        // `nlohmann::json` orders object keys lexicographically:
        //   links[0] = "rel-custom", links[1] = "rel-default", links[2] = "rel-off".
        assert(rel_cfg.has_value() && rel_cfg->links.size() == 3);
        assert(rel_cfg->links[0].name == "rel-custom");
        assert(rel_cfg->links[0].reliability.has_value());
        assert(rel_cfg->links[0].reliability->mode == LinkReliabilityMode::Fec);
        assert(rel_cfg->links[0].reliability->data_shards == 6);
        assert(rel_cfg->links[0].reliability->parity_shards == 2);
        assert(rel_cfg->links[0].reliability->jitter_buffer_ms == 1);
        assert(rel_cfg->links[0].reliability->small_packet_bytes == 300);
        assert(!rel_cfg->links[0].reliability->stripe_landings);

        assert(rel_cfg->links[1].name == "rel-default");
        assert(rel_cfg->links[1].reliability.has_value());
        assert(rel_cfg->links[1].reliability->enabled);
        assert(rel_cfg->links[1].reliability->mode == LinkReliabilityMode::Adaptive);
        assert(rel_cfg->links[1].reliability->window_ms == 5);
        assert(rel_cfg->links[1].reliability->flush_ms == 2);
        assert(rel_cfg->links[1].reliability->stripe_landings);

        assert(rel_cfg->links[2].name == "rel-off");
        assert(rel_cfg->links[2].reliability.has_value());
        assert(!rel_cfg->links[2].reliability->enabled);
        assert(rel_cfg->links[2].reliability->mode == LinkReliabilityMode::Off);

        // Invalid reliability settings fail closed at config validation.
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": [] } } })"));
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": { "unknown": 1 } } } })"));
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": { "enabled": true, "mode": "off" } } } })"));
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": { "windowMs": 0 } } } })"));
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": { "windowMs": 4, "flushMs": 5 } } } })"));
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": { "windowMs": 3, "jitterBufferMs": 4 } } } })"));
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": { "dataShards": 1 } } } })"));
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "reliability": { "parityShards": 5 } } } })"));
    }

    // 7. Built-in BGP port forwarding (`forwards`): single port, discrete port list,
    //    and contiguous `"start-end"` port ranges bypassing entry TUN.
    {
        // Valid entry router with single port, discrete list (`fixed`), and contiguous
        // port range `"20000-20099"` (`same` and `offset`) in `forwards`, inferring local
        // IPv4 `10.10.0.1` and IPv6 `fd10::1` from `bgp.networks` (or `bgp.tun.addresses`).
        auto entry_cfg = ok(R"({
          "inbounds": [],
          "forwards": [
            {
              "tag": "fwd-single",
              "listen": "127.0.0.1",
              "ports": 18080,
              "transport": "tcp",
              "target": "10.30.0.1",
              "targetPort": 80
            },
            {
              "tag": "fwd-single-udp-same-port",
              "listen": "127.0.0.1",
              "ports": "18080",
              "transport": "udp",
              "target": "10.30.0.1"
            },
            {
              "tag": "fwd-multi-fixed",
              "listen": "127.0.0.1",
              "ports": [18443, 19443],
              "transport": "both",
              "target": "[fd30::1]",
              "targetPort": 443,
              "targetPortMode": "fixed"
            },
            {
              "tag": "fwd-range-same",
              "listen": "127.0.0.1",
              "ports": [19000, "20000-20099"],
              "transport": "both",
              "target": "10.30.0.1"
            },
            {
              "tag": "fwd-range-offset",
              "listen": "127.0.0.1",
              "ports": "21000-21049",
              "transport": "tcp",
              "target": "10.30.0.1",
              "targetPort": 31000
            }
          ],
          "links": {
            "to-core": { "protocol": "p", "mode": "dial", "address": "198.51.100.2", "port": 14600 }
          },
          "bgp": {
            "asn": 65101,
            "routerId": "10.10.0.1",
            "networks": ["10.10.0.1/32", "fd10::1/128"],
            "neighbors": [
              {
                "link": "to-core",
                "remoteAsn": 65102,
                "allowInPrefixes": ["10.30.0.0/16", "fd30::/48"],
                "allowOutPrefixes": ["10.10.0.1/32", "fd10::/48"]
              }
            ]
          }
        })");
        assert(entry_cfg.has_value());
        assert(entry_cfg->forwards.size() == 5);
        assert(entry_cfg->forwards[0].map_target_port(18080) == 80);
        assert(entry_cfg->forwards[1].map_target_port(18080) == 18080);
        assert(entry_cfg->forwards[2].target == "fd30::1");
        assert(entry_cfg->forwards[2].map_target_port(18443) == 443);
        assert(entry_cfg->forwards[2].map_target_port(19443) == 443);
        assert(entry_cfg->forwards[3].map_target_port(20042) == 20042);
        assert(entry_cfg->forwards[4].map_target_port(21000) == 31000);
        assert(entry_cfg->forwards[4].map_target_port(21049) == 31049);

        // Also valid when `bgp.tun.enabled` is `true` and local addresses come from `tun.addresses`.
        assert(ok(R"({
          "inbounds": [],
          "forwards": [
            { "tag": "fwd-tun-host", "listen": "127.0.0.1", "ports": 18081, "target": "10.30.0.1", "targetPort": 8080 }
          ],
          "bgp": {
            "asn": 65101,
            "routerId": "10.10.0.1",
            "tun": { "enabled": true, "addresses": ["10.10.0.1/32"] },
            "networks": ["10.10.0.1/32"]
          }
        })").has_value());

        // Reject missing BGP, missing local BGP address, unknown `"overlay"` outbound, and port collisions.
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": 8080, "target": "10.2.0.1" }]
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": 8080, "target": "10.2.0.1" }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1" }
        })"));
        assert(rejected(R"({
          "inbounds": [{ "tag": "n1", "protocol": "p", "listen": "127.0.0.1", "port": 1080, "outbound": "overlay" }]
        })"));
        // Port forward colliding with inbound port.
        assert(rejected(R"({
          "inbounds": [{ "tag": "n1", "protocol": "p", "listen": "127.0.0.1", "port": 20010 }],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": "20000-20020", "target": "10.2.0.1" }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
        // Overlapping ranges in `forwards`.
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [
            { "tag": "f1", "listen": "127.0.0.1", "ports": "20000-20020", "transport": "tcp", "target": "10.2.0.1" },
            { "tag": "f2", "listen": "0.0.0.0", "ports": "20020-20030", "transport": "both", "target": "10.2.0.1" }
          ],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
        // Loopback target, IPv6 target without local IPv6 BGP address, and targetPort overflow.
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": 8080, "target": "127.0.0.1" }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": 8080, "target": "fd02::1" }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": "20000-20010", "target": "10.2.0.1", "targetPort": 65530 }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
    }

    // 8. Top-level `processName` masking and listener link `allowFrom` source-IP / CIDR whitelist.
    {
        auto hardened = ok(R"({
          "processName": "rpc-syncd",
          "inbounds": [],
          "links": {
            "peer-in": {
              "protocol": "p",
              "mode": "listen",
              "listen": "0.0.0.0",
              "port": 18443,
              "allowFrom": ["203.0.113.10", "198.51.100.5/24", "2001:db8::/32"]
            }
          }
        })");
        assert(hardened.has_value());
        assert(hardened->process_name == std::optional<std::string>("rpc-syncd"));
        assert(hardened->links.size() == 1);
        assert(hardened->links[0].allow_from.size() == 3);
        assert(hardened->links[0].allow_from[0] == "203.0.113.10/32");
        assert(hardened->links[0].allow_from[1] == "198.51.100.0/24");
        assert(hardened->links[0].allow_from[2] == "2001:db8::/32");

        // Reject invalid `processName` (empty, slash, whitespace) and invalid `allowFrom` (dial mode, empty, bad IP).
        assert(rejected(R"({ "processName": "", "inbounds": [] })"));
        assert(rejected(R"({ "processName": "usr/bin/rpc", "inbounds": [] })"));
        assert(rejected(R"({ "processName": "rpc daemon", "inbounds": [] })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": { "d": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "allowFrom": ["1.1.1.1"] } }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": { "l": { "protocol": "p", "mode": "listen", "listen": "0.0.0.0", "port": 4500, "allowFrom": [] } }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": { "l": { "protocol": "p", "mode": "listen", "listen": "0.0.0.0", "port": 4500, "allowFrom": ["not-an-ip"] } }
        })"));
    }

    // 9. P2P IPv6 `listen` / `bindAddress` validation and `::ffff:` IPv4-mapped bogon handling.
    {
        // P2P listen link with IPv6 `listen` populates `bind_address_v6` / `bind_port_v6`
        // rather than passing an IPv6 string in `bind_address` that would fall back to `0.0.0.0`.
        auto p2p_v6 = ok(R"({
          "inbounds": [],
          "links": {
            "v6-listen": {
              "protocol": "p",
              "mode": "listen",
              "listen": "::1",
              "port": 24600,
              "p2p": {
                "assistAddress": "2001:db8::10",
                "assistPort": 19443,
                "secretFile": "/tmp/p2p.key",
                "rendezvousId": "00112233445566778899aabbccddeeff"
              }
            }
          }
        })");
        assert(p2p_v6.has_value() && p2p_v6->links.size() == 1);
        assert(p2p_v6->links[0].listen == "::1");
        assert(p2p_v6->links[0].p2p.has_value());
        assert(p2p_v6->links[0].p2p->bind_address_v6 == "::1");
        assert(p2p_v6->links[0].p2p->bind_port_v6 == 24600);
        assert(p2p_v6->links[0].p2p->bind_address == "127.0.0.1");

        // Reject IPv6 string in `p2p.bindAddress` (must use `bindAddressV6`) and IPv6 `listen`
        // when `p2p.enableIpv6` is `false`.
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "bad-b4": {
              "protocol": "p", "mode": "dial",
              "p2p": {
                "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k",
                "rendezvousId": "00112233445566778899aabbccddeeff",
                "bindAddress": "2001:db8::1"
              }
            }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "bad-v6-disabled": {
              "protocol": "p", "mode": "listen", "listen": "::1", "port": 24600,
              "p2p": {
                "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k",
                "rendezvousId": "00112233445566778899aabbccddeeff",
                "enableIpv6": false
              }
            }
          }
        })"));

        // Reject `::ffff:` IPv4-mapped bogons across peers, targets, and IPv6-only fields,
        // and catch collisions when `::ffff:127.0.0.1` overlaps IPv4 `0.0.0.0` / `127.0.0.1`.
        assert(rejected(R"({
          "inbounds": [],
          "bgp": {
            "asn": 65001, "routerId": "10.0.0.1",
            "externalNeighbors": [{
              "address": "::ffff:0.0.0.0", "remoteAsn": 65002,
              "allowInPrefixes": [], "allowOutPrefixes": []
            }]
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": { "a": { "protocol": "p", "mode": "dial", "address": "1.2.3.4", "port": 4500 } },
          "bgp": {
            "asn": 65001, "routerId": "10.0.0.1",
            "neighbors": [{
              "link": "a", "remoteAsn": 65002, "nextHopV6": "::ffff:0.0.0.0",
              "allowInPrefixes": [], "allowOutPrefixes": []
            }]
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": 8080, "target": "::ffff:127.0.0.1" }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "forwards": [{ "tag": "f1", "listen": "127.0.0.1", "ports": 8080, "target": "::ffff:169.254.1.1" }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
        assert(rejected(R"({
          "api": { "listen": "::ffff:127.0.0.1", "port": 18080 },
          "inbounds": [{ "tag": "n1", "protocol": "p", "listen": "0.0.0.0", "port": 18080 }]
        })"));
        // Dual-stack `p2pAssist` (`::` + `dualStack: true`) collides with `0.0.0.0` `forwards` TCP.
        assert(rejected(R"({
          "inbounds": [],
          "p2pAssist": { "enabled": true, "listen": "0:0:0:0:0:0:0:0", "port": 19443, "secretFile": "/tmp/k", "dualStack": true },
          "forwards": [{ "tag": "f1", "listen": "0.0.0.0", "ports": "19440-19450", "transport": "tcp", "target": "10.2.0.1" }],
          "bgp": { "asn": 65001, "routerId": "10.0.0.1", "networks": ["10.0.0.1/32"] }
        })"));
    }

    // 10. Symmetric `both` link mode, default mode inference, and `listenPort`.
    {
        // Omitting `mode` infers `both` when both `listen` and `address` are present,
        // `dial` when only `address` is present, and `listen` when only `listen` is present.
        auto inferred = ok(R"({
          "landings": {
            "relay": { "protocol": "mock-landing", "address": "198.51.100.30", "port": 443 }
          },
          "inbounds": [],
          "links": {
            "a-both-same-port": {
              "protocol": "p",
              "listen": "0.0.0.0",
              "address": "203.0.113.10",
              "port": 4500,
              "allowFrom": ["203.0.113.10"]
            },
            "b-both-split-port": {
              "protocol": "p",
              "mode": "both",
              "listen": "127.0.0.1",
              "listenPort": 14501,
              "address": "127.0.0.1",
              "port": 14502,
              "via": "landing:relay"
            },
            "c-dial-inferred": {
              "protocol": "p",
              "address": "203.0.113.20",
              "port": 4500
            },
            "d-listen-inferred": {
              "protocol": "p",
              "listen": "127.0.0.1",
              "listenPort": 14503
            }
          }
        })");
        assert(inferred.has_value() && inferred->links.size() == 4);
        assert(inferred->links[0].mode == LinkMode::Both);
        assert(inferred->links[0].port == 4500 && inferred->links[0].listen_port == 4500);
        assert(inferred->links[0].allow_from.size() == 1);
        assert(inferred->links[1].mode == LinkMode::Both);
        assert(inferred->links[1].listen == "127.0.0.1" && inferred->links[1].listen_port == 14501);
        assert(inferred->links[1].address == "127.0.0.1" && inferred->links[1].port == 14502);
        assert(inferred->links[1].via == std::optional<std::string>("landing:relay"));
        assert(inferred->links[2].mode == LinkMode::Dial);
        assert(inferred->links[2].port == 4500 && inferred->links[2].listen_port == 0);
        assert(inferred->links[3].mode == LinkMode::Listen);
        assert(inferred->links[3].port == 14503 && inferred->links[3].listen_port == 14503);

        // Missing mode with neither `address` nor `listen` is rejected.
        assert(rejected(R"({ "inbounds": [], "links": { "a": { "protocol": "p", "port": 4500 } } })"));
        // P2P links reject `both` and require explicit `dial` or `listen`.
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "a": {
              "protocol": "p",
              "mode": "both",
              "listen": "0.0.0.0",
              "address": "203.0.113.10",
              "port": 4500,
              "p2p": { "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k", "rendezvousId": "00112233445566778899aabbccddeeff" }
            }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "a": {
              "protocol": "p",
              "address": "203.0.113.10",
              "port": 4500,
              "p2p": { "assistAddress": "1.2.3.4", "assistPort": 19443, "secretFile": "/tmp/k", "rendezvousId": "00112233445566778899aabbccddeeff" }
            }
          }
        })"));
        // `both` rejects self-dialing its own literal listen IP and port, and rejects bind collisions.
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "self": { "protocol": "p", "mode": "both", "listen": "127.0.0.1", "address": "127.0.0.1", "port": 4500 }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "a": { "protocol": "p", "mode": "both", "listen": "0.0.0.0", "address": "203.0.113.10", "port": 4500 },
            "b": { "protocol": "p", "mode": "listen", "listen": "127.0.0.1", "port": 4500 }
          }
        })"));
        // `dial` rejects `listenPort`; `listen` rejects conflicting `port` and `listenPort`.
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "a": { "protocol": "p", "mode": "dial", "address": "1.1.1.1", "port": 4500, "listenPort": 4500 }
          }
        })"));
        assert(rejected(R"({
          "inbounds": [],
          "links": {
            "a": { "protocol": "p", "mode": "listen", "listen": "127.0.0.1", "port": 4500, "listenPort": 4501 }
          }
        })"));
    }

    std::printf("server link and bgp config tests ok\n");
    return 0;
}
