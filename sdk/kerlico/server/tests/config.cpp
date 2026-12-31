#include "kerlico/server/config.hpp"
#include <cassert>
#include <cstdio>

using namespace kerlico;

static std::optional<ServerConfig> ok(const std::string& text) {
    std::string error;
    auto config = ServerConfig::parse(text, error);
    if (!config) printf("parse error: %s\n", error.c_str());
    return config;
}

static bool rejected(const std::string& text) {
    std::string error;
    return !ServerConfig::parse(text, error).has_value();
}

int main() {
    // Full valid document: two landings, one policy, one node with rules.
    {
        auto config = ok(R"({
          "landings": {
            "hk-a": { "protocol": "mock", "address": "203.0.113.10", "port": 1080,
                      "settings": { "user": "u", "pass": "p" } },
            "us-b": { "protocol": "other", "address": "198.51.100.5", "port": 443 }
          },
          "landingPolicies": { "pool": { "targets": ["hk-a", "us-b"] } },
          "defaultLandingPolicy": "pool",
          "inbounds": [{
            "tag": "n1", "protocol": "mock", "listen": "0.0.0.0", "port": 1080,
            "outbound": "default",
            "rules": [
              { "domain": ["example.com"], "outbound": "landing:pool" },
              { "domain": ["other.test"], "outbound": "landing:hk-a" },
              { "domain": ["native.test"], "outbound": "native-v4" }
            ]
          }]
        })");
        assert(config.has_value());
        assert(config->landing_endpoints.size() == 2);
        assert(config->landing_policies.size() == 1);
        assert(config->default_landing_policy == "pool");
        assert(config->nodes.size() == 1);
        assert(config->nodes[0].rules.size() == 3);
        assert(config->nodes[0].rules[0].choice == OutboundChoice::Landing);
        assert(config->nodes[0].rules[0].landing_name == "pool");
        assert(config->nodes[0].rules[1].landing_name == "hk-a");
        assert(config->nodes[0].rules[2].choice == OutboundChoice::NativeV4);
    }

    // Access control: a node granting a restricted list cannot use others.
    assert(rejected(R"({
      "landings": { "a": { "protocol": "mock", "address": "1.1.1.1", "port": 1 },
                     "b": { "protocol": "mock", "address": "1.1.1.2", "port": 1 } },
      "landingPolicies": { "pool": { "targets": ["a", "b"] } },
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 1080,
                     "landingAccess": ["a"],
                     "rules": [{ "domain": ["x"], "outbound": "landing:b" }] }]
    })"));

    assert(ok(R"({
      "landings": { "a": { "protocol": "mock", "address": "1.1.1.1", "port": 1 },
                     "b": { "protocol": "mock", "address": "1.1.1.2", "port": 1 } },
      "landingPolicies": { "pool": { "targets": ["a", "b"] } },
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 1080,
                     "landingAccess": ["a"],
                     "rules": [{ "domain": ["x"], "outbound": "landing:a" }] }]
    })").has_value());

    // An empty landingAccess forbids all landing rules.
    assert(rejected(R"({
      "landings": { "a": { "protocol": "mock", "address": "1.1.1.1", "port": 1 } },
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 1080,
                     "landingAccess": [],
                     "rules": [{ "domain": ["x"], "outbound": "landing" }] }]
    })"));

    // Rules and node defaults must resolve bare landing references at startup.
    assert(rejected(R"({
      "inbounds": [{"tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                    "rules": [{"domain": ["example.org"], "outbound": "landing"}]}]
    })"));
    assert(ok(R"({
      "landings": {"a": {"protocol": "mock", "address": "203.0.113.10", "port": 1080}},
      "landingPolicies": {"pool": {"targets": ["a"]}},
      "defaultLandingPolicy": "pool",
      "inbounds": [{"tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                    "landingAccess": ["pool"],
                    "rules": [{"domain": ["example.org"], "outbound": "landing"}]}]
    })"));
    assert(rejected(R"({
      "landings": {"a": {"protocol": "mock", "address": "203.0.113.10", "port": 1080}},
      "landingPolicies": {"pool": {"targets": ["a"]}},
      "inbounds": [{"tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                    "landingPolicy": "pool", "landingAccess": ["a"]}]
    })"));

    // A named default exit does not supply a policy for bare landing rules.
    assert(rejected(R"({
      "landings": {"a": {"protocol": "mock", "address": "203.0.113.10", "port": 1080}},
      "inbounds": [{"tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                    "outbound": "landing:a",
                    "rules": [{"domain": ["example.org"], "outbound": "landing"}]}]
    })"));
    {
        auto config = ok(R"({
          "landings": {
            "a": {"protocol": "mock", "address": "203.0.113.10", "port": 1080},
            "b": {"protocol": "mock", "address": "203.0.113.11", "port": 1080}
          },
          "landingPolicies": {"pool": {"targets": ["b"]}, "global": {"targets": ["a", "b"]}},
          "defaultLandingPolicy": "global",
          "inbounds": [
            {"tag": "first", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
             "outbound": "landing:a", "landingPolicy": "pool",
             "rules": [{"domain": ["example.org"], "outbound": "landing"}]},
            {"tag": "second", "protocol": "mock", "listen": "127.0.0.1", "port": 1081,
             "outbound": "landing:b",
             "rules": [{"domain": ["example.org"], "outbound": "landing"}]}
          ]
        })");
        assert(config && config->nodes.size() == 2);
        assert(config->nodes[0].landing_policy == "a");
        assert(config->nodes[1].landing_policy == "b");
        assert(config->nodes[0].rules.at(0).landing_name == "pool");
        assert(config->nodes[1].rules.at(0).landing_name == "global");
    }

    // An empty inbounds array is valid: a server can start as landing-only.
    {
        std::string error;
        assert(ServerConfig::parse(R"({ "inbounds": [] })", error).has_value());
    }
    assert(rejected(R"({ "inbounds": [{}] })"));
    // The parser checks the settings shape and leaves its contents to the module.
    {
        auto config = ok(R"({
          "inbounds": [{ "tag": "a", "protocol": "mock", "listen": "127.0.0.1",
                         "port": 1080, "settings": { "mode": "custom" } }]
        })");
        assert(config && config->nodes.size() == 1);
        assert(config->nodes[0].protocol == "mock");
        assert(config->nodes[0].settings_json == R"({"mode":"custom"})");
        assert(rejected(R"({
          "inbounds": [{ "tag": "a", "protocol": "mock", "listen": "127.0.0.1",
                         "port": 1080, "settings": [] }]
        })"));
    }
    assert(rejected(R"({
      "landings": { "a": { "protocol": "mock", "address": "1.1.1.1", "port": 1 } },
      "landingPolicies": { "a": { "targets": ["a"] } },
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 1 }]
    })"));  // policy name collides with endpoint name
    assert(rejected(R"({
      "landings": { "a": { "protocol": "mock", "address": "1.1.1.1", "port": 1 } },
      "landingPolicies": { "pool": { "targets": ["missing"] } },
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 1 }]
    })"));
    assert(rejected(R"({
      "landingPolicies": { "pool": { "targets": [] } },
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 1 }]
    })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 1 },
                   { "tag": "n", "protocol": "mock", "listen": "0.0.0.0", "port": 2 }]
    })"));  // duplicate tag
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "10.0.0.1", "port": 1 }]
    })"));  // Only wildcard and loopback addresses are accepted.

    // Default node outbound and rule defaults.
    {
        auto config = ok(R"({
          "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "::", "port": 1080 }]
        })");
        assert(config.has_value());
        assert(config->nodes[0].outbound == "default");
        assert(config->nodes[0].rules.empty());
        assert(config->nodes[0].accounts_json.empty());
    }

    // Malformed or empty rules (zero known matchers, unknown keys, non-array or empty matchers).
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                     "rules": [{ "outbound": "native-v4" }] }]
    })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                     "rules": [{ "domains": ["example.com"], "outbound": "native-v4" }] }]
    })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                     "rules": [{ "domain": "example.com", "outbound": "native-v4" }] }]
    })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                     "rules": [{ "domain": [], "outbound": "native-v4" }] }]
    })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "mock", "listen": "127.0.0.1", "port": 1080,
                     "rules": [{ "domain": [""], "outbound": "native-v4" }] }]
    })"));

    // Wildcard vs specific-IP port collisions on the same transport across inbounds, api, and dns.
    assert(rejected(R"({
      "inbounds": [
        { "tag": "n1", "protocol": "mock", "listen": "0.0.0.0", "port": 1080 },
        { "tag": "n2", "protocol": "mock", "listen": "127.0.0.1", "port": 1080 }
      ]
    })"));
    assert(rejected(R"({
      "inbounds": [
        { "tag": "n1", "protocol": "mock", "listen": "::", "port": 1080 },
        { "tag": "n2", "protocol": "mock", "listen": "::1", "port": 1080 }
      ]
    })"));
    assert(rejected(R"({
      "api": { "listen": "127.0.0.1", "port": 1080 },
      "inbounds": [{ "tag": "n1", "protocol": "mock", "listen": "0.0.0.0", "port": 1080 }]
    })"));
    assert(rejected(R"({
      "dns": { "listen": "0.0.0.0", "port": 5353 },
      "api": { "listen": "127.0.0.1", "port": 5353 },
      "inbounds": []
    })"));
    assert(rejected(R"({
      "dns": { "listen": "0.0.0.0", "port": 5353 },
      "inbounds": [{ "tag": "u1", "protocol": "mock", "listen": "127.0.0.1", "port": 5353,
                     "settings": { "transport": "udp" } }]
    })"));
    // Different transports (TCP vs UDP) or different address families (IPv4 vs IPv6) do not collide.
    assert(ok(R"({
      "api": { "listen": "127.0.0.1", "port": 1080 },
      "inbounds": [
        { "tag": "u4", "protocol": "mock", "listen": "0.0.0.0", "port": 1080,
          "settings": { "transport": "udp" } },
        { "tag": "t6", "protocol": "mock", "listen": "::", "port": 1080 }
      ]
    })").has_value());

    std::printf("server config tests ok\n");
    return 0;
}
