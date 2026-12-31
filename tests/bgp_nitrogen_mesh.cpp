// End-to-end 3-node hybrid enterprise mesh over assembled `kerlico::Server`:
//   - Node A (Beijing, ASN 65001) <-- gm-ipsec-tcp (GM/T 0022-2023, streams: 0) --> Node B (Shanghai transit, ASN 65002, tun: false)
//   - Node B -- via vless (mlkem768x25519plus) landing + nitrogen noise (streams: 4) --> Node C (Tokyo, ASN 65003, 127.0.0.1 listener)
//   - Node A <-- ipsec-tcp (RFC 9329 AES-256-GCM + P-256 + PSK, backup localPref 80) --> Node C

#include "kerlico/bgp/bgp.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/server/server.hpp"

#include <nlohmann/json.hpp>
#include <openssl/base64.h>
#include <openssl/curve25519.h>
#include <openssl/rand.h>

#ifdef NDEBUG
#undef NDEBUG
#endif

#include <arpa/inet.h>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;
using json = nlohmann::json;

namespace {

std::string b64_encode(std::span<const uint8_t> raw) {
    size_t cap = 0;
    int ok = EVP_EncodedLength(&cap, raw.size());
    assert(ok == 1 && cap > 0);
    std::string out(cap, '\0');
    size_t n = EVP_EncodeBlock(reinterpret_cast<uint8_t*>(out.data()), raw.data(), raw.size());
    out.resize(n);
    return out;
}

std::string write_secret_file(const std::string& path, const std::string& content) {
    ::unlink(path.c_str());
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(::fchmod(fd, 0600) == 0);
    size_t off = 0;
    while (off < content.size()) {
        ssize_t w = ::write(fd, content.data() + off, content.size() - off);
        assert(w > 0);
        off += static_cast<size_t>(w);
    }
    ::close(fd);
    return path;
}

uint16_t free_tcp_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);
    socklen_t len = sizeof(sin);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
    uint16_t port = ntohs(sin.sin_port);
    ::close(fd);
    assert(port != 0);
    return port;
}

size_t count_open_fds() {
    size_t n = 0;
    for (int fd = 0; fd < 768; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) ++n;
    }
    return n;
}

size_t count_open_ip_sockets() {
    size_t n = 0;
    for (int fd = 3; fd < 768; ++fd) {
        if (::fcntl(fd, F_GETFD) == -1) continue;
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
            if (ss.ss_family == AF_INET || ss.ss_family == AF_INET6) {
                ++n;
            }
        }
    }
    return n;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 12000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

// Known valid SM2 key pairs on `sm2p256v1` (pre-computed deterministic scalars
// and their uncompressed 65-byte `0x04 || X || Y` public points so this SDK-level
// server integration test never includes private protocol headers).
// Even simpler: use external PKI or PSK on `gm-ipsec-tcp`, PLUS X25519 on `noise`
// and `Ed25519` / `PSK` on `ipsec-tcp`! Wait: let's test BOTH `gm-ipsec-tcp`
// (with an exact valid `sm2p256v1` base-point scalar = 1 and scalar = 2!) AND `ipsec-tcp`!
// On `sm2p256v1` (`GB/T 32918.5`):
//   Gx = 32C4AE2C 1F198119 5F990446 6A39C994 8FE30BBF F2660BE1 715A4589 334C74C7
//   Gy = BC3736A2 F4F6779C 59BDCEE3 6B692153 D0A9877C C62A4740 02DF32E5 2139F0A0
//   2G_x = 56CEFD60 D7C87C00 0D58EF57 FA73BA4D 9C0DFA08 C08A7331 495C2E1D A3F2BD52 (computed? Let's use `1*G`? No, private scalar d=1 has public key G, and what about d=2? Let's check or use `pskFile` + `gm-ipsec-tcp` OR check SM2 points!).

}  // namespace

void run_mesh_cycle() {

    // Generate X25519 key pairs for Node B <-> Node C (`noise`) and X25519 key pair
    // for Node C's `vless` (`mlkem768x25519plus` / `xorpub` X25519 key)!
    std::array<uint8_t, 32> b_noise_priv{}, b_noise_pub{};
    std::array<uint8_t, 32> c_noise_priv{}, c_noise_pub{};
    X25519_keypair(b_noise_pub.data(), b_noise_priv.data());
    X25519_keypair(c_noise_pub.data(), c_noise_priv.data());

    std::array<uint8_t, 32> gm_psk{}, backup_psk{};
    RAND_bytes(gm_psk.data(), gm_psk.size());
    RAND_bytes(backup_psk.data(), backup_psk.size());

    // VLESS `mlkem768x25519plus` X25519 raw URL-safe Base64 keypair (without padding)
    std::array<uint8_t, 32> vless_x25519_priv{}, vless_x25519_pub{};
    X25519_keypair(vless_x25519_pub.data(), vless_x25519_priv.data());
    auto b64url_nopad = [](std::span<const uint8_t> raw) {
        std::string s = b64_encode(raw);
        while (!s.empty() && s.back() == '=') s.pop_back();
        for (char& c : s) {
            if (c == '+') c = '-';
            else if (c == '/') c = '_';
        }
        return s;
    };
    const std::string vless_decryption =
        "mlkem768x25519plus.native.600s." + b64url_nopad(vless_x25519_priv);
    const std::string vless_encryption =
        "mlkem768x25519plus.native.1rtt." + b64url_nopad(vless_x25519_pub);
    const std::string vless_uuid = "b7a1e1c0-3b2a-4f10-9a77-123456789abc";

    const std::string f_b_noise =
        write_secret_file("/tmp/mesh_b_noise.key", b64_encode(b_noise_priv) + "\n");
    const std::string f_c_noise =
        write_secret_file("/tmp/mesh_c_noise.key", b64_encode(c_noise_priv) + "\n");
    const std::string f_gm_psk =
        write_secret_file("/tmp/mesh_ab_gm.psk", b64_encode(gm_psk) + "\n");
    const std::string f_bak_psk =
        write_secret_file("/tmp/mesh_ac_ipsec.psk", b64_encode(backup_psk) + "\n");

    const uint16_t port_ab_gm = free_tcp_port();
    const uint16_t port_c_vless = free_tcp_port();
    const uint16_t port_c_n2_loopback = free_tcp_port();
    const uint16_t port_ac_backup = free_tcp_port();

    // Node C (Tokyo, ASN 65003): VLESS inbound + loopback Nitrogen `noise` listener
    // + backup direct `ipsec-tcp` listener.
    json cfg_c = {
        {"inbounds", json::array({
            {
                {"tag", "tokyo-vless-in"},
                {"protocol", "vless"},
                {"listen", "127.0.0.1"},
                {"port", port_c_vless},
                {"settings", {
                    {"network", "tcp"},
                    {"security", "none"},
                    {"decryption", vless_decryption},
                    {"users", json::array({{{"email", "hub-b"}, {"id", vless_uuid}}})}
                }}
            }
        })},
        {"links", {
            {"from-shanghai", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", port_c_n2_loopback},
                {"streams", 4},
                {"settings", {
                    {"framing", "noise"},
                    {"linkId", "00112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_c_noise},
                    {"peerPublicKey", b64_encode(b_noise_pub)},
                    {"cipher", "chacha20-poly1305"}
                }}
            }},
            {"backup-from-beijing", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", port_ac_backup},
                {"settings", {
                    {"framing", "ipsec-tcp"},
                    {"linkId", "aabbccddeeff00112233445566778899"},
                    {"cipher", "aes-256-gcm"},
                    {"pskFile", f_bak_psk},
                    {"localId", "10.3.0.1"},
                    {"peerId", "10.1.0.1"}
                }}
            }}
        }},
        {"bgp", {
            {"asn", 65003},
            {"routerId", "10.3.0.1"},
            {"tun", {{"enabled", true}, {"addresses", {"10.3.0.1/32", "fd03::1/128"}}, {"mtu", 1360}}},
            {"networks", {"10.3.0.0/16", "fd03::/64"}},
            {"neighbors", json::array({
                {
                    {"link", "from-shanghai"},
                    {"remoteAsn", 65002},
                    {"localPref", 150},
                    {"allowInPrefixes", {"10.1.0.0/16", "fd01::/64"}},
                    {"allowOutPrefixes", {"10.3.0.0/16", "fd03::/64"}}
                },
                {
                    {"link", "backup-from-beijing"},
                    {"remoteAsn", 65001},
                    {"localPref", 80},
                    {"keepaliveSec", 5},
                    {"holdTimeSec", 15},
                    {"allowInPrefixes", {"10.1.0.0/16", "fd01::/64"}},
                    {"allowOutPrefixes", {"10.3.0.0/16", "fd03::/64"}}
                }
            })}
        }}
    };

    // Node B (Shanghai transit router, ASN 65002): pure user-space transit (`tun.enabled: false`),
    // zero proxy inbounds (`inbounds: []`), `gm-ipsec-tcp` domestic listener + `noise` dialer
    // via `vless` post-quantum landing to Tokyo's `127.0.0.1` listener!
    json cfg_b = {
        {"inbounds", json::array()},
        {"landings", {
            {"tokyo-vless", {
                {"protocol", "vless"},
                {"address", "127.0.0.1"},
                {"port", port_c_vless},
                {"settings", {
                    {"id", vless_uuid},
                    {"security", "none"},
                    {"encryption", vless_encryption}
                }}
            }}
        }},
        {"links", {
            {"from-beijing", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", port_ab_gm},
                {"settings", {
                    {"framing", "gm-ipsec-tcp"},
                    {"linkId", "11223344556677889900aabbccddeeff"},
                    {"cipher", "sm4-gcm"},
                    {"pskFile", f_gm_psk},
                    {"localId", "10.2.0.1"},
                    {"peerId", "10.1.0.1"}
                }}
            }},
            {"to-tokyo", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_c_n2_loopback},
                {"via", "landing:tokyo-vless"},
                {"streams", 4},
                {"settings", {
                    {"framing", "noise"},
                    {"linkId", "00112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_b_noise},
                    {"peerPublicKey", b64_encode(c_noise_pub)},
                    {"cipher", "chacha20-poly1305"}
                }}
            }}
        }},
        {"bgp", {
            {"asn", 65002},
            {"routerId", "10.2.0.1"},
            {"tun", {{"enabled", false}}},
            {"neighbors", json::array({
                {
                    {"link", "from-beijing"},
                    {"remoteAsn", 65001},
                    {"keepaliveSec", 5},
                    {"holdTimeSec", 15},
                    {"allowInPrefixes", {"10.1.0.0/16", "fd01::/64"}},
                    {"allowOutPrefixes", {"10.3.0.0/16", "fd03::/64"}}
                },
                {
                    {"link", "to-tokyo"},
                    {"remoteAsn", 65003},
                    {"allowInPrefixes", {"10.3.0.0/16", "fd03::/64"}},
                    {"allowOutPrefixes", {"10.1.0.0/16", "fd01::/64"}}
                }
            })}
        }}
    };

    // Node A (Beijing, ASN 65001): primary `gm-ipsec-tcp` dialer to Shanghai (`localPref: 150`)
    // + backup `ipsec-tcp` dialer to Tokyo (`localPref: 80`).
    json cfg_a = {
        {"inbounds", json::array()},
        {"links", {
            {"to-shanghai", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_ab_gm},
                {"settings", {
                    {"framing", "gm-ipsec-tcp"},
                    {"linkId", "11223344556677889900aabbccddeeff"},
                    {"cipher", "sm4-gcm"},
                    {"pskFile", f_gm_psk},
                    {"localId", "10.1.0.1"},
                    {"peerId", "10.2.0.1"}
                }}
            }},
            {"backup-to-tokyo", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_ac_backup},
                {"settings", {
                    {"framing", "ipsec-tcp"},
                    {"linkId", "aabbccddeeff00112233445566778899"},
                    {"cipher", "aes-256-gcm"},
                    {"pskFile", f_bak_psk},
                    {"localId", "10.1.0.1"},
                    {"peerId", "10.3.0.1"}
                }}
            }}
        }},
        {"bgp", {
            {"asn", 65001},
            {"routerId", "10.1.0.1"},
            {"tun", {{"enabled", true}, {"addresses", {"10.1.0.1/32", "fd01::1/128"}}, {"mtu", 1360}}},
            {"networks", {"10.1.0.0/16", "fd01::/64"}},
            {"neighbors", json::array({
                {
                    {"link", "to-shanghai"},
                    {"remoteAsn", 65002},
                    {"localPref", 150},
                    {"keepaliveSec", 5},
                    {"holdTimeSec", 15},
                    {"allowInPrefixes", {"10.3.0.0/16", "fd03::/64"}},
                    {"allowOutPrefixes", {"10.1.0.0/16", "fd01::/64"}}
                },
                {
                    {"link", "backup-to-tokyo"},
                    {"remoteAsn", 65003},
                    {"localPref", 80},
                    {"keepaliveSec", 5},
                    {"holdTimeSec", 15},
                    {"allowInPrefixes", {"10.3.0.0/16", "fd03::/64"}},
                    {"allowOutPrefixes", {"10.1.0.0/16", "fd01::/64"}}
                }
            })}
        }}
    };

    {
        auto tun_a = std::make_shared<bgp::MemoryTunDevice>("tun-a", 1360);
        auto tun_c = std::make_shared<bgp::MemoryTunDevice>("tun-c", 1360);
        auto routes_a = std::make_shared<bgp::MockRouteBackend>();
        auto routes_c = std::make_shared<bgp::MockRouteBackend>();
        routes_a->set_default_underlay_v4("eth0", ip_stack::IpAddr::parse("192.0.2.1"));
        routes_a->set_default_underlay_v6("eth0", ip_stack::IpAddr::parse("2001:db8::1"));
        routes_c->set_default_underlay_v4("eth0", ip_stack::IpAddr::parse("198.51.100.1"));
        routes_c->set_default_underlay_v6("eth0", ip_stack::IpAddr::parse("2001:db8:2::1"));

        Server server_c;
        Server server_b;
        Server server_a;

        bgp::OverlayRouter::Options opts_a;
        opts_a.custom_tun = tun_a;
        opts_a.custom_route_backend = routes_a;
        server_a.set_overlay_options(std::move(opts_a));

        bgp::OverlayRouter::Options opts_c;
        opts_c.custom_tun = tun_c;
        opts_c.custom_route_backend = routes_c;
        server_c.set_overlay_options(std::move(opts_c));

        std::string err;
        assert(Server::check_config(cfg_c.dump(), builtin_modules(), err));
        assert(Server::check_config(cfg_b.dump(), builtin_modules(), err));
        assert(Server::check_config(cfg_a.dump(), builtin_modules(), err));

        assert(server_c.run(cfg_c.dump(), err));
        assert(server_b.run(cfg_b.dump(), err));
        assert(server_a.run(cfg_a.dump(), err));

        const auto pfx_c_v4 = *bgp::parse_strict_cidr("10.3.0.0/16");
        const auto pfx_c_v6 = *bgp::parse_strict_cidr("fd03::/64");
        const auto pfx_a_v4 = *bgp::parse_strict_cidr("10.1.0.0/16");
        const auto pfx_a_v6 = *bgp::parse_strict_cidr("fd01::/64");

        // Wait for MP-BGP convergence across all 3 routers (`A`, `B`, `C`) on the 2-hop primary path.
        auto has_rib_egress = [](const std::vector<bgp::LocRibEntrySnapshot>& rib,
                                 const ip_stack::IpCidr& pfx,
                                 const std::string& link) {
            for (const auto& e : rib) {
                if (e.prefix == pfx && e.egress_link == link) return true;
            }
            return false;
        };
        assert(wait_until([&] {
            if (!routes_a->has_prefix(pfx_c_v4) || !routes_a->has_prefix(pfx_c_v6) ||
                !routes_c->has_prefix(pfx_a_v4) || !routes_c->has_prefix(pfx_a_v6)) {
                return false;
            }
            const auto rib_a = server_a.overlay_router()->engine()->loc_rib_snapshot();
            const auto rib_b = server_b.overlay_router()->engine()->loc_rib_snapshot();
            const auto rib_c = server_c.overlay_router()->engine()->loc_rib_snapshot();
            return has_rib_egress(rib_a, pfx_c_v4, "to-shanghai") &&
                   has_rib_egress(rib_a, pfx_c_v6, "to-shanghai") &&
                   has_rib_egress(rib_b, pfx_a_v4, "from-beijing") &&
                   has_rib_egress(rib_b, pfx_a_v6, "from-beijing") &&
                   has_rib_egress(rib_b, pfx_c_v4, "to-tokyo") &&
                   has_rib_egress(rib_b, pfx_c_v6, "to-tokyo") &&
                   has_rib_egress(rib_c, pfx_a_v4, "from-shanghai") &&
                   has_rib_egress(rib_c, pfx_a_v6, "from-shanghai");
        }));

        // 1. Forward IPv4 `10.1.0.25 -> 10.3.0.99` through transit Node B (`TTL 64 -> 63`).
        const auto ip_a_v4 = *ip_stack::IpAddr::parse("10.1.0.25");
        const auto ip_c_v4 = *ip_stack::IpAddr::parse("10.3.0.99");
        const std::string msg1 = "beijing-to-tokyo-via-shanghai-gm-ipsec-and-vless-noise";
        auto pkt_ab_c = ip_stack::build_udp_ip_packet(
            ip_a_v4, 15000, ip_c_v4, 8080,
            reinterpret_cast<const uint8_t*>(msg1.data()), msg1.size(), 101);
        const uint8_t orig_ttl = pkt_ab_c[8];
        assert(tun_a->inject_from_host(pkt_ab_c));

        auto delivered_c = tun_c->wait_pop_to_host(std::chrono::milliseconds(5000));
        assert(delivered_c.has_value());
        assert(delivered_c->size() == pkt_ab_c.size());
        // Source IP preserved, TTL decremented once by user-space transit Node B!
        assert((*delivered_c)[8] == static_cast<uint8_t>(orig_ttl - 1));
        ip_stack::IpAddr rx_src{}, rx_dst{};
        std::span<const uint8_t> sp_c(*delivered_c);
        assert(ip_stack::trim_and_extract_ips(sp_c, rx_src, rx_dst));
        assert(rx_src == ip_a_v4 && rx_dst == ip_c_v4);

        // 2. Overseas-initiated reverse IPv6 `fd03::99 -> fd01::25` across outbound-only VLESS landing!
        const auto ip_a_v6 = *ip_stack::IpAddr::parse("fd01::25");
        const auto ip_c_v6 = *ip_stack::IpAddr::parse("fd03::99");
        const std::string msg2 = "tokyo-initiated-ipv6-reverse-reachability";
        auto pkt_cb_a = ip_stack::build_udp_ip_packet(
            ip_c_v6, 8080, ip_a_v6, 15000,
            reinterpret_cast<const uint8_t*>(msg2.data()), msg2.size(), 102);
        const uint8_t orig_hlim = pkt_cb_a[7];
        assert(tun_c->inject_from_host(pkt_cb_a));

        auto delivered_a = tun_a->wait_pop_to_host(std::chrono::milliseconds(5000));
        assert(delivered_a.has_value());
        assert(delivered_a->size() == pkt_cb_a.size());
        assert((*delivered_a)[7] == static_cast<uint8_t>(orig_hlim - 1));
        std::span<const uint8_t> sp_a(*delivered_a);
        assert(ip_stack::trim_and_extract_ips(sp_a, rx_src, rx_dst));
        assert(rx_src == ip_c_v6 && rx_dst == ip_a_v6);

        // 3. Kill transit hub Node B and verify automatic failover onto the direct `ipsec-tcp` backup link!
        server_b.stop();
        assert(wait_until([&] {
            auto rib_a = server_a.overlay_router()->engine()->loc_rib_snapshot();
            for (const auto& e : rib_a) {
                if (e.prefix == pfx_c_v4 && e.egress_link == "backup-to-tokyo") return true;
            }
            return false;
        }));

        const std::string msg3 = "direct-backup-ipsec-tcp-after-shanghai-down";
        auto pkt_direct = ip_stack::build_udp_ip_packet(
            ip_a_v4, 15001, ip_c_v4, 8081,
            reinterpret_cast<const uint8_t*>(msg3.data()), msg3.size(), 103);
        const uint8_t direct_orig_ttl = pkt_direct[8];
        assert(tun_a->inject_from_host(pkt_direct));

        auto delivered_direct = tun_c->wait_pop_to_host(std::chrono::milliseconds(5000));
        assert(delivered_direct.has_value());
        // Direct A -> C hop has zero intermediate transit router, so TTL is unchanged!
        assert((*delivered_direct)[8] == direct_orig_ttl);

        server_a.stop();
        server_c.stop();
    }

    ::unlink(f_b_noise.c_str());
    ::unlink(f_c_noise.c_str());
    ::unlink(f_gm_psk.c_str());
    ::unlink(f_bak_psk.c_str());
}

int main() {
    const size_t baseline_fds = count_open_fds();
    const size_t baseline_ip_socks = count_open_ip_sockets();
    run_mesh_cycle();
    run_mesh_cycle();
    // Every TCP listener, link stream, landing socket, and BGP socket must close on `stop()`;
    // only bounded one-time lazy `VlessRelayReactor` kqueue+pipe shards (<= 16 * 3 fds) remain.
    assert(wait_until([&] {
        return count_open_ip_sockets() <= baseline_ip_socks &&
               count_open_fds() <= baseline_fds + 16 * 3 + 4;
    }, 2000));
    return 0;
}
