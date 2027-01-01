// Three local servers form a primary A–B–C route and a direct A–C backup.
// A (AS 65001) reaches the TUN-free transit B (AS 65002) on a low-entropy
// Nitrogen PSK link with streams set to zero. B reaches C (AS 65003) through
// a VLESS landing and a four-stream Nitrogen X25519 link. The backup has
// lower local preference and must carry traffic after B stops.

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

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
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

}  // namespace

void run_mesh_cycle() {
    // The B–C peer link and its VLESS carrier require independent key pairs.
    std::array<uint8_t, 32> b_x25519_priv{}, b_x25519_pub{};
    std::array<uint8_t, 32> c_x25519_priv{}, c_x25519_pub{};
    X25519_keypair(b_x25519_pub.data(), b_x25519_priv.data());
    X25519_keypair(c_x25519_pub.data(), c_x25519_priv.data());

    std::array<uint8_t, 32> ab_psk{}, backup_psk{};
    RAND_bytes(ab_psk.data(), ab_psk.size());
    RAND_bytes(backup_psk.data(), backup_psk.size());

    // The landing expects unpadded URL-safe Base64.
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

    const std::string pid = std::to_string(::getpid());
    const std::string f_b_key =
        write_secret_file("/tmp/mesh_b_nitrogen_" + pid + ".key", b64_encode(b_x25519_priv) + "\n");
    const std::string f_c_key =
        write_secret_file("/tmp/mesh_c_nitrogen_" + pid + ".key", b64_encode(c_x25519_priv) + "\n");
    const std::string f_ab_psk =
        write_secret_file("/tmp/mesh_ab_nitrogen_" + pid + ".psk", b64_encode(ab_psk) + "\n");
    const std::string f_bak_psk =
        write_secret_file("/tmp/mesh_ac_backup_" + pid + ".psk", b64_encode(backup_psk) + "\n");
    struct MeshSecretCleanup {
        std::vector<std::string> paths;
        ~MeshSecretCleanup() {
            for (const auto& p : paths) ::unlink(p.c_str());
        }
    } secret_cleanup{{f_b_key, f_c_key, f_ab_psk, f_bak_psk}};

    const uint16_t port_ab = free_tcp_port();
    const uint16_t port_c_vless = free_tcp_port();
    const uint16_t port_c_n2_loopback = free_tcp_port();
    const uint16_t port_ac_backup = free_tcp_port();

    // C accepts the primary link on loopback behind VLESS and also listens for the PSK backup.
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
                {"reliability", {{"mode", "adaptive"}, {"windowMs", 5}}},
                {"settings", {
                    {"linkId", "00112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_c_key},
                    {"peerPublicKey", b64_encode(b_x25519_pub)},
                    {"cipher", "chacha20-poly1305"}
                }}
            }},
            {"backup-from-beijing", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", port_ac_backup},
                {"streams", 0},
                {"settings", {
                    {"linkId", "aabbccddeeff00112233445566778899"},
                    {"cipher", "aes-256-gcm"},
                    {"pskFile", f_bak_psk}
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

    // B transits packets in user space with no TUN and no proxy inbounds.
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
                {"port", port_ab},
                {"streams", 0},
                {"settings", {
                    {"linkId", "11223344556677889900aabbccddeeff"},
                    {"cipher", "aes-256-gcm"},
                    {"pskFile", f_ab_psk}
                }}
            }},
            {"to-tokyo", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_c_n2_loopback},
                {"via", "landing:tokyo-vless"},
                {"streams", 4},
                {"reliability", {{"mode", "adaptive"}, {"windowMs", 5}}},
                {"settings", {
                    {"linkId", "00112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_b_key},
                    {"peerPublicKey", b64_encode(c_x25519_pub)},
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

    // A prefers B (localPref 150) over the direct path to C (localPref 80).
    json cfg_a = {
        {"inbounds", json::array()},
        {"links", {
            {"to-shanghai", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_ab},
                {"streams", 0},
                {"settings", {
                    {"linkId", "11223344556677889900aabbccddeeff"},
                    {"cipher", "aes-256-gcm"},
                    {"pskFile", f_ab_psk}
                }}
            }},
            {"backup-to-tokyo", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_ac_backup},
                {"streams", 0},
                {"settings", {
                    {"linkId", "aabbccddeeff00112233445566778899"},
                    {"cipher", "aes-256-gcm"},
                    {"pskFile", f_bak_psk}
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
        const auto chk_c = Server::check_config(cfg_c.dump(), builtin_modules(), err);
        assert(chk_c.has_value());
        const auto chk_b = Server::check_config(cfg_b.dump(), builtin_modules(), err);
        assert(chk_b.has_value());
        const auto chk_a = Server::check_config(cfg_a.dump(), builtin_modules(), err);
        assert(chk_a.has_value());

        const bool started_c = server_c.run(cfg_c.dump(), err);
        assert(started_c);
        const bool started_b = server_b.run(cfg_b.dump(), err);
        assert(started_b);
        const bool started_a = server_a.run(cfg_a.dump(), err);
        assert(started_a);

        const auto pfx_c_v4 = *bgp::parse_strict_cidr("10.3.0.0/16");
        const auto pfx_c_v6 = *bgp::parse_strict_cidr("fd03::/64");
        const auto pfx_a_v4 = *bgp::parse_strict_cidr("10.1.0.0/16");
        const auto pfx_a_v6 = *bgp::parse_strict_cidr("fd01::/64");

        // Wait for the two-hop route before checking transit behavior.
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

        // B must preserve the IPv4 source and decrement TTL exactly once.
        const auto ip_a_v4 = *ip_stack::IpAddr::parse("10.1.0.25");
        const auto ip_c_v4 = *ip_stack::IpAddr::parse("10.3.0.99");
        const std::string msg1 = "beijing-to-tokyo-via-shanghai-low-entropy-nitrogen-and-vless";
        auto pkt_ab_c = ip_stack::build_udp_ip_packet(
            ip_a_v4, 15000, ip_c_v4, 8080,
            reinterpret_cast<const uint8_t*>(msg1.data()), msg1.size(), 101);
        const uint8_t orig_ttl = pkt_ab_c[8];
        assert(tun_a->inject_from_host(pkt_ab_c));

        auto delivered_c = tun_c->wait_pop_to_host(std::chrono::milliseconds(5000));
        assert(delivered_c.has_value());
        assert(delivered_c->size() == pkt_ab_c.size());
        assert((*delivered_c)[8] == static_cast<uint8_t>(orig_ttl - 1));
        ip_stack::IpAddr rx_src{}, rx_dst{};
        std::span<const uint8_t> sp_c(*delivered_c);
        assert(ip_stack::trim_and_extract_ips(sp_c, rx_src, rx_dst));
        assert(rx_src == ip_a_v4 && rx_dst == ip_c_v4);

        // Reverse IPv6 traffic can use the link even though B initiated the VLESS connection.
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

        // Hot-reload BGP networks and prefix filters across A -> B -> C without resetting sessions.
        {
            const auto pfx_hot = *bgp::parse_strict_cidr("10.99.0.0/16");
            json hot_a = cfg_a;
            hot_a["bgp"]["networks"].push_back("10.99.0.0/16");
            for (auto& nb : hot_a["bgp"]["neighbors"]) {
                nb["allowOutPrefixes"].push_back("10.99.0.0/16");
            }
            json hot_b = cfg_b;
            for (auto& nb : hot_b["bgp"]["neighbors"]) {
                nb["allowInPrefixes"].push_back("10.99.0.0/16");
                nb["allowOutPrefixes"].push_back("10.99.0.0/16");
            }
            json hot_c = cfg_c;
            for (auto& nb : hot_c["bgp"]["neighbors"]) {
                nb["allowInPrefixes"].push_back("10.99.0.0/16");
            }

            auto rc_res = server_c.reload(hot_c.dump());
            assert(rc_res.ok && !rc_res.requires_restart);
            auto rb_res = server_b.reload(hot_b.dump());
            assert(rb_res.ok && !rb_res.requires_restart);
            auto ra_res = server_a.reload(hot_a.dump());
            assert(ra_res.ok && !ra_res.requires_restart);

            assert(wait_until([&] {
                if (!routes_c->has_prefix(pfx_hot)) return false;
                const auto rib_c = server_c.overlay_router()->engine()->loc_rib_snapshot();
                return has_rib_egress(rib_c, pfx_hot, "from-shanghai");
            }));

            // Verify existing BGP sessions stayed Established with zero Cease/reset notifications.
            for (const auto& nb : server_a.overlay_router()->engine()->neighbor_snapshots()) {
                assert(nb.fsm_state == bgp::BgpFsmState::Established);
                assert(nb.notifications_sent == 0);
            }
            const std::string st_a = server_a.status_json("bgp");
            assert(st_a.find("10.99.0.0/16") != std::string::npos);
            assert(st_a.find("\"established\"") != std::string::npos);
        }
        assert(rx_src == ip_c_v6 && rx_dst == ip_a_v6);

        // Stopping B leaves only the direct Nitrogen backup.
        server_b.stop();
        assert(wait_until([&] {
            auto rib_a = server_a.overlay_router()->engine()->loc_rib_snapshot();
            for (const auto& e : rib_a) {
                if (e.prefix == pfx_c_v4 && e.egress_link == "backup-to-tokyo") return true;
            }
            return false;
        }));

        const std::string msg3 = "direct-backup-nitrogen-after-shanghai-down";
        auto pkt_direct = ip_stack::build_udp_ip_packet(
            ip_a_v4, 15001, ip_c_v4, 8081,
            reinterpret_cast<const uint8_t*>(msg3.data()), msg3.size(), 103);
        const uint8_t direct_orig_ttl = pkt_direct[8];
        assert(tun_a->inject_from_host(pkt_direct));

        auto delivered_direct = tun_c->wait_pop_to_host(std::chrono::milliseconds(5000));
        assert(delivered_direct.has_value());
        // No transit router remains to decrement TTL.
        assert((*delivered_direct)[8] == direct_orig_ttl);

        server_a.stop();
        server_c.stop();
    }

    ::unlink(f_b_key.c_str());
    ::unlink(f_c_key.c_str());
    ::unlink(f_ab_psk.c_str());
    ::unlink(f_bak_psk.c_str());
}

namespace {

// Binds a contiguous block of `count` ports on `127.0.0.1` for both TCP and UDP, returning
// the starting port and keeping all echo sockets running on background threads until `stop()`.
struct LocalEchoBlock {
    uint16_t base_port{0};
    std::vector<int> tcp_fds;
    std::vector<int> udp_fds;
    std::atomic<bool> stopping{false};
    std::vector<std::thread> workers;
    std::mutex client_mu;
    std::vector<int> client_fds;
    std::vector<std::thread> client_threads;

    void start(uint16_t count) {
        for (int attempt = 0; attempt < 64; ++attempt) {
            const uint16_t candidate = static_cast<uint16_t>(26000 + (attempt * 37) % 25000);
            tcp_fds.clear();
            udp_fds.clear();
            bool ok = true;
            for (uint16_t i = 0; i < count; ++i) {
                const uint16_t p = static_cast<uint16_t>(candidate + i);
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(p);

                int tfd = ::socket(AF_INET, SOCK_STREAM, 0);
                int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
                if (tfd < 0 || ufd < 0) {
                    if (tfd >= 0) ::close(tfd);
                    if (ufd >= 0) ::close(ufd);
                    ok = false;
                    break;
                }
                int one = 1;
                (void)::setsockopt(tfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
                (void)::setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
                if (::bind(tfd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0 ||
                    ::listen(tfd, 64) != 0 ||
                    ::bind(ufd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
                    ::close(tfd);
                    ::close(ufd);
                    ok = false;
                    break;
                }
                tcp_fds.push_back(tfd);
                udp_fds.push_back(ufd);
            }
            if (ok) {
                base_port = candidate;
                break;
            }
            for (int fd : tcp_fds) ::close(fd);
            for (int fd : udp_fds) ::close(fd);
            tcp_fds.clear();
            udp_fds.clear();
        }
        assert(base_port != 0);

        for (size_t i = 0; i < count; ++i) {
            const int tfd = tcp_fds[i];
            const uint16_t port = static_cast<uint16_t>(base_port + i);
            workers.emplace_back([this, tfd, port]() {
                while (!stopping.load(std::memory_order_acquire)) {
                    int cfd = ::accept(tfd, nullptr, nullptr);
                    if (cfd < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    std::lock_guard<std::mutex> lock(client_mu);
                    if (stopping.load(std::memory_order_acquire)) {
                        ::close(cfd);
                        break;
                    }
                    client_fds.push_back(cfd);
                    client_threads.emplace_back([this, cfd, port]() {
                        const std::string prefix = "P" + std::to_string(port) + ":";
                        bool sent_prefix = false;
                        char buf[16384];
                        for (;;) {
                            ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
                            if (n <= 0) break;
                            std::string reply;
                            if (!sent_prefix) {
                                reply = prefix;
                                sent_prefix = true;
                            }
                            reply.append(buf, static_cast<size_t>(n));
                            size_t off = 0;
                            while (off < reply.size()) {
                                ssize_t w = ::send(cfd, reply.data() + off, reply.size() - off, 0);
                                if (w <= 0) break;
                                off += static_cast<size_t>(w);
                            }
                        }
                        {
                            std::lock_guard<std::mutex> inner_lock(client_mu);
                            auto it = std::find(client_fds.begin(), client_fds.end(), cfd);
                            if (it != client_fds.end()) client_fds.erase(it);
                        }
                        ::close(cfd);
                    });
                }
            });

            const int ufd = udp_fds[i];
            workers.emplace_back([this, ufd, port]() {
                const std::string prefix = "U" + std::to_string(port) + ":";
                char buf[4096];
                while (!stopping.load(std::memory_order_acquire)) {
                    sockaddr_in peer{};
                    socklen_t plen = sizeof(peer);
                    ssize_t n = ::recvfrom(ufd, buf, sizeof(buf), 0,
                                           reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    std::string reply = prefix + std::string(buf, static_cast<size_t>(n));
                    (void)::sendto(ufd, reply.data(), reply.size(), 0,
                                   reinterpret_cast<const sockaddr*>(&peer), plen);
                }
            });
        }
    }

    void stop() {
        if (stopping.exchange(true, std::memory_order_acq_rel)) return;
        for (int fd : tcp_fds) {
            if (fd >= 0) {
                ::shutdown(fd, SHUT_RDWR);
                ::close(fd);
            }
        }
        for (int fd : udp_fds) {
            if (fd >= 0) {
                ::shutdown(fd, SHUT_RDWR);
                ::close(fd);
            }
        }
        for (auto& t : workers) {
            if (t.joinable()) t.join();
        }
        std::vector<std::thread> active_clients;
        {
            std::lock_guard<std::mutex> lock(client_mu);
            for (int cfd : client_fds) {
                if (cfd >= 0) ::shutdown(cfd, SHUT_RDWR);
            }
            active_clients.swap(client_threads);
        }
        for (auto& t : active_clients) {
            if (t.joinable()) t.join();
        }
        {
            std::lock_guard<std::mutex> lock(client_mu);
            client_fds.clear();
        }
        tcp_fds.clear();
        udp_fds.clear();
        workers.clear();
    }

    ~LocalEchoBlock() { stop(); }
};

uint16_t reserve_contiguous_port_range(uint16_t count, uint16_t start_hint) {
    for (int attempt = 0; attempt < 128; ++attempt) {
        const uint16_t cand = static_cast<uint16_t>(start_hint + attempt * (count + 3));
        std::vector<int> fds;
        bool ok = true;
        for (uint16_t i = 0; i < count; ++i) {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = htons(static_cast<uint16_t>(cand + i));
            int tfd = ::socket(AF_INET, SOCK_STREAM, 0);
            int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (tfd < 0 || ufd < 0) {
                if (tfd >= 0) ::close(tfd);
                if (ufd >= 0) ::close(ufd);
                ok = false;
                break;
            }
            int one = 1;
            (void)::setsockopt(tfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            (void)::setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            if (::bind(tfd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0 ||
                ::bind(ufd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
                ::close(tfd);
                ::close(ufd);
                ok = false;
                break;
            }
            fds.push_back(tfd);
            fds.push_back(ufd);
        }
        for (int fd : fds) ::close(fd);
        if (ok) return cand;
    }
    assert(false && "failed to find contiguous free port range");
    return 0;
}

std::string tcp_roundtrip(uint16_t port, const std::string& payload) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    timeval tv{5, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    assert(::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);
    assert(::send(fd, payload.data(), payload.size(), 0) == static_cast<ssize_t>(payload.size()));
    ::shutdown(fd, SHUT_WR);
    std::string out;
    char buf[1024];
    for (;;) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return out;
}

std::string udp_roundtrip(uint16_t port, const std::string& payload) {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0);
    timeval tv{3, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    for (int attempt = 0; attempt < 3; ++attempt) {
        assert(::sendto(fd, payload.data(), payload.size(), 0,
                        reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) ==
               static_cast<ssize_t>(payload.size()));
        char buf[1024];
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            ::close(fd);
            return std::string(buf, static_cast<size_t>(n));
        }
    }
    ::close(fd);
    return {};
}

std::string tcp_large_roundtrip(uint16_t port, const std::string& payload, size_t expected_len) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int nodelay = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    timeval tv{10, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    assert(::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);

    std::string out;
    out.reserve(expected_len);
    std::thread reader([&]() {
        std::vector<char> buf(65536);
        for (;;) {
            ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
            if (n <= 0) break;
            out.append(buf.data(), static_cast<size_t>(n));
        }
    });

    size_t sent = 0;
    while (sent < payload.size()) {
        ssize_t w = ::send(fd, payload.data() + sent, payload.size() - sent, 0);
        assert(w > 0);
        sent += static_cast<size_t>(w);
    }
    ::shutdown(fd, SHUT_WR);
    reader.join();
    ::close(fd);
    return out;
}

}  // namespace

// Exercise TCP and UDP port forwarding over two links, A–R–B. Forwarded
// flows bypass A's TUN while unrelated traffic addressed to A still reaches it.
// B uses its ordinary BGP TUN without any port-forwarding configuration.
void run_bgp_port_forward_e2e() {
    std::array<uint8_t, 32> a_priv{}, a_pub{}, r1_priv{}, r1_pub{};
    std::array<uint8_t, 32> r2_priv{}, r2_pub{}, b_priv{}, b_pub{};
    X25519_keypair(a_pub.data(), a_priv.data());
    X25519_keypair(r1_pub.data(), r1_priv.data());
    X25519_keypair(r2_pub.data(), r2_priv.data());
    X25519_keypair(b_pub.data(), b_priv.data());

    const std::string pid = std::to_string(::getpid());
    const std::string f_a = write_secret_file("/tmp/kerlico_pf_a_" + pid + ".key", b64_encode(a_priv));
    const std::string f_r1 = write_secret_file("/tmp/kerlico_pf_r1_" + pid + ".key", b64_encode(r1_priv));
    const std::string f_r2 = write_secret_file("/tmp/kerlico_pf_r2_" + pid + ".key", b64_encode(r2_priv));
    const std::string f_b = write_secret_file("/tmp/kerlico_pf_b_" + pid + ".key", b64_encode(b_priv));

    // Bind real TCP and UDP services at matching offsets in one 16-port block.
    LocalEchoBlock echo_on_b;
    echo_on_b.start(16);

    const uint16_t port_r_from_a = free_tcp_port();
    const uint16_t port_b_from_r = free_tcp_port();

    const uint16_t fwd_single_port = reserve_contiguous_port_range(1, 39100);
    const uint16_t fwd_multi_base = reserve_contiguous_port_range(3, 39200);
    const uint16_t fwd_range_base = reserve_contiguous_port_range(16, 39400);

    // B advertises its ordinary TUN addresses for both families.
    json cfg_b = {
        {"inbounds", json::array()},
        {"links", {
            {"from-r", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", port_b_from_r},
                {"streams", 4},
                {"reliability", {{"enabled", true}}},
                {"settings", {
                    {"linkId", "aa112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_b},
                    {"peerPublicKey", b64_encode(r2_pub)},
                }},
            }},
        }},
        {"bgp", {
            {"asn", 65103},
            {"routerId", "10.30.0.1"},
            {"tun", {
                {"enabled", true},
                {"addresses", json::array({"10.30.0.1/32", "fd30::1/128"})},
                {"mtu", 1360},
            }},
            {"networks", json::array({"10.30.0.1/32", "fd30::1/128"})},
            {"neighbors", json::array({
                {
                    {"link", "from-r"},
                    {"remoteAsn", 65102},
                    {"allowInPrefixes", json::array({"10.10.0.1/32", "fd10::1/128"})},
                    {"allowOutPrefixes", json::array({"10.30.0.1/32", "fd30::1/128"})},
                },
            })},
        }},
    };

    // R has no TUN, so transit must work entirely in user space.
    json cfg_r = {
        {"inbounds", json::array()},
        {"links", {
            {"from-a", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", port_r_from_a},
                {"streams", 4},
                {"reliability", {{"enabled", true}}},
                {"settings", {
                    {"linkId", "bb112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_r1},
                    {"peerPublicKey", b64_encode(a_pub)},
                }},
            }},
            {"to-b", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_b_from_r},
                {"streams", 4},
                {"reliability", {{"enabled", true}}},
                {"settings", {
                    {"linkId", "aa112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_r2},
                    {"peerPublicKey", b64_encode(b_pub)},
                }},
            }},
        }},
        {"bgp", {
            {"asn", 65102},
            {"routerId", "10.20.0.1"},
            {"tun", {{"enabled", false}}},
            {"neighbors", json::array({
                {
                    {"link", "from-a"},
                    {"remoteAsn", 65101},
                    {"allowInPrefixes", json::array({"10.10.0.1/32", "fd10::1/128"})},
                    {"allowOutPrefixes", json::array({"10.30.0.1/32", "fd30::1/128"})},
                },
                {
                    {"link", "to-b"},
                    {"remoteAsn", 65103},
                    {"allowInPrefixes", json::array({"10.30.0.1/32", "fd30::1/128"})},
                    {"allowOutPrefixes", json::array({"10.10.0.1/32", "fd10::1/128"})},
                },
            })},
        }},
    };

    const std::string range_spec = std::to_string(fwd_range_base) + "-" +
                                   std::to_string(fwd_range_base + 15);

    // A hosts a single port, a list of ports sharing one target and a range
    // whose target port preserves the offset from the first listening port.
    json cfg_a = {
        {"dns", {
            {"hosts", {
                {"b-device.bgp.internal", "10.30.0.1"},
            }},
        }},
        {"inbounds", json::array()},
        {"forwards", json::array({
            {
                {"tag", "fwd-one"},
                {"listen", "127.0.0.1"},
                {"ports", fwd_single_port},
                {"transport", "both"},
                {"target", "10.30.0.1"},
                {"targetPort", echo_on_b.base_port},
            },
            {
                {"tag", "fwd-some"},
                {"listen", "127.0.0.1"},
                {"ports", json::array({
                    fwd_multi_base,
                    static_cast<uint16_t>(fwd_multi_base + 1),
                    static_cast<uint16_t>(fwd_multi_base + 2),
                })},
                {"transport", "both"},
                {"target", "10.30.0.1"},
                {"targetPort", static_cast<uint16_t>(echo_on_b.base_port + 1)},
                {"targetPortMode", "fixed"},
            },
            {
                {"tag", "fwd-range"},
                {"listen", "127.0.0.1"},
                {"ports", range_spec},
                {"transport", "both"},
                {"target", "b-device.bgp.internal"},
                {"targetPort", echo_on_b.base_port},
                {"targetPortMode", "offset"},
            },
        })},
        {"links", {
            {"to-r", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", port_r_from_a},
                {"streams", 4},
                {"reliability", {{"enabled", true}}},
                {"settings", {
                    {"linkId", "bb112233445566778899aabbccddeeff"},
                    {"privateKeyFile", f_a},
                    {"peerPublicKey", b64_encode(r1_pub)},
                }},
            }},
        }},
        {"bgp", {
            {"asn", 65101},
            {"routerId", "10.10.0.1"},
            {"tun", {
                {"enabled", true},
                {"addresses", json::array({"10.10.0.1/32", "fd10::1/128"})},
                {"mtu", 1360},
            }},
            {"networks", json::array({"10.10.0.1/32", "fd10::1/128"})},
            {"neighbors", json::array({
                {
                    {"link", "to-r"},
                    {"remoteAsn", 65102},
                    {"allowInPrefixes", json::array({"10.30.0.1/32", "fd30::1/128"})},
                    {"allowOutPrefixes", json::array({"10.10.0.1/32", "fd10::1/128"})},
                },
            })},
        }},
    };

    // In-memory TUNs keep the test unprivileged. The stack behind tun_b maps
    // packets for 10.30.0.1 to the corresponding loopback echo service.
    auto tun_a = std::make_shared<bgp::MemoryTunDevice>("tun-a", 1360);
    auto tun_b = std::make_shared<bgp::MemoryTunDevice>("tun-b", 1360);

    std::atomic<bool> host_b_stop{false};
    ip_stack::UserSpaceStack host_b_kernel(
        1360,
        [tun_b](uint64_t, std::vector<uint8_t> reply_ip) {
            (void)tun_b->inject_from_host(std::move(reply_ip));
        },
        [](uint64_t, Destination dest, std::shared_ptr<ip_stack::TunnelStream> stream) {
            const int sock_type = (dest.transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
            int fd = ::socket(AF_INET, sock_type, 0);
            if (fd < 0) {
                stream->abort();
                return;
            }
            if (sock_type == SOCK_STREAM) {
                int nodelay = 1;
                (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            }
            int flags = ::fcntl(fd, F_GETFL, 0);
            if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = htons(dest.port);
            if (::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0 &&
                errno != EINPROGRESS) {
                ::close(fd);
                stream->abort();
                return;
            }
            if (dest.transport == Transport::Tcp) {
                // Wait briefly for loopback nonblocking connect completion before adoption.
                pollfd pfd{fd, POLLOUT, 0};
                int prc = 0;
                do {
                    prc = ::poll(&pfd, 1, 1000);
                } while (prc < 0 && errno == EINTR);
                int so_err = 0;
                socklen_t err_len = sizeof(so_err);
                if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 ||
                    ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) != 0 ||
                    so_err != 0) {
                    ::close(fd);
                    stream->abort();
                    return;
                }
                if (stream->try_adopt_native_tcp_fd(fd, {}, 60)) return;
            } else {
                if (stream->try_adopt_native_udp_fd(fd, {}, 60)) return;
            }
            ::close(fd);
            stream->abort();
        });

    std::thread host_b_pump([&]() {
        while (!host_b_stop.load(std::memory_order_acquire)) {
            auto pkt = tun_b->wait_pop_to_host(std::chrono::milliseconds(10));
            if (pkt.has_value()) {
                host_b_kernel.receive_ip_packet(1, pkt->data(), pkt->size());
            }
            host_b_kernel.tick();
        }
    });

    {
        Server server_b, server_r, server_a;
        {
            bgp::OverlayRouter::Options opts_b;
            opts_b.custom_tun = tun_b;
            opts_b.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
            server_b.set_overlay_options(std::move(opts_b));
        }
        {
            bgp::OverlayRouter::Options opts_a;
            opts_a.custom_tun = tun_a;
            opts_a.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
            server_a.set_overlay_options(std::move(opts_a));
        }

        std::string err;
        const bool ok_b = server_b.run(cfg_b.dump(), err);
        assert(ok_b && err.empty());
        const bool ok_r = server_r.run(cfg_r.dump(), err);
        assert(ok_r && err.empty());
        const bool ok_a = server_a.run(cfg_a.dump(), err);
        assert(ok_a && err.empty());

        const auto pfx_b = *bgp::parse_strict_cidr("10.30.0.1/32");
        const auto pfx_a = *bgp::parse_strict_cidr("10.10.0.1/32");

        // Wait for the route through R before checking forwarded sessions.
        assert(wait_until([&] {
            bool a_has_b = false;
            for (const auto& e : server_a.overlay_router()->engine()->loc_rib_snapshot()) {
                if (e.prefix == pfx_b && e.egress_link == "to-r") a_has_b = true;
            }
            bool b_has_a = false;
            for (const auto& e : server_b.overlay_router()->engine()->loc_rib_snapshot()) {
                if (e.prefix == pfx_a && e.egress_link == "from-r") b_has_a = true;
            }
            return a_has_b && b_has_a;
        }));

        // Both transports reach the single configured target port.
        assert(tcp_roundtrip(fwd_single_port, "hello-single-tcp") ==
               "P" + std::to_string(echo_on_b.base_port) + ":hello-single-tcp");
        assert(udp_roundtrip(fwd_single_port, "hello-single-udp") ==
               "U" + std::to_string(echo_on_b.base_port) + ":hello-single-udp");

        // All three listening ports map to the same fixed target.
        for (uint16_t k = 0; k < 3; ++k) {
            const uint16_t lp = static_cast<uint16_t>(fwd_multi_base + k);
            const uint16_t expected_b = static_cast<uint16_t>(echo_on_b.base_port + 1);
            assert(tcp_roundtrip(lp, "multi-" + std::to_string(k)) ==
                   "P" + std::to_string(expected_b) + ":multi-" + std::to_string(k));
            assert(udp_roundtrip(lp, "multi-u-" + std::to_string(k)) ==
                   "U" + std::to_string(expected_b) + ":multi-u-" + std::to_string(k));
        }

        // Check the returned port as well as the echoed payload at each tested offset.
        for (uint16_t idx : {uint16_t(0), uint16_t(5), uint16_t(10), uint16_t(15)}) {
            const uint16_t lp = static_cast<uint16_t>(fwd_range_base + idx);
            const uint16_t expected_b = static_cast<uint16_t>(echo_on_b.base_port + idx);
            assert(tcp_roundtrip(lp, "range-tcp-" + std::to_string(idx)) ==
                   "P" + std::to_string(expected_b) + ":range-tcp-" + std::to_string(idx));
            assert(udp_roundtrip(lp, "range-udp-" + std::to_string(idx)) ==
                   "U" + std::to_string(expected_b) + ":range-udp-" + std::to_string(idx));
        }

        // Check the echo service port prefix and every byte of the 2 MiB TCP payload.
        std::string large_payload(2 * 1024 * 1024, '\0');
        for (size_t i = 0; i < large_payload.size(); ++i) {
            large_payload[i] = static_cast<char>('a' + (i % 26));
        }
        const std::string expected_prefix = "P" + std::to_string(echo_on_b.base_port) + ":";
        const std::string large_reply = tcp_large_roundtrip(
            fwd_single_port, large_payload, expected_prefix.size() + large_payload.size());
        assert(large_reply.size() == expected_prefix.size() + large_payload.size());
        assert(large_reply.compare(0, expected_prefix.size(), expected_prefix) == 0);
        assert(large_reply.compare(expected_prefix.size(), large_payload.size(), large_payload) == 0);

        // Tracked replies bypass tun_a. A separate untracked packet for 10.10.0.1
        // must still reach the host.
        assert(!tun_a->wait_pop_to_host(std::chrono::milliseconds(15)).has_value());
        const std::string raw_tun_msg = "normal-bgp-tun-packet-from-b-to-a";
        auto raw_pkt = ip_stack::build_udp_ip_packet(
            *ip_stack::IpAddr::parse("10.30.0.1"), 55555,
            *ip_stack::IpAddr::parse("10.10.0.1"), 55556,
            reinterpret_cast<const uint8_t*>(raw_tun_msg.data()), raw_tun_msg.size(), 777);
        assert(tun_b->inject_from_host(raw_pkt));
        auto got_on_tun_a = tun_a->wait_pop_to_host(std::chrono::milliseconds(3000));
        assert(got_on_tun_a.has_value() && got_on_tun_a->size() == raw_pkt.size());

        // Check transit activity and lower bounds for inbound and forwarding counters.
        assert(server_r.overlay_router()->fib_router().stats().forwarded_to_peer >= 1000);
        assert(server_a.stats().get("inbound>>>fwd-one>>>traffic>>>uplink") >=
               large_payload.size());
        assert(server_a.stats().get("inbound>>>fwd-one>>>traffic>>>downlink") >=
               large_payload.size());
        assert(server_a.stats().get("inbound>>>fwd-range>>>traffic>>>uplink") > 0);
        assert(server_a.stats().get("inbound>>>fwd-range>>>traffic>>>downlink") > 0);
        assert(server_a.stats().get("outbound>>>forward>>>traffic>>>uplink") >=
               large_payload.size());
        assert(server_a.stats().get("outbound>>>forward>>>traffic>>>downlink") >=
               large_payload.size());

        server_a.stop();
        server_r.stop();
        server_b.stop();
    }

    host_b_stop.store(true, std::memory_order_release);
    if (host_b_pump.joinable()) host_b_pump.join();
    host_b_kernel.close_all();
    echo_on_b.stop();

    ::unlink(f_a.c_str());
    ::unlink(f_r1.c_str());
    ::unlink(f_r2.c_str());
    ::unlink(f_b.c_str());
}

void run_both_link_hot_reload_rebind_test() {
    std::array<uint8_t, 32> psk{};
    assert(RAND_bytes(psk.data(), psk.size()) == 1);
    const std::string f_psk = write_secret_file(
        "/tmp/kerlico_hr_both_" + std::to_string(::getpid()) + ".key", b64_encode(psk) + "\n");
    const std::string lid = "abababababababababababababababab";

    const uint16_t port_a = free_tcp_port();
    uint16_t port_b = free_tcp_port();
    while (port_b == port_a) port_b = free_tcp_port();

    auto make_node_cfg = [&](const char* rid, uint32_t asn, uint32_t rasn,
                             uint16_t my_port, uint16_t peer_port, bool low_entropy, int streams) {
        return json{
            {"inbounds", json::array()},
            {"links", {
                {"ab", {
                    {"protocol", "nitrogen"},
                    {"mode", "both"},
                    {"listen", "127.0.0.1"},
                    {"listenPort", my_port},
                    {"address", "127.0.0.1"},
                    {"port", peer_port},
                    {"streams", streams},
                    {"mtu", 1360},
                    {"settings", {
                        {"linkId", lid},
                        {"pskFile", f_psk},
                        {"lowEntropy", low_entropy},
                        {"paddingMax", 0},
                    }},
                }},
            }},
            {"bgp", {
                {"asn", asn},
                {"routerId", rid},
                {"tun", {
                    {"enabled", true},
                    {"addresses", json::array({std::string(rid) + "/32"})},
                    {"mtu", 1360},
                }},
                {"networks", json::array({std::string(rid) + "/32"})},
                {"neighbors", json::array({
                    {
                        {"link", "ab"},
                        {"remoteAsn", rasn},
                        {"allowInPrefixes", json::array({{{"prefix", "10.99.0.0/16"}, {"maxLength", 32}}})},
                        {"allowOutPrefixes", json::array({{{"prefix", "10.99.0.0/16"}, {"maxLength", 32}}})},
                    },
                })},
            }},
        };
    };

    Server sa, sb;
    {
        bgp::OverlayRouter::Options oa;
        oa.custom_tun = std::make_shared<bgp::MemoryTunDevice>("hr-tun-a", 1360);
        oa.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
        sa.set_overlay_options(std::move(oa));

        bgp::OverlayRouter::Options ob;
        ob.custom_tun = std::make_shared<bgp::MemoryTunDevice>("hr-tun-b", 1360);
        ob.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
        sb.set_overlay_options(std::move(ob));
    }
    std::string err;
    assert(sa.run(make_node_cfg("10.99.0.1", 65501, 65502, port_a, port_b, false, 2).dump(), err));
    assert(sb.run(make_node_cfg("10.99.0.2", 65502, 65501, port_b, port_a, false, 2).dump(), err));

    const auto pfx_b = *bgp::parse_strict_cidr("10.99.0.2/32");
    assert(wait_until([&] {
        for (const auto& e : sa.overlay_router()->engine()->loc_rib_snapshot()) {
            if (e.prefix == pfx_b) return true;
        }
        return false;
    }));

    // Hot-reloading modified settings (`lowEntropy` and `streams`) on `"mode": "both"` links
    // keeping the same `listenPort` must release the old listener fd before rebinding.
    const auto r_a = sa.reload(make_node_cfg("10.99.0.1", 65501, 65502, port_a, port_b, true, 4).dump());
    assert(r_a.ok && r_a.error.empty());
    const auto r_b = sb.reload(make_node_cfg("10.99.0.2", 65502, 65501, port_b, port_a, true, 4).dump());
    assert(r_b.ok && r_b.error.empty());

    assert(wait_until([&] {
        const auto lnk = sa.peer_link("ab");
        if (!lnk || lnk->metrics().active_data_slots != 4) return false;
        for (const auto& e : sa.overlay_router()->engine()->loc_rib_snapshot()) {
            if (e.prefix == pfx_b) return true;
        }
        return false;
    }));

    sa.stop();
    sb.stop();
    ::unlink(f_psk.c_str());
}

int main() {
    const size_t baseline_fds = count_open_fds();
    const size_t baseline_ip_socks = count_open_ip_sockets();
    run_mesh_cycle();
    run_mesh_cycle();
    run_bgp_port_forward_e2e();
    run_both_link_hot_reload_rebind_test();
    // IP sockets must return to baseline. The descriptor limit separately
    // allows for lazy relay pollers and their wake pipes.
    assert(wait_until([&] {
        return count_open_ip_sockets() <= baseline_ip_socks &&
               count_open_fds() <= baseline_fds + 20 * 3 + 4;
    }, 2000));
    return 0;
}
