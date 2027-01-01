// Exercise server assembly, independent node counters and protocol alias validation.

#include "kerlico/server/server.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

uint16_t start_echo() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    const int bind_rc = ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    assert(bind_rc == 0);
    const int listen_rc = ::listen(fd, 8);
    assert(listen_rc == 0);
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    const int name_rc = ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    assert(name_rc == 0);
    const uint16_t port = ntohs(bound.sin_port);
    assert(port != 0);
    std::thread([fd]() {
        // Every relay connection needs its own echo session.
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buffer[1024];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, n - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

bool socks_connect_relay(uint16_t socks_port, uint16_t target, const char* payload,
                         const char* user = nullptr, const char* pass = nullptr) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(socks_port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return false;

    bool with_password = user != nullptr;
    uint8_t hello[] = {5, 1, with_password ? uint8_t(2) : uint8_t(0)};
    if (::send(fd, hello, 3, 0) != 3) return false;
    uint8_t method[2];
    if (::recv(fd, method, 2, 0) != 2) return false;
    if (method[1] != (with_password ? 2 : 0)) return false;

    if (with_password) {
        const std::string username = user, password = pass;
        std::vector<uint8_t> auth{1, uint8_t(username.size())};
        auth.insert(auth.end(), username.begin(), username.end());
        auth.push_back(uint8_t(password.size()));
        auth.insert(auth.end(), password.begin(), password.end());
        if (::send(fd, auth.data(), auth.size(), 0) != static_cast<ssize_t>(auth.size()))
            return false;
        uint8_t status[2];
        if (::recv(fd, status, 2, 0) != 2 || status[1] != 0) return false;
    }

    uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, uint8_t(target >> 8), uint8_t(target)};
    if (::send(fd, request, sizeof(request), 0) != 10) return false;
    uint8_t reply[10];
    if (::recv(fd, reply, 10, 0) != 10 || reply[1] != 0) return false;

    size_t length = std::strlen(payload);
    if (::send(fd, payload, length, 0) != static_cast<ssize_t>(length)) return false;
    uint8_t echoed[64];
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, echoed + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return std::memcmp(echoed, payload, length) == 0;
}

bool socks_connect_domain_relay(uint16_t socks_port, const std::string& domain, uint16_t target,
                                const char* payload) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(socks_port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return false;

    uint8_t hello[] = {5, 1, 0};
    if (::send(fd, hello, 3, 0) != 3) return false;
    uint8_t method[2];
    if (::recv(fd, method, 2, 0) != 2 || method[1] != 0) return false;

    std::vector<uint8_t> request{5, 1, 0, 3, static_cast<uint8_t>(domain.size())};
    request.insert(request.end(), domain.begin(), domain.end());
    request.push_back(static_cast<uint8_t>(target >> 8));
    request.push_back(static_cast<uint8_t>(target));
    if (::send(fd, request.data(), request.size(), 0) != static_cast<ssize_t>(request.size())) {
        return false;
    }
    uint8_t reply[10];
    if (::recv(fd, reply, 10, 0) != 10 || reply[1] != 0) return false;

    size_t length = std::strlen(payload);
    if (::send(fd, payload, length, 0) != static_cast<ssize_t>(length)) return false;
    uint8_t echoed[64];
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, echoed + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return std::memcmp(echoed, payload, length) == 0;
}

}  // namespace

int main() {
    uint16_t echo_port = start_echo();
    uint16_t plain_port = free_port();
    uint16_t auth_port = free_port();

    // Both authentication modes share the standalone resolver.
    std::string config_text = R"({
      "dns": {
        "hosts": {
          "echo.kerlico.internal": "127.0.0.1"
        }
      },
      "landings": {
        "upstream": { "protocol": "socks", "address": "203.0.113.10", "port": 1080 }
      },
      "landingPolicies": { "pool": { "targets": ["upstream"] } },
      "defaultLandingPolicy": "pool",
      "inbounds": [
        {
          "tag": "plain", "protocol": "socks", "listen": "0.0.0.0", "port": )" +
        std::to_string(plain_port) + R"(,
          "settings": { "auth": "noauth" }
        },
        {
          "tag": "auth", "protocol": "socks", "listen": "0.0.0.0", "port": )" +
        std::to_string(auth_port) + R"(,
          "settings": { "auth": "password" },
          "users": [{ "email": "alice@example", "user": "alice", "pass": "secret" }]
        }
      ]
    })";

    Server server;
    std::string error;
    const bool server_started = server.run(config_text, error);
    assert(server_started);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    const bool ok_plain = socks_connect_relay(plain_port, echo_port, "via plain");
    assert(ok_plain);
    const bool ok_dns = socks_connect_domain_relay(
        plain_port, "echo.kerlico.internal", echo_port, "via standalone dns");
    assert(ok_dns);
    const bool ok_auth = socks_connect_relay(auth_port, echo_port, "via auth", "alice", "secret");
    assert(ok_auth);

    const uint64_t expected_plain_bytes =
        std::strlen("via plain") + std::strlen("via standalone dns");
    const uint64_t expected_auth_bytes = std::strlen("via auth");
    for (int i = 0; i < 50; ++i) {
        if (server.stats().get("inbound>>>plain>>>traffic>>>downlink") >= expected_plain_bytes &&
            server.stats().get("inbound>>>auth>>>traffic>>>downlink") >= expected_auth_bytes) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    assert(server.stats().get("inbound>>>plain>>>traffic>>>uplink") == expected_plain_bytes);
    assert(server.stats().get("inbound>>>plain>>>traffic>>>downlink") == expected_plain_bytes);
    assert(server.stats().get("inbound>>>auth>>>traffic>>>uplink") == expected_auth_bytes);
    assert(server.stats().get("inbound>>>auth>>>traffic>>>downlink") == expected_auth_bytes);
    assert(server.stats().get("user>>>alice@example>>>traffic>>>uplink") == expected_auth_bytes);
    assert(server.stats().get("user>>>alice@example>>>traffic>>>downlink") == expected_auth_bytes);
    assert(server.stats().get("outbound>>>native-v4>>>traffic>>>uplink") ==
           expected_plain_bytes + expected_auth_bytes);
    assert(server.stats().get("outbound>>>native-v4>>>traffic>>>downlink") ==
           expected_plain_bytes + expected_auth_bytes);

    // A config naming an uncompiled protocol is rejected without starting.
    Server broken;
    const bool broken_started = broken.run(R"({
      "inbounds": [{ "tag": "n", "protocol": "uncompiled-test", "listen": "0.0.0.0", "port": 1 }]
    })", error);
    assert(!broken_started);
    assert(error == "protocol not compiled: uncompiled-test");

    // Classic AEAD works for ss and shadowsocks in both roles. The ss2022 alias rejects it.
    {
        uint16_t ss_port = free_port();
        uint16_t socks_entry = free_port();
        Server ss_srv;
        std::string ss_cfg = R"({
          "dns": { "hosts": { "ss-echo.internal": "127.0.0.1" } },
          "landings": {
            "classic-ss": {
              "protocol": "ss",
              "address": "127.0.0.1",
              "port": )" + std::to_string(ss_port) + R"(,
              "settings": { "method": "aes-256-gcm", "password": "classic-srv-password" }
            }
          },
          "inbounds": [
            {
              "tag": "ss-in", "protocol": "shadowsocks", "listen": "127.0.0.1", "port": )" +
            std::to_string(ss_port) + R"(,
              "settings": { "method": "aes-256-gcm", "password": "classic-srv-password" }
            },
            {
              "tag": "entry", "protocol": "socks", "listen": "127.0.0.1", "port": )" +
            std::to_string(socks_entry) + R"(,
              "settings": { "auth": "noauth" },
              "rules": [{ "domain": ["ss-echo.internal"], "outbound": "landing:classic-ss" }]
            }
          ]
        })";
        const bool ss_started = ss_srv.run(ss_cfg, error);
        assert(ss_started);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        const bool ok_ss = socks_connect_domain_relay(
            socks_entry, "ss-echo.internal", echo_port, "via classic ss");
        assert(ok_ss);

        const uint64_t expected_ss_bytes = std::strlen("via classic ss");
        for (int i = 0; i < 50; ++i) {
            if (ss_srv.stats().get("inbound>>>entry>>>traffic>>>downlink") >= expected_ss_bytes) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        assert(ss_srv.stats().get("inbound>>>entry>>>traffic>>>uplink") == expected_ss_bytes);
        assert(ss_srv.stats().get("inbound>>>entry>>>traffic>>>downlink") == expected_ss_bytes);
        assert(ss_srv.stats().get(
                   "outbound>>>landing>>>endpoint>>>classic-ss>>>traffic>>>uplink") ==
               expected_ss_bytes);

        Server bad_ss2022;
        const bool bad_ss_started = bad_ss2022.run(R"({
          "inbounds": [{
            "tag": "bad", "protocol": "ss2022", "listen": "127.0.0.1", "port": 1080,
            "settings": { "method": "aes-256-gcm", "password": "pw" }
          }]
        })", error);
        assert(!bad_ss_started);
        assert(error == "node bad failed to start: ss2022 nodes need a 2022-blake3 method");
    }

    // Zero-downtime hot reload via gRPC Config/Reload & Status/Get keeps active user
    // connections uninterrupted while applying incremental user, DNS, and node diffs.
    {
        const uint16_t api_port = free_port();
        const uint16_t auth_p = free_port();
        const uint16_t extra_p = free_port();
        auto make_cfg = [&](bool with_bob, bool with_extra, uint16_t cfg_api_port) {
            std::string users = R"({ "email": "alice@example", "username": "alice", "password": "pw-alice-secret" })";
            if (with_bob) {
                users += R"(, { "email": "bob@example", "username": "bob", "password": "pw-bob-secret" })";
            }
            std::string extra_node;
            if (with_extra) {
                extra_node = R"(, { "tag": "extra", "protocol": "socks", "listen": "127.0.0.1", "port": )" +
                             std::to_string(extra_p) + R"(, "settings": { "auth": "noauth" } })";
            }
            return std::string(R"({
              "api": { "listen": "127.0.0.1", "port": )") + std::to_string(cfg_api_port) + R"( },
              "dns": { "hosts": { "reload-echo.internal": "127.0.0.1" } },
              "inbounds": [
                {
                  "tag": "auth", "protocol": "socks", "listen": "127.0.0.1", "port": )" +
                   std::to_string(auth_p) + R"(,
                  "settings": { "auth": "password" },
                  "users": [)" + users + R"(]
                })" + extra_node + R"(
              ]
            })";
        };

        Server live;
        assert(live.run(make_cfg(/*with_bob=*/false, /*with_extra=*/false, api_port), error));
        std::this_thread::sleep_for(std::chrono::milliseconds(60));

        // Open a live authenticated SOCKS5 TCP connection for alice and keep it open across reload.
        int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(cfd >= 0);
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(auth_p);
        ::inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
        assert(::connect(cfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0);
        auto send_all = [](int fd, const void* buf, size_t len) {
            const auto* p = static_cast<const uint8_t*>(buf);
            size_t off = 0;
            while (off < len) {
                const ssize_t n = ::send(fd, p + off, len - off, 0);
                if (n <= 0) return false;
                off += static_cast<size_t>(n);
            }
            return true;
        };
        auto recv_exact = [](int fd, void* buf, size_t len) {
            auto* p = static_cast<uint8_t*>(buf);
            size_t off = 0;
            while (off < len) {
                const ssize_t n = ::recv(fd, p + off, len - off, 0);
                if (n <= 0) return false;
                off += static_cast<size_t>(n);
            }
            return true;
        };
        const uint8_t greet[3] = {5, 1, 2};
        assert(send_all(cfd, greet, 3));
        uint8_t chosen[2]{};
        assert(recv_exact(cfd, chosen, 2) && chosen[0] == 5 && chosen[1] == 2);
        std::vector<uint8_t> auth_req = {1, 5, 'a', 'l', 'i', 'c', 'e', 15};
        const char* apw = "pw-alice-secret";
        auth_req.insert(auth_req.end(), apw, apw + 15);
        assert(send_all(cfd, auth_req.data(), auth_req.size()));
        uint8_t auth_rep[2]{};
        assert(recv_exact(cfd, auth_rep, 2) && auth_rep[1] == 0);
        uint8_t conn_req[10] = {5, 1, 0, 1, 127, 0, 0, 1,
                                static_cast<uint8_t>(echo_port >> 8),
                                static_cast<uint8_t>(echo_port & 0xFF)};
        assert(send_all(cfd, conn_req, 10));
        uint8_t conn_rep[10]{};
        assert(recv_exact(cfd, conn_rep, 10) && conn_rep[1] == 0);

        const char* msg1 = "before-reload";
        assert(send_all(cfd, msg1, std::strlen(msg1)));
        char rbuf[64]{};
        assert(recv_exact(cfd, rbuf, std::strlen(msg1)) &&
               std::memcmp(rbuf, msg1, std::strlen(msg1)) == 0);

        // Hot-reload via gRPC: add bob to existing `auth` node and add `extra` node.
        ReloadOutcome rout;
        std::string terr;
        assert(grpc_unary_config_reload("127.0.0.1", api_port,
                                        make_cfg(/*with_bob=*/true, /*with_extra=*/true, api_port),
                                        "", rout, terr));
        assert(rout.ok && !rout.requires_restart);
        assert(live.reload_generation() == 1);

        // Alice's pre-existing TCP stream continues working with zero interruption.
        const char* msg2 = "after-reload-still-alive";
        assert(send_all(cfd, msg2, std::strlen(msg2)));
        assert(recv_exact(cfd, rbuf, std::strlen(msg2)) &&
               std::memcmp(rbuf, msg2, std::strlen(msg2)) == 0);
        ::close(cfd);

        // New user bob and new node extra work immediately.
        assert(socks_connect_relay(auth_p, echo_port, "bob-ok", "bob", "pw-bob-secret"));
        assert(socks_connect_domain_relay(extra_p, "reload-echo.internal", echo_port, "extra-ok"));

        // Status/Get reports updated state and omits all passwords.
        std::string status_str;
        assert(grpc_unary_status_get("127.0.0.1", api_port, "", status_str, terr));
        assert(status_str.find("\"reloadGeneration\":1") != std::string::npos);
        assert(status_str.find("\"extra\"") != std::string::npos);
        assert(status_str.find("pw-alice-secret") == std::string::npos);
        assert(status_str.find("pw-bob-secret") == std::string::npos);

        // Changing immutable api.port is rejected with requiresRestart=true without breaking live server.
        const uint16_t other_api_port = free_port();
        ReloadOutcome bad_out;
        assert(grpc_unary_config_reload("127.0.0.1", api_port,
                                        make_cfg(true, true, other_api_port),
                                        "", bad_out, terr));
        assert(!bad_out.ok && bad_out.requires_restart);
        assert(live.reload_generation() == 1);
    }

    // API Bearer tokenFile authentication: rejects permissive file mode, rejects missing/wrong token
    // with gRPC status 16, and allows requests carrying the matching token without leaking it.
    {
        const std::string tok_path =
            "/tmp/kerlico-api-token-" + std::to_string(::getpid()) + ".key";
        const std::string tok_val = "kerlico-test-api-token-0123456789abcdef";
        {
            std::FILE* f = std::fopen(tok_path.c_str(), "wb");
            assert(f != nullptr);
            assert(std::fwrite(tok_val.data(), 1, tok_val.size(), f) == tok_val.size());
            std::fputc('\n', f);
            std::fclose(f);
        }
        struct FileCleanup {
            std::string path;
            ~FileCleanup() { (void)::unlink(path.c_str()); }
        } cleanup{tok_path};

        const uint16_t tok_api_port = free_port();
        const std::string tok_cfg = R"({
          "api": { "listen": "127.0.0.1", "port": )" + std::to_string(tok_api_port) +
                                    R"(, "tokenFile": ")" + tok_path + R"(" },
          "inbounds": []
        })";

        // 0644 permissions must be rejected without leaking the file path or token.
        assert(::chmod(tok_path.c_str(), 0644) == 0);
        {
            Server bad_perm;
            std::string perm_err;
            assert(!bad_perm.run(tok_cfg, perm_err));
            assert(perm_err.find(tok_path) == std::string::npos);
            assert(perm_err.find(tok_val) == std::string::npos);
        }

        // 0600 permissions succeed and enforce Bearer auth on Status/Get and Config/Reload.
        assert(::chmod(tok_path.c_str(), 0600) == 0);
        Server authed;
        assert(authed.run(tok_cfg, error));

        std::string st_body;
        std::string err_unauth;
        assert(!grpc_unary_status_get("127.0.0.1", tok_api_port, "", st_body, err_unauth));
        assert(err_unauth == "grpc error status 16");
        assert(!grpc_unary_status_get("127.0.0.1", tok_api_port, "", st_body, err_unauth, 5000,
                                      "wrong-token-value-123456"));
        assert(err_unauth == "grpc error status 16");

        assert(grpc_unary_status_get("127.0.0.1", tok_api_port, "", st_body, err_unauth, 5000,
                                     tok_val));
        assert(st_body.find(tok_val) == std::string::npos);

        ReloadOutcome ro;
        assert(!grpc_unary_config_reload("127.0.0.1", tok_api_port, tok_cfg, "", ro, err_unauth,
                                         5000, ""));
        assert(err_unauth == "grpc error status 16");
        assert(grpc_unary_config_reload("127.0.0.1", tok_api_port, tok_cfg, "", ro, err_unauth,
                                        5000, tok_val));
        assert(ro.ok);
    }

    std::printf("server assembly tests ok\n");
    return 0;
}
