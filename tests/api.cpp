#include "kerlico/server/server.hpp"
#include "lshpack.h"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

void test_api_shutdown() {
    Stats stats;
    GrpcApiServer api(stats, {}, {});
    const bool started = api.start("127.0.0.1", 0);
    assert(started);
    const auto port = api.bound_port();
    assert(port != 0);
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    const int conn_rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    assert(conn_rc == 0);

    // Receive SETTINGS so the worker is known to own this idle connection.
    const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const ssize_t sent_preface = ::send(fd, preface, 24, 0);
    assert(sent_preface == 24);
    timeval timeout{5, 0};
    const int opt_rc = ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    assert(opt_rc == 0);
    uint8_t settings[15];
    const ssize_t got_settings = ::recv(fd, settings, sizeof(settings), MSG_WAITALL);
    assert(got_settings == sizeof(settings));
    assert(settings[3] == 4);
    api.stop();
    assert(api.bound_port() == 0);
    const ssize_t eof_rc = ::recv(fd, settings, 1, 0);
    assert(eof_rc == 0);
    ::close(fd);
    const bool restarted = api.start("127.0.0.1", port);
    assert(restarted);
    assert(api.bound_port() == port);
}

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
    uint16_t p = ntohs(bound.sin_port);
    ::close(fd);
    return p;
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
    const int listen_rc = ::listen(fd, 16);
    assert(listen_rc == 0);
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    const int name_rc = ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
    assert(name_rc == 0);
    const uint16_t port = ntohs(bound.sin_port);
    assert(port != 0);
    std::thread([fd]() {
        for (;;) {
            int c = ::accept(fd, nullptr, nullptr);
            if (c < 0) break;
            std::thread([c]() {
                uint8_t buf[1024];
                for (;;) {
                    ssize_t n = ::recv(c, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    ::send(c, buf, static_cast<size_t>(n), 0);
                }
                ::close(c);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

std::vector<uint8_t> h2_frame(uint8_t type, uint8_t flags, uint32_t sid,
                              const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out(9 + payload.size());
    size_t len = payload.size();
    out[0] = static_cast<uint8_t>((len >> 16) & 0xFF);
    out[1] = static_cast<uint8_t>((len >> 8) & 0xFF);
    out[2] = static_cast<uint8_t>(len & 0xFF);
    out[3] = type;
    out[4] = flags;
    out[5] = static_cast<uint8_t>((sid >> 24) & 0x7F);
    out[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    out[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    out[8] = static_cast<uint8_t>(sid & 0xFF);
    if (!payload.empty()) std::memcpy(out.data() + 9, payload.data(), payload.size());
    return out;
}

void push_varint(std::vector<uint8_t>& out, uint64_t v) {
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        out.push_back(b);
    } while (v != 0);
}

std::vector<uint8_t> proto_str(uint32_t field, const std::string& s) {
    std::vector<uint8_t> out;
    push_varint(out, (uint64_t(field) << 3) | 2);
    push_varint(out, s.size());
    out.insert(out.end(), s.begin(), s.end());
    return out;
}

std::pair<std::string, std::vector<uint8_t>> grpc_call(uint16_t port, const std::string& path,
                                                       const std::vector<uint8_t>& proto) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    const int conn_rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    assert(conn_rc == 0);

    const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const ssize_t sent_preface = ::send(fd, preface, 24, 0);
    assert(sent_preface == 24);
    auto sf = h2_frame(4, 0, 0, {});
    ::send(fd, sf.data(), sf.size(), 0);

    lshpack_enc enc;
    const int enc_rc = lshpack_enc_init(&enc);
    assert(enc_rc == 0);
    std::vector<uint8_t> hblock;
    auto enc_hdr = [&](std::string_view k, std::string_view v) {
        std::string scratch;
        scratch.append(k);
        scratch.append(v);
        lsxpack_header_t xhdr;
        lsxpack_header_set_offset2(&xhdr, scratch.data(), 0, k.size(), k.size(), v.size());
        uint8_t tmp[512];
        unsigned char* end = lshpack_enc_encode(&enc, tmp, tmp + sizeof(tmp), &xhdr);
        hblock.insert(hblock.end(), tmp, end);
    };
    enc_hdr(":method", "POST");
    enc_hdr(":path", path);
    enc_hdr(":scheme", "http");
    enc_hdr("content-type", "application/grpc");
    lshpack_enc_cleanup(&enc);

    auto hf = h2_frame(1, 0x04, 1, hblock);
    ::send(fd, hf.data(), hf.size(), 0);

    std::vector<uint8_t> gbody(5 + proto.size());
    gbody[0] = 0;
    uint32_t plen = static_cast<uint32_t>(proto.size());
    gbody[1] = static_cast<uint8_t>((plen >> 24) & 0xFF);
    gbody[2] = static_cast<uint8_t>((plen >> 16) & 0xFF);
    gbody[3] = static_cast<uint8_t>((plen >> 8) & 0xFF);
    gbody[4] = static_cast<uint8_t>(plen & 0xFF);
    if (!proto.empty()) std::memcpy(gbody.data() + 5, proto.data(), proto.size());
    auto df = h2_frame(0, 0x01, 1, gbody);
    ::send(fd, df.data(), df.size(), 0);

    lshpack_dec dec;
    lshpack_dec_init(&dec);
    std::string status;
    std::vector<uint8_t> raw_data;
    for (;;) {
        uint8_t hdr[9];
        if (::recv(fd, hdr, 9, MSG_WAITALL) != 9) break;
        uint32_t flen = (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | hdr[2];
        uint8_t ftype = hdr[3];
        std::vector<uint8_t> fpay(flen);
        if (flen > 0 && ::recv(fd, fpay.data(), flen, MSG_WAITALL) != static_cast<ssize_t>(flen)) {
            break;
        }
        if (ftype == 1 && !fpay.empty()) {
            const unsigned char* src = fpay.data();
            const unsigned char* src_end = src + fpay.size();
            char dbuf[4096];
            while (src < src_end) {
                lsxpack_header_t xhdr;
                lsxpack_header_prepare_decode(&xhdr, dbuf, 0, sizeof(dbuf));
                if (lshpack_dec_decode(&dec, &src, src_end, &xhdr) != 0) break;
                std::string_view k(lsxpack_header_get_name(&xhdr), xhdr.name_len);
                std::string_view v(lsxpack_header_get_value(&xhdr), xhdr.val_len);
                if (k == "grpc-status") status.assign(v);
            }
        } else if (ftype == 0) {
            raw_data.insert(raw_data.end(), fpay.begin(), fpay.end());
        }
        if (!status.empty()) break;
    }
    lshpack_dec_cleanup(&dec);
    ::close(fd);
    std::vector<uint8_t> unpacked;
    if (raw_data.size() >= 5 && raw_data[0] == 0) {
        unpacked.assign(raw_data.begin() + 5, raw_data.end());
    }
    return {status, unpacked};
}

bool socks_auth_connect(uint16_t socks_port, const std::string& domain, uint16_t target_port,
                        const std::string& user, const std::string& pass,
                        const std::string& payload) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(socks_port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return false;

    uint8_t hello[] = {5, 1, 2};
    if (::send(fd, hello, 3, 0) != 3) {
        ::close(fd);
        return false;
    }
    uint8_t method[2];
    if (::recv(fd, method, 2, MSG_WAITALL) != 2 || method[1] != 2) {
        ::close(fd);
        return false;
    }

    std::vector<uint8_t> auth{1, static_cast<uint8_t>(user.size())};
    auth.insert(auth.end(), user.begin(), user.end());
    auth.push_back(static_cast<uint8_t>(pass.size()));
    auth.insert(auth.end(), pass.begin(), pass.end());
    ::send(fd, auth.data(), auth.size(), 0);
    uint8_t astatus[2];
    if (::recv(fd, astatus, 2, MSG_WAITALL) != 2 || astatus[1] != 0) {
        ::close(fd);
        return false;
    }

    std::vector<uint8_t> req{5, 1, 0, 3, static_cast<uint8_t>(domain.size())};
    req.insert(req.end(), domain.begin(), domain.end());
    req.push_back(static_cast<uint8_t>(target_port >> 8));
    req.push_back(static_cast<uint8_t>(target_port & 0xFF));
    ::send(fd, req.data(), req.size(), 0);
    uint8_t rep[10];
    if (::recv(fd, rep, 10, MSG_WAITALL) != 10 || rep[1] != 0) {
        ::close(fd);
        return false;
    }

    ::send(fd, payload.data(), payload.size(), 0);
    std::string echoed(payload.size(), '\0');
    if (::recv(fd, echoed.data(), echoed.size(), MSG_WAITALL) !=
        static_cast<ssize_t>(payload.size())) {
        ::close(fd);
        return false;
    }
    ::close(fd);
    return echoed == payload;
}

class MemoryEchoStream : public InboundStream {
public:
    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(m_);
        cv_.wait(lock, [&] { return !buf_.empty() || closed_; });
        if (buf_.empty()) return 0;
        size_t n = std::min(capacity, buf_.size());
        std::memcpy(buffer, buf_.data(), n);
        buf_.erase(0, n);
        return n;
    }
    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(m_);
        buf_.append(reinterpret_cast<const char*>(data), length);
        cv_.notify_all();
        return length;
    }
    void close_write() override {
        std::lock_guard<std::mutex> lock(m_);
        closed_ = true;
        cv_.notify_all();
    }
private:
    std::mutex m_;
    std::condition_variable cv_;
    std::string buf_;
    bool closed_{false};
};

}  // namespace

int main() {
    test_api_shutdown();
    uint16_t echo_port = start_echo();
    uint16_t socks_port = free_port();
    uint16_t api_port = free_port();

    std::string cfg = R"({
      "dns": {
        "hosts": {
          "direct.kerlico.test": "127.0.0.1"
        }
      },
      "api": { "listen": "127.0.0.1", "port": )" + std::to_string(api_port) + R"( },
      "inbounds": [{
        "tag": "auth-node",
        "protocol": "socks",
        "listen": "0.0.0.0",
        "port": )" + std::to_string(socks_port) + R"(,
        "sniff": true,
        "outbound": "default",
        "rules": [
          { "domain": ["landed.kerlico.test"], "outbound": "landing:mem-ep" },
          { "domain": ["direct.kerlico.test"], "outbound": "native-v4" }
        ],
        "settings": { "auth": "password" },
        "users": []
      }],
      "landings": {
        "mem-ep": { "protocol": "socks", "address": "127.0.0.1", "port": 1080 }
      }
    })";

    Server server;
    std::string error;
    const bool server_started = server.run(cfg, error);
    assert(server_started);
    // An in-memory landing isolates endpoint accounting from the native echo server.
    server.outbound().add_landing_endpoint(
        {"mem-ep", [](const Destination&) -> std::shared_ptr<InboundStream> {
             return std::make_shared<MemoryEchoStream>();
         }});

    // Authentication must fail until the API installs the account.
    const bool pre_add_ok = socks_auth_connect(
        socks_port, "direct.kerlico.test", echo_port, "bob", "pw123", "hello");
    assert(!pre_add_ok);

    std::vector<uint8_t> add_req;
    auto f1 = proto_str(1, "auth-node");
    auto f2 = proto_str(2, "bob@example");
    auto kv1 = proto_str(1, "user");
    auto kv1v = proto_str(2, "bob");
    kv1.insert(kv1.end(), kv1v.begin(), kv1v.end());
    auto kv2 = proto_str(1, "pass");
    auto kv2v = proto_str(2, "pw123");
    kv2.insert(kv2.end(), kv2v.begin(), kv2v.end());
    add_req.insert(add_req.end(), f1.begin(), f1.end());
    add_req.insert(add_req.end(), f2.begin(), f2.end());
    auto e1 = proto_str(3, std::string(reinterpret_cast<char*>(kv1.data()), kv1.size()));
    auto e2 = proto_str(3, std::string(reinterpret_cast<char*>(kv2.data()), kv2.size()));
    add_req.insert(add_req.end(), e1.begin(), e1.end());
    add_req.insert(add_req.end(), e2.begin(), e2.end());

    auto [add_status, _] = grpc_call(api_port, "/kerlico.Users/Add", add_req);
    assert(add_status == "0");

    // The two hostnames select native IPv4 through standalone DNS and landing mem-ep.
    const bool ok_direct = socks_auth_connect(
        socks_port, "direct.kerlico.test", echo_port, "bob", "pw123", "native-payload");
    assert(ok_direct);
    const bool ok_landed = socks_auth_connect(
        socks_port, "landed.kerlico.test", 443, "bob", "pw123", "landed-payload-123");
    assert(ok_landed);

    // Compare the Stats/Get protobuf bytes, including the counter field number.
    std::string stat_key = "outbound>>>landing>>>endpoint>>>mem-ep>>>traffic>>>uplink";
    auto [st_status, st_body] =
        grpc_call(api_port, "/kerlico.Stats/Get", proto_str(1, stat_key));
    assert(st_status == "0");
    assert(!st_body.empty());
    std::vector<uint8_t> expected_st_body = proto_str(1, stat_key);
    expected_st_body.push_back(0x10);  // field 2 (varint value)
    push_varint(expected_st_body, std::strlen("landed-payload-123"));
    assert(st_body == expected_st_body);

    const std::string user_key = "user>>>bob@example>>>traffic>>>uplink";
    auto [ust_status, ust_body] =
        grpc_call(api_port, "/kerlico.Stats/Get", proto_str(1, user_key));
    assert(ust_status == "0");
    assert(!ust_body.empty());
    std::vector<uint8_t> expected_ust_body = proto_str(1, user_key);
    expected_ust_body.push_back(0x10);
    push_varint(expected_ust_body,
                std::strlen("native-payload") + std::strlen("landed-payload-123"));
    assert(ust_body == expected_ust_body);

    assert(server.stats().get("user>>>bob@example>>>traffic>>>uplink") ==
           std::strlen("native-payload") + std::strlen("landed-payload-123"));
    assert(server.stats().get(stat_key) == std::strlen("landed-payload-123"));
    assert(server.stats().get("outbound>>>native-v4>>>traffic>>>uplink") ==
           std::strlen("native-payload"));

    // Removal blocks new connections. Removing the same account again returns NOT_FOUND.
    std::vector<uint8_t> rem_req;
    rem_req.insert(rem_req.end(), f1.begin(), f1.end());
    rem_req.insert(rem_req.end(), f2.begin(), f2.end());
    auto [rem_status, __] = grpc_call(api_port, "/kerlico.Users/Remove", rem_req);
    assert(rem_status == "0");
    const bool post_rem_ok = socks_auth_connect(
        socks_port, "direct.kerlico.test", echo_port, "bob", "pw123", "after-remove");
    assert(!post_rem_ok);
    auto [rem_again, ___] = grpc_call(api_port, "/kerlico.Users/Remove", rem_req);
    assert(rem_again == "5");

    // Configuration mutation is outside the API and returns UNIMPLEMENTED.
    auto [unk_status, ____] = grpc_call(api_port, "/kerlico.Config/Mutate", {});
    assert(unk_status == "12");

    std::printf("api and node routing tests ok\n");
    return 0;
}
