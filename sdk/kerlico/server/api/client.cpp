#include "kerlico/server/api.hpp"
#include "http2.hpp"

#include "lshpack.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace kerlico {
namespace {

using namespace management;

constexpr char kH2Preface[24] = {'P', 'R', 'I', ' ', '*', ' ', 'H', 'T',
                                 'T', 'P', '/', '2', '.', '0', '\r', '\n',
                                 '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

void push_varint(std::vector<uint8_t>& out, uint64_t v) {
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        out.push_back(b);
    } while (v != 0);
}

void push_proto_str(std::vector<uint8_t>& out, uint32_t field, const std::string& s) {
    if (s.empty()) return;
    push_varint(out, (uint64_t(field) << 3) | 2);
    push_varint(out, s.size());
    out.insert(out.end(), s.begin(), s.end());
}

std::optional<std::pair<uint64_t, size_t>> read_varint(const uint8_t* buf, size_t len,
                                                       size_t offset) {
    uint64_t val = 0;
    unsigned shift = 0;
    size_t pos = offset;
    while (pos < len && shift < 64) {
        uint8_t b = buf[pos++];
        if (shift == 63 && b > 1) return std::nullopt;
        val |= uint64_t(b & 0x7F) << shift;
        if ((b & 0x80) == 0) return std::make_pair(val, pos);
        shift += 7;
    }
    return std::nullopt;
}

int connect_local_tcp(const std::string& host, uint16_t port, int timeout_ms, std::string& error) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, host.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, host.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        error = "invalid api address";
        return -1;
    }

    const int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
        error = "socket failed";
        return -1;
    }
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
    if (rc < 0 && errno != EINPROGRESS) {
        error = "connect failed";
        ::close(fd);
        return -1;
    }
    if (rc < 0) {
        pollfd pfd{fd, POLLOUT, 0};
        int pr = -1;
        do {
            pr = ::poll(&pfd, 1, timeout_ms);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0) {
            error = "connect timed out";
            ::close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) != 0 || so_err != 0) {
            error = "connect refused";
            ::close(fd);
            return -1;
        }
    }
    if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    return fd;
}

bool encode_header(lshpack_enc& enc, std::vector<uint8_t>& out,
                   const char* name, const char* val) {
    const size_t nlen = std::strlen(name);
    const size_t vlen = std::strlen(val);
    std::vector<char> storage(nlen + vlen);
    std::memcpy(storage.data(), name, nlen);
    std::memcpy(storage.data() + nlen, val, vlen);
    lsxpack_header_t xhdr;
    lsxpack_header_set_offset2(&xhdr, storage.data(), 0, nlen, nlen, vlen);
    uint8_t tmp[4096];
    unsigned char* end = lshpack_enc_encode(&enc, tmp, tmp + sizeof(tmp), &xhdr);
    if (!end || end == tmp) return false;
    out.insert(out.end(), tmp, end);
    return true;
}

bool grpc_unary_call(const std::string& host, uint16_t port, const char* path,
                     const std::vector<uint8_t>& req_proto,
                     std::vector<uint8_t>& resp_proto,
                     std::string& grpc_status,
                     std::string& error,
                     int timeout_ms,
                     const std::string& auth_token) {
    const int fd = connect_local_tcp(host, port, timeout_ms, error);
    if (fd < 0) return false;
    struct FdGuard {
        int fd;
        ~FdGuard() { ::close(fd); }
    } guard{fd};

    const TimePoint deadline = SteadyClock::now() + std::chrono::milliseconds(timeout_ms);

    // Send HTTP/2 client preface + SETTINGS (large initial window 4 MiB).
    if (!write_all(fd, -1, reinterpret_cast<const uint8_t*>(kH2Preface), 24, deadline)) {
        error = "failed to send HTTP/2 preface";
        return false;
    }
    const uint8_t cli_settings[6] = {0x00, 0x04, 0x00, 0x40, 0x00, 0x00};
    auto sframe = build_h2_frame(4, 0, 0, cli_settings, sizeof(cli_settings));
    if (!write_all(fd, -1, sframe.data(), sframe.size(), deadline)) {
        error = "failed to send SETTINGS";
        return false;
    }
    // Bump connection window by 4 MiB for large status responses.
    const uint8_t wu[4] = {0x00, 0x40, 0x00, 0x00};
    auto wframe = build_h2_frame(8, 0, 0, wu, sizeof(wu));
    if (!write_all(fd, -1, wframe.data(), wframe.size(), deadline)) {
        error = "failed to send WINDOW_UPDATE";
        return false;
    }

    lshpack_enc enc;
    if (lshpack_enc_init(&enc) != 0) {
        error = "hpack init failed";
        return false;
    }
    lshpack_enc_set_max_capacity(&enc, 0);
    std::vector<uint8_t> hblock;
    bool hdr_ok =
        encode_header(enc, hblock, ":method", "POST") &&
        encode_header(enc, hblock, ":scheme", "http") &&
        encode_header(enc, hblock, ":path", path) &&
        encode_header(enc, hblock, "content-type", "application/grpc") &&
        encode_header(enc, hblock, "te", "trailers");
    if (hdr_ok && !auth_token.empty()) {
        const std::string auth_val = "Bearer " + auth_token;
        hdr_ok = encode_header(enc, hblock, "authorization", auth_val.c_str());
    }
    lshpack_enc_cleanup(&enc);
    if (!hdr_ok) {
        error = "hpack encode failed";
        return false;
    }
    auto hframe = build_h2_frame(1, 0x04, 1, hblock.data(), hblock.size());
    if (!write_all(fd, -1, hframe.data(), hframe.size(), deadline)) {
        error = "failed to send HEADERS";
        return false;
    }

    // Wrap protobuf payload in 5-byte gRPC envelope and send as DATA frames.
    std::vector<uint8_t> envelope(5 + req_proto.size());
    envelope[0] = 0;
    const uint32_t mlen = static_cast<uint32_t>(req_proto.size());
    envelope[1] = static_cast<uint8_t>((mlen >> 24) & 0xFF);
    envelope[2] = static_cast<uint8_t>((mlen >> 16) & 0xFF);
    envelope[3] = static_cast<uint8_t>((mlen >> 8) & 0xFF);
    envelope[4] = static_cast<uint8_t>(mlen & 0xFF);
    if (!req_proto.empty()) std::memcpy(envelope.data() + 5, req_proto.data(), req_proto.size());

    size_t off = 0;
    while (off < envelope.size()) {
        const size_t chunk = std::min(kMaxFrameSize, envelope.size() - off);
        const uint8_t flags = (off + chunk == envelope.size()) ? 0x01 : 0x00;
        auto dframe = build_h2_frame(0, flags, 1, envelope.data() + off, chunk);
        if (!write_all(fd, -1, dframe.data(), dframe.size(), deadline)) {
            error = "failed to send DATA";
            return false;
        }
        off += chunk;
    }

    lshpack_dec dec;
    lshpack_dec_init(&dec);
    std::vector<uint8_t> recv_raw;
    grpc_status = "0";
    bool stream_done = false;
    while (!stream_done) {
        auto frame_opt = read_h2_frame(fd, -1, deadline);
        if (!frame_opt.has_value()) {
            lshpack_dec_cleanup(&dec);
            error = "connection closed before response completed";
            return false;
        }
        const H2Frame& f = *frame_opt;
        if (f.type == 4 && (f.flags & 0x01) == 0) {
            auto ack = build_h2_frame(4, 0x01, 0, nullptr, 0);
            (void)write_all(fd, -1, ack.data(), ack.size(), deadline);
            continue;
        }
        if (f.type == 6 && (f.flags & 0x01) == 0 && f.payload.size() == 8) {
            auto pong = build_h2_frame(6, 0x01, 0, f.payload.data(), 8);
            (void)write_all(fd, -1, pong.data(), pong.size(), deadline);
            continue;
        }
        if (f.type == 7) {
            lshpack_dec_cleanup(&dec);
            error = "server sent GOAWAY";
            return false;
        }
        if (f.stream_id != 1) continue;
        if (f.type == 3) {
            lshpack_dec_cleanup(&dec);
            error = "server reset stream";
            return false;
        }
        if (f.type == 1) {
            const unsigned char* src = f.payload.data();
            const unsigned char* src_end = src + f.payload.size();
            std::vector<char> dbuf(65536);
            while (src < src_end) {
                lsxpack_header_t xhdr;
                lsxpack_header_prepare_decode(&xhdr, dbuf.data(), 0, dbuf.size());
                if (lshpack_dec_decode(&dec, &src, src_end, &xhdr) != 0) break;
                std::string_view n(lsxpack_header_get_name(&xhdr), xhdr.name_len);
                std::string_view v(lsxpack_header_get_value(&xhdr), xhdr.val_len);
                if (n == "grpc-status") grpc_status.assign(v.data(), v.size());
            }
            if ((f.flags & 0x01) != 0) stream_done = true;
        } else if (f.type == 0) {
            constexpr size_t kMaxResponseBytes = 16 * 1024 * 1024;
            if (f.payload.size() > kMaxResponseBytes - recv_raw.size()) {
                lshpack_dec_cleanup(&dec);
                error = "gRPC response exceeds maximum size";
                return false;
            }
            recv_raw.insert(recv_raw.end(), f.payload.begin(), f.payload.end());
            if ((f.flags & 0x01) != 0) stream_done = true;
        }
    }
    lshpack_dec_cleanup(&dec);

    if (grpc_status != "0") {
        error = "grpc error status " + grpc_status;
        return false;
    }
    if (recv_raw.size() < 5 || recv_raw[0] != 0) {
        error = "malformed gRPC response envelope";
        return false;
    }
    const uint32_t rlen = (uint32_t(recv_raw[1]) << 24) | (uint32_t(recv_raw[2]) << 16) |
                          (uint32_t(recv_raw[3]) << 8) | uint32_t(recv_raw[4]);
    if (size_t(rlen) != recv_raw.size() - 5) {
        error = "truncated gRPC response";
        return false;
    }
    resp_proto.assign(recv_raw.begin() + 5, recv_raw.end());
    return true;
}

}  // namespace

bool grpc_unary_status_get(const std::string& host, uint16_t port,
                           const std::string& section, std::string& out_json,
                           std::string& error, int timeout_ms,
                           const std::string& auth_token) {
    std::vector<uint8_t> req;
    push_proto_str(req, 1, section);
    std::vector<uint8_t> resp;
    std::string grpc_status;
    if (!grpc_unary_call(host, port, "/kerlico.Status/Get", req, resp, grpc_status, error,
                         timeout_ms, auth_token)) {
        return false;
    }
    size_t pos = 0;
    out_json.clear();
    while (pos < resp.size()) {
        auto tag = read_varint(resp.data(), resp.size(), pos);
        if (!tag || (tag->first & 7) != 2) {
            error = "invalid status response";
            return false;
        }
        auto len = read_varint(resp.data(), resp.size(), tag->second);
        if (!len || len->first > resp.size() - len->second) {
            error = "invalid status response";
            return false;
        }
        if ((tag->first >> 3) == 1) {
            out_json.assign(reinterpret_cast<const char*>(resp.data() + len->second),
                            static_cast<size_t>(len->first));
        }
        pos = len->second + static_cast<size_t>(len->first);
    }
    return true;
}

bool grpc_unary_config_reload(const std::string& host, uint16_t port,
                              const std::string& config_json,
                              const std::string& config_path,
                              ReloadOutcome& out, std::string& transport_error,
                              int timeout_ms,
                              const std::string& auth_token) {
    std::vector<uint8_t> req;
    push_proto_str(req, 1, config_json);
    push_proto_str(req, 2, config_path);
    std::vector<uint8_t> resp;
    std::string grpc_status;
    if (!grpc_unary_call(host, port, "/kerlico.Config/Reload", req, resp, grpc_status,
                         transport_error, timeout_ms, auth_token)) {
        return false;
    }
    out = ReloadOutcome{};
    size_t pos = 0;
    while (pos < resp.size()) {
        auto tag = read_varint(resp.data(), resp.size(), pos);
        if (!tag) {
            transport_error = "invalid reload response";
            return false;
        }
        const uint64_t fnum = tag->first >> 3;
        const uint64_t wt = tag->first & 7;
        if (wt == 0) {
            auto v = read_varint(resp.data(), resp.size(), tag->second);
            if (!v) {
                transport_error = "invalid reload response";
                return false;
            }
            if (fnum == 1) out.ok = (v->first != 0);
            else if (fnum == 2) out.requires_restart = (v->first != 0);
            pos = v->second;
        } else if (wt == 2) {
            auto len = read_varint(resp.data(), resp.size(), tag->second);
            if (!len || len->first > resp.size() - len->second) {
                transport_error = "invalid reload response";
                return false;
            }
            std::string_view sv(reinterpret_cast<const char*>(resp.data() + len->second),
                                static_cast<size_t>(len->first));
            if (fnum == 3) out.error.assign(sv.data(), sv.size());
            else if (fnum == 4) out.summary_json.assign(sv.data(), sv.size());
            pos = len->second + static_cast<size_t>(len->first);
        } else {
            transport_error = "invalid reload response wire type";
            return false;
        }
    }
    return true;
}

}  // namespace kerlico
