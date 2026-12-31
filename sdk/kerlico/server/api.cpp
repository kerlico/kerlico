#include "api.hpp"
#include "kerlico/core/socket_tune.hpp"

#include "lshpack.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace kerlico {

namespace {

using SteadyClock = std::chrono::steady_clock;
using TimePoint = SteadyClock::time_point;

constexpr char kH2Preface[24] = {'P', 'R', 'I', ' ', '*', ' ', 'H', 'T',
                                 'T', 'P', '/', '2', '.', '0', '\r', '\n',
                                 '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

constexpr size_t kMaxFrameSize = 16384;
constexpr size_t kMaxMessageSize = 1024 * 1024;
constexpr size_t kMaxHeadersSize = 64 * 1024;
constexpr size_t kMaxStreams = 64;
constexpr size_t kMaxBlockedSendingStreams = 8;
constexpr size_t kMaxNoProgressFrames = 128;
constexpr size_t kMaxContinuationFrames = 16;
constexpr size_t kMaxEmptyDataFramesPerStream = 8;
constexpr int64_t kInitialWindow = 65535;
constexpr int64_t kMaxFlowControlWindow = 0x7FFFFFFFLL;

constexpr auto kHandshakeTimeout = std::chrono::seconds(10);
constexpr auto kConnectionIdleTimeout = std::chrono::seconds(30);
constexpr auto kFrameCompleteTimeout = std::chrono::seconds(5);
constexpr auto kStreamRequestTimeout = std::chrono::seconds(15);
constexpr auto kStreamZeroWindowTimeout = std::chrono::seconds(5);
constexpr auto kWriteTimeout = std::chrono::seconds(10);

void set_socket_opts(int fd) {
    kerlico::tune_tcp_socket(fd);
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

int remaining_timeout_ms(TimePoint deadline) noexcept {
    const auto now = SteadyClock::now();
    if (now >= deadline) return 0;
    const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return static_cast<int>(std::clamp<int64_t>(rem, 1, 30000));
}

bool read_exact(int fd, int stop_fd, uint8_t* out, size_t len, TimePoint deadline,
                std::optional<std::chrono::milliseconds> after_first_byte_cap = std::nullopt) {
    size_t got = 0;
    bool clamped = false;
    while (got < len) {
        const int wait_ms = remaining_timeout_ms(deadline);
        if (wait_ms <= 0) return false;
        pollfd pfds[2] = {
            {fd, POLLIN, 0},
            {stop_fd, POLLIN, 0},
        };
        const nfds_t nfds = (stop_fd >= 0) ? 2 : 1;
        const int prc = ::poll(pfds, nfds, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (prc == 0) return false;
        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            return false;
        }
        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
            if ((pfds[0].revents & POLLNVAL) != 0) return false;
            continue;
        }
        ssize_t n = ::recv(fd, out + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        got += static_cast<size_t>(n);
        if (!clamped && after_first_byte_cap.has_value()) {
            clamped = true;
            const TimePoint frame_cap = SteadyClock::now() + *after_first_byte_cap;
            if (frame_cap < deadline) deadline = frame_cap;
        }
    }
    return true;
}

bool write_all(int fd, int stop_fd, const uint8_t* data, size_t len, TimePoint deadline) {
    size_t sent = 0;
    while (sent < len) {
        const int wait_ms = remaining_timeout_ms(deadline);
        if (wait_ms <= 0) return false;
        pollfd pfds[2] = {
            {fd, POLLOUT, 0},
            {stop_fd, POLLIN, 0},
        };
        const nfds_t nfds = (stop_fd >= 0) ? 2 : 1;
        const int prc = ::poll(pfds, nfds, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (prc == 0) return false;
        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            return false;
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[0].revents & POLLOUT) == 0) {
            return false;
        }
        if ((pfds[0].revents & POLLOUT) == 0) continue;
        ssize_t n = ::send(fd, data + sent, len - sent, send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

std::vector<uint8_t> build_h2_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                                    const uint8_t* payload, size_t length) {
    std::vector<uint8_t> out(9 + length);
    out[0] = static_cast<uint8_t>((length >> 16) & 0xFF);
    out[1] = static_cast<uint8_t>((length >> 8) & 0xFF);
    out[2] = static_cast<uint8_t>(length & 0xFF);
    out[3] = type;
    out[4] = flags;
    uint32_t sid = stream_id & 0x7FFFFFFFu;
    out[5] = static_cast<uint8_t>((sid >> 24) & 0xFF);
    out[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    out[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    out[8] = static_cast<uint8_t>(sid & 0xFF);
    if (length > 0 && payload != nullptr) {
        std::memcpy(out.data() + 9, payload, length);
    }
    return out;
}

void send_goaway_and_shutdown_wr(int fd, int stop_fd, uint32_t last_stream_id,
                                 uint32_t error_code, bool send_goaway) noexcept {
    if (fd < 0) return;
    if (send_goaway) {
        const uint32_t sid = last_stream_id & 0x7FFFFFFFu;
        const uint8_t payload[8] = {
            static_cast<uint8_t>((sid >> 24) & 0xFF),
            static_cast<uint8_t>((sid >> 16) & 0xFF),
            static_cast<uint8_t>((sid >> 8) & 0xFF),
            static_cast<uint8_t>(sid & 0xFF),
            static_cast<uint8_t>((error_code >> 24) & 0xFF),
            static_cast<uint8_t>((error_code >> 16) & 0xFF),
            static_cast<uint8_t>((error_code >> 8) & 0xFF),
            static_cast<uint8_t>(error_code & 0xFF),
        };
        const auto goaway = build_h2_frame(7, 0, 0, payload, sizeof(payload));
        (void)write_all(fd, stop_fd, goaway.data(), goaway.size(),
                        SteadyClock::now() + std::chrono::milliseconds(250));
    }
    (void)::shutdown(fd, SHUT_WR);
    // Drain any queued/in-flight peer bytes briefly so closing does not abort
    // our queued GOAWAY + FIN with an immediate RST before the peer reads it.
    uint8_t discard[4096];
    const TimePoint drain_deadline = SteadyClock::now() + std::chrono::milliseconds(20);
    for (int i = 0; i < 64; ++i) {
#ifdef MSG_DONTWAIT
        const ssize_t n = ::recv(fd, discard, sizeof(discard), MSG_DONTWAIT);
        if (n > 0) continue;
        if (n == 0) break;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
#endif
        const int wait_ms = remaining_timeout_ms(drain_deadline);
        if (wait_ms <= 0) break;
        pollfd pfds[2] = {
            {fd, POLLIN, 0},
            {stop_fd, POLLIN, 0},
        };
        const nfds_t nfds = (stop_fd >= 0) ? 2 : 1;
        const int prc = ::poll(pfds, nfds, wait_ms);
        if (prc <= 0) break;
        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) break;
        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) == 0) break;
        const ssize_t rn = ::recv(fd, discard, sizeof(discard),
#ifdef MSG_DONTWAIT
                                  MSG_DONTWAIT
#else
                                  0
#endif
        );
        if (rn <= 0) break;
    }
}

struct H2Frame {
    uint8_t type{};
    uint8_t flags{};
    uint32_t stream_id{};
    std::vector<uint8_t> payload;
};

std::optional<H2Frame> read_h2_frame(int fd, int stop_fd, TimePoint header_deadline) {
    uint8_t hdr[9];
    const auto frame_cap =
        std::chrono::duration_cast<std::chrono::milliseconds>(kFrameCompleteTimeout);
    if (!read_exact(fd, stop_fd, hdr, 9, header_deadline, frame_cap)) return std::nullopt;
    uint32_t len = (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | uint32_t(hdr[2]);
    if (len > kMaxFrameSize) return std::nullopt;
    H2Frame f;
    f.type = hdr[3];
    f.flags = hdr[4];
    f.stream_id = ((uint32_t(hdr[5]) << 24) | (uint32_t(hdr[6]) << 16) |
                   (uint32_t(hdr[7]) << 8) | uint32_t(hdr[8])) &
                  0x7FFFFFFFu;
    if (len > 0) {
        const TimePoint body_deadline =
            std::min(header_deadline, SteadyClock::now() + kFrameCompleteTimeout);
        f.payload.resize(len);
        if (!read_exact(fd, stop_fd, f.payload.data(), len, body_deadline)) return std::nullopt;
    }
    return f;
}

void hpack_encode_pair(lshpack_enc& enc, std::vector<uint8_t>& out, std::string_view name,
                       std::string_view val) {
    std::string scratch;
    scratch.reserve(name.size() + val.size());
    scratch.append(name);
    scratch.append(val);
    lsxpack_header_t xhdr;
    lsxpack_header_set_offset2(&xhdr, scratch.data(), 0, name.size(), name.size(), val.size());
    uint8_t tmp[1024];
    unsigned char* end = lshpack_enc_encode(&enc, tmp, tmp + sizeof(tmp), &xhdr);
    if (end > tmp) {
        out.insert(out.end(), tmp, end);
    }
}

bool send_grpc_headers(int fd, int stop_fd, lshpack_enc& enc, uint32_t stream_id, bool initial,
                       const char* grpc_status, TimePoint deadline) {
    std::vector<uint8_t> block;
    block.reserve(128);
    if (initial) {
        hpack_encode_pair(enc, block, ":status", "200");
        hpack_encode_pair(enc, block, "content-type", "application/grpc");
    }
    if (grpc_status != nullptr) {
        hpack_encode_pair(enc, block, "grpc-status", grpc_status);
    }
    uint8_t flags = (grpc_status != nullptr) ? 0x05 : 0x04;  // END_HEADERS (+ END_STREAM)
    auto frame = build_h2_frame(1, flags, stream_id, block.data(), block.size());
    return write_all(fd, stop_fd, frame.data(), frame.size(), deadline);
}

// --- Minimal protobuf wire helpers ---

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

void push_varint(std::vector<uint8_t>& out, uint64_t v) {
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        out.push_back(b);
    } while (v != 0);
}

void push_proto_bytes(std::vector<uint8_t>& out, uint32_t field, const uint8_t* data, size_t len) {
    push_varint(out, (uint64_t(field) << 3) | 2);
    push_varint(out, len);
    out.insert(out.end(), data, data + len);
}

void push_proto_varint(std::vector<uint8_t>& out, uint32_t field, uint64_t val) {
    push_varint(out, (uint64_t(field) << 3) | 0);
    push_varint(out, val);
}

std::optional<std::pair<const uint8_t*, size_t>> unwrap_grpc_message(
    const std::vector<uint8_t>& raw) {
    if (raw.size() < 5 || raw[0] != 0) return std::nullopt;
    uint32_t mlen = (uint32_t(raw[1]) << 24) | (uint32_t(raw[2]) << 16) |
                    (uint32_t(raw[3]) << 8) | uint32_t(raw[4]);
    if (size_t(mlen) != raw.size() - 5) return std::nullopt;
    return std::make_pair(raw.data() + 5, size_t(mlen));
}

std::vector<uint8_t> wrap_grpc_message(const std::vector<uint8_t>& msg) {
    std::vector<uint8_t> out(5 + msg.size());
    out[0] = 0;
    uint32_t mlen = static_cast<uint32_t>(msg.size());
    out[1] = static_cast<uint8_t>((mlen >> 24) & 0xFF);
    out[2] = static_cast<uint8_t>((mlen >> 16) & 0xFF);
    out[3] = static_cast<uint8_t>((mlen >> 8) & 0xFF);
    out[4] = static_cast<uint8_t>(mlen & 0xFF);
    if (!msg.empty()) std::memcpy(out.data() + 5, msg.data(), msg.size());
    return out;
}

bool parse_kv_entry(const uint8_t* data, size_t len, Settings& out) {
    std::string k, v;
    size_t pos = 0;
    while (pos < len) {
        auto tag = read_varint(data, len, pos);
        if (!tag.has_value()) return false;
        pos = tag->second;
        uint64_t wire = tag->first & 0x07;
        uint64_t field = tag->first >> 3;
        if (wire != 2) return false;
        auto slen = read_varint(data, len, pos);
        if (!slen.has_value()) return false;
        pos = slen->second;
        if (slen->first > len - pos) return false;
        const size_t flen = static_cast<size_t>(slen->first);
        std::string text(reinterpret_cast<const char*>(data + pos), flen);
        pos += flen;
        if (field == 1) {
            k = std::move(text);
        } else if (field == 2) {
            v = std::move(text);
        } else {
            return false;
        }
    }
    if (k.empty()) return false;
    out[k] = std::move(v);
    return true;
}

struct ParsedGrpcFields {
    std::string f1;
    std::string f2;
    Settings settings;
};

std::optional<ParsedGrpcFields> parse_unary_proto(const uint8_t* buf, size_t len,
                                                  size_t max_text_field, bool allow_settings) {
    ParsedGrpcFields res;
    size_t pos = 0;
    while (pos < len) {
        auto tag = read_varint(buf, len, pos);
        if (!tag.has_value()) return std::nullopt;
        pos = tag->second;
        uint64_t wire = tag->first & 0x07;
        uint64_t field = tag->first >> 3;
        if (wire != 2) return std::nullopt;
        auto slen = read_varint(buf, len, pos);
        if (!slen.has_value()) return std::nullopt;
        pos = slen->second;
        if (slen->first > len - pos) return std::nullopt;
        const size_t flen = static_cast<size_t>(slen->first);
        if (field == 1 && max_text_field >= 1) {
            res.f1.assign(reinterpret_cast<const char*>(buf + pos), flen);
        } else if (field == 2 && max_text_field >= 2) {
            res.f2.assign(reinterpret_cast<const char*>(buf + pos), flen);
        } else if (field == 3 && allow_settings) {
            if (!parse_kv_entry(buf + pos, flen, res.settings)) return std::nullopt;
        } else {
            return std::nullopt;
        }
        pos += flen;
    }
    return res;
}

enum class GrpcMethod { Unknown, StatsGet, UsersAdd, UsersRemove };

struct H2StreamState {
    GrpcMethod method{GrpcMethod::Unknown};
    size_t header_bytes{0};
    size_t decoded_header_bytes{0};
    size_t empty_data_frames{0};
    int64_t send_window{kInitialWindow};
    std::vector<uint8_t> recv_data;
    bool sending{false};
    std::vector<uint8_t> send_data;
    size_t sent_offset{0};
    TimePoint deadline{};
    TimePoint hard_deadline{};
};

}  // namespace

GrpcApiServer::GrpcApiServer(Stats& stats, UserAddHandler on_add, UserRemoveHandler on_remove)
    : stats_(stats), on_add_(std::move(on_add)), on_remove_(std::move(on_remove)) {}

GrpcApiServer::~GrpcApiServer() { stop(); }

bool GrpcApiServer::start(const std::string& address, uint16_t port) {
    stop();
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, address.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, address.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }

    listen_fd_ = ::socket(family, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        ::setsockopt(listen_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    }
    if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(listen_fd_, 64) < 0 || !prepare_listener(listen_fd_) || !stop_pipe_.open()) {
        stop();
        return false;
    }
    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        bound_port_ = ntohs(family == AF_INET
                                ? reinterpret_cast<sockaddr_in*>(&bound)->sin_port
                                : reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    }
    stopping_.store(false);
    try {
        accept_thread_ = CompactThread([this]() { this->accept_loop(); });
    } catch (...) {
        stop();
        return false;
    }
    return true;
}

void GrpcApiServer::stop() {
    stopping_.store(true);
    stop_pipe_.signal();
    if (accept_thread_.joinable()) accept_thread_.join();
    {
        // Serialize shutdown with normal worker close to avoid fd reuse.
        std::lock_guard lock(clients_mutex_);
        for (auto& client : clients_) {
            if (client.fd >= 0) ::shutdown(client.fd, SHUT_RDWR);
        }
    }
    for (auto& client : clients_) {
        if (client.worker.joinable()) client.worker.join();
        if (client.fd >= 0) ::close(client.fd);
    }
    clients_.clear();
    if (listen_fd_ >= 0) ::close(listen_fd_);
    listen_fd_ = -1;
    stop_pipe_.reset();
}

void GrpcApiServer::accept_loop() {
    const int stop_fd = stop_pipe_.fd();
    for (;;) {
        int fd = accept_client(listen_fd_, stop_pipe_);
        if (fd < 0) break;
        set_socket_opts(fd);
        std::lock_guard lock(clients_mutex_);
        // Only completed workers have released their fd and the lock.
        clients_.remove_if([](Client& client) {
            if (client.fd >= 0) return false;
            if (client.worker.joinable()) client.worker.join();
            return true;
        });
        if (stopping_.load()) {
            ::close(fd);
            continue;
        }
        if (clients_.size() >= kMaxConcurrentClients) {
            send_goaway_and_shutdown_wr(fd, stop_fd, 0, 0x0bu, /*send_goaway=*/false);
            ::close(fd);
            continue;
        }
        try {
            auto& client = clients_.emplace_back();
            client.fd = fd;
            client.worker = CompactThread([this, &client, fd, stop_fd] {
                serve_connection(fd, stop_fd);
                std::lock_guard inner_lock(clients_mutex_);
                if (!stopping_.load()) {
                    ::close(fd);
                    client.fd = -1;
                }
            });
        } catch (...) {
            if (!clients_.empty() && !clients_.back().worker.joinable()) clients_.pop_back();
            ::close(fd);
        }
    }
}

void GrpcApiServer::serve_connection(int fd, int stop_fd) {
    const TimePoint handshake_deadline = SteadyClock::now() + kHandshakeTimeout;
    uint8_t preface[24];
    if (!read_exact(fd, stop_fd, preface, 24, handshake_deadline) ||
        std::memcmp(preface, kH2Preface, 24) != 0) {
        return;
    }

    // Send server SETTINGS (SETTINGS_MAX_CONCURRENT_STREAMS = 64).
    const uint8_t srv_settings[6] = {0x00, 0x03, 0x00, 0x00, 0x00,
                                     static_cast<uint8_t>(kMaxStreams)};
    auto settings_frame = build_h2_frame(4, 0, 0, srv_settings, sizeof(srv_settings));
    if (!write_all(fd, stop_fd, settings_frame.data(), settings_frame.size(), handshake_deadline)) {
        return;
    }

    lshpack_dec dec;
    lshpack_dec_init(&dec);
    lshpack_enc enc;
    if (lshpack_enc_init(&enc) != 0) {
        lshpack_dec_cleanup(&dec);
        return;
    }
    // Disable dynamic encoder table so responses never depend on peer table state.
    lshpack_enc_set_max_capacity(&enc, 0);

    std::map<uint32_t, H2StreamState> streams;
    int64_t conn_window = kInitialWindow;
    int64_t initial_stream_window = kInitialWindow;
    uint32_t last_stream_id = 0;
    size_t no_progress_frames = 0;
    TimePoint conn_idle_deadline = SteadyClock::now() + kConnectionIdleTimeout;

    auto flush_sending = [&](bool& made_progress) -> bool {
        made_progress = false;
        std::vector<uint32_t> done_ids;
        size_t blocked_sending = 0;
        const TimePoint now = SteadyClock::now();
        for (auto& [sid, st] : streams) {
            if (!st.sending) continue;
            const size_t before_off = st.sent_offset;
            while (st.sent_offset < st.send_data.size() && conn_window > 0 &&
                   st.send_window > 0) {
                size_t credit = static_cast<size_t>(std::min(conn_window, st.send_window));
                size_t chunk =
                    std::min({kMaxFrameSize, credit, st.send_data.size() - st.sent_offset});
                auto df = build_h2_frame(0, 0, sid, st.send_data.data() + st.sent_offset, chunk);
                if (!write_all(fd, stop_fd, df.data(), df.size(),
                               SteadyClock::now() + kWriteTimeout)) {
                    return false;
                }
                st.sent_offset += chunk;
                conn_window -= static_cast<int64_t>(chunk);
                st.send_window -= static_cast<int64_t>(chunk);
            }
            if (st.sent_offset > before_off) {
                made_progress = true;
                st.deadline = std::min(st.hard_deadline,
                                       SteadyClock::now() + kStreamZeroWindowTimeout);
            }
            if (st.sent_offset == st.send_data.size()) {
                if (!send_grpc_headers(fd, stop_fd, enc, sid, /*initial=*/false, "0",
                                       SteadyClock::now() + kWriteTimeout)) {
                    return false;
                }
                made_progress = true;
                done_ids.push_back(sid);
            } else {
                ++blocked_sending;
                if (now >= st.deadline) return false;
            }
        }
        for (uint32_t sid : done_ids) streams.erase(sid);
        if (made_progress) {
            conn_idle_deadline = SteadyClock::now() + kConnectionIdleTimeout;
        }
        return blocked_sending <= kMaxBlockedSendingStreams;
    };

    auto finish_request = [&](uint32_t sid) -> bool {
        auto it = streams.find(sid);
        if (it == streams.end() || it->second.sending) return false;
        H2StreamState& st = it->second;

        const char* status = "0";
        std::vector<uint8_t> reply_proto;

        if (st.method == GrpcMethod::Unknown) {
            status = "12";
        } else {
            auto msg = unwrap_grpc_message(st.recv_data);
            if (!msg.has_value()) {
                status = "3";
            } else if (st.method == GrpcMethod::StatsGet) {
                auto parsed = parse_unary_proto(msg->first, msg->second, 1, false);
                if (!parsed.has_value()) {
                    status = "3";
                } else {
                    uint64_t val = stats_.get(parsed->f1);
                    push_proto_bytes(reply_proto, 1,
                                     reinterpret_cast<const uint8_t*>(parsed->f1.data()),
                                     parsed->f1.size());
                    push_proto_varint(reply_proto, 2, val);
                }
            } else if (st.method == GrpcMethod::UsersAdd) {
                auto parsed = parse_unary_proto(msg->first, msg->second, 2, true);
                if (!parsed.has_value() || parsed->f1.empty() || parsed->f2.empty()) {
                    status = "3";
                } else {
                    bool ok = on_add_ && on_add_(parsed->f1, parsed->f2, parsed->settings);
                    status = ok ? "0" : "5";
                }
            } else if (st.method == GrpcMethod::UsersRemove) {
                auto parsed = parse_unary_proto(msg->first, msg->second, 2, false);
                if (!parsed.has_value() || parsed->f1.empty() || parsed->f2.empty()) {
                    status = "3";
                } else {
                    bool ok = on_remove_ && on_remove_(parsed->f1, parsed->f2);
                    status = ok ? "0" : "5";
                }
            }
        }

        if (std::strcmp(status, "0") != 0) {
            if (!send_grpc_headers(fd, stop_fd, enc, sid, /*initial=*/true, status,
                                   SteadyClock::now() + kWriteTimeout)) {
                return false;
            }
            streams.erase(it);
            conn_idle_deadline = SteadyClock::now() + kConnectionIdleTimeout;
            return true;
        }
        if (!send_grpc_headers(fd, stop_fd, enc, sid, /*initial=*/true, nullptr,
                               SteadyClock::now() + kWriteTimeout)) {
            return false;
        }
        st.sending = true;
        st.send_data = wrap_grpc_message(reply_proto);
        st.sent_offset = 0;
        st.recv_data.clear();
        st.deadline = std::min(st.hard_deadline,
                               SteadyClock::now() + kStreamZeroWindowTimeout);
        bool flushed_any = false;
        return flush_sending(flushed_any);
    };

    bool send_goaway = false;
    uint32_t goaway_error = 0x01u;  // PROTOCOL_ERROR

    while (!stopping_.load()) {
        const TimePoint now = SteadyClock::now();
        TimePoint next_deadline = conn_idle_deadline;
        bool expired = (now >= next_deadline);
        for (const auto& [_, st] : streams) {
            if (now >= st.deadline) {
                expired = true;
                break;
            }
            if (st.deadline < next_deadline) next_deadline = st.deadline;
        }
        if (expired) {
            send_goaway = !streams.empty();
            goaway_error = 0x0bu;  // ENHANCE_YOUR_CALM
            break;
        }

        auto frame_opt = read_h2_frame(fd, stop_fd, next_deadline);
        if (!frame_opt.has_value()) break;
        H2Frame frame = std::move(*frame_opt);
        bool end_stream = (frame.flags & 0x01) != 0;
        bool frame_made_progress = false;
        send_goaway = true;
        goaway_error = 0x01u;

        if (frame.type == 4) {  // SETTINGS
            if (frame.stream_id != 0 || (frame.payload.size() % 6) != 0) break;
            if ((frame.flags & 0x01) != 0) {
                if (!frame.payload.empty()) break;
            } else {
                bool bad_settings = false;
                for (size_t off = 0; off < frame.payload.size(); off += 6) {
                    uint16_t key = static_cast<uint16_t>(
                        (uint16_t(frame.payload[off]) << 8) | frame.payload[off + 1]);
                    uint32_t val = (uint32_t(frame.payload[off + 2]) << 24) |
                                   (uint32_t(frame.payload[off + 3]) << 16) |
                                   (uint32_t(frame.payload[off + 4]) << 8) |
                                   uint32_t(frame.payload[off + 5]);
                    if (key == 4) {  // INITIAL_WINDOW_SIZE
                        if (val > 0x7FFFFFFFu) {
                            bad_settings = true;
                            goaway_error = 0x03u;  // FLOW_CONTROL_ERROR
                            break;
                        }
                        int64_t delta = int64_t(val) - initial_stream_window;
                        for (auto& [_, st] : streams) {
                            if (delta > 0 && st.send_window > kMaxFlowControlWindow - delta) {
                                bad_settings = true;
                                goaway_error = 0x03u;
                                break;
                            }
                            st.send_window += delta;
                        }
                        if (bad_settings) break;
                        initial_stream_window = int64_t(val);
                    } else if (key == 5) {  // MAX_FRAME_SIZE
                        if (val < 16384 || val > 16777215) {
                            bad_settings = true;
                            break;
                        }
                    }
                }
                if (bad_settings) break;
                auto ack = build_h2_frame(4, 0x01, 0, nullptr, 0);
                if (!write_all(fd, stop_fd, ack.data(), ack.size(),
                               SteadyClock::now() + kWriteTimeout)) {
                    send_goaway = false;
                    break;
                }
                if (!flush_sending(frame_made_progress)) {
                    goaway_error = 0x0bu;
                    break;
                }
            }
        } else if (frame.type == 6) {  // PING
            if (frame.stream_id != 0 || frame.payload.size() != 8) {
                goaway_error = (frame.stream_id == 0) ? 0x06u : 0x01u;
                break;
            }
            if ((frame.flags & 0x01) == 0) {
                auto pong = build_h2_frame(6, 0x01, 0, frame.payload.data(), 8);
                if (!write_all(fd, stop_fd, pong.data(), pong.size(),
                               SteadyClock::now() + kWriteTimeout)) {
                    send_goaway = false;
                    break;
                }
            }
        } else if (frame.type == 8) {  // WINDOW_UPDATE
            if (frame.payload.size() != 4) {
                goaway_error = 0x06u;
                break;
            }
            uint32_t inc = ((uint32_t(frame.payload[0]) << 24) |
                            (uint32_t(frame.payload[1]) << 16) |
                            (uint32_t(frame.payload[2]) << 8) |
                            uint32_t(frame.payload[3])) &
                           0x7FFFFFFFu;
            if (inc == 0) break;
            if (frame.stream_id == 0) {
                if (conn_window > kMaxFlowControlWindow - int64_t(inc)) {
                    goaway_error = 0x03u;
                    break;
                }
                conn_window += int64_t(inc);
            } else if (auto it = streams.find(frame.stream_id); it != streams.end()) {
                if (it->second.send_window > kMaxFlowControlWindow - int64_t(inc)) {
                    goaway_error = 0x03u;
                    break;
                }
                it->second.send_window += int64_t(inc);
            }
            if (!flush_sending(frame_made_progress)) {
                goaway_error = 0x0bu;
                break;
            }
        } else if (frame.type == 3) {  // RST_STREAM
            if (frame.stream_id == 0 || frame.payload.size() != 4) break;
            streams.erase(frame.stream_id);
        } else if (frame.type == 7) {  // GOAWAY
            send_goaway = false;
            break;
        } else if (frame.type == 1) {  // HEADERS
            if (frame.stream_id == 0) break;
            bool initial = frame.stream_id > last_stream_id;
            if (initial) {
                if ((frame.stream_id % 2) == 0 || streams.size() >= kMaxStreams) break;
                last_stream_id = frame.stream_id;
                H2StreamState st;
                st.send_window = initial_stream_window;
                const TimePoint stream_now = SteadyClock::now();
                st.deadline = stream_now + kStreamRequestTimeout;
                st.hard_deadline = st.deadline;
                streams.emplace(frame.stream_id, std::move(st));
            } else if (!end_stream) {
                break;
            }
            auto it = streams.find(frame.stream_id);
            if (it == streams.end() || it->second.sending) break;

            // Strip optional PADDED / PRIORITY prefixes.
            size_t start = 0;
            size_t end = frame.payload.size();
            if ((frame.flags & 0x08) != 0) {
                if (end < 1) break;
                uint8_t pad = frame.payload[0];
                start += 1;
                if (start + pad > end) break;
                end -= pad;
            }
            if ((frame.flags & 0x20) != 0) {
                if (start + 5 > end) break;
                start += 5;
            }
            std::vector<uint8_t> block(frame.payload.begin() + static_cast<std::ptrdiff_t>(start),
                                       frame.payload.begin() + static_cast<std::ptrdiff_t>(end));
            uint8_t cur_flags = frame.flags;
            bool cont_ok = true;
            size_t cont_frames = 0;
            while ((cur_flags & 0x04) == 0) {  // END_HEADERS
                if (++cont_frames > kMaxContinuationFrames) {
                    cont_ok = false;
                    break;
                }
                auto next = read_h2_frame(fd, stop_fd, it->second.deadline);
                if (!next.has_value() || next->type != 9 || next->stream_id != frame.stream_id ||
                    next->payload.empty() ||
                    next->payload.size() > kMaxHeadersSize - block.size()) {
                    cont_ok = false;
                    break;
                }
                block.insert(block.end(), next->payload.begin(), next->payload.end());
                cur_flags = next->flags;
            }
            if (!cont_ok || block.size() > kMaxHeadersSize - it->second.header_bytes) break;
            it->second.header_bytes += block.size();

            if (!block.empty()) {
                const unsigned char* src = block.data();
                const unsigned char* src_end = src + block.size();
                std::vector<char> dec_buf(kMaxHeadersSize);
                bool hpack_ok = true;
                while (src < src_end) {
                    lsxpack_header_t xhdr;
                    lsxpack_header_prepare_decode(&xhdr, dec_buf.data(), 0, dec_buf.size());
                    if (lshpack_dec_decode(&dec, &src, src_end, &xhdr) != 0) {
                        hpack_ok = false;
                        break;
                    }
                    const size_t decoded_entry = static_cast<size_t>(xhdr.name_len) +
                                                 static_cast<size_t>(xhdr.val_len) + 32u;
                    if (decoded_entry > kMaxHeadersSize - it->second.decoded_header_bytes) {
                        hpack_ok = false;
                        break;
                    }
                    it->second.decoded_header_bytes += decoded_entry;
                    std::string_view name(lsxpack_header_get_name(&xhdr), xhdr.name_len);
                    std::string_view val(lsxpack_header_get_value(&xhdr), xhdr.val_len);
                    if (initial && name == ":path") {
                        if (val == "/kerlico.Stats/Get") {
                            it->second.method = GrpcMethod::StatsGet;
                        } else if (val == "/kerlico.Users/Add") {
                            it->second.method = GrpcMethod::UsersAdd;
                        } else if (val == "/kerlico.Users/Remove") {
                            it->second.method = GrpcMethod::UsersRemove;
                        } else {
                            it->second.method = GrpcMethod::Unknown;
                        }
                    }
                }
                if (!hpack_ok) break;
            } else if (initial) {
                break;
            }
            if (end_stream) {
                if (!finish_request(frame.stream_id)) {
                    goaway_error = 0x0bu;
                    break;
                }
                frame_made_progress = true;
            }
        } else if (frame.type == 0) {  // DATA
            auto it = streams.find(frame.stream_id);
            if (it == streams.end() || it->second.sending) break;
            size_t start = 0;
            size_t end = frame.payload.size();
            if ((frame.flags & 0x08) != 0) {
                if (end < 1) break;
                uint8_t pad = frame.payload[0];
                start += 1;
                if (start + pad > end) break;
                end -= pad;
            }
            size_t data_len = end - start;
            if (data_len == 0 && !end_stream) {
                if (++it->second.empty_data_frames > kMaxEmptyDataFramesPerStream) {
                    goaway_error = 0x0bu;
                    break;
                }
            }
            if (data_len > kMaxMessageSize - it->second.recv_data.size()) {
                goaway_error = 0x0bu;
                break;
            }
            if (data_len > 0) {
                it->second.recv_data.insert(
                    it->second.recv_data.end(),
                    frame.payload.begin() + static_cast<std::ptrdiff_t>(start),
                    frame.payload.begin() + static_cast<std::ptrdiff_t>(end));
                frame_made_progress = true;
            }
            if (!frame.payload.empty()) {
                uint32_t credit = static_cast<uint32_t>(frame.payload.size());
                uint8_t cbytes[4] = {static_cast<uint8_t>((credit >> 24) & 0xFF),
                                     static_cast<uint8_t>((credit >> 16) & 0xFF),
                                     static_cast<uint8_t>((credit >> 8) & 0xFF),
                                     static_cast<uint8_t>(credit & 0xFF)};
                auto wu0 = build_h2_frame(8, 0, 0, cbytes, 4);
                if (!write_all(fd, stop_fd, wu0.data(), wu0.size(),
                               SteadyClock::now() + kWriteTimeout)) {
                    send_goaway = false;
                    break;
                }
                if (!end_stream) {
                    auto wus = build_h2_frame(8, 0, frame.stream_id, cbytes, 4);
                    if (!write_all(fd, stop_fd, wus.data(), wus.size(),
                                   SteadyClock::now() + kWriteTimeout)) {
                        send_goaway = false;
                        break;
                    }
                }
            }
            if (end_stream) {
                if (!finish_request(frame.stream_id)) {
                    goaway_error = 0x0bu;
                    break;
                }
                frame_made_progress = true;
            }
        } else if (frame.type == 2) {  // PRIORITY
            if (frame.stream_id == 0 || frame.payload.size() != 5) break;
        } else if (frame.type == 5 || frame.type == 9) {  // PUSH_PROMISE or stray CONTINUATION
            break;
        }

        send_goaway = false;
        if (frame_made_progress) {
            no_progress_frames = 0;
        } else if (++no_progress_frames > kMaxNoProgressFrames) {
            send_goaway = true;
            goaway_error = 0x0bu;
            break;
        }
    }

    if (!stopping_.load()) {
        send_goaway_and_shutdown_wr(fd, stop_fd, last_stream_id, goaway_error, send_goaway);
    }

    lshpack_enc_cleanup(&enc);
    lshpack_dec_cleanup(&dec);
}

}  // namespace kerlico
