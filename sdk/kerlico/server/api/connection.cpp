#include "http2.hpp"
#include "rpc.hpp"

#include "lshpack.h"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <string_view>

namespace kerlico {
namespace {

using namespace management;

constexpr char kH2Preface[24] = {'P', 'R', 'I', ' ', '*', ' ', 'H', 'T',
                                 'T', 'P', '/', '2', '.', '0', '\r', '\n',
                                 '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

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
constexpr auto kStreamRequestTimeout = std::chrono::seconds(15);
constexpr auto kStreamZeroWindowTimeout = std::chrono::seconds(5);
constexpr auto kWriteTimeout = std::chrono::seconds(10);

struct H2StreamState {
    GrpcMethod method{GrpcMethod::Unknown};
    bool authorized{false};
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

void GrpcApiServer::serve_connection(int fd, int stop_fd) {
    const TimePoint handshake_deadline = SteadyClock::now() + kHandshakeTimeout;
    uint8_t preface[24];
    if (!read_exact(fd, stop_fd, preface, 24, handshake_deadline) ||
        std::memcmp(preface, kH2Preface, 24) != 0) {
        return;
    }

    // Advertise SETTINGS_MAX_CONCURRENT_STREAMS per HTTP/2 connection.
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

    auto flush_sending = [&](bool& made_progress, bool& io_failed) -> bool {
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
                    io_failed = true;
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
                    io_failed = true;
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

    auto finish_request = [&](uint32_t sid, bool& io_failed) -> bool {
        auto it = streams.find(sid);
        if (it == streams.end() || it->second.sending) return false;
        H2StreamState& st = it->second;

        if (!auth_token_.empty() && !st.authorized) {
            if (!send_grpc_headers(fd, stop_fd, enc, sid, /*initial=*/true, "16",
                                   SteadyClock::now() + kWriteTimeout)) {
                io_failed = true;
                return false;
            }
            streams.erase(it);
            conn_idle_deadline = SteadyClock::now() + kConnectionIdleTimeout;
            return true;
        }

        auto reply = dispatch_unary(st.method, st.recv_data, stats_, on_add_, on_remove_,
                                    on_status_, on_reload_);

        if (std::strcmp(reply.status, "0") != 0) {
            if (!send_grpc_headers(fd, stop_fd, enc, sid, /*initial=*/true, reply.status,
                                   SteadyClock::now() + kWriteTimeout)) {
                io_failed = true;
                return false;
            }
            streams.erase(it);
            conn_idle_deadline = SteadyClock::now() + kConnectionIdleTimeout;
            return true;
        }
        if (!send_grpc_headers(fd, stop_fd, enc, sid, /*initial=*/true, nullptr,
                               SteadyClock::now() + kWriteTimeout)) {
            io_failed = true;
            return false;
        }
        st.sending = true;
        st.send_data = std::move(reply.message);
        st.sent_offset = 0;
        st.recv_data.clear();
        st.deadline = std::min(st.hard_deadline,
                               SteadyClock::now() + kStreamZeroWindowTimeout);
        bool flushed_any = false;
        return flush_sending(flushed_any, io_failed);
    };

    bool saw_client_settings = false;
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

        if (!saw_client_settings) {
            if (frame.type != 4 || frame.stream_id != 0 || (frame.flags & 0x01) != 0) {
                break;
            }
            saw_client_settings = true;
        }

        if (frame.type == 4) {  // SETTINGS
            if (frame.stream_id != 0) break;
            if ((frame.payload.size() % 6) != 0) {
                goaway_error = 0x06u;
                break;
            }
            if ((frame.flags & 0x01) != 0) {
                if (!frame.payload.empty()) {
                    goaway_error = 0x06u;
                    break;
                }
            } else {
                bool bad_settings = false;
                for (size_t off = 0; off < frame.payload.size(); off += 6) {
                    uint16_t key = static_cast<uint16_t>(
                        (uint16_t(frame.payload[off]) << 8) | frame.payload[off + 1]);
                    uint32_t val = (uint32_t(frame.payload[off + 2]) << 24) |
                                   (uint32_t(frame.payload[off + 3]) << 16) |
                                   (uint32_t(frame.payload[off + 4]) << 8) |
                                   uint32_t(frame.payload[off + 5]);
                    if (key == 2) {  // ENABLE_PUSH
                        if (val > 1) {
                            bad_settings = true;
                            break;
                        }
                    } else if (key == 4) {  // INITIAL_WINDOW_SIZE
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
                bool io_failed = false;
                if (!flush_sending(frame_made_progress, io_failed)) {
                    send_goaway = !io_failed;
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
            } else {
                if (frame.stream_id > last_stream_id || (frame.stream_id % 2) == 0) {
                    break;
                }
                if (auto it = streams.find(frame.stream_id); it != streams.end()) {
                    if (it->second.send_window > kMaxFlowControlWindow - int64_t(inc)) {
                        goaway_error = 0x03u;
                        break;
                    }
                    it->second.send_window += int64_t(inc);
                }
            }
            bool io_failed = false;
            if (!flush_sending(frame_made_progress, io_failed)) {
                send_goaway = !io_failed;
                goaway_error = 0x0bu;
                break;
            }
        } else if (frame.type == 3) {  // RST_STREAM
            if (frame.stream_id == 0 || frame.stream_id > last_stream_id ||
                (frame.stream_id % 2) == 0) {
                break;
            }
            if (frame.payload.size() != 4) {
                goaway_error = 0x06u;
                break;
            }
            streams.erase(frame.stream_id);
        } else if (frame.type == 7) {  // GOAWAY
            if (frame.stream_id != 0) break;
            if (frame.payload.size() < 8) {
                goaway_error = 0x06u;
                break;
            }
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
                    if (!initial && !name.empty() && name[0] == ':') {
                        hpack_ok = false;
                        break;
                    }
                    if (initial && name == "authorization" && !auth_token_.empty()) {
                        constexpr std::string_view kBearer = "Bearer ";
                        if (val.size() == kBearer.size() + auth_token_.size() &&
                            val.compare(0, kBearer.size(), kBearer) == 0 &&
                            CRYPTO_memcmp(val.data() + kBearer.size(), auth_token_.data(),
                                          auth_token_.size()) == 0) {
                            it->second.authorized = true;
                        }
                    }
                    if (initial && name == ":path") {
                        if (val == "/kerlico.Stats/Get") {
                            it->second.method = GrpcMethod::StatsGet;
                        } else if (val == "/kerlico.Users/Add") {
                            it->second.method = GrpcMethod::UsersAdd;
                        } else if (val == "/kerlico.Users/Remove") {
                            it->second.method = GrpcMethod::UsersRemove;
                        } else if (val == "/kerlico.Status/Get") {
                            it->second.method = GrpcMethod::StatusGet;
                        } else if (val == "/kerlico.Config/Reload") {
                            it->second.method = GrpcMethod::ConfigReload;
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
                bool io_failed = false;
                if (!finish_request(frame.stream_id, io_failed)) {
                    send_goaway = !io_failed;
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
                bool io_failed = false;
                if (!finish_request(frame.stream_id, io_failed)) {
                    send_goaway = !io_failed;
                    goaway_error = 0x0bu;
                    break;
                }
                frame_made_progress = true;
            }
        } else if (frame.type == 2) {  // PRIORITY
            if (frame.stream_id == 0) break;
            if (frame.payload.size() != 5) {
                goaway_error = 0x06u;
                break;
            }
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
