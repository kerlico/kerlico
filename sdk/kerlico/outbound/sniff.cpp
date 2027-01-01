#include "kerlico/outbound/outbound.hpp"
#include "kerlico/outbound/destination.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstring>
#include <poll.h>
#include <string_view>

namespace kerlico {
namespace {

constexpr int kSniffTimeoutMs = 200;
constexpr size_t kMaxSniffBytes = 4096;

enum class SniffStatus : uint8_t {
    Found,
    NeedMore,
    Done,
};

struct SniffOutcome {
    SniffStatus status{SniffStatus::Done};
    std::string host;
};

bool is_valid_sniffed_domain(std::string_view raw, bool allow_single_trailing_dot,
                             std::string& normalized_out) {
    if (raw.empty()) return false;
    if (raw.back() == '.') {
        if (!allow_single_trailing_dot) return false;
        raw.remove_suffix(1);
    }
    if (raw.empty() || raw.size() > 253 || raw.back() == '.') return false;

    size_t start = 0;
    while (start <= raw.size()) {
        size_t dot = raw.find('.', start);
        size_t end = (dot == std::string_view::npos) ? raw.size() : dot;
        size_t label_len = end - start;
        if (label_len == 0 || label_len > 63) return false;
        for (size_t i = start; i < end; ++i) {
            unsigned char c = static_cast<unsigned char>(raw[i]);
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) return false;
        }
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }

    std::string lower(raw);
    for (char& c : lower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (dns_wire::ip_literal_family(lower) != 0 ||
        outbound_detail::is_ip_literal_for_guard(lower)) {
        return false;
    }
    normalized_out = std::move(lower);
    return true;
}

SniffOutcome sniff_tls_sni(const uint8_t* data, size_t len) {
    if (len == 0) return {SniffStatus::NeedMore, {}};
    if (data[0] != 0x16) return {SniffStatus::Done, {}};
    if (len >= 2 && data[1] != 0x03) return {SniffStatus::Done, {}};
    if (len >= 3 && data[2] > 0x04) return {SniffStatus::Done, {}};
    if (len < 5) return {SniffStatus::NeedMore, {}};

    const size_t rec0_len = (size_t(data[3]) << 8) | size_t(data[4]);
    if (rec0_len == 0 || rec0_len > 16384) return {SniffStatus::Done, {}};

    const uint8_t* hs = nullptr;
    size_t hs_avail = 0;
    std::vector<uint8_t> reassembled;

    if (len <= 5 + rec0_len) {
        hs = data + 5;
        hs_avail = len - 5;
    } else {
        if (data[5] != 0x01) return {SniffStatus::Done, {}};
        bool single_record_complete = false;
        if (rec0_len >= 4) {
            const size_t hs_len0 =
                (size_t(data[6]) << 16) | (size_t(data[7]) << 8) | size_t(data[8]);
            if (4 + hs_len0 <= rec0_len) {
                hs = data + 5;
                hs_avail = 4 + hs_len0;
                single_record_complete = true;
            }
        }
        if (!single_record_complete) {
            reassembled.reserve(std::min<size_t>(len, kMaxSniffBytes));
            size_t off = 0;
            while (off < len) {
                if (off + 5 > len) break;
                if (data[off] != 0x16 || data[off + 1] != 0x03 || data[off + 2] > 0x04) {
                    return {SniffStatus::Done, {}};
                }
                const size_t rlen = (size_t(data[off + 3]) << 8) | size_t(data[off + 4]);
                if (rlen == 0 || rlen > 16384) return {SniffStatus::Done, {}};
                const size_t avail = std::min(rlen, len - (off + 5));
                reassembled.insert(reassembled.end(), data + off + 5, data + off + 5 + avail);
                if (avail < rlen) break;
                off += 5 + rlen;
                if (reassembled.size() >= 4) {
                    const size_t hl = (size_t(reassembled[1]) << 16) |
                                      (size_t(reassembled[2]) << 8) |
                                      size_t(reassembled[3]);
                    if (reassembled.size() >= 4 + hl) break;
                }
            }
            hs = reassembled.data();
            hs_avail = reassembled.size();
        }
    }

    if (hs_avail == 0) return {SniffStatus::NeedMore, {}};
    if (hs[0] != 0x01) return {SniffStatus::Done, {}};
    if (hs_avail < 4) return {SniffStatus::NeedMore, {}};

    const size_t hs_len = (size_t(hs[1]) << 16) | (size_t(hs[2]) << 8) | size_t(hs[3]);
    if (hs_len < 41 || hs_len > 131072) return {SniffStatus::Done, {}};
    const size_t ch_total = 4 + hs_len;
    const size_t limit = std::min(hs_avail, ch_total);

    if (hs_avail >= 6 && hs[4] != 0x03) return {SniffStatus::Done, {}};
    if (limit < 38) return {SniffStatus::NeedMore, {}};

    size_t pos = 38;
    if (pos + 1 > limit) return {SniffStatus::NeedMore, {}};
    const size_t sid_len = hs[pos];
    if (sid_len > 32 || pos + 1 + sid_len > ch_total) return {SniffStatus::Done, {}};
    if (pos + 1 + sid_len > limit) return {SniffStatus::NeedMore, {}};
    pos += 1 + sid_len;

    if (pos + 2 > ch_total) return {SniffStatus::Done, {}};
    if (pos + 2 > limit) return {SniffStatus::NeedMore, {}};
    const size_t cs_len = (size_t(hs[pos]) << 8) | size_t(hs[pos + 1]);
    if (cs_len < 2 || (cs_len & 1) != 0 || pos + 2 + cs_len > ch_total) {
        return {SniffStatus::Done, {}};
    }
    if (pos + 2 + cs_len > limit) return {SniffStatus::NeedMore, {}};
    pos += 2 + cs_len;

    if (pos + 1 > ch_total) return {SniffStatus::Done, {}};
    if (pos + 1 > limit) return {SniffStatus::NeedMore, {}};
    const size_t comp_len = hs[pos];
    if (comp_len == 0 || pos + 1 + comp_len > ch_total) return {SniffStatus::Done, {}};
    if (pos + 1 + comp_len > limit) return {SniffStatus::NeedMore, {}};
    pos += 1 + comp_len;

    if (pos == ch_total) return {SniffStatus::Done, {}};
    if (pos + 2 > ch_total) return {SniffStatus::Done, {}};
    if (pos + 2 > limit) return {SniffStatus::NeedMore, {}};
    const size_t ext_total = (size_t(hs[pos]) << 8) | size_t(hs[pos + 1]);
    pos += 2;
    if (pos + ext_total != ch_total) return {SniffStatus::Done, {}};

    while (pos < ch_total) {
        if (pos + 4 > ch_total) return {SniffStatus::Done, {}};
        if (pos + 4 > limit) return {SniffStatus::NeedMore, {}};
        const uint16_t etype = static_cast<uint16_t>((uint16_t(hs[pos]) << 8) | hs[pos + 1]);
        const uint16_t elen = static_cast<uint16_t>((uint16_t(hs[pos + 2]) << 8) | hs[pos + 3]);
        pos += 4;
        if (pos + elen > ch_total) return {SniffStatus::Done, {}};
        if (pos + elen > limit) return {SniffStatus::NeedMore, {}};

        if (etype == 0) {
            if (elen < 5) return {SniffStatus::Done, {}};
            const uint16_t list_len =
                static_cast<uint16_t>((uint16_t(hs[pos]) << 8) | hs[pos + 1]);
            if (list_len == 0 || size_t(2) + list_len != elen) return {SniffStatus::Done, {}};
            size_t sni_pos = pos + 2;
            const size_t sni_end = pos + elen;
            bool seen_host_name = false;
            std::string normalized;
            while (sni_pos < sni_end) {
                if (sni_pos + 3 > sni_end) return {SniffStatus::Done, {}};
                const uint8_t ntype = hs[sni_pos];
                const uint16_t nlen =
                    static_cast<uint16_t>((uint16_t(hs[sni_pos + 1]) << 8) | hs[sni_pos + 2]);
                sni_pos += 3;
                if (nlen == 0 || sni_pos + nlen > sni_end) return {SniffStatus::Done, {}};
                if (ntype == 0) {
                    if (seen_host_name) return {SniffStatus::Done, {}};
                    seen_host_name = true;
                    std::string_view raw_sni(reinterpret_cast<const char*>(hs + sni_pos), nlen);
                    if (!is_valid_sniffed_domain(raw_sni, /*allow_single_trailing_dot=*/false,
                                                 normalized)) {
                        return {SniffStatus::Done, {}};
                    }
                }
                sni_pos += nlen;
            }
            if (!normalized.empty()) {
                return {SniffStatus::Found, std::move(normalized)};
            }
            return {SniffStatus::Done, {}};
        }
        pos += elen;
    }
    return {SniffStatus::Done, {}};
}

SniffOutcome sniff_http_host(const uint8_t* data, size_t len) {
    static constexpr std::array<std::string_view, 7> kMethods = {
        "GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "PATCH ",
    };
    std::string_view sv(reinterpret_cast<const char*>(data), std::min<size_t>(len, kMaxSniffBytes));
    bool matched_method = false;
    bool possible_prefix = false;
    for (std::string_view m : kMethods) {
        if (sv.size() >= m.size()) {
            if (sv.compare(0, m.size(), m) == 0) {
                matched_method = true;
                break;
            }
        } else if (m.compare(0, sv.size(), sv) == 0) {
            possible_prefix = true;
        }
    }
    if (!matched_method) {
        return {possible_prefix ? SniffStatus::NeedMore : SniffStatus::Done, {}};
    }

    const size_t req_eol = sv.find('\n');
    if (req_eol == std::string_view::npos) {
        for (unsigned char c : sv) {
            if ((c < 0x20 && c != '\r' && c != '\t') || c == 0x7F) {
                return {SniffStatus::Done, {}};
            }
        }
        return {sv.size() < kMaxSniffBytes ? SniffStatus::NeedMore : SniffStatus::Done, {}};
    }
    std::string_view req_line = sv.substr(0, req_eol);
    if (!req_line.empty() && req_line.back() == '\r') req_line.remove_suffix(1);
    for (unsigned char c : req_line) {
        if ((c < 0x20 && c != '\t') || c == 0x7F) return {SniffStatus::Done, {}};
    }
    if (req_line.size() < 14 ||
        (req_line.compare(req_line.size() - 9, 9, " HTTP/1.1") != 0 &&
         req_line.compare(req_line.size() - 9, 9, " HTTP/1.0") != 0)) {
        return {SniffStatus::Done, {}};
    }

    size_t pos = req_eol + 1;
    bool saw_host = false;
    bool host_valid = false;
    std::string found_host;
    bool reached_end_of_headers = false;

    while (pos < sv.size()) {
        const size_t eol = sv.find('\n', pos);
        if (eol == std::string_view::npos) {
            break;
        }
        std::string_view line = sv.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = eol + 1;
        if (line.empty()) {
            reached_end_of_headers = true;
            break;
        }
        if (line.size() >= 5 &&
            (line[0] == 'H' || line[0] == 'h') &&
            (line[1] == 'O' || line[1] == 'o') &&
            (line[2] == 'S' || line[2] == 's') &&
            (line[3] == 'T' || line[3] == 't') && line[4] == ':') {
            if (saw_host) {
                return {SniffStatus::Done, {}};
            }
            saw_host = true;
            std::string_view val = line.substr(5);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                val.remove_prefix(1);
            }
            while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) {
                val.remove_suffix(1);
            }
            if (val.empty() || val.front() == '[') {
                continue;
            }
            auto colon = val.find(':');
            if (colon != std::string_view::npos) {
                std::string_view port_sv = val.substr(colon + 1);
                if (port_sv.empty() || port_sv.size() > 5) return {SniffStatus::Done, {}};
                uint32_t port_num = 0;
                for (char pc : port_sv) {
                    if (pc < '0' || pc > '9') return {SniffStatus::Done, {}};
                    port_num = port_num * 10u + static_cast<uint32_t>(pc - '0');
                }
                if (port_num == 0 || port_num > 65535u) return {SniffStatus::Done, {}};
                val = val.substr(0, colon);
            }
            if (is_valid_sniffed_domain(val, /*allow_single_trailing_dot=*/true, found_host)) {
                host_valid = true;
            }
        }
    }

    if (saw_host) {
        return host_valid ? SniffOutcome{SniffStatus::Found, std::move(found_host)}
                          : SniffOutcome{SniffStatus::Done, {}};
    }
    if (!reached_end_of_headers && sv.size() < kMaxSniffBytes) {
        return {SniffStatus::NeedMore, {}};
    }
    return {SniffStatus::Done, {}};
}

// Evaluates buffered initial payload bytes for TLS ClientHello SNI or HTTP/1.x Host.
SniffOutcome evaluate_sniff_buffer(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) return {SniffStatus::NeedMore, {}};
    if (data[0] == 0x16) {
        return sniff_tls_sni(data, len);
    }
    return sniff_http_host(data, len);
}

std::optional<std::string> sniff_hostname(const uint8_t* data, size_t len) {
    auto out = evaluate_sniff_buffer(data, len);
    if (out.status == SniffStatus::Found) return std::move(out.host);
    return std::nullopt;
}

class PrebufferedStream : public InboundStream {
public:
    PrebufferedStream(std::shared_ptr<InboundStream> inner, std::vector<uint8_t> head)
        : inner_(std::move(inner)), head_(std::move(head)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        if (head_pos_ < head_.size()) {
            size_t n = std::min(capacity, head_.size() - head_pos_);
            std::memcpy(buffer, head_.data() + head_pos_, n);
            head_pos_ += n;
            if (head_pos_ >= head_.size()) {
                head_.clear();
                head_.shrink_to_fit();
                head_pos_ = 0;
            }
            return n;
        }
        return inner_->read(buffer, capacity);
    }

    size_t write(const uint8_t* data, size_t length) override {
        return inner_->write(data, length);
    }

    void close_write() override { inner_->close_write(); }

    void abort() override { inner_->abort(); }

    int splice_read_fd() const override {
        return (head_pos_ >= head_.size()) ? inner_->splice_read_fd() : -1;
    }

    int splice_write_fd() const override {
        return inner_->splice_write_fd();
    }

    void report_connect(bool ok) override { inner_->report_connect(ok); }

    bool needs_connect_reply_before_sniff() const override {
        return inner_->needs_connect_reply_before_sniff();
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (head_pos_ < head_.size()) {
            return static_cast<int64_t>(read(buffer, capacity));
        }
        return inner_->read_sniff(buffer, capacity, timeout_ms);
    }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink = nullptr,
                                 size_t initial_uplink_len = 0) override {
        if (head_pos_ < head_.size()) {
            const size_t rem = head_.size() - head_pos_;
            if (initial_uplink != nullptr && initial_uplink_len > 0) {
                std::vector<uint8_t> merged;
                merged.reserve(rem + initial_uplink_len);
                merged.insert(merged.end(), head_.data() + head_pos_,
                              head_.data() + head_.size());
                merged.insert(merged.end(), initial_uplink,
                              initial_uplink + initial_uplink_len);
                if (inner_->try_adopt_native_tcp_fd(target_fd, counters, idle_timeout_sec,
                                                    merged.data(), merged.size())) {
                    head_.clear();
                    head_pos_ = 0;
                    return true;
                }
                return false;
            }
            if (inner_->try_adopt_native_tcp_fd(target_fd, counters, idle_timeout_sec,
                                                head_.data() + head_pos_, rem)) {
                head_.clear();
                head_pos_ = 0;
                return true;
            }
            return false;
        }
        return inner_->try_adopt_native_tcp_fd(target_fd, counters, idle_timeout_sec,
                                               initial_uplink, initial_uplink_len);
    }

    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_datagram = nullptr,
                                 size_t initial_datagram_len = 0) override {
        if (head_pos_ < head_.size()) {
            const size_t rem = head_.size() - head_pos_;
            if (initial_datagram == nullptr || initial_datagram_len == 0) {
                if (inner_->try_adopt_native_udp_fd(target_fd, counters, idle_timeout_sec,
                                                    head_.data() + head_pos_, rem)) {
                    head_.clear();
                    head_pos_ = 0;
                    return true;
                }
            }
            return false;
        }
        return inner_->try_adopt_native_udp_fd(target_fd, counters, idle_timeout_sec,
                                               initial_datagram, initial_datagram_len);
    }

private:
    std::shared_ptr<InboundStream> inner_;
    std::vector<uint8_t> head_;
    size_t head_pos_{0};
};

}  // namespace

bool Outbound::try_sniff_flow(Handoff& flow, bool& connect_already_reported,
                              std::optional<std::string>& rule_host) const {
    if (flow.stream->needs_connect_reply_before_sniff()) {
        flow.stream->report_connect(true);
        connect_already_reported = true;
    }

    std::vector<uint8_t> peek(2048);
    int64_t r = -2;
    try {
        r = flow.stream->read_sniff(peek.data(), peek.size(), kSniffTimeoutMs);
    } catch (...) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }

    if (r > 0) {
        peek.resize(static_cast<size_t>(r));
        rule_host = sniff_hostname(peek.data(), peek.size());
        flow.stream = std::make_shared<PrebufferedStream>(std::move(flow.stream), std::move(peek));
        return true;
    }
    if (r == 0 || r == -1) {
        return true;
    }

    int rfd = flow.stream->splice_read_fd();
    if (rfd >= 0) {
        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kSniffTimeoutMs);
        bool ready = false;
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) rem_ms = 1;
            pollfd pfd{rfd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;
            if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                ready = true;
            }
            break;
        }
        if (!ready) {
            return true;
        }
    }

    size_t got = 0;
    try {
        got = flow.stream->read(peek.data(), peek.size());
    } catch (...) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }
    if (got > 0) {
        peek.resize(got);
        rule_host = sniff_hostname(peek.data(), peek.size());
        flow.stream = std::make_shared<PrebufferedStream>(std::move(flow.stream), std::move(peek));
    }
    return true;
}

}  // namespace kerlico
