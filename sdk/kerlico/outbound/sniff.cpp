#include "kerlico/outbound/outbound.hpp"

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

// Extracts TLS ClientHello SNI or HTTP Host header from the first payload bytes.
std::optional<std::string> sniff_hostname(const uint8_t* data, size_t len) {
    if (data == nullptr || len < 5) return std::nullopt;
    // TLS record: ContentType=22 (Handshake), Version 0x0301..0x0304
    if (data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x04) {
        size_t rec_len = (size_t(data[3]) << 8) | size_t(data[4]);
        size_t limit = std::min(len, 5 + rec_len);
        if (limit > 43 && data[5] == 0x01) {  // ClientHello
            size_t pos = 5 + 4 + 2 + 32;      // type(1)+len(3)+ver(2)+random(32)
            if (pos < limit) {
                size_t sid_len = data[pos];
                pos += 1 + sid_len;
                if (pos + 2 <= limit) {
                    size_t cs_len = (size_t(data[pos]) << 8) | size_t(data[pos + 1]);
                    pos += 2 + cs_len;
                    if (pos + 1 <= limit) {
                        size_t comp_len = data[pos];
                        pos += 1 + comp_len;
                        if (pos + 2 <= limit) {
                            size_t ext_total = (size_t(data[pos]) << 8) | size_t(data[pos + 1]);
                            pos += 2;
                            size_t ext_end = std::min(limit, pos + ext_total);
                            while (pos + 4 <= ext_end) {
                                uint16_t etype =
                                    static_cast<uint16_t>((uint16_t(data[pos]) << 8) | data[pos + 1]);
                                uint16_t elen = static_cast<uint16_t>(
                                    (uint16_t(data[pos + 2]) << 8) | data[pos + 3]);
                                pos += 4;
                                if (pos + elen > ext_end) break;
                                if (etype == 0 && elen >= 5) {  // server_name
                                    size_t sni_pos = pos + 2;
                                    while (sni_pos + 3 <= pos + elen) {
                                        uint8_t ntype = data[sni_pos];
                                        uint16_t nlen = static_cast<uint16_t>(
                                            (uint16_t(data[sni_pos + 1]) << 8) | data[sni_pos + 2]);
                                        sni_pos += 3;
                                        if (sni_pos + nlen > pos + elen) break;
                                        if (ntype == 0 && nlen > 0) {
                                            std::string sni(
                                                reinterpret_cast<const char*>(data + sni_pos),
                                                nlen);
                                            if (dns_wire::ip_literal_family(sni) == 0) {
                                                return dns_wire::normalize_host(sni);
                                            }
                                        }
                                        sni_pos += nlen;
                                    }
                                }
                                pos += elen;
                            }
                        }
                    }
                }
            }
        }
    }

    // Plain HTTP method check: GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH
    std::string_view sv(reinterpret_cast<const char*>(data), std::min<size_t>(len, 4096));
    if (sv.rfind("GET ", 0) == 0 || sv.rfind("POST ", 0) == 0 || sv.rfind("HEAD ", 0) == 0 ||
        sv.rfind("PUT ", 0) == 0 || sv.rfind("OPTIONS ", 0) == 0 || sv.rfind("DELETE ", 0) == 0 ||
        sv.rfind("PATCH ", 0) == 0) {
        size_t pos = 0;
        while (pos < sv.size()) {
            size_t eol = sv.find('\n', pos);
            std::string_view line =
                (eol == std::string_view::npos) ? sv.substr(pos) : sv.substr(pos, eol - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (line.empty() && pos > 0) break;
            if (line.size() > 5 &&
                (line[0] == 'H' || line[0] == 'h') &&
                (line[1] == 'O' || line[1] == 'o') &&
                (line[2] == 'S' || line[2] == 's') &&
                (line[3] == 'T' || line[3] == 't') && line[4] == ':') {
                std::string_view val = line.substr(5);
                while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                    val.remove_prefix(1);
                }
                if (!val.empty() && val.front() != '[') {
                    auto colon = val.find(':');
                    if (colon != std::string_view::npos) val = val.substr(0, colon);
                    std::string host(val);
                    if (!host.empty() && dns_wire::ip_literal_family(host) == 0) {
                        return dns_wire::normalize_host(host);
                    }
                }
                break;
            }
            if (eol == std::string_view::npos) break;
            pos = eol + 1;
        }
    }
    return std::nullopt;
}

class PrebufferedStream : public InboundStream {
public:
    PrebufferedStream(std::shared_ptr<InboundStream> inner, std::vector<uint8_t> head)
        : inner_(std::move(inner)), head_(std::move(head)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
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
