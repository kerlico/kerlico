#include "kerlico/bgp/tun.hpp"

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/module/module.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <thread>
#include <unistd.h>

#ifdef __APPLE__
#include <net/if_utun.h>
#include <netinet6/in6_var.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#endif

#ifdef __linux__
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif

namespace kerlico::bgp {

MemoryTunDevice::MemoryTunDevice(std::string name, uint16_t mtu)
    : name_(name.empty() ? "memtun0" : std::move(name)),
      mtu_(mtu == 0 ? 1360 : mtu) {}

size_t MemoryTunDevice::read_packet(std::span<uint8_t> out) {
    if (stopped_.load(std::memory_order_acquire)) return 0;
    std::lock_guard<std::mutex> lock(mutex_);
    if (from_host_queue_.empty()) return 0;
    const auto& front = from_host_queue_.front();
    if (out.size() < front.size()) return 0;
    const size_t n = front.size();
    std::memcpy(out.data(), front.data(), n);
    from_host_queue_.pop_front();
    return n;
}

bool MemoryTunDevice::write_packet(std::span<const uint8_t> ip_packet) {
    if (stopped_.load(std::memory_order_acquire)) return false;
    if (ip_packet.size() < 20 || ip_packet.size() > mtu()) return false;
    const uint8_t ver = ip_packet[0] >> 4;
    if (ver != 4 && ver != 6) return false;
    if (ver == 6 && ip_packet.size() < 40) return false;

    std::vector<uint8_t> copy(ip_packet.begin(), ip_packet.end());
    PacketSinkFn cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_.load(std::memory_order_relaxed)) return false;
        if (to_host_queue_.size() >= kMaxQueuedPackets) {
            to_host_queue_.pop_front();
        }
        to_host_queue_.push_back(copy);
        cb = host_callback_;
    }
    to_host_cv_.notify_one();
    if (cb) {
        cb(copy);
    }
    return true;
}

void MemoryTunDevice::set_packet_sink(PacketSinkFn sink) {
    std::deque<std::vector<uint8_t>> drain;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        router_sink_ = sink;
        if (router_sink_ && !from_host_queue_.empty()) {
            drain.swap(from_host_queue_);
        }
    }
    if (sink) {
        for (const auto& pkt : drain) {
            sink(pkt);
        }
    }
}

bool MemoryTunDevice::inject_from_host(std::span<const uint8_t> ip_packet) {
    if (stopped_.load(std::memory_order_acquire)) return false;
    if (ip_packet.size() < 20 || ip_packet.size() > mtu()) return false;
    const uint8_t ver = ip_packet[0] >> 4;
    if (ver != 4 && ver != 6) return false;
    if (ver == 6 && ip_packet.size() < 40) return false;

    std::vector<uint8_t> copy(ip_packet.begin(), ip_packet.end());
    PacketSinkFn sink;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_.load(std::memory_order_relaxed)) return false;
        sink = router_sink_;
        if (!sink) {
            if (from_host_queue_.size() >= kMaxQueuedPackets) {
                return false;
            }
            from_host_queue_.push_back(std::move(copy));
            return true;
        }
    }
    sink(copy);
    return true;
}

std::optional<std::vector<uint8_t>> MemoryTunDevice::pop_to_host() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (to_host_queue_.empty()) return std::nullopt;
    auto pkt = std::move(to_host_queue_.front());
    to_host_queue_.pop_front();
    return pkt;
}

std::optional<std::vector<uint8_t>> MemoryTunDevice::wait_pop_to_host(
    std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex_);
    to_host_cv_.wait_for(lock, timeout, [&] {
        return !to_host_queue_.empty() || stopped_.load(std::memory_order_relaxed);
    });
    if (to_host_queue_.empty()) return std::nullopt;
    auto pkt = std::move(to_host_queue_.front());
    to_host_queue_.pop_front();
    return pkt;
}

void MemoryTunDevice::set_host_callback(PacketSinkFn on_to_host) {
    std::lock_guard<std::mutex> lock(mutex_);
    host_callback_ = std::move(on_to_host);
}

size_t MemoryTunDevice::pending_to_host() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return to_host_queue_.size();
}

void MemoryTunDevice::stop() {
    bool expected = false;
    if (!stopped_.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        router_sink_ = {};
        host_callback_ = {};
    }
    to_host_cv_.notify_all();
}

namespace {

bool set_fd_nonblock_cloexec(int fd, std::string& error) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        error = std::string("fcntl(O_NONBLOCK) failed: ") + std::strerror(errno);
        return false;
    }
    const int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) {
        (void)::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
    }
    return true;
}

#ifdef __APPLE__
void build_v4_netmask(int prefix, sockaddr_in& mask) {
    std::memset(&mask, 0, sizeof(mask));
    mask.sin_len = sizeof(sockaddr_in);
    mask.sin_family = AF_INET;
    const uint32_t host_mask =
        (prefix <= 0) ? 0u : (prefix >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefix)));
    mask.sin_addr.s_addr = htonl(host_mask);
}
#endif

#if defined(__APPLE__) || defined(__linux__)

#ifdef __linux__
namespace {

// Standard 10-byte Linux TUN `struct virtio_net_hdr` ABI (avoids C++ keyword
// collisions in older `<linux/virtio_net.h>` UAPI headers).
struct VirtioNetHdr {
    uint8_t flags{0};
    uint8_t gso_type{0};
    uint16_t hdr_len{0};
    uint16_t gso_size{0};
    uint16_t csum_start{0};
    uint16_t csum_offset{0};
};
static_assert(sizeof(VirtioNetHdr) == 10);

constexpr uint8_t kVnetHdrFNeedsCsum = 1;
constexpr uint8_t kVnetHdrGsoTcpV4 = 1;
constexpr uint8_t kVnetHdrGsoTcpV6 = 4;
constexpr uint8_t kVnetHdrGsoEcn = 0x80;

inline uint16_t tun_read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t tun_read_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void tun_write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void tun_write_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

// 64-bit word-wide RFC 1071 ones'-complement accumulator returning a big-endian 16-bit sum.
uint32_t tun_csum_add(const uint8_t* data, size_t len, uint32_t sum = 0) noexcept {
    uint64_t acc = 0;
    size_t i = 0;
    while (i + 32 <= len) {
        uint64_t v0 = 0, v1 = 0, v2 = 0, v3 = 0;
        std::memcpy(&v0, data + i + 0, 8);
        std::memcpy(&v1, data + i + 8, 8);
        std::memcpy(&v2, data + i + 16, 8);
        std::memcpy(&v3, data + i + 24, 8);
        acc += v0;
        if (acc < v0) ++acc;
        acc += v1;
        if (acc < v1) ++acc;
        acc += v2;
        if (acc < v2) ++acc;
        acc += v3;
        if (acc < v3) ++acc;
        i += 32;
    }
    while (i + 8 <= len) {
        uint64_t v = 0;
        std::memcpy(&v, data + i, 8);
        acc += v;
        if (acc < v) ++acc;
        i += 8;
    }
    if (i + 4 <= len) {
        uint32_t v = 0;
        std::memcpy(&v, data + i, 4);
        acc += v;
        if (acc < v) ++acc;
        i += 4;
    }
    if (i + 2 <= len) {
        uint16_t v = 0;
        std::memcpy(&v, data + i, 2);
        acc += v;
        if (acc < v) ++acc;
        i += 2;
    }
    if (i < len) {
        uint8_t tail[2] = {data[i], 0};
        uint16_t v = 0;
        std::memcpy(&v, tail, 2);
        acc += v;
        if (acc < v) ++acc;
    }
    acc = (acc & 0xFFFFFFFFu) + (acc >> 32);
    acc = (acc & 0xFFFFFFFFu) + (acc >> 32);
    uint32_t s = static_cast<uint32_t>((acc & 0xFFFFu) + (acc >> 16));
    s = (s & 0xFFFFu) + (s >> 16);
    sum += static_cast<uint32_t>(ntohs(static_cast<uint16_t>(s)));
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return sum;
}

inline uint16_t tun_csum_fold(uint32_t sum) noexcept {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(sum & 0xFFFFu);
}

inline uint16_t tun_csum_finish(uint32_t sum) noexcept {
    return static_cast<uint16_t>(~tun_csum_fold(sum) & 0xFFFFu);
}

// Finalizes a Linux CHECKSUM_PARTIAL packet (where `pkt[csum_start + csum_offset]` holds
// the positive pseudo-header sum) in place.
void finalize_vnet_partial_csum(uint8_t* pkt,
                                size_t pkt_len,
                                uint16_t csum_start,
                                uint16_t csum_offset) noexcept {
    if (static_cast<size_t>(csum_start) + static_cast<size_t>(csum_offset) + 2u > pkt_len) {
        return;
    }
    const uint32_t sum = tun_csum_add(pkt + csum_start, pkt_len - csum_start, 0);
    uint16_t csum = tun_csum_finish(sum);
    if (csum == 0) {
        const uint8_t ver = pkt[0] >> 4;
        const bool is_udp =
            (ver == 4 && pkt_len >= 20 && pkt[9] == 17) ||
            (ver == 6 && pkt_len >= 40 && pkt[6] == 17);
        if (is_udp) csum = 0xFFFFu;
    }
    tun_write_be16(pkt + csum_start + csum_offset, csum);
}

}  // namespace
#endif  // __linux__

class PosixOsTunDevice final : public TunDevice {
public:
    PosixOsTunDevice(int fd, std::string ifname, uint16_t mtu,
                     bool macos_af_header, bool linux_vnet_hdr = false)
        : fd_(fd),
          ifname_(std::move(ifname)),
          mtu_(mtu == 0 ? 1360 : mtu),
          macos_af_header_(macos_af_header),
          linux_vnet_hdr_(linux_vnet_hdr) {}

    ~PosixOsTunDevice() override { stop(); }

    bool start_rx(std::string& error) {
        if (!stop_pipe_.open()) {
            error = "failed to open TUN StopPipe";
            return false;
        }
        rx_thread_ = CompactThread([this] { rx_loop(); });
        return true;
    }

    uint16_t mtu() const override { return mtu_; }
    std::string interface_name() const override { return ifname_; }

    size_t read_packet(std::span<uint8_t> out) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (rx_queue_.empty()) return 0;
        const auto& pkt = rx_queue_.front();
        if (out.size() < pkt.size()) return 0;
        const size_t n = pkt.size();
        std::memcpy(out.data(), pkt.data(), n);
        rx_queue_.pop_front();
        return n;
    }

    bool write_packet(std::span<const uint8_t> ip_packet) override {
        if (ip_packet.size() < 20 || ip_packet.size() > mtu_) return false;
        const uint8_t ver = ip_packet[0] >> 4;
        if (ver != 4 && ver != 6) return false;
        if (ver == 6 && ip_packet.size() < 40) return false;

        if (!try_enter_io()) return false;
        struct IoGuard {
            PosixOsTunDevice* self;
            ~IoGuard() {
                if (self != nullptr) self->leave_io();
            }
        } io_guard{this};

        const int fd = fd_;
        if (fd < 0) return false;

        if (macos_af_header_) {
            const uint32_t af_be = htonl(ver == 4 ? AF_INET : AF_INET6);
            iovec iov[2]{};
            iov[0].iov_base = const_cast<uint32_t*>(&af_be);
            iov[0].iov_len = 4;
            iov[1].iov_base = const_cast<uint8_t*>(ip_packet.data());
            iov[1].iov_len = ip_packet.size();
            ssize_t n = 0;
            do {
                n = ::writev(fd, iov, 2);
            } while (n < 0 && errno == EINTR);
            return n == static_cast<ssize_t>(4 + ip_packet.size());
        }
#ifdef __linux__
        if (linux_vnet_hdr_) {
            if (PeerLinkTxWave::active() &&
                PeerLinkTxWave::register_flush_hook(&PosixOsTunDevice::flush_tls_gro)) {
                if (tls_gro().enqueue_or_write(this, fd, ip_packet)) {
                    return true;
                }
            }
            return write_vnet_single(fd, ip_packet);
        }
#endif
        ssize_t n = 0;
        do {
            n = ::write(fd, ip_packet.data(), ip_packet.size());
        } while (n < 0 && errno == EINTR);
        return n == static_cast<ssize_t>(ip_packet.size());
    }

    void set_packet_sink(PacketSinkFn sink) override {
        std::deque<std::vector<uint8_t>> pending;
        auto wrapped = sink ? std::make_shared<const PacketSinkFn>(std::move(sink)) : nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            sink_ptr_ = wrapped;
            sink_gen_.fetch_add(1, std::memory_order_release);
            if (wrapped && !rx_queue_.empty()) {
                pending.swap(rx_queue_);
            }
        }
        if (wrapped) {
            for (const auto& pkt : pending) {
                (*wrapped)(pkt);
            }
        }
    }

    void stop() override {
        const uint32_t prev = io_state_.fetch_or(kStoppingBit, std::memory_order_acq_rel);
        if ((prev & kStoppingBit) != 0) {
            return;
        }
        stopped_.store(true, std::memory_order_release);
        stop_pipe_.signal();
        if (rx_thread_.joinable()) {
            rx_thread_.join();
        }
        stop_pipe_.reset();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            sink_ptr_.reset();
            sink_gen_.fetch_add(1, std::memory_order_release);
        }
        while ((io_state_.load(std::memory_order_acquire) & ~kStoppingBit) != 0) {
            std::this_thread::yield();
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    static constexpr uint32_t kStoppingBit = 0x80000000u;

    bool try_enter_io() noexcept {
        uint32_t cur = io_state_.load(std::memory_order_acquire);
        for (;;) {
            if ((cur & kStoppingBit) != 0) return false;
            if (io_state_.compare_exchange_weak(cur, cur + 1,
                                                std::memory_order_acq_rel,
                                                std::memory_order_acquire)) {
                return true;
            }
        }
    }

    void leave_io() noexcept {
        io_state_.fetch_sub(1, std::memory_order_acq_rel);
    }

#ifdef __linux__
    static bool write_vnet_single(int fd, std::span<const uint8_t> ip_packet) noexcept {
        VirtioNetHdr vhdr{};
        iovec iov[2]{};
        iov[0].iov_base = &vhdr;
        iov[0].iov_len = sizeof(vhdr);
        iov[1].iov_base = const_cast<uint8_t*>(ip_packet.data());
        iov[1].iov_len = ip_packet.size();
        ssize_t n = 0;
        do {
            n = ::writev(fd, iov, 2);
        } while (n < 0 && errno == EINTR);
        return n == static_cast<ssize_t>(sizeof(vhdr) + ip_packet.size());
    }

    // Per-RX-thread user-space TCP GRO coalescer for Linux TUN with IFF_VNET_HDR.
    // Flushes strictly on PeerLinkTxWave scope exit (zero added timer latency) and
    // holds a `try_enter_io()` pin on `PosixOsTunDevice` for every occupied slot.
    class TunGroBatch {
    public:
        static constexpr size_t kMaxSlots = 8;
        static constexpr size_t kMaxCoalescedBytes = 64512;
        static constexpr uint16_t kMaxCoalescedSegs = 44;

        ~TunGroBatch() { flush_all(); }

        bool enqueue_or_write(PosixOsTunDevice* dev,
                              int fd,
                              std::span<const uint8_t> pkt) noexcept {
            const uint8_t ver = pkt[0] >> 4;
            bool is_v6 = false;
            size_t ip_len = 0;
            uint8_t tos_dscp = 0;
            uint8_t ttl = 0;
            bool df_bit = false;
            uint8_t src_ip[16]{};
            uint8_t dst_ip[16]{};

            if (ver == 4) {
                ip_len = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
                if (ip_len != 20 || pkt.size() < 40 || pkt[9] != 6) {
                    return write_vnet_single(fd, pkt);
                }
                const uint16_t frag = tun_read_be16(pkt.data() + 6);
                if ((frag & 0x3FFFu) != 0) {
                    return write_vnet_single(fd, pkt);
                }
                df_bit = (frag & 0x4000u) != 0;
                tos_dscp = pkt[1];
                ttl = pkt[8];
                std::memcpy(src_ip, pkt.data() + 12, 4);
                std::memcpy(dst_ip, pkt.data() + 16, 4);
            } else if (ver == 6) {
                is_v6 = true;
                ip_len = 40;
                if (pkt.size() < 60 || pkt[6] != 6) {
                    return write_vnet_single(fd, pkt);
                }
                tos_dscp = static_cast<uint8_t>(((pkt[0] & 0x0Fu) << 4) | (pkt[1] >> 4));
                ttl = pkt[7];
                std::memcpy(src_ip, pkt.data() + 8, 16);
                std::memcpy(dst_ip, pkt.data() + 24, 16);
            } else {
                return write_vnet_single(fd, pkt);
            }

            const uint8_t* tcp = pkt.data() + ip_len;
            const size_t tcp_len = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4u;
            if (tcp_len < 20 || ip_len + tcp_len > pkt.size()) {
                return write_vnet_single(fd, pkt);
            }
            const size_t hdr_len = ip_len + tcp_len;
            const size_t payload_len = pkt.size() - hdr_len;
            const uint16_t sport = tun_read_be16(tcp + 0);
            const uint16_t dport = tun_read_be16(tcp + 2);
            const uint32_t seq = tun_read_be32(tcp + 4);
            const uint32_t ack = tun_read_be32(tcp + 8);
            const uint8_t flags = tcp[13];
            const uint16_t window = tun_read_be16(tcp + 14);

            // Find an existing flow slot matching this 4-tuple on the same TUN fd.
            int match_idx = -1;
            int free_idx = -1;
            for (int i = 0; i < static_cast<int>(kMaxSlots); ++i) {
                auto& s = slots_[static_cast<size_t>(i)];
                if (!s.occupied) {
                    if (free_idx < 0) free_idx = i;
                    continue;
                }
                if (s.fd == fd && s.is_v6 == is_v6 &&
                    s.sport == sport && s.dport == dport &&
                    std::memcmp(s.src_ip, src_ip, is_v6 ? 16 : 4) == 0 &&
                    std::memcmp(s.dst_ip, dst_ip, is_v6 ? 16 : 4) == 0) {
                    match_idx = i;
                    break;
                }
            }

            // Control/empty/ECN/URG segments flush any pending slot for this flow first
            // to preserve exact packet ordering, then bypass GRO.
            const bool special_flags = (flags & (0x02u | 0x04u | 0x20u | 0x40u | 0x80u)) != 0;
            if (special_flags || payload_len == 0) {
                if (match_idx >= 0) flush_slot(static_cast<size_t>(match_idx));
                return write_vnet_single(fd, pkt);
            }

            // Verify inner TCP checksum before coalescing so corrupted segments are never
            // masked by CHECKSUM_PARTIAL on coalesced GSO writes.
            uint32_t psum = is_v6
                                ? tun_csum_add(dst_ip, 16, tun_csum_add(src_ip, 16, 0))
                                : tun_csum_add(dst_ip, 4, tun_csum_add(src_ip, 4, 0));
            const uint32_t seg_l4_len = static_cast<uint32_t>(pkt.size() - ip_len);
            psum += 6u;
            psum += (seg_l4_len >> 16) & 0xFFFFu;
            psum += seg_l4_len & 0xFFFFu;
            if (tun_csum_finish(tun_csum_add(tcp, seg_l4_len, psum)) != 0) {
                if (match_idx >= 0) flush_slot(static_cast<size_t>(match_idx));
                return write_vnet_single(fd, pkt);
            }

            const bool is_fin_or_psh = (flags & (0x01u | 0x08u)) != 0;
            const uint8_t base_flags = static_cast<uint8_t>(flags & ~0x09u);

            if (match_idx >= 0) {
                auto& s = slots_[static_cast<size_t>(match_idx)];
                const bool can_merge =
                    s.ip_len == ip_len &&
                    s.tcp_len == tcp_len &&
                    s.tos_dscp == tos_dscp &&
                    s.ttl == ttl &&
                    s.df_bit == df_bit &&
                    s.ack == ack &&
                    s.window == window &&
                    s.base_flags == base_flags &&
                    seq == s.next_seq &&
                    payload_len <= s.gso_size &&
                    s.total_len + payload_len <= kMaxCoalescedBytes &&
                    s.seg_count < kMaxCoalescedSegs &&
                    (tcp_len == 20 ||
                     std::memcmp(s.buf.data() + sizeof(VirtioNetHdr) + ip_len + 20,
                                 tcp + 20, tcp_len - 20) == 0);
                if (can_merge) {
                    std::memcpy(s.buf.data() + sizeof(VirtioNetHdr) + s.total_len,
                                pkt.data() + hdr_len, payload_len);
                    s.total_len += payload_len;
                    s.next_seq += static_cast<uint32_t>(payload_len);
                    s.tcp_flags |= flags;
                    ++s.seg_count;
                    if (payload_len < s.gso_size || is_fin_or_psh ||
                        s.seg_count >= kMaxCoalescedSegs ||
                        s.total_len + s.gso_size > kMaxCoalescedBytes) {
                        flush_slot(static_cast<size_t>(match_idx));
                    }
                    return true;
                }
                // Non-contiguous or changed header: flush existing flow slot in order first.
                flush_slot(static_cast<size_t>(match_idx));
                free_idx = match_idx;
            }

            // Small or FIN/PSH standalone packet: write immediately without staging overhead.
            if (is_fin_or_psh || payload_len < 512) {
                return write_vnet_single(fd, pkt);
            }

            if (free_idx < 0) {
                free_idx = static_cast<int>(evict_cursor_++ % kMaxSlots);
                flush_slot(static_cast<size_t>(free_idx));
            }
            if (!dev->try_enter_io()) {
                return write_vnet_single(fd, pkt);
            }

            auto& s = slots_[static_cast<size_t>(free_idx)];
            if (s.buf.capacity() < sizeof(VirtioNetHdr) + kMaxCoalescedBytes) {
                s.buf.ensure_capacity(sizeof(VirtioNetHdr) + kMaxCoalescedBytes);
            }
            std::memcpy(s.buf.data() + sizeof(VirtioNetHdr), pkt.data(), pkt.size());
            s.dev = dev;
            s.fd = fd;
            s.occupied = true;
            s.is_v6 = is_v6;
            s.ip_len = static_cast<uint16_t>(ip_len);
            s.tcp_len = static_cast<uint16_t>(tcp_len);
            s.gso_size = static_cast<uint16_t>(payload_len);
            s.total_len = pkt.size();
            s.seg_count = 1;
            s.sport = sport;
            s.dport = dport;
            s.next_seq = seq + static_cast<uint32_t>(payload_len);
            s.ack = ack;
            s.window = window;
            s.tos_dscp = tos_dscp;
            s.ttl = ttl;
            s.df_bit = df_bit;
            s.base_flags = base_flags;
            s.tcp_flags = flags;
            std::memcpy(s.src_ip, src_ip, is_v6 ? 16 : 4);
            std::memcpy(s.dst_ip, dst_ip, is_v6 ? 16 : 4);
            return true;
        }

        void flush_all() noexcept {
            for (size_t i = 0; i < kMaxSlots; ++i) {
                if (slots_[i].occupied) flush_slot(i);
            }
        }

    private:
        struct Slot {
            PosixOsTunDevice* dev{nullptr};
            int fd{-1};
            bool occupied{false};
            bool is_v6{false};
            uint16_t ip_len{0};
            uint16_t tcp_len{0};
            uint16_t gso_size{0};
            size_t total_len{0};
            uint16_t seg_count{0};
            uint16_t sport{0};
            uint16_t dport{0};
            uint32_t next_seq{0};
            uint32_t ack{0};
            uint16_t window{0};
            uint8_t tos_dscp{0};
            uint8_t ttl{0};
            bool df_bit{false};
            uint8_t base_flags{0};
            uint8_t tcp_flags{0};
            uint8_t src_ip[16]{};
            uint8_t dst_ip[16]{};
            AlignedRawBuf buf;
        };

        void flush_slot(size_t idx) noexcept {
            auto& s = slots_[idx];
            if (!s.occupied) return;
            VirtioNetHdr vhdr{};
            uint8_t* pkt = s.buf.data() + sizeof(VirtioNetHdr);
            if (s.seg_count > 1) {
                vhdr.flags = kVnetHdrFNeedsCsum;
                vhdr.gso_type = s.is_v6 ? kVnetHdrGsoTcpV6 : kVnetHdrGsoTcpV4;
                vhdr.hdr_len = static_cast<uint16_t>(s.ip_len + s.tcp_len);
                vhdr.gso_size = s.gso_size;
                vhdr.csum_start = s.ip_len;
                vhdr.csum_offset = 16;

                if (!s.is_v6) {
                    tun_write_be16(pkt + 2, static_cast<uint16_t>(s.total_len));
                    pkt[10] = 0;
                    pkt[11] = 0;
                    tun_write_be16(pkt + 10, tun_csum_finish(tun_csum_add(pkt, s.ip_len, 0)));
                } else {
                    tun_write_be16(pkt + 4, static_cast<uint16_t>(s.total_len - 40u));
                }
                uint8_t* tcp = pkt + s.ip_len;
                tcp[13] = s.tcp_flags;
                // Linux CHECKSUM_PARTIAL TSO pseudo-header seed (positive sum, tcp_len = 0).
                uint32_t psum = s.is_v6
                                    ? tun_csum_add(s.dst_ip, 16, tun_csum_add(s.src_ip, 16, 0))
                                    : tun_csum_add(s.dst_ip, 4, tun_csum_add(s.src_ip, 4, 0));
                psum += 6u;
                tun_write_be16(tcp + 16, tun_csum_fold(psum));
            }
            std::memcpy(s.buf.data(), &vhdr, sizeof(vhdr));
            const size_t write_len = sizeof(VirtioNetHdr) + s.total_len;
            ssize_t n = 0;
            do {
                n = ::write(s.fd, s.buf.data(), write_len);
            } while (n < 0 && errno == EINTR);
            (void)n;
            PosixOsTunDevice* dev = s.dev;
            s.dev = nullptr;
            s.fd = -1;
            s.occupied = false;
            if (dev != nullptr) {
                dev->leave_io();
            }
        }

        std::array<Slot, kMaxSlots> slots_{};
        size_t evict_cursor_{0};
    };

    static TunGroBatch& tls_gro() noexcept {
        thread_local TunGroBatch gro{};
        return gro;
    }

    static void flush_tls_gro() noexcept {
        tls_gro().flush_all();
    }

    // Segments a Linux TUN GSO TCPv4/TCPv6 super-packet into MSS-sized IP packets
    // inside the caller's active PeerLinkTxWave.
    template <typename EmitFn>
    void segment_tcp_gso(const VirtioNetHdr& vhdr,
                         uint8_t* pkt,
                         size_t pkt_len,
                         EmitFn&& emit) noexcept {
        const uint8_t base_gso = static_cast<uint8_t>(vhdr.gso_type & ~kVnetHdrGsoEcn);
        const bool is_v6 = (base_gso == kVnetHdrGsoTcpV6);
        const size_t ip_len = is_v6 ? 40u : static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
        if ((!is_v6 && (ip_len < 20 || ip_len + 20 > pkt_len || pkt[9] != 6)) ||
            (is_v6 && (pkt_len < 60 || pkt[6] != 6))) {
            return;
        }
        const size_t tcp_len = static_cast<size_t>((pkt[ip_len + 12] >> 4) & 0x0Fu) * 4u;
        const size_t hdr_len = ip_len + tcp_len;
        if (tcp_len < 20 || hdr_len >= pkt_len) return;

        const size_t max_mss_for_mtu = (mtu_ > hdr_len) ? (static_cast<size_t>(mtu_) - hdr_len) : 0;
        if (max_mss_for_mtu == 0) return;
        const size_t seg_mss =
            (vhdr.gso_size > 0) ? std::min<size_t>(vhdr.gso_size, max_mss_for_mtu) : max_mss_for_mtu;

        const uint8_t* payload = pkt + hdr_len;
        const size_t payload_len = pkt_len - hdr_len;
        const uint16_t orig_ip_id = is_v6 ? 0u : tun_read_be16(pkt + 4);
        const uint32_t orig_seq = tun_read_be32(pkt + ip_len + 4);
        const uint8_t orig_flags = pkt[ip_len + 13];

        // Precompute constant IP pseudo-header partial sum once for all segments.
        const uint32_t pseudo_base =
            (is_v6 ? tun_csum_add(pkt + 24, 16, tun_csum_add(pkt + 8, 16, 0))
                   : tun_csum_add(pkt + 16, 4, tun_csum_add(pkt + 12, 4, 0))) +
            6u;

        alignas(8) uint8_t seg_buf[9216];
        if (hdr_len + seg_mss > sizeof(seg_buf)) return;

        size_t off = 0;
        uint16_t seg_idx = 0;
        while (off < payload_len) {
            const size_t chunk = std::min(seg_mss, payload_len - off);
            const bool is_last = (off + chunk >= payload_len);
            const size_t seg_total = hdr_len + chunk;

            std::memcpy(seg_buf, pkt, hdr_len);
            std::memcpy(seg_buf + hdr_len, payload + off, chunk);

            if (!is_v6) {
                tun_write_be16(seg_buf + 2, static_cast<uint16_t>(seg_total));
                tun_write_be16(seg_buf + 4, static_cast<uint16_t>(orig_ip_id + seg_idx));
                seg_buf[10] = 0;
                seg_buf[11] = 0;
                tun_write_be16(seg_buf + 10,
                               tun_csum_finish(tun_csum_add(seg_buf, ip_len, 0)));
            } else {
                tun_write_be16(seg_buf + 4, static_cast<uint16_t>(tcp_len + chunk));
            }

            uint8_t* tcp = seg_buf + ip_len;
            tun_write_be32(tcp + 4, orig_seq + static_cast<uint32_t>(off));
            uint8_t seg_flags = orig_flags;
            if (!is_last) seg_flags = static_cast<uint8_t>(seg_flags & ~0x09u);  // Clear FIN|PSH
            if (seg_idx > 0) seg_flags = static_cast<uint8_t>(seg_flags & ~0x80u);  // Clear CWR
            tcp[13] = seg_flags;
            tcp[16] = 0;
            tcp[17] = 0;

            const uint32_t l4_len = static_cast<uint32_t>(tcp_len + chunk);
            uint32_t sum = pseudo_base + ((l4_len >> 16) & 0xFFFFu) + (l4_len & 0xFFFFu);
            sum = tun_csum_add(tcp, l4_len, sum);
            tun_write_be16(tcp + 16, tun_csum_finish(sum));

            emit(std::span<const uint8_t>(seg_buf, seg_total));
            off += chunk;
            ++seg_idx;
        }
    }
#endif  // __linux__

    void rx_loop() {
        static constexpr size_t kDrainWaveMax = 64;
#ifdef __linux__
        const size_t buf_cap =
            linux_vnet_hdr_ ? (sizeof(VirtioNetHdr) + 65536u) : (static_cast<size_t>(mtu_) + 64u);
#else
        const size_t buf_cap = static_cast<size_t>(mtu_) + 64u;
#endif
        AlignedRawBuf buf(buf_cap);
        std::shared_ptr<const PacketSinkFn> local_sink;
        uint64_t local_sink_gen = 0;

        auto dispatch_packet = [&](std::span<const uint8_t> pkt) {
            const uint64_t cur_gen = sink_gen_.load(std::memory_order_acquire);
            if (cur_gen != local_sink_gen) {
                std::lock_guard<std::mutex> lock(mutex_);
                local_sink = sink_ptr_;
                local_sink_gen = sink_gen_.load(std::memory_order_relaxed);
            }
            if (!local_sink) {
                std::lock_guard<std::mutex> lock(mutex_);
                if (!sink_ptr_) {
                    if (rx_queue_.size() < MemoryTunDevice::kMaxQueuedPackets) {
                        rx_queue_.emplace_back(pkt.begin(), pkt.end());
                    }
                    return;
                }
                local_sink = sink_ptr_;
                local_sink_gen = sink_gen_.load(std::memory_order_relaxed);
            }
            (*local_sink)(pkt);
        };

        while (!stopped_.load(std::memory_order_acquire)) {
            const int w = stop_pipe_.wait_readable(fd_, -1);
            if (w <= 0) break;

            bool hit_eagain = false;
            while (!hit_eagain && !stopped_.load(std::memory_order_relaxed)) {
                PeerLinkTxWave tx_wave;
                size_t drained = 0;
                while (drained < kDrainWaveMax) {
                    const ssize_t n = ::read(fd_, buf.data(), buf_cap);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            hit_eagain = true;
                            break;
                        }
                        return;
                    }
                    if (n == 0) return;

                    uint8_t* payload = buf.data();
                    size_t payload_len = static_cast<size_t>(n);
                    if (macos_af_header_) {
                        if (payload_len <= 4) continue;
                        uint32_t af_be = 0;
                        std::memcpy(&af_be, payload, 4);
                        const uint32_t af = ntohl(af_be);
                        payload += 4;
                        payload_len -= 4;
                        const uint8_t ver = payload[0] >> 4;
                        if ((af == AF_INET && ver != 4) || (af == AF_INET6 && ver != 6)) {
                            continue;
                        }
                    }
#ifdef __linux__
                    if (linux_vnet_hdr_) {
                        if (payload_len <= sizeof(VirtioNetHdr)) continue;
                        VirtioNetHdr vhdr{};
                        std::memcpy(&vhdr, payload, sizeof(vhdr));
                        payload += sizeof(VirtioNetHdr);
                        payload_len -= sizeof(VirtioNetHdr);
                        if (payload_len < 20) continue;

                        const uint8_t base_gso =
                            static_cast<uint8_t>(vhdr.gso_type & ~kVnetHdrGsoEcn);
                        if (base_gso == kVnetHdrGsoTcpV4 ||
                            base_gso == kVnetHdrGsoTcpV6) {
                            segment_tcp_gso(vhdr, payload, payload_len,
                                            [&](std::span<const uint8_t> seg) {
                                                dispatch_packet(seg);
                                                ++drained;
                                            });
                            continue;
                        }
                        if ((vhdr.flags & kVnetHdrFNeedsCsum) != 0) {
                            finalize_vnet_partial_csum(
                                payload, payload_len, vhdr.csum_start, vhdr.csum_offset);
                        }
                    }
#endif
                    if (payload_len < 20) continue;
                    dispatch_packet(std::span<const uint8_t>(payload, payload_len));
                    ++drained;
                }
            }
        }
    }

    int fd_{-1};
    std::string ifname_;
    uint16_t mtu_{1360};
    bool macos_af_header_{false};
    [[maybe_unused]] bool linux_vnet_hdr_{false};
    std::atomic<bool> stopped_{false};
    std::atomic<uint32_t> io_state_{0};
    StopPipe stop_pipe_;
    CompactThread rx_thread_;

    mutable std::mutex mutex_;
    std::atomic<uint64_t> sink_gen_{0};
    std::shared_ptr<const PacketSinkFn> sink_ptr_;
    std::deque<std::vector<uint8_t>> rx_queue_;
};

#endif

#ifdef __APPLE__

bool configure_macos_utun(const std::string& ifname, const TunConfig& cfg, std::string& error) {
    int s4 = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s4 < 0) {
        error = std::string("socket(AF_INET) failed: ") + std::strerror(errno);
        return false;
    }

    const uint32_t eff_mtu = cfg.mtu > 0 ? cfg.mtu : 1360;
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    ifr.ifr_mtu = static_cast<int>(eff_mtu);
    if (::ioctl(s4, SIOCSIFMTU, &ifr) < 0) {
        error = std::string("ioctl(SIOCSIFMTU) failed: ") + std::strerror(errno);
        ::close(s4);
        return false;
    }

    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    if (::ioctl(s4, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags = static_cast<short>(ifr.ifr_flags | IFF_UP | IFF_RUNNING);
        if (::ioctl(s4, SIOCSIFFLAGS, &ifr) < 0) {
            error = std::string("ioctl(SIOCSIFFLAGS) failed: ") + std::strerror(errno);
            ::close(s4);
            return false;
        }
    }

    for (const auto& cidr : cfg.addresses) {
        if (cidr.network.is_v4()) {
            ifaliasreq ifra{};
            std::strncpy(ifra.ifra_name, ifname.c_str(), IFNAMSIZ - 1);
            auto* sin_addr = reinterpret_cast<sockaddr_in*>(&ifra.ifra_addr);
            sin_addr->sin_len = sizeof(sockaddr_in);
            sin_addr->sin_family = AF_INET;
            std::memcpy(&sin_addr->sin_addr, cidr.network.bytes.data(), 4);

            auto* sin_dst = reinterpret_cast<sockaddr_in*>(&ifra.ifra_broadaddr);
            sin_dst->sin_len = sizeof(sockaddr_in);
            sin_dst->sin_family = AF_INET;
            std::memcpy(&sin_dst->sin_addr, cidr.network.bytes.data(), 4);

            build_v4_netmask(cidr.prefix, *reinterpret_cast<sockaddr_in*>(&ifra.ifra_mask));
            if (::ioctl(s4, SIOCAIFADDR, &ifra) < 0 && errno != EEXIST) {
                error = std::string("ioctl(SIOCAIFADDR) failed: ") + std::strerror(errno);
                ::close(s4);
                return false;
            }
        } else if (cidr.network.is_v6()) {
            int s6 = ::socket(AF_INET6, SOCK_DGRAM, 0);
            if (s6 < 0) {
                error = std::string("socket(AF_INET6) failed: ") + std::strerror(errno);
                ::close(s4);
                return false;
            }
            in6_aliasreq ifra6{};
            std::strncpy(ifra6.ifra_name, ifname.c_str(), IFNAMSIZ - 1);
            ifra6.ifra_addr.sin6_len = sizeof(sockaddr_in6);
            ifra6.ifra_addr.sin6_family = AF_INET6;
            std::memcpy(&ifra6.ifra_addr.sin6_addr, cidr.network.bytes.data(), 16);

            ifra6.ifra_prefixmask.sin6_len = sizeof(sockaddr_in6);
            ifra6.ifra_prefixmask.sin6_family = AF_INET6;
            const int plen = std::clamp(cidr.prefix, 0, 128);
            const int full = plen / 8;
            const int rem = plen % 8;
            if (full > 0) {
                std::memset(&ifra6.ifra_prefixmask.sin6_addr, 0xFF, static_cast<size_t>(full));
            }
            if (rem > 0) {
                reinterpret_cast<uint8_t*>(&ifra6.ifra_prefixmask.sin6_addr)[full] =
                    static_cast<uint8_t>(0xFFu << (8 - rem));
            }
#ifdef ND6_INFINITE_LIFETIME
            constexpr uint32_t kInfiniteLifetime = ND6_INFINITE_LIFETIME;
#else
            constexpr uint32_t kInfiniteLifetime = 0xFFFFFFFFu;
#endif
            ifra6.ifra_lifetime.ia6t_vltime = kInfiniteLifetime;
            ifra6.ifra_lifetime.ia6t_pltime = kInfiniteLifetime;

            const int rc = ::ioctl(s6, SIOCAIFADDR_IN6, &ifra6);
            const int saved_err = errno;
            ::close(s6);
            if (rc < 0 && saved_err != EEXIST) {
                error = std::string("ioctl(SIOCAIFADDR_IN6) failed: ") + std::strerror(saved_err);
                ::close(s4);
                return false;
            }
        }
    }

    ::close(s4);
    return true;
}

#endif  // __APPLE__

#ifdef __linux__

bool netlink_add_interface_addr(int nl_fd, uint32_t seq, uint32_t ifindex,
                                const ip_stack::IpCidr& cidr, std::string& error) {
    struct {
        nlmsghdr hdr;
        ifaddrmsg ifa;
        uint8_t attrs[128];
    } req{};

    const bool is_v4 = cidr.network.is_v4();
    const size_t addr_len = is_v4 ? 4 : 16;

    req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(ifaddrmsg));
    req.hdr.nlmsg_type = RTM_NEWADDR;
    req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    req.hdr.nlmsg_seq = seq;

    req.ifa.ifa_family = static_cast<uint8_t>(is_v4 ? AF_INET : AF_INET6);
    req.ifa.ifa_prefixlen = static_cast<uint8_t>(std::clamp(cidr.prefix, 0, is_v4 ? 32 : 128));
    req.ifa.ifa_index = ifindex;
    req.ifa.ifa_scope = static_cast<uint8_t>(RT_SCOPE_UNIVERSE);

    auto append_attr = [&](uint16_t type, const void* data, size_t len) {
        auto* rta = reinterpret_cast<rtattr*>(
            reinterpret_cast<uint8_t*>(&req) + NLMSG_ALIGN(req.hdr.nlmsg_len));
        rta->rta_type = type;
        rta->rta_len = static_cast<uint16_t>(RTA_LENGTH(len));
        std::memcpy(RTA_DATA(rta), data, len);
        req.hdr.nlmsg_len = NLMSG_ALIGN(req.hdr.nlmsg_len) + RTA_ALIGN(rta->rta_len);
    };

    append_attr(IFA_LOCAL, cidr.network.bytes.data(), addr_len);
    append_attr(IFA_ADDRESS, cidr.network.bytes.data(), addr_len);

    ssize_t sent = 0;
    do {
        sent = ::send(nl_fd, &req, req.hdr.nlmsg_len, 0);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        error = std::string("netlink RTM_NEWADDR send failed: ") + std::strerror(errno);
        return false;
    }

    alignas(nlmsghdr) uint8_t resp[4096]{};
    for (int tries = 0; tries < 8; ++tries) {
        ssize_t n = 0;
        do {
            n = ::recv(nl_fd, resp, sizeof(resp), 0);
        } while (n < 0 && errno == EINTR);
        if (n < static_cast<ssize_t>(sizeof(nlmsghdr))) {
            error = "netlink RTM_NEWADDR short ack";
            return false;
        }
        uint32_t rem = static_cast<uint32_t>(n);
        for (const auto* nh = reinterpret_cast<const nlmsghdr*>(resp);
             NLMSG_OK(nh, rem);
             nh = NLMSG_NEXT(nh, rem)) {
            if (nh->nlmsg_seq != seq) continue;
            if (nh->nlmsg_type == NLMSG_ERROR) {
                if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) {
                    error = "netlink RTM_NEWADDR truncated NLMSG_ERROR";
                    return false;
                }
                const auto* nlerr = static_cast<const nlmsgerr*>(NLMSG_DATA(nh));
                if (nlerr->error == 0 || nlerr->error == -EEXIST) {
                    return true;
                }
                error = std::string("netlink RTM_NEWADDR failed: ") +
                        std::strerror(-nlerr->error);
                return false;
            }
            if (nh->nlmsg_type == NLMSG_DONE) {
                error = "netlink RTM_NEWADDR missing NLMSG_ERROR ack";
                return false;
            }
        }
    }
    error = "netlink RTM_NEWADDR timed out waiting for matching NLMSG_ERROR ack";
    return false;
}

bool configure_linux_tun(const std::string& ifname, const TunConfig& cfg, std::string& error) {
    int s4 = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s4 < 0) {
        error = std::string("socket(AF_INET) failed: ") + std::strerror(errno);
        return false;
    }

    const uint32_t eff_mtu = cfg.mtu > 0 ? cfg.mtu : 1360;
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    ifr.ifr_mtu = static_cast<int>(eff_mtu);
    if (::ioctl(s4, SIOCSIFMTU, &ifr) < 0) {
        error = std::string("ioctl(SIOCSIFMTU) failed: ") + std::strerror(errno);
        ::close(s4);
        return false;
    }

    // Raise Linux TUN txqueuelen from default 500 to absorb multi-stream BBR Startup bursts.
    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    ifr.ifr_qlen = 8192;
    (void)::ioctl(s4, SIOCSIFTXQLEN, &ifr);

    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    if (::ioctl(s4, SIOCGIFFLAGS, &ifr) < 0) {
        error = std::string("ioctl(SIOCGIFFLAGS) failed: ") + std::strerror(errno);
        ::close(s4);
        return false;
    }
    ifr.ifr_flags = static_cast<short>(ifr.ifr_flags | IFF_UP | IFF_RUNNING);
    if (::ioctl(s4, SIOCSIFFLAGS, &ifr) < 0) {
        error = std::string("ioctl(SIOCSIFFLAGS) failed: ") + std::strerror(errno);
        ::close(s4);
        return false;
    }
    ::close(s4);

    if (cfg.addresses.empty()) return true;

    const unsigned int ifindex = ::if_nametoindex(ifname.c_str());
    if (ifindex == 0) {
        error = "if_nametoindex failed for " + ifname;
        return false;
    }

    int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nl < 0) {
        error = std::string("socket(NETLINK_ROUTE) failed: ") + std::strerror(errno);
        return false;
    }
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(nl, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
        error = std::string("bind(NETLINK_ROUTE) failed: ") + std::strerror(errno);
        ::close(nl);
        return false;
    }

    uint32_t nl_seq = 0;
    for (const auto& cidr : cfg.addresses) {
        if (!cidr.network.valid()) continue;
        if (!netlink_add_interface_addr(nl, ++nl_seq, ifindex, cidr, error)) {
            ::close(nl);
            return false;
        }
    }
    ::close(nl);
    return true;
}

#endif  // __linux__

}  // namespace

std::unique_ptr<TunDevice> create_os_tun(const TunConfig& cfg, std::string& error) {
    const uint16_t mtu = (cfg.mtu == 0) ? 1360 : cfg.mtu;

#ifdef __APPLE__
    int fd = ::socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        error = std::string("socket(PF_SYSTEM, SYSPROTO_CONTROL) failed: ") + std::strerror(errno);
        return nullptr;
    }

    ctl_info info{};
    std::strncpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name) - 1);
    if (::ioctl(fd, CTLIOCGINFO, &info) < 0) {
        error = std::string("ioctl(CTLIOCGINFO, utun) failed: ") + std::strerror(errno);
        ::close(fd);
        return nullptr;
    }

    uint32_t sc_unit = 0;  // 0 = kernel selects next free utunN
    if (!cfg.name.empty()) {
        if (cfg.name.rfind("utun", 0) != 0) {
            error = "macOS TUN interface name must be empty or 'utunN': " + cfg.name;
            ::close(fd);
            return nullptr;
        }
        if (cfg.name.size() > 4) {
            uint32_t parsed = 0;
            for (size_t i = 4; i < cfg.name.size(); ++i) {
                char c = cfg.name[i];
                if (c < '0' || c > '9') {
                    error = "invalid macOS utun unit number: " + cfg.name;
                    ::close(fd);
                    return nullptr;
                }
                parsed = parsed * 10 + static_cast<uint32_t>(c - '0');
            }
            sc_unit = parsed + 1;
        }
    }

    sockaddr_ctl sc{};
    sc.sc_len = sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = info.ctl_id;
    sc.sc_unit = sc_unit;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&sc), sizeof(sc)) < 0) {
        error = std::string("connect(utun_control) failed: ") + std::strerror(errno);
        ::close(fd);
        return nullptr;
    }

    char ifname_buf[IFNAMSIZ]{};
    socklen_t ifname_len = sizeof(ifname_buf);
    if (::getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname_buf, &ifname_len) < 0) {
        error = std::string("getsockopt(UTUN_OPT_IFNAME) failed: ") + std::strerror(errno);
        ::close(fd);
        return nullptr;
    }

    if (!set_fd_nonblock_cloexec(fd, error)) {
        ::close(fd);
        return nullptr;
    }

    const std::string ifname(ifname_buf);
    if (!configure_macos_utun(ifname, cfg, error)) {
        ::close(fd);
        return nullptr;
    }

    auto dev = std::make_unique<PosixOsTunDevice>(fd, ifname, mtu, /*macos_af_header=*/true);
    if (!dev->start_rx(error)) {
        return nullptr;
    }
    return dev;

#elif defined(__linux__)
    const std::string desired_name = cfg.name.empty() ? "kerlico%d" : cfg.name;
    if (desired_name.size() >= IFNAMSIZ) {
        error = "Linux TUN interface name exceeds IFNAMSIZ";
        return nullptr;
    }

    // Prefer Linux IFF_VNET_HDR with CSUM + TSO4/TSO6 offload for 64 KiB GSO reads
    // and user-space TCP GRO coalesced writes; fall back cleanly to plain IFF_NO_PI.
    int fd = -1;
    bool use_vnet_hdr = false;
    ifreq ifr{};
    {
        int try_fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (try_fd < 0) {
            error = std::string("open(/dev/net/tun) failed: ") + std::strerror(errno);
            return nullptr;
        }
        ifr.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI | IFF_VNET_HDR);
        std::strncpy(ifr.ifr_name, desired_name.c_str(), IFNAMSIZ - 1);
        const int vnet_hdr_sz = static_cast<int>(sizeof(VirtioNetHdr));
        const unsigned long offload = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
        if (::ioctl(try_fd, TUNSETIFF, &ifr) == 0 &&
            ::ioctl(try_fd, TUNSETVNETHDRSZ, &vnet_hdr_sz) == 0 &&
            ::ioctl(try_fd, TUNSETOFFLOAD, offload) == 0) {
            fd = try_fd;
            use_vnet_hdr = true;
        } else {
            ::close(try_fd);
            fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
            if (fd < 0) {
                error = std::string("open(/dev/net/tun) failed: ") + std::strerror(errno);
                return nullptr;
            }
            std::memset(&ifr, 0, sizeof(ifr));
            ifr.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI);
            std::strncpy(ifr.ifr_name, desired_name.c_str(), IFNAMSIZ - 1);
            if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
                error = std::string("ioctl(TUNSETIFF) failed: ") + std::strerror(errno);
                ::close(fd);
                return nullptr;
            }
        }
    }
    if (!set_fd_nonblock_cloexec(fd, error)) {
        ::close(fd);
        return nullptr;
    }

    const std::string ifname(ifr.ifr_name);
    if (!configure_linux_tun(ifname, cfg, error)) {
        ::close(fd);
        return nullptr;
    }

    auto dev = std::make_unique<PosixOsTunDevice>(
        fd, ifname, mtu, /*macos_af_header=*/false, /*linux_vnet_hdr=*/use_vnet_hdr);
    if (!dev->start_rx(error)) {
        return nullptr;
    }
    return dev;

#else
    (void)mtu;
    error = "OS kernel TUN unsupported on this platform";
    return nullptr;
#endif
}

}  // namespace kerlico::bgp
