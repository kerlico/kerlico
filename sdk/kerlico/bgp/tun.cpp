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

class PosixOsTunDevice final : public TunDevice {
public:
    PosixOsTunDevice(int fd, std::string ifname, uint16_t mtu, bool macos_af_header)
        : fd_(fd),
          ifname_(std::move(ifname)),
          mtu_(mtu == 0 ? 1360 : mtu),
          macos_af_header_(macos_af_header) {}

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
            ~IoGuard() { self->leave_io(); }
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
    void rx_loop() {
        static constexpr size_t kDrainWaveMax = 32;
        const size_t buf_cap = static_cast<size_t>(mtu_) + 64;
        AlignedRawBuf buf(buf_cap);
        std::shared_ptr<const PacketSinkFn> local_sink;
        uint64_t local_sink_gen = 0;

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

                    const uint8_t* payload = buf.data();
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
                    if (payload_len < 20) continue;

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
                                rx_queue_.emplace_back(payload, payload + payload_len);
                            }
                            ++drained;
                            continue;
                        }
                        local_sink = sink_ptr_;
                        local_sink_gen = sink_gen_.load(std::memory_order_relaxed);
                    }
                    (*local_sink)(std::span<const uint8_t>(payload, payload_len));
                    ++drained;
                }
            }
        }
    }

    int fd_{-1};
    std::string ifname_;
    uint16_t mtu_{1360};
    bool macos_af_header_{false};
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
    int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        error = std::string("open(/dev/net/tun) failed: ") + std::strerror(errno);
        return nullptr;
    }

    ifreq ifr{};
    ifr.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI);
    const std::string desired_name = cfg.name.empty() ? "kerlico%d" : cfg.name;
    if (desired_name.size() >= IFNAMSIZ) {
        error = "Linux TUN interface name exceeds IFNAMSIZ";
        ::close(fd);
        return nullptr;
    }
    std::strncpy(ifr.ifr_name, desired_name.c_str(), IFNAMSIZ - 1);
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        error = std::string("ioctl(TUNSETIFF) failed: ") + std::strerror(errno);
        ::close(fd);
        return nullptr;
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

    auto dev = std::make_unique<PosixOsTunDevice>(fd, ifname, mtu, /*macos_af_header=*/false);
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
