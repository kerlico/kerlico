#pragma once

/// Abstract L3 TUN packet interface (`MemoryTunDevice` + Linux `/dev/net/tun` + macOS `utun`).

#include "kerlico/bgp/bgp_config.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kerlico::bgp {

class TunDevice {
public:
    using PacketSinkFn = std::function<void(std::span<const uint8_t> ip_packet)>;

    virtual ~TunDevice() = default;
    virtual uint16_t mtu() const = 0;
    virtual size_t read_packet(std::span<uint8_t> out) = 0;
    virtual bool write_packet(std::span<const uint8_t> ip_packet) = 0;
    virtual void set_packet_sink(PacketSinkFn sink) = 0;
    virtual std::string interface_name() const = 0;
    virtual void stop() = 0;
};

/// Unprivileged bidirectional in-memory TUN device for `tun.enabled == false` transit testing
/// and multi-router unprivileged end-to-end tests.
class MemoryTunDevice final : public TunDevice {
public:
    static constexpr size_t kMaxQueuedPackets = 4096;

    explicit MemoryTunDevice(std::string name = "memtun0", uint16_t mtu = 1360);
    ~MemoryTunDevice() override { stop(); }

    uint16_t mtu() const override { return mtu_.load(std::memory_order_acquire); }
    void set_mtu(uint16_t new_mtu) { mtu_.store(new_mtu, std::memory_order_release); }

    size_t read_packet(std::span<uint8_t> out) override;
    bool write_packet(std::span<const uint8_t> ip_packet) override;
    void set_packet_sink(PacketSinkFn sink) override;
    std::string interface_name() const override { return name_; }
    void stop() override;

    /// Host -> Router injection: simulates an outbound IPv4/IPv6 packet sent by the local host.
    bool inject_from_host(std::span<const uint8_t> ip_packet);

    /// Router -> Host inspection: pops the next IPv4/IPv6 packet delivered to the local host.
    std::optional<std::vector<uint8_t>> pop_to_host();
    std::optional<std::vector<uint8_t>> wait_pop_to_host(std::chrono::milliseconds timeout);
    void set_host_callback(PacketSinkFn on_to_host);
    size_t pending_to_host() const;

private:
    const std::string name_;
    std::atomic<uint16_t> mtu_;
    std::atomic<bool> stopped_{false};

    mutable std::mutex mutex_;
    std::condition_variable to_host_cv_;
    PacketSinkFn router_sink_;
    PacketSinkFn host_callback_;
    std::deque<std::vector<uint8_t>> from_host_queue_;
    std::deque<std::vector<uint8_t>> to_host_queue_;
};

/// Opens and configures an OS kernel TUN interface (`/dev/net/tun` on Linux, `utun` on macOS).
/// Returns nullptr and populates `error` on failure (for example insufficient privileges).
std::unique_ptr<TunDevice> create_os_tun(const TunConfig& cfg, std::string& error);

}  // namespace kerlico::bgp
