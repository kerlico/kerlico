#include "kerlico/outbound/outbound.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <fcntl.h>
#include <mutex>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;
using namespace std::chrono_literals;

namespace {

// Decline adoption so the SDK owns both the connected socket and its receive loop.
class Probe final : public InboundStream {
public:
    Probe(int peer, bool nonblocking) : peer_(peer), nonblocking_(nonblocking) {}

    bool try_adopt_native_udp_fd(int fd, const TrafficCounters&, int,
                                 const uint8_t*, size_t) override {
        observed_fd = fd;
        if (nonblocking_) {
            const int flags = ::fcntl(fd, F_GETFL, 0);
            assert(flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
        }
        return false;
    }

    size_t read(uint8_t* dst, size_t capacity) override {
        if (!sent_) {
            sent_ = true;
            assert(capacity >= 1);
            dst[0] = 42;
            return 1;
        }
        sockaddr_in sender{};
        socklen_t len = sizeof(sender);
        uint8_t byte = 0;
        auto* address = reinterpret_cast<sockaddr*>(&sender);
        assert(::recvfrom(peer_, &byte, 1, 0, address, &len) == 1 && byte == 42);
        for (unsigned i = 1; i <= 2; ++i) {
            if (i == 2) {
                assert(::sendto(peer_, &byte, 0, 0, address, len) == 0);
                std::this_thread::sleep_for(250ms);  // More than two receive timeouts.
            }
            uint8_t reply[] = {1, 2};
            assert(::sendto(peer_, reply, i, 0, address, len) == static_cast<ssize_t>(i));
            std::unique_lock lock(mutex_);
            assert(ready_.wait_for(lock, 5s, [&] { return received_ == i; }));
        }
        return 0;
    }

    size_t write(const uint8_t* data, size_t size) override {
        if (nonblocking_) {
            timeval timeout{};
            socklen_t length = sizeof(timeout);
            assert(::getsockopt(observed_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, &length) == 0);
            assert(timeout.tv_sec == 0 && timeout.tv_usec == 0);
        }
        std::lock_guard lock(mutex_);
        ++received_;
        assert(size == received_);
        for (size_t i = 0; i < size; ++i) assert(data[i] == i + 1);
        ready_.notify_one();
        return size;
    }

    int observed_fd = -1;

private:
    int peer_;
    bool nonblocking_;
    bool sent_ = false;
    std::mutex mutex_;
    std::condition_variable ready_;
    unsigned received_ = 0;
};

void exercise_receive(bool nonblocking) {
    int peer = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(peer >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    auto* address = reinterpret_cast<sockaddr*>(&addr);
    assert(::bind(peer, address, len) == 0);
    assert(::getsockname(peer, address, &len) == 0);
    auto stream = std::make_shared<Probe>(peer, nonblocking);
    Outbound outbound;
    Stats stats;
    auto counters = stats.bind("user", "node", "native-v4");
    Destination dst{"127.0.0.1", ntohs(addr.sin_port), Transport::Udp};
    assert(outbound.dispatch({"node", "user", dst, stream}, {}, OutboundChoice::NativeV4,
                             stats, std::nullopt));
    assert(stream->observed_fd >= 0);
    assert(::fcntl(stream->observed_fd, F_GETFD) == -1 && errno == EBADF);
    assert(counters.uplink[0]->load() == 1 && counters.downlink[0]->load() == 3);
    ::close(peer);
}

}  // namespace

int main() {
    exercise_receive(false);
    exercise_receive(true);
}
