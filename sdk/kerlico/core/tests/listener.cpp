#include "kerlico/core/listener.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <fcntl.h>
#include <latch>
#include <thread>
#include <unistd.h>

using namespace kerlico;

static void test_udp_error() {
    StopPipe stop;
    assert(stop.open());
    int peer = ::socket(AF_INET, SOCK_DGRAM, 0);
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    auto* address = reinterpret_cast<sockaddr*>(&addr);
    socklen_t length = sizeof(addr);
    assert(::bind(peer, address, length) == 0);
    assert(::getsockname(peer, address, &length) == 0);
    assert(::connect(fd, address, length) == 0);
    ::close(peer);
    assert(::send(fd, "x", 1, 0) == 1);
    // Linux reports POLLERR alone on an ICMP port rejection. BSD may
    // report POLLIN instead, and some systems suppress ICMP entirely.
    int ready = stop.wait_readable(fd, 50);
    assert(ready >= 0);
    if (ready) {
        char byte;
        assert(::recv(fd, &byte, 1, MSG_DONTWAIT) == -1 && errno == ECONNREFUSED);
    }
    assert(stop.wait_readable(fd, 0) == 0);
    ::close(fd);
}

int main() {
    test_udp_error();
    StopPipe stop;
    stop.signal();
    assert(!prepare_listener(-1));
    assert(stop.wait_readable(0) == -1);
    for (int round = 0; round < 8; ++round) {
        assert(stop.open());
        int reader = stop.fd();
        assert(reader >= 0 && (::fcntl(reader, F_GETFD) & FD_CLOEXEC));
        assert(stop.open() && stop.fd() == reader);

        int listener = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* address = reinterpret_cast<sockaddr*>(&addr);
        socklen_t length = sizeof(addr);
        assert(::bind(listener, address, length) == 0);
        assert(::getsockname(listener, address, &length) == 0);
        assert(::listen(listener, 8) == 0 && prepare_listener(listener));
        assert(::fcntl(listener, F_GETFL) & O_NONBLOCK);
        assert(stop.wait_readable(listener, 1) == 0);

        int client = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(::connect(client, address, length) == 0);
        sockaddr_in peer{};
        int fd = accept_client(listener, stop, reinterpret_cast<sockaddr*>(&peer), &length);
        assert(fd >= 0 && peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        assert(!(::fcntl(fd, F_GETFL) & O_NONBLOCK));
        assert(::fcntl(fd, F_GETFD) & FD_CLOEXEC);
        ::close(client);
        ::close(fd);

        // Mismatched peer/len arguments must fall back to ignoring the peer address
        // instead of failing accept with EFAULT or EINVAL.
        for (int k = 0; k < 2; ++k) {
            int c2 = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(::connect(c2, address, length) == 0);
            socklen_t untouched_len = 123;
            int fd2 = (k == 0)
                          ? accept_client(listener, stop, nullptr, &untouched_len)
                          : accept_client(listener, stop, reinterpret_cast<sockaddr*>(&peer),
                                          nullptr);
            assert(fd2 >= 0);
            assert(untouched_len == 123);
            ::close(c2);
            ::close(fd2);
        }

        std::latch started(4);
        std::thread waiters[4];
        for (auto& waiter : waiters) {
            waiter = std::thread([&] {
                started.count_down();
                assert(accept_client(listener, stop) == -1);
            });
        }
        started.wait();
        stop.signal();
        stop.signal();
        for (auto& waiter : waiters) waiter.join();

        // Stop still wins when both descriptors are readable.
        client = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(::connect(client, address, sizeof(addr)) == 0);
        assert(accept_client(listener, stop) == -1);
        ::close(client);
        ::close(listener);
        stop.reset();
        assert(::fcntl(reader, F_GETFD) == -1 && errno == EBADF);
    }

    // Concurrent signal() vs reset() must never leave a stale signaled state
    // for the next open() cycle or write into closed descriptors.
    for (int i = 0; i < 64; ++i) {
        assert(stop.open());
        std::latch go(2);
        std::thread sig_th([&]() {
            go.count_down();
            go.wait();
            stop.signal();
        });
        go.count_down();
        go.wait();
        stop.reset();
        sig_th.join();

        assert(stop.open());
        int dummy_sock = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(dummy_sock >= 0);
        assert(stop.wait_readable(dummy_sock, 0) == 0);
        stop.signal();
        assert(stop.wait_readable(dummy_sock, 50) == -1);
        ::close(dummy_sock);
        stop.reset();
    }
}
