#include "kerlico/dns/io.hpp"
#include "kerlico/dns/dns.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

namespace kerlico::dns_detail {

bool parse_address(const std::string& ip, uint16_t port, SocketAddress& out) {
    if (ip.find('\0') != std::string::npos) return false;
    auto& ss = out.storage;
    auto& ss_len = out.length;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }
    return true;
}

void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

bool set_nonblocking_cloexec(int fd) noexcept {
    if (fd < 0) return false;
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return false;
    int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags < 0 || ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) return false;
    return true;
}

namespace {

int dontwait_flags() {
#ifdef MSG_DONTWAIT
    return MSG_DONTWAIT;
#else
    return 0;
#endif
}

int remaining_timeout_ms(std::chrono::steady_clock::time_point deadline) noexcept {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
    if (left <= 0) return 0;
    return left > 60000 ? 60000 : static_cast<int>(left);
}

bool wait_ready(int fd, short events, Deadline deadline, const StopPipe* stop = nullptr) {
    const int stop_fd = stop ? stop->fd() : -1;
    for (;;) {
        const int left = remaining_timeout_ms(deadline);
        if (left <= 0) return false;
        pollfd fds[] = {{fd, events, 0}, {stop_fd, POLLIN, 0}};
        const int rc = ::poll(fds, stop_fd >= 0 ? 2 : 1, left);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || fds[1].revents != 0 || (fds[0].revents & POLLNVAL)) return false;
        return (fds[0].revents & events) != 0;
    }
}

bool retryable() noexcept {
    return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
}

std::optional<std::vector<uint8_t>> udp_exchange(int fd, const uint8_t* query, size_t length,
                                                 Deadline deadline) {
    if (!send_all_deadline(fd, query, length, deadline)) return std::nullopt;
    std::vector<uint8_t> response(4096);
    while (wait_ready(fd, POLLIN, deadline)) {
        const ssize_t n = ::recv(fd, response.data(), response.size(), dontwait_flags());
        if (n < 0 && retryable()) continue;
        if (n <= 0) break;
        response.resize(static_cast<size_t>(n));
        return response;
    }
    return std::nullopt;
}

std::optional<std::vector<uint8_t>> tcp_exchange(int fd, const uint8_t* query, size_t length,
                                                 Deadline deadline) {
    std::vector<uint8_t> framed(2 + length);
    framed[0] = static_cast<uint8_t>(length >> 8);
    framed[1] = static_cast<uint8_t>(length);
    std::memcpy(framed.data() + 2, query, length);
    if (!send_all_deadline(fd, framed.data(), framed.size(), deadline)) return std::nullopt;

    uint8_t header[2];
    if (!recv_exact_deadline(fd, header, 2, deadline)) return std::nullopt;
    const size_t size = (size_t(header[0]) << 8) | header[1];
    if (!size) return std::nullopt;
    std::vector<uint8_t> response(size);
    if (!recv_exact_deadline(fd, response.data(), size, deadline)) return std::nullopt;
    return response;
}

}  // namespace

bool send_all_deadline(int fd, const uint8_t* data, size_t length, Deadline deadline,
                       const StopPipe* stop) {
    for (size_t sent = 0; sent < length;) {
        if (!wait_ready(fd, POLLOUT, deadline, stop)) return false;
        const ssize_t n = ::send(fd, data + sent, length - sent, send_flags() | dontwait_flags());
        if (n < 0 && retryable()) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool recv_exact_deadline(int fd, uint8_t* data, size_t length, Deadline deadline,
                         const StopPipe* stop) {
    for (size_t done = 0; done < length;) {
        if (!wait_ready(fd, POLLIN, deadline, stop)) return false;
        const ssize_t n = ::recv(fd, data + done, length - done, dontwait_flags());
        if (n < 0 && retryable()) continue;
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

}  // namespace kerlico::dns_detail

namespace kerlico::dns_wire {

std::optional<std::vector<uint8_t>> native_exchange(const std::string& ip, uint16_t port,
                                                    Transport transport, const uint8_t* query,
                                                    size_t length, int timeout_ms) {
    using namespace dns_detail;
    if (!query || !length || length > 65535 || port == 0) return std::nullopt;
    SocketAddress peer;
    if (!parse_address(ip, port, peer)) return std::nullopt;
    const bool udp = transport == Transport::Udp;
    const int fd = ::socket(peer.storage.ss_family, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0) return std::nullopt;
    struct SocketGuard {
        int fd;
        ~SocketGuard() { ::close(fd); }
    } guard{fd};
    if (!set_nonblocking_cloexec(fd)) return std::nullopt;
    set_nosigpipe(fd);

    // Connection setup and the complete reply must fit the same timeout.
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    if (::connect(fd, peer.address(), peer.length) < 0) {
        if (udp || errno != EINPROGRESS || !wait_ready(fd, POLLOUT, deadline)) return std::nullopt;
        int error = 0;
        socklen_t len = sizeof(error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error) return std::nullopt;
    }
    return udp ? udp_exchange(fd, query, length, deadline)
               : tcp_exchange(fd, query, length, deadline);
}

}  // namespace kerlico::dns_wire
