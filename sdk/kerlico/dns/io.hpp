#pragma once

#include "kerlico/core/listener.hpp"

#include <chrono>
#include <cstdint>
#include <string>
#include <sys/socket.h>

namespace kerlico::dns_detail {

struct SocketAddress {
    sockaddr_storage storage{};
    socklen_t length{};

    const sockaddr* address() const {
        return reinterpret_cast<const sockaddr*>(&storage);
    }
};

bool parse_address(const std::string& ip, uint16_t port, SocketAddress& out);
void set_nosigpipe(int fd);
int send_flags();
bool set_nonblocking_cloexec(int fd) noexcept;

// The caller retains fd. All partial reads and writes share the same absolute
// deadline. A signaled stop pipe wins over simultaneous socket readiness.
using Deadline = std::chrono::steady_clock::time_point;
bool send_all_deadline(int fd, const uint8_t* data, size_t length, Deadline deadline,
                       const StopPipe* stop = nullptr);
bool recv_exact_deadline(int fd, uint8_t* data, size_t length, Deadline deadline,
                         const StopPipe* stop = nullptr);

}  // namespace kerlico::dns_detail
