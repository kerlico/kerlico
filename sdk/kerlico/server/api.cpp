#include "api.hpp"
#include "api/http2.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

GrpcApiServer::GrpcApiServer(Stats& stats, UserAddHandler on_add, UserRemoveHandler on_remove)
    : stats_(stats), on_add_(std::move(on_add)), on_remove_(std::move(on_remove)) {}

GrpcApiServer::~GrpcApiServer() { stop(); }

bool GrpcApiServer::start(const std::string& address, uint16_t port) {
    stop();
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, address.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, address.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }

    listen_fd_ = ::socket(family, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        ::setsockopt(listen_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    }
    if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(listen_fd_, 64) < 0 || !prepare_listener(listen_fd_) || !stop_pipe_.open()) {
        stop();
        return false;
    }
    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        bound_port_ = ntohs(family == AF_INET
                                ? reinterpret_cast<sockaddr_in*>(&bound)->sin_port
                                : reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    }
    stopping_.store(false);
    try {
        accept_thread_ = CompactThread([this]() { this->accept_loop(); });
    } catch (...) {
        stop();
        return false;
    }
    return true;
}

void GrpcApiServer::stop() {
    stopping_.store(true);
    stop_pipe_.signal();
    if (accept_thread_.joinable()) accept_thread_.join();
    {
        // Serialize shutdown with normal worker close to avoid fd reuse.
        std::lock_guard lock(clients_mutex_);
        for (auto& client : clients_) {
            if (client.fd >= 0) ::shutdown(client.fd, SHUT_RDWR);
        }
    }
    for (auto& client : clients_) {
        if (client.worker.joinable()) client.worker.join();
        if (client.fd >= 0) ::close(client.fd);
    }
    clients_.clear();
    if (listen_fd_ >= 0) ::close(listen_fd_);
    listen_fd_ = -1;
    stop_pipe_.reset();
}

void GrpcApiServer::accept_loop() {
    const int stop_fd = stop_pipe_.fd();
    for (;;) {
        int fd = accept_client(listen_fd_, stop_pipe_);
        if (fd < 0) break;
        tune_tcp_socket(fd);
        std::lock_guard lock(clients_mutex_);
        // A negative descriptor means the worker has completed its final
        // locked close. It can be joined without reacquiring clients_mutex_.
        clients_.remove_if([](Client& client) {
            if (client.fd >= 0) return false;
            if (client.worker.joinable()) client.worker.join();
            return true;
        });
        if (stopping_.load()) {
            ::close(fd);
            continue;
        }
        if (clients_.size() >= kMaxConcurrentClients) {
            management::send_goaway_and_shutdown_wr(fd, stop_fd, 0, 0x0bu, /*send_goaway=*/false);
            ::close(fd);
            continue;
        }
        try {
            auto& client = clients_.emplace_back();
            client.fd = fd;
            client.worker = CompactThread([this, &client, fd, stop_fd] {
                serve_connection(fd, stop_fd);
                std::lock_guard inner_lock(clients_mutex_);
                if (!stopping_.load()) {
                    ::close(fd);
                    client.fd = -1;
                }
            });
        } catch (...) {
            if (!clients_.empty() && !clients_.back().worker.joinable()) clients_.pop_back();
            ::close(fd);
        }
    }
}

}  // namespace kerlico
