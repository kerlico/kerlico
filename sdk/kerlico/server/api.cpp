#include "api.hpp"
#include "api/http2.hpp"
#include "kerlico/bgp/bgp_config.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/mem.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace kerlico {

bool load_api_token_file(const std::string& path, std::string& out_token, std::string& error) {
    out_token.clear();
    error.clear();
    if (path.empty() || path.find('\0') != std::string::npos) {
        error = "invalid api tokenFile";
        return false;
    }
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        error = "cannot open api tokenFile";
        return false;
    }
    struct FdGuard {
        int fd;
        ~FdGuard() { ::close(fd); }
    } guard{fd};

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "api tokenFile must be a regular file";
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        error = "api tokenFile permissions are too permissive (expected 0600)";
        return false;
    }
    if (st.st_size <= 0 || st.st_size > 1024) {
        error = "api tokenFile has invalid size";
        return false;
    }
    char raw[1024]{};
    size_t got = 0;
    while (got < sizeof(raw)) {
        const ssize_t n = ::read(fd, raw + got, sizeof(raw) - got);
        if (n > 0) {
            got += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        OPENSSL_cleanse(raw, sizeof(raw));
        error = "failed reading api tokenFile";
        return false;
    }
    while (got > 0 && (raw[got - 1] == '\n' || raw[got - 1] == '\r')) --got;
    if (got < 16 || got > 512) {
        OPENSSL_cleanse(raw, sizeof(raw));
        error = "api token length must be in 16..512 bytes";
        return false;
    }
    for (size_t i = 0; i < got; ++i) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (c <= 0x20 || c >= 0x7F) {
            OPENSSL_cleanse(raw, sizeof(raw));
            error = "api token must contain printable ASCII characters";
            return false;
        }
    }
    out_token.assign(raw, got);
    OPENSSL_cleanse(raw, sizeof(raw));
    return true;
}

GrpcApiServer::GrpcApiServer(Stats& stats, UserAddHandler on_add, UserRemoveHandler on_remove,
                             StatusHandler on_status, ConfigReloadHandler on_reload,
                             std::string auth_token, std::vector<std::string> allow_cidrs)
    : stats_(stats),
      on_add_(std::move(on_add)),
      on_remove_(std::move(on_remove)),
      on_status_(std::move(on_status)),
      on_reload_(std::move(on_reload)),
      auth_token_(std::move(auth_token)),
      allow_cidrs_(std::move(allow_cidrs)) {}

GrpcApiServer::~GrpcApiServer() {
    stop();
    if (!auth_token_.empty()) {
        OPENSSL_cleanse(auth_token_.data(), auth_token_.size());
        auth_token_.clear();
    }
}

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
    const int fd_flags = ::fcntl(listen_fd_, F_GETFD, 0);
    if (fd_flags < 0 || ::fcntl(listen_fd_, F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
        stop();
        return false;
    }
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
    bound_port_ = 0;
    stop_pipe_.reset();
}

void GrpcApiServer::accept_loop() {
    const int stop_fd = stop_pipe_.fd();
    std::vector<ip_stack::IpCidr> parsed_allow;
    for (const auto& s : allow_cidrs_) {
        std::string why;
        if (auto c = bgp::parse_strict_cidr(s, &why); c.has_value()) {
            parsed_allow.push_back(*c);
        }
    }
    for (;;) {
        sockaddr_storage peer_ss{};
        socklen_t peer_len = sizeof(peer_ss);
        int fd = accept_client(listen_fd_, stop_pipe_,
                               reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
        if (fd < 0) break;
        if (!parsed_allow.empty()) {
            ip_stack::IpAddr peer_ip{};
            if (peer_ss.ss_family == AF_INET) {
                peer_ip.family = 4;
                std::memcpy(peer_ip.bytes.data(),
                            &reinterpret_cast<const sockaddr_in*>(&peer_ss)->sin_addr, 4);
            } else if (peer_ss.ss_family == AF_INET6) {
                const auto& a6 = reinterpret_cast<const sockaddr_in6*>(&peer_ss)->sin6_addr;
                static constexpr uint8_t kV4Mapped[12] = {
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
                if (std::memcmp(a6.s6_addr, kV4Mapped, 12) == 0) {
                    peer_ip.family = 4;
                    std::memcpy(peer_ip.bytes.data(), a6.s6_addr + 12, 4);
                } else {
                    peer_ip.family = 6;
                    std::memcpy(peer_ip.bytes.data(), a6.s6_addr, 16);
                }
            }
            bool allowed = false;
            if (peer_ip.valid()) {
                if (bgp::is_loopback_addr(peer_ip)) {
                    allowed = true;
                } else {
                    for (const auto& cidr : parsed_allow) {
                        if (cidr.contains(peer_ip)) {
                            allowed = true;
                            break;
                        }
                    }
                }
            }
            if (!allowed) {
                ::close(fd);
                continue;
            }
        }
        tune_tcp_socket(fd);
        bool over_limit = false;
        {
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
                over_limit = true;
            } else {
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
                    if (!clients_.empty() && !clients_.back().worker.joinable()) {
                        clients_.pop_back();
                    }
                    ::close(fd);
                }
            }
        }
        if (over_limit) {
            management::send_goaway_and_shutdown_wr(fd, stop_fd, 0, 0x0bu, /*send_goaway=*/false);
            ::close(fd);
        }
    }
}

}  // namespace kerlico
