#include "kerlico/dns/dns.hpp"
#include "kerlico/dns/io.hpp"
#include "kerlico/dns/wire.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <unistd.h>

namespace kerlico {

namespace {

using namespace dns_detail;

constexpr size_t kMaxTcpDnsClients = 64;
constexpr size_t kMaxQueriesPerTcpClient = 128;

}  // namespace

DnsListener::DnsListener(std::shared_ptr<DnsResolver> resolver)
    : resolver_(std::move(resolver)) {}

DnsListener::~DnsListener() { stop(); }

bool DnsListener::start(const std::string& address, uint16_t port) {
    stop();
    if (!resolver_) return false;

    SocketAddress bind_address;
    if (!parse_address(address, port, bind_address)) return false;
    auto& ss = bind_address.storage;
    const auto family = ss.ss_family;

    const int max_attempts = (port == 0) ? 8 : 1;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        if (port == 0) {
            if (family == AF_INET) {
                reinterpret_cast<sockaddr_in*>(&ss)->sin_port = 0;
            } else {
                reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = 0;
            }
        }
        udp_fd_ = ::socket(family, SOCK_DGRAM, 0);
        tcp_fd_ = ::socket(family, SOCK_STREAM, 0);
        if (udp_fd_ < 0 || tcp_fd_ < 0 || !set_nonblocking_cloexec(udp_fd_) ||
            !set_nonblocking_cloexec(tcp_fd_)) {
            stop();
            return false;
        }
        int yes = 1;
        // Only TCP needs SO_REUSEADDR for TIME_WAIT; enabling it on UDP lets Linux
        // bind a second unicast UDP socket over an active listener.
        ::setsockopt(tcp_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (family == AF_INET6) {
            ::setsockopt(udp_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
            ::setsockopt(tcp_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
        }

        if (::bind(udp_fd_, bind_address.address(), bind_address.length) < 0) {
            stop();
            return false;
        }
        sockaddr_storage bound_udp{};
        socklen_t blen = sizeof(bound_udp);
        if (::getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&bound_udp), &blen) < 0) {
            stop();
            return false;
        }
        udp_port_ = ntohs(family == AF_INET
                              ? reinterpret_cast<sockaddr_in*>(&bound_udp)->sin_port
                              : reinterpret_cast<sockaddr_in6*>(&bound_udp)->sin6_port);
        if (port == 0) {
            if (family == AF_INET) {
                reinterpret_cast<sockaddr_in*>(&ss)->sin_port = htons(udp_port_);
            } else {
                reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = htons(udp_port_);
            }
        }
        if (::bind(tcp_fd_, bind_address.address(), bind_address.length) < 0) {
            const int err = errno;
            stop();
            if (port == 0 && err == EADDRINUSE && attempt + 1 < max_attempts) {
                continue;
            }
            return false;
        }
        break;
    }
    if (::listen(tcp_fd_, 32) < 0 || !prepare_listener(tcp_fd_) || !stop_pipe_.open()) {
        stop();
        return false;
    }
    tcp_port_ = udp_port_;

    try {
        tcp_workers_ = std::make_unique<CompactWorkerPool>(kMaxTcpDnsClients);
        udp_thread_ = std::thread(&DnsListener::udp_loop, this);
        tcp_thread_ = std::thread(&DnsListener::tcp_accept_loop, this);
    } catch (...) {
        stop();
        return false;
    }
    return true;
}

void DnsListener::stop() {
    stop_pipe_.signal();
    if (tcp_thread_.joinable()) tcp_thread_.join();
    // Once the accept loop exits no worker can register another descriptor.
    // Wake established clients before joining the pool, then release the pipes.
    {
        std::lock_guard lock(clients_mutex_);
        for (int fd : clients_) ::shutdown(fd, SHUT_RDWR);
    }
    if (tcp_workers_) {
        tcp_workers_->shutdown();
        tcp_workers_.reset();
    }
    if (udp_thread_.joinable()) udp_thread_.join();
    if (udp_fd_ >= 0) ::close(udp_fd_);
    if (tcp_fd_ >= 0) ::close(tcp_fd_);
    udp_fd_ = tcp_fd_ = -1;
    udp_port_ = tcp_port_ = 0;
    stop_pipe_.reset();
}

std::optional<std::vector<uint8_t>> DnsListener::answer_packet(
    const uint8_t* query, size_t length, Transport transport) {
    const auto question = dns_wire::parse_question(query, length);
    if (!question) return std::nullopt;

    DnsResolver::ListenerAnswer answer;
    if ((question->flags & 0x7800) != 0) {
        answer.rcode = 4;
    } else if (question->qclass == dns_wire::kClassIn && !question->name.empty()) {
        try {
            answer = resolver_->resolve_for_listener(question->name, question->type);
        } catch (...) {
            // TCP can close the affected connection. A UDP hook failure must
            // leave the shared listener available for the next datagram.
            if (transport == Transport::Tcp) throw;
            answer.rcode = 2;
        }
    }
    return dns_wire::encode_answer(*question, answer, transport);
}

void DnsListener::udp_loop() {
    std::vector<uint8_t> buf(4096);
    while (stop_pipe_.wait_readable(udp_fd_) == 1) {
        sockaddr_storage peer{};
        socklen_t peer_len = sizeof(peer);
        ssize_t n = ::recvfrom(udp_fd_, buf.data(), buf.size(), MSG_DONTWAIT,
                               reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (n <= 0) continue;
        auto resp = answer_packet(buf.data(), static_cast<size_t>(n), Transport::Udp);
        if (resp.has_value()) {
            ::sendto(udp_fd_, resp->data(), resp->size(), send_flags(),
                     reinterpret_cast<const sockaddr*>(&peer), peer_len);
        }
    }
}

void DnsListener::tcp_accept_loop() {
    for (;;) {
        int client = accept_client(tcp_fd_, stop_pipe_);
        if (client < 0) break;
        if (active_tcp_clients_.fetch_add(1, std::memory_order_acq_rel) >= kMaxTcpDnsClients) {
            active_tcp_clients_.fetch_sub(1, std::memory_order_acq_rel);
            ::close(client);
            continue;
        }
        if (!set_nonblocking_cloexec(client)) {
            active_tcp_clients_.fetch_sub(1, std::memory_order_acq_rel);
            ::close(client);
            continue;
        }
        tune_tcp_socket(client);
        set_nosigpipe(client);
        try {
            // The last copy releases the client, including when the pool drops
            // a queued task or allocation fails during registration or submission.
            auto cleanup = std::shared_ptr<void>(nullptr, [this, client](void*) noexcept {
                release_client(client);
                active_tcp_clients_.fetch_sub(1, std::memory_order_acq_rel);
            });
            {
                std::lock_guard lock(clients_mutex_);
                clients_.insert(client);
            }
            tcp_workers_->submit([this, client, cleanup]() {
                try {
                    handle_tcp_client(client);
                } catch (...) {
                    // A failed resolver hook terminates only this connection.
                }
            });
        } catch (...) {
            // The cleanup deleter also runs if its control block cannot be allocated.
            continue;
        }
    }
}

void DnsListener::release_client(int fd) {
    std::lock_guard lock(clients_mutex_);
    clients_.erase(fd);
    ::close(fd);
}

void DnsListener::handle_tcp_client(int client_fd) {
    std::vector<uint8_t> qbuf;
    std::vector<uint8_t> framed;
    for (size_t queries = 0; queries < kMaxQueriesPerTcpClient; ++queries) {
        const auto read_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
        uint8_t hdr[2];
        if (!recv_exact_deadline(client_fd, hdr, 2, read_deadline, &stop_pipe_)) break;
        uint16_t qlen = static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | uint16_t(hdr[1]));
        if (qlen == 0) break;
        qbuf.resize(qlen);
        if (!recv_exact_deadline(client_fd, qbuf.data(), qlen, read_deadline, &stop_pipe_)) break;
        auto resp = answer_packet(qbuf.data(), qbuf.size(), Transport::Tcp);
        if (!resp.has_value()) break;
        framed.resize(2 + resp->size());
        framed[0] = static_cast<uint8_t>((resp->size() >> 8) & 0xFF);
        framed[1] = static_cast<uint8_t>(resp->size() & 0xFF);
        std::memcpy(framed.data() + 2, resp->data(), resp->size());
        const auto write_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
        if (!send_all_deadline(client_fd, framed.data(), framed.size(), write_deadline,
                               &stop_pipe_)) {
            break;
        }
    }
}

}  // namespace kerlico
