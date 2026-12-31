#pragma once

/// gRPC management API over cleartext HTTP/2 + HPACK (docs/architecture.md §4.5).
/// Exposes strictly three methods:
///   - /kerlico.Users/Add
///   - /kerlico.Users/Remove
///   - /kerlico.Stats/Get
/// Cannot modify landings, rules, DNS, or nodes, and never exposes credentials.

#include "kerlico/core/domain.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <string>
#include <thread>

namespace kerlico {

struct ApiConfig {
    std::string listen{"127.0.0.1"};
    uint16_t port{0};
};

using UserAddHandler = std::function<bool(const std::string& tag, const std::string& email,
                                          const Settings& settings)>;
using UserRemoveHandler = std::function<bool(const std::string& tag, const std::string& email)>;

class GrpcApiServer {
public:
    static constexpr size_t kMaxConcurrentClients = 64;

    GrpcApiServer(Stats& stats, UserAddHandler on_add, UserRemoveHandler on_remove);
    ~GrpcApiServer();

    bool start(const std::string& address, uint16_t port);
    void stop();
    uint16_t bound_port() const { return bound_port_; }

private:
    void accept_loop();
    void serve_connection(int fd, int stop_fd);

    Stats& stats_;
    UserAddHandler on_add_;
    UserRemoveHandler on_remove_;
    int listen_fd_{-1};
    uint16_t bound_port_{0};
    std::atomic<bool> stopping_{false};
    StopPipe stop_pipe_;
    CompactThread accept_thread_;
    struct Client {
        int fd;
        CompactThread worker;
    };
    std::mutex clients_mutex_;
    std::list<Client> clients_;
};

}  // namespace kerlico
