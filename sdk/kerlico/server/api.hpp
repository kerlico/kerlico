#pragma once

/// Cleartext HTTP/2 management service with HPACK exposing /kerlico.Users/Add,
/// /kerlico.Users/Remove, /kerlico.Stats/Get, /kerlico.Status/Get, and
/// /kerlico.Config/Reload. Responses omit credentials.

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
    std::string token_file;
    std::string token;
    std::vector<std::string> allow_cidrs;
};

// Loads a 0600-restricted API token file without leaking its path or contents in `error`.
bool load_api_token_file(const std::string& path, std::string& out_token, std::string& error);

struct ReloadOutcome {
    bool ok{false};
    bool requires_restart{false};
    std::string error;
    std::string summary_json;
};

using UserAddHandler = std::function<bool(const std::string& tag, const std::string& email,
                                          const Settings& settings)>;
using UserRemoveHandler = std::function<bool(const std::string& tag, const std::string& email)>;
using StatusHandler = std::function<std::string(const std::string& section)>;
using ConfigReloadHandler = std::function<ReloadOutcome(const std::string& config_json,
                                                        const std::string& config_path)>;

class GrpcApiServer {
public:
    static constexpr size_t kMaxConcurrentClients = 64;

    GrpcApiServer(Stats& stats, UserAddHandler on_add, UserRemoveHandler on_remove,
                  StatusHandler on_status = {}, ConfigReloadHandler on_reload = {},
                  std::string auth_token = {}, std::vector<std::string> allow_cidrs = {});
    ~GrpcApiServer();

    bool start(const std::string& address, uint16_t port);
    // Stop accepting before interrupting clients. Running callbacks finish
    // before stop() returns, but a pending response may be lost.
    void stop();
    uint16_t bound_port() const { return bound_port_; }

private:
    void accept_loop();
    void serve_connection(int fd, int stop_fd);

    Stats& stats_;
    UserAddHandler on_add_;
    UserRemoveHandler on_remove_;
    StatusHandler on_status_;
    ConfigReloadHandler on_reload_;
    std::string auth_token_;
    std::vector<std::string> allow_cidrs_;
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

// Lightweight cleartext HTTP/2 gRPC unary client helpers for local CLI commands.
bool grpc_unary_status_get(const std::string& host, uint16_t port,
                           const std::string& section, std::string& out_json,
                           std::string& error, int timeout_ms = 5000,
                           const std::string& auth_token = "");

bool grpc_unary_config_reload(const std::string& host, uint16_t port,
                              const std::string& config_json,
                              const std::string& config_path,
                              ReloadOutcome& out, std::string& transport_error,
                              int timeout_ms = 10000,
                              const std::string& auth_token = "");

}  // namespace kerlico
