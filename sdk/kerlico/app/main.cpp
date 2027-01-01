#include "kerlico/server/keygen.hpp"
#include "kerlico/server/server.hpp"

#include <nlohmann/json.hpp>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#if defined(__linux__)
#include <sys/prctl.h>
#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif
#endif

#if defined(__linux__) && defined(__GLIBC__)
#include <malloc.h>
#endif

namespace {

using json = nlohmann::json;

constexpr const char* kKerlicoVersion = KERLICO_SERVER_VERSION;

std::string module_list() {
    std::string out;
    for (const auto& n : kerlico::builtin_modules().names()) {
        if (!out.empty()) out += ",";
        out += n;
    }
    return out;
}

volatile std::sig_atomic_t g_stop_requested = 0;
volatile std::sig_atomic_t g_reload_requested = 0;

void on_signal(int) {
    g_stop_requested = 1;
}

#ifdef SIGHUP
void on_reload_signal(int) {
    g_reload_requested = 1;
}
#endif

std::optional<std::string> read_file_text(const std::string& path) {
    if (path.empty() || path.find('\0') != std::string::npos) return std::nullopt;
    constexpr off_t kMaxConfigBytes = 32 * 1024 * 1024;
    int open_flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    const int fd = ::open(path.c_str(), open_flags);
    if (fd < 0) return std::nullopt;
    struct FdGuard {
        int fd;
        ~FdGuard() { ::close(fd); }
    } guard{fd};
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > kMaxConfigBytes) {
        return std::nullopt;
    }
    std::string out;
    if (st.st_size > 0) out.reserve(static_cast<size_t>(st.st_size));
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (out.size() + static_cast<size_t>(n) > static_cast<size_t>(kMaxConfigBytes)) {
                return std::nullopt;
            }
            out.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        return std::nullopt;
    }
    return out;
}

bool parse_host_port(const std::string& text, std::string& host, uint16_t& port) {
    if (text.empty()) return false;
    size_t colon = std::string::npos;
    if (text.front() == '[') {
        const size_t close = text.find(']');
        if (close == std::string::npos || close + 2 > text.size() || text[close + 1] != ':') {
            return false;
        }
        host = text.substr(1, close - 1);
        colon = close + 1;
    } else {
        colon = text.rfind(':');
        if (colon == std::string::npos || colon == 0) return false;
        host = text.substr(0, colon);
    }
    const std::string pstr = text.substr(colon + 1);
    if (pstr.empty() || pstr.size() > 5) return false;
    uint32_t p = 0;
    for (char c : pstr) {
        if (c < '0' || c > '9') return false;
        p = p * 10u + static_cast<uint32_t>(c - '0');
    }
    if (p == 0 || p > 65535u) return false;
    port = static_cast<uint16_t>(p);
    return !host.empty();
}

bool resolve_api_endpoint_and_token(const std::string& api_arg, const std::string& config_path,
                                    const std::string& token_file_arg,
                                    std::string& host, uint16_t& port, std::string& token_out,
                                    std::string& error) {
    token_out.clear();
    std::string cfg_token_file;
    std::string cfg_token;
    if (!config_path.empty()) {
        auto text = read_file_text(config_path);
        if (!text.has_value()) {
            error = "failed to read config file";
            return false;
        }
        std::string cfg_err;
        auto cfg = kerlico::ServerConfig::parse(*text, cfg_err);
        if (!cfg.has_value()) {
            error = cfg_err.empty() ? "invalid config file" : cfg_err;
            return false;
        }
        if (cfg->api.has_value()) {
            cfg_token_file = cfg->api->token_file;
            cfg_token = cfg->api->token;
            if (api_arg.empty()) {
                if (cfg->api->port == 0) {
                    error = "config does not define an api listener";
                    return false;
                }
                host = cfg->api->listen;
                if (host == "0.0.0.0") host = "127.0.0.1";
                else if (host == "::") host = "::1";
                port = cfg->api->port;
            }
        } else if (api_arg.empty()) {
            error = "config does not define an api listener";
            return false;
        }
    }
    if (!api_arg.empty()) {
        if (!parse_host_port(api_arg, host, port)) {
            error = "invalid --api endpoint (expected host:port)";
            return false;
        }
    } else if (config_path.empty()) {
        error = "either --api host:port or -c <config.json> is required";
        return false;
    }

    if (!token_file_arg.empty()) {
        return kerlico::load_api_token_file(token_file_arg, token_out, error);
    }
    if (const char* env_tok = std::getenv("KERLICO_API_TOKEN"); env_tok && env_tok[0] != '\0') {
        token_out = env_tok;
        return true;
    }
    if (!cfg_token_file.empty()) {
        return kerlico::load_api_token_file(cfg_token_file, token_out, error);
    }
    if (!cfg_token.empty()) {
        token_out = cfg_token;
    }
    return true;
}

void print_usage(const char* argv0) {
    const char* p = argv0 != nullptr ? argv0 : "kerlico-server";
    std::fprintf(
        stderr,
        "Usage:\n"
        "  %s [-c|--config <config.json>] [-t|--check] [--json] [-v|--version]\n"
        "  %s check -c <config.json> [--json]\n"
        "  %s keygen <nitrogen|p2p|wireguard|reality|ss2022|ss2022-128|ss2022-256|api-token> [--json]\n"
        "  %s status [--api <host:port> | -c <config.json>] [--token-file <path>] [--section <name>] [--json]\n"
        "  %s reload [--api <host:port> | -c <config.json>] [--token-file <path>] [--file <new.json>] [--json]\n",
        p, p, p, p, p);
}

int run_keygen_cmd(int argc, char** argv, const char* prog) {
    std::string kind;
    bool json_out = true;
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i] ? argv[i] : "";
        if (arg == "--json") {
            json_out = true;
        } else if (arg == "-h" || arg == "--help") {
            print_usage(prog);
            return 0;
        } else if (!arg.empty() && arg[0] != '-' && kind.empty()) {
            kind = std::move(arg);
        } else {
            print_usage(prog);
            return 2;
        }
    }
    if (kind.empty()) {
        print_usage(prog);
        return 2;
    }
    std::string out;
    std::string err;
    if (!kerlico::generate_key_material_json(kind, out, err)) {
        if (json_out) {
            std::printf("%s\n", json({{"ok", false}, {"error", err}}).dump().c_str());
        } else {
            std::fprintf(stderr, "keygen failed: %s\n", err.c_str());
        }
        return 1;
    }
    std::printf("%s\n", out.c_str());
    return 0;
}

int run_status_cmd(int argc, char** argv, const char* prog) {
    std::string api_arg;
    std::string config_path;
    std::string token_file;
    std::string section;
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i] ? argv[i] : "";
        if (arg == "--json") {
            continue;
        } else if (arg == "-h" || arg == "--help") {
            print_usage(prog);
            return 0;
        } else if (arg == "--api" && i + 1 < argc && argv[i + 1]) {
            api_arg = argv[++i];
        } else if ((arg == "-c" || arg == "--config") && i + 1 < argc && argv[i + 1]) {
            config_path = argv[++i];
        } else if (arg == "--token-file" && i + 1 < argc && argv[i + 1]) {
            token_file = argv[++i];
        } else if (arg == "--section" && i + 1 < argc && argv[i + 1]) {
            section = argv[++i];
        } else {
            print_usage(prog);
            return 2;
        }
    }
    std::string host;
    uint16_t port = 0;
    std::string auth_token;
    std::string err;
    if (!resolve_api_endpoint_and_token(api_arg, config_path, token_file, host, port,
                                        auth_token, err)) {
        std::printf("%s\n", json({{"ok", false}, {"error", err}}).dump().c_str());
        return 1;
    }
    std::string status_body;
    if (!kerlico::grpc_unary_status_get(host, port, section, status_body, err, 5000, auth_token)) {
        std::printf("%s\n", json({{"ok", false}, {"error", err}}).dump().c_str());
        return 1;
    }
    json parsed = json::parse(status_body, nullptr, false);
    if (parsed.is_object()) {
        parsed["ok"] = true;
        parsed["version"] = kKerlicoVersion;
        std::printf("%s\n", parsed.dump().c_str());
    } else {
        std::printf("%s\n", status_body.c_str());
    }
    return 0;
}

int run_reload_cmd(int argc, char** argv, const char* prog) {
    std::string api_arg;
    std::string config_path;
    std::string token_file;
    std::string file_path;
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i] ? argv[i] : "";
        if (arg == "--json") {
            continue;
        } else if (arg == "-h" || arg == "--help") {
            print_usage(prog);
            return 0;
        } else if (arg == "--api" && i + 1 < argc && argv[i + 1]) {
            api_arg = argv[++i];
        } else if ((arg == "-c" || arg == "--config") && i + 1 < argc && argv[i + 1]) {
            config_path = argv[++i];
        } else if (arg == "--token-file" && i + 1 < argc && argv[i + 1]) {
            token_file = argv[++i];
        } else if ((arg == "--file" || arg == "-f") && i + 1 < argc && argv[i + 1]) {
            file_path = argv[++i];
        } else {
            print_usage(prog);
            return 2;
        }
    }

    std::string host;
    uint16_t port = 0;
    std::string auth_token;
    std::string err;
    if (!resolve_api_endpoint_and_token(api_arg, config_path, token_file, host, port,
                                        auth_token, err)) {
        std::printf("%s\n", json({{"ok", false}, {"requiresRestart", false}, {"error", err}})
                                .dump()
                                .c_str());
        return 1;
    }

    const std::string target_file = !file_path.empty() ? file_path : config_path;
    std::string inline_json;
    if (!target_file.empty()) {
        auto text = read_file_text(target_file);
        if (!text.has_value()) {
            std::printf("%s\n",
                        json({{"ok", false},
                              {"requiresRestart", false},
                              {"error", "failed to read config file"}})
                            .dump()
                            .c_str());
            return 1;
        }
        // Pre-validate locally before contacting the running daemon.
        std::string chk_err;
        if (!kerlico::Server::check_config(*text, kerlico::builtin_modules(), chk_err)) {
            std::printf("%s\n",
                        json({{"ok", false}, {"requiresRestart", false}, {"error", chk_err}})
                            .dump()
                            .c_str());
            return 1;
        }
        inline_json = std::move(*text);
    }

    kerlico::ReloadOutcome outcome;
    std::string transport_err;
    if (!kerlico::grpc_unary_config_reload(host, port, inline_json, "", outcome, transport_err,
                                           10000, auth_token)) {
        std::printf("%s\n",
                    json({{"ok", false}, {"requiresRestart", false}, {"error", transport_err}})
                        .dump()
                        .c_str());
        return 1;
    }

    json res = {
        {"ok", outcome.ok},
        {"requiresRestart", outcome.requires_restart},
    };
    if (!outcome.error.empty()) res["error"] = outcome.error;
    if (!outcome.summary_json.empty()) {
        json sum = json::parse(outcome.summary_json, nullptr, false);
        if (!sum.is_discarded()) res["summary"] = std::move(sum);
    }
    std::printf("%s\n", res.dump().c_str());
    return outcome.ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
#if defined(__linux__)
    // Prevent khugepaged from collapsing sparse 2 MiB heap spans into resident
    // AnonHugePages on distros where transparent_hugepage defaults to [always].
    (void)::prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
#endif
#if defined(__linux__) && defined(__GLIBC__)
    // Keep 64..256 KiB data-plane slabs inside 4 low-contention arenas to avoid
    // per-burst mmap/munmap page-fault + IPI TLB shootdown storms, while still
    // unmapping >= 512 KiB transient spikes directly back to the kernel.
    ::mallopt(M_ARENA_MAX, 4);
    ::mallopt(M_TRIM_THRESHOLD, 256 * 1024);
    ::mallopt(M_MMAP_THRESHOLD, 512 * 1024);
#endif
#ifdef SIGPIPE
    std::signal(SIGPIPE, SIG_IGN);
#endif
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
#ifdef SIGHUP
    std::signal(SIGHUP, on_reload_signal);
#endif

    const char* prog = (argc > 0 && argv != nullptr && argv[0] != nullptr)
                           ? argv[0]
                           : "kerlico-server";

    int arg_start = 1;
    bool check_only = false;
    bool json_output = false;

    if (argc >= 2 && argv[1] != nullptr) {
        const std::string sub = argv[1];
        if (sub == "keygen") return run_keygen_cmd(argc, argv, prog);
        if (sub == "status") return run_status_cmd(argc, argv, prog);
        if (sub == "reload") return run_reload_cmd(argc, argv, prog);
        if (sub == "check") {
            check_only = true;
            arg_start = 2;
        }
    }

    std::string config_path;
    for (int i = arg_start; i < argc; ++i) {
        if (argv[i] == nullptr) {
            print_usage(prog);
            return 2;
        }
        std::string arg = argv[i];
        if (arg == "-v" || arg == "--version") {
            std::printf("kerlico-server %s (modules: %s)\n", kKerlicoVersion, module_list().c_str());
            return 0;
        }
        if (arg == "-h" || arg == "--help") {
            print_usage(prog);
            return 0;
        }
        if (arg == "-t" || arg == "--test" || arg == "--check") {
            check_only = true;
            continue;
        }
        if (arg == "--json") {
            json_output = true;
            continue;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc || argv[i + 1] == nullptr) {
                print_usage(prog);
                return 2;
            }
            config_path = argv[++i];
            continue;
        }
        if (!arg.empty() && arg[0] != '-' && config_path.empty()) {
            config_path = std::move(arg);
            continue;
        }
        print_usage(prog);
        return 2;
    }

    if (config_path.empty()) {
        print_usage(prog);
        return 2;
    }

    auto text = read_file_text(config_path);
    if (!text.has_value()) {
        if (check_only && json_output) {
            std::printf("%s\n", json({{"ok", false}, {"error", "failed to read config file"}})
                                    .dump()
                                    .c_str());
        } else {
            std::fprintf(stderr, "failed to read config file: %s\n", config_path.c_str());
        }
        return 1;
    }

    std::string error;
    std::optional<kerlico::ServerConfig> checked;
    try {
        checked = kerlico::Server::check_config(*text, kerlico::builtin_modules(), error);
    } catch (const kerlico::json::exception&) {
        error = "invalid configuration value";
    } catch (const std::exception& e) {
        error = e.what();
    } catch (...) {
        error = "unexpected configuration error";
    }
    if (check_only) {
        if (!checked) {
            if (json_output) {
                std::printf("%s\n", json({{"ok", false}, {"error", error}}).dump().c_str());
            } else {
                std::fprintf(stderr, "config invalid: %s\n", error.c_str());
            }
            return 1;
        }
        if (json_output) {
            std::printf("%s\n", json({{"ok", true}}).dump().c_str());
        } else {
            std::printf("config ok\n");
        }
        return 0;
    }
    if (!checked) {
        std::fprintf(stderr, "server start failed: %s\n", error.c_str());
        return 1;
    }
    if (checked->process_name.has_value()) {
        kerlico::apply_process_name(*checked->process_name, argc, argv);
    }

    kerlico::Server server;
    server.set_config_path(config_path);
    bool started = false;
    try {
        started = server.run(*text, error);
    } catch (const kerlico::json::exception&) {
        // nlohmann::json exception diagnostics can include raw landing setting tokens.
        error = "invalid configuration value";
        started = false;
    } catch (const std::exception& e) {
        error = e.what();
        started = false;
    } catch (...) {
        error = "unexpected startup error";
        started = false;
    }
    if (!started) {
        std::fprintf(stderr, "server start failed: %s\n", error.c_str());
        return 1;
    }

    uint32_t ticks = 0;
    while (g_stop_requested == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (g_reload_requested != 0) {
            g_reload_requested = 0;
            try {
                auto outcome = server.reload_from_file();
                if (!outcome.ok) {
                    std::fprintf(stderr, "reload failed%s: %s\n",
                                 outcome.requires_restart ? " (requires restart)" : "",
                                 outcome.error.c_str());
                }
            } catch (...) {
                std::fprintf(stderr, "reload failed: unexpected error\n");
            }
        }
        if (++ticks >= 300) {  // Every ~30 seconds
            ticks = 0;
            try {
                server.maintenance_tick();
            } catch (...) {
            }
#if defined(__linux__) && defined(__GLIBC__)
            (void)::malloc_trim(0);
#endif
        }
    }
    return 0;
}
