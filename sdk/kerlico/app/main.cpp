#include "kerlico/server/server.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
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

void on_signal(int) {
    g_stop_requested = 1;
}

std::optional<std::string> read_file_text(const std::string& path) {
    constexpr off_t kMaxConfigBytes = 32 * 1024 * 1024;
    int open_flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    const int fd = ::open(path.c_str(), open_flags);
    if (fd < 0) return std::nullopt;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > kMaxConfigBytes) {
        ::close(fd);
        return std::nullopt;
    }
    std::string out;
    if (st.st_size > 0) out.reserve(static_cast<size_t>(st.st_size));
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (out.size() + static_cast<size_t>(n) > static_cast<size_t>(kMaxConfigBytes)) {
                ::close(fd);
                return std::nullopt;
            }
            out.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        ::close(fd);
        return std::nullopt;
    }
    ::close(fd);
    return out;
}

void print_usage(const char* argv0) {
    std::fprintf(stderr,
                 "Usage: %s [-c|--config <config.json>] [-t|--check] [-v|--version]\n",
                 argv0);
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

    std::string config_path;
    bool check_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-v" || arg == "--version") {
            std::printf("kerlico-server %s (modules: %s)\n", kKerlicoVersion, module_list().c_str());
            return 0;
        }
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg == "-t" || arg == "--test" || arg == "--check") {
            check_only = true;
            continue;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 2;
            }
            config_path = argv[++i];
            continue;
        }
        if (!arg.empty() && arg[0] != '-' && config_path.empty()) {
            config_path = std::move(arg);
            continue;
        }
        print_usage(argv[0]);
        return 2;
    }

    if (config_path.empty()) {
        print_usage(argv[0]);
        return 2;
    }

    auto text = read_file_text(config_path);
    if (!text.has_value()) {
        std::fprintf(stderr, "failed to read config file: %s\n", config_path.c_str());
        return 1;
    }

    std::string error;
    std::optional<kerlico::ServerConfig> checked;
    try {
        checked = kerlico::Server::check_config(*text, kerlico::builtin_modules(), error);
    } catch (const std::exception& e) {
        error = e.what();
    }
    if (check_only) {
        if (!checked) {
            std::fprintf(stderr, "config invalid: %s\n", error.c_str());
            return 1;
        }
        std::printf("config ok\n");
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
    bool started = false;
    try {
        started = server.run(*text, error);
    } catch (const std::exception& e) {
        error = e.what();
        started = false;
    }
    if (!started) {
        std::fprintf(stderr, "server start failed: %s\n", error.c_str());
        return 1;
    }

    uint32_t ticks = 0;
    while (g_stop_requested == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (++ticks >= 300) {  // Every ~30 seconds
            ticks = 0;
            server.maintenance_tick();
#if defined(__linux__) && defined(__GLIBC__)
            (void)::malloc_trim(0);
#endif
        }
    }
    return 0;
}
