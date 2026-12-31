#include "kerlico/server/port_forward.hpp"
#include "kerlico/server/forward/common.hpp"

#include <cerrno>
#include <unistd.h>

namespace kerlico {

using forward_detail::steady_now_ns;

namespace {

constexpr int kRelayIdleTimeoutSec = 300;
constexpr int64_t kAcceptBackoffNs = 100LL * 1'000'000LL;

}  // namespace

void PortForwardManager::begin_workers_shutdown() {
    std::lock_guard<std::mutex> lock(workers_mu_);
    workers_shutdown_ = true;
}

void PortForwardManager::reap_finished_workers() {
    std::vector<std::shared_ptr<WorkerEntry>> finished;
    {
        std::lock_guard<std::mutex> lock(workers_mu_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                finished.push_back(std::move(*it));
                it = workers_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& e : finished) {
        if (e->thread.joinable()) e->thread.join();
    }
}

bool PortForwardManager::spawn_worker(std::function<void()> fn) {
    reap_finished_workers();
    std::lock_guard<std::mutex> lock(workers_mu_);
    if (workers_shutdown_) return false;
    try {
        // Allocate the worker slot before launch. Once a task owns a descriptor
        // or a DNS job the caller must never run its launch-failure cleanup.
        auto entry = std::make_shared<WorkerEntry>();
        workers_.push_back(entry);
        try {
            entry->thread = CompactThread([entry, task = std::move(fn)]() mutable {
                try {
                    task();
                } catch (...) {
                    // A failed flow must not prevent the reactor from reaping this worker.
                }
                entry->done.store(true, std::memory_order_release);
            });
        } catch (...) {
            workers_.pop_back();
            return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

void PortForwardManager::join_all_workers() {
    std::vector<std::shared_ptr<WorkerEntry>> remaining;
    {
        std::lock_guard<std::mutex> lock(workers_mu_);
        workers_shutdown_ = true;
        remaining.swap(workers_);
    }
    for (auto& e : remaining) {
        if (e->thread.joinable()) e->thread.join();
    }
}

void PortForwardManager::handle_tcp_accept(uint32_t binding_index) {
    if (tcp_accept_paused_ || binding_index >= bindings_.size()) return;
    const Binding& b = bindings_[binding_index];
    if (b.fd < 0 || b.rule_index >= rules_.size()) return;

    for (int iter = 0; iter < 64 && !stopping_.load(std::memory_order_acquire); ++iter) {
#ifdef __linux__
        const int client_fd = ::accept4(b.fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
#else
        const int client_fd = ::accept(b.fd, nullptr, nullptr);
#endif
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            if (errno == EMFILE || errno == ENFILE) {
                pause_tcp_accepts(steady_now_ns() + kAcceptBackoffNs);
            }
            break;
        }
#ifndef __linux__
        if (!forward_detail::set_nonblock_cloexec(client_fd)) {
            ::close(client_fd);
            continue;
        }
#endif
        tune_tcp_socket(client_fd);

        const size_t prev = in_flight_tcp_dials_.fetch_add(1, std::memory_order_acq_rel);
        if (prev >= kMaxConcurrentTcpHandshakes) {
            in_flight_tcp_dials_.fetch_sub(1, std::memory_order_acq_rel);
            ::close(client_fd);
            continue;
        }

        const uint32_t rule_idx = b.rule_index;
        const uint16_t dst_port = b.dst_port;
        const bool spawned = spawn_worker([this, client_fd, rule_idx, dst_port]() {
            forward_detail::ActiveJob guard{in_flight_tcp_dials_};
            forward_detail::PendingSocket client(client_fd);

            if (stopping_.load(std::memory_order_acquire) || rule_idx >= rules_.size()) {
                return;
            }
            RuleState& rule = *rules_[rule_idx];
            std::vector<std::string> v4;
            std::vector<std::string> v6;
            resolve_rule_target_blocking(rule, v4, v6);
            if ((v4.empty() && v6.empty()) || stopping_.load(std::memory_order_acquire)) {
                return;
            }

            auto remote = router_.dial_overlay_candidates(
                v4, v6, dst_port, Transport::Tcp, 5000);
            if (!remote || stopping_.load(std::memory_order_acquire)) {
                if (remote) remote->abort();
                return;
            }

            if (remote->try_adopt_native_tcp_fd(
                    client_fd, rule.adopted_tcp_counters, kRelayIdleTimeoutSec)) {
                client.release();
                return;
            }
            remote->abort();
        });
        if (!spawned) {
            in_flight_tcp_dials_.fetch_sub(1, std::memory_order_acq_rel);
            ::close(client_fd);
        }
    }
}

}  // namespace kerlico
