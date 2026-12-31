#include "kerlico/outbound/outbound.hpp"
#include "kerlico/outbound/string_hash.hpp"

#include <array>
#include <cstring>
#include <shared_mutex>
#include <string_view>

namespace kerlico {
namespace {

using Counter = std::shared_ptr<std::atomic<uint64_t>>;

struct Binding {
    uint64_t table_id{};
    std::string user;
    std::string node;
    std::string exit;
    TrafficCounters counters;
};

struct BindingCache {
    std::array<Binding, 8> entries;
    size_t last{};
    size_t next{};
};

// Formats "<prefix><mid><suffix>" into a stack buffer when <= 384 bytes,
// avoiding any heap allocation on steady-state counter lookups.
struct StackCounterKey {
    char buf[384];
    std::string heap_fallback;
    std::string_view view;

    StackCounterKey(std::string_view prefix, std::string_view mid, std::string_view suffix) {
        size_t total = prefix.size() + mid.size() + suffix.size();
        if (total <= sizeof(buf)) {
            std::memcpy(buf, prefix.data(), prefix.size());
            std::memcpy(buf + prefix.size(), mid.data(), mid.size());
            std::memcpy(buf + prefix.size() + mid.size(), suffix.data(), suffix.size());
            view = std::string_view(buf, total);
        } else {
            heap_fallback.reserve(total);
            heap_fallback.append(prefix);
            heap_fallback.append(mid);
            heap_fallback.append(suffix);
            view = heap_fallback;
        }
    }
};

}  // namespace

struct Stats::Table {
    // A new Stats may reuse the address of a destroyed instance on this thread.
    // Its cache entries must never refer to the previous owner's counters.
    inline static std::atomic<uint64_t> next_id{1};
    const uint64_t id = next_id.fetch_add(1, std::memory_order_relaxed);
    std::shared_mutex mutex;
    std::unordered_map<std::string, Counter, outbound_detail::StringHash, std::equal_to<>> by_name;

    Counter find(std::string_view name) const {
        auto it = by_name.find(name);
        return it == by_name.end() ? nullptr : it->second;
    }

    // Bind each group under one shared lock on a hit. A miss upgrades by
    // reacquiring the lock, so repeat the lookup before inserting anything.
    template<size_t N>
    std::array<Counter, N> bind(const std::array<std::string_view, N>& names) {
        std::array<Counter, N> result;
        {
            std::shared_lock lock(mutex);
            size_t i = 0;
            for (; i < N; ++i) {
                result[i] = find(names[i]);
                if (!result[i]) break;
            }
            if (i == N) return result;
        }

        std::unique_lock lock(mutex);
        for (size_t i = 0; i < N; ++i) {
            result[i] = find(names[i]);
            if (!result[i]) {
                result[i] = std::make_shared<std::atomic<uint64_t>>(0);
                by_name.emplace(names[i], result[i]);
            }
        }
        return result;
    }
};

Stats::Stats() : table_(std::make_unique<Table>()) {}
Stats::~Stats() = default;

Counter Stats::counter_handle(const std::string& name) {
    return table_->bind<1>({name})[0];
}

void Stats::add(const std::string& name, uint64_t bytes) {
    counter_handle(name)->fetch_add(bytes, std::memory_order_relaxed);
}

uint64_t Stats::get(const std::string& name) const {
    std::shared_lock lock(table_->mutex);
    auto counter = table_->find(name);
    return counter ? counter->load(std::memory_order_relaxed) : 0;
}

std::map<std::string, uint64_t> Stats::snapshot(const std::string& pattern) const {
    std::map<std::string, uint64_t> result;
    std::shared_lock lock(table_->mutex);
    for (const auto& [name, value] : table_->by_name) {
        if (pattern.empty() || name.find(pattern) != std::string::npos) {
            result.emplace(name, value->load(std::memory_order_relaxed));
        }
    }
    return result;
}

TrafficCounters Stats::bind(const std::string& user, const std::string& node,
                            const std::string& exit_name) {
    thread_local BindingCache cache;
    for (size_t step = 0; step < cache.entries.size(); ++step) {
        size_t index = (cache.last + step) % cache.entries.size();
        const auto& entry = cache.entries[index];
        if (entry.table_id == table_->id && entry.user == user &&
            entry.node == node && entry.exit == exit_name) {
            cache.last = index;
            return entry.counters;
        }
    }

    const StackCounterKey user_up("user>>>", user, ">>>traffic>>>uplink");
    const StackCounterKey node_up("inbound>>>", node, ">>>traffic>>>uplink");
    const StackCounterKey exit_up("outbound>>>", exit_name, ">>>traffic>>>uplink");
    const StackCounterKey user_down("user>>>", user, ">>>traffic>>>downlink");
    const StackCounterKey node_down("inbound>>>", node, ">>>traffic>>>downlink");
    const StackCounterKey exit_down("outbound>>>", exit_name, ">>>traffic>>>downlink");
    auto handles = table_->bind<6>({user_up.view, node_up.view, exit_up.view,
                                    user_down.view, node_down.view, exit_down.view});
    TrafficCounters counters;
    for (size_t i = 0; i < 3; ++i) {
        counters.uplink[i] = std::move(handles[i]);
        counters.downlink[i] = std::move(handles[i + 3]);
    }
    const size_t index = cache.next++ % cache.entries.size();
    cache.entries[index] = Binding{table_->id, user, node, exit_name, counters};
    cache.last = index;
    return counters;
}

void Stats::bind_endpoint(const std::string& name, TrafficCounters& counters) {
    const StackCounterKey up("outbound>>>landing>>>endpoint>>>", name, ">>>traffic>>>uplink");
    const StackCounterKey down("outbound>>>landing>>>endpoint>>>", name, ">>>traffic>>>downlink");
    auto handles = table_->bind<2>({up.view, down.view});
    counters.endpoint_uplink = std::move(handles[0]);
    counters.endpoint_downlink = std::move(handles[1]);
}

}  // namespace kerlico
