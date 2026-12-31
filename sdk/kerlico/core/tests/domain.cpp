#include "kerlico/core/domain.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <atomic>
#include <bit>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <latch>
#include <limits>
#include <new>
#include <optional>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

void test_fast_containers() {
    // A non-power-of-two trim request must leave the ring mask valid after wraparound.
    {
        ContiguousByteRing ring;
        std::vector<uint8_t> initial(20000, 0x5A);
        ring.append(initial.data(), initial.size());
        assert(ring.capacity() == 32768);
        ring.consume(initial.size());
        assert(ring.empty());

        ring.trim_if_empty(1000);  // Non-power-of-2 input -> rounds up to 1024
        assert(ring.capacity() == 1024);
        assert(std::has_single_bit(ring.capacity()));

        std::vector<uint8_t> part1(700);
        for (size_t i = 0; i < part1.size(); ++i) part1[i] = static_cast<uint8_t>(i & 0xFF);
        ring.append(part1.data(), part1.size());
        std::vector<uint8_t> drained1(500);
        assert(ring.pop(drained1.data(), drained1.size()) == 500);
        assert(std::memcmp(drained1.data(), part1.data(), 500) == 0);

        // The append crosses the end of the 1,024-byte ring while 200 bytes remain.
        std::vector<uint8_t> part2(600);
        for (size_t i = 0; i < part2.size(); ++i) part2[i] = static_cast<uint8_t>((i + 77) & 0xFF);
        ring.append(part2.data(), part2.size());
        assert(ring.size() == 800 && ring.capacity() == 1024);

        struct iovec iov[2]{};
        assert(ring.readable_iov(iov) == 2);
        assert(iov[0].iov_len + iov[1].iov_len == 800);

        std::vector<uint8_t> out(800);
        assert(ring.pop(out.data(), out.size()) == 800);
        assert(std::memcmp(out.data(), part1.data() + 500, 200) == 0);
        assert(std::memcmp(out.data() + 200, part2.data(), 600) == 0);
        assert(ring.empty());

        ring.trim_if_empty(1);
        assert(ring.capacity() == 64 && std::has_single_bit(ring.capacity()));
        ring.trim_if_empty(0);
        assert(ring.capacity() == 0);
    }

    // Overflow checks and self-references must survive both forms of SmallVec growth.
    {
        AlignedRawBuf buf(128);
        bool threw = false;
        try {
            buf.ensure_capacity(std::numeric_limits<size_t>::max() - 10);
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        assert(threw);

        SmallVec<uint64_t, 2> nums;
        threw = false;
        try {
            nums.reserve((std::numeric_limits<size_t>::max() / sizeof(uint64_t)) + 1);
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        assert(threw);

        SmallVec<std::string, 2> words;
        words.push_back(std::string(64, 'x'));
        words.push_back(std::string(64, 'y'));
        // Inline -> heap reallocation while referencing words[0].
        words.push_back(words[0]);
        assert(words.size() == 3 && words[2] == std::string(64, 'x'));
        while (words.size() < words.capacity()) {
            words.push_back(std::string(64, 'z'));
        }
        // Heap -> larger heap reallocation while referencing words[0].
        words.push_back(words[0]);
        assert(words.back() == std::string(64, 'x'));
    }

    // Erasing enough keys forces tombstone compaction inside noexcept erase().
    {
        FlatHashMap<int, std::string> map;
        for (int i = 0; i < 64; ++i) {
            map.insert_or_assign(i, "val-" + std::to_string(i));
        }
        for (int i = 0; i < 50; ++i) {
            assert(map.erase(i));
        }
        assert(map.size() == 14);
        for (int i = 50; i < 64; ++i) {
            const auto* v = map.find(i);
            assert(v != nullptr && *v == "val-" + std::to_string(i));
        }
    }
}

void test_compact_thread_and_pool() {
    // The requested stack size must work on both 4 KiB and 16 KiB pages.
    {
        CompactThread unrelated;
        std::atomic<bool> direct_ok{false};
        CompactThread t(
            [&]() {
                direct_ok.store(t.is_current_thread() && !unrelated.is_current_thread(),
                                std::memory_order_release);
            },
            70000);  // Intentionally not a multiple of 4096 or 16384.
        assert(!t.is_current_thread());
        t.join();
        assert(direct_ok.load(std::memory_order_acquire));
    }

    // The child can query its identity while the parent is publishing the moved handle.
    for (int i = 0; i < 128; ++i) {
        CompactThread member_thread;
        std::atomic<bool> assigned{false};
        std::atomic<bool> saw_self{false};
        member_thread = CompactThread(
            [&]() {
                (void)member_thread.is_current_thread();
                while (!assigned.load(std::memory_order_acquire)) {
                    (void)member_thread.is_current_thread();
                    ::sched_yield();
                }
                saw_self.store(member_thread.is_current_thread(), std::memory_order_release);
            },
            99999);
        assigned.store(true, std::memory_order_release);
        assert(!member_thread.is_current_thread());
        member_thread.join();
        assert(saw_self.load(std::memory_order_acquire));
    }

    // The child can detach itself and continue using its launch state.
    {
        std::latch detached_done(1);
        CompactThread self_detacher;
        std::atomic<bool> assigned{false};
        self_detacher = CompactThread([&]() {
            while (!assigned.load(std::memory_order_acquire)) {
                ::sched_yield();
            }
            assert(self_detacher.is_current_thread());
            self_detacher.detach();
            assert(!self_detacher.is_current_thread());
            detached_done.count_down();
        });
        assigned.store(true, std::memory_order_release);
        detached_done.wait();
    }

    // Race submissions against shutdown while workers may still be starting.
    for (int round = 0; round < 48; ++round) {
        CompactWorkerPool pool(8);
        std::atomic<int> executed{0};
        std::latch start_gun(4);
        std::thread producers[3];
        for (auto& prod : producers) {
            prod = std::thread([&]() {
                start_gun.count_down();
                start_gun.wait();
                for (int j = 0; j < 64; ++j) {
                    pool.submit([&]() {
                        executed.fetch_add(1, std::memory_order_relaxed);
                    });
                }
            });
        }
        std::thread stopper([&]() {
            start_gun.count_down();
            start_gun.wait();
            pool.shutdown();
        });
        for (auto& prod : producers) prod.join();
        stopper.join();
        pool.shutdown();
        assert(pool.inflight_tasks() == 0);
    }
}

}  // namespace

int main() {
    assert(parse_outbound("default") == OutboundChoice::Default);
    assert(parse_outbound("native-v4") == OutboundChoice::NativeV4);
    assert(parse_outbound("native-v6") == OutboundChoice::NativeV6);
    assert(parse_outbound("warp-v4") == OutboundChoice::WarpV4);
    assert(parse_outbound("warp-v6") == OutboundChoice::WarpV6);
    assert(parse_outbound("landing") == OutboundChoice::Landing);
    assert(!parse_outbound("bogus").has_value());

    assert(std::string(exit_tag(Exit::Landing)) == "landing");
    assert(std::string(exit_tag(Exit::NativeV4)) == "native-v4");

    Destination d{"example.test", 443, Transport::Tcp};
    assert(d.host == "example.test" && d.port == 443 && d.transport == Transport::Tcp);

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    tune_tcp_socket(fd);
    int nodelay = 0;
    socklen_t len = sizeof(nodelay);
    assert(::getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, &len) == 0 && nodelay != 0);
#ifdef TCP_NOTSENT_LOWAT
    int lowat = 0;
    len = sizeof(lowat);
    assert(::getsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, &len) == 0 &&
           lowat == 131072);
#endif
    ::close(fd);

    test_fast_containers();
    test_compact_thread_and_pool();

    std::printf("core tests ok\n");
    return 0;
}
