#include "kerlico/core/domain.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/parallel_crypto.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <atomic>
#include <bit>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <latch>
#include <limits>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

struct ThrowOnCopy {
    static inline int live = 0;
    static inline int copies_left = 1000;
    int id{0};

    explicit ThrowOnCopy(int v) : id(v) { ++live; }
    ThrowOnCopy(const ThrowOnCopy& o) : id(o.id) {
        if (copies_left-- <= 0) throw std::runtime_error("copy failed");
        ++live;
    }
    // Non-noexcept move forces move_if_noexcept to use the throwing copy path.
    ThrowOnCopy(ThrowOnCopy&& o) noexcept(false) : id(o.id) {
        if (copies_left-- <= 0) throw std::runtime_error("move failed");
        ++live;
    }
    ~ThrowOnCopy() { --live; }
};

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

    // Throwing during SmallVec relocation must destroy the newly constructed
    // element before releasing next_buf and preserve existing elements.
    {
        ThrowOnCopy::live = 0;
        {
            SmallVec<ThrowOnCopy, 2> vec;
            vec.emplace_back(10);
            vec.emplace_back(20);
            assert(ThrowOnCopy::live == 2);

            // Allow the new element at next_buf + 2 if copied, then fail while
            // relocating element 1 so both next_buf[0] and next_buf[2] must unwind.
            ThrowOnCopy::copies_left = 1;
            bool threw = false;
            try {
                vec.emplace_back(30);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            assert(threw);
            assert(vec.size() == 2 && vec[0].id == 10 && vec[1].id == 20);
            assert(ThrowOnCopy::live == 2);

            ThrowOnCopy::copies_left = 0;
            threw = false;
            try {
                vec.reserve(8);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            assert(threw);
            assert(vec.size() == 2 && ThrowOnCopy::live == 2);
        }
        assert(ThrowOnCopy::live == 0);

        // Throwing inside FlatHashMap::try_emplace on a tombstone must keep
        // tombs_ consistent, and throwing mid-rehash must not double-destroy.
        {
            FlatHashMap<int, ThrowOnCopy> map(4);
            ThrowOnCopy::copies_left = 1000;
            for (int i = 0; i < 6; ++i) {
                map.try_emplace(i, i * 10);
            }
            for (int i = 0; i < 3; ++i) {
                assert(map.erase(i));
            }
            assert(map.size() == 3 && ThrowOnCopy::live == 3);

            struct FailCtor {
                operator int() const { throw std::runtime_error("ctor failed"); }
            };
            for (int attempt = 0; attempt < 32; ++attempt) {
                bool threw = false;
                try {
                    map.try_emplace(attempt % 3, FailCtor{});
                } catch (const std::runtime_error&) {
                    threw = true;
                }
                assert(threw);
            }
            assert(map.size() == 3 && ThrowOnCopy::live == 3);
            assert(map.find(0) == nullptr && map.find(3) != nullptr && map.find(3)->id == 30);

            // Fail partway through rehash growth from 16 -> 32 slots.
            for (int i = 6; i < 13; ++i) {
                map.try_emplace(i, i * 10);
            }
            const int before_live = ThrowOnCopy::live;
            const size_t before_size = map.size();
            ThrowOnCopy::copies_left = 2;
            bool threw = false;
            try {
                for (int i = 13; i < 24; ++i) {
                    map.try_emplace(i, i * 10);
                }
            } catch (const std::runtime_error&) {
                threw = true;
            }
            assert(threw);
            assert(map.size() == before_size && ThrowOnCopy::live == before_live);
            for (int i = 3; i < 13; ++i) {
                assert(map.find(i) != nullptr && map.find(i)->id == i * 10);
            }
        }
        assert(ThrowOnCopy::live == 0);
    }
}

void test_parallel_crypto_pool() {
    auto& pool = ParallelCryptoPool::instance();
    for (size_t n : {size_t(0), size_t(1), size_t(2), size_t(3), size_t(4),
                     size_t(12), size_t(13), size_t(17), size_t(64)}) {
        std::vector<std::atomic<int>> hits(n);
        for (auto& h : hits) h.store(0, std::memory_order_relaxed);
        pool.try_parallel_for(n, 1, [&](size_t b, size_t e) noexcept {
            for (size_t i = b; i < e; ++i) {
                hits[i].fetch_add(1, std::memory_order_relaxed);
            }
        });
        for (size_t i = 0; i < n; ++i) {
            assert(hits[i].load(std::memory_order_relaxed) == 1);
        }
    }

    // Exercise concurrent bursts and sleep-to-wake transitions across callers.
    std::latch start_gun(4);
    std::thread callers[4];
    for (auto& caller : callers) {
        caller = std::thread([&]() {
            start_gun.count_down();
            start_gun.wait();
            for (int round = 0; round < 32; ++round) {
                std::atomic<int> visits[24]{};
                pool.try_parallel_for(24, 4, [&](size_t b, size_t e) noexcept {
                    for (size_t i = b; i < e; ++i) {
                        visits[i].fetch_add(1, std::memory_order_relaxed);
                    }
                });
                for (const auto& v : visits) {
                    assert(v.load(std::memory_order_relaxed) == 1);
                }
                if (round == 16) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
            }
        });
    }
    for (auto& caller : callers) caller.join();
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
        // A task capture whose destructor inspects pool state must not deadlock on mu_.
        {
            CompactWorkerPool reentrant_pool(2);
            struct SelfQueryCapture {
                CompactWorkerPool* p{nullptr};
                std::shared_ptr<int> token;
                ~SelfQueryCapture() {
                    if (p != nullptr && token.use_count() == 1) {
                        (void)p->inflight_tasks();
                        p->submit([]() {});
                    }
                }
            };
            std::latch block(1);
            std::latch running(2);
            for (int k = 0; k < 2; ++k) {
                reentrant_pool.submit([&]() {
                    running.count_down();
                    block.wait();
                });
            }
            running.wait();
            auto cap = SelfQueryCapture{&reentrant_pool, std::make_shared<int>(1)};
            reentrant_pool.submit([cap]() { (void)cap.token; });
            block.count_down();
            reentrant_pool.shutdown();
            assert(reentrant_pool.inflight_tasks() == 0);
        }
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
    test_parallel_crypto_pool();
    test_compact_thread_and_pool();

    std::printf("core tests ok\n");
    return 0;
}
