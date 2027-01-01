#pragma once

/// Storage and worker utilities for protocol and SDK data paths.

#include "socket_tune.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <sys/uio.h>
#include <type_traits>
#include <utility>
#include <vector>

namespace kerlico {

// AlignedRawBuf owns uninitialized 64-byte-aligned storage. Growth preserves
// only the requested prefix (none by default). Shrinking to a smaller
// allocation discards all contents. Reallocation invalidates data() pointers.

class AlignedRawBuf {
public:
    AlignedRawBuf() noexcept = default;
    explicit AlignedRawBuf(size_t initial_cap) { ensure_capacity(initial_cap); }

    ~AlignedRawBuf() noexcept { release(); }

    AlignedRawBuf(const AlignedRawBuf&) = delete;
    AlignedRawBuf& operator=(const AlignedRawBuf&) = delete;

    AlignedRawBuf(AlignedRawBuf&& o) noexcept : ptr_(o.ptr_), cap_(o.cap_) {
        o.ptr_ = nullptr;
        o.cap_ = 0;
    }

    AlignedRawBuf& operator=(AlignedRawBuf&& o) noexcept {
        if (this != &o) {
            release();
            ptr_ = o.ptr_;
            cap_ = o.cap_;
            o.ptr_ = nullptr;
            o.cap_ = 0;
        }
        return *this;
    }

    uint8_t* data() noexcept { return ptr_; }
    const uint8_t* data() const noexcept { return ptr_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return cap_ == 0; }

    uint8_t& operator[](size_t i) noexcept { return ptr_[i]; }
    const uint8_t& operator[](size_t i) const noexcept { return ptr_[i]; }

    void ensure_capacity(size_t min_cap, size_t preserve_bytes = 0) {
        if (min_cap <= cap_) return;
        constexpr size_t kMaxAligned = std::numeric_limits<size_t>::max() & ~size_t(63u);
        if (min_cap > kMaxAligned) throw std::bad_alloc();
        const size_t doubled = (cap_ <= kMaxAligned / 2) ? (cap_ * 2) : kMaxAligned;
        const size_t grown = (cap_ > 0) ? std::max(min_cap, doubled) : min_cap;
        const size_t aligned_cap = (grown + 63u) & ~size_t(63u);
        auto* next = static_cast<uint8_t*>(
            ::operator new[](aligned_cap, std::align_val_t{64}));
        if (preserve_bytes > 0 && ptr_ != nullptr) {
            std::memcpy(next, ptr_, std::min(preserve_bytes, cap_));
        }
        release();
        ptr_ = next;
        cap_ = aligned_cap;
    }

    void shrink_to(size_t target_cap) {
        if (cap_ <= target_cap) return;
        if (target_cap == 0) {
            release();
            return;
        }
        constexpr size_t kMaxAligned = std::numeric_limits<size_t>::max() & ~size_t(63u);
        if (target_cap > kMaxAligned) return;
        const size_t aligned_cap = (target_cap + 63u) & ~size_t(63u);
        if (aligned_cap >= cap_) return;
        auto* next = static_cast<uint8_t*>(
            ::operator new[](aligned_cap, std::align_val_t{64}));
        release();
        ptr_ = next;
        cap_ = aligned_cap;
    }

    void release() noexcept {
        if (ptr_ != nullptr) {
            ::operator delete[](ptr_, std::align_val_t{64});
            ptr_ = nullptr;
            cap_ = 0;
        }
    }

private:
    uint8_t* ptr_{nullptr};
    size_t cap_{0};
};

// SmallVec constructs only live elements in its inline storage. Growth beyond
// InlineN relocates them to the heap and invalidates outstanding references.

template <typename T, size_t InlineN>
class SmallVec {
public:
    static_assert(InlineN > 0, "InlineN must be > 0");

    SmallVec() noexcept = default;
    ~SmallVec() { destroy_all(); }

    SmallVec(const SmallVec&) = delete;
    SmallVec& operator=(const SmallVec&) = delete;

    T* data() noexcept {
        return heap_ != nullptr ? heap_ : std::launder(reinterpret_cast<T*>(storage_));
    }
    const T* data() const noexcept {
        return heap_ != nullptr ? heap_ : std::launder(reinterpret_cast<const T*>(storage_));
    }
    size_t size() const noexcept { return size_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return size_ == 0; }

    T& operator[](size_t i) noexcept { return data()[i]; }
    const T& operator[](size_t i) const noexcept { return data()[i]; }
    T& back() noexcept { return data()[size_ - 1]; }
    const T& back() const noexcept { return data()[size_ - 1]; }

    T* begin() noexcept { return data(); }
    T* end() noexcept { return data() + size_; }
    const T* begin() const noexcept { return data(); }
    const T* end() const noexcept { return data() + size_; }

    void clear() noexcept {
        if constexpr (!std::is_trivially_destructible_v<T>) {
            T* p = data();
            for (size_t i = 0; i < size_; ++i) p[i].~T();
        }
        size_ = 0;
    }

    void reserve(size_t need) {
        if (need <= cap_) return;
        const size_t next_cap = compute_next_cap(need);
        auto* next_buf = static_cast<T*>(
            ::operator new[](next_cap * sizeof(T), std::align_val_t{alignof(T)}));
        try {
            relocate_into(next_buf, next_cap);
        } catch (...) {
            ::operator delete[](next_buf, std::align_val_t{alignof(T)});
            throw;
        }
    }

    template <typename... Args>
    T& emplace_back(Args&&... args) {
        if (size_ == cap_) {
            constexpr size_t kMaxCap = std::numeric_limits<size_t>::max() / sizeof(T);
            if (cap_ >= kMaxCap) throw std::bad_alloc();
            const size_t next_cap = compute_next_cap(cap_ + 1);
            auto* next_buf = static_cast<T*>(
                ::operator new[](next_cap * sizeof(T), std::align_val_t{alignof(T)}));
            // Construct the new element first because args may refer to storage
            // that relocation invalidates, as in v.push_back(v[0]).
            try {
                new (static_cast<void*>(next_buf + size_)) T(std::forward<Args>(args)...);
            } catch (...) {
                ::operator delete[](next_buf, std::align_val_t{alignof(T)});
                throw;
            }
            try {
                relocate_into(next_buf, next_cap);
            } catch (...) {
                if constexpr (!std::is_trivially_destructible_v<T>) {
                    std::launder(next_buf + size_)->~T();
                }
                ::operator delete[](next_buf, std::align_val_t{alignof(T)});
                throw;
            }
            ++size_;
            return *std::launder(heap_ + (size_ - 1));
        }
        void* raw_slot = (heap_ != nullptr)
                             ? static_cast<void*>(heap_ + size_)
                             : static_cast<void*>(storage_ + size_ * sizeof(T));
        T* constructed = new (raw_slot) T(std::forward<Args>(args)...);
        ++size_;
        return *constructed;
    }

    void push_back(const T& v) { emplace_back(v); }
    void push_back(T&& v) { emplace_back(std::move(v)); }

    void pop_back() noexcept {
        if (size_ == 0) return;
        --size_;
        if constexpr (!std::is_trivially_destructible_v<T>) {
            data()[size_].~T();
        }
    }

private:
    size_t compute_next_cap(size_t need) const {
        constexpr size_t kMaxCap = std::numeric_limits<size_t>::max() / sizeof(T);
        if (need > kMaxCap) throw std::bad_alloc();
        size_t next_cap = cap_;
        while (next_cap < need) {
            if (next_cap > kMaxCap / 2) {
                next_cap = need;
                break;
            }
            next_cap *= 2;
        }
        return next_cap;
    }

    void relocate_into(T* next_buf, size_t next_cap) {
        T* cur = data();
        if constexpr (std::is_trivially_copyable_v<T>) {
            if (size_ > 0) std::memcpy(next_buf, cur, size_ * sizeof(T));
        } else {
            size_t moved = 0;
            try {
                for (; moved < size_; ++moved) {
                    new (static_cast<void*>(next_buf + moved)) T(std::move_if_noexcept(cur[moved]));
                }
            } catch (...) {
                if constexpr (!std::is_trivially_destructible_v<T>) {
                    for (size_t j = 0; j < moved; ++j) {
                        std::launder(next_buf + j)->~T();
                    }
                }
                throw;
            }
            if constexpr (!std::is_trivially_destructible_v<T>) {
                for (size_t i = 0; i < size_; ++i) cur[i].~T();
            }
        }
        if (heap_ != nullptr) {
            ::operator delete[](heap_, std::align_val_t{alignof(T)});
        }
        heap_ = next_buf;
        cap_ = next_cap;
    }

    void destroy_all() noexcept {
        clear();
        if (heap_ != nullptr) {
            ::operator delete[](heap_, std::align_val_t{alignof(T)});
            heap_ = nullptr;
            cap_ = InlineN;
        }
    }

    alignas(T) unsigned char storage_[InlineN * sizeof(T)];
    T* heap_{nullptr};
    size_t size_{0};
    size_t cap_{InlineN};
};

// FlatHashMap stores entries in a power-of-two array. A rehash invalidates
// pointers returned by find() and try_emplace(). Even erasing a different
// key can trigger rehashing when the map compacts tombstones.

template <typename K, typename V, typename Hash = std::hash<K>,
          typename Eq = std::equal_to<K>>
class FlatHashMap {
    enum class State : uint8_t { Empty = 0, Full = 1, Tomb = 2 };

    struct Slot {
        State state{State::Empty};
        alignas(std::pair<K, V>) unsigned char storage[sizeof(std::pair<K, V>)];

        std::pair<K, V>* ptr() noexcept {
            return std::launder(reinterpret_cast<std::pair<K, V>*>(storage));
        }
        const std::pair<K, V>* ptr() const noexcept {
            return std::launder(reinterpret_cast<const std::pair<K, V>*>(storage));
        }
        void destroy() noexcept {
            if (state == State::Full) {
                ptr()->~pair();
                state = State::Tomb;
            }
        }
    };

public:
    FlatHashMap() = default;
    explicit FlatHashMap(size_t initial_cap) {
        if (initial_cap > 0) {
            constexpr size_t kMaxHalf = (std::numeric_limits<size_t>::max() >> 2);
            if (initial_cap > kMaxHalf) throw std::bad_alloc();
            rehash(next_pow2(std::max<size_t>(8, initial_cap * 2)));
        }
    }
    ~FlatHashMap() { clear_and_free(); }

    FlatHashMap(const FlatHashMap&) = delete;
    FlatHashMap& operator=(const FlatHashMap&) = delete;

    FlatHashMap(FlatHashMap&& o) noexcept
        : slots_(o.slots_), cap_(o.cap_), size_(o.size_), tombs_(o.tombs_) {
        o.slots_ = nullptr;
        o.cap_ = 0;
        o.size_ = 0;
        o.tombs_ = 0;
    }

    FlatHashMap& operator=(FlatHashMap&& o) noexcept {
        if (this != &o) {
            clear_and_free();
            slots_ = o.slots_;
            cap_ = o.cap_;
            size_ = o.size_;
            tombs_ = o.tombs_;
            o.slots_ = nullptr;
            o.cap_ = 0;
            o.size_ = 0;
            o.tombs_ = 0;
        }
        return *this;
    }

    size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }

    V* find(const K& key) noexcept {
        if (size_ == 0) return nullptr;
        const size_t mask = cap_ - 1;
        size_t idx = hash_(key) & mask;
        for (;;) {
            Slot& s = slots_[idx];
            if (s.state == State::Empty) return nullptr;
            if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                return &s.ptr()->second;
            }
            idx = (idx + 1) & mask;
        }
    }

    const V* find(const K& key) const noexcept {
        if (size_ == 0) return nullptr;
        const size_t mask = cap_ - 1;
        size_t idx = hash_(key) & mask;
        for (;;) {
            const Slot& s = slots_[idx];
            if (s.state == State::Empty) return nullptr;
            if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                return &s.ptr()->second;
            }
            idx = (idx + 1) & mask;
        }
    }

    template <typename... Args>
    std::pair<V*, bool> try_emplace(const K& key, Args&&... args) {
        ensure_space();
        const size_t mask = cap_ - 1;
        size_t idx = hash_(key) & mask;
        size_t first_tomb = cap_;
        for (;;) {
            Slot& s = slots_[idx];
            if (s.state == State::Empty) {
                size_t dst = (first_tomb < cap_) ? first_tomb : idx;
                new (slots_[dst].storage) std::pair<K, V>(
                    std::piecewise_construct, std::forward_as_tuple(key),
                    std::forward_as_tuple(std::forward<Args>(args)...));
                if (first_tomb < cap_) --tombs_;
                slots_[dst].state = State::Full;
                ++size_;
                return {&slots_[dst].ptr()->second, true};
            }
            if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                return {&s.ptr()->second, false};
            }
            if (s.state == State::Tomb && first_tomb == cap_) {
                first_tomb = idx;
            }
            idx = (idx + 1) & mask;
        }
    }

    V& insert_or_assign(const K& key, V val) {
        auto [ptr, inserted] = try_emplace(key, std::move(val));
        if (!inserted) *ptr = std::move(val);
        return *ptr;
    }

    bool erase(const K& key) noexcept {
        if (size_ == 0) return false;
        const size_t mask = cap_ - 1;
        size_t idx = 0;
        try {
            idx = hash_(key) & mask;
            for (;;) {
                Slot& s = slots_[idx];
                if (s.state == State::Empty) return false;
                if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                    s.destroy();
                    --size_;
                    ++tombs_;
                    if (size_ == 0) {
                        clear();
                    } else if (tombs_ * 4 > cap_) {
                        try_rehash_noexcept(cap_);
                    }
                    return true;
                }
                idx = (idx + 1) & mask;
            }
        } catch (...) {
            return false;
        }
    }

    void clear() noexcept {
        if (!slots_) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                slots_[i].ptr()->~pair();
            }
            slots_[i].state = State::Empty;
        }
        size_ = 0;
        tombs_ = 0;
    }

    template <typename Fn>
    void for_each(Fn&& fn) {
        if (!slots_ || size_ == 0) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                auto* kv = slots_[i].ptr();
                fn(kv->first, kv->second);
            }
        }
    }

    template <typename Fn>
    void for_each(Fn&& fn) const {
        if (!slots_ || size_ == 0) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                const auto* kv = slots_[i].ptr();
                fn(kv->first, kv->second);
            }
        }
    }

    template <typename Pred>
    void erase_if(Pred&& pred) {
        if (!slots_ || size_ == 0) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                auto* kv = slots_[i].ptr();
                if (pred(kv->first, kv->second)) {
                    slots_[i].destroy();
                    --size_;
                    ++tombs_;
                }
            }
        }
        if (size_ == 0) {
            clear();
        } else if (tombs_ * 4 > cap_) {
            try_rehash_noexcept(cap_);
        }
    }

private:
    static size_t next_pow2(size_t n) {
        constexpr size_t kMaxPow2 = (std::numeric_limits<size_t>::max() >> 1) + 1;
        if (n > kMaxPow2) throw std::bad_alloc();
        return std::bit_ceil(std::max<size_t>(8, n));
    }

    void ensure_space() {
        if (cap_ == 0) {
            rehash(16);
        } else if ((size_ + tombs_ + 1) >= (cap_ * 7) / 10) {
            size_t target = cap_;
            if (size_ * 2 >= cap_) {
                constexpr size_t kMaxPow2 = (std::numeric_limits<size_t>::max() >> 1) + 1;
                if (cap_ >= kMaxPow2) throw std::bad_alloc();
                target = cap_ * 2;
            }
            rehash(std::max<size_t>(16, target));
        }
    }

    void rehash(size_t new_cap) {
        auto* next = new Slot[new_cap];
        const size_t mask = new_cap - 1;
        if (slots_ != nullptr) {
            try {
                for (size_t i = 0; i < cap_; ++i) {
                    if (slots_[i].state == State::Full) {
                        auto* kv = slots_[i].ptr();
                        size_t idx = hash_(kv->first) & mask;
                        while (next[idx].state == State::Full) idx = (idx + 1) & mask;
                        new (next[idx].storage) std::pair<K, V>(std::move_if_noexcept(*kv));
                        next[idx].state = State::Full;
                    }
                }
            } catch (...) {
                for (size_t j = 0; j < new_cap; ++j) {
                    if (next[j].state == State::Full) next[j].ptr()->~pair();
                }
                delete[] next;
                throw;
            }
            for (size_t i = 0; i < cap_; ++i) {
                if (slots_[i].state == State::Full) slots_[i].ptr()->~pair();
            }
            delete[] slots_;
        }
        slots_ = next;
        cap_ = new_cap;
        tombs_ = 0;
    }

    void try_rehash_noexcept(size_t new_cap) noexcept {
        if constexpr (std::is_nothrow_move_constructible_v<std::pair<K, V>>) {
            auto* next = new (std::nothrow) Slot[new_cap];
            if (next == nullptr) return;
            if constexpr (!noexcept(hash_(std::declval<const K&>()))) {
                try {
                    if (slots_ != nullptr) {
                        for (size_t i = 0; i < cap_; ++i) {
                            if (slots_[i].state == State::Full) {
                                (void)hash_(slots_[i].ptr()->first);
                            }
                        }
                    }
                } catch (...) {
                    delete[] next;
                    return;
                }
            }
            const size_t mask = new_cap - 1;
            if (slots_ != nullptr) {
                for (size_t i = 0; i < cap_; ++i) {
                    if (slots_[i].state == State::Full) {
                        auto* kv = slots_[i].ptr();
                        size_t idx = hash_(kv->first) & mask;
                        while (next[idx].state == State::Full) idx = (idx + 1) & mask;
                        new (next[idx].storage) std::pair<K, V>(std::move(*kv));
                        next[idx].state = State::Full;
                        kv->~pair();
                    }
                }
                delete[] slots_;
            }
            slots_ = next;
            cap_ = new_cap;
            tombs_ = 0;
        }
    }

    void clear_and_free() noexcept {
        if (slots_ != nullptr) {
            for (size_t i = 0; i < cap_; ++i) {
                if (slots_[i].state == State::Full) slots_[i].ptr()->~pair();
            }
            delete[] slots_;
            slots_ = nullptr;
            cap_ = 0;
            size_ = 0;
            tombs_ = 0;
        }
    }

    Slot* slots_{nullptr};
    size_t cap_{0};
    size_t size_{0};
    size_t tombs_{0};
    [[no_unique_address]] Hash hash_{};
    [[no_unique_address]] Eq eq_{};
};

// ContiguousByteRing uses a power-of-two capacity for wraparound. Its iovec
// views borrow up to two ranges. Finish using them before mutating the ring.

class ContiguousByteRing {
public:
    ContiguousByteRing() noexcept = default;
    ~ContiguousByteRing() noexcept { release(); }

    ContiguousByteRing(const ContiguousByteRing&) = delete;
    ContiguousByteRing& operator=(const ContiguousByteRing&) = delete;

    size_t size() const noexcept { return size_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return size_ == 0; }

    void append(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        ensure_free(len);
        const size_t mask = cap_ - 1;
        const size_t tail = (head_ + size_) & mask;
        const size_t first = std::min(len, cap_ - tail);
        std::memcpy(buf_ + tail, src, first);
        if (len > first) {
            std::memcpy(buf_, src + first, len - first);
        }
        size_ += len;
    }

    int readable_iov(struct iovec iov[2]) const noexcept {
        if (size_ == 0) return 0;
        const size_t first = std::min(size_, cap_ - head_);
        iov[0].iov_base = buf_ + head_;
        iov[0].iov_len = first;
        if (size_ > first) {
            iov[1].iov_base = buf_;
            iov[1].iov_len = size_ - first;
            return 2;
        }
        return 1;
    }

    size_t pop(uint8_t* dst, size_t cap) noexcept {
        const size_t take = std::min(cap, size_);
        if (take == 0) return 0;
        const size_t first = std::min(take, cap_ - head_);
        std::memcpy(dst, buf_ + head_, first);
        if (take > first) {
            std::memcpy(dst + first, buf_, take - first);
        }
        consume(take);
        return take;
    }

    void consume(size_t n) noexcept {
        if (n >= size_) {
            head_ = 0;
            size_ = 0;
            if (cap_ > 262144) {
                // Release large bursts on the first empty drain. Smaller rings
                // shrink less often to avoid reallocating between nearby bursts.
                shrink_to(32768);
                idle_drains_ = 0;
            } else if (cap_ > 65536 && ++idle_drains_ >= 8) {
                shrink_to(16384);
                idle_drains_ = 0;
            }
            return;
        }
        head_ = (head_ + n) & (cap_ - 1);
        size_ -= n;
    }

    void trim_if_empty(size_t max_keep_cap = 0) noexcept {
        if (size_ > 0) return;
        if (max_keep_cap == 0) {
            release();
            return;
        }
        constexpr size_t kMaxPow2 = (std::numeric_limits<size_t>::max() >> 1) + 1;
        if (max_keep_cap > kMaxPow2) return;
        const size_t target_cap = std::bit_ceil(std::max<size_t>(max_keep_cap, 64));
        if (cap_ > target_cap) {
            shrink_to(target_cap);
            idle_drains_ = 0;
        }
    }

    void clear() noexcept {
        head_ = 0;
        size_ = 0;
    }

    void release() noexcept {
        if (buf_ != nullptr) {
            ::operator delete[](buf_, std::align_val_t{64});
            buf_ = nullptr;
            cap_ = 0;
            head_ = 0;
            size_ = 0;
            idle_drains_ = 0;
        }
    }

private:
    void ensure_free(size_t extra) {
        if (cap_ - size_ >= extra) return;
        if (extra > std::numeric_limits<size_t>::max() - size_) throw std::bad_alloc();
        const size_t need = size_ + extra;
        constexpr size_t kMaxPow2 = (std::numeric_limits<size_t>::max() >> 1) + 1;
        if (need > kMaxPow2) throw std::bad_alloc();
        size_t next_cap = std::max<size_t>(16384, std::bit_ceil(need));
        if (cap_ > 0 && cap_ <= kMaxPow2 / 2) {
            next_cap = std::max(next_cap, cap_ * 2);
        }
        auto* next = static_cast<uint8_t*>(
            ::operator new[](next_cap, std::align_val_t{64}));
        if (size_ > 0 && buf_ != nullptr) {
            const size_t first = std::min(size_, cap_ - head_);
            std::memcpy(next, buf_ + head_, first);
            if (size_ > first) {
                std::memcpy(next + first, buf_, size_ - first);
            }
        }
        if (buf_ != nullptr) {
            ::operator delete[](buf_, std::align_val_t{64});
        }
        buf_ = next;
        cap_ = next_cap;
        head_ = 0;
        idle_drains_ = 0;
    }

    void shrink_to(size_t target_cap) noexcept {
        if (size_ > 0) return;
        if (target_cap == 0) {
            release();
            return;
        }
        constexpr size_t kMaxPow2 = (std::numeric_limits<size_t>::max() >> 1) + 1;
        if (target_cap > kMaxPow2) return;
        const size_t pow2_cap = std::bit_ceil(std::max<size_t>(target_cap, 64));
        if (cap_ <= pow2_cap) return;
        auto* next = static_cast<uint8_t*>(
            ::operator new[](pow2_cap, std::align_val_t{64}, std::nothrow));
        if (next == nullptr) return;
        ::operator delete[](buf_, std::align_val_t{64});
        buf_ = next;
        cap_ = pow2_cap;
        head_ = 0;
    }

    uint8_t* buf_{nullptr};
    size_t cap_{0};
    size_t head_{0};
    size_t size_{0};
    uint32_t idle_drains_{0};
};

// CompactWorkerPool bounds worker count and takes queued tasks in LIFO order.
// Callers must bound the backlog separately. Shutdown discards queued work
// and waits for running workers and concurrent thread creation. Captures
// must release their resources even if the task body never runs.

class CompactWorkerPool {
public:
    explicit CompactWorkerPool(size_t max_workers = 64)
        : max_workers_(std::max<size_t>(1, max_workers)) {}

    ~CompactWorkerPool() { shutdown(); }

    CompactWorkerPool(const CompactWorkerPool&) = delete;
    CompactWorkerPool& operator=(const CompactWorkerPool&) = delete;

    size_t inflight_tasks() const noexcept {
        return inflight_.load(std::memory_order_relaxed);
    }

    void submit(std::function<void()> task) {
        if (!task) return;
        bool spawn = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_) return;
            const bool want_spawn =
                (queue_.size() + 1 > idle_workers_ && total_workers_ < max_workers_);
            if (want_spawn && threads_.capacity() < total_workers_ + 1) {
                threads_.reserve(std::min(
                    max_workers_, std::max<size_t>(threads_.capacity() * 2, total_workers_ + 1)));
            }
            queue_.push_back(std::move(task));
            inflight_.fetch_add(1, std::memory_order_relaxed);
            if (want_spawn) {
                ++total_workers_;
                ++spawning_;
                spawn = true;
            } else {
                // Broadcast under mu_ to avoid lost wakes on affected glibc
                // versions (BZ #25847) and notification after teardown.
                cv_.notify_all();
            }
        }
        if (spawn) {
            CompactThread t;
            try {
                t = CompactThread([this]() { worker_loop(); });
            } catch (...) {
                std::vector<std::function<void()>> dropped;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (spawning_ > 0) --spawning_;
                    if (total_workers_ > 0) --total_workers_;
                    if (stopping_) {
                        if (spawning_ == 0) cv_.notify_all();
                        return;
                    }
                    if (total_workers_ > 0) {
                        cv_.notify_all();
                    } else if (!queue_.empty()) {
                        inflight_.fetch_sub(queue_.size(), std::memory_order_relaxed);
                        dropped.swap(queue_);
                    }
                }
                return;
            }

            bool join_inline = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (!stopping_) {
                    threads_.push_back(std::move(t));
                    --spawning_;
                } else {
                    // Shutdown waits for spawning_ to reach zero. Keep this worker
                    // counted until the submitting thread finishes joining it.
                    join_inline = true;
                    cv_.notify_all();
                }
            }
            if (join_inline) {
                if (t.joinable()) t.join();
                std::lock_guard<std::mutex> lock(mu_);
                --spawning_;
                if (spawning_ == 0) cv_.notify_all();
            }
        }
    }

    void shutdown() {
        std::vector<CompactThread> to_join;
        std::vector<std::function<void()>> dropped;
        {
            std::unique_lock<std::mutex> lock(mu_);
            if (stopping_) {
                cv_.wait(lock, [&]() { return shutdown_done_; });
                return;
            }
            stopping_ = true;
            inflight_.fetch_sub(queue_.size(), std::memory_order_relaxed);
            dropped.swap(queue_);
            cv_.notify_all();
            cv_.wait(lock, [&]() { return spawning_ == 0; });
            to_join.swap(threads_);
        }
        dropped.clear();
        cv_.notify_all();
        for (auto& t : to_join) {
            if (t.joinable()) t.join();
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            shutdown_done_ = true;
            cv_.notify_all();
        }
    }

private:
    void worker_loop() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(mu_);
                ++idle_workers_;
                cv_.wait(lock, [&]() { return stopping_ || !queue_.empty(); });
                --idle_workers_;
                if (stopping_ && queue_.empty()) return;
                task = std::move(queue_.back());
                queue_.pop_back();
            }
            struct InflightGuard {
                std::atomic<size_t>& ctr;
                ~InflightGuard() { ctr.fetch_sub(1, std::memory_order_relaxed); }
            } guard{inflight_};
            if (task) task();
        }
    }

    size_t max_workers_;
    std::atomic<size_t> inflight_{0};
    std::mutex mu_;
    std::condition_variable cv_;
    bool stopping_{false};
    bool shutdown_done_{false};
    size_t total_workers_{0};
    size_t idle_workers_{0};
    size_t spawning_{0};
    std::vector<std::function<void()>> queue_;
    std::vector<CompactThread> threads_;
};

}  // namespace kerlico
