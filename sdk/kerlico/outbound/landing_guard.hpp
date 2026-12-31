#pragma once

namespace kerlico::outbound_detail {

// A landing dial can call back into DNS or routing on the same thread.
// Only the outermost dial may select a landing.
class LandingRecursionGuard {
public:
    LandingRecursionGuard() : active(!in_progress_) {
        if (active) in_progress_ = true;
    }
    ~LandingRecursionGuard() {
        if (active) in_progress_ = false;
    }
    LandingRecursionGuard(const LandingRecursionGuard&) = delete;
    LandingRecursionGuard& operator=(const LandingRecursionGuard&) = delete;

    static bool in_progress() noexcept { return in_progress_; }
    const bool active;

private:
    inline static thread_local bool in_progress_ = false;
};

}  // namespace kerlico::outbound_detail
