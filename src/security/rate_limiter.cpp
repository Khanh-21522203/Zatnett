#include "rate_limiter.hpp"
#include "common/logging.hpp"

namespace zatnett {
    namespace security {
        std::unique_ptr<SlidingWindowRateLimiter> SlidingWindowRateLimiter::create(
            const EndpointRateLimit &config
        ) {
            return std::unique_ptr<SlidingWindowRateLimiter>(
                new SlidingWindowRateLimiter(config)
            );
        }

        SlidingWindowRateLimiter::SlidingWindowRateLimiter(const EndpointRateLimit &config)
            : config_(config) {
            ZATNETT_DEBUG("SlidingWindowRateLimiter created: max={}, window={}s, block={}s",
                          config_.max_requests, config_.window.count(),
                          config_.block_duration.count());
        }

        RateLimitResult SlidingWindowRateLimiter::check_and_record(const std::string &key) {
            if (key.empty()) {
                return RateLimitResult{};
            }

            total_requests_++;
            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto &state = states_[key];
            state.last_access = now;

            // Check if blocked
            if (state.blocked_until && now < *state.blocked_until) {
                total_blocked_++;
                RateLimitResult result;
                result.allowed = false;
                result.is_blocked = true;
                result.limit = config_.max_requests;
                result.window = config_.window;
                result.retry_after = std::chrono::duration_cast<std::chrono::seconds>(
                    *state.blocked_until - now);
                ZATNETT_DEBUG("Rate limit: key={} BLOCKED (retry_after={}s)",
                              key, result.retry_after.count());
                return result;
            }

            // Clear expired block
            if (state.blocked_until && now >= *state.blocked_until) {
                state.blocked_until = std::nullopt;
            }

            // Calculate bucket indices
            uint64_t current_idx = get_bucket_index(now);
            uint64_t prev_idx = get_bucket_index(now - config_.window);

            // Update buckets if needed
            uint64_t current_bucket_idx = get_bucket_index(state.current_bucket.timestamp);
            uint64_t prev_bucket_idx = get_bucket_index(state.previous_bucket.timestamp);

            if (current_bucket_idx != current_idx) {
                // Current bucket is old, shift to previous
                if (prev_bucket_idx != current_idx) {
                    // Previous bucket is also old, reset both
                    state.previous_bucket.count = 0;
                    state.previous_bucket.timestamp = now - config_.window;
                } else {
                    state.previous_bucket = state.current_bucket;
                }
                state.current_bucket.count = 0;
                state.current_bucket.timestamp = now;
            }

            // Calculate effective count using sliding window algorithm
            uint64_t effective_count = calculate_effective_count(state, now);

            // Build result
            RateLimitResult result;
            result.limit = config_.max_requests;
            result.window = config_.window;
            result.current_count = effective_count;
            result.is_blocked = false;

            if (effective_count >= config_.max_requests) {
                // Rate limited
                result.allowed = false;
                result.remaining = 0;

                // Calculate retry_after based on when the oldest request will expire
                auto window_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                    now - state.current_bucket.timestamp);
                result.retry_after = config_.window - window_elapsed;
                if (result.retry_after.count() < 0) {
                    result.retry_after = std::chrono::seconds(1);
                }

                // Auto-block if configured
                if (config_.block_duration.count() > 0) {
                    state.blocked_until = now + config_.block_duration;
                    result.is_blocked = true;
                    result.retry_after = config_.block_duration;
                }

                total_limited_++;
                ZATNETT_DEBUG("Rate limit: key={} LIMITED (count={}, limit={})",
                              key, effective_count, config_.max_requests);
            } else {
                // Allowed - increment counter
                state.current_bucket.count++;
                result.allowed = true;
                result.remaining = config_.max_requests - effective_count - 1;
                result.retry_after = std::chrono::seconds(0);
                total_allowed_++;
            }

            return result;
        }

        RateLimitResult SlidingWindowRateLimiter::check(const std::string &key) const {
            if (key.empty()) {
                return RateLimitResult{};
            }

            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = states_.find(key);
            if (it == states_.end()) {
                RateLimitResult result;
                result.allowed = true;
                result.current_count = 0;
                result.limit = config_.max_requests;
                result.remaining = config_.max_requests;
                result.window = config_.window;
                result.retry_after = std::chrono::seconds(0);
                result.is_blocked = false;
                return result;
            }

            const auto &state = it->second;

            RateLimitResult result;
            result.limit = config_.max_requests;
            result.window = config_.window;
            result.is_blocked = false;

            // Check if blocked
            if (state.blocked_until && now < *state.blocked_until) {
                result.allowed = false;
                result.is_blocked = true;
                result.retry_after = std::chrono::duration_cast<std::chrono::seconds>(
                    *state.blocked_until - now);
                return result;
            }

            // Calculate effective count
            result.current_count = calculate_effective_count(state, now);

            if (result.current_count >= config_.max_requests) {
                result.allowed = false;
                result.remaining = 0;
            } else {
                result.allowed = true;
                result.remaining = config_.max_requests - result.current_count - 1;
            }

            return result;
        }

        void SlidingWindowRateLimiter::block(const std::string &key, std::chrono::seconds duration) {
            if (key.empty()) {
                return;
            }

            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto &state = states_[key];
            state.blocked_until = now + duration;
            state.last_access = now;

            ZATNETT_INFO("Rate limit: key={} BLOCKED for {}s", key, duration.count());
        }

        void SlidingWindowRateLimiter::unblock(const std::string &key) {
            if (key.empty()) {
                return;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = states_.find(key);
            if (it != states_.end() && it->second.blocked_until) {
                it->second.blocked_until = std::nullopt;
                ZATNETT_INFO("Rate limit: key={} UNBLOCKED", key);
            }
        }

        bool SlidingWindowRateLimiter::is_blocked(const std::string &key) const {
            if (key.empty()) {
                return false;
            }

            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = states_.find(key);
            if (it == states_.end()) {
                return false;
            }

            return it->second.blocked_until && now < *it->second.blocked_until;
        }

        uint64_t SlidingWindowRateLimiter::get_count(const std::string &key) const {
            if (key.empty()) {
                return 0;
            }

            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = states_.find(key);
            if (it == states_.end()) {
                return 0;
            }

            return calculate_effective_count(it->second, now);
        }

        void SlidingWindowRateLimiter::reset(const std::string &key) {
            if (key.empty()) {
                return;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = states_.find(key);
            if (it != states_.end()) {
                it->second.current_bucket.count = 0;
                it->second.previous_bucket.count = 0;
                it->second.blocked_until = std::nullopt;
                ZATNETT_DEBUG("Rate limit: key={} RESET", key);
            }
        }

        size_t SlidingWindowRateLimiter::cleanup() {
            auto now = std::chrono::steady_clock::now();
            // Consider entries expired if not accessed for 2x the window duration
            auto expiry_time = now - (config_.window * 2);

            std::lock_guard<std::mutex> lock(mutex_);

            size_t removed = 0;
            auto it = states_.begin();
            while (it != states_.end()) {
                // Keep if recently accessed or still blocked
                bool is_recent = it->second.last_access > expiry_time;
                bool is_blocked = it->second.blocked_until && now < *it->second.blocked_until;

                if (!is_recent && !is_blocked) {
                    it = states_.erase(it);
                    removed++;
                } else {
                    ++it;
                }
            }

            if (removed > 0) {
                ZATNETT_DEBUG("Rate limiter cleanup removed {} entries, {} remaining",
                              removed, states_.size());
            }

            return removed;
        }

        SlidingWindowRateLimiter::Stats SlidingWindowRateLimiter::get_stats() const {
            std::lock_guard<std::mutex> lock(mutex_);

            uint64_t blocked = 0;
            for (const auto &[key, state]: states_) {
                if (state.blocked_until &&
                    std::chrono::steady_clock::now() < *state.blocked_until) {
                    blocked++;
                }
            }

            return Stats{
                total_requests_.load(),
                total_allowed_.load(),
                total_limited_.load(),
                total_blocked_.load(),
                states_.size(),
                blocked
            };
        }

        uint64_t SlidingWindowRateLimiter::calculate_effective_count(
            const KeyState &state,
            std::chrono::steady_clock::time_point now
        ) const {
            uint64_t current_idx = get_bucket_index(now);
            uint64_t current_bucket_idx = get_bucket_index(state.current_bucket.timestamp);
            uint64_t prev_bucket_idx = get_bucket_index(state.previous_bucket.timestamp);

            uint64_t current_count = 0;
            uint64_t prev_count = 0;
            double weight = 0.0;

            if (current_bucket_idx == current_idx) {
                current_count = state.current_bucket.count;

                // Calculate weight based on position within the current bucket
                auto bucket_start = state.current_bucket.timestamp;
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - bucket_start);
                auto window_ms = std::chrono::duration_cast<std::chrono::milliseconds>(config_.window);

                weight = static_cast<double>(window_ms.count() - elapsed.count()) / window_ms.count();

                // Only use previous bucket if it's adjacent to current
                if (prev_bucket_idx == current_idx - 1) {
                    prev_count = state.previous_bucket.count;
                }
            } else if (prev_bucket_idx == current_idx) {
                // Current bucket is empty, use previous as current with full weight
                current_count = state.previous_bucket.count;
                weight = 1.0;
            }

            // Weighted sliding window calculation
            uint64_t effective = current_count + static_cast<uint64_t>(prev_count * weight);

            return effective;
        }

        uint64_t SlidingWindowRateLimiter::get_bucket_index(
            std::chrono::steady_clock::time_point tp
        ) const {
            auto duration = tp.time_since_epoch();
            auto seconds = std::chrono::duration_cast<std::chrono::seconds>(duration);
            return seconds.count() / config_.window.count();
        }
    } // namespace security
} // namespace zatnett