#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "security_types.hpp"
#include <string>
#include <chrono>
#include <unordered_map>
#include <mutex>
#include <atomic>
#include <optional>

namespace zatnett {
    namespace security {
        /**
 * @brief Sliding Window Counter Rate Limiter per security-design.md §5.2
 *
 * Algorithm: Weighted sliding window counter
 *
 * The sliding window counter algorithm divides time into fixed intervals (buckets)
 * and calculates a weighted count based on the position within the current window.
 * This provides smoother rate limiting than fixed windows while using less memory
 * than a full sliding log.
 *
 * Formula:
 *   effective_count = current_bucket_count + (previous_bucket_count * weight)
 *   where weight = (window_size - elapsed_in_current_bucket) / window_size
 *
 * Advantages over fixed window:
 * - No sudden bursts at window boundaries
 * - Smoother rate limiting
 * - Memory efficient (only stores two buckets per key)
 *
 * Advantages over sliding log:
 * - Constant memory per key
 * - O(1) check operation
 *
 * Thread-safe: All operations are thread-safe via mutex.
 */
        class SlidingWindowRateLimiter {
        public:
            /**
     * @brief Create a rate limiter with endpoint-specific limits
     *
     * @param config Rate limit configuration for this endpoint
     * @return std::unique_ptr<SlidingWindowRateLimiter> Created limiter
     */
            static std::unique_ptr<SlidingWindowRateLimiter> create(
                const EndpointRateLimit &config
            );

            ~SlidingWindowRateLimiter() = default;

            // Non-copyable, non-movable
            SlidingWindowRateLimiter(const SlidingWindowRateLimiter &) = delete;

            SlidingWindowRateLimiter &operator=(const SlidingWindowRateLimiter &) = delete;

            SlidingWindowRateLimiter(SlidingWindowRateLimiter &&) = delete;

            SlidingWindowRateLimiter &operator=(SlidingWindowRateLimiter &&) = delete;

            /**
     * @brief Check if request is allowed and record if so
     *
     * Implements the sliding window counter algorithm:
     * 1. Calculate current and previous bucket indices
     * 2. Calculate weight based on position in current bucket
     * 3. Compute effective count = current + (previous * weight)
     * 4. If under limit, increment current bucket and return allowed
     * 5. If over limit, return denied with retry_after
     *
     * @param key Unique identifier for rate limiting (e.g., IP address)
     * @return RateLimitResult Full result with allow status and metadata
     */
            RateLimitResult check_and_record(const std::string &key);

            /**
     * @brief Check rate limit without recording the request
     *
     * Useful for checking before expensive operations.
     *
     * @param key Unique identifier for rate limiting
     * @return RateLimitResult Current status without incrementing
     */
            RateLimitResult check(const std::string &key) const;

            /**
     * @brief Manually block a key for a specified duration
     *
     * Used for abuse response - immediately block an IP regardless
     * of current rate limit status.
     *
     * @param key Key to block
     * @param duration How long to block
     */
            void block(const std::string &key, std::chrono::seconds duration);

            /**
     * @brief Remove block for a key
     *
     * @param key Key to unblock
     */
            void unblock(const std::string &key);

            /**
     * @brief Check if a key is currently blocked
     *
     * @param key Key to check
     * @return true if blocked
     */
            bool is_blocked(const std::string &key) const;

            /**
     * @brief Get current request count for a key
     *
     * Returns the effective count (weighted sliding window).
     *
     * @param key Key to check
     * @return uint64_t Current effective count
     */
            uint64_t get_count(const std::string &key) const;

            /**
     * @brief Reset rate limit state for a key
     *
     * @param key Key to reset
     */
            void reset(const std::string &key);

            /**
     * @brief Cleanup expired entries
     *
     * Removes keys that haven't been accessed in a while.
     * Should be called periodically (e.g., every 5 minutes).
     *
     * @return size_t Number of entries removed
     */
            size_t cleanup();

            /**
     * @brief Get the current configuration
     */
            const EndpointRateLimit &config() const { return config_; }

            /**
     * @brief Get statistics
     */
            struct Stats {
                uint64_t total_requests; ///< Total requests processed
                uint64_t total_allowed; ///< Requests allowed
                uint64_t total_limited; ///< Requests rate limited
                uint64_t total_blocked; ///< Requests blocked (manual block)
                uint64_t active_keys; ///< Currently tracked keys
                uint64_t blocked_keys; ///< Currently blocked keys
            };

            Stats get_stats() const;

        private:
            explicit SlidingWindowRateLimiter(const EndpointRateLimit &config);

            /**
     * @brief Bucket for storing request counts
     */
            struct Bucket {
                uint64_t count{0};
                std::chrono::steady_clock::time_point timestamp;
            };

            /**
     * @brief State for a single key
     */
            struct KeyState {
                Bucket current_bucket;
                Bucket previous_bucket;
                std::optional<std::chrono::steady_clock::time_point> blocked_until;
                std::chrono::steady_clock::time_point last_access;
            };

            /**
     * @brief Calculate effective count for a key state
     */
            uint64_t calculate_effective_count(
                const KeyState &state,
                std::chrono::steady_clock::time_point now
            ) const;

            /**
     * @brief Get bucket index for a timestamp
     */
            uint64_t get_bucket_index(std::chrono::steady_clock::time_point tp) const;

            EndpointRateLimit config_;
            mutable std::mutex mutex_;
            std::unordered_map<std::string, KeyState> states_;

            // Statistics
            std::atomic<uint64_t> total_requests_{0};
            std::atomic<uint64_t> total_allowed_{0};
            std::atomic<uint64_t> total_limited_{0};
            std::atomic<uint64_t> total_blocked_{0};
        };
    } // namespace security
} // namespace zatnett