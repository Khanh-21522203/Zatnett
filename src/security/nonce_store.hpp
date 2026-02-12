#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include <string>
#include <chrono>
#include <unordered_map>
#include <mutex>
#include <atomic>
#include <optional>

namespace zatnett {
    namespace security {
        /**
 * @brief Nonce Store for replay protection per security-design.md §1.6
 *
 * Requirements:
 * - One-time use: Each nonce can only be used once
 * - TTL-based expiration: Nonces expire after configurable time
 * - Automatic cleanup: Old nonces are cleaned up periodically
 * - Thread-safe: All operations are thread-safe
 *
 * Usage:
 * 1. During authentication, generate a nonce and send to client (via OIDC state)
 * 2. Client includes the nonce in the authentication request
 * 3. Validate and consume the nonce using check_and_consume()
 * 4. If the same nonce is used again, it will be rejected
 *
 * This prevents replay attacks where an attacker captures a valid token
 * and attempts to reuse it within the token's validity window.
 */
        class NonceStore {
        public:
            /**
     * @brief Configuration for the nonce store
     */
            struct Config {
                std::chrono::seconds ttl{3600}; ///< Nonce lifetime (default: 1 hour)
                size_t max_entries{100000}; ///< Maximum stored nonces
                std::chrono::seconds cleanup_interval{300}; ///< Cleanup interval (default: 5 min)
            };

            /**
     * @brief Create a nonce store with default configuration
     *
     * @return std::unique_ptr<NonceStore> Created store
     */
            static std::unique_ptr<NonceStore> create();

            /**
     * @brief Create a nonce store with custom configuration
     *
     * @param config Configuration options
     * @return std::unique_ptr<NonceStore> Created store
     */
            static std::unique_ptr<NonceStore> create(const Config &config);

            ~NonceStore();

            // Non-copyable, non-movable
            NonceStore(const NonceStore &) = delete;

            NonceStore &operator=(const NonceStore &) = delete;

            NonceStore(NonceStore &&) = delete;

            NonceStore &operator=(NonceStore &&) = delete;

            /**
     * @brief Check if nonce is valid and consume it (atomic operation)
     *
     * This is the primary method for replay protection. It atomically
     * checks if the nonce has been used and marks it as used if not.
     *
     * @param nonce The nonce to validate and consume
     * @return true if nonce was valid and consumed, false if already used or invalid
     */
            bool check_and_consume(const std::string &nonce);

            /**
     * @brief Check if a nonce exists without consuming it
     *
     * Useful for validation before the consume step.
     *
     * @param nonce The nonce to check
     * @return true if nonce exists and hasn't expired
     */
            bool exists(const std::string &nonce) const;

            /**
     * @brief Pre-register a nonce (before it's expected)
     *
     * This is useful when you generate a nonce and want to track it
     * before the client uses it (e.g., during OIDC flow initiation).
     *
     * @param nonce The nonce to register
     * @return true if registered successfully, false if already exists
     */
            bool register_nonce(const std::string &nonce);

            /**
     * @brief Generate a cryptographically secure nonce
     *
     * Uses OpenSSL RAND_bytes for cryptographically secure random generation.
     * Returns a URL-safe base64 encoded string of 32 random bytes.
     *
     * @return std::string Generated nonce (43 characters)
     */
            static std::string generate();

            /**
     * @brief Generate a nonce with custom length
     *
     * @param byte_count Number of random bytes (before base64 encoding)
     * @return std::string Generated nonce
     */
            static std::string generate(size_t byte_count);

            /**
     * @brief Run cleanup of expired entries
     *
     * Should be called periodically (e.g., by a background thread).
     * Removes all nonces that have exceeded their TTL.
     *
     * @return size_t Number of entries removed
     */
            size_t cleanup();

            /**
     * @brief Get the number of stored nonces
     */
            size_t size() const;

            /**
     * @brief Check if the store is empty
     */
            bool empty() const;

            /**
     * @brief Clear all stored nonces
     *
     * Warning: This should only be used in exceptional circumstances
     * as it may allow replay attacks for in-flight authentications.
     */
            void clear();

            /**
     * @brief Get statistics
     */
            struct Stats {
                size_t total_stored; ///< Currently stored nonces
                size_t total_consumed; ///< Total nonces consumed (lifetime)
                size_t total_rejected; ///< Total nonces rejected (replay attempts)
                size_t total_expired; ///< Total nonces expired (cleanup)
                size_t max_reached; ///< Maximum entries reached (lifetime)
            };

            Stats get_stats() const;

        private:
            explicit NonceStore(const Config &config);

            /**
     * @brief Internal entry structure
     */
            struct NonceEntry {
                std::chrono::steady_clock::time_point created_at;
                std::chrono::steady_clock::time_point expires_at;
                bool consumed;
            };

            Config config_;
            mutable std::mutex mutex_;
            std::unordered_map<std::string, NonceEntry> nonces_;

            // Statistics
            std::atomic<size_t> total_consumed_{0};
            std::atomic<size_t> total_rejected_{0};
            std::atomic<size_t> total_expired_{0};
            std::atomic<size_t> max_reached_{0};
        };
    } // namespace security
} // namespace zatnett