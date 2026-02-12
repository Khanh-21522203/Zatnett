#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "common/secure_string.hpp"
#include <string>
#include <memory>
#include <chrono>
#include <shared_mutex>
#include <vector>

// Forward declarations for JWT library
namespace jwt {
    class verifier;
    struct decoded_jwt;
}

namespace zatnett {
    namespace identity {
        /**
 * @brief JSON Web Key Set (JWKS) cache manager
 *
 * Implements JWKS caching per control-plane.md §4.2:
 * - Fetches keys from OIDC provider
 * - Caches keys for 1 hour TTL
 * - Rate-limited refresh (60s minimum between refreshes)
 * - Thread-safe with std::shared_mutex
 */
        class JWKSClient {
        public:
            /**
     * @brief Configuration for JWKS client
     */
            struct Config {
                std::string jwks_uri; // OIDC provider JWKS endpoint
                int cache_ttl_seconds = 3600; // 1 hour cache TTL
                int min_refresh_seconds = 60; // Minimum 60s between refreshes
                int fetch_timeout_seconds = 5; // §2.3: 5-second fetch timeout
            };

            /**
     * @brief Create JWKS client
     *
     * @param config Client configuration
     * @return Result<std::unique_ptr<JWKSClient>> Client instance
     */
            static Result<std::unique_ptr<JWKSClient> > create(const Config &config);

            ~JWKSClient();

            // Non-copyable, non-movable
            JWKSClient(const JWKSClient &) = delete;

            JWKSClient &operator=(const JWKSClient &) = delete;

            /**
     * @brief Get verification key by Key ID (kid)
     *
     * Automatically refreshes cache if expired.
     *
     * @param kid Key ID from JWT header
     * @return Result<std::string> Public key in PEM format
     */
            Result<std::string> get_key(const std::string &kid);

            /**
     * @brief Force refresh JWKS from provider
     *
     * Respects min_refresh_seconds rate limiting.
     *
     * @return Result<void> Success or error
     */
            Result<void> refresh();

            /**
     * @brief Get JWKS URI
     */
            const std::string &get_jwks_uri() const { return config_.jwks_uri; }

            /**
     * @brief Get cache statistics
     */
            struct Stats {
                size_t keys_cached;
                TimePoint last_refresh;
                size_t refresh_count;
                size_t refresh_errors;
            };

            Stats get_stats() const;

        private:
            explicit JWKSClient(const Config &config);

            /**
     * @brief Fetch JWKS from provider via HTTP
     *
     * @return Result<void> Success or error
     */
            Result<void> fetch_jwks();

            /**
     * @brief Parse JWKS JSON response
     *
     * @param jwks_json JSON response from provider
     * @return Result<void> Success or error
     */
            Result<void> parse_jwks(const std::string &jwks_json);

            /**
     * @brief Check if cache needs refresh
     */
            bool needs_refresh() const;

            /**
     * @brief Convert RSA public key from base64url to PEM format
     *
     * @param n_b64 Base64URL-encoded modulus
     * @param e_b64 Base64URL-encoded exponent
     * @return Result<std::string> PEM-encoded public key
     */
            static Result<std::string> rsa_public_key_to_pem(
                const std::string &n_b64,
                const std::string &e_b64
            );

            Config config_;

            // Cached keys: kid -> PEM-encoded public key
            struct CachedKey {
                std::string kid;
                std::string pem; // Public key in PEM format
            };

            std::vector<CachedKey> cached_keys_;

            // Cache metadata
            TimePoint last_refresh_time_;
            mutable std::shared_mutex mutex_; // Read-write lock for thread safety

            // Statistics
            size_t refresh_count_ = 0;
            size_t refresh_errors_ = 0;
        };
    } // namespace identity
} // namespace zatnett