#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "common/secure_string.hpp"
#include "jwks_cache.hpp"
#include <string>
#include <memory>
#include <chrono>

namespace zatnett {
    namespace identity {
        /**
 * @brief OIDC Token Validator
 *
 * Implements 9-step token validation per control-plane.md §2.2:
 * 1. Token is well-formed JWT (three base64url-encoded segments)
 * 2. Token header specifies a supported algorithm (RS256, ES256)
 * 3. Token signature is valid against the cached JWKS
 * 4. 'iss' (issuer) matches the configured IdP issuer URL exactly
 * 5. 'aud' (audience) contains the configured Zatnett client ID
 * 6. 'exp' (expiration) is in the future (with clock skew tolerance)
 * 7. 'iat' (issued at) is not more than max_token_age_seconds in the past
 * 8. 'nonce' matches the expected nonce (replay protection)
 * 9. 'sub' (subject) is non-empty
 */
        class TokenValidator {
        public:
            /**
     * @brief Configuration for token validator
     */
            struct Config {
                std::string issuer; // Expected issuer (e.g., https://accounts.google.com)
                std::string audience; // Expected audience (client ID)
                int clock_skew_seconds = 30; // Allow 30s clock skew (§2.2 step 6)
                int max_token_age_seconds = 600; // Max token age: 10 minutes (§2.2 step 7)
                bool require_email = true; // Require email claim
                bool require_groups = false; // Require groups claim
            };

            /**
     * @brief Create token validator
     *
     * @param jwks_client JWKS client for key fetching
     * @param config Validator configuration
     * @return Result<std::unique_ptr<TokenValidator>> Validator instance
     */
            static Result<std::unique_ptr<TokenValidator> > create(
                std::shared_ptr<JWKSClient> jwks_client,
                const Config &config
            );

            ~TokenValidator();

            // Non-copyable, non-movable
            TokenValidator(const TokenValidator &) = delete;

            TokenValidator &operator=(const TokenValidator &) = delete;

            /**
     * @brief Validate OIDC token and extract identity
     *
     * Performs all 9 validation steps per control-plane.md §2.2.
     *
     * @param token OIDC JWT token
     * @param expected_nonce Expected nonce for replay protection (empty to skip)
     * @return Result<Identity> Validated identity or error
     */
            Result<Identity> validate(
                const std::string &token,
                const std::string &expected_nonce = ""
            );

            /**
     * @brief Validate token signature only (no claims validation)
     *
     * Useful for revalidation of already-validated tokens.
     *
     * @param token OIDC JWT token
     * @return Result<void> Success or error
     */
            Result<void> validate_signature(const std::string &token);

            /**
     * @brief Extract identity from token WITHOUT validation
     *
     * WARNING: Only use this for debugging or logging.
     * NEVER use for authorization decisions.
     *
     * @param token OIDC JWT token
     * @return Result<Identity> Extracted identity (untrusted)
     */
            Result<Identity> extract_identity_unsafe(const std::string &token);

            /**
     * @brief Get validator configuration
     */
            const Config &get_config() const { return config_; }

        private:
            TokenValidator(
                std::shared_ptr<JWKSClient> jwks_client,
                const Config &config
            );

            /**
     * @brief Step 1: Validate token structure (3 parts)
     */
            Result<void> validate_structure(const std::string &token) const;

            /**
     * @brief Steps 2-3: Parse token parts (header, payload)
     */
            struct TokenParts {
                std::string header_b64;
                std::string payload_b64;
                std::string signature_b64;
                std::string header_json;
                std::string payload_json;
            };

            Result<TokenParts> parse_token(const std::string &token) const;

            /**
     * @brief Step 4: Validate signing algorithm
     */
            Result<void> validate_algorithm(const std::string &header_json) const;

            /**
     * @brief Step 5: Get signing key
     */
            Result<std::string> get_signing_key(const std::string &header_json) const;

            /**
     * @brief Step 6: Verify signature
     */
            Result<void> verify_signature(
                const std::string &token,
                const std::string &public_key_pem
            ) const;

            /**
     * @brief Step 4: Validate issuer claim
     */
            Result<void> validate_issuer(const std::string &payload_json) const;

            /**
     * @brief Step 5: Validate audience claim
     */
            Result<void> validate_audience(const std::string &payload_json) const;

            /**
     * @brief Step 6: Validate expiry claim
     */
            Result<void> validate_expiry(const std::string &payload_json) const;

            /**
     * @brief Step 7: Validate issued-at claim (token not too old)
     */
            Result<void> validate_issued_at(const std::string &payload_json) const;

            /**
     * @brief Step 8: Validate nonce (replay protection)
     */
            Result<void> validate_nonce(
                const std::string &payload_json,
                const std::string &expected_nonce
            ) const;

            /**
     * @brief Step 9: Validate subject is non-empty
     */
            Result<void> validate_subject(const std::string &payload_json) const;

            /**
     * @brief Extract identity from validated payload
     */
            Result<Identity> extract_identity(const std::string &payload_json) const;

            std::shared_ptr<JWKSClient> jwks_client_;
            Config config_;
        };
    } // namespace identity
} // namespace zatnett