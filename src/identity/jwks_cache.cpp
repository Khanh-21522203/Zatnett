#include "identity/jwks_cache.hpp"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <mutex>
#include <sstream>
#include <iomanip>

namespace zatnett {
    namespace identity {
        using json = nlohmann::json;

        // ============================================================================
        // Construction
        // ============================================================================

        Result<std::unique_ptr<JWKSClient> > JWKSClient::create(const Config &config) {
            if (config.jwks_uri.empty()) {
                return make_error<std::unique_ptr<JWKSClient> >(Error{
                    ErrorCode::InvalidArgument,
                    "JWKS URI is required"
                });
            }

            auto client = std::unique_ptr<JWKSClient>(new JWKSClient(config));

            // Initial fetch of JWKS
            auto fetch_result = client->fetch_jwks();
            if (!fetch_result.has_value()) {
                return make_error<std::unique_ptr<JWKSClient> >(fetch_result.error());
            }

            return client;
        }

        JWKSClient::JWKSClient(const Config &config)
            : config_(config)
              , last_refresh_time_(std::chrono::system_clock::now() - std::chrono::hours(24)) // Force initial refresh
        {
        }

        JWKSClient::~JWKSClient() {
            // Secure cleanup
            std::unique_lock<std::shared_mutex> lock(mutex_);
            cached_keys_.clear();
        }

        // ============================================================================
        // Key Retrieval
        // ============================================================================

        Result<std::string> JWKSClient::get_key(const std::string &kid) {
            // Check if we need to refresh cache
            if (needs_refresh()) {
                auto refresh_result = refresh();
                if (!refresh_result.has_value()) {
                    // Log error but continue with cached keys if available
                    // In production, you'd want to log this properly
                }
            }

            // Look up key in cache (read lock)
            {
                std::shared_lock<std::shared_mutex> lock(mutex_);
                for (const auto &cached_key: cached_keys_) {
                    if (cached_key.kid == kid) {
                        return cached_key.pem;
                    }
                }
            }

            // Key not found - try refreshing once more
            auto refresh_result = refresh();
            if (!refresh_result.has_value()) {
                return make_error<std::string>(refresh_result.error());
            }

            // Try again after refresh
            {
                std::shared_lock<std::shared_mutex> lock(mutex_);
                for (const auto &cached_key: cached_keys_) {
                    if (cached_key.kid == kid) {
                        return cached_key.pem;
                    }
                }
            }

            return make_error<std::string>(Error{
                ErrorCode::JWKSKeyNotFound,
                "Key ID not found in JWKS: " + kid
            });
        }

        // ============================================================================
        // Cache Management
        // ============================================================================

        Result<void> JWKSClient::refresh() {
            // Check rate limiting
            auto now = std::chrono::system_clock::now(); {
                std::shared_lock<std::shared_mutex> lock(mutex_);
                auto time_since_refresh = std::chrono::duration_cast<std::chrono::seconds>(
                    now - last_refresh_time_
                );
                if (time_since_refresh.count() < config_.min_refresh_seconds) {
                    // Rate limited - but this is not an error
                    return make_void_result();
                }
            }

            // Fetch JWKS
            return fetch_jwks();
        }

        bool JWKSClient::needs_refresh() const {
            std::shared_lock<std::shared_mutex> lock(mutex_);

            if (cached_keys_.empty()) {
                return true;
            }

            auto now = std::chrono::system_clock::now();
            auto time_since_refresh = std::chrono::duration_cast<std::chrono::seconds>(
                now - last_refresh_time_
            );

            return time_since_refresh.count() >= config_.cache_ttl_seconds;
        }

        // ============================================================================
        // HTTP Fetching (Simplified for MVP)
        // ============================================================================

        Result<void> JWKSClient::fetch_jwks() {
            // NOTE: In production, this would use a proper HTTP client (e.g., libcurl or cpp-httplib)
            // For MVP, we'll stub this out or use a simple implementation

            // For now, return an error indicating this needs implementation
            // In a real implementation, you would:
            // 1. Make HTTP GET request to config_.jwks_uri
            // 2. Parse JSON response
            // 3. Call parse_jwks() with the response

            // Placeholder: This should be replaced with actual HTTP client code
            return make_void_error(Error{
                ErrorCode::JWKSFetchFailed,
                "HTTP client not yet implemented - use configured public keys"
            });
        }

        // ============================================================================
        // JWKS Parsing
        // ============================================================================

        Result<void> JWKSClient::parse_jwks(const std::string &jwks_json) {
            try {
                // Parse JSON
                json jwks = json::parse(jwks_json);

                if (!jwks.contains("keys") || !jwks["keys"].is_array()) {
                    return make_void_error(Error{
                        ErrorCode::JWKSParseFailed,
                        "Invalid JWKS format: missing 'keys' array"
                    });
                }

                std::vector<CachedKey> new_keys;

                for (const auto &key_json: jwks["keys"]) {
                    // Extract key type
                    std::string kty = key_json.value("kty", "");
                    if (kty != "RSA") {
                        // For MVP, we only support RSA keys
                        continue;
                    }

                    // Extract Key ID
                    std::string kid = key_json.value("kid", "");
                    if (kid.empty()) {
                        continue; // Skip keys without kid
                    }

                    // Extract modulus (n) and exponent (e)
                    std::string n_b64 = key_json.value("n", "");
                    std::string e_b64 = key_json.value("e", "");

                    if (n_b64.empty() || e_b64.empty()) {
                        continue;
                    }

                    // Convert to PEM
                    auto pem_result = rsa_public_key_to_pem(n_b64, e_b64);
                    if (!pem_result.has_value()) {
                        // Log error but continue with other keys
                        continue;
                    }

                    new_keys.push_back(CachedKey{kid, *pem_result});
                }

                if (new_keys.empty()) {
                    return make_void_error(Error{
                        ErrorCode::JWKSParseFailed,
                        "No valid RSA keys found in JWKS"
                    });
                }

                // Update cache (write lock)
                {
                    std::unique_lock<std::shared_mutex> lock(mutex_);
                    cached_keys_ = std::move(new_keys);
                    last_refresh_time_ = std::chrono::system_clock::now();
                    refresh_count_++;
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::JWKSParseFailed,
                    std::string("JSON parse error: ") + e.what()
                });
            }
        }

        // ============================================================================
        // RSA Key Conversion (Base64URL to PEM)
        // ============================================================================

        namespace {
            // Base64URL decode (RFC 4648 §5)
            Result<std::vector<uint8_t> > base64url_decode(const std::string &input) {
                // Replace URL-safe characters with standard base64 characters
                std::string b64 = input;
                for (char &c: b64) {
                    if (c == '-') c = '+';
                    else if (c == '_') c = '/';
                }

                // Add padding if necessary
                switch (b64.length() % 4) {
                    case 0: break;
                    case 2: b64 += "==";
                        break;
                    case 3: b64 += "=";
                        break;
                    default:
                        return make_error<std::vector<uint8_t> >(Error{
                            ErrorCode::JWKSParseFailed,
                            "Invalid base64url string"
                        });
                }

                // Decode using OpenSSL
                BIO *bio = BIO_new_mem_buf(b64.c_str(), static_cast<int>(b64.length()));
                BIO *b64_bio = BIO_new(BIO_f_base64());
                bio = BIO_push(b64_bio, bio);

                BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);

                std::vector<uint8_t> output(b64.length());
                int output_len = BIO_read(bio, output.data(), static_cast<int>(output.size()));

                BIO_free_all(bio);

                if (output_len <= 0) {
                    return make_error<std::vector<uint8_t> >(Error{
                        ErrorCode::JWKSParseFailed,
                        "Base64 decode failed"
                    });
                }

                output.resize(output_len);
                return output;
            }

            // Convert big-endian bytes to BIGNUM
            BIGNUM *bytes_to_bignum(const std::vector<uint8_t> &bytes) {
                return BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), nullptr);
            }
        } // anonymous namespace

        Result<std::string> JWKSClient::rsa_public_key_to_pem(
            const std::string &n_b64,
            const std::string &e_b64
        ) {
            // Decode modulus and exponent
            auto n_bytes = base64url_decode(n_b64);
            if (!n_bytes.has_value()) {
                return make_error<std::string>(n_bytes.error());
            }

            auto e_bytes = base64url_decode(e_b64);
            if (!e_bytes.has_value()) {
                return make_error<std::string>(e_bytes.error());
            }

            // Convert to BIGNUM
            BIGNUM *n = bytes_to_bignum(*n_bytes);
            BIGNUM *e = bytes_to_bignum(*e_bytes);

            if (!n || !e) {
                if (n) BN_free(n);
                if (e) BN_free(e);
                return make_error<std::string>(Error{
                    ErrorCode::JWKSParseFailed,
                    "Failed to create BIGNUM from key components"
                });
            }

            // Create RSA key
            RSA *rsa = RSA_new();
            if (!rsa) {
                BN_free(n);
                BN_free(e);
                return make_error<std::string>(Error{
                    ErrorCode::JWKSParseFailed,
                    "Failed to create RSA structure"
                });
            }

            if (RSA_set0_key(rsa, n, e, nullptr) != 1) {
                RSA_free(rsa);
                BN_free(n);
                BN_free(e);
                return make_error<std::string>(Error{
                    ErrorCode::JWKSParseFailed,
                    "Failed to set RSA key components"
                });
            }

            // Create EVP_PKEY from RSA
            EVP_PKEY *pkey = EVP_PKEY_new();
            if (!pkey || EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
                RSA_free(rsa);
                if (pkey) EVP_PKEY_free(pkey);
                return make_error<std::string>(Error{
                    ErrorCode::JWKSParseFailed,
                    "Failed to create EVP_PKEY"
                });
            }

            // Convert to PEM
            BIO *bio = BIO_new(BIO_s_mem());
            if (!bio) {
                EVP_PKEY_free(pkey);
                return make_error<std::string>(Error{
                    ErrorCode::JWKSParseFailed,
                    "Failed to create BIO"
                });
            }

            if (PEM_write_bio_PUBKEY(bio, pkey) != 1) {
                BIO_free(bio);
                EVP_PKEY_free(pkey);
                return make_error<std::string>(Error{
                    ErrorCode::JWKSParseFailed,
                    "Failed to write PEM"
                });
            }

            // Read PEM from BIO
            char *data = nullptr;
            long len = BIO_get_mem_data(bio, &data);
            std::string pem(data, len);

            BIO_free(bio);
            EVP_PKEY_free(pkey);

            return pem;
        }

        // ============================================================================
        // Statistics
        // ============================================================================

        JWKSClient::Stats JWKSClient::get_stats() const {
            std::shared_lock<std::shared_mutex> lock(mutex_);

            return Stats{
                cached_keys_.size(),
                last_refresh_time_,
                refresh_count_,
                refresh_errors_
            };
        }
    } // namespace identity
} // namespace zatnett