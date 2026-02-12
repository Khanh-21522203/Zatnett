#include "identity/validator.hpp"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/sha.h>
#include <sstream>
#include <vector>

namespace zatnett {
    namespace identity {
        using json = nlohmann::json;

        // ============================================================================
        // Construction
        // ============================================================================

        Result<std::unique_ptr<TokenValidator> > TokenValidator::create(
            std::shared_ptr<JWKSClient> jwks_client,
            const Config &config
        ) {
            if (!jwks_client) {
                return make_error<std::unique_ptr<TokenValidator> >(Error{
                    ErrorCode::InvalidArgument,
                    "JWKS client is required"
                });
            }

            if (config.issuer.empty()) {
                return make_error<std::unique_ptr<TokenValidator> >(Error{
                    ErrorCode::InvalidArgument,
                    "Token issuer is required"
                });
            }

            if (config.audience.empty()) {
                return make_error<std::unique_ptr<TokenValidator> >(Error{
                    ErrorCode::InvalidArgument,
                    "Token audience is required"
                });
            }

            return std::unique_ptr<TokenValidator>(new TokenValidator(jwks_client, config));
        }

        TokenValidator::TokenValidator(
            std::shared_ptr<JWKSClient> jwks_client,
            const Config &config
        )
            : jwks_client_(std::move(jwks_client))
              , config_(config) {
        }

        TokenValidator::~TokenValidator() = default;

        // ============================================================================
        // Token Validation (9 Steps)
        // ============================================================================

        Result<Identity> TokenValidator::validate(
            const std::string &token,
            const std::string &expected_nonce
        ) {
            // Step 1: Token is well-formed JWT (§2.2 step 1)
            auto structure_result = validate_structure(token);
            if (!structure_result.has_value()) {
                return make_error<Identity>(structure_result.error());
            }

            // Parse token parts (header + payload)
            auto parts_result = parse_token(token);
            if (!parts_result.has_value()) {
                return make_error<Identity>(parts_result.error());
            }

            // Step 2: Supported algorithm (§2.2 step 2)
            auto algo_result = validate_algorithm(parts_result->header_json);
            if (!algo_result.has_value()) {
                return make_error<Identity>(algo_result.error());
            }

            // Get signing key by kid
            auto key_result = get_signing_key(parts_result->header_json);
            if (!key_result.has_value()) {
                return make_error<Identity>(key_result.error());
            }

            // Step 3: Signature valid against cached JWKS (§2.2 step 3)
            auto sig_result = verify_signature(token, *key_result);
            if (!sig_result.has_value()) {
                return make_error<Identity>(sig_result.error());
            }

            // Step 4: Validate issuer (§2.2 step 4)
            auto iss_result = validate_issuer(parts_result->payload_json);
            if (!iss_result.has_value()) {
                return make_error<Identity>(iss_result.error());
            }

            // Step 5: Validate audience (§2.2 step 5)
            auto aud_result = validate_audience(parts_result->payload_json);
            if (!aud_result.has_value()) {
                return make_error<Identity>(aud_result.error());
            }

            // Step 6: Validate expiry (§2.2 step 6)
            auto exp_result = validate_expiry(parts_result->payload_json);
            if (!exp_result.has_value()) {
                return make_error<Identity>(exp_result.error());
            }

            // Step 7: Validate issued-at / token age (§2.2 step 7)
            auto iat_result = validate_issued_at(parts_result->payload_json);
            if (!iat_result.has_value()) {
                return make_error<Identity>(iat_result.error());
            }

            // Step 8: Validate nonce (§2.2 step 8)
            if (!expected_nonce.empty()) {
                auto nonce_result = validate_nonce(parts_result->payload_json, expected_nonce);
                if (!nonce_result.has_value()) {
                    return make_error<Identity>(nonce_result.error());
                }
            }

            // Step 9: Validate subject is non-empty (§2.2 step 9)
            auto sub_result = validate_subject(parts_result->payload_json);
            if (!sub_result.has_value()) {
                return make_error<Identity>(sub_result.error());
            }

            // Extract identity from validated payload
            return extract_identity(parts_result->payload_json);
        }

        Result<void> TokenValidator::validate_signature(const std::string &token) {
            // Validate structure
            auto structure_result = validate_structure(token);
            if (!structure_result.has_value()) {
                return structure_result;
            }

            // Parse token
            auto parts_result = parse_token(token);
            if (!parts_result.has_value()) {
                return make_void_error(parts_result.error());
            }

            // Validate algorithm
            auto algo_result = validate_algorithm(parts_result->header_json);
            if (!algo_result.has_value()) {
                return algo_result;
            }

            // Get signing key
            auto key_result = get_signing_key(parts_result->header_json);
            if (!key_result.has_value()) {
                return make_void_error(key_result.error());
            }

            // Verify signature
            return verify_signature(token, *key_result);
        }

        Result<Identity> TokenValidator::extract_identity_unsafe(const std::string &token) {
            // Parse token
            auto parts_result = parse_token(token);
            if (!parts_result.has_value()) {
                return make_error<Identity>(parts_result.error());
            }

            // Extract identity without validation
            return extract_identity(parts_result->payload_json);
        }

        // ============================================================================
        // Step 1: Structure Validation
        // ============================================================================

        Result<void> TokenValidator::validate_structure(const std::string &token) const {
            if (token.empty()) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    "Token is empty"
                });
            }

            // Count dots - JWT has exactly 2 dots (3 parts)
            size_t dot_count = 0;
            for (char c: token) {
                if (c == '.') dot_count++;
            }

            if (dot_count != 2) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    "Token must have 3 parts separated by dots"
                });
            }

            return make_void_result();
        }

        // ============================================================================
        // Steps 2-3: Parse Token
        // ============================================================================

        namespace {
            // Base64URL decode
            Result<std::string> base64url_decode_string(const std::string &input) {
                std::string b64 = input;
                for (char &c: b64) {
                    if (c == '-') c = '+';
                    else if (c == '_') c = '/';
                }

                // Add padding
                switch (b64.length() % 4) {
                    case 0: break;
                    case 2: b64 += "==";
                        break;
                    case 3: b64 += "=";
                        break;
                    default:
                        return make_error<std::string>(Error{
                            ErrorCode::TokenInvalid,
                            "Invalid base64url encoding"
                        });
                }

                BIO *bio = BIO_new_mem_buf(b64.c_str(), static_cast<int>(b64.length()));
                BIO *b64_bio = BIO_new(BIO_f_base64());
                bio = BIO_push(b64_bio, bio);
                BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);

                std::vector<char> output(b64.length());
                int output_len = BIO_read(bio, output.data(), static_cast<int>(output.size()));

                BIO_free_all(bio);

                if (output_len <= 0) {
                    return make_error<std::string>(Error{
                        ErrorCode::TokenInvalid,
                        "Base64 decode failed"
                    });
                }

                return std::string(output.data(), output_len);
            }
        } // anonymous namespace

        Result<TokenValidator::TokenParts> TokenValidator::parse_token(const std::string &token) const {
            // Split by dots
            size_t first_dot = token.find('.');
            size_t second_dot = token.find('.', first_dot + 1);

            if (first_dot == std::string::npos || second_dot == std::string::npos) {
                return make_error<TokenParts>(Error{
                    ErrorCode::TokenInvalid,
                    "Invalid token format"
                });
            }

            TokenParts parts;
            parts.header_b64 = token.substr(0, first_dot);
            parts.payload_b64 = token.substr(first_dot + 1, second_dot - first_dot - 1);
            parts.signature_b64 = token.substr(second_dot + 1);

            // Decode header
            auto header_result = base64url_decode_string(parts.header_b64);
            if (!header_result.has_value()) {
                return make_error<TokenParts>(header_result.error());
            }
            parts.header_json = *header_result;

            // Decode payload
            auto payload_result = base64url_decode_string(parts.payload_b64);
            if (!payload_result.has_value()) {
                return make_error<TokenParts>(payload_result.error());
            }
            parts.payload_json = *payload_result;

            return parts;
        }

        // ============================================================================
        // Step 4: Validate Algorithm
        // ============================================================================

        Result<void> TokenValidator::validate_algorithm(const std::string &header_json) const {
            try {
                json header = json::parse(header_json);

                if (!header.contains("alg")) {
                    return make_void_error(Error{
                        ErrorCode::InvalidTokenFormat,
                        "Token header missing 'alg' claim"
                    });
                }

                std::string alg = header["alg"];
                if (alg != "RS256" && alg != "ES256") {
                    return make_void_error(Error{
                        ErrorCode::UnsupportedAlgorithm,
                        "Unsupported algorithm: " + alg + ". Supported: RS256, ES256"
                    });
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token header JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Step 5: Get Signing Key
        // ============================================================================

        Result<std::string> TokenValidator::get_signing_key(const std::string &header_json) const {
            try {
                json header = json::parse(header_json);

                if (!header.contains("kid")) {
                    return make_error<std::string>(Error{
                        ErrorCode::InvalidTokenFormat,
                        "Token header missing 'kid' claim"
                    });
                }

                std::string kid = header["kid"];
                return jwks_client_->get_key(kid);
            } catch (const json::exception &e) {
                return make_error<std::string>(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token header JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Step 6: Verify Signature
        // ============================================================================

        Result<void> TokenValidator::verify_signature(
            const std::string &token,
            const std::string &public_key_pem
        ) const {
            // Split token into signing input and signature
            size_t last_dot = token.rfind('.');
            if (last_dot == std::string::npos) {
                return make_void_error(Error{
                    ErrorCode::TokenInvalid,
                    "Invalid token format"
                });
            }

            std::string signing_input = token.substr(0, last_dot);
            std::string signature_b64 = token.substr(last_dot + 1);

            // Decode signature
            auto sig_result = base64url_decode_string(signature_b64);
            if (!sig_result.has_value()) {
                return make_void_error(sig_result.error());
            }

            // Parse public key
            BIO *bio = BIO_new_mem_buf(public_key_pem.c_str(), static_cast<int>(public_key_pem.length()));
            EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);

            if (!pkey) {
                return make_void_error(Error{
                    ErrorCode::TokenValidationFailed,
                    "Failed to parse public key"
                });
            }

            // Create verification context
            EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
            if (!md_ctx) {
                EVP_PKEY_free(pkey);
                return make_void_error(Error{
                    ErrorCode::TokenValidationFailed,
                    "Failed to create verification context"
                });
            }

            // Initialize verification with SHA-256
            if (EVP_DigestVerifyInit(md_ctx, nullptr, EVP_sha256(), nullptr, pkey) != 1) {
                EVP_MD_CTX_free(md_ctx);
                EVP_PKEY_free(pkey);
                return make_void_error(Error{
                    ErrorCode::TokenValidationFailed,
                    "Failed to initialize verification"
                });
            }

            // Verify signature
            int verify_result = EVP_DigestVerify(
                md_ctx,
                reinterpret_cast<const unsigned char *>(sig_result->data()),
                sig_result->length(),
                reinterpret_cast<const unsigned char *>(signing_input.data()),
                signing_input.length()
            );

            EVP_MD_CTX_free(md_ctx);
            EVP_PKEY_free(pkey);

            if (verify_result != 1) {
                return make_void_error(Error{
                    ErrorCode::TokenSignatureInvalid,
                    "Token signature verification failed"
                });
            }

            return make_void_result();
        }

        // ============================================================================
        // Step 7: Validate Issuer
        // ============================================================================

        Result<void> TokenValidator::validate_issuer(const std::string &payload_json) const {
            try {
                json payload = json::parse(payload_json);

                if (!payload.contains("iss")) {
                    return make_void_error(Error{
                        ErrorCode::IssuerMismatch,
                        "Token payload missing 'iss' claim"
                    });
                }

                std::string iss = payload["iss"];
                if (iss != config_.issuer) {
                    return make_void_error(Error{
                        ErrorCode::IssuerMismatch,
                        "Token issuer mismatch. Expected: " + config_.issuer + ", Got: " + iss
                    });
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token payload JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Step 8: Validate Audience
        // ============================================================================

        Result<void> TokenValidator::validate_audience(const std::string &payload_json) const {
            try {
                json payload = json::parse(payload_json);

                if (!payload.contains("aud")) {
                    return make_void_error(Error{
                        ErrorCode::AudienceMismatch,
                        "Token payload missing 'aud' claim"
                    });
                }

                // Audience can be a string or array
                bool audience_match = false;

                if (payload["aud"].is_string()) {
                    std::string aud = payload["aud"];
                    audience_match = (aud == config_.audience);
                } else if (payload["aud"].is_array()) {
                    for (const auto &aud: payload["aud"]) {
                        if (aud.is_string() && aud == config_.audience) {
                            audience_match = true;
                            break;
                        }
                    }
                }

                if (!audience_match) {
                    return make_void_error(Error{
                        ErrorCode::AudienceMismatch,
                        "Token audience mismatch"
                    });
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token payload JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Step 9: Validate Expiry
        // ============================================================================

        Result<void> TokenValidator::validate_expiry(const std::string &payload_json) const {
            try {
                json payload = json::parse(payload_json);

                if (!payload.contains("exp")) {
                    return make_void_error(Error{
                        ErrorCode::TokenExpired,
                        "Token payload missing 'exp' claim"
                    });
                }

                int64_t exp = payload["exp"];
                auto now = std::chrono::system_clock::now();
                auto now_seconds = std::chrono::duration_cast<std::chrono::seconds>(
                    now.time_since_epoch()
                ).count();

                // Allow clock skew tolerance (§2.2: 30-second clock skew tolerance)
                if (exp < now_seconds - config_.clock_skew_seconds) {
                    return make_void_error(Error{
                        ErrorCode::TokenExpired,
                        "Token has expired"
                    });
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token payload JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Step 7: Validate Issued-At (§2.2 step 7)
        // ============================================================================

        Result<void> TokenValidator::validate_issued_at(const std::string &payload_json) const {
            try {
                json payload = json::parse(payload_json);

                if (!payload.contains("iat")) {
                    // iat is recommended but not always present; skip if missing
                    return make_void_result();
                }

                int64_t iat = payload["iat"];
                auto now = std::chrono::system_clock::now();
                auto now_seconds = std::chrono::duration_cast<std::chrono::seconds>(
                    now.time_since_epoch()
                ).count();

                // Token must not be older than max_token_age_seconds (default 10 min)
                if (iat < now_seconds - config_.max_token_age_seconds) {
                    return make_void_error(Error{
                        ErrorCode::TokenTooOld,
                        "Token issued-at is too old (max age: "
                        + std::to_string(config_.max_token_age_seconds) + "s)"
                    });
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token payload JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Step 8: Validate Nonce (§2.2 step 8)
        // ============================================================================

        Result<void> TokenValidator::validate_nonce(
            const std::string &payload_json,
            const std::string &expected_nonce
        ) const {
            try {
                json payload = json::parse(payload_json);

                if (!payload.contains("nonce")) {
                    return make_void_error(Error{
                        ErrorCode::NonceMismatch,
                        "Token payload missing 'nonce' claim"
                    });
                }

                std::string nonce = payload["nonce"];
                if (nonce != expected_nonce) {
                    return make_void_error(Error{
                        ErrorCode::NonceMismatch,
                        "Token nonce mismatch"
                    });
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token payload JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Step 9: Validate Subject (§2.2 step 9)
        // ============================================================================

        Result<void> TokenValidator::validate_subject(const std::string &payload_json) const {
            try {
                json payload = json::parse(payload_json);

                if (!payload.contains("sub")) {
                    return make_void_error(Error{
                        ErrorCode::MissingSubject,
                        "Token payload missing 'sub' claim"
                    });
                }

                std::string sub = payload["sub"];
                if (sub.empty()) {
                    return make_void_error(Error{
                        ErrorCode::MissingSubject,
                        "Token 'sub' claim is empty"
                    });
                }

                return make_void_result();
            } catch (const json::exception &e) {
                return make_void_error(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token payload JSON: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Extract Identity
        // ============================================================================

        Result<Identity> TokenValidator::extract_identity(const std::string &payload_json) const {
            try {
                json payload = json::parse(payload_json);

                Identity identity;

                // Subject (already validated in step 9, but extract it)
                identity.sub = payload["sub"];

                // Email (optional but recommended)
                if (payload.contains("email")) {
                    identity.email = payload["email"];
                } else if (config_.require_email) {
                    return make_error<Identity>(Error{
                        ErrorCode::TokenMissingClaims,
                        "Token payload missing required 'email' claim"
                    });
                }

                // Email verified
                if (payload.contains("email_verified")) {
                    identity.email_verified = payload["email_verified"];
                }

                // Name
                if (payload.contains("name")) {
                    identity.name = payload["name"];
                }

                // Preferred username
                if (payload.contains("preferred_username")) {
                    identity.preferred_username = payload["preferred_username"];
                }

                // Groups
                if (payload.contains("groups") && payload["groups"].is_array()) {
                    for (const auto &group: payload["groups"]) {
                        if (group.is_string()) {
                            identity.groups.push_back(group);
                        }
                    }
                } else if (config_.require_groups) {
                    return make_error<Identity>(Error{
                        ErrorCode::TokenMissingClaims,
                        "Token payload missing required 'groups' claim"
                    });
                }

                return identity;
            } catch (const json::exception &e) {
                return make_error<Identity>(Error{
                    ErrorCode::InvalidTokenFormat,
                    std::string("Invalid token payload JSON: ") + e.what()
                });
            }
        }
    } // namespace identity
} // namespace zatnett