#pragma once

#include <string>
#include <cstdint>

namespace zatnett {
    /**
 * @brief Error codes for all Zatnett modules
 *
 * Error codes are organized by module ranges:
 * - 0-99: General errors
 * - 100-199: Configuration errors
 * - 200-299: Crypto/certificate errors
 * - 300-399: Identity/authentication errors
 * - 400-499: Policy/authorization errors
 * - 500-599: Session errors
 * - 600-699: Network/tunnel errors
 */
    enum class ErrorCode : uint16_t {
        // Success
        Success = 0,

        // General errors (1-99)
        Unknown = 1,
        InvalidArgument = 2,
        NotFound = 3,
        AlreadyExists = 4,
        PermissionDenied = 5,
        IOError = 6,
        Timeout = 7,
        Cancelled = 8,
        InternalError = 9,

        // Configuration errors (100-199)
        ConfigLoadFailed = 100,
        ConfigValidationFailed = 101,
        ConfigParseError = 102,
        ConfigFileNotFound = 103,
        ConfigInvalidValue = 104,
        ConfigMissingRequired = 105,
        ConfigHotReloadFailed = 106,

        // Crypto/certificate errors (200-299)
        CryptoInitializationFailed = 200,
        CertificateGenerationFailed = 201,
        CertificateRevocationFailed = 202,
        CertificateValidationFailed = 203,
        EncryptionFailed = 204,
        DecryptionFailed = 205,
        KeyDerivationFailed = 206,
        KeyGenerationFailed = 207,
        CSRValidationFailed = 208,
        CRLGenerationFailed = 209,
        CACertificateNotFound = 210,
        RootKeyNotFound = 211,
        RootKeyDecryptionFailed = 212,

        // Identity/authentication errors (300-399)
        TokenInvalid = 300,
        TokenExpired = 301,
        TokenSignatureInvalid = 302,
        TokenMissingClaims = 303,
        JwksFetchFailed = 304,
        JWKSFetchFailed = JwksFetchFailed,
        JwksCacheExpired = 305,
        JWKSParseFailed = JwksCacheExpired,
        JwksKeyNotFound = 306,
        JWKSKeyNotFound = JwksKeyNotFound,
        InvalidTokenFormat = 307,
        UnsupportedAlgorithm = 308,
        IssuerMismatch = 309,
        AudienceMismatch = 310,
        TokenTooOld = 311,
        MissingSubject = 312,
        NonceMismatch = 313,
        AuthenticationFailed = 314,
        TokenValidationFailed = 315,

        // Policy/authorization errors (400-499)
        PolicyLoadFailed = 400,
        PolicyEvaluationFailed = 401,
        PolicyDenied = 402,
        PolicyRuleNotFound = 403,
        PolicyInvalidRule = 404,
        PolicyHotReloadFailed = 405,
        PolicyNoMatchingRule = 406,

        // Session errors (500-599)
        SessionNotFound = 500,
        SessionExpired = 501,
        SessionRevoked = 502,
        SessionLimitExceeded = 503,
        SessionCreationFailed = 504,
        SessionRevalidationFailed = 505,

        // Network/tunnel errors (600-699)
        TunnelEstablishmentFailed = 600,
        TLSHandshakeFailed = 601,
        ConnectionReset = 602,
        ConnectionTimeout = 603,
        ProxyFailed = 604,
        BackendUnreachable = 605,

        // Security errors (700-799)
        RateLimitExceeded = 700, ///< Request exceeded rate limit
        IPBlocked = 701, ///< IP address is blocked
        NonceReuse = 702, ///< Nonce has already been used (replay attack)
        NonceExpired = 703, ///< Nonce has expired
        ResourceExhausted = 704, ///< System resources exhausted
        AbuseDetected = 705, ///< Abuse pattern detected
        SecurityViolation = 706, ///< General security violation
        SuspiciousActivity = 707, ///< Suspicious activity detected
        ConnectionLimitReached = 708, ///< Connection limit reached
        AuthRateLimited = 709 ///< Authentication rate limited
    };

    /**
 * @brief Error structure with code, message, and context
 */
    struct Error {
        ErrorCode code;
        std::string message;
        std::string context; // Additional context (file, line, operation, etc.)

        Error(ErrorCode c, std::string msg, std::string ctx = "")
            : code(c), message(std::move(msg)), context(std::move(ctx)) {
        }

        /**
     * @brief Check if this represents an error (non-success)
     */
        explicit operator bool() const noexcept {
            return code != ErrorCode::Success;
        }

        /**
     * @brief Convert error to string representation
     */
        std::string to_string() const;

        /**
     * @brief Get error category name
     */
        const char *category() const noexcept;

        /**
     * @brief Get error code name
     */
        const char *code_name() const noexcept;
    };

    /**
 * @brief Helper to create an Error with file/line context
 */
#define ZATNETT_ERROR(code, message) \
    zatnett::Error(code, message, std::string(__FILE__) + ":" + std::to_string(__LINE__))

    /**
 * @brief Helper to create an Error with custom context
 */
#define ZATNETT_ERROR_CTX(code, message, ctx) \
    zatnett::Error(code, message, std::string(ctx) + " (" + __FILE__ + ":" + std::to_string(__LINE__) + ")")
} // namespace zatnett