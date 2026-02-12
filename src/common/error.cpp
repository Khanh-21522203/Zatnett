#include "common/error.hpp"
#include <sstream>

namespace zatnett {
    std::string Error::to_string() const {
        std::ostringstream oss;
        oss << "[" << category() << "] " << code_name() << ": " << message;
        if (!context.empty()) {
            oss << " (context: " << context << ")";
        }
        return oss.str();
    }

    const char *Error::category() const noexcept {
        const auto code_val = static_cast<uint16_t>(code);

        if (code_val == 0) return "Success";
        if (code_val >= 1 && code_val <= 99) return "General";
        if (code_val >= 100 && code_val <= 199) return "Configuration";
        if (code_val >= 200 && code_val <= 299) return "Crypto";
        if (code_val >= 300 && code_val <= 399) return "Identity";
        if (code_val >= 400 && code_val <= 499) return "Policy";
        if (code_val >= 500 && code_val <= 599) return "Session";
        if (code_val >= 600 && code_val <= 699) return "Network";
        if (code_val >= 700 && code_val <= 799) return "Security";

        return "Unknown";
    }

    const char *Error::code_name() const noexcept {
        switch (code) {
            case ErrorCode::Success: return "Success";

            // General errors
            case ErrorCode::Unknown: return "Unknown";
            case ErrorCode::InvalidArgument: return "InvalidArgument";
            case ErrorCode::NotFound: return "NotFound";
            case ErrorCode::AlreadyExists: return "AlreadyExists";
            case ErrorCode::PermissionDenied: return "PermissionDenied";
            case ErrorCode::IOError: return "IOError";
            case ErrorCode::Timeout: return "Timeout";
            case ErrorCode::Cancelled: return "Cancelled";
            case ErrorCode::InternalError: return "InternalError";

            // Configuration errors
            case ErrorCode::ConfigLoadFailed: return "ConfigLoadFailed";
            case ErrorCode::ConfigValidationFailed: return "ConfigValidationFailed";
            case ErrorCode::ConfigParseError: return "ConfigParseError";
            case ErrorCode::ConfigFileNotFound: return "ConfigFileNotFound";
            case ErrorCode::ConfigInvalidValue: return "ConfigInvalidValue";
            case ErrorCode::ConfigMissingRequired: return "ConfigMissingRequired";
            case ErrorCode::ConfigHotReloadFailed: return "ConfigHotReloadFailed";

            // Crypto/certificate errors
            case ErrorCode::CryptoInitializationFailed: return "CryptoInitializationFailed";
            case ErrorCode::CertificateGenerationFailed: return "CertificateGenerationFailed";
            case ErrorCode::CertificateRevocationFailed: return "CertificateRevocationFailed";
            case ErrorCode::CertificateValidationFailed: return "CertificateValidationFailed";
            case ErrorCode::EncryptionFailed: return "EncryptionFailed";
            case ErrorCode::DecryptionFailed: return "DecryptionFailed";
            case ErrorCode::KeyDerivationFailed: return "KeyDerivationFailed";
            case ErrorCode::KeyGenerationFailed: return "KeyGenerationFailed";
            case ErrorCode::CSRValidationFailed: return "CSRValidationFailed";
            case ErrorCode::CRLGenerationFailed: return "CRLGenerationFailed";
            case ErrorCode::CACertificateNotFound: return "CACertificateNotFound";
            case ErrorCode::RootKeyNotFound: return "RootKeyNotFound";
            case ErrorCode::RootKeyDecryptionFailed: return "RootKeyDecryptionFailed";

            // Identity/authentication errors
            case ErrorCode::TokenInvalid: return "TokenInvalid";
            case ErrorCode::TokenExpired: return "TokenExpired";
            case ErrorCode::TokenSignatureInvalid: return "TokenSignatureInvalid";
            case ErrorCode::TokenMissingClaims: return "TokenMissingClaims";
            case ErrorCode::JwksFetchFailed: return "JwksFetchFailed";
            case ErrorCode::JwksCacheExpired: return "JwksCacheExpired";
            case ErrorCode::JwksKeyNotFound: return "JwksKeyNotFound";
            case ErrorCode::InvalidTokenFormat: return "InvalidTokenFormat";
            case ErrorCode::UnsupportedAlgorithm: return "UnsupportedAlgorithm";
            case ErrorCode::IssuerMismatch: return "IssuerMismatch";
            case ErrorCode::AudienceMismatch: return "AudienceMismatch";
            case ErrorCode::TokenTooOld: return "TokenTooOld";
            case ErrorCode::MissingSubject: return "MissingSubject";
            case ErrorCode::NonceMismatch: return "NonceMismatch";
            case ErrorCode::AuthenticationFailed: return "AuthenticationFailed";

            // Policy/authorization errors
            case ErrorCode::PolicyLoadFailed: return "PolicyLoadFailed";
            case ErrorCode::PolicyEvaluationFailed: return "PolicyEvaluationFailed";
            case ErrorCode::PolicyDenied: return "PolicyDenied";
            case ErrorCode::PolicyRuleNotFound: return "PolicyRuleNotFound";
            case ErrorCode::PolicyInvalidRule: return "PolicyInvalidRule";
            case ErrorCode::PolicyHotReloadFailed: return "PolicyHotReloadFailed";
            case ErrorCode::PolicyNoMatchingRule: return "PolicyNoMatchingRule";

            // Session errors
            case ErrorCode::SessionNotFound: return "SessionNotFound";
            case ErrorCode::SessionExpired: return "SessionExpired";
            case ErrorCode::SessionRevoked: return "SessionRevoked";
            case ErrorCode::SessionLimitExceeded: return "SessionLimitExceeded";
            case ErrorCode::SessionCreationFailed: return "SessionCreationFailed";
            case ErrorCode::SessionRevalidationFailed: return "SessionRevalidationFailed";

            // Network/tunnel errors
            case ErrorCode::TunnelEstablishmentFailed: return "TunnelEstablishmentFailed";
            case ErrorCode::TLSHandshakeFailed: return "TLSHandshakeFailed";
            case ErrorCode::ConnectionReset: return "ConnectionReset";
            case ErrorCode::ConnectionTimeout: return "ConnectionTimeout";
            case ErrorCode::ProxyFailed: return "ProxyFailed";
            case ErrorCode::BackendUnreachable: return "BackendUnreachable";

            // Security errors
            case ErrorCode::RateLimitExceeded: return "RateLimitExceeded";
            case ErrorCode::IPBlocked: return "IPBlocked";
            case ErrorCode::NonceReuse: return "NonceReuse";
            case ErrorCode::NonceExpired: return "NonceExpired";
            case ErrorCode::ResourceExhausted: return "ResourceExhausted";
            case ErrorCode::AbuseDetected: return "AbuseDetected";
            case ErrorCode::SecurityViolation: return "SecurityViolation";
            case ErrorCode::SuspiciousActivity: return "SuspiciousActivity";
            case ErrorCode::ConnectionLimitReached: return "ConnectionLimitReached";
            case ErrorCode::AuthRateLimited: return "AuthRateLimited";

            default: return "UnknownErrorCode";
        }
    }
} // namespace zatnett
