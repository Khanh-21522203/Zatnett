#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/secure_string.hpp"
#include "common/types.hpp"
#include <memory>
#include <string>
#include <vector>
#include <chrono>

// Forward declarations to avoid exposing OpenSSL headers
typedef struct x509_st X509;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct X509_crl_st X509_CRL;
typedef struct X509_req_st X509_REQ;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct bignum_st BIGNUM;

namespace zatnett {
    namespace crypto {
        // ============================================================================
        // Custom Deleters for OpenSSL Types
        // ============================================================================

        struct X509Deleter {
            void operator()(X509 *ptr) const;
        };

        struct EVPKeyDeleter {
            void operator()(EVP_PKEY *ptr) const;
        };

        struct CRLDeleter {
            void operator()(X509_CRL *ptr) const;
        };

        struct CSRDeleter {
            void operator()(X509_REQ *ptr) const;
        };

        struct SSLCtxDeleter {
            void operator()(SSL_CTX *ptr) const;
        };

        struct BIGNUMDeleter {
            void operator()(BIGNUM *ptr) const;
        };

        // ============================================================================
        // RAII Wrappers
        // ============================================================================

        using X509Ptr = std::unique_ptr<X509, X509Deleter>;
        using EVPKeyPtr = std::unique_ptr<EVP_PKEY, EVPKeyDeleter>;
        using CRLPtr = std::unique_ptr<X509_CRL, CRLDeleter>;
        using CSRPtr = std::unique_ptr<X509_REQ, CSRDeleter>;
        using SSLCtxPtr = std::unique_ptr<SSL_CTX, SSLCtxDeleter>;
        using BIGNUMPtr = std::unique_ptr<BIGNUM, BIGNUMDeleter>;

        // ============================================================================
        // Key Generation
        // ============================================================================

        /**
 * @brief Generate an EC key pair
 *
 * @param curve_nid OpenSSL curve NID (e.g., NID_X9_62_prime256v1 for P-256)
 * @return Result<EVPKeyPtr> Generated key pair
 */
        Result<EVPKeyPtr> generate_ec_key(int curve_nid);

        /**
 * @brief Generate P-256 key pair (for client/gateway certificates)
 */
        Result<EVPKeyPtr> generate_p256_key();

        /**
 * @brief Generate P-384 key pair (for root CA)
 */
        Result<EVPKeyPtr> generate_p384_key();

        // ============================================================================
        // Certificate Operations
        // ============================================================================

        /**
 * @brief Certificate subject/issuer information
 */
        struct CertificateInfo {
            std::string common_name; // CN
            std::string organization; // O
            std::string country; // C
            std::string subject_alt_name; // SAN (URI format for identity)
        };

        /**
 * @brief Create a self-signed root CA certificate
 *
 * @param key CA private key
 * @param info Subject information
 * @param validity_days Certificate validity period in days
 * @return Result<X509Ptr> Generated certificate
 */
        Result<X509Ptr> create_root_certificate(
            EVP_PKEY *key,
            const CertificateInfo &info,
            int validity_days
        );

        /**
 * @brief Create a certificate signed by CA
 *
 * @param csr Certificate signing request
 * @param ca_cert CA certificate
 * @param ca_key CA private key
 * @param validity_seconds Certificate validity period in seconds
 * @return Result<X509Ptr> Signed certificate
 */
        Result<X509Ptr> sign_certificate(
            X509_REQ *csr,
            X509 *ca_cert,
            EVP_PKEY *ca_key,
            int validity_seconds
        );

        /**
 * @brief Create a Certificate Signing Request (CSR)
 *
 * @param key Client/gateway private key
 * @param info Subject information
 * @return Result<CSRPtr> Generated CSR
 */
        Result<CSRPtr> create_csr(
            EVP_PKEY *key,
            const CertificateInfo &info
        );

        /**
 * @brief Validate a CSR
 *
 * @param csr Certificate signing request
 * @param expected_san Expected subject alternative name (optional)
 * @return Result<void> Success or error
 */
        Result<void> validate_csr(
            X509_REQ *csr,
            const std::string &expected_san = ""
        );

        // ============================================================================
        // Certificate Revocation List (CRL)
        // ============================================================================

        /**
 * @brief Create an empty CRL
 *
 * @param ca_cert CA certificate
 * @param ca_key CA private key
 * @param validity_hours CRL validity period in hours
 * @return Result<CRLPtr> Generated CRL
 */
        Result<CRLPtr> create_crl(
            X509 *ca_cert,
            EVP_PKEY *ca_key,
            int validity_hours
        );

        /**
 * @brief Revoke a certificate (add to CRL)
 *
 * @param crl CRL to update
 * @param cert Certificate to revoke
 * @param ca_key CA private key for signing
 * @return Result<void> Success or error
 */
        Result<void> revoke_certificate(
            X509_CRL *crl,
            X509 *cert,
            EVP_PKEY *ca_key
        );

        /**
 * @brief Check if a certificate is revoked
 *
 * @param crl CRL to check
 * @param cert Certificate to verify
 * @return bool True if revoked
 */
        bool is_certificate_revoked(X509_CRL *crl, X509 *cert);

        // ============================================================================
        // Certificate Serialization
        // ============================================================================

        /**
 * @brief Serialize certificate to PEM format
 *
 * @param cert Certificate to serialize
 * @return Result<std::string> PEM-encoded certificate
 */
        Result<std::string> certificate_to_pem(X509 *cert);

        /**
 * @brief Parse certificate from PEM format
 *
 * @param pem PEM-encoded certificate
 * @return Result<X509Ptr> Parsed certificate
 */
        Result<X509Ptr> certificate_from_pem(const std::string &pem);

        /**
 * @brief Serialize private key to PEM format (encrypted)
 *
 * @param key Private key to serialize
 * @param password Encryption password
 * @return Result<std::string> PEM-encoded encrypted key
 */
        Result<std::string> private_key_to_encrypted_pem(
            EVP_PKEY *key,
            const SecureString &password
        );

        /**
 * @brief Parse private key from encrypted PEM
 *
 * @param pem PEM-encoded encrypted key
 * @param password Decryption password
 * @return Result<EVPKeyPtr> Parsed private key
 */
        Result<EVPKeyPtr> private_key_from_encrypted_pem(
            const std::string &pem,
            const SecureString &password
        );

        /**
 * @brief Serialize CRL to PEM format
 *
 * @param crl CRL to serialize
 * @return Result<std::string> PEM-encoded CRL
 */
        Result<std::string> crl_to_pem(X509_CRL *crl);

        /**
 * @brief Parse CRL from PEM format
 *
 * @param pem PEM-encoded CRL
 * @return Result<CRLPtr> Parsed CRL
 */
        Result<CRLPtr> crl_from_pem(const std::string &pem);

        // ============================================================================
        // Certificate Information Extraction
        // ============================================================================

        /**
 * @brief Get certificate serial number
 *
 * @param cert Certificate
 * @return Result<CertificateSerial> Serial number
 */
        Result<CertificateSerial> get_certificate_serial(X509 *cert);

        /**
 * @brief Get certificate expiry time
 *
 * @param cert Certificate
 * @return Result<TimePoint> Expiry timestamp
 */
        Result<TimePoint> get_certificate_expiry(X509 *cert);

        /**
 * @brief Check if certificate is expired
 *
 * @param cert Certificate
 * @return bool True if expired
 */
        bool is_certificate_expired(X509 *cert);

        /**
 * @brief Get certificate subject alternative name (SAN)
 *
 * @param cert Certificate
 * @return Result<std::string> SAN value (empty if not present)
 */
        Result<std::string> get_certificate_san(X509 *cert);

        /**
 * @brief Verify certificate against CA
 *
 * @param cert Certificate to verify
 * @param ca_cert CA certificate
 * @return Result<void> Success if valid
 */
        Result<void> verify_certificate(X509 *cert, X509 *ca_cert);

        // ============================================================================
        // Random Number Generation
        // ============================================================================

        /**
 * @brief Generate cryptographically secure random bytes
 *
 * @param count Number of bytes to generate
 * @return Result<SecureBuffer> Random bytes
 */
        Result<SecureBuffer> generate_random_bytes(size_t count);

        /**
 * @brief Generate a random serial number for certificates
 *
 * @return Result<BIGNUMPtr> Random serial number
 */
        Result<BIGNUMPtr> generate_random_serial();

        // ============================================================================
        // Hashing
        // ============================================================================

        /**
 * @brief Compute SHA-256 hash
 *
 * @param data Input data
 * @return Result<SecureBuffer> Hash output (32 bytes)
 */
        Result<SecureBuffer> sha256_hash(const SecureBuffer &data);

        /**
 * @brief Compute SHA-384 hash
 *
 * @param data Input data
 * @return Result<SecureBuffer> Hash output (48 bytes)
 */
        Result<SecureBuffer> sha384_hash(const SecureBuffer &data);
    } // namespace crypto
} // namespace zatnett