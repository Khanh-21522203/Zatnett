#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/secure_string.hpp"
#include "common/types.hpp"
#include "openssl_wrapper.hpp"
#include <string>
#include <memory>
#include <chrono>

namespace zatnett {
    namespace crypto {
        /**
         * @brief Certificate Authority Manager
         *
         * Manages internal CA for issuing short-lived client and gateway certificates.
         * Implements the control-plane.md specification for certificate management.
         */
        class CertificateAuthority {
        public:
            /**
             * @brief CA configuration
             */
            struct Config {
                std::string common_name = "Zatnett Root CA";
                std::string organization = "Zatnett";
                std::string country = "US";

                int root_cert_validity_days = 3650; // 10 years
                int gateway_cert_validity_hours = 24; // 24 hours
                int client_cert_validity_seconds = 3600; // 1 hour

                int crl_validity_hours = 24; // CRL valid for 24 hours
            };

            /**
             * @brief Construct CA with existing keys (loaded from storage)
             *
             * @param root_cert_pem PEM-encoded root certificate
             * @param root_key_pem Encrypted PEM-encoded root private key
             * @param key_password Password to decrypt root key
             */
            static Result<std::unique_ptr<CertificateAuthority> > load(
                const std::string &root_cert_pem,
                const std::string &root_key_pem,
                const SecureString &key_password,
                const Config &config
            );

            /**
             * @brief Create a new CA (generates new root key pair)
             *
             * @param key_password Password to encrypt root key
             * @param config CA configuration
             */
            static Result<std::unique_ptr<CertificateAuthority> > create(
                const SecureString &key_password,
                const Config &config
            );

            // Non-copyable, non-movable
            CertificateAuthority(const CertificateAuthority &) = delete;

            CertificateAuthority &operator=(const CertificateAuthority &) = delete;

            ~CertificateAuthority();

            // ========================================================================
            // Root CA Operations
            // ========================================================================

            /**
             * @brief Get root certificate in PEM format
             */
            std::string get_root_certificate_pem() const;

            /**
             * @brief Get encrypted root private key in PEM format
             *
             * @param password Password for encryption
             */
            Result<std::string> export_root_key(const SecureString &password) const;

            // ========================================================================
            // Client Certificate Operations
            // ========================================================================

            /**
             * @brief Issue a client certificate
             *
             * This implements the certificate issuance flow from control-plane.md §4.5:
             * 1. Client generates key pair locally
             * 2. Client sends CSR
             * 3. CA validates CSR
             * 4. CA signs certificate with identity in SAN
             *
             * @param csr_pem PEM-encoded Certificate Signing Request
             * @param identity Authenticated user identity (embedded in SAN)
             * @return Result<std::string> PEM-encoded signed certificate
             */
            Result<std::string> issue_client_certificate(
                const std::string &csr_pem,
                const Identity &identity
            );

            /**
             * @brief Revoke a client certificate
             *
             * @param serial Serial number of certificate to revoke
             * @return Result<void> Success or error
             */
            Result<void> revoke_client_certificate(const CertificateSerial &serial);

            // ========================================================================
            // Gateway Certificate Operations
            // ========================================================================

            /**
             * @brief Issue or renew gateway certificate
             *
             * @param csr_pem PEM-encoded CSR
             * @param gateway_name Gateway hostname/FQDN
             * @return Result<std::string> PEM-encoded signed certificate
             */
            Result<std::string> issue_gateway_certificate(
                const std::string &csr_pem,
                const std::string &gateway_name
            );

            /**
             * @brief Revoke a gateway certificate
             */
            Result<void> revoke_gateway_certificate(const CertificateSerial &serial);

            // ========================================================================
            // Certificate Revocation List (CRL)
            // ========================================================================

            /**
             * @brief Get current CRL in PEM format
             *
             * The CRL is automatically updated when certificates are revoked.
             */
            std::string get_crl_pem() const;

            /**
             * @brief Regenerate CRL (extends validity)
             */
            Result<void> regenerate_crl();

            /**
             * @brief Check if a certificate is revoked
             *
             * @param cert_pem PEM-encoded certificate
             * @return bool True if revoked
             */
            bool is_revoked(const std::string &cert_pem) const;

            /**
             * @brief Check if a certificate is revoked by serial
             */
            bool is_revoked_by_serial(const CertificateSerial &serial) const;

            // ========================================================================
            // Certificate Validation
            // ========================================================================

            /**
             * @brief Validate a certificate against the CA
             *
             * Checks:
             * - Signed by this CA
             * - Not expired
             * - Not revoked
             *
             * @param cert_pem PEM-encoded certificate
             * @return Result<void> Success if valid
             */
            Result<void> validate_certificate(const std::string &cert_pem) const;

            /**
             * @brief Extract identity from client certificate
             *
             * @param cert_pem PEM-encoded certificate
             * @return Result<std::string> Identity from SAN (zatnett://identity/{sub})
             */
            Result<std::string> extract_identity(const std::string &cert_pem) const;

            /**
             * @brief Get certificate expiry time
             */
            Result<TimePoint> get_certificate_expiry(const std::string &cert_pem) const;

            /**
             * @brief Check if certificate needs renewal
             *
             * @param cert_pem PEM-encoded certificate
             * @param renewal_window_seconds Time before expiry to renew
             * @return bool True if renewal needed
             */
            bool needs_renewal(
                const std::string &cert_pem,
                int renewal_window_seconds
            ) const;

            // ========================================================================
            // Statistics and Monitoring
            // ========================================================================

            /**
             * @brief Get number of revoked certificates
             */
            size_t revoked_count() const;

            /**
             * @brief Get CA configuration
             */
            const Config &get_config() const { return config_; }

            CertificateAuthority(
                X509Ptr root_cert,
                EVPKeyPtr root_key,
                CRLPtr crl,
                const Config &config
            );

        private:
            // Update internal CRL after revocation
            Result<void> update_crl_after_revocation(X509 *cert);

            Config config_;
            X509Ptr root_cert_;
            EVPKeyPtr root_key_;
            CRLPtr crl_;
        };
    } // namespace crypto
} // namespace zatnett
