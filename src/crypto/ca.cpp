#include "crypto/ca.hpp"
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <memory>
#include <vector>
#include <sstream>
#include <iomanip>
#include <chrono>

namespace zatnett {
    namespace crypto {
        // ============================================================================
        // Factory Methods
        // ============================================================================

        Result<std::unique_ptr<CertificateAuthority> > CertificateAuthority::load(
            const std::string &root_cert_pem,
            const std::string &root_key_pem,
            const SecureString &key_password,
            const Config &config
        ) {
            // Parse root certificate
            auto cert_result = certificate_from_pem(root_cert_pem);
            if (!cert_result.has_value()) {
                return make_error<std::unique_ptr<CertificateAuthority> >(cert_result.error());
            }

            // Decrypt and parse root key
            auto key_result = private_key_from_encrypted_pem(root_key_pem, key_password);
            if (!key_result.has_value()) {
                return make_error<std::unique_ptr<CertificateAuthority> >(key_result.error());
            }

            // Create initial CRL
            auto crl_result = create_crl(cert_result->get(), key_result->get(), config.crl_validity_hours);
            if (!crl_result.has_value()) {
                return make_error<std::unique_ptr<CertificateAuthority> >(crl_result.error());
            }

            return std::make_unique<CertificateAuthority>(
                std::move(*cert_result),
                std::move(*key_result),
                std::move(*crl_result),
                config
            );
        }

        Result<std::unique_ptr<CertificateAuthority> > CertificateAuthority::create(
            const SecureString &key_password,
            const Config &config
        ) {
            // Generate P-384 key for root CA
            auto key_result = generate_p384_key();
            if (!key_result.has_value()) {
                return make_error<std::unique_ptr<CertificateAuthority> >(key_result.error());
            }

            // Create certificate info
            CertificateInfo cert_info;
            cert_info.common_name = config.common_name;
            cert_info.organization = config.organization;
            cert_info.country = config.country;

            // Create self-signed root certificate
            auto cert_result = create_root_certificate(
                key_result->get(),
                cert_info,
                config.root_cert_validity_days
            );
            if (!cert_result.has_value()) {
                return make_error<std::unique_ptr<CertificateAuthority> >(cert_result.error());
            }

            // Create initial CRL
            auto crl_result = create_crl(cert_result->get(), key_result->get(), config.crl_validity_hours);
            if (!crl_result.has_value()) {
                return make_error<std::unique_ptr<CertificateAuthority> >(crl_result.error());
            }

            return std::make_unique<CertificateAuthority>(
                std::move(*cert_result),
                std::move(*key_result),
                std::move(*crl_result),
                config
            );
        }

        // ============================================================================
        // Constructor / Destructor
        // ============================================================================

        CertificateAuthority::CertificateAuthority(
            X509Ptr root_cert,
            EVPKeyPtr root_key,
            CRLPtr crl,
            const Config &config
        )
            : config_(config)
              , root_cert_(std::move(root_cert))
              , root_key_(std::move(root_key))
              , crl_(std::move(crl)) {
        }

        CertificateAuthority::~CertificateAuthority() {
            // RAII handles cleanup via unique_ptr
        }

        // ============================================================================
        // Root CA Operations
        // ============================================================================

        std::string CertificateAuthority::get_root_certificate_pem() const {
            auto result = certificate_to_pem(root_cert_.get());
            return result.has_value() ? *result : "";
        }

        Result<std::string> CertificateAuthority::export_root_key(
            const SecureString &password
        ) const {
            return private_key_to_encrypted_pem(root_key_.get(), password);
        }

        // ============================================================================
        // Client Certificate Operations
        // ============================================================================

        Result<std::string> CertificateAuthority::issue_client_certificate(
            const std::string &csr_pem,
            const Identity &identity
        ) {
            // Parse CSR
            BIO *bio = BIO_new_mem_buf(csr_pem.c_str(), static_cast<int>(csr_pem.length()));
            if (!bio) {
                return make_error<std::string>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to create BIO for CSR"
                });
            }

            X509_REQ *csr = PEM_read_bio_X509_REQ(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);

            if (!csr) {
                return make_error<std::string>(Error{
                    ErrorCode::CSRValidationFailed,
                    "Failed to parse CSR PEM"
                });
            }

            CSRPtr csr_ptr(csr);

            // Validate CSR signature and structure
            auto validate_result = validate_csr(csr_ptr.get());
            if (!validate_result.has_value()) {
                return make_error<std::string>(validate_result.error());
            }

            // §4.5 step 4: Validate CSR key algorithm is EC P-256
            EVP_PKEY *csr_pkey = X509_REQ_get0_pubkey(csr_ptr.get());
            if (!csr_pkey || EVP_PKEY_id(csr_pkey) != EVP_PKEY_EC) {
                return make_error<std::string>(Error{
                    ErrorCode::CSRValidationFailed,
                    "CSR key must be an EC key (P-256 required)"
                });
            }
            const EC_KEY *ec_key = EVP_PKEY_get0_EC_KEY(csr_pkey);
            if (!ec_key || EC_GROUP_get_curve_name(EC_KEY_get0_group(ec_key)) != NID_X9_62_prime256v1) {
                return make_error<std::string>(Error{
                    ErrorCode::CSRValidationFailed,
                    "CSR key must use EC P-256 curve"
                });
            }

            // §4.5 step 4: Validate CSR SAN matches the authenticated identity
            // Extract SAN from CSR extensions and verify it matches identity.to_uri()
            std::string expected_san = "zatnett://identity/" + identity.sub;
            STACK_OF(X509_EXTENSION) * csr_exts = X509_REQ_get_extensions(csr_ptr.get());
            bool san_matches = false;
            if (csr_exts) {
                for (int i = 0; i < sk_X509_EXTENSION_num(csr_exts); ++i) {
                    X509_EXTENSION *ext = sk_X509_EXTENSION_value(csr_exts, i);
                    if (OBJ_obj2nid(X509_EXTENSION_get_object(ext)) == NID_subject_alt_name) {
                        // Parse the SAN extension to check URI values
                        GENERAL_NAMES *names = static_cast<GENERAL_NAMES *>(
                            X509V3_EXT_d2i(ext));
                        if (names) {
                            for (int j = 0; j < sk_GENERAL_NAME_num(names); ++j) {
                                GENERAL_NAME *name = sk_GENERAL_NAME_value(names, j);
                                if (name->type == GEN_URI) {
                                    ASN1_IA5STRING *uri = name->d.uniformResourceIdentifier;
                                    std::string uri_str(
                                        reinterpret_cast<const char *>(ASN1_STRING_get0_data(uri)),
                                        ASN1_STRING_length(uri));
                                    if (uri_str == expected_san) {
                                        san_matches = true;
                                    }
                                }
                            }
                            GENERAL_NAMES_free(names);
                        }
                        break;
                    }
                }
                sk_X509_EXTENSION_pop_free(csr_exts, X509_EXTENSION_free);
            }

            if (!san_matches) {
                return make_error<std::string>(Error{
                    ErrorCode::CSRValidationFailed,
                    "CSR SAN does not match authenticated identity. Expected URI: " + expected_san
                });
            }

            // Sign certificate
            auto cert_result = sign_certificate(
                csr_ptr.get(),
                root_cert_.get(),
                root_key_.get(),
                config_.client_cert_validity_seconds
            );

            if (!cert_result.has_value()) {
                return make_error<std::string>(cert_result.error());
            }

            // Convert to PEM
            return certificate_to_pem(cert_result->get());
        }

        Result<void> CertificateAuthority::revoke_client_certificate(
            const CertificateSerial &serial
        ) {
            if (serial.bytes.empty()) {
                return make_void_error(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate serial number is empty"
                });
            }

            // Create an ASN1_INTEGER from the serial bytes
            BIGNUM *bn = BN_bin2bn(serial.bytes.data(), static_cast<int>(serial.bytes.size()), nullptr);
            if (!bn) {
                return make_void_error(Error{
                    ErrorCode::CertificateRevocationFailed,
                    "Failed to convert serial to BIGNUM"
                });
            }

            ASN1_INTEGER *serial_asn1 = BN_to_ASN1_INTEGER(bn, nullptr);
            BN_free(bn);
            if (!serial_asn1) {
                return make_void_error(Error{
                    ErrorCode::CertificateRevocationFailed,
                    "Failed to convert serial to ASN1_INTEGER"
                });
            }

            // Create a revoked entry
            X509_REVOKED *revoked = X509_REVOKED_new();
            if (!revoked) {
                ASN1_INTEGER_free(serial_asn1);
                return make_void_error(Error{
                    ErrorCode::CertificateRevocationFailed,
                    "Failed to create revoked entry"
                });
            }

            X509_REVOKED_set_serialNumber(revoked, serial_asn1);
            ASN1_INTEGER_free(serial_asn1);

            // Set revocation time to now
            ASN1_TIME *rev_time = ASN1_TIME_new();
            if (!rev_time || !X509_gmtime_adj(rev_time, 0)) {
                ASN1_TIME_free(rev_time);
                X509_REVOKED_free(revoked);
                return make_void_error(Error{
                    ErrorCode::CertificateRevocationFailed,
                    "Failed to set revocation time"
                });
            }
            X509_REVOKED_set_revocationDate(revoked, rev_time);
            ASN1_TIME_free(rev_time);

            // Add to CRL
            X509_CRL_add0_revoked(crl_.get(), revoked);

            // Re-sort and re-sign CRL
            X509_CRL_sort(crl_.get());
            if (X509_CRL_sign(crl_.get(), root_key_.get(), EVP_sha384()) == 0) {
                return make_void_error(Error{
                    ErrorCode::CertificateRevocationFailed,
                    "Failed to re-sign CRL after revocation"
                });
            }

            return make_void_result();
        }

        // ============================================================================
        // Gateway Certificate Operations
        // ============================================================================

        Result<std::string> CertificateAuthority::issue_gateway_certificate(
            const std::string &csr_pem,
            const std::string &gateway_name
        ) {
            // Parse CSR
            BIO *bio = BIO_new_mem_buf(csr_pem.c_str(), static_cast<int>(csr_pem.length()));
            if (!bio) {
                return make_error<std::string>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to create BIO for CSR"
                });
            }

            X509_REQ *csr = PEM_read_bio_X509_REQ(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);

            if (!csr) {
                return make_error<std::string>(Error{
                    ErrorCode::CSRValidationFailed,
                    "Failed to parse CSR PEM"
                });
            }

            CSRPtr csr_ptr(csr);

            // Validate CSR
            auto validate_result = validate_csr(csr_ptr.get());
            if (!validate_result.has_value()) {
                return make_error<std::string>(validate_result.error());
            }

            // Create certificate info for gateway
            CertificateInfo cert_info;
            cert_info.common_name = gateway_name;
            cert_info.organization = config_.organization;
            cert_info.country = config_.country;
            cert_info.subject_alt_name = "DNS:" + gateway_name; // For TLS

            // Sign certificate (24 hours validity)
            auto cert_result = sign_certificate(
                csr_ptr.get(),
                root_cert_.get(),
                root_key_.get(),
                config_.gateway_cert_validity_hours * 3600
            );

            if (!cert_result.has_value()) {
                return make_error<std::string>(cert_result.error());
            }

            // Convert to PEM
            return certificate_to_pem(cert_result->get());
        }

        Result<void> CertificateAuthority::revoke_gateway_certificate(
            const CertificateSerial &serial
        ) {
            return revoke_client_certificate(serial); // Same implementation
        }

        // ============================================================================
        // CRL Operations
        // ============================================================================

        std::string CertificateAuthority::get_crl_pem() const {
            auto result = crl_to_pem(crl_.get());
            return result.has_value() ? *result : "";
        }

        Result<void> CertificateAuthority::regenerate_crl() {
            // Create new CRL
            auto new_crl = create_crl(
                root_cert_.get(),
                root_key_.get(),
                config_.crl_validity_hours
            );

            if (!new_crl.has_value()) {
                return make_void_error(new_crl.error());
            }

            // Replace old CRL
            crl_ = std::move(*new_crl);
            return make_void_result();
        }

        bool CertificateAuthority::is_revoked(const std::string &cert_pem) const {
            auto cert_result = certificate_from_pem(cert_pem);
            if (!cert_result.has_value()) {
                return false;
            }

            return is_certificate_revoked(crl_.get(), cert_result->get());
        }

        bool CertificateAuthority::is_revoked_by_serial(const CertificateSerial &serial) const {
            if (serial.bytes.empty()) return false;

            STACK_OF(X509_REVOKED) * revoked_list = X509_CRL_get_REVOKED(crl_.get());
            if (!revoked_list) return false;

            // Convert serial to BIGNUM for comparison
            BIGNUM *target_bn = BN_bin2bn(serial.bytes.data(),
                                          static_cast<int>(serial.bytes.size()), nullptr);
            if (!target_bn) return false;

            ASN1_INTEGER *target_asn1 = BN_to_ASN1_INTEGER(target_bn, nullptr);
            BN_free(target_bn);
            if (!target_asn1) return false;

            bool found = false;
            for (int i = 0; i < sk_X509_REVOKED_num(revoked_list); ++i) {
                X509_REVOKED *entry = sk_X509_REVOKED_value(revoked_list, i);
                const ASN1_INTEGER *entry_serial = X509_REVOKED_get0_serialNumber(entry);
                if (ASN1_INTEGER_cmp(entry_serial, target_asn1) == 0) {
                    found = true;
                    break;
                }
            }

            ASN1_INTEGER_free(target_asn1);
            return found;
        }

        // ============================================================================
        // Certificate Validation
        // ============================================================================

        Result<void> CertificateAuthority::validate_certificate(
            const std::string &cert_pem
        ) const {
            // Parse certificate
            auto cert_result = certificate_from_pem(cert_pem);
            if (!cert_result.has_value()) {
                return make_void_error(cert_result.error());
            }

            // Verify certificate is signed by our CA
            auto verify_result = verify_certificate(cert_result->get(), root_cert_.get());
            if (!verify_result.has_value()) {
                return verify_result;
            }

            // Check if expired
            if (is_certificate_expired(cert_result->get())) {
                return make_void_error(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Certificate has expired"
                });
            }

            // Check if revoked
            if (is_certificate_revoked(crl_.get(), cert_result->get())) {
                return make_void_error(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Certificate has been revoked"
                });
            }

            return make_void_result();
        }

        Result<std::string> CertificateAuthority::extract_identity(
            const std::string &cert_pem
        ) const {
            // Parse certificate
            auto cert_result = certificate_from_pem(cert_pem);
            if (!cert_result.has_value()) {
                return make_error<std::string>(cert_result.error());
            }

            // Get SAN
            auto san_result = get_certificate_san(cert_result->get());
            if (!san_result.has_value()) {
                return make_error<std::string>(san_result.error());
            }

            const std::string &san = *san_result;

            // Extract identity from URI (zatnett://identity/{sub})
            const std::string prefix = "zatnett://identity/";
            if (san.find(prefix) == 0) {
                return san.substr(prefix.length());
            }

            return make_error<std::string>(Error{
                ErrorCode::CertificateValidationFailed,
                "Invalid SAN format - expected zatnett://identity/{sub}"
            });
        }

        Result<TimePoint> CertificateAuthority::get_certificate_expiry(
            const std::string &cert_pem
        ) const {
            auto cert_result = certificate_from_pem(cert_pem);
            if (!cert_result.has_value()) {
                return make_error<TimePoint>(cert_result.error());
            }

            return crypto::get_certificate_expiry(cert_result->get());
        }

        bool CertificateAuthority::needs_renewal(
            const std::string &cert_pem,
            int renewal_window_seconds
        ) const {
            auto expiry_result = get_certificate_expiry(cert_pem);
            if (!expiry_result.has_value()) {
                return true; // If we can't read it, assume renewal needed
            }

            auto now = std::chrono::system_clock::now();
            auto time_until_expiry = std::chrono::duration_cast<std::chrono::seconds>(
                *expiry_result - now
            );

            return time_until_expiry.count() <= renewal_window_seconds;
        }

        // ============================================================================
        // Statistics
        // ============================================================================

        size_t CertificateAuthority::revoked_count() const {
            // Get number of revoked certificates in CRL
            STACK_OF(X509_REVOKED) * revoked = X509_CRL_get_REVOKED(crl_.get());
            return revoked ? sk_X509_REVOKED_num(revoked) : 0;
        }

        // ============================================================================
    } // namespace crypto
} // namespace zatnett