#include "crypto/openssl_wrapper.hpp"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/ssl.h>
#include <cstring>
#include <ctime>

namespace zatnett {
    namespace crypto {
        // ============================================================================
        // Custom Deleters Implementation
        // ============================================================================

        void X509Deleter::operator()(X509 *ptr) const {
            if (ptr) X509_free(ptr);
        }

        void EVPKeyDeleter::operator()(EVP_PKEY *ptr) const {
            if (ptr) EVP_PKEY_free(ptr);
        }

        void CRLDeleter::operator()(X509_CRL *ptr) const {
            if (ptr) X509_CRL_free(ptr);
        }

        void CSRDeleter::operator()(X509_REQ *ptr) const {
            if (ptr) X509_REQ_free(ptr);
        }

        void SSLCtxDeleter::operator()(SSL_CTX *ptr) const {
            if (ptr) SSL_CTX_free(ptr);
        }

        void BIGNUMDeleter::operator()(BIGNUM *ptr) const {
            if (ptr) BN_free(ptr);
        }

        // ============================================================================
        // Helper Functions
        // ============================================================================

        namespace {
            // Convert OpenSSL error to Zatnett error
            Error openssl_error(const std::string &operation) {
                unsigned long err = ERR_get_error();
                char buf[256];
                ERR_error_string_n(err, buf, sizeof(buf));
                return Error{
                    ErrorCode::CryptoInitializationFailed,
                    std::string("OpenSSL error during ") + operation + ": " + buf
                };
            }

            // Add extension to certificate
            bool add_extension(X509 *issuer, X509 *subject, int nid, const std::string &value) {
                X509V3_CTX ctx;
                X509V3_set_ctx_nodb(&ctx);
                X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);

                X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
                if (!ext) return false;

                bool success = X509_add_ext(subject, ext, -1) == 1;
                X509_EXTENSION_free(ext);
                return success;
            }

            // Convenience overload for self-signed certs
            bool add_extension(X509 *cert, int nid, const std::string &value) {
                return add_extension(cert, cert, nid, value);
            }
        } // anonymous namespace

        // ============================================================================
        // Key Generation
        // ============================================================================

        Result<EVPKeyPtr> generate_ec_key(int curve_nid) {
            // Create EC key
            EC_KEY *ec_key = EC_KEY_new_by_curve_name(curve_nid);
            if (!ec_key) {
                return make_error<EVPKeyPtr>(openssl_error("EC key creation"));
            }

            // Generate key pair
            if (EC_KEY_generate_key(ec_key) != 1) {
                EC_KEY_free(ec_key);
                return make_error<EVPKeyPtr>(openssl_error("EC key generation"));
            }

            // Create EVP key from EC key
            EVP_PKEY *pkey = EVP_PKEY_new();
            if (!pkey) {
                EC_KEY_free(ec_key);
                return make_error<EVPKeyPtr>(openssl_error("EVP key creation"));
            }

            if (EVP_PKEY_assign_EC_KEY(pkey, ec_key) != 1) {
                EVP_PKEY_free(pkey);
                EC_KEY_free(ec_key);
                return make_error<EVPKeyPtr>(openssl_error("EVP key assignment"));
            }

            return make_result<EVPKeyPtr>(EVPKeyPtr(pkey));
        }

        Result<EVPKeyPtr> generate_p256_key() {
            return generate_ec_key(NID_X9_62_prime256v1);
        }

        Result<EVPKeyPtr> generate_p384_key() {
            return generate_ec_key(NID_secp384r1);
        }

        // ============================================================================
        // Certificate Operations
        // ============================================================================

        Result<X509Ptr> create_root_certificate(
            EVP_PKEY *key,
            const CertificateInfo &info,
            int validity_days
        ) {
            if (!key) {
                return make_error<X509Ptr>(Error{
                    ErrorCode::InvalidArgument,
                    "Key is null"
                });
            }

            // Create certificate
            X509 *cert = X509_new();
            if (!cert) {
                return make_error<X509Ptr>(openssl_error("certificate creation"));
            }

            // Set version (V3)
            if (X509_set_version(cert, 2) != 1) {
                // 2 = V3
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting certificate version"));
            }

            // Generate and set serial number
            auto serial_result = generate_random_serial();
            if (!serial_result.has_value()) {
                X509_free(cert);
                return std::unexpected(serial_result.error());
            }

            ASN1_INTEGER *serial_asn1 = BN_to_ASN1_INTEGER(serial_result->get(), nullptr);
            if (!serial_asn1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("converting serial to ASN1"));
            }
            int serial_set_ok = X509_set_serialNumber(cert, serial_asn1);
            ASN1_INTEGER_free(serial_asn1);
            if (serial_set_ok != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting serial number"));
            }

            // Set issuer and subject (same for root CA)
            X509_NAME *name = X509_get_subject_name(cert);
            if (!name) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("getting subject name"));
            }

            if (!info.country.empty()) {
                X509_NAME_add_entry_by_txt(name, "C", MBSTRING_UTF8,
                                           reinterpret_cast<const unsigned char *>(info.country.c_str()), -1, -1, 0);
            }
            if (!info.organization.empty()) {
                X509_NAME_add_entry_by_txt(name, "O", MBSTRING_UTF8,
                                           reinterpret_cast<const unsigned char *>(info.organization.c_str()), -1, -1,
                                           0);
            }
            if (!info.common_name.empty()) {
                X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                           reinterpret_cast<const unsigned char *>(info.common_name.c_str()), -1, -1,
                                           0);
            }

            // Set issuer same as subject (self-signed)
            if (X509_set_issuer_name(cert, name) != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting issuer name"));
            }

            // Set validity period
            if (X509_gmtime_adj(X509_getm_notBefore(cert), 0) == nullptr) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting notBefore"));
            }

            if (X509_gmtime_adj(X509_getm_notAfter(cert),
                                static_cast<long>(validity_days) * 24 * 60 * 60) == nullptr) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting notAfter"));
            }

            // Set public key
            if (X509_set_pubkey(cert, key) != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting public key"));
            }

            // Add basic constraints (CA:TRUE)
            if (!add_extension(cert, NID_basic_constraints, "critical,CA:TRUE")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add basic constraints extension"
                });
            }

            // Add key usage
            if (!add_extension(cert, NID_key_usage,
                               "critical,keyCertSign,cRLSign")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add key usage extension"
                });
            }

            // Add subject key identifier
            if (!add_extension(cert, NID_subject_key_identifier, "hash")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add subject key identifier"
                });
            }

            // Add authority key identifier (same as subject for root CA)
            if (!add_extension(cert, NID_authority_key_identifier,
                               "keyid:always,issuer")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add authority key identifier"
                });
            }

            // Sign the certificate
            if (X509_sign(cert, key, EVP_sha384()) == 0) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("signing certificate"));
            }

            return make_result<X509Ptr>(X509Ptr(cert));
        }

        Result<CSRPtr> create_csr(EVP_PKEY *key, const CertificateInfo &info) {
            if (!key) {
                return make_error<CSRPtr>(Error{
                    ErrorCode::InvalidArgument,
                    "Key is null"
                });
            }

            // Create CSR
            X509_REQ *csr = X509_REQ_new();
            if (!csr) {
                return make_error<CSRPtr>(openssl_error("CSR creation"));
            }

            // Set version
            if (X509_REQ_set_version(csr, 0) != 1) {
                // 0 = V1
                X509_REQ_free(csr);
                return make_error<CSRPtr>(openssl_error("setting CSR version"));
            }

            // Set subject name
            X509_NAME *name = X509_REQ_get_subject_name(csr);
            if (!name) {
                X509_REQ_free(csr);
                return make_error<CSRPtr>(openssl_error("getting CSR subject name"));
            }

            if (!info.country.empty()) {
                X509_NAME_add_entry_by_txt(name, "C", MBSTRING_UTF8,
                                           reinterpret_cast<const unsigned char *>(info.country.c_str()), -1, -1, 0);
            }
            if (!info.organization.empty()) {
                X509_NAME_add_entry_by_txt(name, "O", MBSTRING_UTF8,
                                           reinterpret_cast<const unsigned char *>(info.organization.c_str()), -1, -1,
                                           0);
            }
            if (!info.common_name.empty()) {
                X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                           reinterpret_cast<const unsigned char *>(info.common_name.c_str()), -1, -1,
                                           0);
            }

            // Set public key
            if (X509_REQ_set_pubkey(csr, key) != 1) {
                X509_REQ_free(csr);
                return make_error<CSRPtr>(openssl_error("setting CSR public key"));
            }

            // Add SAN extension if provided
            if (!info.subject_alt_name.empty()) {
                STACK_OF(X509_EXTENSION) * exts = sk_X509_EXTENSION_new_null();
                if (!exts) {
                    X509_REQ_free(csr);
                    return make_error<CSRPtr>(openssl_error("creating extensions stack"));
                }

                X509V3_CTX ctx;
                X509V3_set_ctx_nodb(&ctx);

                std::string san_value = info.subject_alt_name;
                X509_EXTENSION *ext = X509V3_EXT_conf_nid(
                    nullptr, &ctx, NID_subject_alt_name, san_value.c_str());
                if (!ext) {
                    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
                    X509_REQ_free(csr);
                    return make_error<CSRPtr>(openssl_error("creating SAN extension"));
                }

                sk_X509_EXTENSION_push(exts, ext);
                X509_REQ_add_extensions(csr, exts);
                sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
            }

            // Sign the CSR
            if (X509_REQ_sign(csr, key, EVP_sha256()) == 0) {
                X509_REQ_free(csr);
                return make_error<CSRPtr>(openssl_error("signing CSR"));
            }

            return make_result<CSRPtr>(CSRPtr(csr));
        }

        Result<void> validate_csr(X509_REQ *csr, const std::string &expected_san) {
            if (!csr) {
                return make_void_error(Error{
                    ErrorCode::InvalidArgument,
                    "CSR is null"
                });
            }

            // Verify CSR signature
            EVP_PKEY *pkey = X509_REQ_get0_pubkey(csr);
            if (!pkey) {
                return make_void_error(Error{
                    ErrorCode::CSRValidationFailed,
                    "Failed to get public key from CSR"
                });
            }

            if (X509_REQ_verify(csr, pkey) != 1) {
                return make_void_error(Error{
                    ErrorCode::CSRValidationFailed,
                    "CSR signature verification failed"
                });
            }

            // Validate SAN if expected
            if (!expected_san.empty()) {
                STACK_OF(X509_EXTENSION) * exts = X509_REQ_get_extensions(csr);
                if (!exts) {
                    return make_void_error(Error{
                        ErrorCode::CSRValidationFailed,
                        "CSR has no extensions"
                    });
                }

                // Find SAN extension
                X509_EXTENSION *san_ext = nullptr;
                for (int i = 0; i < sk_X509_EXTENSION_num(exts); ++i) {
                    X509_EXTENSION *ext = sk_X509_EXTENSION_value(exts, i);
                    if (OBJ_obj2nid(X509_EXTENSION_get_object(ext)) == NID_subject_alt_name) {
                        san_ext = ext;
                        break;
                    }
                }

                sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);

                if (!san_ext) {
                    return make_void_error(Error{
                        ErrorCode::CSRValidationFailed,
                        "CSR missing subject alternative name"
                    });
                }

                // TODO: Validate SAN value matches expected_san
            }

            return make_void_result();
        }

        Result<X509Ptr> sign_certificate(
            X509_REQ *csr,
            X509 *ca_cert,
            EVP_PKEY *ca_key,
            int validity_seconds
        ) {
            if (!csr || !ca_cert || !ca_key) {
                return make_error<X509Ptr>(Error{
                    ErrorCode::InvalidArgument,
                    "Null parameter provided"
                });
            }

            // Create new certificate
            X509 *cert = X509_new();
            if (!cert) {
                return make_error<X509Ptr>(openssl_error("certificate creation"));
            }

            // Set version (V3)
            if (X509_set_version(cert, 2) != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting certificate version"));
            }

            // Generate and set serial number
            auto serial_result = generate_random_serial();
            if (!serial_result.has_value()) {
                X509_free(cert);
                return std::unexpected(serial_result.error());
            }

            ASN1_INTEGER *serial_asn1 = BN_to_ASN1_INTEGER(serial_result->get(), nullptr);
            if (!serial_asn1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("converting serial to ASN1"));
            }
            int serial_set_ok = X509_set_serialNumber(cert, serial_asn1);
            ASN1_INTEGER_free(serial_asn1);
            if (serial_set_ok != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting serial number"));
            }

            // Set issuer from CA certificate
            X509_NAME *issuer_name = X509_get_subject_name(ca_cert);
            if (!issuer_name || X509_set_issuer_name(cert, issuer_name) != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting issuer"));
            }

            // Set subject from CSR
            X509_NAME *subject_name = X509_REQ_get_subject_name(csr);
            if (!subject_name || X509_set_subject_name(cert, subject_name) != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting subject"));
            }

            // Set validity period
            if (X509_gmtime_adj(X509_getm_notBefore(cert), 0) == nullptr) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting notBefore"));
            }

            if (X509_gmtime_adj(X509_getm_notAfter(cert), validity_seconds) == nullptr) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting notAfter"));
            }

            // Set public key from CSR
            EVP_PKEY *csr_pkey = X509_REQ_get0_pubkey(csr);
            if (!csr_pkey || X509_set_pubkey(cert, csr_pkey) != 1) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("setting public key"));
            }

            // Copy extensions from CSR
            STACK_OF(X509_EXTENSION) * exts = X509_REQ_get_extensions(csr);
            if (exts) {
                for (int i = 0; i < sk_X509_EXTENSION_num(exts); ++i) {
                    X509_EXTENSION *ext = sk_X509_EXTENSION_value(exts, i);
                    X509_add_ext(cert, ext, -1);
                }
                sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
            }

            // Add basic constraints (CA:FALSE)
            if (!add_extension(cert, NID_basic_constraints, "critical,CA:FALSE")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add basic constraints"
                });
            }

            // Add key usage
            if (!add_extension(cert, NID_key_usage,
                               "critical,digitalSignature,keyEncipherment")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add key usage"
                });
            }

            // Add extended key usage
            if (!add_extension(cert, NID_ext_key_usage, "clientAuth")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add extended key usage"
                });
            }

            // Add subject key identifier
            if (!add_extension(ca_cert, cert, NID_subject_key_identifier, "hash")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add subject key identifier"
                });
            }

            // Add authority key identifier from CA
            if (!add_extension(ca_cert, cert, NID_authority_key_identifier,
                               "keyid:always,issuer")) {
                X509_free(cert);
                return make_error<X509Ptr>(Error{
                    ErrorCode::CertificateGenerationFailed,
                    "Failed to add authority key identifier"
                });
            }

            // Sign the certificate
            if (X509_sign(cert, ca_key, EVP_sha256()) == 0) {
                X509_free(cert);
                return make_error<X509Ptr>(openssl_error("signing certificate"));
            }

            return make_result<X509Ptr>(X509Ptr(cert));
        }

        // ============================================================================
        // CRL Operations
        // ============================================================================

        Result<CRLPtr> create_crl(X509 *ca_cert, EVP_PKEY *ca_key, int validity_hours) {
            if (!ca_cert || !ca_key) {
                return make_error<CRLPtr>(Error{
                    ErrorCode::InvalidArgument,
                    "Null parameter provided"
                });
            }

            X509_CRL *crl = X509_CRL_new();
            if (!crl) {
                return make_error<CRLPtr>(openssl_error("CRL creation"));
            }

            // Set issuer
            X509_NAME *issuer_name = X509_get_subject_name(ca_cert);
            if (!issuer_name || X509_CRL_set_issuer_name(crl, issuer_name) != 1) {
                X509_CRL_free(crl);
                return make_error<CRLPtr>(openssl_error("setting CRL issuer"));
            }

            // Set last update time
            ASN1_TIME *last_update = ASN1_TIME_new();
            if (!last_update || !X509_gmtime_adj(last_update, 0)) {
                ASN1_TIME_free(last_update);
                X509_CRL_free(crl);
                return make_error<CRLPtr>(openssl_error("setting lastUpdate"));
            }
            X509_CRL_set1_lastUpdate(crl, last_update);
            ASN1_TIME_free(last_update);

            // Set next update time
            ASN1_TIME *next_update = ASN1_TIME_new();
            if (!next_update || !X509_gmtime_adj(next_update, validity_hours * 60 * 60)) {
                ASN1_TIME_free(next_update);
                X509_CRL_free(crl);
                return make_error<CRLPtr>(openssl_error("setting nextUpdate"));
            }
            X509_CRL_set1_nextUpdate(crl, next_update);
            ASN1_TIME_free(next_update);

            // Sign the CRL
            if (X509_CRL_sign(crl, ca_key, EVP_sha256()) == 0) {
                X509_CRL_free(crl);
                return make_error<CRLPtr>(openssl_error("signing CRL"));
            }

            return make_result<CRLPtr>(CRLPtr(crl));
        }

        Result<void> revoke_certificate(X509_CRL *crl, X509 *cert, EVP_PKEY *ca_key) {
            if (!crl || !cert || !ca_key) {
                return make_void_error(Error{
                    ErrorCode::InvalidArgument,
                    "Null parameter provided"
                });
            }

            // Get certificate serial number
            ASN1_INTEGER *serial = X509_get_serialNumber(cert);
            if (!serial) {
                return make_void_error(openssl_error("getting serial number"));
            }

            // Create revoked entry
            X509_REVOKED *revoked = X509_REVOKED_new();
            if (!revoked) {
                return make_void_error(openssl_error("creating revoked entry"));
            }

            // Set serial number
            if (X509_REVOKED_set_serialNumber(revoked, serial) != 1) {
                X509_REVOKED_free(revoked);
                return make_void_error(openssl_error("setting serial number"));
            }

            // Set revocation time
            ASN1_TIME *rev_time = ASN1_TIME_new();
            if (!rev_time || !X509_gmtime_adj(rev_time, 0)) {
                ASN1_TIME_free(rev_time);
                X509_REVOKED_free(revoked);
                return make_void_error(openssl_error("creating revocation date"));
            }
            if (X509_REVOKED_set_revocationDate(revoked, rev_time) != 1) {
                ASN1_TIME_free(rev_time);
                X509_REVOKED_free(revoked);
                return make_void_error(openssl_error("setting revocation date"));
            }
            ASN1_TIME_free(rev_time);

            // Add to CRL
            if (X509_CRL_add0_revoked(crl, revoked) != 1) {
                X509_REVOKED_free(revoked);
                return make_void_error(openssl_error("adding revoked entry to CRL"));
            }

            // Re-sign the CRL
            if (X509_CRL_sign(crl, ca_key, EVP_sha256()) == 0) {
                return make_void_error(openssl_error("re-signing CRL"));
            }

            return make_void_result();
        }

        bool is_certificate_revoked(X509_CRL *crl, X509 *cert) {
            if (!crl || !cert) return false;

            // Get certificate serial number
            ASN1_INTEGER *serial = X509_get_serialNumber(cert);
            if (!serial) return false;

            // Check if serial is in CRL
            STACK_OF(X509_REVOKED) * revoked = X509_CRL_get_REVOKED(crl);
            if (!revoked) return false;

            for (int i = 0; i < sk_X509_REVOKED_num(revoked); ++i) {
                X509_REVOKED *rev = sk_X509_REVOKED_value(revoked, i);
                if (ASN1_INTEGER_cmp(X509_REVOKED_get0_serialNumber(rev), serial) == 0) {
                    return true;
                }
            }

            return false;
        }

        // ============================================================================
        // Serialization
        // ============================================================================

        Result<std::string> certificate_to_pem(X509 *cert) {
            if (!cert) {
                return make_error<std::string>(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate is null"
                });
            }

            BIO *bio = BIO_new(BIO_s_mem());
            if (!bio) {
                return make_error<std::string>(openssl_error("BIO creation"));
            }

            if (PEM_write_bio_X509(bio, cert) != 1) {
                BIO_free(bio);
                return make_error<std::string>(openssl_error("PEM write"));
            }

            char *data = nullptr;
            long len = BIO_get_mem_data(bio, &data);
            std::string result(data, len);
            BIO_free(bio);

            return result;
        }

        Result<X509Ptr> certificate_from_pem(const std::string &pem) {
            BIO *bio = BIO_new_mem_buf(pem.c_str(), static_cast<int>(pem.length()));
            if (!bio) {
                return make_error<X509Ptr>(openssl_error("BIO creation"));
            }

            X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);

            if (!cert) {
                return make_error<X509Ptr>(openssl_error("PEM read"));
            }

            return make_result<X509Ptr>(X509Ptr(cert));
        }

        Result<std::string> private_key_to_encrypted_pem(
            EVP_PKEY *key,
            const SecureString &password
        ) {
            if (!key) {
                return make_error<std::string>(Error{
                    ErrorCode::InvalidArgument,
                    "Key is null"
                });
            }

            BIO *bio = BIO_new(BIO_s_mem());
            if (!bio) {
                return make_error<std::string>(openssl_error("BIO creation"));
            }

            if (PEM_write_bio_PKCS8PrivateKey(bio, key, EVP_aes_256_gcm(),
                                              nullptr, 0, nullptr,
                                              const_cast<void *>(static_cast<const void *>(password.c_str()))) != 1) {
                BIO_free(bio);
                return make_error<std::string>(openssl_error("encrypted PEM write"));
            }

            char *data = nullptr;
            long len = BIO_get_mem_data(bio, &data);
            std::string result(data, len);
            BIO_free(bio);

            return result;
        }

        Result<EVPKeyPtr> private_key_from_encrypted_pem(
            const std::string &pem,
            const SecureString &password
        ) {
            BIO *bio = BIO_new_mem_buf(pem.c_str(), static_cast<int>(pem.length()));
            if (!bio) {
                return make_error<EVPKeyPtr>(openssl_error("BIO creation"));
            }

            EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr,
                                                    const_cast<void *>(static_cast<const void *>(password.c_str())));
            BIO_free(bio);

            if (!key) {
                return make_error<EVPKeyPtr>(openssl_error("encrypted PEM read"));
            }

            return make_result<EVPKeyPtr>(EVPKeyPtr(key));
        }

        Result<std::string> crl_to_pem(X509_CRL *crl) {
            if (!crl) {
                return make_error<std::string>(Error{
                    ErrorCode::InvalidArgument,
                    "CRL is null"
                });
            }

            BIO *bio = BIO_new(BIO_s_mem());
            if (!bio) {
                return make_error<std::string>(openssl_error("BIO creation"));
            }

            if (PEM_write_bio_X509_CRL(bio, crl) != 1) {
                BIO_free(bio);
                return make_error<std::string>(openssl_error("CRL PEM write"));
            }

            char *data = nullptr;
            long len = BIO_get_mem_data(bio, &data);
            std::string result(data, len);
            BIO_free(bio);

            return result;
        }

        Result<CRLPtr> crl_from_pem(const std::string &pem) {
            BIO *bio = BIO_new_mem_buf(pem.c_str(), static_cast<int>(pem.length()));
            if (!bio) {
                return make_error<CRLPtr>(openssl_error("BIO creation"));
            }

            X509_CRL *crl = PEM_read_bio_X509_CRL(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);

            if (!crl) {
                return make_error<CRLPtr>(openssl_error("CRL PEM read"));
            }

            return make_result<CRLPtr>(CRLPtr(crl));
        }

        // ============================================================================
        // Certificate Information
        // ============================================================================

        Result<CertificateSerial> get_certificate_serial(X509 *cert) {
            if (!cert) {
                return make_error<CertificateSerial>(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate is null"
                });
            }

            ASN1_INTEGER *serial = X509_get_serialNumber(cert);
            if (!serial) {
                return make_error<CertificateSerial>(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Failed to get serial number"
                });
            }

            // Convert to BIGNUM then to binary
            BIGNUM *bn = ASN1_INTEGER_to_BN(serial, nullptr);
            if (!bn) {
                return make_error<CertificateSerial>(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Failed to convert serial to BIGNUM"
                });
            }

            int len = BN_num_bytes(bn);
            std::vector<uint8_t> bytes(len);
            BN_bn2bin(bn, bytes.data());
            BN_free(bn);

            return CertificateSerial(std::move(bytes));
        }

        Result<TimePoint> get_certificate_expiry(X509 *cert) {
            if (!cert) {
                return make_error<TimePoint>(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate is null"
                });
            }

            const ASN1_TIME *not_after = X509_get0_notAfter(cert);
            if (!not_after) {
                return make_error<TimePoint>(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Failed to get expiry time"
                });
            }

            // Convert ASN1_TIME to time_t
            int day, sec;
            if (ASN1_TIME_diff(&day, &sec, nullptr, not_after) != 1) {
                return make_error<TimePoint>(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Failed to convert time"
                });
            }

            auto now = std::chrono::system_clock::now();
            auto expiry = now + std::chrono::hours(24 * day) + std::chrono::seconds(sec);

            return expiry;
        }

        bool is_certificate_expired(X509 *cert) {
            if (!cert) return true;

            const ASN1_TIME *not_after = X509_get0_notAfter(cert);
            if (!not_after) return true;

            // ASN1_TIME_diff computes (to - from), i.e. (now - not_after)
            // If result is positive, now > not_after => expired
            int day, sec;
            if (ASN1_TIME_diff(&day, &sec, not_after, nullptr) != 1) {
                return true;
            }

            return (day > 0 || (day == 0 && sec > 0));
        }

        Result<std::string> get_certificate_san(X509 *cert) {
            if (!cert) {
                return make_error<std::string>(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate is null"
                });
            }

            // Find SAN extension
            GENERAL_NAMES *sans = static_cast<GENERAL_NAMES *>(
                X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));

            if (!sans) {
                return std::string(""); // No SAN present
            }

            std::string result;
            int count = sk_GENERAL_NAME_num(sans);

            for (int i = 0; i < count; ++i) {
                GENERAL_NAME *san = sk_GENERAL_NAME_value(sans, i);
                if (san->type == GEN_URI) {
                    ASN1_IA5STRING *uri = san->d.uniformResourceIdentifier;
                    result = std::string(
                        reinterpret_cast<const char *>(ASN1_STRING_get0_data(uri)),
                        ASN1_STRING_length(uri));
                    break;
                }
            }

            GENERAL_NAMES_free(sans);
            return result;
        }

        Result<void> verify_certificate(X509 *cert, X509 *ca_cert) {
            if (!cert || !ca_cert) {
                return make_void_error(Error{
                    ErrorCode::InvalidArgument,
                    "Null parameter provided"
                });
            }

            // Create certificate store
            X509_STORE *store = X509_STORE_new();
            if (!store) {
                return make_void_error(openssl_error("store creation"));
            }

            // Add CA certificate to store
            if (X509_STORE_add_cert(store, ca_cert) != 1) {
                X509_STORE_free(store);
                return make_void_error(openssl_error("adding CA to store"));
            }

            // Create verification context
            X509_STORE_CTX *ctx = X509_STORE_CTX_new();
            if (!ctx) {
                X509_STORE_free(store);
                return make_void_error(openssl_error("context creation"));
            }

            // Initialize verification
            if (X509_STORE_CTX_init(ctx, store, cert, nullptr) != 1) {
                X509_STORE_CTX_free(ctx);
                X509_STORE_free(store);
                return make_void_error(openssl_error("context initialization"));
            }

            // Verify
            int result = X509_verify_cert(ctx);

            X509_STORE_CTX_free(ctx);
            X509_STORE_free(store);

            if (result != 1) {
                return make_void_error(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Certificate verification failed"
                });
            }

            return make_void_result();
        }

        // ============================================================================
        // Random Number Generation
        // ============================================================================

        Result<SecureBuffer> generate_random_bytes(size_t count) {
            SecureBuffer buffer(count);

            if (RAND_bytes(buffer.data(), static_cast<int>(count)) != 1) {
                return make_error<SecureBuffer>(openssl_error("random generation"));
            }

            return buffer;
        }

        Result<BIGNUMPtr> generate_random_serial() {
            BIGNUM *serial = BN_new();
            if (!serial) {
                return make_error<BIGNUMPtr>(openssl_error("BIGNUM creation"));
            }

            if (BN_pseudo_rand(serial, 128, 0, 0) != 1) {
                BN_free(serial);
                return make_error<BIGNUMPtr>(openssl_error("random serial generation"));
            }

            return make_result<BIGNUMPtr>(BIGNUMPtr(serial));
        }

        // ============================================================================
        // Hashing
        // ============================================================================

        Result<SecureBuffer> sha256_hash(const SecureBuffer &data) {
            SecureBuffer result(EVP_MAX_MD_SIZE);
            unsigned int len = 0;

            if (EVP_Digest(data.data(), data.size(), result.data(), &len,
                           EVP_sha256(), nullptr) != 1) {
                return make_error<SecureBuffer>(openssl_error("SHA-256 hash"));
            }

            result.resize(len);
            return result;
        }

        Result<SecureBuffer> sha384_hash(const SecureBuffer &data) {
            SecureBuffer result(EVP_MAX_MD_SIZE);
            unsigned int len = 0;

            if (EVP_Digest(data.data(), data.size(), result.data(), &len,
                           EVP_sha384(), nullptr) != 1) {
                return make_error<SecureBuffer>(openssl_error("SHA-384 hash"));
            }

            result.resize(len);
            return result;
        }
    } // namespace crypto
} // namespace zatnett