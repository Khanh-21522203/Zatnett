#include <gtest/gtest.h>
#include "crypto/openssl_wrapper.hpp"
#include "crypto/ca.hpp"
#include <openssl/pem.h>
#include <openssl/bio.h>

using namespace zatnett;
using namespace zatnett::crypto;

// Test EC key generation
TEST(CryptoTest, GenerateP256Key) {
    auto key_result = generate_p256_key();
    ASSERT_TRUE(key_result.has_value()) << "P-256 key generation failed";

    EVP_PKEY* key = key_result->get();
    ASSERT_NE(key, nullptr);
}

TEST(CryptoTest, GenerateP384Key) {
    auto key_result = generate_p384_key();
    ASSERT_TRUE(key_result.has_value()) << "P-384 key generation failed";

    EVP_PKEY* key = key_result->get();
    ASSERT_NE(key, nullptr);
}

// Test certificate creation
TEST(CryptoTest, CreateRootCertificate) {
    // Generate key
    auto key_result = generate_p384_key();
    ASSERT_TRUE(key_result.has_value());

    // Create certificate info
    CertificateInfo info;
    info.common_name = "Test Root CA";
    info.organization = "Test Org";
    info.country = "US";

    // Create certificate
    auto cert_result = create_root_certificate(key_result->get(), info, 365);
    ASSERT_TRUE(cert_result.has_value()) << "Root certificate creation failed";

    X509* cert = cert_result->get();
    ASSERT_NE(cert, nullptr);
}

// Test CSR creation
TEST(CryptoTest, CreateCSR) {
    // Generate key
    auto key_result = generate_p256_key();
    ASSERT_TRUE(key_result.has_value());

    // Create certificate info
    CertificateInfo info;
    info.common_name = "test-client";
    info.organization = "Test Org";
    info.country = "US";
    info.subject_alt_name = "URI:zatnett://identity/test-user-123";

    // Create CSR
    auto csr_result = create_csr(key_result->get(), info);
    ASSERT_TRUE(csr_result.has_value()) << "CSR creation failed";

    X509_REQ* csr = csr_result->get();
    ASSERT_NE(csr, nullptr);

    // Validate CSR
    auto validate_result = validate_csr(csr);
    EXPECT_TRUE(validate_result.has_value()) << "CSR validation failed";
}

// Test certificate serialization
TEST(CryptoTest, CertificateToFromPEM) {
    // Generate key and certificate
    auto key_result = generate_p384_key();
    ASSERT_TRUE(key_result.has_value());

    CertificateInfo info;
    info.common_name = "Test CA";
    info.organization = "Test Org";
    info.country = "US";

    auto cert_result = create_root_certificate(key_result->get(), info, 365);
    ASSERT_TRUE(cert_result.has_value());

    // Serialize to PEM
    auto pem_result = certificate_to_pem(cert_result->get());
    ASSERT_TRUE(pem_result.has_value()) << "Certificate PEM serialization failed";
    EXPECT_FALSE(pem_result->empty());

    // Deserialize from PEM
    auto cert2_result = certificate_from_pem(*pem_result);
    ASSERT_TRUE(cert2_result.has_value()) << "Certificate PEM deserialization failed";
    ASSERT_NE(cert2_result->get(), nullptr);
}

// Test CRL creation
TEST(CryptoTest, CreateCRL) {
    // Generate CA key and cert
    auto key_result = generate_p384_key();
    ASSERT_TRUE(key_result.has_value());

    CertificateInfo info;
    info.common_name = "Test CA";
    info.organization = "Test Org";
    info.country = "US";

    auto cert_result = create_root_certificate(key_result->get(), info, 365);
    ASSERT_TRUE(cert_result.has_value());

    // Create CRL
    auto crl_result = create_crl(cert_result->get(), key_result->get(), 24);
    ASSERT_TRUE(crl_result.has_value()) << "CRL creation failed";
    ASSERT_NE(crl_result->get(), nullptr);
}

// Test Certificate Authority creation
TEST(CATest, CreateNewCA) {
    CertificateAuthority::Config config;
    config.common_name = "Test Root CA";
    config.organization = "Test Org";
    config.country = "US";

    SecureString password("test-password-123");

    auto ca_result = CertificateAuthority::create(password, config);
    ASSERT_TRUE(ca_result.has_value()) << "CA creation failed";
    ASSERT_NE(*ca_result, nullptr);

    // Get root certificate
    std::string root_pem = (*ca_result)->get_root_certificate_pem();
    EXPECT_FALSE(root_pem.empty());
}

// Test certificate issuance
TEST(CATest, IssueClientCertificate) {
    // Create CA
    CertificateAuthority::Config config;
    SecureString password("test-password-123");

    auto ca_result = CertificateAuthority::create(password, config);
    ASSERT_TRUE(ca_result.has_value());

    // Generate client key and CSR
    auto client_key_result = generate_p256_key();
    ASSERT_TRUE(client_key_result.has_value());

    CertificateInfo info;
    info.common_name = "test-user";
    info.organization = "Test Org";
    info.country = "US";
    info.subject_alt_name = "URI:zatnett://identity/test-user-123";

    auto csr_result = create_csr(client_key_result->get(), info);
    ASSERT_TRUE(csr_result.has_value());

    // Serialize CSR to PEM
    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509_REQ(bio, csr_result->get());
    char* data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string csr_pem(data, len);
    BIO_free(bio);

    // Create identity
    Identity identity;
    identity.sub = "test-user-123";
    identity.preferred_username = "testuser";

    // Issue certificate
    auto cert_result = (*ca_result)->issue_client_certificate(csr_pem, identity);
    ASSERT_TRUE(cert_result.has_value()) << "Client certificate issuance failed";
    EXPECT_FALSE(cert_result->empty());

    // Validate issued certificate
    auto validate_result = (*ca_result)->validate_certificate(*cert_result);
    ASSERT_TRUE(validate_result.has_value())
        << "Issued certificate validation failed: " << validate_result.error().to_string();
}

// Test certificate validation
TEST(CATest, ValidateCertificate) {
    // Create CA
    CertificateAuthority::Config config;
    SecureString password("test-password-123");

    auto ca_result = CertificateAuthority::create(password, config);
    ASSERT_TRUE(ca_result.has_value());

    // Generate and issue client cert
    auto client_key_result = generate_p256_key();
    ASSERT_TRUE(client_key_result.has_value());

    CertificateInfo info;
    info.common_name = "test-user";
    info.subject_alt_name = "URI:zatnett://identity/test-user-123";

    auto csr_result = create_csr(client_key_result->get(), info);
    ASSERT_TRUE(csr_result.has_value());

    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509_REQ(bio, csr_result->get());
    char* data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string csr_pem(data, len);
    BIO_free(bio);

    Identity identity;
    identity.sub = "test-user-123";

    auto cert_result = (*ca_result)->issue_client_certificate(csr_pem, identity);
    ASSERT_TRUE(cert_result.has_value());

    // Validate certificate
    auto validate_result = (*ca_result)->validate_certificate(*cert_result);
    ASSERT_TRUE(validate_result.has_value())
        << "Certificate validation failed: " << validate_result.error().to_string();

    // Extract identity
    auto identity_result = (*ca_result)->extract_identity(*cert_result);
    ASSERT_TRUE(identity_result.has_value())
        << "Identity extraction failed: " << identity_result.error().to_string();
    EXPECT_EQ(*identity_result, "test-user-123");
}
