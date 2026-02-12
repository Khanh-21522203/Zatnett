#include "session.hpp"
#include "crypto/openssl_wrapper.hpp"
#include <openssl/err.h>
#include <openssl/x509v3.h>  // For GENERAL_NAME, sk_GENERAL_NAME_*
#include <openssl/rand.h>    // For RAND_bytes
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <cstring>

namespace zatnett {
    namespace session {
        // ============================================================================
        // SSLConnection Implementation
        // ============================================================================

        SSLConnection::SSLConnection(SSL *ssl, int fd)
            : ssl_(ssl), fd_(fd) {
            if (ssl_) {
                // Cache the client certificate
                X509 *cert = SSL_get_peer_certificate(ssl_);
                if (cert) {
                    BIO *bio = BIO_new(BIO_s_mem());
                    PEM_write_bio_X509(bio, cert);
                    BUF_MEM *mem;
                    BIO_get_mem_ptr(bio, &mem);
                    client_cert_pem_.assign(mem->data, mem->length);
                    BIO_free(bio);
                    X509_free(cert);
                }
            }
        }

        SSLConnection::~SSLConnection() {
            close();
        }

        SSLConnection::SSLConnection(SSLConnection &&other) noexcept
            : ssl_(other.ssl_), fd_(other.fd_), client_cert_pem_(std::move(other.client_cert_pem_)) {
            other.ssl_ = nullptr;
            other.fd_ = -1;
        }

        SSLConnection &SSLConnection::operator=(SSLConnection &&other) noexcept {
            if (this != &other) {
                close();
                ssl_ = other.ssl_;
                fd_ = other.fd_;
                client_cert_pem_ = std::move(other.client_cert_pem_);
                other.ssl_ = nullptr;
                other.fd_ = -1;
            }
            return *this;
        }

        void SSLConnection::shutdown() {
            if (ssl_) {
                // Attempt clean TLS shutdown (bidirectional)
                int ret = SSL_shutdown(ssl_);
                if (ret == 0) {
                    // Shutdown not yet complete, try again
                    SSL_shutdown(ssl_);
                }
            }
        }

        void SSLConnection::close() {
            if (ssl_) {
                shutdown();
                SSL_free(ssl_); // Also closes the fd
                ssl_ = nullptr;
                fd_ = -1;
            } else if (fd_ >= 0) {
                ::close(fd_);
                fd_ = -1;
            }
        }

        std::string SSLConnection::get_client_cert_pem() const {
            return client_cert_pem_;
        }

        Result<std::string> SSLConnection::extract_identity() const {
            if (client_cert_pem_.empty()) {
                return std::unexpected(Error{
                    ErrorCode::CertificateValidationFailed,
                    "No client certificate available",
                    "SSLConnection::extract_identity"
                });
            }

            // Parse certificate and extract SAN
            BIO *bio = BIO_new_mem_buf(client_cert_pem_.data(), static_cast<int>(client_cert_pem_.size()));
            if (!bio) {
                return std::unexpected(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Failed to create BIO for certificate",
                    "SSLConnection::extract_identity"
                });
            }

            X509 *cert = nullptr;
            PEM_read_bio_X509(bio, &cert, nullptr, nullptr);
            BIO_free(bio);

            if (!cert) {
                return std::unexpected(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Failed to parse certificate PEM",
                    "SSLConnection::extract_identity"
                });
            }

            // Find SAN extension
            STACK_OF(GENERAL_NAME) * san_names = static_cast<STACK_OF(GENERAL_NAME) * > (
                                                     X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr)
                                                 );
            X509_free(cert);

            if (!san_names) {
                return std::unexpected(Error{
                    ErrorCode::CertificateValidationFailed,
                    "No SAN extension in certificate",
                    "SSLConnection::extract_identity"
                });
            }

            std::string identity;
            int count = sk_GENERAL_NAME_num(san_names);
            for (int i = 0; i < count; ++i) {
                GENERAL_NAME *name = sk_GENERAL_NAME_value(san_names, i);
                if (name->type == GEN_URI) {
                    // Look for zatnett://identity/ URI
                    ASN1_STRING *uri = name->d.uniformResourceIdentifier;
                    const char *uri_str = reinterpret_cast<const char *>(ASN1_STRING_get0_data(uri));
                    std::string_view uri_view(uri_str, ASN1_STRING_length(uri));

                    if (uri_view.starts_with("zatnett://identity/")) {
                        identity = std::string(uri_view);
                        break;
                    }
                }
            }
            sk_GENERAL_NAME_pop_free(san_names, GENERAL_NAME_free);

            if (identity.empty()) {
                return std::unexpected(Error{
                    ErrorCode::CertificateValidationFailed,
                    "No zatnett identity URI in certificate SAN",
                    "SSLConnection::extract_identity"
                });
            }

            return identity;
        }

        // ============================================================================
        // BackendConnection Implementation
        // ============================================================================

        BackendConnection::BackendConnection(int fd) : fd_(fd) {
        }

        BackendConnection::~BackendConnection() {
            close();
        }

        BackendConnection::BackendConnection(BackendConnection &&other) noexcept
            : fd_(other.fd_) {
            other.fd_ = -1;
        }

        BackendConnection &BackendConnection::operator=(BackendConnection &&other) noexcept {
            if (this != &other) {
                close();
                fd_ = other.fd_;
                other.fd_ = -1;
            }
            return *this;
        }

        void BackendConnection::close() {
            if (fd_ >= 0) {
                ::close(fd_);
                fd_ = -1;
            }
        }

        Result<void> BackendConnection::set_nonblocking() {
            if (fd_ < 0) {
                return std::unexpected(Error{
                    ErrorCode::InternalError,
                    "Invalid file descriptor",
                    "BackendConnection::set_nonblocking"
                });
            }

            int flags = fcntl(fd_, F_GETFL, 0);
            if (flags == -1) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to get socket flags",
                    "BackendConnection::set_nonblocking"
                });
            }

            if (fcntl(fd_, F_SETFL, flags | O_NONBLOCK) == -1) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to set non-blocking mode",
                    "BackendConnection::set_nonblocking"
                });
            }

            return {};
        }

        // ============================================================================
        // Session Implementation
        // ============================================================================

        Session::Session(
            SessionId session_id,
            Identity identity,
            SSLConnection ssl_conn,
            std::string target_service,
            std::string target_host,
            uint16_t target_port,
            std::string policy_rule_id
        )
            : session_id_(session_id)
              , identity_(std::move(identity))
              , ssl_conn_(std::move(ssl_conn))
              , target_service_(std::move(target_service))
              , target_host_(std::move(target_host))
              , target_port_(target_port)
              , policy_rule_id_(std::move(policy_rule_id))
              , revalidation_due_(Clock::now()) // Will be set properly after creation
        {
        }

        Session::~Session() {
            // Connections are automatically closed by RAII destructors
        }

        void Session::set_backend_connection(BackendConnection conn) {
            backend_conn_ = std::move(conn);
        }

        void Session::set_state(SessionState state) {
            state_.store(state, std::memory_order_release);
        }

        void Session::begin_draining(TerminationReason reason) {
            termination_reason_ = reason;
            set_state(SessionState::Draining);
        }

        bool Session::needs_revalidation() const {
            return state_.load(std::memory_order_acquire) == SessionState::Active &&
                   Clock::now() >= revalidation_due_;
        }

        void Session::revalidation_complete() {
            revalidation_due_ = Clock::now() + std::chrono::seconds(300); // Default 5 minutes
        }

        void Session::add_bytes_sent(uint64_t bytes) {
            stats_.add_bytes_sent(bytes);
        }

        void Session::add_bytes_received(uint64_t bytes) {
            stats_.add_bytes_received(bytes);
        }

        void Session::update_activity() {
            stats_.update_activity();
        }

        Duration Session::duration() const {
            return stats_.duration();
        }

        Duration Session::idle_time() const {
            return stats_.idle_time();
        }

        // ============================================================================
        // Session ID Generation
        // ============================================================================

        Result<SessionId> generate_session_id() {
            uint64_t high, low;

            if (RAND_bytes(reinterpret_cast<unsigned char *>(&high), sizeof(high)) != 1 ||
                RAND_bytes(reinterpret_cast<unsigned char *>(&low), sizeof(low)) != 1) {
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to generate random session ID",
                    "session::generate_session_id"
                });
            }

            return SessionId(high, low);
        }
    } // namespace session
} // namespace zatnett