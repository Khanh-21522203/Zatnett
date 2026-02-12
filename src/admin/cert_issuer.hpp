#pragma once

#include "common/result.hpp"
#include "common/types.hpp"
#include "crypto/ca.hpp"
#include "identity/validator.hpp"
#include <string>
#include <memory>
#include <functional>
#include <atomic>
#include <thread>
#include <map>
#include <openssl/ssl.h>

namespace zatnett {
    namespace admin {
        /**
 * @brief Certificate Issuer configuration per access-flow.md Step 3
 */
        struct CertIssuerConfig {
            std::string listen_address = "0.0.0.0";
            uint16_t port = 8444;

            int max_connections = 1000;
            int request_timeout_seconds = 15;
            int max_request_size = 65536; // 64 KB

            // TLS configuration (one-way TLS - server cert only)
            std::string server_cert_path;
            std::string server_key_path;
            std::string ca_cert_path;

            // Rate limiting
            int max_requests_per_ip_per_minute = 10;
            int rate_limit_block_seconds = 300;

            // Certificate settings
            int client_cert_validity_seconds = 3600; // 1 hour
            int renewal_window_seconds = 600; // 10 minutes before expiry
        };

        /**
 * @brief Certificate issuance request from client
 */
        struct CertIssuanceRequest {
            std::string id_token; // OIDC ID token
            std::string csr_pem; // PEM-encoded CSR
        };

        /**
 * @brief Certificate issuance response to client
 */
        struct CertIssuanceResponse {
            std::string certificate; // PEM-encoded client certificate
            std::string ca_chain; // PEM-encoded CA certificate chain
            std::string expires_at; // ISO 8601 timestamp
            std::string renewal_at; // ISO 8601 timestamp
            std::string session_id; // Optional: for tracking
        };

        /**
 * @brief Certificate Issuer endpoint per access-flow.md Step 3
 *
 * Responsibilities:
 * - Accept certificate issuance requests over HTTPS
 * - Validate OIDC id_token
 * - Validate CSR (EC P-256, signature, SAN matches token)
 * - Issue short-lived client certificate
 * - Rate limiting to prevent abuse
 *
 * Security guarantees:
 * - Private key never leaves client (only CSR with public key is sent)
 * - SAN cannot be forged (validated against token claims)
 * - Certificate is short-lived (1 hour)
 * - Transport security via TLS
 */
        class CertificateIssuer {
        public:
            /**
     * @brief Create a certificate issuer
     *
     * @param config Configuration
     * @param ca Certificate authority for signing
     * @param token_validator Token validator for OIDC tokens
     */
            static Result<std::unique_ptr<CertificateIssuer> > create(
                const CertIssuerConfig &config,
                std::shared_ptr<crypto::CertificateAuthority> ca,
                std::shared_ptr<identity::TokenValidator> token_validator
            );

            ~CertificateIssuer();

            // Non-copyable, non-movable
            CertificateIssuer(const CertificateIssuer &) = delete;

            CertificateIssuer &operator=(const CertificateIssuer &) = delete;

            /**
     * @brief Start the certificate issuer server
     */
            Result<void> start();

            /**
     * @brief Stop the certificate issuer server
     */
            void stop();

            /**
     * @brief Check if server is running
     */
            bool is_running() const { return running_.load(std::memory_order_acquire); }

            /**
     * @brief Get server statistics
     */
            struct Stats {
                uint64_t total_requests;
                uint64_t successful_issuances;
                uint64_t failed_validations;
                uint64_t rate_limited;
                uint64_t active_connections;
            };

            Stats get_stats() const;

        private:
            explicit CertificateIssuer(
                const CertIssuerConfig &config,
                std::shared_ptr<crypto::CertificateAuthority> ca,
                std::shared_ptr<identity::TokenValidator> token_validator
            );

            /**
     * @brief Initialize SSL context
     */
            Result<void> init_ssl_context();

            /**
     * @brief Create server socket
     */
            Result<int> create_server_socket();

            /**
     * @brief Accept loop thread
     */
            void accept_loop();

            /**
     * @brief Handle a single connection
     */
            void handle_connection(int client_fd, const std::string &source_ip);

            /**
     * @brief Process certificate issuance request
     */
            Result<CertIssuanceResponse> process_request(
                const CertIssuanceRequest &request,
                const std::string &source_ip
            );

            /**
     * @brief Validate CSR
     */
            Result<void> validate_csr(
                const std::string &csr_pem,
                const Identity &identity
            );

            /**
     * @brief Check rate limit for source IP
     */
            bool check_rate_limit(const std::string &source_ip);

            /**
     * @brief Record request for rate limiting
     */
            void record_request(const std::string &source_ip);

            /**
     * @brief Send HTTP response
     */
            void send_http_response(int fd, int status_code,
                                    const std::string &status_text,
                                    const std::string &content_type,
                                    const std::string &body);

            /**
     * @brief Parse HTTP request body
     */
            Result<std::string> read_http_request(int fd, std::string &method,
                                                  std::string &path,
                                                  std::map<std::string, std::string> &headers);

            // Configuration
            CertIssuerConfig config_;
            std::shared_ptr<crypto::CertificateAuthority> ca_;
            std::shared_ptr<identity::TokenValidator> token_validator_;

            // SSL context
            SSL_CTX *ssl_ctx_;

            // Server socket
            int server_fd_;
            std::atomic<bool> running_{false};

            // Thread
            std::thread accept_thread_;

            // Rate limiting
            std::map<std::string, std::vector<std::chrono::steady_clock::time_point> > rate_limit_map_;
            std::mutex rate_limit_mutex_;

            // Statistics
            std::atomic<uint64_t> total_requests_{0};
            std::atomic<uint64_t> successful_issuances_{0};
            std::atomic<uint64_t> failed_validations_{0};
            std::atomic<uint64_t> rate_limited_{0};
            std::atomic<uint64_t> active_connections_{0};
        };
    } // namespace admin
} // namespace zatnett