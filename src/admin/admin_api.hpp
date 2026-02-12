#pragma once

#include "common/result.hpp"
#include "common/json_utils.hpp"
#include "session/session_store.hpp"
#include "policy/engine.hpp"
#include "crypto/ca.hpp"
#include <string>
#include <vector>
#include <map>
#include <atomic>
#include <thread>
#include <chrono>
#include <openssl/ssl.h>
#include <nlohmann/json.hpp>

namespace zatnett {
    namespace admin {
        /**
         * @brief Admin API configuration per API spec §1.1
         */
        struct AdminApiConfig {
            std::string listen_address = "127.0.0.1";
            uint16_t port = 9443;

            int max_connections = 100;
            int request_timeout_seconds = 30;

            // mTLS configuration
            std::string server_cert_path;
            std::string server_key_path;
            std::string ca_cert_path;

            // Rate limiting: 60 requests per minute per admin certificate CN
            int max_requests_per_minute = 60;
        };

        /**
         * @brief Admin API server per API specification §1
         *
         * Provides administrative endpoints over mTLS (TLS 1.3):
         * - Policy management: CRUD operations (§1.5)
         * - Session management: list, terminate by ID/identity (§1.6)
         * - Certificate management: list, revoke (§1.7)
         * - System status (§1.8)
         *
         * All endpoints require valid admin-scoped client certificate.
         * All responses follow the standard envelope format (§1.3).
         */
        class AdminApiServer {
        public:
            /**
             * @brief Create admin API server
             */
            static Result<std::unique_ptr<AdminApiServer> > create(
                const AdminApiConfig &config,
                std::shared_ptr<session::SessionStore> session_store,
                std::shared_ptr<policy::PolicyEngine> policy_engine,
                std::shared_ptr<crypto::CertificateAuthority> ca
            );

            ~AdminApiServer();

            // Non-copyable, non-movable
            AdminApiServer(const AdminApiServer &) = delete;

            AdminApiServer &operator=(const AdminApiServer &) = delete;

            /**
             * @brief Start the admin API server
             */
            Result<void> start();

            /**
             * @brief Stop the admin API server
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
                uint64_t session_list_requests;
                uint64_t session_terminate_requests;
                uint64_t policy_requests;
                uint64_t certificate_list_requests;
                uint64_t certificate_revoke_requests;
                uint64_t auth_failures;
                uint64_t rate_limited;
            };

            Stats get_stats() const;

        private:
            explicit AdminApiServer(
                const AdminApiConfig &config,
                std::shared_ptr<session::SessionStore> session_store,
                std::shared_ptr<policy::PolicyEngine> policy_engine,
                std::shared_ptr<crypto::CertificateAuthority> ca
            );

            /**
             * @brief Initialize SSL context with mTLS (TLS 1.3)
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
             * @brief Extract admin identity from client certificate SAN
             */
            std::string extract_admin_identity(SSL *ssl);

            /**
             * @brief Route request to appropriate handler
             */
            void route_request(SSL *ssl, const std::string &method,
                               const std::string &path, const std::string &query,
                               const std::string &body, const std::string &admin_id);

            // =========================================================================
            // Session Endpoints (§1.6)
            // =========================================================================

            /**
             * @brief GET /api/v1/sessions - List sessions with filtering
             */
            void handle_list_sessions(SSL *ssl, const std::map<std::string, std::string> &params);

            /**
             * @brief DELETE /api/v1/sessions/{id} - Terminate session by ID
             */
            void handle_terminate_session(SSL *ssl, const std::string &session_id_str,
                                          const std::string &admin_id);

            /**
             * @brief DELETE /api/v1/sessions?identity={sub} - Terminate sessions by identity
             */
            void handle_terminate_sessions_by_identity(SSL *ssl,
                                                       const std::string &identity_sub,
                                                       const std::string &admin_id);

            // =========================================================================
            // Certificate Management Endpoints (§1.7)
            // =========================================================================

            /**
             * @brief GET /api/v1/certificates - List issued certificates
             */
            void handle_list_certificates(SSL *ssl, const std::map<std::string, std::string> &params);

            /**
             * @brief POST /api/v1/certificates/{serial}/revoke - Revoke certificate
             */
            void handle_revoke_certificate(SSL *ssl, const std::string &serial,
                                           const std::string &body, const std::string &admin_id);

            // =========================================================================
            // Policy Endpoints (§1.5)
            // =========================================================================

            /**
             * @brief POST /api/v1/policies - Create policy
             */
            void handle_create_policy(SSL *ssl, const std::string &body,
                                      const std::string &admin_id);

            /**
             * @brief GET /api/v1/policies - List policies with filtering
             */
            void handle_list_policies(SSL *ssl, const std::map<std::string, std::string> &params);

            /**
             * @brief GET /api/v1/policies/{id} - Get policy details
             */
            void handle_get_policy(SSL *ssl, const std::string &rule_id);

            /**
             * @brief PUT /api/v1/policies/{id} - Update policy (full replace)
             */
            void handle_update_policy(SSL *ssl, const std::string &rule_id,
                                      const std::string &body, const std::string &admin_id);

            /**
             * @brief DELETE /api/v1/policies/{id} - Delete policy
             */
            void handle_delete_policy(SSL *ssl, const std::string &rule_id,
                                      const std::string &admin_id);

            // =========================================================================
            // System Status Endpoint (§1.8)
            // =========================================================================

            /**
             * @brief GET /api/v1/status - System status
             */
            void handle_get_status(SSL *ssl);

            // =========================================================================
            // HTTP Helpers
            // =========================================================================

            /**
             * @brief Read HTTP request from SSL connection
             */
            Result<std::string> read_http_request(SSL *ssl, std::string &method,
                                                  std::string &path,
                                                  std::map<std::string, std::string> &headers);

            /**
             * @brief Send JSON response with standard envelope
             */
            void send_json_response(SSL *ssl, int status_code, const nlohmann::json &body);

            /**
             * @brief Send success response per API spec §1.3
             */
            void send_success_response(SSL *ssl, int status_code, const nlohmann::json &data);

            /**
             * @brief Send error response per API spec §1.4
             */
            void send_error_response(SSL *ssl, int status_code,
                                     const std::string &error_code,
                                     const std::string &error_message);

            /**
             * @brief Parse query string into key-value pairs
             */
            static std::map<std::string, std::string> parse_query_string(const std::string &query);

            /**
             * @brief Split path and query string from full URL path
             */
            static void split_path_query(const std::string &full_path,
                                         std::string &path, std::string &query);

            /**
             * @brief Check rate limit for admin certificate CN
             */
            bool check_rate_limit(const std::string &key);

            /**
             * @brief Record request for rate limiting
             */
            void record_request(const std::string &key);

            /**
             * @brief Format ISO 8601 timestamp
             */
            static std::string format_timestamp(const std::chrono::system_clock::time_point &tp);

            // Configuration
            AdminApiConfig config_;
            std::shared_ptr<session::SessionStore> session_store_;
            std::shared_ptr<policy::PolicyEngine> policy_engine_;
            std::shared_ptr<crypto::CertificateAuthority> ca_;

            // SSL context
            SSL_CTX *ssl_ctx_;

            // Server socket
            int server_fd_;
            std::atomic<bool> running_{false};

            // Thread
            std::thread accept_thread_;

            // Server start time for uptime calculation
            std::chrono::system_clock::time_point start_time_;

            // Rate limiting
            std::map<std::string, std::vector<std::chrono::steady_clock::time_point> > rate_limit_map_;
            std::mutex rate_limit_mutex_;

            // Statistics
            std::atomic<uint64_t> total_requests_{0};
            std::atomic<uint64_t> session_list_requests_{0};
            std::atomic<uint64_t> session_terminate_requests_{0};
            std::atomic<uint64_t> policy_requests_{0};
            std::atomic<uint64_t> certificate_list_requests_{0};
            std::atomic<uint64_t> certificate_revoke_requests_{0};
            std::atomic<uint64_t> auth_failures_{0};
            std::atomic<uint64_t> rate_limited_{0};
        };
    } // namespace admin
} // namespace zatnett
