#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "session/session_store.hpp"
#include "session/types.hpp"
#include "policy/engine.hpp"
#include "policy/types.hpp"
#include <string>
#include <vector>
#include <map>
#include <optional>
#include <atomic>
#include <thread>
#include <functional>
#include <openssl/ssl.h>
#include <nlohmann/json.hpp>

namespace zatnett {
namespace admin {

/**
 * @brief Admin API configuration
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

    // Rate limiting
    int max_requests_per_minute = 60;
};

/**
 * @brief Session list filter options
 */
struct SessionFilter {
    std::optional<std::string> identity_id;
    std::optional<std::string> target_service;
    session::SessionState state = session::SessionState::Active;
};

/**
 * @brief Certificate list filter options
 */
struct CertificateFilter {
    std::optional<std::string> identity_id;
    std::optional<std::string> status;  // VALID, REVOKED, EXPIRED
};

/**
 * @brief Policy list filter options
 */
struct PolicyFilter {
    std::optional<std::string> effect; // ALLOW, DENY
    std::optional<std::string> attribute;
};

/**
 * @brief Admin API server per requirements
 *
 * Provides administrative endpoints over mTLS:
 * - Session management (list, terminate)
 * - Policy management (CRUD)
 * - Certificate management (list, revoke)
 * - Health and metrics
 * - System status
 *
 * All endpoints require valid admin-scoped client certificate.
 */
class AdminApiServer {
public:
    /**
     * @brief Session list filter options
     */
    struct SessionFilter {
        std::optional<std::string> identity_id;
        std::optional<std::string> target_service;
        session::SessionState state = session::SessionState::Active;
    };

    /**
     * @brief Certificate list filter options
     */
    struct CertificateFilter {
        std::optional<std::string> identity_id;
        std::optional<std::string> status; // VALID, REVOKED, EXPIRED
    };

    /**
     * @brief Create admin API server
     */
    static Result<std::unique_ptr<AdminApiServer>> create(
        const AdminApiConfig& config,
        std::shared_ptr<session::SessionStore> session_store,
        std::shared_ptr<policy::PolicyEngine> policy_engine
    );

    ~AdminApiServer();

    // Non-copyable, non-movable
    AdminApiServer(const AdminApiServer&) = delete;
    AdminApiServer& operator=(const AdminApiServer&) = delete;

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
        const AdminApiConfig& config,
        std::shared_ptr<session::SessionStore> session_store,
        std::shared_ptr<policy::PolicyEngine> policy_engine
    );

    /**
     * @brief Initialize SSL context with mTLS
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
    void handle_connection(int client_fd, const std::string& source_ip);

    /**
     * @brief Route request to appropriate handler
     */
    void route_request(SSL* ssl, const std::string& method,
                      const std::string& path,
                      const std::string& body);

    // =========================================================================
    // Session Endpoints
    // =========================================================================

    /**
     * @brief GET /api/v1/sessions - List sessions
     */
    void handle_list_sessions(SSL* ssl, const std::string& query);

    /**
     * @brief GET /api/v1/sessions/{id} - Get session details
     */
    void handle_get_session(SSL* ssl, const session::SessionId& session_id);

    /**
     * @brief DELETE /api/v1/sessions/{id} - Terminate session
     */
    void handle_terminate_session(SSL* ssl, const session::SessionId& session_id);

    /**
     * @brief DELETE /api/v1/sessions - Terminate all sessions for identity
     */
    void handle_terminate_sessions(SSL* ssl, const std::string& body);

    // =========================================================================
    // Certificate Management Endpoints
    // =========================================================================

    /**
     * @brief GET /api/v1/certificates - List issued certificates
     */
    void handle_list_certificates(SSL* ssl, const std::string& query);

    /**
     * @brief POST /api/v1/certificates/{serial}/revoke - Revoke certificate by serial
     */
    void handle_revoke_certificate(SSL* ssl, const std::string& serial);

    // =========================================================================
    // Policy Endpoints
    // =========================================================================

    /**
     * @brief GET /api/v1/policies - List policies
     */
    void handle_list_policies(SSL* ssl);

    /**
     * @brief GET /api/v1/policies/{id} - Get policy details
     */
    void handle_get_policy(SSL* ssl, const std::string& rule_id);

    /**
     * @brief POST /api/v1/policies - Create policy
     */
    void handle_create_policy(SSL* ssl, const std::string& body);

    /**
     * @brief PUT /api/v1/policies/{id} - Update policy
     */
    void handle_update_policy(SSL* ssl, const std::string& rule_id,
                             const std::string& body);

    /**
     * @brief DELETE /api/v1/policies/{id} - Delete policy
     */
    void handle_delete_policy(SSL* ssl, const std::string& rule_id);

    // =========================================================================
    // System Status Endpoint
    // =========================================================================

    /**
     * @brief GET /api/v1/status - System status
     */
    void handle_get_status(SSL* ssl);

    // =========================================================================
    // HTTP Helpers
    // =========================================================================

    /**
     * @brief Read HTTP request
     */
    Result<std::string> read_http_request(SSL* ssl, std::string& method,
                                          std::string& path,
                                          std::map<std::string, std::string>& headers);

    /**
     * @brief Send HTTP response
     */
    void send_http_response(SSL* ssl, int status_code,
                           const std::string& status_text,
                           const std::string& content_type,
                           const std::string& body);

    /**
     * @brief Send JSON response
     */
    void send_json_response(SSL* ssl, int status_code,
                           const std::string& status_text,
                           const std::std::string& json);

    /**
     * @brief Send error response
     */
    void send_error_response(SSL* ssl, int status_code,
                            const std::string& error_message);

    /**
     * @brief Check rate limit for source IP
     */
    bool check_rate_limit(const std::string& source_ip);

    /**
     * @brief Record request for rate limiting
     */
    void record_request(const std::string& source_ip);

    /**
     * @brief Generate UUID v4 for request tracking
     */
    static std::string generate_request_id();

    // Configuration
    AdminApiConfig config_;
    std::shared_ptr<session::SessionStore> session_store_;
    std::shared_ptr<policy::PolicyEngine> policy_engine_;

    // SSL context
    SSL_CTX* ssl_ctx_;

    // Server socket
    int server_fd_;
    std::atomic<bool> running_{false};

    // Thread
    std::thread accept_thread_;

    // Rate limiting
    std::map<std::string, std::vector<std::chrono::steady_clock::time_point>> rate_limit_map_;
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

    // UUID generator for request tracking
    std::atomic<uint64_t> request_id_counter_{0};

    // ============================================================================
    // Helper methods for certificate info
    // ============================================================================

    /**
     * @brief Format certificate serial as hex string
     */
    static std::string cert_serial_to_hex(const crypto::CertificateSerial& serial);

    /**
     * @brief Format expiry time as ISO 8601 timestamp
     */
    static std::string format_expiry_time(const std::chrono::system_clock::time_point& tp);

    /**
     * @brief Get certificate status string
     */
    static std::string cert_status_to_string(crypto::CertStatus status);
};

} // namespace admin
} // namespace zatnett
