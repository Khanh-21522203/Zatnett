#pragma once

#include "types.hpp"
#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "crypto/ca.hpp"
#include <string>
#include <memory>
#include <functional>
#include <chrono>
#include <openssl/ssl.h>

namespace zatnett {
    namespace session {
        // Forward declarations
        class SessionStore;

        /**
 * @brief RAII wrapper for SSL connection
 *
 * Manages an OpenSSL SSL connection with proper cleanup.
 */
        class SSLConnection {
        public:
            explicit SSLConnection(SSL *ssl, int fd);

            ~SSLConnection();

            // Non-copyable
            SSLConnection(const SSLConnection &) = delete;

            SSLConnection &operator=(const SSLConnection &) = delete;

            // Movable
            SSLConnection(SSLConnection &&other) noexcept;

            SSLConnection &operator=(SSLConnection &&other) noexcept;

            /**
     * @brief Get raw SSL pointer
     */
            SSL *get() const { return ssl_; }

            /**
     * @brief Get file descriptor
     */
            int fd() const { return fd_; }

            /**
     * @brief Check if connection is valid
     */
            explicit operator bool() const { return ssl_ != nullptr; }

            /**
     * @brief Shutdown TLS connection cleanly
     */
            void shutdown();

            /**
     * @brief Close the connection
     */
            void close();

            /**
     * @brief Get client certificate PEM
     */
            std::string get_client_cert_pem() const;

            /**
     * @brief Extract identity from client certificate
     */
            Result<std::string> extract_identity() const;

        private:
            SSL *ssl_;
            int fd_;
            std::string client_cert_pem_;
        };

        /**
 * @brief RAII wrapper for backend TCP connection
 */
        class BackendConnection {
        public:
            BackendConnection() : fd_(-1) {
            }

            explicit BackendConnection(int fd);

            ~BackendConnection();

            // Non-copyable
            BackendConnection(const BackendConnection &) = delete;

            BackendConnection &operator=(const BackendConnection &) = delete;

            // Movable
            BackendConnection(BackendConnection &&other) noexcept;

            BackendConnection &operator=(BackendConnection &&other) noexcept;

            /**
     * @brief Get file descriptor
     */
            int fd() const { return fd_; }

            /**
     * @brief Check if connection is valid
     */
            explicit operator bool() const { return fd_ >= 0; }

            /**
     * @brief Close the connection
     */
            void close();

            /**
     * @brief Set non-blocking mode
     */
            Result<void> set_nonblocking();

        private:
            int fd_;
        };

        /**
 * @brief Active session object per data-plane.md §3.2
 *
 * Represents an active tunnel session from client to backend.
 */
        class Session {
        public:
            using Ptr = std::unique_ptr<Session>;

            /**
     * @brief Create a new session
     *
     * @param session_id Unique session identifier
     * @param identity Authenticated user identity
     * @param ssl_conn Client SSL connection (takes ownership)
     * @param target_service Target service name
     * @param target_host Target host
     * @param target_port Target port
     * @param policy_rule_id Rule that authorized this session
     */
            Session(
                SessionId session_id,
                Identity identity,
                SSLConnection ssl_conn,
                std::string target_service,
                std::string target_host,
                uint16_t target_port,
                std::string policy_rule_id
            );

            ~Session();

            // Non-copyable, non-movable (owned by SessionStore)
            Session(const Session &) = delete;

            Session &operator=(const Session &) = delete;

            Session(Session &&) = delete;

            Session &operator=(Session &&) = delete;

            // ========================================================================
            // Accessors
            // ========================================================================

            const SessionId &id() const { return session_id_; }
            const Identity &identity() const { return identity_; }
            const std::string &target_service() const { return target_service_; }
            const std::string &target_host() const { return target_host_; }
            uint16_t target_port() const { return target_port_; }
            const std::string &policy_rule_id() const { return policy_rule_id_; }
            SessionState state() const { return state_; }
            const SessionStats &stats() const { return stats_; }
            TimePoint created_at() const { return stats_.created_at; }
            TimePoint revalidation_due() const { return revalidation_due_; }

            // ========================================================================
            // Connection Access (for data relay)
            // ========================================================================

            SSLConnection &client_connection() { return ssl_conn_; }
            const SSLConnection &client_connection() const { return ssl_conn_; }

            BackendConnection &backend_connection() { return backend_conn_; }
            const BackendConnection &backend_connection() const { return backend_conn_; }

            /**
     * @brief Set backend connection (takes ownership)
     */
            void set_backend_connection(BackendConnection conn);

            // ========================================================================
            // State Management
            // ========================================================================

            /**
     * @brief Set session state
     */
            void set_state(SessionState state);

            /**
     * @brief Begin draining for termination
     */
            void begin_draining(TerminationReason reason);

            /**
     * @brief Get termination reason (if any)
     */
            TerminationReason termination_reason() const { return termination_reason_; }

            /**
     * @brief Check if session needs revalidation
     */
            bool needs_revalidation() const;

            /**
     * @brief Mark revalidation complete
     */
            void revalidation_complete();

            // ========================================================================
            // Statistics
            // ========================================================================

            /**
     * @brief Record bytes sent to backend
     */
            void add_bytes_sent(uint64_t bytes);

            /**
     * @brief Record bytes received from backend
     */
            void add_bytes_received(uint64_t bytes);

            /**
     * @brief Update last activity timestamp
     */
            void update_activity();

            /**
     * @brief Get session duration
     */
            Duration duration() const;

            /**
     * @brief Get idle time
     */
            Duration idle_time() const;

        private:
            SessionId session_id_;
            Identity identity_;
            SSLConnection ssl_conn_;
            BackendConnection backend_conn_;

            std::string target_service_;
            std::string target_host_;
            uint16_t target_port_;
            std::string policy_rule_id_;

            std::atomic<SessionState> state_{SessionState::Active};
            TerminationReason termination_reason_{TerminationReason::None};
            TimePoint revalidation_due_;

            SessionStats stats_;
        };

        /**
 * @brief Generate a new cryptographically random session ID
 *
 * Uses OpenSSL RAND_bytes for 128-bit random generation.
 *
 * @return Result<SessionId> Generated session ID or error
 */
        Result<SessionId> generate_session_id();
    } // namespace session
} // namespace zatnett