#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "session/session.hpp"
#include "session/session_store.hpp"
#include "session/wire_protocol.hpp"
#include "policy/engine.hpp"
#include "crypto/ca.hpp"
#include "buffer_pool.hpp"
#include <string>
#include <memory>
#include <thread>
#include <atomic>
#include <functional>

namespace zatnett {
    namespace gateway {
        // Forward declarations
        class BackendProxy;

        /**
 * @brief Session Enforcer configuration per data-plane.md §3
 */
        struct SessionEnforcerConfig {
            session::SessionConfig session;

            // Backend connection settings
            int backend_connect_timeout_seconds = 5;
            int backend_dns_cache_ttl_seconds = 60;
        };

        /**
 * @brief Callback for session events
 */
        enum class SessionEventType {
            Created,
            Terminated,
            Revalidated,
            DataTransferred
        };

        struct SessionEvent {
            SessionEventType type;
            SessionId session_id;
            std::string identity_id;
            std::string target_service;
            session::TerminationReason termination_reason;
            uint64_t bytes_sent;
            uint64_t bytes_received;
            std::chrono::seconds duration;
        };

        using SessionEventCallback = std::function<void(const SessionEvent &)>;

        /**
 * @brief Session Enforcer per data-plane.md §3
 *
 * Responsibilities:
 * - Session creation with policy evaluation
 * - Session tracking via SessionStore
 * - Periodic revalidation (dedicated thread)
 * - Session termination handling
 * - Wire protocol message processing
 *
 * The Session Enforcer is the core orchestrator between:
 * - TunnelListener (incoming connections)
 * - PolicyEngine (authorization)
 * - BackendProxy (backend connections)
 * - SessionStore (state management)
 */
        class SessionEnforcer {
        public:
            /**
     * @brief Create a Session Enforcer
     *
     * @param config Configuration
     * @param session_store Session store
     * @param policy_engine Policy engine
     * @param ca Certificate authority
     * @param buffer_pool Buffer pool
     */
            static Result<std::unique_ptr<SessionEnforcer> > create(
                const SessionEnforcerConfig &config,
                std::shared_ptr<session::SessionStore> session_store,
                std::shared_ptr<policy::PolicyEngine> policy_engine,
                std::shared_ptr<crypto::CertificateAuthority> ca,
                std::shared_ptr<BufferPool> buffer_pool
            );

            ~SessionEnforcer();

            // Non-copyable, non-movable
            SessionEnforcer(const SessionEnforcer &) = delete;

            SessionEnforcer &operator=(const SessionEnforcer &) = delete;

            // ========================================================================
            // Session Lifecycle
            // ========================================================================

            /**
     * @brief Handle a new authenticated connection
     *
     * This is called by TunnelListener after successful mTLS handshake.
     * The enforcer will:
     * 1. Wait for CONNECT message from client
     * 2. Evaluate policy
     * 3. Create session if allowed
     * 4. Establish backend connection
     * 5. Begin data relay
     *
     * @param conn Client connection info (takes ownership of fd and ssl)
     */
            void handle_new_connection(session::SSLConnection &&ssl_conn,
                                       const std::string &identity_uri,
                                       const std::string &source_ip);

            /**
     * @brief Terminate a session by ID
     *
     * @param session_id Session to terminate
     * @param reason Termination reason
     * @return Result<void> Success or error
     */
            Result<void> terminate_session(const SessionId &session_id,
                                           session::TerminationReason reason);

            /**
     * @brief Terminate all sessions for an identity
     *
     * @param identity_id Identity to terminate sessions for
     * @param reason Termination reason
     * @return size_t Number of sessions terminated
     */
            size_t terminate_sessions_by_identity(const std::string &identity_id,
                                                  session::TerminationReason reason);

            // ========================================================================
            // Revalidation
            // ========================================================================

            /**
     * @brief Start the revalidation thread
     */
            void start_revalidation();

            /**
     * @brief Stop the revalidation thread
     */
            void stop_revalidation();

            // ========================================================================
            // Event Handling
            // ========================================================================

            /**
     * @brief Set callback for session events
     */
            void set_event_callback(SessionEventCallback callback);

            // ========================================================================
            // Statistics
            // ========================================================================

            /**
     * @brief Get session enforcer statistics
     */
            struct Stats {
                uint64_t sessions_created;
                uint64_t sessions_terminated;
                uint64_t sessions_denied;
                uint64_t revalidation_cycles;
                uint64_t revalidation_failures;
                uint64_t active_sessions;
            };

            Stats get_stats() const;

            /**
     * @brief Get active sessions list
     */
            std::vector<session::Session *> get_active_sessions() const;

        private:
            explicit SessionEnforcer(
                const SessionEnforcerConfig &config,
                std::shared_ptr<session::SessionStore> session_store,
                std::shared_ptr<policy::PolicyEngine> policy_engine,
                std::shared_ptr<crypto::CertificateAuthority> ca,
                std::shared_ptr<BufferPool> buffer_pool
            );

            /**
     * @brief Process CONNECT message and create session
     */
            Result<std::unique_ptr<session::Session> > process_connect(
                session::SSLConnection &ssl_conn,
                const std::string &identity_uri,
                const std::string &source_ip
            );

            /**
     * @brief Evaluate policy for connection request
     */
            Result<policy::PolicyDecision> evaluate_policy(
                const std::string &identity_uri,
                const std::string &target_service,
                const std::string &target_host,
                uint16_t target_port,
                const std::string &source_ip
            );

            /**
     * @brief Establish backend connection
     */
            Result<session::BackendConnection> connect_to_backend(
                const std::string &host,
                uint16_t port
            );

            /**
     * @brief Send DENY message to client
     */
            void send_deny(session::SSLConnection &ssl_conn,
                           const std::string &reason,
                           wire::ErrorCode code);

            /**
     * @brief Send CONNECT_OK message to client
     */
            void send_connect_ok(session::SSLConnection &ssl_conn,
                                 const SessionId &session_id);

            /**
     * @brief Send TERMINATE message to client
     */
            void send_terminate(session::SSLConnection &ssl_conn,
                                const std::string &reason);

            /**
     * @brief Revalidation thread main loop
     */
            void revalidation_loop();

            /**
     * @brief Revalidate a single session
     */
            bool revalidate_session(session::Session &session);

            /**
     * @brief Emit session event
     */
            void emit_event(const SessionEvent &event);

            /**
     * @brief Parse identity URI to extract subject
     */
            static std::string extract_subject_from_uri(const std::string &uri);

            // Configuration
            SessionEnforcerConfig config_;

            // Dependencies
            std::shared_ptr<session::SessionStore> session_store_;
            std::shared_ptr<policy::PolicyEngine> policy_engine_;
            std::shared_ptr<crypto::CertificateAuthority> ca_;
            std::shared_ptr<BufferPool> buffer_pool_;

            // Revalidation thread
            std::thread revalidation_thread_;
            std::atomic<bool> revalidation_running_{false};

            // Callbacks
            SessionEventCallback on_event_;

            // Statistics
            std::atomic<uint64_t> sessions_created_{0};
            std::atomic<uint64_t> sessions_terminated_{0};
            std::atomic<uint64_t> sessions_denied_{0};
            std::atomic<uint64_t> revalidation_cycles_{0};
            std::atomic<uint64_t> revalidation_failures_{0};
        };
    } // namespace gateway
} // namespace zatnett