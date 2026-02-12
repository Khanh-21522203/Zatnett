#include "session_enforcer.hpp"
#include "backend_proxy.hpp"
#include "common/logging.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cstring>

namespace zatnett {
    namespace gateway {
        // ============================================================================
        // SessionEnforcer Implementation
        // ============================================================================

        Result<std::unique_ptr<SessionEnforcer> > SessionEnforcer::create(
            const SessionEnforcerConfig &config,
            std::shared_ptr<session::SessionStore> session_store,
            std::shared_ptr<policy::PolicyEngine> policy_engine,
            std::shared_ptr<crypto::CertificateAuthority> ca,
            std::shared_ptr<BufferPool> buffer_pool
        ) {
            if (!session_store) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Session store is required",
                    "SessionEnforcer::create"
                });
            }

            if (!policy_engine) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Policy engine is required",
                    "SessionEnforcer::create"
                });
            }

            if (!ca) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate authority is required",
                    "SessionEnforcer::create"
                });
            }

            if (!buffer_pool) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Buffer pool is required",
                    "SessionEnforcer::create"
                });
            }

            return std::unique_ptr<SessionEnforcer>(new SessionEnforcer(
                config, session_store, policy_engine, ca, buffer_pool
            ));
        }

        SessionEnforcer::SessionEnforcer(
            const SessionEnforcerConfig &config,
            std::shared_ptr<session::SessionStore> session_store,
            std::shared_ptr<policy::PolicyEngine> policy_engine,
            std::shared_ptr<crypto::CertificateAuthority> ca,
            std::shared_ptr<BufferPool> buffer_pool
        )
            : config_(config)
              , session_store_(std::move(session_store))
              , policy_engine_(std::move(policy_engine))
              , ca_(std::move(ca))
              , buffer_pool_(std::move(buffer_pool)) {
            ZATNETT_INFO("SessionEnforcer created");
        }

        SessionEnforcer::~SessionEnforcer() {
            stop_revalidation();
            ZATNETT_INFO("SessionEnforcer destroyed");
        }

        void SessionEnforcer::handle_new_connection(
            session::SSLConnection &&ssl_conn,
            const std::string &identity_uri,
            const std::string &source_ip
        ) {
            // Process CONNECT message and create session
            auto result = process_connect(ssl_conn, identity_uri, source_ip);

            if (!result.has_value()) {
                // Send DENY and close connection
                send_deny(ssl_conn, result.error().message,
                          wire::ErrorCode::PolicyDenied);
                sessions_denied_.fetch_add(1, std::memory_order_relaxed);
                return;
            }

            auto session = std::move(*result);

            // Add to session store
            auto add_result = session_store_->add(std::unique_ptr<session::Session>(session.release()));
            if (!add_result.has_value()) {
                send_deny(ssl_conn, add_result.error().message,
                          wire::ErrorCode::CapacityExceeded);
                sessions_denied_.fetch_add(1, std::memory_order_relaxed);
                return;
            }

            sessions_created_.fetch_add(1, std::memory_order_relaxed);

            // Note: In a full implementation, we would hand off the session
            // to a data relay worker here. For now, we just create the session.
        }

        Result<std::unique_ptr<session::Session> > SessionEnforcer::process_connect(
            session::SSLConnection &ssl_conn,
            const std::string &identity_uri,
            const std::string &source_ip
        ) {
            // Wait for CONNECT message (with timeout)
            // For now, use a simple blocking read with timeout

            uint8_t header_buf[5];
            int ret = SSL_read(ssl_conn.get(), header_buf, 5);
            if (ret != 5) {
                return std::unexpected(Error{
                    ErrorCode::InvalidTokenFormat,
                    "Failed to read message header",
                    "SessionEnforcer::process_connect"
                });
            }

            // Parse header
            auto header_result = wire::parse_header({header_buf, 5});
            if (!header_result.has_value()) {
                return std::unexpected(header_result.error());
            }

            const auto &header = *header_result;

            // CONNECT must be the first message
            if (header.type != wire::MessageType::Connect) {
                return std::unexpected(Error{
                    ErrorCode::InvalidTokenFormat,
                    "Expected CONNECT message first",
                    "SessionEnforcer::process_connect"
                });
            }

            // Read payload
            std::vector<uint8_t> payload(header.length);
            if (header.length > 0) {
                size_t total_read = 0;
                while (total_read < header.length) {
                    ret = SSL_read(ssl_conn.get(), payload.data() + total_read, header.length - total_read);
                    if (ret <= 0) {
                        return std::unexpected(Error{
                            ErrorCode::InvalidTokenFormat,
                            "Failed to read CONNECT payload",
                            "SessionEnforcer::process_connect"
                        });
                    }
                    total_read += ret;
                }
            }

            // Parse CONNECT message
            auto connect_result = wire::ConnectMessage::parse(payload);
            if (!connect_result.has_value()) {
                return std::unexpected(connect_result.error());
            }

            const auto &connect_msg = *connect_result;

            ZATNETT_INFO("Received CONNECT: service={}, host={}, port={}",
                         connect_msg->service, connect_msg->host, connect_msg->port);

            // Evaluate policy
            auto policy_result = evaluate_policy(
                identity_uri,
                connect_msg->service,
                connect_msg->host,
                connect_msg->port,
                source_ip
            );

            if (!policy_result.has_value()) {
                return std::unexpected(policy_result.error());
            }

            const auto &decision = *policy_result;

            if (decision.effect == policy::Decision::Deny) {
                ZATNETT_INFO("Policy denied for {} to {}:{} ({})",
                             identity_uri, connect_msg->host, connect_msg->port,
                             decision.reason);

                return std::unexpected(Error{
                    ErrorCode::PolicyDenied,
                    decision.reason,
                    "SessionEnforcer::process_connect"
                });
            }

            // Policy allowed - establish backend connection
            auto backend_result = connect_to_backend(connect_msg->host, connect_msg->port);
            if (!backend_result.has_value()) {
                return std::unexpected(Error{
                    ErrorCode::BackendUnreachable,
                    "Failed to connect to backend: " + backend_result.error().message,
                    "SessionEnforcer::process_connect"
                });
            }

            // Generate session ID
            auto session_id_result = session::generate_session_id();
            if (!session_id_result.has_value()) {
                return std::unexpected(session_id_result.error());
            }

            // Create Identity from URI
            Identity identity;
            identity.sub = extract_subject_from_uri(identity_uri);
            identity.authenticated_at = Clock::now();

            // Create session
            auto session = std::make_unique<session::Session>(
                *session_id_result,
                std::move(identity),
                std::move(ssl_conn),
                connect_msg->service,
                connect_msg->host,
                connect_msg->port,
                decision.matched_rule_id.value_or("")
            );

            session->set_backend_connection(std::move(*backend_result));
            session->revalidation_complete();

            // Send CONNECT_OK
            send_connect_ok(session->client_connection(), session->id());

            ZATNETT_INFO("Session created: {} -> {}:{} (rule: {})",
                         identity_uri, connect_msg->host, connect_msg->port,
                         decision.matched_rule_id.value_or("default"));

            // Emit event
            emit_event(SessionEvent{
                .type = SessionEventType::Created,
                .session_id = session->id(),
                .identity_id = identity.sub,
                .target_service = connect_msg->service,
                .termination_reason = session::TerminationReason::None,
                .bytes_sent = 0,
                .bytes_received = 0,
                .duration = std::chrono::seconds(0)
            });

            return session;
        }

        Result<policy::PolicyDecision> SessionEnforcer::evaluate_policy(
            const std::string &identity_uri,
            const std::string &target_service,
            const std::string &target_host,
            uint16_t target_port,
            const std::string &source_ip
        ) {
            // Build policy context
            policy::PolicyContext ctx;
            ctx.identity.sub = extract_subject_from_uri(identity_uri);
            ctx.target_service = target_service;
            ctx.target_host = target_host;
            ctx.target_port = target_port;
            ctx.source_ip = IPAddress(source_ip);
            ctx.timestamp = Clock::now();

            return policy_engine_->evaluate_detailed(ctx);
        }

        Result<session::BackendConnection> SessionEnforcer::connect_to_backend(
            const std::string &host,
            uint16_t port
        ) {
            // Resolve host
            struct addrinfo hints{};
            hints.ai_family = AF_INET; // IPv4 for now
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_flags = 0;
            hints.ai_protocol = IPPROTO_TCP;

            struct addrinfo *result = nullptr;
            int gai_ret = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &result);
            if (gai_ret != 0) {
                return std::unexpected(Error{
                    ErrorCode::BackendUnreachable,
                    "DNS resolution failed: " + std::string(gai_strerror(gai_ret)),
                    "SessionEnforcer::connect_to_backend"
                });
            }

            // Try to connect
            int fd = -1;
            for (struct addrinfo *rp = result; rp != nullptr; rp = rp->ai_next) {
                fd = socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK, rp->ai_protocol);
                if (fd == -1) continue;

                // Attempt connection
                int ret = connect(fd, rp->ai_addr, rp->ai_addrlen);
                if (ret == 0) {
                    break; // Connected immediately
                }

                if (errno == EINPROGRESS) {
                    // Wait for connection with timeout
                    struct pollfd pfd{};
                    pfd.fd = fd;
                    pfd.events = POLLOUT;

                    int poll_ret = poll(&pfd, 1, config_.backend_connect_timeout_seconds * 1000);
                    if (poll_ret > 0 && (pfd.revents & POLLOUT)) {
                        // Check for connection error
                        int error = 0;
                        socklen_t len = sizeof(error);
                        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == 0) {
                            break; // Connected
                        }
                    }
                }

                // Connection failed, try next address
                close(fd);
                fd = -1;
            }

            freeaddrinfo(result);

            if (fd == -1) {
                return std::unexpected(Error{
                    ErrorCode::BackendUnreachable,
                    "Failed to connect to " + host + ":" + std::to_string(port),
                    "SessionEnforcer::connect_to_backend"
                });
            }

            return session::BackendConnection(fd);
        }

        Result<void> SessionEnforcer::terminate_session(
            const SessionId &session_id,
            session::TerminationReason reason
        ) {
            auto *session = session_store_->get(session_id);
            if (!session) {
                return std::unexpected(Error{
                    ErrorCode::SessionNotFound,
                    "Session not found",
                    "SessionEnforcer::terminate_session"
                });
            }

            // Begin draining
            session->begin_draining(reason);

            // Send TERMINATE to client
            send_terminate(session->client_connection(), session::to_string(reason));

            // Remove from store
            auto remove_result = session_store_->remove(session_id);
            if (!remove_result.has_value()) {
                return std::unexpected(remove_result.error());
            }

            sessions_terminated_.fetch_add(1, std::memory_order_relaxed);

            // Emit event
            auto &removed_session = *remove_result.value();
            emit_event(SessionEvent{
                .type = SessionEventType::Terminated,
                .session_id = removed_session.id(),
                .identity_id = removed_session.identity().sub,
                .target_service = removed_session.target_service(),
                .termination_reason = reason,
                .bytes_sent = removed_session.stats().bytes_sent.load(),
                .bytes_received = removed_session.stats().bytes_received.load(),
                .duration = removed_session.duration()
            });

            return {};
        }

        size_t SessionEnforcer::terminate_sessions_by_identity(
            const std::string &identity_id,
            session::TerminationReason reason
        ) {
            return session_store_->terminate_by_identity(identity_id, reason);
        }

        void SessionEnforcer::start_revalidation() {
            if (revalidation_running_.exchange(true, std::memory_order_acq_rel)) {
                return; // Already running
            }

            revalidation_thread_ = std::thread(&SessionEnforcer::revalidation_loop, this);
            ZATNETT_INFO("Revalidation thread started");
        }

        void SessionEnforcer::stop_revalidation() {
            if (!revalidation_running_.exchange(false, std::memory_order_acq_rel)) {
                return; // Already stopped
            }

            if (revalidation_thread_.joinable()) {
                revalidation_thread_.join();
            }

            ZATNETT_INFO("Revalidation thread stopped");
        }

        void SessionEnforcer::revalidation_loop() {
            while (revalidation_running_.load(std::memory_order_acquire)) {
                // Sleep for revalidation interval
                std::this_thread::sleep_for(
                    std::chrono::seconds(config_.session.revalidation_interval_seconds)
                );

                if (!revalidation_running_.load(std::memory_order_acquire)) {
                    break;
                }

                revalidation_cycles_.fetch_add(1, std::memory_order_relaxed);

                // Revalidate all sessions needing it
                session_store_->for_each_needing_revalidation([this](const session::Session &session) {
                    if (!revalidate_session(const_cast<session::Session &>(session))) {
                        revalidation_failures_.fetch_add(1, std::memory_order_relaxed);
                        terminate_session(session.id(), session::TerminationReason::PolicyChanged);
                    }
                });
            }
        }

        bool SessionEnforcer::revalidate_session(session::Session &session) {
            // Check 1: Certificate still valid?
            auto validate_result = ca_->validate_certificate(
                session.client_connection().get_client_cert_pem()
            );
            if (!validate_result.has_value()) {
                ZATNETT_INFO("Session {} certificate invalid: {}",
                             session.id().to_string(), validate_result.error().message);
                return false;
            }

            // Check 2: Policy still allows access?
            auto policy_result = evaluate_policy(
                session.identity().to_uri(),
                session.target_service(),
                session.target_host(),
                session.target_port(),
                "" // Source IP not tracked in session for now
            );

            if (!policy_result.has_value() ||
                policy_result.value().effect == policy::Decision::Deny) {
                ZATNETT_INFO("Session {} policy changed: {}",
                             session.id().to_string(),
                             policy_result.has_value() ? policy_result.value().reason : "evaluation failed");
                return false;
            }

            // Check 3: Session duration exceeded?
            auto duration = session.duration();
            if (duration.count() > config_.session.max_session_duration_seconds) {
                ZATNETT_INFO("Session {} exceeded max duration", session.id().to_string());
                return false;
            }

            // Check 4: Idle timeout?
            auto idle = session.idle_time();
            if (idle.count() > config_.session.idle_timeout_seconds) {
                ZATNETT_INFO("Session {} idle timeout", session.id().to_string());
                return false;
            }

            // Revalidation passed
            session.revalidation_complete();

            // Emit event
            emit_event(SessionEvent{
                .type = SessionEventType::Revalidated,
                .session_id = session.id(),
                .identity_id = session.identity().sub,
                .target_service = session.target_service(),
                .termination_reason = session::TerminationReason::None,
                .bytes_sent = session.stats().bytes_sent.load(),
                .bytes_received = session.stats().bytes_received.load(),
                .duration = session.duration()
            });

            return true;
        }

        void SessionEnforcer::set_event_callback(SessionEventCallback callback) {
            on_event_ = std::move(callback);
        }

        void SessionEnforcer::send_deny(session::SSLConnection &ssl_conn,
                                        const std::string &reason,
                                        wire::ErrorCode code) {
            wire::DenyMessage deny(reason, code);
            auto data = deny.serialize();

            // Best effort send
            SSL_write(ssl_conn.get(), data.data(), static_cast<int>(data.size()));
        }

        void SessionEnforcer::send_connect_ok(session::SSLConnection &ssl_conn,
                                              const SessionId &session_id) {
            wire::ConnectOkMessage ok(session_id.to_string());
            auto data = ok.serialize();

            SSL_write(ssl_conn.get(), data.data(), static_cast<int>(data.size()));
        }

        void SessionEnforcer::send_terminate(session::SSLConnection &ssl_conn,
                                             const std::string &reason) {
            wire::TerminateMessage term(reason);
            auto data = term.serialize();

            // Best effort send
            SSL_write(ssl_conn.get(), data.data(), static_cast<int>(data.size()));
        }

        void SessionEnforcer::emit_event(const SessionEvent &event) {
            if (on_event_) {
                try {
                    on_event_(event);
                } catch (const std::exception &e) {
                    ZATNETT_WARN("Exception in session event callback: {}", e.what());
                }
            }
        }

        std::string SessionEnforcer::extract_subject_from_uri(const std::string &uri) {
            // URI format: zatnett://identity/{sub}
            constexpr std::string_view prefix = "zatnett://identity/";
            if (uri.starts_with(prefix)) {
                return uri.substr(prefix.length());
            }
            return uri; // Return as-is if not expected format
        }

        SessionEnforcer::Stats SessionEnforcer::get_stats() const {
            return Stats{
                .sessions_created = sessions_created_.load(std::memory_order_relaxed),
                .sessions_terminated = sessions_terminated_.load(std::memory_order_relaxed),
                .sessions_denied = sessions_denied_.load(std::memory_order_relaxed),
                .revalidation_cycles = revalidation_cycles_.load(std::memory_order_relaxed),
                .revalidation_failures = revalidation_failures_.load(std::memory_order_relaxed),
                .active_sessions = session_store_->active_count()
            };
        }

        std::vector<session::Session *> SessionEnforcer::get_active_sessions() const {
            return session_store_->get_all_active();
        }
    } // namespace gateway
} // namespace zatnett