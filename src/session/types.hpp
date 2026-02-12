#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include <string>
#include <chrono>
#include <atomic>
#include <optional>

namespace zatnett {
    namespace session {
        /**
 * @brief Session state enumeration per data-plane.md §3.2
 */
        enum class SessionState {
            Active, ///< Session is active and processing traffic
            Draining, ///< Session is draining buffered data before termination
            Terminated ///< Session has been terminated
        };

        /**
 * @brief Reason for session termination
 */
        enum class TerminationReason {
            None, ///< No termination (session active)
            ClientDisconnect, ///< Client closed connection
            BackendDisconnect, ///< Backend closed connection
            IdleTimeout, ///< No activity for idle_timeout_seconds
            MaxDurationExceeded, ///< Session exceeded max_session_duration_seconds
            CertificateInvalid, ///< Client certificate revoked or expired
            PolicyChanged, ///< Policy no longer allows this session
            AdminRevoked, ///< Explicit admin revocation
            CapacityExceeded, ///< System capacity limit reached
            ConnectionError, ///< Network connection error
            TlsError, ///< TLS/SSL error
            ProtocolError, ///< Wire protocol error
            Shutdown ///< Gateway shutdown
        };

        /**
 * @brief Convert TerminationReason to string
 */
        inline const char *to_string(TerminationReason reason) {
            switch (reason) {
                case TerminationReason::None: return "none";
                case TerminationReason::ClientDisconnect: return "client_disconnect";
                case TerminationReason::BackendDisconnect: return "backend_disconnect";
                case TerminationReason::IdleTimeout: return "idle_timeout";
                case TerminationReason::MaxDurationExceeded: return "max_duration_exceeded";
                case TerminationReason::CertificateInvalid: return "certificate_invalid";
                case TerminationReason::PolicyChanged: return "policy_changed";
                case TerminationReason::AdminRevoked: return "admin_revoked";
                case TerminationReason::CapacityExceeded: return "capacity_exceeded";
                case TerminationReason::ConnectionError: return "connection_error";
                case TerminationReason::TlsError: return "tls_error";
                case TerminationReason::ProtocolError: return "protocol_error";
                case TerminationReason::Shutdown: return "shutdown";
            }
            return "unknown";
        }

        /**
 * @brief Session statistics per data-plane.md §3.2
 */
        struct SessionStats {
            std::atomic<uint64_t> bytes_sent{0}; ///< Client → Backend bytes
            std::atomic<uint64_t> bytes_received{0}; ///< Backend → Client bytes
            TimePoint created_at; ///< Session creation time
            std::atomic<uint64_t> last_activity_ns{0}; ///< Last activity timestamp (nanoseconds since epoch)

            SessionStats() : created_at(Clock::now()) {
                update_activity();
            }

            /**
     * @brief Update last activity timestamp
     */
            void update_activity() {
                auto now = Clock::now();
                last_activity_ns.store(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                        now.time_since_epoch()
                    ).count(),
                    std::memory_order_relaxed
                );
            }

            /**
     * @brief Get last activity as TimePoint
     */
            TimePoint last_activity() const {
                return TimePoint(std::chrono::nanoseconds(last_activity_ns.load(std::memory_order_relaxed)));
            }

            /**
     * @brief Get session duration
     */
            Duration duration() const {
                return std::chrono::duration_cast<Duration>(Clock::now() - created_at);
            }

            /**
     * @brief Get idle time since last activity
     */
            Duration idle_time() const {
                return std::chrono::duration_cast<Duration>(Clock::now() - last_activity());
            }

            /**
     * @brief Add bytes sent (client → backend)
     */
            void add_bytes_sent(uint64_t bytes) {
                bytes_sent.fetch_add(bytes, std::memory_order_relaxed);
                update_activity();
            }

            /**
     * @brief Add bytes received (backend → client)
     */
            void add_bytes_received(uint64_t bytes) {
                bytes_received.fetch_add(bytes, std::memory_order_relaxed);
                update_activity();
            }

            /**
     * @brief Get total bytes transferred
     */
            uint64_t total_bytes() const {
                return bytes_sent.load(std::memory_order_relaxed) +
                       bytes_received.load(std::memory_order_relaxed);
            }
        };

        /**
 * @brief Session configuration per data-plane.md §3.5
 */
        struct SessionConfig {
            int revalidation_interval_seconds = 300; ///< 5 minutes
            int max_session_duration_seconds = 28800; ///< 8 hours
            int idle_timeout_seconds = 600; ///< 10 minutes
            int max_concurrent_per_identity = 10;
            int max_concurrent_sessions = 10000;
        };
    } // namespace session
} // namespace zatnett