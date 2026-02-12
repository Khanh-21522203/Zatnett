#pragma once

#include <string>
#include <chrono>
#include <map>
#include <cstdint>

namespace zatnett {
    namespace security {
        /**
 * @brief Severity levels for security events
 *
 * Used for logging and alerting based on event importance.
 */
        enum class Severity {
            Info, ///< Informational events (normal operations)
            Warning, ///< Warning events (suspicious but not critical)
            Critical ///< Critical events (immediate attention required)
        };

        /**
 * @brief Security event types per security-design.md §7.2
 *
 * Each event type corresponds to a security-relevant operation
 * that must be logged for audit and forensic purposes.
 */
        enum class SecurityEventType {
            // Authentication events (INFO/WARN)
            AuthSuccess, ///< Successful authentication
            AuthFailure, ///< Failed authentication attempt
            AuthRateLimited, ///< Rate limited authentication attempt

            // Certificate events (INFO/WARN)
            CertIssued, ///< Certificate issued to client
            CertRevoked, ///< Certificate revoked
            CertValidationFailed, ///< Certificate validation failed
            CertExpiring, ///< Certificate approaching expiry

            // Session events (INFO)
            SessionCreated, ///< New session created
            SessionTerminated, ///< Session terminated
            SessionRevalidated, ///< Session revalidation completed

            // Policy events (INFO/WARN)
            PolicyAllow, ///< Policy evaluation allowed access
            PolicyDeny, ///< Policy evaluation denied access
            PolicyChanged, ///< Policy rule changed

            // Abuse/threat events (CRITICAL)
            AbuseDetected, ///< Abuse pattern detected
            IPBlocked, ///< IP address blocked
            IPUnblocked, ///< IP address unblocked
            SuspiciousActivity, ///< Suspicious activity detected

            // Resource events (WARN/CRITICAL)
            ResourceWarning, ///< Resource usage at warning threshold
            ResourceCritical, ///< Resource usage at critical threshold

            // Configuration events (INFO/WARN)
            ConfigReloaded, ///< Configuration reloaded
            SecurityConfigChanged, ///< Security configuration changed
        };

        /**
 * @brief Abuse pattern types per security-design.md §5.3
 *
 * Each pattern has specific thresholds and detection logic.
 */
        enum class AbusePattern {
            RepeatedAuthFailures, ///< Multiple failed authentication attempts
            ConnectionFlood, ///< Rapid connection attempts
            MalformedMessages, ///< Invalid protocol messages
            InvalidTokenPattern, ///< Repeated invalid token submissions
            CertificateAnomaly, ///< Unusual certificate behavior
            RateLimitAbuse, ///< Consistent rate limit triggering
            ProtocolViolation, ///< Wire protocol violations
            SuspiciousTiming ///< Unusual request timing patterns
        };

        /**
 * @brief Get string name for security event type
 */
        inline const char *security_event_type_name(SecurityEventType type) {
            switch (type) {
                case SecurityEventType::AuthSuccess: return "auth_success";
                case SecurityEventType::AuthFailure: return "auth_failure";
                case SecurityEventType::AuthRateLimited: return "auth_rate_limited";
                case SecurityEventType::CertIssued: return "cert_issued";
                case SecurityEventType::CertRevoked: return "cert_revoked";
                case SecurityEventType::CertValidationFailed: return "cert_validation_failed";
                case SecurityEventType::CertExpiring: return "cert_expiring";
                case SecurityEventType::SessionCreated: return "session_created";
                case SecurityEventType::SessionTerminated: return "session_terminated";
                case SecurityEventType::SessionRevalidated: return "session_revalidated";
                case SecurityEventType::PolicyAllow: return "policy_allow";
                case SecurityEventType::PolicyDeny: return "policy_deny";
                case SecurityEventType::PolicyChanged: return "policy_changed";
                case SecurityEventType::AbuseDetected: return "abuse_detected";
                case SecurityEventType::IPBlocked: return "ip_blocked";
                case SecurityEventType::IPUnblocked: return "ip_unblocked";
                case SecurityEventType::SuspiciousActivity: return "suspicious_activity";
                case SecurityEventType::ResourceWarning: return "resource_warning";
                case SecurityEventType::ResourceCritical: return "resource_critical";
                case SecurityEventType::ConfigReloaded: return "config_reloaded";
                case SecurityEventType::SecurityConfigChanged: return "security_config_changed";
            }
            return "unknown";
        }

        /**
 * @brief Get string name for abuse pattern
 */
        inline const char *abuse_pattern_name(AbusePattern pattern) {
            switch (pattern) {
                case AbusePattern::RepeatedAuthFailures: return "repeated_auth_failures";
                case AbusePattern::ConnectionFlood: return "connection_flood";
                case AbusePattern::MalformedMessages: return "malformed_messages";
                case AbusePattern::InvalidTokenPattern: return "invalid_token_pattern";
                case AbusePattern::CertificateAnomaly: return "certificate_anomaly";
                case AbusePattern::RateLimitAbuse: return "rate_limit_abuse";
                case AbusePattern::ProtocolViolation: return "protocol_violation";
                case AbusePattern::SuspiciousTiming: return "suspicious_timing";
            }
            return "unknown";
        }

        /**
 * @brief Get string name for severity
 */
        inline const char *severity_name(Severity severity) {
            switch (severity) {
                case Severity::Info: return "info";
                case Severity::Warning: return "warning";
                case Severity::Critical: return "critical";
            }
            return "unknown";
        }

        /**
 * @brief Security event structure per security-design.md §7.2
 *
 * This is the standardized format for all security-relevant events.
 * Every security event must be logged with this structure for audit
 * and forensic purposes.
 */
        struct SecurityEvent {
            // Required fields
            SecurityEventType type; ///< Event type
            std::string event_id; ///< UUID for correlation
            uint64_t sequence_number; ///< Monotonic sequence number
            std::chrono::nanoseconds monotonic_timestamp; ///< Monotonic clock timestamp
            std::chrono::system_clock::time_point wall_timestamp; ///< Wall clock timestamp

            // Context fields
            std::string source_ip; ///< Client source IP
            std::string identity_id; ///< User identity (sub)
            std::string session_id; ///< Session ID if applicable
            std::string target_resource; ///< Target resource/service
            std::string details; ///< Human-readable details

            // Classification
            Severity severity; ///< Event severity

            // Additional context (extensible)
            std::map<std::string, std::string> metadata;

            SecurityEvent()
                : type(SecurityEventType::AuthSuccess)
                  , sequence_number(0)
                  , monotonic_timestamp(std::chrono::nanoseconds(0))
                  , wall_timestamp(std::chrono::system_clock::now())
                  , severity(Severity::Info) {
            }

            /**
     * @brief Create a security event with required fields
     */
            static SecurityEvent create(
                SecurityEventType type,
                const std::string &source_ip,
                const std::string &details,
                Severity severity = Severity::Info
            );
        };

        /**
 * @brief Rate limit result with full context
 *
 * Returned by rate limiters to provide detailed information
 * about the rate limit state.
 */
        struct RateLimitResult {
            bool allowed; ///< Whether the request is allowed
            uint64_t current_count; ///< Current request count in window
            uint64_t limit; ///< Configured limit
            uint64_t remaining; ///< Remaining requests in window
            std::chrono::seconds window; ///< Window size in seconds
            std::chrono::seconds retry_after; ///< Seconds until limit resets (if blocked)
            bool is_blocked; ///< If key is in block period

            RateLimitResult()
                : allowed(false)
                  , current_count(0)
                  , limit(0)
                  , remaining(0)
                  , window(0)
                  , retry_after(0)
                  , is_blocked(false) {
            }

            /**
     * @brief Check if rate limited (not allowed)
     */
            bool limited() const { return !allowed; }
        };

        /**
 * @brief Endpoint-specific rate limit configuration
 *
 * Predefined configurations for each endpoint type per security-design.md §5.1
 */
        struct EndpointRateLimit {
            uint64_t max_requests; ///< Maximum requests per window
            std::chrono::seconds window; ///< Time window
            std::chrono::seconds block_duration; ///< Block duration after limit exceeded

            /**
     * @brief Certificate issuance endpoint config (10/min, 5min block)
     */
            static EndpointRateLimit cert_issuance() {
                return {10, std::chrono::seconds(60), std::chrono::seconds(300)};
            }

            /**
     * @brief Tunnel connection endpoint config (100/min, 1min block)
     */
            static EndpointRateLimit tunnel() {
                return {100, std::chrono::seconds(60), std::chrono::seconds(60)};
            }

            /**
     * @brief Admin API endpoint config (60/min, 2min block)
     */
            static EndpointRateLimit admin_api() {
                return {60, std::chrono::seconds(60), std::chrono::seconds(120)};
            }

            /**
     * @brief Health check endpoint config (300/min, 30s block)
     */
            static EndpointRateLimit health() {
                return {300, std::chrono::seconds(60), std::chrono::seconds(30)};
            }

            /**
     * @brief Authentication endpoint config (10/min, 5min block)
     */
            static EndpointRateLimit auth() {
                return {10, std::chrono::seconds(60), std::chrono::seconds(300)};
            }
        };

        /**
 * @brief Resource status for DoS protection monitoring
 */
        struct ResourceStatus {
            double fd_usage_percent; ///< File descriptor usage percentage
            double memory_usage_percent; ///< Memory usage percentage
            double cpu_usage_percent; ///< CPU usage percentage
            double session_usage_percent; ///< Session count percentage

            uint64_t fd_count; ///< Current FD count
            uint64_t fd_limit; ///< FD limit
            uint64_t memory_bytes; ///< Current memory usage
            uint64_t memory_limit; ///< Memory limit
            uint64_t session_count; ///< Current session count
            uint64_t session_limit; ///< Session limit

            bool fd_warning; ///< FD above warning threshold
            bool memory_warning; ///< Memory above warning threshold
            bool cpu_warning; ///< CPU above warning threshold
            bool session_warning; ///< Sessions above warning threshold

            bool fd_critical; ///< FD above critical threshold
            bool memory_critical; ///< Memory above critical threshold
            bool cpu_critical; ///< CPU above critical threshold
            bool session_critical; ///< Sessions above critical threshold

            ResourceStatus()
                : fd_usage_percent(0)
                  , memory_usage_percent(0)
                  , cpu_usage_percent(0)
                  , session_usage_percent(0)
                  , fd_count(0)
                  , fd_limit(0)
                  , memory_bytes(0)
                  , memory_limit(0)
                  , session_count(0)
                  , session_limit(0)
                  , fd_warning(false)
                  , memory_warning(false)
                  , cpu_warning(false)
                  , session_warning(false)
                  , fd_critical(false)
                  , memory_critical(false)
                  , cpu_critical(false)
                  , session_critical(false) {
            }

            /**
     * @brief Check if any resource is in warning state
     */
            bool any_warning() const {
                return fd_warning || memory_warning || cpu_warning || session_warning;
            }

            /**
     * @brief Check if any resource is in critical state
     */
            bool any_critical() const {
                return fd_critical || memory_critical || cpu_critical || session_critical;
            }

            /**
     * @brief Check if system is healthy (no warnings or criticals)
     */
            bool is_healthy() const {
                return !any_warning() && !any_critical();
            }

            /**
     * @brief Check if new connections should be accepted
     *
     * Reject connections if any resource is critical.
     */
            bool should_accept() const {
                return !any_critical();
            }
        };

        /**
 * @brief Resource thresholds for monitoring
 */
        struct ResourceThresholds {
            double fd_warning_percent = 80.0; ///< FD warning threshold
            double fd_critical_percent = 90.0; ///< FD critical threshold
            double memory_warning_percent = 70.0; ///< Memory warning threshold
            double memory_critical_percent = 80.0; ///< Memory critical threshold
            double cpu_warning_percent = 80.0; ///< CPU warning threshold
            double cpu_critical_percent = 90.0; ///< CPU critical threshold
            double session_warning_percent = 80.0; ///< Session warning threshold
            double session_critical_percent = 90.0; ///< Session critical threshold

            std::chrono::seconds cpu_window{30}; ///< CPU averaging window
        };

        /**
 * @brief Abuse pattern thresholds for detection
 */
        struct AbuseThresholds {
            // Repeated auth failures
            uint32_t auth_failure_threshold = 5; ///< Auth failures before flagging
            std::chrono::seconds auth_failure_window{300}; ///< 5 minute window

            // Connection flood
            uint32_t connection_flood_threshold = 50; ///< Connections before flagging
            std::chrono::seconds connection_flood_window{60}; ///< 1 minute window

            // Malformed messages
            uint32_t malformed_message_threshold = 10; ///< Malformed before flagging
            std::chrono::seconds malformed_window{60}; ///< 1 minute window

            // Invalid tokens
            uint32_t invalid_token_threshold = 10; ///< Invalid tokens before flagging
            std::chrono::seconds invalid_token_window{60}; ///< 1 minute window

            // Auto-block thresholds
            uint32_t auto_block_score = 100; ///< Abuse score triggering auto-block
            std::chrono::seconds auto_block_duration{300}; ///< 5 minute auto-block
        };

        /**
 * @brief Abuse detection event
 */
        struct AbuseEvent {
            AbusePattern pattern; ///< Detected pattern type
            std::string source_ip; ///< Source IP address
            std::string identity_id; ///< Associated identity (if any)
            std::string details; ///< Human-readable details
            Severity severity; ///< Event severity
            std::chrono::steady_clock::time_point timestamp; ///< Detection time
            uint32_t abuse_score; ///< Current abuse score for IP

            AbuseEvent()
                : pattern(AbusePattern::RepeatedAuthFailures)
                  , severity(Severity::Warning)
                  , timestamp(std::chrono::steady_clock::now())
                  , abuse_score(0) {
            }
        };
    } // namespace security
} // namespace zatnett