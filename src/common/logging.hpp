#pragma once

#include <spdlog/spdlog.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/daily_file_sink.h>
#include <spdlog/fmt/ostr.h>
#include <memory>
#include <string>
#include <vector>

namespace zatnett {
    /**
 * @brief Log level enumeration
 */
    enum class LogLevel {
        Trace = 0,
        Debug = 1,
        Info = 2,
        Warn = 3,
        Error = 4,
        Critical = 5,
        Off = 6
    };

    /**
 * @brief Logger configuration
 */
    struct LoggerConfig {
        std::string name = "zatnett";
        LogLevel level = LogLevel::Info;
        std::string pattern = "%+"; // Default: [timestamp] [logger] [level] message
        bool stdout_enabled = true;
        bool file_enabled = false;
        std::string file_path = "/var/log/zatnett/zatnett.log";
        size_t max_file_size = 1048576 * 100; // 100 MB
        size_t max_files = 10;
        bool rotate_on_open = false;
        bool json_format = true; // Use JSON format for structured logging
    };

    /**
 * @brief Zatnett logger wrapper
 *
 * Provides a thread-safe, structured logging interface wrapping spdlog.
 * Supports both console and file logging with rotation.
 */
    class Logger {
    public:
        /**
     * @brief Initialize logger with configuration
     */
        static void init(const LoggerConfig &config = LoggerConfig{});

        /**
     * @brief Get the default logger instance
     */
        static std::shared_ptr<spdlog::logger> get();

        /**
     * @brief Set global log level
     */
        static void set_level(LogLevel level);

        /**
     * @brief Flush logs immediately
     */
        static void flush();

        /**
     * @brief Shutdown logger
     */
        static void shutdown();

        /**
     * @brief Create a module-specific logger
     */
        static std::shared_ptr<spdlog::logger> create_logger(
            const std::string &name,
            const LoggerConfig &config = LoggerConfig{}
        );

    private:
        static LoggerConfig config_;
        static std::shared_ptr<spdlog::logger> default_logger_;
        static bool initialized_;
    };

    // ============================================================================
    // Logging macros
    // ============================================================================

#define ZATNETT_TRACE(...)    SPDLOG_TRACE(__VA_ARGS__)
#define ZATNETT_DEBUG(...)    SPDLOG_DEBUG(__VA_ARGS__)
#define ZATNETT_INFO(...)     SPDLOG_INFO(__VA_ARGS__)
#define ZATNETT_WARN(...)     SPDLOG_WARN(__VA_ARGS__)
#define ZATNETT_LOG_ERROR(...) SPDLOG_ERROR(__VA_ARGS__)
#define ZATNETT_CRITICAL(...) SPDLOG_CRITICAL(__VA_ARGS__)

    // Module-specific logging
#define ZATNETT_LOG_MODULE(module, level, ...) \
    SPDLOG_LOGGER_CALL(spdlog::get(module), spdlog::level::level, __VA_ARGS__)

    // ============================================================================
    // Structured logging helpers
    // ============================================================================

    namespace log {
        /**
 * @brief Log authentication event
 */
        inline void auth_event(const std::string &event, const std::string &identity = "") {
            if (identity.empty()) {
                ZATNETT_INFO("[AUTH] {}", event);
            } else {
                ZATNETT_INFO("[AUTH] {} identity={}", event, identity);
            }
        }

        /**
 * @brief Log policy decision
 */
        inline void policy_decision(
            const std::string &identity,
            const std::string &resource,
            const std::string &decision,
            const std::string &rule_id = ""
        ) {
            if (rule_id.empty()) {
                ZATNETT_INFO("[POLICY] identity={} resource={} decision={}",
                             identity, resource, decision);
            } else {
                ZATNETT_INFO("[POLICY] identity={} resource={} decision={} rule={}",
                             identity, resource, decision, rule_id);
            }
        }

        /**
 * @brief Log session event
 */
        inline void session_event(
            const std::string &event,
            const std::string &session_id,
            const std::string &details = ""
        ) {
            if (details.empty()) {
                ZATNETT_INFO("[SESSION] {} session={}", event, session_id);
            } else {
                ZATNETT_INFO("[SESSION] {} session={} {}", event, session_id, details);
            }
        }

        /**
 * @brief Log certificate event
 */
        inline void cert_event(
            const std::string &event,
            const std::string &serial,
            const std::string &identity = ""
        ) {
            if (identity.empty()) {
                ZATNETT_INFO("[CERT] {} serial={}", event, serial);
            } else {
                ZATNETT_INFO("[CERT] {} serial={} identity={}", event, serial, identity);
            }
        }

        /**
 * @brief Log tunnel event
 */
        inline void tunnel_event(
            const std::string &event,
            const std::string &session_id,
            const std::string &client_ip = ""
        ) {
            if (client_ip.empty()) {
                ZATNETT_INFO("[TUNNEL] {} session={}", event, session_id);
            } else {
                ZATNETT_INFO("[TUNNEL] {} session={} client={}", event, session_id, client_ip);
            }
        }

        /**
 * @brief Log configuration change
 */
        inline void config_change(const std::string &section, const std::string &details = "") {
            if (details.empty()) {
                ZATNETT_INFO("[CONFIG] Reloaded section: {}", section);
            } else {
                ZATNETT_INFO("[CONFIG] Reloaded section: {} - {}", section, details);
            }
        }

        /**
 * @brief Log performance metric
 */
        template<typename T>
        inline void metric(const std::string &name, T value, const std::string &unit = "") {
            if (unit.empty()) {
                ZATNETT_DEBUG("[METRIC] {}={}", name, value);
            } else {
                ZATNETT_DEBUG("[METRIC] {}={} {}", name, value, unit);
            }
        }

        // ============================================================================
        // Security event logging (per security-design.md §7.2)
        // ============================================================================

        /**
 * @brief Log security event
 */
        inline void security_event(
            const std::string &event_type,
            const std::string &source_ip,
            const std::string &details,
            const std::string &severity = "info",
            const std::string &identity_id = "",
            const std::string &session_id = ""
        ) {
            if (identity_id.empty() && session_id.empty()) {
                ZATNETT_INFO("[SECURITY] type={} ip={} severity={} details={}",
                             event_type, source_ip, severity, details);
            } else if (session_id.empty()) {
                ZATNETT_INFO("[SECURITY] type={} ip={} identity={} severity={} details={}",
                             event_type, source_ip, identity_id, severity, details);
            } else {
                ZATNETT_INFO("[SECURITY] type={} ip={} identity={} session={} severity={} details={}",
                             event_type, source_ip, identity_id, session_id, severity, details);
            }
        }

        /**
 * @brief Log authentication success
 */
        inline void auth_success(
            const std::string &identity_id,
            const std::string &source_ip,
            const std::string &method = "certificate"
        ) {
            security_event("auth_success", source_ip,
                           "Authentication successful via " + method,
                           "info", identity_id);
        }

        /**
 * @brief Log authentication failure
 */
        inline void auth_failure(
            const std::string &source_ip,
            const std::string &reason,
            const std::string &identity_id = ""
        ) {
            security_event("auth_failure", source_ip,
                           "Authentication failed: " + reason,
                           "warning", identity_id);
        }

        /**
 * @brief Log rate limit event
 */
        inline void rate_limit(
            const std::string &source_ip,
            const std::string &endpoint,
            uint64_t count,
            uint64_t limit
        ) {
            ZATNETT_WARN("[SECURITY] type=rate_limited ip={} endpoint={} count={} limit={}",
                         source_ip, endpoint, count, limit);
        }

        /**
 * @brief Log abuse detection event
 */
        inline void abuse_detected(
            const std::string &pattern,
            const std::string &source_ip,
            const std::string &details,
            uint32_t abuse_score
        ) {
            ZATNETT_WARN("[SECURITY] type=abuse_detected ip={} pattern={} score={} details={}",
                         source_ip, pattern, abuse_score, details);
        }

        /**
 * @brief Log IP blocked event
 */
        inline void ip_blocked(
            const std::string &source_ip,
            const std::string &reason,
            uint32_t duration_seconds
        ) {
            ZATNETT_LOG_ERROR("[SECURITY] type=ip_blocked ip={} duration={}s reason={}",
                              source_ip, duration_seconds, reason);
        }

        /**
 * @brief Log resource warning
 */
        inline void resource_warning(
            const std::string &resource,
            double usage_percent,
            double threshold_percent
        ) {
            ZATNETT_WARN("[SECURITY] type=resource_warning resource={} usage={:.1f}% threshold={:.1f}%",
                         resource, usage_percent, threshold_percent);
        }

        /**
 * @brief Log resource critical
 */
        inline void resource_critical(
            const std::string &resource,
            double usage_percent,
            double threshold_percent
        ) {
            ZATNETT_LOG_ERROR("[SECURITY] type=resource_critical resource={} usage={:.1f}% threshold={:.1f}%",
                              resource, usage_percent, threshold_percent);
        }

        /**
 * @brief Log nonce replay attempt
 */
        inline void nonce_replay(
            const std::string &source_ip,
            const std::string &nonce_prefix
        ) {
            ZATNETT_WARN("[SECURITY] type=nonce_replay ip={} nonce={}... ",
                         source_ip, nonce_prefix);
        }
    } // namespace log
} // namespace zatnett