#pragma once

#include <spdlog/spdlog.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/daily_file_sink.h>
#include <spdlog/fmt/ostr.h>
#include <memory>
#include <string>
#include <vector>
#include <atomic>
#include <nlohmann/json.hpp>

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
    // Structured logging helpers — per observability.md §2
    //
    // All structured events are emitted as JSON with:
    //   component, event, message, fields, seq
    // The spdlog JSON pattern adds timestamp, level, thread.
    // ============================================================================

    namespace log {

        /**
         * @brief Global monotonic sequence counter for log ordering.
         *        Gaps indicate dropped logs.
         */
        inline std::atomic<uint64_t>& seq_counter() {
            static std::atomic<uint64_t> counter{0};
            return counter;
        }

        /**
         * @brief Emit a structured log event as a single JSON line.
         *
         * The spdlog pattern already wraps with timestamp/level/thread.
         * This function builds the inner structured payload.
         */
        inline std::string structured(
            const std::string& component,
            const std::string& event,
            const std::string& message,
            const nlohmann::json& fields = nlohmann::json::object()
        ) {
            nlohmann::json j;
            j["component"] = component;
            j["event"] = event;
            j["message"] = message;
            j["seq"] = seq_counter().fetch_add(1, std::memory_order_relaxed);
            j["fields"] = fields;
            return j.dump();
        }

        // ---- Authentication Events (§2.3) ----

        inline void auth_success(
            const std::string& identity,
            const std::string& email,
            const std::string& source_ip,
            const std::string& cert_serial = ""
        ) {
            ZATNETT_INFO("{}", structured("identity", "auth_success",
                "User authenticated successfully",
                {{"identity", identity}, {"email", email},
                 {"source_ip", source_ip}, {"cert_serial", cert_serial}}));
        }

        inline void auth_failure(
            const std::string& reason,
            const std::string& source_ip,
            const std::string& identity = ""
        ) {
            ZATNETT_WARN("{}", structured("identity", "auth_failure",
                "Authentication failed: " + reason,
                {{"reason", reason}, {"source_ip", source_ip},
                 {"identity", identity}}));
        }

        inline void auth_rate_limited(
            const std::string& source_ip,
            uint64_t attempt_count,
            const std::string& block_until = ""
        ) {
            ZATNETT_WARN("{}", structured("identity", "auth_rate_limited",
                "Source IP exceeded auth rate limit",
                {{"source_ip", source_ip}, {"attempt_count", attempt_count},
                 {"block_until", block_until}}));
        }

        // ---- Policy Events (§2.3) ----

        inline void policy_evaluation(
            const std::string& identity,
            const std::string& target,
            const std::string& decision,
            const std::string& rule_id = "",
            const std::string& reason = "",
            double eval_ms = 0.0
        ) {
            ZATNETT_INFO("{}", structured("policy", "policy_evaluation",
                "Policy evaluated",
                {{"identity", identity}, {"target", target}, {"decision", decision},
                 {"rule_id", rule_id}, {"reason", reason}, {"eval_ms", eval_ms}}));
        }

        inline void policy_rule_created(
            const std::string& rule_id,
            const std::string& admin_identity,
            const std::string& rule_summary = ""
        ) {
            ZATNETT_INFO("{}", structured("policy", "policy_rule_created",
                "New policy rule created via Admin API",
                {{"rule_id", rule_id}, {"admin_identity", admin_identity},
                 {"rule_summary", rule_summary}}));
        }

        inline void policy_rule_updated(
            const std::string& rule_id,
            const std::string& admin_identity,
            const std::string& changes = ""
        ) {
            ZATNETT_INFO("{}", structured("policy", "policy_rule_updated",
                "Policy rule updated via Admin API",
                {{"rule_id", rule_id}, {"admin_identity", admin_identity},
                 {"changes", changes}}));
        }

        inline void policy_rule_deleted(
            const std::string& rule_id,
            const std::string& admin_identity
        ) {
            ZATNETT_WARN("{}", structured("policy", "policy_rule_deleted",
                "Policy rule deleted via Admin API",
                {{"rule_id", rule_id}, {"admin_identity", admin_identity}}));
        }

        inline void policy_reloaded(uint64_t rule_count, const std::string& source) {
            ZATNETT_INFO("{}", structured("policy", "policy_reloaded",
                "Policy reloaded",
                {{"rule_count", rule_count}, {"source", source}}));
        }

        // ---- Session Events (§2.3) ----

        inline void session_created(
            const std::string& session_id,
            const std::string& identity,
            const std::string& target,
            const std::string& rule_id,
            const std::string& source_ip
        ) {
            ZATNETT_INFO("{}", structured("session", "session_created",
                "New session established",
                {{"session_id", session_id}, {"identity", identity},
                 {"target", target}, {"rule_id", rule_id}, {"source_ip", source_ip}}));
        }

        inline void session_terminated(
            const std::string& session_id,
            const std::string& identity,
            const std::string& target,
            const std::string& reason,
            double duration_s = 0.0,
            uint64_t bytes_sent = 0,
            uint64_t bytes_received = 0
        ) {
            ZATNETT_INFO("{}", structured("session", "session_terminated",
                "Session ended",
                {{"session_id", session_id}, {"identity", identity}, {"target", target},
                 {"reason", reason}, {"duration_s", duration_s},
                 {"bytes_sent", bytes_sent}, {"bytes_received", bytes_received}}));
        }

        inline void session_revalidated(const std::string& session_id, const std::string& identity) {
            ZATNETT_DEBUG("{}", structured("session", "session_revalidated",
                "Session passed revalidation check",
                {{"session_id", session_id}, {"identity", identity}}));
        }

        inline void session_revalidation_failed(
            const std::string& session_id,
            const std::string& identity,
            const std::string& reason
        ) {
            ZATNETT_WARN("{}", structured("session", "session_revalidation_failed",
                "Session failed revalidation",
                {{"session_id", session_id}, {"identity", identity}, {"reason", reason}}));
        }

        // ---- Certificate Events (§2.3) ----

        inline void cert_issued(
            const std::string& serial,
            const std::string& identity,
            uint64_t validity_seconds,
            const std::string& san = ""
        ) {
            ZATNETT_INFO("{}", structured("crypto", "cert_issued",
                "Client certificate issued",
                {{"serial", serial}, {"identity", identity},
                 {"validity_seconds", validity_seconds}, {"san", san}}));
        }

        inline void cert_revoked(
            const std::string& serial,
            const std::string& identity,
            const std::string& reason,
            const std::string& admin_identity = ""
        ) {
            ZATNETT_WARN("{}", structured("crypto", "cert_revoked",
                "Certificate revoked",
                {{"serial", serial}, {"identity", identity},
                 {"reason", reason}, {"admin_identity", admin_identity}}));
        }

        inline void cert_rotated(
            const std::string& type,
            const std::string& old_serial,
            const std::string& new_serial,
            const std::string& new_expiry
        ) {
            ZATNETT_INFO("{}", structured("crypto", "cert_rotated",
                "Certificate automatically rotated",
                {{"type", type}, {"old_serial", old_serial},
                 {"new_serial", new_serial}, {"new_expiry", new_expiry}}));
        }

        inline void cert_expiry_warning(
            const std::string& type,
            const std::string& serial,
            uint64_t expires_in_seconds
        ) {
            ZATNETT_WARN("{}", structured("crypto", "cert_expiry_warning",
                "Certificate approaching expiry",
                {{"type", type}, {"serial", serial},
                 {"expires_in_seconds", expires_in_seconds}}));
        }

        // ---- System Events (§2.3) ----

        inline void gateway_started(
            const std::string& version,
            const std::string& config_hash,
            const std::string& listen_ports
        ) {
            ZATNETT_INFO("{}", structured("config", "gateway_started",
                "Gateway process started",
                {{"version", version}, {"config_hash", config_hash},
                 {"listen_ports", listen_ports}}));
        }

        inline void gateway_shutdown(
            const std::string& reason,
            uint64_t active_sessions,
            uint64_t drain_duration_ms
        ) {
            ZATNETT_INFO("{}", structured("config", "gateway_shutdown",
                "Gateway shutting down",
                {{"reason", reason}, {"active_sessions", active_sessions},
                 {"drain_duration_ms", drain_duration_ms}}));
        }

        inline void config_reloaded(const std::string& changed_sections) {
            ZATNETT_INFO("{}", structured("config", "config_reloaded",
                "Configuration reloaded",
                {{"changed_sections", changed_sections}}));
        }

        inline void config_reload_failed(const std::string& reason, const std::string& section) {
            ZATNETT_LOG_ERROR("{}", structured("config", "config_reload_failed",
                "Configuration reload failed",
                {{"reason", reason}, {"section", section}}));
        }

        inline void rate_limited(
            const std::string& source_ip,
            const std::string& endpoint,
            uint64_t count
        ) {
            ZATNETT_WARN("{}", structured("admin", "rate_limited",
                "Rate limit triggered",
                {{"source_ip", source_ip}, {"endpoint", endpoint}, {"count", count}}));
        }

        inline void resource_warning(
            const std::string& resource,
            double current,
            double threshold,
            double limit
        ) {
            ZATNETT_WARN("{}", structured("config", "resource_warning",
                "Resource approaching limit",
                {{"resource", resource}, {"current", current},
                 {"threshold", threshold}, {"limit", limit}}));
        }

        // ---- Backward-compatible wrappers ----

        inline void policy_decision(
            const std::string& identity,
            const std::string& resource,
            const std::string& decision,
            const std::string& rule_id = ""
        ) {
            policy_evaluation(identity, resource, decision, rule_id);
        }

        // ---- Legacy convenience wrappers ----

        inline void auth_event(const std::string& event, const std::string& identity = "") {
            ZATNETT_INFO("{}", structured("identity", event,
                event, {{"identity", identity}}));
        }

        inline void tunnel_event(
            const std::string& event,
            const std::string& session_id,
            const std::string& client_ip = ""
        ) {
            ZATNETT_INFO("{}", structured("tunnel", event,
                event, {{"session_id", session_id}, {"client_ip", client_ip}}));
        }

        template<typename T>
        inline void metric(const std::string& name, T value, const std::string& unit = "") {
            ZATNETT_DEBUG("{}", structured("config", "metric",
                name, {{"name", name}, {"value", value}, {"unit", unit}}));
        }

        inline void abuse_detected(
            const std::string& pattern,
            const std::string& source_ip,
            const std::string& details,
            uint32_t abuse_score
        ) {
            ZATNETT_WARN("{}", structured("admin", "abuse_detected",
                "Abuse pattern detected",
                {{"pattern", pattern}, {"source_ip", source_ip},
                 {"details", details}, {"abuse_score", abuse_score}}));
        }

        inline void ip_blocked(
            const std::string& source_ip,
            const std::string& reason,
            uint32_t duration_seconds
        ) {
            ZATNETT_LOG_ERROR("{}", structured("admin", "ip_blocked",
                "IP address blocked",
                {{"source_ip", source_ip}, {"reason", reason},
                 {"duration_seconds", duration_seconds}}));
        }

        inline void nonce_replay(
            const std::string& source_ip,
            const std::string& nonce_prefix
        ) {
            ZATNETT_WARN("{}", structured("identity", "nonce_replay",
                "Nonce replay attempt detected",
                {{"source_ip", source_ip}, {"nonce_prefix", nonce_prefix}}));
        }

    } // namespace log
} // namespace zatnett