#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include <string>
#include <memory>
#include <functional>
#include <map>
#include <vector>
#include <shared_mutex>
#include <cstdint>

namespace zatnett {
    namespace config {
        /**
 * @brief Gateway configuration per §5.2
 */
        struct GatewayConfig {
            std::string listen_address = "0.0.0.0";
            uint16_t tunnel_port = 8443;
            uint16_t cert_issue_port = 8444;
            uint16_t admin_port = 9443;
            uint16_t metrics_port = 9090;
            uint16_t health_port = 8080;
        };

        /**
 * @brief TLS configuration per §5.2
 */
        struct TLSConfig {
            std::string min_version = "1.3";
            std::vector<std::string> cipher_suites = {
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256"
            };
            std::string gateway_cert_path;
            std::string gateway_key_path;
            std::string ca_cert_path;
            std::string ca_key_path;
            std::string ca_key_passphrase_env = "ZATNETT_CA_KEY_PASSPHRASE";
        };

        /**
 * @brief Identity/OIDC configuration per §5.2
 */
        struct IdentityConfig {
            std::string oidc_issuer;
            std::string oidc_client_id;
            int oidc_jwks_cache_ttl_seconds = 3600;
            int token_max_age_seconds = 600;
            int clock_skew_tolerance_seconds = 30;
        };

        /**
 * @brief Session configuration per §5.2
 */
        struct SessionConfig {
            int revalidation_interval_seconds = 300;
            int max_session_duration_seconds = 28800; // 8 hours
            int idle_timeout_seconds = 600; // 10 minutes
            int max_concurrent_per_identity = 10;
        };

        /**
 * @brief Policy configuration per §5.2
 */
        struct PolicyConfig {
            std::string policy_file_path;
            int reload_interval_seconds = 30;
        };

        /**
 * @brief Certificate configuration per §5.2
 */
        struct CertificatesConfig {
            int client_cert_validity_seconds = 3600; // 1 hour
            int gateway_cert_validity_seconds = 86400; // 24 hours
            int renewal_window_seconds = 600; // 10 minutes before expiry
        };

        /**
 * @brief Rate limiting configuration per §5.2
 */
        struct RateLimitingConfig {
            int auth_max_attempts_per_minute = 10;
            int auth_block_duration_seconds = 300; // 5 minutes
            int admin_api_max_requests_per_minute = 60;
        };

        /**
 * @brief Security configuration per security-design.md
 */
        struct SecurityConfig {
            // Rate limiting per endpoint
            int cert_max_requests_per_minute = 10;
            int tunnel_max_requests_per_minute = 100;
            int health_max_requests_per_minute = 300;
            int rate_limit_block_seconds = 300;

            // Nonce/replay protection
            int nonce_ttl_seconds = 3600; // 1 hour
            int nonce_max_entries = 100000;
            int nonce_cleanup_interval_seconds = 300; // 5 minutes

            // Resource monitoring thresholds
            double fd_warning_percent = 80.0;
            double fd_critical_percent = 90.0;
            double memory_warning_percent = 70.0;
            double memory_critical_percent = 80.0;
            double cpu_warning_percent = 80.0;
            double cpu_critical_percent = 90.0;
            double session_warning_percent = 80.0;
            double session_critical_percent = 90.0;
            uint64_t memory_limit_bytes = 2147483648; // 2GB
            int resource_monitor_interval_seconds = 10;

            // Abuse detection thresholds
            int auth_failure_threshold = 5;
            int auth_failure_window_seconds = 300; // 5 minutes
            int connection_flood_threshold = 50;
            int connection_flood_window_seconds = 60; // 1 minute
            int malformed_message_threshold = 10;
            int malformed_window_seconds = 60;
            int invalid_token_threshold = 10;
            int invalid_token_window_seconds = 60;
            int auto_block_score = 100;
            int auto_block_duration_seconds = 300; // 5 minutes
            int abuse_cleanup_interval_seconds = 300; // 5 minutes

            // Security logging
            bool enable_security_logging = true;
            bool log_all_auth_failures = true;
            bool log_all_policy_decisions = true;
        };

        /**
 * @brief Logging configuration per §5.2
 */
        struct LoggingConfig {
            std::string level = "info";
            std::string format = "json";
            std::string output = "stdout";
        };

        /**
 * @brief Metrics configuration per §5.2
 */
        struct MetricsConfig {
            bool enabled = true;
            std::string path = "/metrics";
        };

        /**
 * @brief Complete application configuration per §5.2
 */
        struct AppConfig {
            GatewayConfig gateway;
            TLSConfig tls;
            IdentityConfig identity;
            SessionConfig session;
            PolicyConfig policy;
            CertificatesConfig certificates;
            RateLimitingConfig rate_limiting;
            SecurityConfig security;
            LoggingConfig logging;
            MetricsConfig metrics;
        };

        /**
 * @brief Configuration Store per §5 / §6.4
 *
 * Responsibilities:
 * - YAML configuration loading
 * - Validation against schema (§5.5)
 * - Environment variable overrides (§5.3)
 * - Hot reload via SIGHUP for reloadable sections (§5.4)
 * - Reload callbacks for interested modules
 */
        class ConfigStore {
        public:
            using ReloadCallback = std::function<void(const AppConfig &)>;

            /**
     * @brief Load configuration from YAML file
     *
     * @param config_path Path to YAML configuration file
     * @return Result<std::unique_ptr<ConfigStore>> Loaded config store
     */
            static Result<std::unique_ptr<ConfigStore> > load(const std::string &config_path);

            ~ConfigStore();

            // Non-copyable, non-movable
            ConfigStore(const ConfigStore &) = delete;

            ConfigStore &operator=(const ConfigStore &) = delete;

            /**
     * @brief Get current configuration (thread-safe read)
     */
            AppConfig get() const;

            /**
     * @brief Get a specific config value by dotted key path
     *
     * @param key Dotted key path (e.g., "gateway.tunnel_port")
     * @return Result<std::string> Value as string
     */
            Result<std::string> get_value(const std::string &key) const;

            /**
     * @brief Reload configuration from file (§5.4)
     *
     * Only reloadable sections are updated. Non-reloadable sections
     * (gateway ports, TLS) are ignored during reload.
     *
     * @return Result<void> Success or validation error
     */
            Result<void> reload();

            /**
     * @brief Register a callback for configuration reload events
     *
     * @param section Config section name (e.g., "identity", "policy")
     * @param callback Function to call when section is reloaded
     */
            void register_reload_callback(
                const std::string &section,
                ReloadCallback callback
            );

            /**
     * @brief Get the config file path
     */
            const std::string &config_path() const { return config_path_; }

        private:
            explicit ConfigStore(const std::string &config_path, AppConfig config);

            /**
     * @brief Parse YAML file into AppConfig
     */
            static Result<AppConfig> parse_yaml(const std::string &config_path);

            /**
     * @brief Apply environment variable overrides (§5.3)
     */
            static void apply_env_overrides(AppConfig &config);

            /**
     * @brief Validate configuration values (§5.5)
     */
            static Result<void> validate(const AppConfig &config);

            std::string config_path_;
            AppConfig config_;
            mutable std::shared_mutex mutex_;

            // Reload callbacks per section
            std::map<std::string, std::vector<ReloadCallback> > reload_callbacks_;
        };
    } // namespace config
} // namespace zatnett