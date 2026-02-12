#include "config/config_store.hpp"
#include "common/logging.hpp"
#include <yaml-cpp/yaml.h>
#include <fstream>
#include <cstdlib>

namespace zatnett {
    namespace config {
        // ============================================================================
        // Factory
        // ============================================================================

        Result<std::unique_ptr<ConfigStore> > ConfigStore::load(const std::string &config_path) {
            if (config_path.empty()) {
                return make_error<std::unique_ptr<ConfigStore> >(Error{
                    ErrorCode::ConfigFileNotFound,
                    "Configuration file path is empty"
                });
            }

            // Check file exists
            {
                std::ifstream f(config_path);
                if (!f.good()) {
                    return make_error<std::unique_ptr<ConfigStore> >(Error{
                        ErrorCode::ConfigFileNotFound,
                        "Configuration file not found: " + config_path
                    });
                }
            }

            // Parse YAML
            auto config_result = parse_yaml(config_path);
            if (!config_result.has_value()) {
                return make_error<std::unique_ptr<ConfigStore> >(config_result.error());
            }

            // Apply environment variable overrides (§5.3)
            apply_env_overrides(*config_result);

            // Validate (§5.5)
            auto validate_result = validate(*config_result);
            if (!validate_result.has_value()) {
                return make_error<std::unique_ptr<ConfigStore> >(validate_result.error());
            }

            return std::unique_ptr<ConfigStore>(
                new ConfigStore(config_path, std::move(*config_result)));
        }

        ConfigStore::ConfigStore(const std::string &config_path, AppConfig config)
            : config_path_(config_path)
              , config_(std::move(config)) {
        }

        ConfigStore::~ConfigStore() = default;

        // ============================================================================
        // Accessors
        // ============================================================================

        AppConfig ConfigStore::get() const {
            std::shared_lock<std::shared_mutex> lock(mutex_);
            return config_;
        }

        Result<std::string> ConfigStore::get_value(const std::string &key) const {
            std::shared_lock<std::shared_mutex> lock(mutex_);

            // Gateway section
            if (key == "gateway.listen_address") return config_.gateway.listen_address;
            if (key == "gateway.tunnel_port") return std::to_string(config_.gateway.tunnel_port);
            if (key == "gateway.cert_issue_port") return std::to_string(config_.gateway.cert_issue_port);
            if (key == "gateway.admin_port") return std::to_string(config_.gateway.admin_port);
            if (key == "gateway.metrics_port") return std::to_string(config_.gateway.metrics_port);
            if (key == "gateway.health_port") return std::to_string(config_.gateway.health_port);

            // TLS section
            if (key == "tls.min_version") return config_.tls.min_version;
            if (key == "tls.gateway_cert_path") return config_.tls.gateway_cert_path;
            if (key == "tls.gateway_key_path") return config_.tls.gateway_key_path;
            if (key == "tls.ca_cert_path") return config_.tls.ca_cert_path;
            if (key == "tls.ca_key_path") return config_.tls.ca_key_path;

            // Identity section
            if (key == "identity.oidc_issuer") return config_.identity.oidc_issuer;
            if (key == "identity.oidc_client_id") return config_.identity.oidc_client_id;
            if (key == "identity.oidc_jwks_cache_ttl_seconds") return std::to_string(
                config_.identity.oidc_jwks_cache_ttl_seconds);
            if (key == "identity.token_max_age_seconds") return std::to_string(config_.identity.token_max_age_seconds);
            if (key == "identity.clock_skew_tolerance_seconds") return std::to_string(
                config_.identity.clock_skew_tolerance_seconds);

            // Policy section
            if (key == "policy.policy_file_path") return config_.policy.policy_file_path;
            if (key == "policy.reload_interval_seconds") return std::to_string(config_.policy.reload_interval_seconds);

            // Certificates section
            if (key == "certificates.client_cert_validity_seconds") return std::to_string(
                config_.certificates.client_cert_validity_seconds);
            if (key == "certificates.gateway_cert_validity_seconds") return std::to_string(
                config_.certificates.gateway_cert_validity_seconds);
            if (key == "certificates.renewal_window_seconds") return std::to_string(
                config_.certificates.renewal_window_seconds);

            // Logging section
            if (key == "logging.level") return config_.logging.level;
            if (key == "logging.format") return config_.logging.format;
            if (key == "logging.output") return config_.logging.output;

            return make_error<std::string>(Error{
                ErrorCode::ConfigInvalidValue,
                "Unknown configuration key: " + key
            });
        }

        // ============================================================================
        // Reload (§5.4)
        // ============================================================================

        Result<void> ConfigStore::reload() {
            // Parse new config
            auto new_config_result = parse_yaml(config_path_);
            if (!new_config_result.has_value()) {
                ZATNETT_WARN("Config reload failed (parse): {}", new_config_result.error().to_string());
                return make_void_error(Error{
                    ErrorCode::ConfigHotReloadFailed,
                    "Failed to parse config during reload: " + new_config_result.error().message
                });
            }

            apply_env_overrides(*new_config_result);

            auto validate_result = validate(*new_config_result);
            if (!validate_result.has_value()) {
                ZATNETT_WARN("Config reload failed (validation): {}", validate_result.error().to_string());
                return make_void_error(Error{
                    ErrorCode::ConfigHotReloadFailed,
                    "Config validation failed during reload: " + validate_result.error().message
                });
            }

            // §5.4: Only update reloadable sections
            {
                std::unique_lock<std::shared_mutex> lock(mutex_);

                // Reloadable: identity, session, policy, certificates, rate_limiting, logging.level
                config_.identity = new_config_result->identity;
                config_.session = new_config_result->session;
                config_.policy = new_config_result->policy;
                config_.certificates = new_config_result->certificates;
                config_.rate_limiting = new_config_result->rate_limiting;
                config_.logging = new_config_result->logging;

                // NOT reloadable: gateway.* (ports), tls.*
            }

            ZATNETT_INFO("Configuration reloaded successfully from {}", config_path_);

            // Notify callbacks
            AppConfig current = get();
            for (const auto &[section, callbacks]: reload_callbacks_) {
                for (const auto &cb: callbacks) {
                    cb(current);
                }
            }

            return make_void_result();
        }

        void ConfigStore::register_reload_callback(
            const std::string &section,
            ReloadCallback callback
        ) {
            reload_callbacks_[section].push_back(std::move(callback));
        }

        // ============================================================================
        // YAML Parsing
        // ============================================================================

        Result<AppConfig> ConfigStore::parse_yaml(const std::string &config_path) {
            try {
                YAML::Node root = YAML::LoadFile(config_path);
                AppConfig config;

                // Gateway
                if (auto gw = root["gateway"]) {
                    if (gw["listen_address"]) config.gateway.listen_address = gw["listen_address"].as<std::string>();
                    if (gw["tunnel_port"]) config.gateway.tunnel_port = gw["tunnel_port"].as<uint16_t>();
                    if (gw["cert_issue_port"]) config.gateway.cert_issue_port = gw["cert_issue_port"].as<uint16_t>();
                    if (gw["admin_port"]) config.gateway.admin_port = gw["admin_port"].as<uint16_t>();
                    if (gw["metrics_port"]) config.gateway.metrics_port = gw["metrics_port"].as<uint16_t>();
                    if (gw["health_port"]) config.gateway.health_port = gw["health_port"].as<uint16_t>();
                }

                // TLS
                if (auto tls = root["tls"]) {
                    if (tls["min_version"]) config.tls.min_version = tls["min_version"].as<std::string>();
                    if (tls["cipher_suites"] && tls["cipher_suites"].IsSequence()) {
                        config.tls.cipher_suites.clear();
                        for (const auto &cs: tls["cipher_suites"]) {
                            config.tls.cipher_suites.push_back(cs.as<std::string>());
                        }
                    }
                    if (tls["gateway_cert_path"])
                        config.tls.gateway_cert_path = tls["gateway_cert_path"].as<std::string>();
                    if (tls["gateway_key_path"])
                        config.tls.gateway_key_path = tls["gateway_key_path"].as<std::string>();
                    if (tls["ca_cert_path"]) config.tls.ca_cert_path = tls["ca_cert_path"].as<std::string>();
                    if (tls["ca_key_path"]) config.tls.ca_key_path = tls["ca_key_path"].as<std::string>();
                    if (tls["ca_key_passphrase_env"])
                        config.tls.ca_key_passphrase_env = tls["ca_key_passphrase_env"].as<std::string>();
                }

                // Identity
                if (auto id = root["identity"]) {
                    if (id["oidc_issuer"]) config.identity.oidc_issuer = id["oidc_issuer"].as<std::string>();
                    if (id["oidc_client_id"]) config.identity.oidc_client_id = id["oidc_client_id"].as<std::string>();
                    if (id["oidc_jwks_cache_ttl_seconds"])
                        config.identity.oidc_jwks_cache_ttl_seconds = id["oidc_jwks_cache_ttl_seconds"].as<int>();
                    if (id["token_max_age_seconds"])
                        config.identity.token_max_age_seconds = id["token_max_age_seconds"].as<int>();
                    if (id["clock_skew_tolerance_seconds"])
                        config.identity.clock_skew_tolerance_seconds = id["clock_skew_tolerance_seconds"].as<int>();
                }

                // Session
                if (auto sess = root["session"]) {
                    if (sess["revalidation_interval_seconds"])
                        config.session.revalidation_interval_seconds = sess["revalidation_interval_seconds"].as<int>();
                    if (sess["max_session_duration_seconds"])
                        config.session.max_session_duration_seconds = sess["max_session_duration_seconds"].as<int>();
                    if (sess["idle_timeout_seconds"])
                        config.session.idle_timeout_seconds = sess["idle_timeout_seconds"].as<int>();
                    if (sess["max_concurrent_per_identity"])
                        config.session.max_concurrent_per_identity = sess["max_concurrent_per_identity"].as<int>();
                }

                // Policy
                if (auto pol = root["policy"]) {
                    if (pol["policy_file_path"])
                        config.policy.policy_file_path = pol["policy_file_path"].as<std::string>();
                    if (pol["reload_interval_seconds"])
                        config.policy.reload_interval_seconds = pol["reload_interval_seconds"].as<int>();
                }

                // Certificates
                if (auto certs = root["certificates"]) {
                    if (certs["client_cert_validity_seconds"])
                        config.certificates.client_cert_validity_seconds = certs["client_cert_validity_seconds"].as<
                            int>();
                    if (certs["gateway_cert_validity_seconds"])
                        config.certificates.gateway_cert_validity_seconds = certs["gateway_cert_validity_seconds"].as<
                            int>();
                    if (certs["renewal_window_seconds"])
                        config.certificates.renewal_window_seconds = certs["renewal_window_seconds"].as<int>();
                }

                // Rate limiting
                if (auto rl = root["rate_limiting"]) {
                    if (rl["auth_max_attempts_per_minute"])
                        config.rate_limiting.auth_max_attempts_per_minute = rl["auth_max_attempts_per_minute"].as<
                            int>();
                    if (rl["auth_block_duration_seconds"])
                        config.rate_limiting.auth_block_duration_seconds = rl["auth_block_duration_seconds"].as<int>();
                    if (rl["admin_api_max_requests_per_minute"])
                        config.rate_limiting.admin_api_max_requests_per_minute = rl["admin_api_max_requests_per_minute"]
                                .as<int>();
                }

                // Logging
                if (auto log = root["logging"]) {
                    if (log["level"]) config.logging.level = log["level"].as<std::string>();
                    if (log["format"]) config.logging.format = log["format"].as<std::string>();
                    if (log["output"]) config.logging.output = log["output"].as<std::string>();
                }

                // Metrics
                if (auto met = root["metrics"]) {
                    if (met["enabled"]) config.metrics.enabled = met["enabled"].as<bool>();
                    if (met["path"]) config.metrics.path = met["path"].as<std::string>();
                }

                return config;
            } catch (const YAML::BadFile &e) {
                return make_error<AppConfig>(Error{
                    ErrorCode::ConfigFileNotFound,
                    std::string("Failed to open config file: ") + e.what()
                });
            } catch (const YAML::Exception &e) {
                return make_error<AppConfig>(Error{
                    ErrorCode::ConfigParseError,
                    std::string("YAML parse error: ") + e.what()
                });
            }
        }

        // ============================================================================
        // Environment Variable Overrides (§5.3)
        // ============================================================================

        void ConfigStore::apply_env_overrides(AppConfig &config) {
            // Pattern: ZATNETT_<SECTION>_<KEY>
            auto get_env = [](const char *name) -> std::string {
                const char *val = std::getenv(name);
                return val ? std::string(val) : "";
            };

            auto get_env_int = [&get_env](const char *name, int &target) {
                std::string val = get_env(name);
                if (!val.empty()) {
                    try { target = std::stoi(val); } catch (...) {
                    }
                }
            };

            // Gateway overrides
            {
                std::string v = get_env("ZATNETT_GATEWAY_LISTEN_ADDRESS");
                if (!v.empty()) config.gateway.listen_address = v;
            } {
                std::string v = get_env("ZATNETT_GATEWAY_TUNNEL_PORT");
                if (!v.empty()) {
                    try { config.gateway.tunnel_port = static_cast<uint16_t>(std::stoi(v)); } catch (...) {
                    }
                }
            }

            // Identity overrides
            {
                std::string v = get_env("ZATNETT_IDENTITY_OIDC_ISSUER");
                if (!v.empty()) config.identity.oidc_issuer = v;
            } {
                std::string v = get_env("ZATNETT_IDENTITY_OIDC_CLIENT_ID");
                if (!v.empty()) config.identity.oidc_client_id = v;
            }

            // Policy overrides
            {
                std::string v = get_env("ZATNETT_POLICY_POLICY_FILE_PATH");
                if (!v.empty()) config.policy.policy_file_path = v;
            }

            // Logging overrides
            {
                std::string v = get_env("ZATNETT_LOGGING_LEVEL");
                if (!v.empty()) config.logging.level = v;
            }

            // Rate limiting overrides
            get_env_int("ZATNETT_RATE_LIMITING_AUTH_MAX_ATTEMPTS_PER_MINUTE",
                        config.rate_limiting.auth_max_attempts_per_minute);

            // Certificate overrides
            get_env_int("ZATNETT_CERTIFICATES_CLIENT_CERT_VALIDITY_SECONDS",
                        config.certificates.client_cert_validity_seconds);
        }

        // ============================================================================
        // Validation (§5.5)
        // ============================================================================

        Result<void> ConfigStore::validate(const AppConfig &config) {
            // All port numbers are in range [1, 65535]
            auto check_port = [](uint16_t port, const std::string &name) -> Result<void> {
                if (port == 0) {
                    return make_void_error(Error{
                        ErrorCode::ConfigValidationFailed,
                        name + " must be in range [1, 65535], got: 0"
                    });
                }
                return make_void_result();
            };

            auto r = check_port(config.gateway.tunnel_port, "gateway.tunnel_port");
            if (!r.has_value()) return r;
            r = check_port(config.gateway.cert_issue_port, "gateway.cert_issue_port");
            if (!r.has_value()) return r;
            r = check_port(config.gateway.admin_port, "gateway.admin_port");
            if (!r.has_value()) return r;
            r = check_port(config.gateway.metrics_port, "gateway.metrics_port");
            if (!r.has_value()) return r;
            r = check_port(config.gateway.health_port, "gateway.health_port");
            if (!r.has_value()) return r;

            // TLS min_version must be "1.3"
            if (config.tls.min_version != "1.3") {
                return make_void_error(Error{
                    ErrorCode::ConfigValidationFailed,
                    "tls.min_version must be \"1.3\", got: \"" + config.tls.min_version + "\""
                });
            }

            // OIDC issuer must be HTTPS URL (if set)
            if (!config.identity.oidc_issuer.empty()) {
                if (config.identity.oidc_issuer.find("https://") != 0) {
                    return make_void_error(Error{
                        ErrorCode::ConfigValidationFailed,
                        "identity.oidc_issuer must be an HTTPS URL, got: " + config.identity.oidc_issuer
                    });
                }
            }

            // All duration values must be positive
            auto check_positive = [](int val, const std::string &name) -> Result<void> {
                if (val <= 0) {
                    return make_void_error(Error{
                        ErrorCode::ConfigValidationFailed,
                        name + " must be a positive integer, got: " + std::to_string(val)
                    });
                }
                return make_void_result();
            };

            r = check_positive(config.identity.oidc_jwks_cache_ttl_seconds, "identity.oidc_jwks_cache_ttl_seconds");
            if (!r.has_value()) return r;
            r = check_positive(config.identity.token_max_age_seconds, "identity.token_max_age_seconds");
            if (!r.has_value()) return r;
            r = check_positive(config.session.revalidation_interval_seconds, "session.revalidation_interval_seconds");
            if (!r.has_value()) return r;
            r = check_positive(config.session.max_session_duration_seconds, "session.max_session_duration_seconds");
            if (!r.has_value()) return r;
            r = check_positive(config.session.idle_timeout_seconds, "session.idle_timeout_seconds");
            if (!r.has_value()) return r;

            // Client cert validity ≤ 24 hours (86400 seconds)
            if (config.certificates.client_cert_validity_seconds > 86400) {
                return make_void_error(Error{
                    ErrorCode::ConfigValidationFailed,
                    "certificates.client_cert_validity_seconds must be <= 86400 (24 hours), got: "
                    + std::to_string(config.certificates.client_cert_validity_seconds)
                });
            }
            r = check_positive(config.certificates.client_cert_validity_seconds,
                               "certificates.client_cert_validity_seconds");
            if (!r.has_value()) return r;
            r = check_positive(config.certificates.gateway_cert_validity_seconds,
                               "certificates.gateway_cert_validity_seconds");
            if (!r.has_value()) return r;

            // Rate limit values must be positive
            r = check_positive(config.rate_limiting.auth_max_attempts_per_minute,
                               "rate_limiting.auth_max_attempts_per_minute");
            if (!r.has_value()) return r;
            r = check_positive(config.rate_limiting.auth_block_duration_seconds,
                               "rate_limiting.auth_block_duration_seconds");
            if (!r.has_value()) return r;
            r = check_positive(config.rate_limiting.admin_api_max_requests_per_minute,
                               "rate_limiting.admin_api_max_requests_per_minute");
            if (!r.has_value()) return r;

            return make_void_result();
        }
    } // namespace config
} // namespace zatnett