#include <iostream>
#include <memory>
#include <thread>
#include <csignal>
#include <unistd.h>

#include "common/logging.hpp"
#include "common/error.hpp"
#include "common/result.hpp"
#include "common/types.hpp"
#include "common/json_utils.hpp"

#include "crypto/ca.hpp"
#include "identity/jwks_cache.hpp"
#include "identity/validator.hpp"
#include "policy/engine.hpp"
#include "config/config_store.hpp"
#include "session/session_store.hpp"
#include "session/wire_protocol.hpp"

#include "gateway/tunnel_listener.hpp"
#include "gateway/session_enforcer.hpp"
#include "gateway/backend_proxy.hpp"
#include "gateway/buffer_pool.hpp"

#include "admin/cert_issuer.hpp"
#include "admin/health_check.hpp"
#include "admin/admin_api.hpp"

using namespace zatnett;

// Global signal flag
std::atomic<bool> g_shutdown_requested{false};

// Signal handler for graceful shutdown
void signal_handler(int signal) {
    if (signal == SIGTERM || signal == SIGINT) {
        ZATNETT_INFO("Shutdown signal received, initiating graceful shutdown...");
        g_shutdown_requested.store(true, std::memory_order_release);
    }
}

// Signal handler for configuration reload (SIGHUP)
void sighup_handler(int signal) {
    if (signal == SIGHUP) {
        ZATNETT_INFO("SIGHUP received, reloading configuration...");
        // TODO: Trigger config reload
    }
}

int main() {
    // Initialize logger first
    LoggerConfig log_config;
    log_config.name = "zatnett";
    log_config.level = LogLevel::Info;
    log_config.pattern = "%+";
    log_config.stdout_enabled = true;
    log_config.json_format = true;
    Logger::init(log_config);

    ZATNETT_INFO("========================================");
    ZATNETT_INFO("Zatnett Gateway v0.1.0");
    ZATNETT_INFO("========================================");

    // Load configuration
    ZATNETT_INFO("Loading configuration from /etc/zatnett/gateway.yaml...");
    auto config_result = config::ConfigStore::load("/etc/zatnett/gateway.yaml");

    if (!config_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to load configuration: {}",
            config_result.error().to_string());
        return 1;
    }

    auto& config_store = *config_result;

    // Initialize Certificate Authority
    ZATNETT_INFO("Initializing Certificate Authority...");
    crypto::CAConfig ca_config;
    ca_config.common_name = "Zatnett Root CA";
    ca_config.organization = "Zatnett";
    ca_config.country = "US";
    ca_config.root_cert_validity_days = 3650;  // 10 years
    ca_config.gateway_cert_validity_hours = 24;
    ca_config.client_cert_validity_seconds = 3600;  // 1 hour

    auto ca_result = crypto::CertificateAuthority::create(
        "zatnett_ca_password",  // TODO: Load from secure storage
        ca_config
    );

    if (!ca_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to create Certificate Authority: {}",
            ca_result.error().to_string());
        return 1;
    }

    auto& ca = std::shared_ptr<crypto::CertificateAuthority>(std::move(*ca_result));

    // Initialize Identity components
    ZATNETT_INFO("Initializing Identity components...");

    identity::JWKSCache::Config jwks_config;
    jwks_config.cache_ttl_seconds = 3600;  // 1 hour
    jwks_config.oidc_issuer = "https://idp.example.com/realms/zatnett";  // TODO: Load from config
    jwks_config.jwks_uri = "https://idp.example.com/realms/zatnett/.well-known/openid-configuration";

    auto jwks_result = identity::JWKSCache::create(jwks_config);

    if (!jwks_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to create JWKS cache: {}",
            jwks_result.error().to_string());
        return 1;
    }

    auto jwks_cache = std::shared_ptr<identity::JWKSCache>(std::move(*jwks_result));

    identity::TokenValidator::Config validator_config;
    validator_config.issuer = "https://idp.example.com/realms/zatnett";  // TODO: Load from config
    validator_config.audience = "zatnett-gateway";
    validator_config.clock_skew_seconds = 30;
    validator_config.max_token_age_seconds = 600;  // 10 minutes

    auto validator_result = identity::TokenValidator::create(
        jwks_cache,
        validator_config
    );

    if (!validator_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to create Token Validator: {}",
            validator_result.error().to_string());
        return 1;
    }

    auto token_validator = std::shared_ptr<identity::TokenValidator>(std::move(*validator_result));

    // Initialize Policy Engine
    ZATNETT_INFO("Initializing Policy Engine...");
    policy::PolicyEngine::Config policy_config;
    policy_config.rules_path = "/etc/zatnett/policy.yaml";
    policy_config.enable_hot_reload = true;

    auto policy_result = policy::PolicyEngine::create(policy_config);

    if (!policy_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to create Policy Engine: {}",
            policy_result.error().to_string());
        return 1;
    }

    auto policy_engine = std::shared_ptr<policy::PolicyEngine>(std::move(*policy_result));

    // Initialize Session Store
    ZATNETT_INFO("Initializing Session Store...");
    session::SessionStore::Config session_config;
    session_config.revalidation_interval_seconds = 300;  // 5 minutes
    session_config.max_session_duration_seconds = 28800;  // 8 hours
    session_config.idle_timeout_seconds = 600;  // 10 minutes

    auto session_store_result = session::SessionStore::create(session_config);

    if (!session_store_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to create Session Store: {}",
            session_store_result.error().to_string());
        return 1;
    }

    auto session_store = std::shared_ptr<session::SessionStore>(std::move(*session_store_result));

    // Initialize Buffer Pool
    ZATNETT_INFO("Initializing Buffer Pool...");
    gateway::BufferPool::Config buffer_config;
    buffer_config.buffer_size = 16384;  // 16 KB
    buffer_config.num_buffers = 1000;  // For 10K sessions

    auto buffer_pool_result = gateway::BufferPool::create(buffer_config);

    if (!buffer_pool_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to create Buffer Pool: {}",
            buffer_pool_result.error().to_string());
        return 1;
    }

    auto buffer_pool = std::shared_ptr<gateway::BufferPool>(std::move(*buffer_pool_result));

    // Initialize Tunnel Listener (Data Plane)
    ZATNETT_INFO("Initializing Tunnel Listener (Data Plane)...");
    gateway::TunnelListener::Config tunnel_config;
    tunnel_config.listen_address = "0.0.0.0";
    tunnel_config.port = 8443;
    tunnel_config.max_connections = 10000;
    tunnel_config.max_connections_per_ip = 100;
    tunnel_config.accept_backlog = 1024;
    tunnel_config.handshake_timeout_seconds = 10;
    tunnel_config.gateway_cert_path = "/etc/zatnett/certs/gateway.crt";
    tunnel_config.gateway_key_path = "/etc/zatnett/certs/gateway.key";
    tunnel_config.ca_cert_path = "/etc/zatnett/certs/ca.crt";
    tunnel_config.cipher_suites = {
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_GCM_SHA256"
    };

    auto tunnel_result = gateway::TunnelListener::create(
        tunnel_config,
        ca,
        buffer_pool
    );

    if (!tunnel_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to create Tunnel Listener: {}",
            tunnel_result.error().to_string());
        return 1;
    }

    auto tunnel_listener = std::shared_ptr<gateway::TunnelListener>(std::move(*tunnel_result));

    // Set up session enforcer callback
    tunnel_listener->set_new_connection_callback(
        [&session_store, &policy_engine](gateway::ClientConnection&& client) {
            // Extract identity from client certificate
            auto identity_result = client.identity_uri;
            if (!identity_result.has_value()) {
                ZATNETT_LOG_ERROR("Failed to extract identity from client certificate");
                // Send DENY response
                // TODO: Send DENY response
                close(client.fd);
                return;
            }

            auto identity = *identity_result;

            // Wait for CONNECT message
            // TODO: Handle CONNECT message and policy evaluation
        }
    );

    // Register signal handlers
    std::signal(SIGTERM, signal_handler);
    std::signal(SIGINT, signal_handler);
    std::signal(SIGHUP, sighup_handler);

    // Ignore SIGPIPE
    std::signal(SIGPIPE, SIG_IGN);

    // Start Tunnel Listener
    ZATNETT_INFO("Starting Tunnel Listener on port 8443...");
    auto start_result = tunnel_listener->start();

    if (!start_result.has_value()) {
        ZATNETT_LOG_ERROR("Failed to start Tunnel Listener: {}",
            start_result.error().to_string());
    return 1;
    }

    ZATNETT_INFO("Tunnel Listener started successfully");
    ZATNETT_INFO("Gateway is ready to accept connections");

    // Main loop - simple wait for shutdown
    while (!g_shutdown_requested.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    // Shutdown sequence
    ZATNETT_INFO("Shutdown requested, stopping all components...");

    // Stop accepting new connections
    tunnel_listener->stop();

    // Wait a bit for active connections to drain
    std::this_thread::sleep_for(std::chrono::seconds(5));

    // TODO: Terminate all active sessions
    session_store->terminate_all(session::TerminationReason::GatewayShutdown);

    tunnel_listener->stop();

    ZATNETT_INFO("All components stopped");
    Logger::shutdown();

    return 0;
}
