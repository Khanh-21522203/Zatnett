#include "admin_api.hpp"

#include "common/logging.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>
#include <nlohmann/json.hpp>

namespace zatnett {
namespace admin {

// ============================================================================
// AdminApiServer Implementation
// ============================================================================

Result<std::unique_ptr<AdminApiServer>> AdminApiServer::create(
    const AdminApiConfig& config,
    std::shared_ptr<session::SessionStore> session_store,
    std::shared_ptr<policy::PolicyEngine> policy_engine
) {
    if (!session_store) {
        return std::unexpected(Error{
            ErrorCode::InvalidArgument,
            "Session store is required",
            "AdminApiServer::create"
        });
    }

    if (!policy_engine) {
        return std::unexpected(Error{
            ErrorCode::InvalidArgument,
            "Policy engine is required",
            "AdminApiServer::create"
        });
    }

    auto server = std::unique_ptr<AdminApiServer>(
        new AdminApiServer(config, session_store, policy_engine)
    );

    auto result = server->init_ssl_context();
    if (!result.has_value()) {
        return std::unexpected(result.error());
    }

    return server;
}

AdminApiServer::AdminApiServer(
    const AdminApiConfig& config,
    std::shared_ptr<session::SessionStore> session_store,
    std::shared_ptr<policy::PolicyEngine> policy_engine
)
    : config_(config)
    , session_store_(std::move(session_store))
    , policy_engine_(std::move(policy_engine))
    , ssl_ctx_(nullptr)
    , server_fd_(-1)
{
}

AdminApiServer::~AdminApiServer() {
    stop();

    if (ssl_ctx_) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
    }
}

Result<void> AdminApiServer::init_ssl_context() {
    // Create TLS context with mTLS
    ssl_ctx_ = SSL_CTX_new(TLS_server_method());
    if (!ssl_ctx_) {
        return std::unexpected(Error{
            ErrorCode::CryptoInitializationFailed,
            "Failed to create SSL context",
            "AdminApiServer::init_ssl_context"
        });
    }

    // TLS 1.2 minimum (broad compatibility for admin tools)
    if (SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
        return std::unexpected(Error{
            ErrorCode::CryptoInitializationFailed,
            "Failed to set minimum TLS version",
            "AdminApiServer::init_ssl_context"
        });
    }

    // Load server certificate
    if (SSL_CTX_use_certificate_file(ssl_ctx_, config_.server_cert_path.c_str(),
                                     SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
        return std::unexpected(Error{
            ErrorCode::CACertificateNotFound,
            "Failed to load server certificate: " + config_.server_cert_path,
            "AdminApiServer::init_ssl_context"
        });
    }

    // Load server private key
    if (SSL_CTX_use_PrivateKey_file(ssl_ctx_, config_.server_key_path.c_str(),
                                     SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
        return std::unexpected(Error{
            ErrorCode::CACertificateNotFound,
            "Failed to load server private key",
            "AdminApiServer::init_ssl_context"
        });
    }

    // Load CA certificate for client verification
    if (SSL_CTX_load_verify_locations(ssl_ctx_, config_.ca_cert_path.c_str(),
                                      nullptr) != 1) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
        return std::unexpected(Error{
            ErrorCode::CACertificateNotFound,
            "Failed to load CA certificate: " + config_.ca_cert_path,
            "AdminApiServer::init_ssl_context"
        });
    }

    // Require client certificate (mTLS)
    SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       nullptr);
    SSL_CTX_set_verify_depth(ssl_ctx_, 1);
    ZATNETT_INFO("Admin API SSL context initialized (mTLS) on port {}", config_.port);
    return {};
}

Result<int> AdminApiServer::create_server_socket() {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return std::unexpected(Error{
            ErrorCode::IOError,
            "Failed to create socket",
            "AdminApiServer::create_server_socket"
        });
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.port);
    inet_pton(AF_INET, config_.listen_address.c_str(), &addr.sin_addr);

    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return std::unexpected(Error{
            ErrorCode::IOError,
            "Failed to bind to " + config_.listen_address + ":" +
            std::to_string(config_.port),
            "AdminApiServer::create_server_socket"
        });
    }

    if (listen(fd, 128) < 0) {
        close(fd);
        return std::unexpected(Error{
            ErrorCode::IOError,
            "Failed to listen on socket",
            "AdminApiServer::create_server_socket"
        });
    }

    ZATNETT_INFO("Admin API server socket created on {}:{}", config_.listen_address, config_.port);

    return fd;
}

Result<void> AdminApiServer::start() {
    if (running_.exchange(true, std::memory_order_acq_rel)) {
        return {};
    }

    auto socket_result = create_server_socket();
    if (!socket_result.has_value()) {
        running_.store(false, std::memory_order_release);
        return std::unexpected(socket_result.error());
    }

    server_fd_ = *socket_result;

    accept_thread_ = std::thread(&AdminApiServer::accept_loop, this);

    ZATNETT_INFO("Admin API server started on port {}", config_.port);

    return {};
}

void AdminApiServer::stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }

    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }

    if (server_fd_ >= 0) {
        close(server_fd_);
        server_fd_ = -1;
    }

    ZATNETT_INFO("Admin API server stopped");
}

bool AdminApiServer::is_running() const {
    return running_.load(std::memory_order_acquire);
}

AdminApiServer::Stats AdminApiServer::get_stats() const {
    return Stats{
        .total_requests = total_requests_.load(std::memory_order_relaxed),
        .session_list_requests = session_list_requests_.load(std::memory_order_relaxed),
        .session_terminate_requests = session_terminate_requests_.load(std::memory_order_relaxed),
        .policy_requests = policy_requests_.load(std::memory_order_relaxed),
        .auth_failures = auth_failures_.load(std::memory_order_relaxed),
        .rate_limited = rate_limited_.load(std::memory_order_relaxed)
    };
}

// ============================================================================
// HTTP Helpers
// ============================================================================

Result<std::string> AdminApiServer::read_http_request(
    SSL* ssl,
    std::string& method,
    std::string& path,
    std::map<std::string, std::string>& headers
) {
    char buffer[4096];
    std::string request_data;
    size_t content_length = 0;
    bool headers_complete = false;
    size_t header_end = 0;

    while (!headers_complete) {
        ssize_t n = SSL_read(ssl, buffer, sizeof(buffer));

        if (n <= 0) {
            return std::unexpected(Error{
                ErrorCode::IOError,
                "Failed to read request",
                "AdminApiServer::read_http_request"
            });
        }

        request_data.append(buffer, n);
        header_end = request_data.find("\r\n\r\n");
        if (header_end != std::string::npos) {
            headers_complete = true;
        }
    }

    // Parse request line and headers
    std::istringstream iss(request_data.substr(0, header_end));
    std::string line;

    if (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();

        std::istringstream rl(line);
        rl >> method >> path;
    }

    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = line.substr(0, colon);
            std::string value = line.substr(colon + 1);

            // Trim whitespace
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t') {
                value.erase(0, 1);
            }

            for (auto& c : key) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }

            headers[key] = value;

            if (key == "content-length") {
                content_length = std::stoul(value);
            }
        }
    }

    size_t body_start = header_end + 4;
    std::string body = request_data.substr(body_start);

    while (body.size() < content_length) {
        ssize_t n = SSL_read(ssl, buffer, std::min(sizeof(buffer),
                        content_length - body.size()));

        if (n <= 0) break;

        body.append(buffer, n);
    }

    return body;
}

void AdminApiServer::send_http_response(SSL* ssl, int status_code,
                                        const std::string& status_text,
                                        const std::string& content_type,
                                        const std::string& body) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status_code << " " << status_text << "\r\n";
    oss << "Content-Type: " << content_type << "\r\n";
    oss << "Content-Length: " << body.size() << "\r\n";
    oss << "Connection: close\r\n";
    oss << "\r\n";
    oss << body;

    std::string response = oss.str();

    SSL_write(ssl, response.c_str(), static_cast<int>(response.size()));
}

void AdminApiServer::send_json_response(SSL* ssl, int status_code,
                                        const std::string& status_text,
                                        const std::string& json) {
    send_http_response(ssl, status_code, status_text, "application/json", json);
}

void AdminApiServer::send_error_response(SSL* ssl, int status_code,
                                         const std::string& error_message) {
    nlohmann::json error;
    error["error"] = error_message;
    send_json_response(ssl, status_code, "Error", error.dump());
}

bool AdminApiServer::check_rate_limit(const std::string& source_ip) {
    std::lock_guard lock(rate_limit_mutex_);

    auto it = rate_limit_map_.find(source_ip);
    if (it == rate_limit_map_.end()) {
        return true;
    }

    auto& requests = it->second;
    auto now = std::chrono::steady_clock::now();
    auto cutoff = now - std::chrono::minutes(1);

    size_t count = 0;
    for (const auto& time : requests) {
        if (time > cutoff) {
            ++count;
        }
    }

    return count < static_cast<size_t>(config_.max_requests_per_minute);
}

void AdminApiServer::record_request(const std::string& source_ip) {
    std::lock_guard lock(rate_limit_mutex_);

    auto& requests = rate_limit_map_[source_ip];
    requests.push_back(std::chrono::steady_clock::now());

    auto cutoff = std::chrono::steady_clock::now() - std::chrono::minutes(5);

    // Clean up old entries
    requests.erase(
        std::remove_if(requests.begin(), requests.end(),
                       [cutoff](const auto& time) { return time < cutoff; }),
        requests.end()
    );
}

// ============================================================================
// Session Endpoints
// ============================================================================

void AdminApiServer::handle_list_sessions(SSL* ssl, const std::string& /*query*/) {
    auto sessions = session_store_->get_all_active();

    nlohmann::json response = nlohmann::json::array();

    for (const auto* session : sessions) {
        nlohmann::json session_json;
        session_json["session_id"] = session->id().to_string();
        session_json["identity_id"] = session->identity().sub;
        session_json["target_service"] = session->target_service();
        session_json["target_host"] = session->target_host();
        session_json["target_port"] = session->target_port();
        session_json["state"] = session->state() == session::SessionState::Active ? "active" : "draining";
        session_json["bytes_sent"] = session->stats().bytes_sent.load();
        session_json["bytes_received"] = session->stats().bytes_received.load();
        session_json["duration_seconds"] = session->duration().count();
        session_json["policy_rule_id"] = session->policy_rule_id();

        response.push_back(session_json);
    }

    send_json_response(ssl, 200, "OK", response.dump());
}

void AdminApiServer::handle_get_session(SSL* ssl, const SessionId& session_id) {
    auto* session = session_store_->get(session_id);
    if (!session) {
        send_error_response(ssl, 404, "Session not found");
        return;
    }

    nlohmann::json response;
    response["session_id"] = session->id().to_string();
    response["identity_id"] = session->identity().sub;
    response["identity_email"] = session->identity().email;
    response["target_service"] = session->target_service();
    response["target_host"] = session->target_host();
    response["target_port"] = session->target_port();
    response["policy_rule_id"] = session->policy_rule_id();
    response["state"] = session->state() == session::SessionState::Active ? "active" : "draining";
    response["bytes_sent"] = session->stats().bytes_sent.load();
    response["bytes_received"] = session->stats().bytes_received.load();
    response["duration_seconds"] = session->duration().count();
    response["idle_seconds"] = session->idle_time().count();
    response["created_at"] = format_time(session->created_at);
    response["last_activity"] = format_time(session->stats().last_activity);

    send_json_response(ssl, 200, "OK", response.dump());
}

void AdminApiServer::handle_terminate_session(SSL* ssl, const SessionId& session_id) {
    auto result = session_store_->remove(session_id);
    if (!result.has_value()) {
        send_error_response(ssl, 404, "Session not found");
        return;
    }

    nlohmann::json response;
    response["terminated"] = true;
    response["session_id"] = session_id.to_string();

    ZATNETT_INFO("Admin terminated session {}", session_id.to_string());

    send_json_response(ssl, 200, "OK", response.dump());
}

void AdminApiServer::handle_terminate_sessions(SSL* ssl, const std::string& body) {
    try {
        auto json = nlohmann::json::parse(body);
        std::string identity_id = json.value("identity_id", "");

        if (identity_id.empty()) {
            send_error_response(ssl, 400, "identity_id required");
            return;
        }

        size_t count = session_store_->terminate_by_identity(
            identity_id, session::TerminationReason::AdminRevoked
        );

        nlohmann::json response;
        response["terminated_count"] = count;
        response["identity_id"] = identity_id;

        ZATNETT_INFO("Admin terminated {} sessions for identity {}", count, identity_id);

        send_json_response(ssl, 200, "OK", response.dump());
    } catch (const nlohmann::json::exception& e) {
        send_error_response(ssl, 400, "Invalid JSON");
    }
    }
}

// ============================================================================
// Policy Endpoints
// ============================================================================

void AdminApiServer::handle_list_policies(SSL* ssl) {
    auto rules = policy_engine_->get_rules();

    nlohmann::json response = nlohmann::json::array();

    for (const auto& rule : rules) {
        nlohmann::json rule_json;
        rule_json["id"] = rule.id;
        rule_json["decision"] = rule.decision == policy::Decision::Allow ? "allow" : "deny";
        rule_json["description"] = rule.description;
        rule_json["priority"] = rule.priority;

        response.push_back(rule_json);
    }

    send_json_response(ssl, 200, "OK", response.dump());
}

void AdminApiServer::handle_get_policy(SSL* ssl, const std::string& rule_id) {
    auto rule = policy_engine_->get_rule(rule_id);
    if (!rule.has_value()) {
        send_error_response(ssl, 404, "Policy not found");
        return;
    }

    nlohmann::json response;
    response["id"] = rule->id;
    response["decision"] = rule->decision == policy::Decision::Allow ? "allow" : "deny";
    response["description"] = rule->description;
    response["priority"] = rule->priority;

    send_json_response(ssl, 200, "OK", response.dump());
}

void AdminApiServer::handle_create_policy(SSL* ssl, const std::string& /*body*/) {
    // For MVP, policies are managed via YAML file
    // This is a placeholder for future API-based policy management
    send_error_response(ssl, 501, "Policy creation via API not implemented - use policy file");
}

void AdminApiServer::handle_update_policy(SSL* ssl, const std::string& rule_id,
                                          const std::string& body) {
    (void)rule_id;
    (void)body;

    send_error_response(ssl, 501, "Policy update via API not implemented - use policy file");
}

void AdminApiServer::handle_delete_policy(SSL* ssl, const std::string& rule_id) {
    auto result = policy_engine_->remove_rule(rule_id);
    if (!result.has_value()) {
        send_error_response(ssl, 404, "Policy not found");
        return;
    }

    nlohmann::json response;
    response["deleted"] = true;
    response["rule_id"] = rule_id;

    ZATNETT_INFO("Admin deleted policy rule {}", rule_id);

    send_json_response(ssl, 200, "OK", response.dump());
}

// ============================================================================
// HTTP Helpers
// ============================================================================

Result<std::string> AdminApiServer::read_http_request(
    SSL* ssl,
    std::string& method,
    std::string& path,
    std::map<std::string, std::string>& headers
) {
    char buffer[4096];
    std::string request_data;
    size_t content_length = 0;
    bool headers_complete = false;
    size_t header_end = 0;

    while (!headers_complete) {
        ssize_t n = SSL_read(ssl, buffer, sizeof(buffer));
        if (n <= 0) {
            return std::unexpected(Error{
                ErrorCode::IOError,
                "Failed to read request headers",
                "AdminApiServer::read_http_request"
            });
        }

        request_data.append(buffer, n);
        header_end = request_data.find("\r\n\r\n");
        if (header_end != std::string::npos) {
            headers_complete = true;
        }
    }

    // Parse request line and headers
    std::istringstream iss(request_data.substr(0, header_end));
    std::string line;

    if (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();

        std::istringstream rl(line);
        rl >> method >> path;
    }

    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = line.substr(0, colon);
            std::string value = line.substr(colon + 1);

            // Trim whitespace
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t') {
                value.erase(0, 1);
            }

            for (auto& c : key) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }

            headers[key] = value;

            if (key == "content-length") {
                content_length = std::stoul(value);
            }
        }
    }

    size_t body_start = header_end + 4;
    std::string body = request_data.substr(body_start);

    while (body.size() < content_length) {
        ssize_t n = SSL_read(ssl, buffer, std::min(sizeof(buffer),
                        content_length - body.size()));

        if (n <= 0) break;

        body.append(buffer, n);
    }

    return body;
}

void AdminApiServer::route_request(SSL* ssl, const std::string& method,
                                   const std::string& path,
                                   const std::string& body) {
    // Session endpoints
    if (path == "/api/v1/sessions" && method == "GET") {
        session_list_requests_.fetch_add(1, std::memory_order_relaxed);
        handle_list_sessions(ssl, "");
        return;
    }

    if (path == "/api/v1/sessions" && method == "DELETE") {
        session_terminate_requests_.fetch_add(1, std::memory_order_relaxed);
        handle_terminate_sessions(ssl, body);
        return;
    }

    // Session by ID
    if (path.starts_with("/api/v1/sessions/")) {
        std::string id_str = path.substr(17);  // After "/api/v1/sessions/"

        auto session_id = SessionId::from_string(id_str);

        if (!session_id.has_value()) {
            send_error_response(ssl, 400, "Invalid session ID");
            return;
        }

        if (method == "GET") {
            handle_get_session(ssl, *session_id);
        } else if (method == "DELETE") {
            session_terminate_requests_.fetch_add(1, std::memory_order_relaxed);
            handle_terminate_session(ssl, *session_id);
        } else {
            send_error_response(ssl, 405, "Method not allowed");
        }
        return;
    }

    // Policy endpoints
    if (path == "/api/v1/policies" && method == "GET") {
        policy_requests_.fetch_add(1, std::memory_order_relaxed);
        handle_list_policies(ssl);
        return;
    }

    if (path == "/api/v1/policies" && method == "POST") {
        policy_requests_.fetch_add(1, std::memory_order_relaxed);
        handle_create_policy(ssl, body);
        return;
    }

    if (path.starts_with("/api/v1/policies/")) {
        std::string rule_id = path.substr(18);

        policy_requests_.fetch_add(1, std::memory_order_relaxed);

        if (method == "GET") {
            handle_get_policy(ssl, rule_id);
        } else if (method == "PUT") {
            handle_update_policy(ssl, rule_id, body);
        } else if (method == "DELETE") {
            handle_delete_policy(ssl, rule_id);
        } else {
            send_error_response(ssl, 405, "Method not allowed");
        }
        return;
    }

    send_error_response(ssl, 404, "Not found");
}

// ============================================================================
// Certificate Management Endpoints
// ============================================================================

void AdminApiServer::handle_list_certificates(SSL* ssl, const std::string& /*query*/) {
    auto certs = ca_->get_all_certificates();

    nlohmann::json response = nlohmann::json::array();

    for (const auto& cert : certs) {
        nlohmann::json cert_json;
        cert_json["serial"] = cert.serial.to_hex();
        cert_json["identity"] = cert.identity_id;
        cert_json["issued_at"] = format_time(cert.issued_at);
        cert_json["expires_at"] = format_time(cert.expires_at);
        cert_json["status"] = cert.status == crypto::CertStatus::Valid ? "valid" : "revoked";
        cert_json["revoked_at"] = cert.revoked_at;

        response.push_back(cert_json);
    }

    send_json_response(ssl, 200, "OK", response.dump());
}

void AdminApiServer::handle_revoke_certificate(SSL* ssl, const std::string& serial_str) {
    auto serial_result = crypto::CertificateSerial::from_hex(serial_str);

    if (!serial_result.has_value()) {
        send_error_response(ssl, 400, "Invalid certificate serial");
        return;
    }

    const auto& serial = *serial_result;

    // Check certificate status before revocation
    auto cert_status = ca_->is_revoked(serial);
    if (cert_status && cert_status.value() == crypto::CertStatus::Revoked) {
        send_error_response(ssl, 400, "Certificate already revoked");
        return;
    }

    auto result = ca_->revoke_client_certificate(serial);
    if (!result.has_value()) {
        send_error_response(ssl, 500, result.error().message());
        return;
    }

    nlohmann::json response;
    response["serial"] = serial.to_hex();
    response["revoked"] = true;
    response["revoked_at"] = format_time(std::chrono::system_clock::now());
    response["revoked_by"] = "admin";

    send_json_response(ssl, 200, "OK", response.dump());
}

// ============================================================================
// System Status Endpoint
// ============================================================================

void AdminApiServer::handle_get_status(SSL* ssl) {
    nlohmann::json response;

    // Version info
    response["version"] = "0.1.0";

    // Uptime
    auto uptime_sec = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - start_time_
    );
    response["uptime_seconds"] = static_cast<uint64_t>(uptime_sec.count());

    // State
    response["state"] = running_.load() ? "RUNNING" : "STOPPED";

    // Sessions
    auto stats = session_store_->get_stats();
    nlohmann::json sessions;
    sessions["active"] = stats.active_sessions;
    sessions["limit"] = config_.max_connections;

    // Certificates
    auto cert_stats = ca_->get_stats();
    nlohmann::json certificates;
    certificates["ca_expires_at"] = format_expiry_time(cert_stats.ca_expiry_at);
    certificates["gateway_cert_expires_at"] = format_expiry_time(cert_stats.gateway_cert_expires_at);
    certificates["crl_last_updated"] = format_time(cert_stats.crl_last_updated);
    certificates["total_issued"] = cert_stats.total_issued();
    certificates["total_revoked"] = cert_stats.total_revoked();

    // Policy
    auto policy_stats = policy_engine_->get_stats();
    nlohmann::json policy;
    policy["rule_count"] = policy_stats.rule_count;
    policy["last_reload"] = format_time(policy_stats.last_reload);

    send_json_response(ssl, 200, "OK", response.dump());
}

} // namespace admin
} // namespace zatnett