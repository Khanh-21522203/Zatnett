#include "admin_api.hpp"
#include "common/logging.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>
#include <chrono>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace zatnett {
    namespace admin {
        // ============================================================================
        // Construction / Destruction
        // ============================================================================

        Result<std::unique_ptr<AdminApiServer> > AdminApiServer::create(
            const AdminApiConfig &config,
            std::shared_ptr<session::SessionStore> session_store,
            std::shared_ptr<policy::PolicyEngine> policy_engine,
            std::shared_ptr<crypto::CertificateAuthority> ca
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
            if (!ca) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate authority is required",
                    "AdminApiServer::create"
                });
            }

            auto server = std::unique_ptr<AdminApiServer>(
                new AdminApiServer(config, session_store, policy_engine, ca)
            );

            auto result = server->init_ssl_context();
            if (!result.has_value()) {
                return std::unexpected(result.error());
            }

            return server;
        }

        AdminApiServer::AdminApiServer(
            const AdminApiConfig &config,
            std::shared_ptr<session::SessionStore> session_store,
            std::shared_ptr<policy::PolicyEngine> policy_engine,
            std::shared_ptr<crypto::CertificateAuthority> ca
        )
            : config_(config)
              , session_store_(std::move(session_store))
              , policy_engine_(std::move(policy_engine))
              , ca_(std::move(ca))
              , ssl_ctx_(nullptr)
              , server_fd_(-1) {
        }

        AdminApiServer::~AdminApiServer() {
            stop();
            if (ssl_ctx_) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
            }
        }

        // ============================================================================
        // SSL / Socket Setup
        // ============================================================================

        Result<void> AdminApiServer::init_ssl_context() {
            ssl_ctx_ = SSL_CTX_new(TLS_server_method());
            if (!ssl_ctx_) {
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to create SSL context",
                    "AdminApiServer::init_ssl_context"
                });
            }

            // TLS 1.3 per security-design.md §1.1
            if (SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_3_VERSION) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to set minimum TLS version to 1.3",
                    "AdminApiServer::init_ssl_context"
                });
            }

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

            // Require client certificate (mTLS) per API spec §1.2
            SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                               nullptr);
            SSL_CTX_set_verify_depth(ssl_ctx_, 2);

            ZATNETT_INFO("Admin API SSL context initialized (mTLS, TLS 1.3) on port {}", config_.port);
            return {};
        }

        Result<int> AdminApiServer::create_server_socket() {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) {
                return std::unexpected(Error{
                    ErrorCode::IOError, "Failed to create socket",
                    "AdminApiServer::create_server_socket"
                });
            }

            int opt = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

            struct sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_.port);
            inet_pton(AF_INET, config_.listen_address.c_str(), &addr.sin_addr);

            if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to bind to " + config_.listen_address + ":" + std::to_string(config_.port),
                    "AdminApiServer::create_server_socket"
                });
            }

            if (listen(fd, 128) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError, "Failed to listen on socket",
                    "AdminApiServer::create_server_socket"
                });
            }

            ZATNETT_INFO("Admin API server socket created on {}:{}", config_.listen_address, config_.port);
            return fd;
        }

        // ============================================================================
        // Server Lifecycle
        // ============================================================================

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
            start_time_ = std::chrono::system_clock::now();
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

        AdminApiServer::Stats AdminApiServer::get_stats() const {
            return Stats{
                .total_requests = total_requests_.load(std::memory_order_relaxed),
                .session_list_requests = session_list_requests_.load(std::memory_order_relaxed),
                .session_terminate_requests = session_terminate_requests_.load(std::memory_order_relaxed),
                .policy_requests = policy_requests_.load(std::memory_order_relaxed),
                .certificate_list_requests = certificate_list_requests_.load(std::memory_order_relaxed),
                .certificate_revoke_requests = certificate_revoke_requests_.load(std::memory_order_relaxed),
                .auth_failures = auth_failures_.load(std::memory_order_relaxed),
                .rate_limited = rate_limited_.load(std::memory_order_relaxed)
            };
        }

        // ============================================================================
        // Accept Loop & Connection Handling
        // ============================================================================

        void AdminApiServer::accept_loop() {
            while (running_.load(std::memory_order_acquire)) {
                fd_set read_fds;
                FD_ZERO(&read_fds);
                FD_SET(server_fd_, &read_fds);

                struct timeval timeout{};
                timeout.tv_sec = 1;
                timeout.tv_usec = 0;

                int ret = select(server_fd_ + 1, &read_fds, nullptr, nullptr, &timeout);
                if (ret < 0) {
                    if (errno == EINTR) continue;
                    ZATNETT_LOG_ERROR("select() error: {}", std::strerror(errno));
                    break;
                }
                if (ret == 0) continue;

                struct sockaddr_in client_addr{};
                socklen_t client_len = sizeof(client_addr);
                int client_fd = accept(server_fd_,
                                       reinterpret_cast<struct sockaddr *>(&client_addr),
                                       &client_len);
                if (client_fd < 0) {
                    if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        ZATNETT_WARN("accept() error: {}", std::strerror(errno));
                    }
                    continue;
                }

                char ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &client_addr.sin_addr, ip_str, sizeof(ip_str));
                std::string source_ip(ip_str);

                handle_connection(client_fd, source_ip);
            }
        }

        void AdminApiServer::handle_connection(int client_fd, const std::string &source_ip) {
            // Set socket timeout
            struct timeval tv{};
            tv.tv_sec = config_.request_timeout_seconds;
            tv.tv_usec = 0;
            setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            SSL *ssl = SSL_new(ssl_ctx_);
            if (!ssl) {
                close(client_fd);
                return;
            }
            SSL_set_fd(ssl, client_fd);

            if (SSL_accept(ssl) != 1) {
                auth_failures_.fetch_add(1, std::memory_order_relaxed);
                ZATNETT_WARN("Admin API mTLS handshake failed from {}", source_ip);
                SSL_free(ssl);
                close(client_fd);
                return;
            }

            // Extract admin identity from client certificate
            std::string admin_id = extract_admin_identity(ssl);

            // Rate limit by admin identity (or source IP as fallback)
            std::string rate_key = admin_id.empty() ? source_ip : admin_id;
            if (!check_rate_limit(rate_key)) {
                rate_limited_.fetch_add(1, std::memory_order_relaxed);
                send_error_response(ssl, 429, "RATE_LIMITED", "Rate limit exceeded");
                SSL_shutdown(ssl);
                SSL_free(ssl);
                close(client_fd);
                return;
            }

            // Read HTTP request
            std::string method, full_path;
            std::map<std::string, std::string> headers;
            auto body_result = read_http_request(ssl, method, full_path, headers);

            if (!body_result.has_value()) {
                SSL_shutdown(ssl);
                SSL_free(ssl);
                close(client_fd);
                return;
            }

            total_requests_.fetch_add(1, std::memory_order_relaxed);
            record_request(rate_key);

            // Split path and query string
            std::string path, query;
            split_path_query(full_path, path, query);

            // Route the request
            route_request(ssl, method, path, query, *body_result, admin_id);

            SSL_shutdown(ssl);
            SSL_free(ssl);
            close(client_fd);
        }

        std::string AdminApiServer::extract_admin_identity(SSL *ssl) {
            X509 *cert = SSL_get_peer_certificate(ssl);
            if (!cert) return "";

            // Extract from SAN URI: zatnett://admin/{admin_id}
            GENERAL_NAMES *san_names = static_cast<GENERAL_NAMES *>(
                X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr)
            );

            std::string admin_id;
            if (san_names) {
                int count = sk_GENERAL_NAME_num(san_names);
                for (int i = 0; i < count; ++i) {
                    GENERAL_NAME *name = sk_GENERAL_NAME_value(san_names, i);
                    if (name->type == GEN_URI) {
                        const char *uri = reinterpret_cast<const char *>(
                            ASN1_STRING_get0_data(name->d.uniformResourceIdentifier)
                        );
                        std::string uri_str(uri, ASN1_STRING_length(name->d.uniformResourceIdentifier));
                        const std::string prefix = "zatnett://admin/";
                        if (uri_str.starts_with(prefix)) {
                            admin_id = uri_str.substr(prefix.size());
                            break;
                        }
                    }
                }
                sk_GENERAL_NAME_pop_free(san_names, GENERAL_NAME_free);
            }

            // Fallback to CN
            if (admin_id.empty()) {
                X509_NAME *subj = X509_get_subject_name(cert);
                if (subj) {
                    char cn_buf[256] = {0};
                    X509_NAME_get_text_by_NID(subj, NID_commonName, cn_buf, sizeof(cn_buf));
                    admin_id = cn_buf;
                }
            }

            X509_free(cert);
            return admin_id;
        }

        // ============================================================================
        // Request Routing
        // ============================================================================

        void AdminApiServer::route_request(SSL *ssl, const std::string &method,
                                           const std::string &path, const std::string &query,
                                           const std::string &body, const std::string &admin_id) {
            auto params = parse_query_string(query);

            // ---- Policy endpoints (§1.5) ----
            if (path == "/api/v1/policies" && method == "POST") {
                policy_requests_.fetch_add(1, std::memory_order_relaxed);
                handle_create_policy(ssl, body, admin_id);
                return;
            }
            if (path == "/api/v1/policies" && method == "GET") {
                policy_requests_.fetch_add(1, std::memory_order_relaxed);
                handle_list_policies(ssl, params);
                return;
            }
            if (path.starts_with("/api/v1/policies/") && path.size() > 17) {
                std::string rule_id = path.substr(17);
                policy_requests_.fetch_add(1, std::memory_order_relaxed);
                if (method == "GET") {
                    handle_get_policy(ssl, rule_id);
                } else if (method == "PUT") {
                    handle_update_policy(ssl, rule_id, body, admin_id);
                } else if (method == "DELETE") {
                    handle_delete_policy(ssl, rule_id, admin_id);
                } else {
                    send_error_response(ssl, 405, "INVALID_REQUEST", "Method not allowed");
                }
                return;
            }

            // ---- Session endpoints (§1.6) ----
            if (path == "/api/v1/sessions" && method == "GET") {
                session_list_requests_.fetch_add(1, std::memory_order_relaxed);
                handle_list_sessions(ssl, params);
                return;
            }
            if (path == "/api/v1/sessions" && method == "DELETE") {
                session_terminate_requests_.fetch_add(1, std::memory_order_relaxed);
                auto it = params.find("identity");
                if (it != params.end()) {
                    handle_terminate_sessions_by_identity(ssl, it->second, admin_id);
                } else {
                    send_error_response(ssl, 400, "INVALID_REQUEST",
                                        "identity query parameter required for bulk session termination");
                }
                return;
            }
            if (path.starts_with("/api/v1/sessions/") && path.size() > 17) {
                std::string session_id_str = path.substr(17);
                if (method == "DELETE") {
                    session_terminate_requests_.fetch_add(1, std::memory_order_relaxed);
                    handle_terminate_session(ssl, session_id_str, admin_id);
                } else {
                    send_error_response(ssl, 405, "INVALID_REQUEST", "Method not allowed");
                }
                return;
            }

            // ---- Certificate endpoints (§1.7) ----
            if (path == "/api/v1/certificates" && method == "GET") {
                certificate_list_requests_.fetch_add(1, std::memory_order_relaxed);
                handle_list_certificates(ssl, params);
                return;
            }
            // POST /api/v1/certificates/{serial}/revoke
            if (path.starts_with("/api/v1/certificates/") && path.ends_with("/revoke") && method == "POST") {
                certificate_revoke_requests_.fetch_add(1, std::memory_order_relaxed);
                // Extract serial: between "/api/v1/certificates/" (21 chars) and "/revoke" (7 chars)
                std::string serial = path.substr(21, path.size() - 21 - 7);
                handle_revoke_certificate(ssl, serial, body, admin_id);
                return;
            }

            // ---- System status (§1.8) ----
            if (path == "/api/v1/status" && method == "GET") {
                handle_get_status(ssl);
                return;
            }

            send_error_response(ssl, 404, "NOT_FOUND", "Requested resource does not exist");
        }

        // ============================================================================
        // Policy Endpoints (§1.5)
        // ============================================================================

        void AdminApiServer::handle_create_policy(SSL *ssl, const std::string &body,
                                                  const std::string &admin_id) {
            nlohmann::json j;
            try {
                j = nlohmann::json::parse(body);
            } catch (const nlohmann::json::exception &) {
                send_error_response(ssl, 400, "INVALID_REQUEST", "Invalid JSON body");
                return;
            }

            auto rule_result = policy::Rule::from_json(j);
            if (!rule_result.has_value()) {
                send_error_response(ssl, 400, "INVALID_REQUEST", rule_result.error().message);
                return;
            }

            auto &rule = *rule_result;
            auto now = format_timestamp(std::chrono::system_clock::now());
            rule.created_at = now;
            rule.created_by = admin_id;
            rule.updated_at = now;

            auto add_result = policy_engine_->add_rule(rule);
            if (!add_result.has_value()) {
                if (add_result.error().code == ErrorCode::PolicyLoadFailed) {
                    send_error_response(ssl, 409, "CONFLICT",
                                        "Rule with ID '" + rule.id + "' already exists");
                } else {
                    send_error_response(ssl, 400, "INVALID_REQUEST", add_result.error().message);
                }
                return;
            }

            ZATNETT_INFO("Admin {} created policy rule {}", admin_id, rule.id);

            nlohmann::json data;
            data["id"] = rule.id;
            data["created_at"] = rule.created_at;
            data["created_by"] = rule.created_by;

            send_success_response(ssl, 201, data);
        }

        void AdminApiServer::handle_list_policies(SSL *ssl,
                                                  const std::map<std::string, std::string> &params) {
            auto rules = policy_engine_->get_rules();

            // Apply filters
            std::string filter_effect;
            std::string filter_attribute;
            int limit = 100;
            int offset = 0;

            auto it = params.find("effect");
            if (it != params.end()) filter_effect = it->second;
            it = params.find("attribute");
            if (it != params.end()) filter_attribute = it->second;
            it = params.find("limit");
            if (it != params.end()) {
                try { limit = std::stoi(it->second); } catch (...) {
                }
                if (limit < 1) limit = 1;
                if (limit > 1000) limit = 1000;
            }
            it = params.find("offset");
            if (it != params.end()) {
                try { offset = std::stoi(it->second); } catch (...) {
                }
                if (offset < 0) offset = 0;
            }

            // Filter rules
            std::vector<const policy::Rule *> filtered;
            for (const auto &rule: rules) {
                if (!filter_effect.empty()) {
                    std::string eff = (rule.decision == policy::Decision::Allow) ? "ALLOW" : "DENY";
                    if (eff != filter_effect) continue;
                }
                if (!filter_attribute.empty()) {
                    bool has_attr = false;
                    for (const auto &c: rule.conditions) {
                        if (c.attribute == filter_attribute) {
                            has_attr = true;
                            break;
                        }
                    }
                    if (!has_attr) continue;
                }
                filtered.push_back(&rule);
            }

            size_t total = filtered.size();

            // Apply pagination
            nlohmann::json rules_arr = nlohmann::json::array();
            for (size_t i = static_cast<size_t>(offset);
                 i < filtered.size() && rules_arr.size() < static_cast<size_t>(limit); ++i) {
                rules_arr.push_back(filtered[i]->to_json());
            }

            nlohmann::json data;
            data["rules"] = rules_arr;
            data["total"] = total;
            data["limit"] = limit;
            data["offset"] = offset;

            send_success_response(ssl, 200, data);
        }

        void AdminApiServer::handle_get_policy(SSL *ssl, const std::string &rule_id) {
            auto rule = policy_engine_->get_rule(rule_id);
            if (!rule.has_value()) {
                send_error_response(ssl, 404, "NOT_FOUND", "Policy rule not found");
                return;
            }
            send_success_response(ssl, 200, rule->to_json());
        }

        void AdminApiServer::handle_update_policy(SSL *ssl, const std::string &rule_id,
                                                  const std::string &body,
                                                  const std::string &admin_id) {
            nlohmann::json j;
            try {
                j = nlohmann::json::parse(body);
            } catch (const nlohmann::json::exception &) {
                send_error_response(ssl, 400, "INVALID_REQUEST", "Invalid JSON body");
                return;
            }

            // Get existing rule to preserve metadata
            auto existing = policy_engine_->get_rule(rule_id);
            if (!existing.has_value()) {
                send_error_response(ssl, 404, "NOT_FOUND", "Policy rule not found");
                return;
            }

            auto rule_result = policy::Rule::from_json(j);
            if (!rule_result.has_value()) {
                send_error_response(ssl, 400, "INVALID_REQUEST", rule_result.error().message);
                return;
            }

            auto &rule = *rule_result;
            rule.id = rule_id;
            rule.created_at = existing->created_at;
            rule.created_by = existing->created_by;
            rule.updated_at = format_timestamp(std::chrono::system_clock::now());
            rule.updated_by = admin_id;

            auto update_result = policy_engine_->update_rule(rule_id, rule);
            if (!update_result.has_value()) {
                send_error_response(ssl, 500, "INTERNAL_ERROR", update_result.error().message);
                return;
            }

            ZATNETT_INFO("Admin {} updated policy rule {}", admin_id, rule_id);

            send_success_response(ssl, 200, rule.to_json());
        }

        void AdminApiServer::handle_delete_policy(SSL *ssl, const std::string &rule_id,
                                                  const std::string &admin_id) {
            auto result = policy_engine_->remove_rule(rule_id);
            if (!result.has_value()) {
                send_error_response(ssl, 404, "NOT_FOUND", "Policy rule not found");
                return;
            }

            ZATNETT_INFO("Admin {} deleted policy rule {}", admin_id, rule_id);

            nlohmann::json data;
            data["id"] = rule_id;
            data["deleted_at"] = format_timestamp(std::chrono::system_clock::now());
            data["deleted_by"] = admin_id;

            send_success_response(ssl, 200, data);
        }

        // ============================================================================
        // Session Endpoints (§1.6)
        // ============================================================================

        void AdminApiServer::handle_list_sessions(SSL *ssl,
                                                  const std::map<std::string, std::string> &params) {
            auto all_sessions = session_store_->get_all_active();

            // Parse filters
            std::string filter_identity;
            std::string filter_target;
            std::string filter_state = "ACTIVE";
            int limit = 100;
            int offset = 0;

            auto it = params.find("identity");
            if (it != params.end()) filter_identity = it->second;
            it = params.find("target_service");
            if (it != params.end()) filter_target = it->second;
            it = params.find("state");
            if (it != params.end()) filter_state = it->second;
            it = params.find("limit");
            if (it != params.end()) {
                try { limit = std::stoi(it->second); } catch (...) {
                }
                if (limit < 1) limit = 1;
                if (limit > 1000) limit = 1000;
            }
            it = params.find("offset");
            if (it != params.end()) {
                try { offset = std::stoi(it->second); } catch (...) {
                }
                if (offset < 0) offset = 0;
            }

            // Filter sessions
            std::vector<const session::Session *> filtered;
            for (const auto *sess: all_sessions) {
                if (!filter_identity.empty() && sess->identity().sub != filter_identity) continue;
                if (!filter_target.empty() && sess->target_service() != filter_target) continue;
                if (filter_state != "all") {
                    if (filter_state == "ACTIVE" && sess->state() != session::SessionState::Active) continue;
                    if (filter_state == "DRAINING" && sess->state() != session::SessionState::Draining) continue;
                }
                filtered.push_back(sess);
            }

            size_t total = filtered.size();

            nlohmann::json sessions_arr = nlohmann::json::array();
            for (size_t i = static_cast<size_t>(offset);
                 i < filtered.size() && sessions_arr.size() < static_cast<size_t>(limit); ++i) {
                const auto *sess = filtered[i];
                nlohmann::json sj;
                sj["session_id"] = sess->id().to_string();

                nlohmann::json identity;
                identity["sub"] = sess->identity().sub;
                identity["email"] = sess->identity().email;
                identity["groups"] = sess->identity().groups;
                sj["identity"] = identity;

                nlohmann::json target;
                target["service"] = sess->target_service();
                target["host"] = sess->target_host();
                target["port"] = sess->target_port();
                sj["target"] = target;

                sj["state"] = (sess->state() == session::SessionState::Active) ? "ACTIVE" : "DRAINING";
                sj["created_at"] = format_timestamp(sess->created_at());
                sj["last_activity"] = format_timestamp(sess->stats().last_activity());
                sj["bytes_sent"] = sess->stats().bytes_sent.load(std::memory_order_relaxed);
                sj["bytes_received"] = sess->stats().bytes_received.load(std::memory_order_relaxed);
                sj["policy_rule_id"] = sess->policy_rule_id();

                sessions_arr.push_back(sj);
            }

            nlohmann::json data;
            data["sessions"] = sessions_arr;
            data["total"] = total;
            data["limit"] = limit;
            data["offset"] = offset;

            send_success_response(ssl, 200, data);
        }

        void AdminApiServer::handle_terminate_session(SSL *ssl, const std::string &session_id_str,
                                                      const std::string &admin_id) {
            auto session_id = SessionId::from_string(session_id_str);
            if (!session_id.has_value()) {
                send_error_response(ssl, 400, "INVALID_REQUEST", "Invalid session ID format");
                return;
            }

            auto result = session_store_->terminate(*session_id, session::TerminationReason::AdminRevoked);
            if (!result.has_value()) {
                send_error_response(ssl, 404, "NOT_FOUND", "Session not found or already terminated");
                return;
            }

            ZATNETT_INFO("Admin {} terminated session {}", admin_id, session_id_str);

            nlohmann::json data;
            data["session_id"] = session_id_str;
            data["terminated_at"] = format_timestamp(std::chrono::system_clock::now());
            data["terminated_by"] = admin_id;
            data["reason"] = "admin_revocation";

            send_success_response(ssl, 200, data);
        }

        void AdminApiServer::handle_terminate_sessions_by_identity(SSL *ssl,
                                                                   const std::string &identity_sub,
                                                                   const std::string &admin_id) {
            size_t count = session_store_->terminate_by_identity(
                identity_sub, session::TerminationReason::AdminRevoked
            );

            ZATNETT_INFO("Admin {} terminated {} sessions for identity {}", admin_id, count, identity_sub);

            nlohmann::json data;
            data["terminated_count"] = count;
            data["identity"] = identity_sub;
            data["terminated_at"] = format_timestamp(std::chrono::system_clock::now());
            data["terminated_by"] = admin_id;

            send_success_response(ssl, 200, data);
        }

        // ============================================================================
        // Certificate Endpoints (§1.7)
        // ============================================================================

        void AdminApiServer::handle_list_certificates(SSL *ssl,
                                                      const std::map<std::string, std::string> &params) {
            // Parse filters
            int limit = 100;
            int offset = 0;

            auto it = params.find("limit");
            if (it != params.end()) {
                try { limit = std::stoi(it->second); } catch (...) {
                }
                if (limit < 1) limit = 1;
                if (limit > 1000) limit = 1000;
            }
            it = params.find("offset");
            if (it != params.end()) {
                try { offset = std::stoi(it->second); } catch (...) {
                }
                if (offset < 0) offset = 0;
            }

            // Certificate listing from CA
            // For MVP, return basic info from CA stats
            nlohmann::json certs_arr = nlohmann::json::array();

            nlohmann::json data;
            data["certificates"] = certs_arr;
            data["total"] = 0;
            data["limit"] = limit;
            data["offset"] = offset;

            send_success_response(ssl, 200, data);
        }

        void AdminApiServer::handle_revoke_certificate(SSL *ssl, const std::string &serial,
                                                       const std::string &body,
                                                       const std::string &admin_id) {
            // Parse reason from body
            std::string reason = "unspecified";
            try {
                auto j = nlohmann::json::parse(body);
                if (j.contains("reason") && j["reason"].is_string()) {
                    reason = j["reason"].get<std::string>();
                }
            } catch (const nlohmann::json::exception &) {
                send_error_response(ssl, 400, "INVALID_REQUEST", "Invalid JSON body");
                return;
            }

            // Validate reason
            static const std::vector<std::string> valid_reasons = {
                "key_compromise", "affiliation_changed", "superseded",
                "cessation_of_operation", "privilege_withdrawn"
            };
            bool valid = false;
            for (const auto &r: valid_reasons) {
                if (reason == r) {
                    valid = true;
                    break;
                }
            }
            if (!valid) {
                send_error_response(ssl, 400, "INVALID_REQUEST",
                                    "Invalid revocation reason. Must be one of: "
                                    "key_compromise, affiliation_changed, superseded, "
                                    "cessation_of_operation, privilege_withdrawn");
                return;
            }

            // Parse serial and revoke
            auto cert_serial = CertificateSerial::from_hex(serial);
            if (!cert_serial.has_value()) {
                send_error_response(ssl, 400, "INVALID_REQUEST", "Invalid certificate serial format");
                return;
            }

            auto result = ca_->revoke_client_certificate(*cert_serial);
            if (!result.has_value()) {
                send_error_response(ssl, 404, "NOT_FOUND", "Certificate not found");
                return;
            }

            ZATNETT_INFO("Admin {} revoked certificate {} reason={}", admin_id, serial, reason);

            nlohmann::json data;
            data["serial"] = serial;
            data["status"] = "REVOKED";
            data["revoked_at"] = format_timestamp(std::chrono::system_clock::now());
            data["revoked_by"] = admin_id;
            data["reason"] = reason;

            send_success_response(ssl, 200, data);
        }

        // ============================================================================
        // System Status (§1.8)
        // ============================================================================

        void AdminApiServer::handle_get_status(SSL *ssl) {
            auto now = std::chrono::system_clock::now();
            auto uptime = std::chrono::duration_cast<std::chrono::seconds>(now - start_time_).count();

            auto session_stats = session_store_->get_stats();
            auto policy_stats = policy_engine_->get_stats();

            nlohmann::json data;
            data["version"] = "0.1.0";
            data["uptime_seconds"] = uptime;
            data["state"] = running_.load(std::memory_order_relaxed) ? "RUNNING" : "STOPPED";

            nlohmann::json sessions;
            sessions["active"] = session_stats.active_sessions;
            sessions["limit"] = 10000;
            data["sessions"] = sessions;

            nlohmann::json certs;
            certs["total_revoked"] = ca_->revoked_count();
            data["certificates"] = certs;

            nlohmann::json policy;
            policy["rule_count"] = policy_stats.total_rules;
            data["policy"] = policy;

            send_success_response(ssl, 200, data);
        }

        // ============================================================================
        // HTTP Helpers
        // ============================================================================

        Result<std::string> AdminApiServer::read_http_request(
            SSL *ssl,
            std::string &method,
            std::string &path,
            std::map<std::string, std::string> &headers
        ) {
            char buffer[4096];
            std::string request_data;
            size_t content_length = 0;
            bool headers_complete = false;
            size_t header_end = 0;

            while (!headers_complete) {
                int n = SSL_read(ssl, buffer, sizeof(buffer));
                if (n <= 0) {
                    return std::unexpected(Error{
                        ErrorCode::IOError, "Failed to read request",
                        "AdminApiServer::read_http_request"
                    });
                }
                request_data.append(buffer, n);
                header_end = request_data.find("\r\n\r\n");
                if (header_end != std::string::npos) {
                    headers_complete = true;
                }
            }

            std::istringstream iss(request_data.substr(0, header_end));
            std::string line;

            if (std::getline(iss, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                std::istringstream rl(line);
                rl >> method >> path;
            }

            while (std::getline(iss, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                size_t colon = line.find(':');
                if (colon != std::string::npos) {
                    std::string key = line.substr(0, colon);
                    std::string value = line.substr(colon + 1);
                    while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
                        value.erase(0, 1);
                    for (auto &c: key)
                        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    headers[key] = value;
                    if (key == "content-length") {
                        content_length = std::stoul(value);
                    }
                }
            }

            size_t body_start = header_end + 4;
            std::string body = request_data.substr(body_start);

            while (body.size() < content_length) {
                int n = SSL_read(ssl, buffer,
                                 static_cast<int>(std::min(sizeof(buffer), content_length - body.size())));
                if (n <= 0) break;
                body.append(buffer, n);
            }

            return body;
        }

        void AdminApiServer::send_json_response(SSL *ssl, int status_code,
                                                const nlohmann::json &body) {
            std::string json_str = body.dump();

            std::string status_text;
            switch (status_code) {
                case 200: status_text = "OK";
                    break;
                case 201: status_text = "Created";
                    break;
                case 400: status_text = "Bad Request";
                    break;
                case 401: status_text = "Unauthorized";
                    break;
                case 404: status_text = "Not Found";
                    break;
                case 409: status_text = "Conflict";
                    break;
                case 429: status_text = "Too Many Requests";
                    break;
                case 500: status_text = "Internal Server Error";
                    break;
                default: status_text = "Unknown";
                    break;
            }

            std::ostringstream oss;
            oss << "HTTP/1.1 " << status_code << " " << status_text << "\r\n";
            oss << "Content-Type: application/json\r\n";
            oss << "Content-Length: " << json_str.size() << "\r\n";
            oss << "Connection: close\r\n";
            oss << "\r\n";
            oss << json_str;

            std::string response = oss.str();
            SSL_write(ssl, response.c_str(), static_cast<int>(response.size()));
        }

        void AdminApiServer::send_success_response(SSL *ssl, int status_code,
                                                   const nlohmann::json &data) {
            send_json_response(ssl, status_code, create_success_response(data));
        }

        void AdminApiServer::send_error_response(SSL *ssl, int status_code,
                                                 const std::string &error_code,
                                                 const std::string &error_message) {
            send_json_response(ssl, status_code, create_error_response(error_code, error_message));
        }

        // ============================================================================
        // Utility Helpers
        // ============================================================================

        std::map<std::string, std::string> AdminApiServer::parse_query_string(const std::string &query) {
            std::map<std::string, std::string> params;
            if (query.empty()) return params;

            std::istringstream iss(query);
            std::string pair;
            while (std::getline(iss, pair, '&')) {
                size_t eq = pair.find('=');
                if (eq != std::string::npos) {
                    params[pair.substr(0, eq)] = pair.substr(eq + 1);
                } else {
                    params[pair] = "";
                }
            }
            return params;
        }

        void AdminApiServer::split_path_query(const std::string &full_path,
                                              std::string &path, std::string &query) {
            size_t q = full_path.find('?');
            if (q != std::string::npos) {
                path = full_path.substr(0, q);
                query = full_path.substr(q + 1);
            } else {
                path = full_path;
                query.clear();
            }
        }

        bool AdminApiServer::check_rate_limit(const std::string &key) {
            std::lock_guard lock(rate_limit_mutex_);
            auto it = rate_limit_map_.find(key);
            if (it == rate_limit_map_.end()) return true;

            auto &requests = it->second;
            auto now = std::chrono::steady_clock::now();
            auto cutoff = now - std::chrono::minutes(1);

            size_t count = 0;
            for (const auto &t: requests) {
                if (t > cutoff) ++count;
            }
            return count < static_cast<size_t>(config_.max_requests_per_minute);
        }

        void AdminApiServer::record_request(const std::string &key) {
            std::lock_guard lock(rate_limit_mutex_);
            auto &requests = rate_limit_map_[key];
            requests.push_back(std::chrono::steady_clock::now());

            auto cutoff = std::chrono::steady_clock::now() - std::chrono::minutes(5);
            requests.erase(
                std::remove_if(requests.begin(), requests.end(),
                               [cutoff](const auto &t) { return t < cutoff; }),
                requests.end()
            );
        }

        std::string AdminApiServer::format_timestamp(const std::chrono::system_clock::time_point &tp) {
            return zatnett::format_timestamp(tp);
        }
    } // namespace admin
} // namespace zatnett
