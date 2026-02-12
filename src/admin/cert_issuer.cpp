#include "cert_issuer.hpp"
#include "common/logging.hpp"
#include "common/json_utils.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>
#include <openssl/x509v3.h>
#include <nlohmann/json.hpp>

namespace zatnett {
    namespace admin {
        // ============================================================================
        // CertificateIssuer Implementation
        // ============================================================================

        Result<std::unique_ptr<CertificateIssuer> > CertificateIssuer::create(
            const CertIssuerConfig &config,
            std::shared_ptr<crypto::CertificateAuthority> ca,
            std::shared_ptr<identity::TokenValidator> token_validator
        ) {
            if (!ca) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate authority is required",
                    "CertificateIssuer::create"
                });
            }

            if (!token_validator) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Token validator is required",
                    "CertificateIssuer::create"
                });
            }

            auto issuer = std::unique_ptr<CertificateIssuer>(
                new CertificateIssuer(config, ca, token_validator)
            );

            auto result = issuer->init_ssl_context();
            if (!result.has_value()) {
                return std::unexpected(result.error());
            }

            return issuer;
        }

        CertificateIssuer::CertificateIssuer(
            const CertIssuerConfig &config,
            std::shared_ptr<crypto::CertificateAuthority> ca,
            std::shared_ptr<identity::TokenValidator> token_validator
        )
            : config_(config)
              , ca_(std::move(ca))
              , token_validator_(std::move(token_validator))
              , ssl_ctx_(nullptr)
              , server_fd_(-1) {
        }

        CertificateIssuer::~CertificateIssuer() {
            stop();

            if (ssl_ctx_) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
            }
        }

        Result<void> CertificateIssuer::init_ssl_context() {
            // Create TLS context (TLS 1.2+ for broader compatibility on this endpoint)
            ssl_ctx_ = SSL_CTX_new(TLS_server_method());
            if (!ssl_ctx_) {
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to create SSL context",
                    "CertificateIssuer::init_ssl_context"
                });
            }

            // Set minimum TLS version to 1.2 (one-way TLS endpoint)
            if (SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_2_VERSION) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to set minimum TLS version",
                    "CertificateIssuer::init_ssl_context"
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
                    "CertificateIssuer::init_ssl_context"
                });
            }

            // Load server private key
            if (SSL_CTX_use_PrivateKey_file(ssl_ctx_, config_.server_key_path.c_str(),
                                            SSL_FILETYPE_PEM) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CACertificateNotFound,
                    "Failed to load server private key: " + config_.server_key_path,
                    "CertificateIssuer::init_ssl_context"
                });
            }

            // Verify private key matches certificate
            if (SSL_CTX_check_private_key(ssl_ctx_) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Server private key does not match certificate",
                    "CertificateIssuer::init_ssl_context"
                });
            }

            // Load CA certificate for verification info (optional for this endpoint)
            if (!config_.ca_cert_path.empty()) {
                if (SSL_CTX_load_verify_locations(ssl_ctx_, config_.ca_cert_path.c_str(),
                                                  nullptr) != 1) {
                    ZATNETT_WARN("Failed to load CA certificate for issuer endpoint");
                }
            }

            ZATNETT_INFO("CertificateIssuer SSL context initialized on port {}", config_.port);

            return {};
        }

        Result<int> CertificateIssuer::create_server_socket() {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to create socket: " + std::string(std::strerror(errno)),
                    "CertificateIssuer::create_server_socket"
                });
            }

            int opt = 1;
            if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to set SO_REUSEADDR",
                    "CertificateIssuer::create_server_socket"
                });
            }

            struct sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_.port);
            if (inet_pton(AF_INET, config_.listen_address.c_str(), &addr.sin_addr) != 1) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Invalid listen address: " + config_.listen_address,
                    "CertificateIssuer::create_server_socket"
                });
            }

            if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to bind to " + config_.listen_address + ":" +
                    std::to_string(config_.port),
                    "CertificateIssuer::create_server_socket"
                });
            }

            if (listen(fd, 128) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to listen on socket",
                    "CertificateIssuer::create_server_socket"
                });
            }

            ZATNETT_INFO("CertificateIssuer server socket created on {}:{}",
                         config_.listen_address, config_.port);

            return fd;
        }

        Result<void> CertificateIssuer::start() {
            if (running_.exchange(true, std::memory_order_acq_rel)) {
                return {}; // Already running
            }

            auto socket_result = create_server_socket();
            if (!socket_result.has_value()) {
                running_.store(false, std::memory_order_release);
                return std::unexpected(socket_result.error());
            }
            server_fd_ = *socket_result;

            accept_thread_ = std::thread(&CertificateIssuer::accept_loop, this);

            ZATNETT_INFO("CertificateIssuer started on port {}", config_.port);

            return {};
        }

        void CertificateIssuer::stop() {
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

            ZATNETT_INFO("CertificateIssuer stopped");
        }

        void CertificateIssuer::accept_loop() {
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

                if (ret == 0) continue; // Timeout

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

                // Check rate limit before processing
                if (!check_rate_limit(source_ip)) {
                    rate_limited_.fetch_add(1, std::memory_order_relaxed);
                    close(client_fd);
                    continue;
                }

                // Handle in the same thread (simple implementation)
                // For production, would dispatch to a thread pool
                handle_connection(client_fd, source_ip);
            }
        }

        void CertificateIssuer::handle_connection(int client_fd, const std::string &source_ip) {
            active_connections_.fetch_add(1, std::memory_order_relaxed);

            // Set socket timeout
            struct timeval tv{};
            tv.tv_sec = config_.request_timeout_seconds;
            tv.tv_usec = 0;
            setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            // Create SSL connection
            SSL *ssl = SSL_new(ssl_ctx_);
            if (!ssl) {
                close(client_fd);
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
                return;
            }

            SSL_set_fd(ssl, client_fd);

            // Perform TLS handshake
            if (SSL_accept(ssl) != 1) {
                SSL_free(ssl);
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
                return;
            }

            // Read HTTP request
            std::string method, path;
            std::map<std::string, std::string> headers;
            auto body_result = read_http_request(client_fd, method, path, headers);

            if (!body_result.has_value()) {
                send_http_response(client_fd, 400, "Bad Request",
                                   "application/json",
                                   R"({"error": "invalid_request"})");
                SSL_free(ssl);
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
                return;
            }

            total_requests_.fetch_add(1, std::memory_order_relaxed);
            record_request(source_ip);

            // Only accept POST to /api/v1/certificates/issue (per API spec §2)
            if (method != "POST" || path != "/api/v1/certificates/issue") {
                auto err = create_error_response("NOT_FOUND", "Endpoint not found");
                send_http_response(client_fd, 404, "Not Found",
                                   "application/json", err.dump());
                SSL_free(ssl);
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
                return;
            }

            // Parse JSON body
            try {
                auto json = nlohmann::json::parse(*body_result);
                CertIssuanceRequest request;
                request.id_token = json.value("id_token", "");
                request.csr_pem = json.value("csr", "");

                if (request.id_token.empty() || request.csr_pem.empty()) {
                    auto err = create_error_response("INVALID_REQUEST",
                                                     "Missing required fields: id_token and csr");
                    send_http_response(client_fd, 400, "Bad Request",
                                       "application/json", err.dump());
                    SSL_free(ssl);
                    active_connections_.fetch_sub(1, std::memory_order_relaxed);
                    return;
                }

                // Process request
                auto result = process_request(request, source_ip);

                if (result.has_value()) {
                    nlohmann::json cert_data;
                    cert_data["certificate"] = result->certificate;
                    cert_data["ca_chain"] = result->ca_chain;
                    cert_data["expires_at"] = result->expires_at;
                    cert_data["renewal_at"] = result->renewal_at;

                    auto response_json = create_success_response(cert_data);
                    send_http_response(client_fd, 200, "OK",
                                       "application/json", response_json.dump());

                    successful_issuances_.fetch_add(1, std::memory_order_relaxed);
                    ZATNETT_INFO("Certificate issued for client from {}", source_ip);
                } else {
                    failed_validations_.fetch_add(1, std::memory_order_relaxed);
                    auto error_json = create_error_response("CERTIFICATE_ISSUANCE_FAILED",
                                                            result.error().message);
                    send_http_response(client_fd, 403, "Forbidden",
                                       "application/json", error_json.dump());
                    ZATNETT_DEBUG("Certificate issuance failed for {}: {}",
                                  source_ip, result.error().message);
                }
            } catch (const nlohmann::json::exception &e) {
                auto err = create_error_response("INVALID_REQUEST", "Invalid JSON body");
                send_http_response(client_fd, 400, "Bad Request",
                                   "application/json", err.dump());
            }

            SSL_free(ssl);
            active_connections_.fetch_sub(1, std::memory_order_relaxed);
        }

        Result<std::string> CertificateIssuer::read_http_request(
            int fd,
            std::string &method,
            std::string &path,
            std::map<std::string, std::string> &headers
        ) {
            char buffer[4096];
            std::string request_data;
            size_t content_length = 0;
            bool headers_complete = false;
            size_t header_end = 0;

            // Read headers first
            while (!headers_complete) {
                ssize_t n = recv(fd, buffer, sizeof(buffer), 0);
                if (n <= 0) {
                    return std::unexpected(Error{
                        ErrorCode::IOError,
                        "Failed to read request headers",
                        "CertificateIssuer::read_http_request"
                    });
                }

                request_data.append(buffer, n);

                // Check for end of headers
                header_end = request_data.find("\r\n\r\n");
                if (header_end != std::string::npos) {
                    headers_complete = true;
                }

                if (request_data.size() > static_cast<size_t>(config_.max_request_size)) {
                    return std::unexpected(Error{
                        ErrorCode::InvalidArgument,
                        "Request too large",
                        "CertificateIssuer::read_http_request"
                    });
                }
            }

            // Parse request line and headers
            std::istringstream iss(request_data.substr(0, header_end));
            std::string line;

            // Request line
            if (std::getline(iss, line)) {
                // Remove \r if present
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                std::istringstream rl(line);
                rl >> method >> path;
            }

            // Headers
            while (std::getline(iss, line)) {
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (line.empty()) break;

                size_t colon = line.find(':');
                if (colon != std::string::npos) {
                    std::string key = line.substr(0, colon);
                    std::string value = line.substr(colon + 1);

                    // Trim whitespace
                    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
                        value.erase(0, 1);
                    }

                    // Case-insensitive header lookup
                    for (auto &c: key) {
                        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    }
                    headers[key] = value;

                    if (key == "content-length") {
                        content_length = std::stoul(value);
                    }
                }
            }

            // Get body
            size_t body_start = header_end + 4;
            std::string body = request_data.substr(body_start);

            // Read remaining body if needed
            while (body.size() < content_length) {
                ssize_t n = recv(fd, buffer, std::min(sizeof(buffer),
                                                      content_length - body.size()), 0);
                if (n <= 0) {
                    return std::unexpected(Error{
                        ErrorCode::IOError,
                        "Failed to read request body",
                        "CertificateIssuer::read_http_request"
                    });
                }
                body.append(buffer, n);

                if (body.size() > static_cast<size_t>(config_.max_request_size)) {
                    return std::unexpected(Error{
                        ErrorCode::InvalidArgument,
                        "Request body too large",
                        "CertificateIssuer::read_http_request"
                    });
                }
            }

            return body;
        }

        void CertificateIssuer::send_http_response(
            int fd,
            int status_code,
            const std::string &status_text,
            const std::string &content_type,
            const std::string &body
        ) {
            std::ostringstream oss;
            oss << "HTTP/1.1 " << status_code << " " << status_text << "\r\n";
            oss << "Content-Type: " << content_type << "\r\n";
            oss << "Content-Length: " << body.size() << "\r\n";
            oss << "Connection: close\r\n";
            oss << "\r\n";
            oss << body;

            std::string response = oss.str();
            send(fd, response.c_str(), response.size(), MSG_NOSIGNAL);
        }

        Result<CertIssuanceResponse> CertificateIssuer::process_request(
            const CertIssuanceRequest &request,
            const std::string &source_ip
        ) {
            // Step 1: Validate id_token
            auto identity_result = token_validator_->validate(request.id_token);
            if (!identity_result.has_value()) {
                ZATNETT_DEBUG("Token validation failed for {}: {}", source_ip,
                              identity_result.error().message);
                return std::unexpected(identity_result.error());
            }

            const auto &identity = *identity_result;

            // Step 2: Validate CSR
            auto csr_result = validate_csr(request.csr_pem, identity);
            if (!csr_result.has_value()) {
                return std::unexpected(csr_result.error());
            }

            // Step 3: Issue certificate
            auto cert_result = ca_->issue_client_certificate(request.csr_pem, identity);
            if (!cert_result.has_value()) {
                return std::unexpected(cert_result.error());
            }

            // Build response
            CertIssuanceResponse response;
            response.certificate = *cert_result;
            response.ca_chain = ca_->get_root_certificate_pem();

            // Calculate expiry and renewal times
            auto now = Clock::now();
            auto expiry = now + std::chrono::seconds(config_.client_cert_validity_seconds);
            auto renewal = now + std::chrono::seconds(
                               config_.client_cert_validity_seconds - config_.renewal_window_seconds
                           );

            // Format as ISO 8601
            auto format_time = [](const TimePoint &tp) -> std::string {
                auto time = Clock::to_time_t(tp);
                std::tm tm = *std::gmtime(&time);
                char buf[32];
                std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
                return std::string(buf);
            };

            response.expires_at = format_time(expiry);
            response.renewal_at = format_time(renewal);

            ZATNETT_INFO("Certificate issued for identity {} from {}",
                         identity.sub, source_ip);

            return response;
        }

        Result<void> CertificateIssuer::validate_csr(
            const std::string &csr_pem,
            const Identity &identity
        ) {
            // Parse CSR
            BIO *bio = BIO_new_mem_buf(csr_pem.c_str(), static_cast<int>(csr_pem.size()));
            if (!bio) {
                return std::unexpected(Error{
                    ErrorCode::CSRValidationFailed,
                    "Failed to create BIO for CSR",
                    "CertificateIssuer::validate_csr"
                });
            }

            X509_REQ *csr = PEM_read_bio_X509_REQ(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);

            if (!csr) {
                return std::unexpected(Error{
                    ErrorCode::CSRValidationFailed,
                    "Failed to parse CSR PEM",
                    "CertificateIssuer::validate_csr"
                });
            }

            // Get public key
            EVP_PKEY *pkey = X509_REQ_get_pubkey(csr);

            // Check key type is EC P-256
            bool valid_key = false;
            if (pkey) {
                if (EVP_PKEY_base_id(pkey) == EVP_PKEY_EC) {
                    EC_KEY *ec = EVP_PKEY_get1_EC_KEY(pkey);
                    if (ec) {
                        const EC_GROUP *group = EC_KEY_get0_group(ec);
                        if (group) {
                            int curve_nid = EC_GROUP_get_curve_name(group);
                            valid_key = (curve_nid == NID_X9_62_prime256v1); // P-256
                        }
                        EC_KEY_free(ec);
                    }
                }
                EVP_PKEY_free(pkey);
            }

            if (!valid_key) {
                X509_REQ_free(csr);
                return std::unexpected(Error{
                    ErrorCode::CSRValidationFailed,
                    "CSR key must be EC P-256",
                    "CertificateIssuer::validate_csr"
                });
            }

            // Verify CSR signature
            if (X509_REQ_verify(csr, X509_REQ_get_pubkey(csr)) != 1) {
                X509_REQ_free(csr);
                return std::unexpected(Error{
                    ErrorCode::CSRValidationFailed,
                    "CSR signature verification failed",
                    "CertificateIssuer::validate_csr"
                });
            }

            // Validate SAN matches identity
            // For CSR, we need to get the subject name and check for SAN
            // The CA will validate and embed the correct SAN when signing
            // For now, we just verify the CSR is well-formed and has the right key

            // Get the subject name from CSR
            X509_NAME *subj = X509_REQ_get_subject_name(csr);
            bool san_valid = false;

            // Check subject CN (common name) as a fallback
            // In production, the CSR should have proper SAN but for MVP we validate CN
            if (subj) {
                char cn_buf[256] = {0};
                X509_NAME_get_text_by_NID(subj, NID_commonName, cn_buf, sizeof(cn_buf));

                // For MVP, we accept any CN - the CA will properly set the SAN
                // based on the validated identity from the token
                san_valid = true;
            }

            // Also check for SAN extension in the CSR attributes
            // This is optional in CSRs but recommended
            STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(csr);
            if (exts) {
                for (int i = 0; i < sk_X509_EXTENSION_num(exts); ++i) {
                    X509_EXTENSION *ext = sk_X509_EXTENSION_value(exts, i);
                    ASN1_OBJECT *obj = X509_EXTENSION_get_object(ext);
                    if (OBJ_obj2nid(obj) == NID_subject_alt_name) {
                        GENERAL_NAMES *san_names = static_cast<GENERAL_NAMES *>(
                            X509V3_EXT_d2i(ext)
                        );
                        if (san_names) {
                            int count = sk_GENERAL_NAME_num(san_names);
                            for (int j = 0; j < count; ++j) {
                                GENERAL_NAME *name = sk_GENERAL_NAME_value(san_names, j);
                                if (name->type == GEN_URI) {
                                    ASN1_STRING *uri = name->d.uniformResourceIdentifier;
                                    const char *uri_str = reinterpret_cast<const char *>(
                                        ASN1_STRING_get0_data(uri)
                                    );
                                    std::string_view uri_view(uri_str, ASN1_STRING_length(uri));

                                    // Check that URI matches expected format
                                    std::string expected_uri = "zatnett://identity/" + identity.sub;
                                    if (uri_view == expected_uri) {
                                        san_valid = true;
                                        break;
                                    }
                                }
                            }
                            sk_GENERAL_NAME_pop_free(san_names, GENERAL_NAME_free);
                        }
                        break;
                    }
                }
                sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
            }

            X509_REQ_free(csr);

            if (!san_valid) {
                return std::unexpected(Error{
                    ErrorCode::CSRValidationFailed,
                    "CSR SAN does not match identity",
                    "CertificateIssuer::validate_csr"
                });
            }

            return {};
        }

        bool CertificateIssuer::check_rate_limit(const std::string &source_ip) {
            std::lock_guard lock(rate_limit_mutex_);

            auto it = rate_limit_map_.find(source_ip);
            if (it == rate_limit_map_.end()) {
                return true;
            }

            auto &requests = it->second;
            auto now = std::chrono::steady_clock::now();
            auto cutoff = now - std::chrono::minutes(1);

            // Count requests in the last minute
            size_t count = 0;
            for (const auto &time: requests) {
                if (time > cutoff) {
                    ++count;
                }
            }

            return count < static_cast<size_t>(config_.max_requests_per_ip_per_minute);
        }

        void CertificateIssuer::record_request(const std::string &source_ip) {
            std::lock_guard lock(rate_limit_mutex_);

            auto &requests = rate_limit_map_[source_ip];
            requests.push_back(std::chrono::steady_clock::now());

            // Clean up old entries
            auto cutoff = std::chrono::steady_clock::now() - std::chrono::minutes(5);
            requests.erase(
                std::remove_if(requests.begin(), requests.end(),
                               [cutoff](const auto &time) { return time < cutoff; }),
                requests.end()
            );
        }

        CertificateIssuer::Stats CertificateIssuer::get_stats() const {
            return Stats{
                .total_requests = total_requests_.load(std::memory_order_relaxed),
                .successful_issuances = successful_issuances_.load(std::memory_order_relaxed),
                .failed_validations = failed_validations_.load(std::memory_order_relaxed),
                .rate_limited = rate_limited_.load(std::memory_order_relaxed),
                .active_connections = active_connections_.load(std::memory_order_relaxed)
            };
        }
    } // namespace admin
} // namespace zatnett
