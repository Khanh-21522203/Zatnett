#include "tunnel_listener.hpp"
#include "common/logging.hpp"
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <queue>
#include <poll.h>
#include <openssl/err.h>
#include <condition_variable>

namespace zatnett {
    namespace gateway {
        // ============================================================================
        // TunnelListener Implementation
        // ============================================================================

        Result<std::unique_ptr<TunnelListener> > TunnelListener::create(
            const TunnelConfig &config,
            std::shared_ptr<crypto::CertificateAuthority> ca,
            std::shared_ptr<BufferPool> buffer_pool
        ) {
            if (!ca) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Certificate authority is required",
                    "TunnelListener::create"
                });
            }

            if (!buffer_pool) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Buffer pool is required",
                    "TunnelListener::create"
                });
            }

            auto listener = std::unique_ptr<TunnelListener>(new TunnelListener(config, ca, buffer_pool));

            auto result = listener->init_ssl_context();
            if (!result.has_value()) {
                return std::unexpected(result.error());
            }

            return listener;
        }

        TunnelListener::TunnelListener(
            const TunnelConfig &config,
            std::shared_ptr<crypto::CertificateAuthority> ca,
            std::shared_ptr<BufferPool> buffer_pool
        )
            : config_(config)
              , ca_(std::move(ca))
              , buffer_pool_(std::move(buffer_pool))
              , ssl_ctx_(nullptr)
              , server_fd_(-1) {
        }

        TunnelListener::~TunnelListener() {
            stop();

            if (ssl_ctx_) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
            }
        }

        void TunnelListener::set_new_connection_callback(NewConnectionCallback callback) {
            on_new_connection_ = std::move(callback);
        }

        Result<void> TunnelListener::init_ssl_context() {
            // Create TLS 1.3 only context
            ssl_ctx_ = SSL_CTX_new(TLS_server_method());
            if (!ssl_ctx_) {
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to create SSL context",
                    "TunnelListener::init_ssl_context"
                });
            }

            // Set minimum and maximum protocol version to TLS 1.3
            if (SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_3_VERSION) != 1 ||
                SSL_CTX_set_max_proto_version(ssl_ctx_, TLS1_3_VERSION) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to set TLS 1.3 only",
                    "TunnelListener::init_ssl_context"
                });
            }

            // Set cipher suites
            std::string cipher_list;
            for (size_t i = 0; i < config_.cipher_suites.size(); ++i) {
                if (i > 0) cipher_list += ":";
                cipher_list += config_.cipher_suites[i];
            }
            if (SSL_CTX_set_ciphersuites(ssl_ctx_, cipher_list.c_str()) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CryptoInitializationFailed,
                    "Failed to set cipher suites",
                    "TunnelListener::init_ssl_context"
                });
            }

            // Load gateway certificate
            if (SSL_CTX_use_certificate_file(ssl_ctx_, config_.gateway_cert_path.c_str(), SSL_FILETYPE_PEM) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CACertificateNotFound,
                    "Failed to load gateway certificate: " + config_.gateway_cert_path,
                    "TunnelListener::init_ssl_context"
                });
            }

            // Load gateway private key
            if (SSL_CTX_use_PrivateKey_file(ssl_ctx_, config_.gateway_key_path.c_str(), SSL_FILETYPE_PEM) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CACertificateNotFound,
                    "Failed to load gateway private key: " + config_.gateway_key_path,
                    "TunnelListener::init_ssl_context"
                });
            }

            // Verify private key matches certificate
            if (SSL_CTX_check_private_key(ssl_ctx_) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CertificateValidationFailed,
                    "Gateway private key does not match certificate",
                    "TunnelListener::init_ssl_context"
                });
            }

            // Load CA certificate for client verification
            if (SSL_CTX_load_verify_locations(ssl_ctx_, config_.ca_cert_path.c_str(), nullptr) != 1) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
                return std::unexpected(Error{
                    ErrorCode::CACertificateNotFound,
                    "Failed to load CA certificate: " + config_.ca_cert_path,
                    "TunnelListener::init_ssl_context"
                });
            }

            // Require client certificate (mTLS)
            SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
            SSL_CTX_set_verify_depth(ssl_ctx_, 1);

            // Set ALPN to "zatnett/1"
            const unsigned char alpn[] = "\x09zatnett/1"; // Length-prefixed
            SSL_CTX_set_alpn_protos(ssl_ctx_, alpn, sizeof(alpn) - 1);

            // Disable session tickets (each connection performs full handshake)
            SSL_CTX_set_options(ssl_ctx_, SSL_OP_NO_TICKET);

            // Disable session caching
            SSL_CTX_set_session_cache_mode(ssl_ctx_, SSL_SESS_CACHE_OFF);

            ZATNETT_INFO("TunnelListener SSL context initialized (TLS 1.3 only, mTLS required)");

            return {};
        }

        Result<int> TunnelListener::create_server_socket() {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to create socket: " + std::string(std::strerror(errno)),
                    "TunnelListener::create_server_socket"
                });
            }

            // Set SO_REUSEADDR
            int opt = 1;
            if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to set SO_REUSEADDR",
                    "TunnelListener::create_server_socket"
                });
            }

            // Set TCP_NODELAY
            if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt)) < 0) {
                ZATNETT_WARN("Failed to set TCP_NODELAY on server socket");
            }

            // Bind
            struct sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_.port);
            if (inet_pton(AF_INET, config_.listen_address.c_str(), &addr.sin_addr) != 1) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Invalid listen address: " + config_.listen_address,
                    "TunnelListener::create_server_socket"
                });
            }

            if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to bind to " + config_.listen_address + ":" + std::to_string(config_.port),
                    "TunnelListener::create_server_socket"
                });
            }

            // Listen
            if (listen(fd, config_.accept_backlog) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to listen on socket",
                    "TunnelListener::create_server_socket"
                });
            }

            ZATNETT_INFO("Server socket created on {}:{}", config_.listen_address, config_.port);

            return fd;
        }

        Result<void> TunnelListener::start(int num_workers) {
            if (running_.load(std::memory_order_acquire)) {
                return std::unexpected(Error{
                    ErrorCode::AlreadyExists,
                    "Listener already running",
                    "TunnelListener::start"
                });
            }

            // Create server socket
            auto socket_result = create_server_socket();
            if (!socket_result.has_value()) {
                return std::unexpected(socket_result.error());
            }
            server_fd_ = *socket_result;

            // Default to number of CPU cores
            if (num_workers <= 0) {
                num_workers = static_cast<int>(std::thread::hardware_concurrency());
                if (num_workers == 0) num_workers = 4;
            }

            // Initialize worker queues
            worker_queues_.resize(num_workers);
            worker_queue_mutexes_.resize(num_workers);
            worker_queue_cvs_.resize(num_workers);

            // Initialize mutexes and condition variables
            for (int i = 0; i < num_workers; ++i) {
                worker_queue_mutexes_[i] = std::make_unique<std::mutex>();
                worker_queue_cvs_[i] = std::make_unique<std::condition_variable>();
            }

            // Start worker threads
            running_.store(true, std::memory_order_release);
            for (int i = 0; i < num_workers; ++i) {
                worker_threads_.emplace_back(&TunnelListener::worker_loop, this, i);
            }

            // Start acceptor thread
            acceptor_thread_ = std::thread(&TunnelListener::acceptor_loop, this);

            ZATNETT_INFO("TunnelListener started with {} workers on port {}",
                         num_workers, config_.port);

            return {};
        }

        void TunnelListener::stop(int timeout_ms) {
            if (!running_.exchange(false, std::memory_order_acq_rel)) {
                return; // Already stopped
            }

            ZATNETT_INFO("TunnelListener stopping...");

            // Wake up all workers
            for (size_t i = 0; i < worker_queue_cvs_.size(); ++i) {
                worker_queue_cvs_[i]->notify_all();
            }

            // Join acceptor thread
            if (acceptor_thread_.joinable()) {
                acceptor_thread_.join();
            }

            // Join worker threads
            for (auto &thread: worker_threads_) {
                if (thread.joinable()) {
                    thread.join();
                }
            }
            worker_threads_.clear();

            // Close server socket
            if (server_fd_ >= 0) {
                close(server_fd_);
                server_fd_ = -1;
            }

            ZATNETT_INFO("TunnelListener stopped");
        }

        void TunnelListener::acceptor_loop() {
            int epoll_fd = epoll_create1(0);
            if (epoll_fd < 0) {
                ZATNETT_LOG_ERROR("Failed to create epoll for acceptor: {}", std::strerror(errno));
                return;
            }

            // Add server socket to epoll
            struct epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.fd = server_fd_;
            if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, server_fd_, &ev) < 0) {
                ZATNETT_LOG_ERROR("Failed to add server socket to epoll: {}", std::strerror(errno));
                close(epoll_fd);
                return;
            }

            constexpr int MAX_EVENTS = 64;
            struct epoll_event events[MAX_EVENTS];

            while (running_.load(std::memory_order_acquire)) {
                int nfds = epoll_wait(epoll_fd, events, MAX_EVENTS, 1000); // 1s timeout

                if (nfds < 0) {
                    if (errno == EINTR) continue;
                    ZATNETT_LOG_ERROR("epoll_wait error: {}", std::strerror(errno));
                    break;
                }

                for (int i = 0; i < nfds; ++i) {
                    if (events[i].data.fd == server_fd_) {
                        // Accept new connections
                        while (true) {
                            struct sockaddr_in client_addr{};
                            socklen_t client_len = sizeof(client_addr);
                            int client_fd = accept4(server_fd_,
                                                    reinterpret_cast<struct sockaddr *>(&client_addr),
                                                    &client_len,
                                                    SOCK_NONBLOCK);

                            if (client_fd < 0) {
                                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                                    break; // No more connections
                                }
                                ZATNETT_WARN("accept() error: {}", std::strerror(errno));
                                break;
                            }

                            // Get source IP
                            char ip_str[INET_ADDRSTRLEN];
                            inet_ntop(AF_INET, &client_addr.sin_addr, ip_str, sizeof(ip_str));
                            std::string source_ip(ip_str);

                            total_accepts_.fetch_add(1, std::memory_order_relaxed);

                            // Check connection limits
                            if (!check_connection_limit(source_ip)) {
                                total_connection_limit_reached_.fetch_add(1, std::memory_order_relaxed);
                                close(client_fd);
                                continue;
                            }

                            // Distribute to worker (round-robin)
                            int worker_id = next_worker_.fetch_add(1, std::memory_order_relaxed) % static_cast<int>(
                                                worker_queues_.size()); {
                                std::lock_guard lock(*worker_queue_mutexes_[worker_id]);
                                worker_queues_[worker_id].push({client_fd, source_ip});
                            }
                            worker_queue_cvs_[worker_id]->notify_one();

                            increment_connection_count(source_ip);
                        }
                    }
                }
            }

            close(epoll_fd);
        }

        void TunnelListener::worker_loop(int worker_id) {
            ZATNETT_DEBUG("Worker {} started", worker_id);

            while (running_.load(std::memory_order_acquire)) {
                WorkerTask task;

                // Wait for task
                {
                    std::unique_lock lock(*worker_queue_mutexes_[worker_id]);
                    worker_queue_cvs_[worker_id]->wait(lock, [this, worker_id] {
                        return !worker_queues_[worker_id].empty() ||
                               !running_.load(std::memory_order_acquire);
                    });

                    if (!running_.load(std::memory_order_acquire)) {
                        break;
                    }

                    if (worker_queues_[worker_id].empty()) {
                        continue;
                    }

                    task = worker_queues_[worker_id].front();
                    worker_queues_[worker_id].pop();
                }

                // Handle connection
                handle_connection(task.fd, task.source_ip);
            }

            ZATNETT_DEBUG("Worker {} stopped", worker_id);
        }

        void TunnelListener::handle_connection(int client_fd, const std::string &source_ip) {
            // Create SSL object
            SSL *ssl = SSL_new(ssl_ctx_);
            if (!ssl) {
                ZATNETT_WARN("Failed to create SSL object for connection from {}", source_ip);
                close(client_fd);
                decrement_connection_count(source_ip);
                return;
            }

            SSL_set_fd(ssl, client_fd);
            SSL_set_accept_state(ssl);

            // Set handshake timeout
            auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::seconds(config_.handshake_timeout_seconds);

            // Perform TLS handshake with timeout
            bool handshake_success = false;
            while (std::chrono::steady_clock::now() < deadline) {
                int ret = SSL_do_handshake(ssl);
                if (ret == 1) {
                    handshake_success = true;
                    break;
                }

                int err = SSL_get_error(ssl, ret);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    // Use poll to wait for socket readiness with timeout
                    struct pollfd pfd{};
                    pfd.fd = client_fd;
                    pfd.events = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;

                    int remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        deadline - std::chrono::steady_clock::now()
                    ).count();

                    if (remaining_ms <= 0) break;

                    if (poll(&pfd, 1, remaining_ms) <= 0) {
                        break; // Timeout or error
                    }
                    continue;
                }

                // Handshake error
                char err_buf[256];
                ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf));
                ZATNETT_DEBUG("TLS handshake failed from {}: {}", source_ip, err_buf);
                break;
            }

            if (!handshake_success) {
                total_handshake_failures_.fetch_add(1, std::memory_order_relaxed);
                SSL_free(ssl);
                decrement_connection_count(source_ip);
                return;
            }

            // Verify TLS 1.3 was negotiated
            if (SSL_version(ssl) != TLS1_3_VERSION) {
                ZATNETT_WARN("Client from {} negotiated non-TLS 1.3 version", source_ip);
                total_handshake_failures_.fetch_add(1, std::memory_order_relaxed);
                SSL_free(ssl);
                decrement_connection_count(source_ip);
                return;
            }

            // Get client certificate
            X509 *client_cert = SSL_get_peer_certificate(ssl);
            if (!client_cert) {
                ZATNETT_DEBUG("No client certificate from {}", source_ip);
                total_auth_failures_.fetch_add(1, std::memory_order_relaxed);
                SSL_free(ssl);
                decrement_connection_count(source_ip);
                return;
            }

            // Convert to PEM for validation and storage
            BIO *bio = BIO_new(BIO_s_mem());
            PEM_write_bio_X509(bio, client_cert);
            BUF_MEM *mem;
            BIO_get_mem_ptr(bio, &mem);
            std::string cert_pem(mem->data, mem->length);
            BIO_free(bio);
            X509_free(client_cert);

            // Validate certificate against CA (including CRL check)
            auto validate_result = ca_->validate_certificate(cert_pem);
            if (!validate_result.has_value()) {
                ZATNETT_DEBUG("Client certificate validation failed from {}: {}",
                              source_ip, validate_result.error().message);
                total_auth_failures_.fetch_add(1, std::memory_order_relaxed);
                SSL_free(ssl);
                decrement_connection_count(source_ip);
                return;
            }

            // Extract identity from certificate SAN
            auto identity_result = ca_->extract_identity(cert_pem);
            if (!identity_result.has_value()) {
                ZATNETT_DEBUG("Failed to extract identity from certificate: {}",
                              identity_result.error().message);
                total_auth_failures_.fetch_add(1, std::memory_order_relaxed);
                SSL_free(ssl);
                decrement_connection_count(source_ip);
                return;
            }

            ZATNETT_INFO("Authenticated connection from {} (identity: {})",
                         source_ip, identity_result.value());

            // Create connection info and call callback
            if (on_new_connection_) {
                ClientConnection conn{
                    .fd = client_fd,
                    .ssl = ssl,
                    .identity_uri = std::move(identity_result.value()),
                    .source_ip = source_ip,
                    .cert_pem = std::move(cert_pem)
                };
                on_new_connection_(std::move(conn));
                // Note: SSL and fd ownership transferred to callback
            } else {
                // No callback - close connection
                SSL_free(ssl);
                decrement_connection_count(source_ip);
            }
        }

        bool TunnelListener::check_connection_limit(const std::string &source_ip) {
            std::lock_guard lock(connections_mutex_);

            // Check total connections
            if (connection_count_.load(std::memory_order_relaxed) >=
                static_cast<size_t>(config_.max_connections)) {
                return false;
            }

            // Check per-IP connections
            auto it = connections_per_ip_.find(source_ip);
            if (it != connections_per_ip_.end() &&
                it->second >= config_.max_connections_per_ip) {
                return false;
            }

            return true;
        }

        void TunnelListener::increment_connection_count(const std::string &source_ip) {
            connection_count_.fetch_add(1, std::memory_order_relaxed);

            std::lock_guard lock(connections_mutex_);
            connections_per_ip_[source_ip]++;
        }

        void TunnelListener::decrement_connection_count(const std::string &source_ip) {
            connection_count_.fetch_sub(1, std::memory_order_relaxed);

            std::lock_guard lock(connections_mutex_);
            auto it = connections_per_ip_.find(source_ip);
            if (it != connections_per_ip_.end()) {
                it->second--;
            }
        }

        size_t TunnelListener::connection_count() const {
            return connection_count_.load(std::memory_order_relaxed);
        }

        TunnelListener::Stats TunnelListener::get_stats() const {
            Stats stats{};
            stats.total_accepts = total_accepts_.load(std::memory_order_relaxed);
            stats.total_handshake_failures = total_handshake_failures_.load(std::memory_order_relaxed);
            stats.total_auth_failures = total_auth_failures_.load(std::memory_order_relaxed);
            stats.total_connection_limit_reached = total_connection_limit_reached_.load(std::memory_order_relaxed);
            stats.active_connections = connection_count_.load(std::memory_order_relaxed);

            // Find max connections per IP
            stats.connections_per_source_ip = 0; {
                std::lock_guard lock(const_cast<std::mutex &>(connections_mutex_));
                for (const auto &[ip, count]: connections_per_ip_) {
                    if (static_cast<uint64_t>(count) > stats.connections_per_source_ip) {
                        stats.connections_per_source_ip = count;
                    }
                }
            }

            return stats;
        }
    } // namespace gateway
} // namespace zatnett