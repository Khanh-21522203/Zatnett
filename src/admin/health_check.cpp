#include "health_check.hpp"
#include "common/logging.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>

namespace zatnett {
    namespace admin {
        // ============================================================================
        // HealthCheckServer Implementation
        // ============================================================================

        Result<std::unique_ptr<HealthCheckServer> > HealthCheckServer::create(
            const HealthCheckConfig &config
        ) {
            return std::unique_ptr<HealthCheckServer>(new HealthCheckServer(config));
        }

        HealthCheckServer::HealthCheckServer(const HealthCheckConfig &config)
            : config_(config)
              , server_fd_(-1) {
        }

        HealthCheckServer::~HealthCheckServer() {
            stop();
        }

        void HealthCheckServer::set_readiness_callback(ReadinessCallback callback) {
            on_readiness_ = std::move(callback);
        }

        void HealthCheckServer::set_ready(bool ready) {
            ready_.store(ready, std::memory_order_release);
        }

        Result<int> HealthCheckServer::create_server_socket() {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to create socket: " + std::string(std::strerror(errno)),
                    "HealthCheckServer::create_server_socket"
                });
            }

            int opt = 1;
            if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to set SO_REUSEADDR",
                    "HealthCheckServer::create_server_socket"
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
                    "HealthCheckServer::create_server_socket"
                });
            }

            if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to bind to " + config_.listen_address + ":" +
                    std::to_string(config_.port),
                    "HealthCheckServer::create_server_socket"
                });
            }

            if (listen(fd, 32) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to listen on socket",
                    "HealthCheckServer::create_server_socket"
                });
            }

            ZATNETT_INFO("Health check server socket created on {}:{}",
                         config_.listen_address, config_.port);

            return fd;
        }

        Result<void> HealthCheckServer::start() {
            if (running_.exchange(true, std::memory_order_acq_rel)) {
                return {}; // Already running
            }

            auto socket_result = create_server_socket();
            if (!socket_result.has_value()) {
                running_.store(false, std::memory_order_release);
                return std::unexpected(socket_result.error());
            }
            server_fd_ = *socket_result;

            accept_thread_ = std::thread(&HealthCheckServer::accept_loop, this);

            ZATNETT_INFO("Health check server started on port {}", config_.port);

            return {};
        }

        void HealthCheckServer::stop() {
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

            ZATNETT_INFO("Health check server stopped");
        }

        void HealthCheckServer::accept_loop() {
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

                handle_request(client_fd);
                close(client_fd);
            }
        }

        bool HealthCheckServer::parse_request_line(int fd, std::string &method, std::string &path) {
            char buffer[1024];
            ssize_t n = recv(fd, buffer, sizeof(buffer) - 1, MSG_PEEK);
            if (n <= 0) {
                return false;
            }

            buffer[n] = '\0';
            std::string request(buffer);

            // Find end of request line
            size_t line_end = request.find("\r\n");
            if (line_end == std::string::npos) {
                line_end = request.find('\n');
            }
            if (line_end == std::string::npos) {
                return false;
            }

            std::string request_line = request.substr(0, line_end);
            std::istringstream iss(request_line);
            iss >> method >> path;

            return !method.empty() && !path.empty();
        }

        void HealthCheckServer::handle_request(int client_fd) {
            std::string method, path;
            if (!parse_request_line(client_fd, method, path)) {
                send_http_response(client_fd, 400, "Bad Request",
                                   "text/plain", "Bad Request");
                return;
            }

            // Only accept GET requests
            if (method != "GET") {
                send_http_response(client_fd, 405, "Method Not Allowed",
                                   "text/plain", "Method Not Allowed");
                return;
            }

            // Handle liveness check
            if (path == config_.liveness_path) {
                liveness_checks_.fetch_add(1, std::memory_order_relaxed);
                send_http_response(client_fd, 200, "OK",
                                   "application/json", R"({"status":"ok"})");
                return;
            }

            // Handle readiness check
            if (path == config_.readiness_path) {
                readiness_checks_.fetch_add(1, std::memory_order_relaxed);

                bool is_ready = ready_.load(std::memory_order_acquire);
                if (on_readiness_) {
                    is_ready = on_readiness_();
                }

                if (is_ready) {
                    send_http_response(client_fd, 200, "OK",
                                       "application/json", R"({"status":"ready"})");
                } else {
                    readiness_failures_.fetch_add(1, std::memory_order_relaxed);
                    send_http_response(client_fd, 503, "Service Unavailable",
                                       "application/json", R"({"status":"not_ready"})");
                }
                return;
            }

            // Unknown path
            send_http_response(client_fd, 404, "Not Found",
                               "application/json", R"({"error":"not_found"})");
        }

        void HealthCheckServer::send_http_response(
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

        HealthCheckServer::Stats HealthCheckServer::get_stats() const {
            return Stats{
                .liveness_checks = liveness_checks_.load(std::memory_order_relaxed),
                .readiness_checks = readiness_checks_.load(std::memory_order_relaxed),
                .readiness_failures = readiness_failures_.load(std::memory_order_relaxed)
            };
        }
    } // namespace admin
} // namespace zatnett
