#include "metrics_server.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>
#include <atomic>

namespace zatnett {
    namespace monitoring {
        Result<std::unique_ptr<MetricsServer> > MetricsServer::create(
            const MetricsConfig &config
        ) {
            if (config.listen_address.empty() || config.port == 0) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Invalid listen address or port",
                    "MetricsServer::create"
                });
            }

            auto server = std::unique_ptr<MetricsServer>(
                new MetricsServer(config)
            );

            auto socket_result = server->create_server_socket();
            if (!socket_result.has_value()) {
                return std::unexpected(socket_result.error());
            }

            server->server_fd_ = *socket_result;

            ZATNETT_INFO("Metrics server socket created on {}:{}",
                         config.listen_address, config.port);

            return server;
        }

        MetricsServer::MetricsServer(const MetricsConfig &config)
            : config_(config)
              , server_fd_(-1)
              , running_(false) {
        }

        MetricsServer::~MetricsServer() {
            stop();
        }

        Result<void> MetricsServer::start() {
            if (running_.exchange(true, std::memory_order_acquire)) {
                return {}; // Already running
            }

            auto socket_result = create_server_socket();
            if (!socket_result.has_value()) {
                return std::unexpected(socket_result.error());
            }

            server_fd_ = *socket_result;

            struct sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_.port);
            inet_pton(AF_INET, config_.listen_address.c_str(), &addr.sin_addr);

            if (bind(server_fd_, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
                close(server_fd_);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to bind to " + config_.listen_address + ":" +
                    std::to_string(config_.port),
                    "MetricsServer::start"
                });
            }

            if (listen(server_fd_, 128) < 0) {
                close(server_fd_);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to listen on socket",
                    "MetricsServer::start"
                });
            }

            accept_thread_ = std::thread(&MetricsServer::accept_loop, this);

            running_.store(true, std::memory_order_release);

            ZATNETT_INFO("Metrics server started on port {}", config_.port);

            return {};
        }

        void MetricsServer::stop() {
            if (!running_.exchange(false, std::memory_order_acquire)) {
                return;
            }

            if (accept_thread_.joinable()) {
                accept_thread_.join();
            }

            if (server_fd_ >= 0) {
                close(server_fd_);
                server_fd_ = -1;
            }

            running_.store(false, std::memory_order_release);

            ZATNETT_INFO("Metrics server stopped");
        }

        bool MetricsServer::is_running() const {
            return running_.load(std::memory_order_acquire);
        }

        MetricsServer::Stats MetricsServer::get_stats() const {
            return Stats{
                .scrape_requests = scrape_requests_.load(std::memory_order_relaxed),
                .errors = errors_.load(std::memory_order_relaxed)
            };
        }

        Result<int> MetricsServer::create_server_socket() {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to create socket: " + std::string(std::strerror(errno)),
                    "MetricsServer::create_server_socket"
                });
            }

            int opt = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

            return fd;
        }

        void MetricsServer::accept_loop() {
            while (running_.load(std::memory_order_acquire)) {
                fd_set read_fds;
                FD_ZERO(&read_fds);
                FD_SET(server_fd_, &read_fds);

                struct timeval timeout{};
                timeout.tv_sec = 1;
                timeout.tv_usec = 0;

                int ret = select(server_fd_ + 1, &read_fds, nullptr, nullptr, &timeout);

                if (ret <= 0) {
                    if (errno == EINTR) continue;

                    struct sockaddr_in client_addr{};
                    socklen_t client_len = sizeof(client_addr);

                    int client_fd = accept(server_fd_,
                                           reinterpret_cast<struct sockaddr *>(&client_addr),
                                           &client_len);

                    if (client_fd < 0) {
                        // Rate limiting check would go here
                        // For now, just accept
                    } else {
                        ZATNETT_DEBUG("Accept error: {}", std::strerror(errno));
                    }
                }

                if (client_fd >= 0) {
                    handle_request(client_fd);
                }
            }
        }
    }

    void MetricsServer::handle_request(int client_fd) {
        scrape_requests_.fetch_add(1, std::memory_order_relaxed);

        char buffer[4096];
        ssize_t n = recv(client_fd, buffer, sizeof(buffer) - 1);

        if (n <= 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                errors_.fetch_add(1, std::memory_order_relaxed);
                ZATNETT_LOG_ERROR("Recv error: {}", std::strerror(errno));
            }
            return;
        }

        std::string request(buffer, n);

        // Simple HTTP response - metrics in Prometheus format
        std::string response = generate_prometheus_metrics();

        std::ostringstream oss;
        oss << "HTTP/1.1 200 OK\r\n";
        oss << "Content-Type: text/plain\r\n";
        oss << "Content-Length: " << response.size() << "\r\n";
        oss << "\r\n";
        oss << response;

        std::string response_str = oss.str();

        send(client_fd, response_str.c_str(), response_str.size(), 0);

        ZATNETT_DEBUG("Sent metrics response: {} bytes", response_str.size());
    }

    std::string MetricsServer::generate_prometheus_metrics() {
        std::ostringstream oss;

        // TODO: Add actual metrics
        // Placeholder for now - just returns basic Prometheus format
        oss << "# HELP: zatnett_gateway_build_info\n";
        oss << "# TYPE: zatnett_gateway_version\n";
        oss << "# zatnett_gateway_version_info{version=\"0.1.0\"}\n";
        oss << "# TYPE: zatnett_gateway_version_info{version=\"0.1.0\"}\n";
        oss << "# HELP: zatnett_gateway_sessions_active 42\n";
        oss << "# TYPE: zatnett_gateway_sessions_active{version=\"0.1.0\"}\n";
        oss << "# METRIC: zatnett_gateway_sessions_active 42\n";

        return oss.str();
    }

    void MetricsServer::send_http_response(int fd, int status_code,
                                           const std::string &status_text,
                                           const std::string & /*content_type*/,
                                           const std::string &body) {
        std::ostringstream oss;
        oss << "HTTP/1.1 " << status_code << " " << status_text << "\r\n";
        oss << "Content-Type: text/plain\r\n";
        oss << "Content-Length: " << body.size() << "\r\n";
        oss << "\r\n";
        oss << body;

        std::string response = oss.str();
        send(fd, response.c_str(), response.size(), 0);
    }
} // namespace monitoring
} // namespace zatnett