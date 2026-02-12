#include "metrics_server.hpp"
#include "prometheus_metrics.hpp"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>

namespace zatnett {
    namespace monitoring {

        Result<std::unique_ptr<MetricsServer>> MetricsServer::create(const MetricsConfig& config) {
            if (config.listen_address.empty() || config.port == 0) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Invalid listen address or port",
                    "MetricsServer::create"
                });
            }

            auto server = std::unique_ptr<MetricsServer>(new MetricsServer(config));
            return server;
        }

        MetricsServer::MetricsServer(const MetricsConfig& config)
            : config_(config)
        {
        }

        MetricsServer::~MetricsServer() {
            stop();
        }

        Result<void> MetricsServer::start() {
            if (running_.exchange(true, std::memory_order_acq_rel)) {
                return {};
            }

            auto socket_result = create_server_socket();
            if (!socket_result.has_value()) {
                running_.store(false, std::memory_order_release);
                return std::unexpected(socket_result.error());
            }
            server_fd_ = *socket_result;

            struct sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_.port);
            inet_pton(AF_INET, config_.listen_address.c_str(), &addr.sin_addr);

            if (bind(server_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
                close(server_fd_);
                server_fd_ = -1;
                running_.store(false, std::memory_order_release);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to bind to " + config_.listen_address + ":" + std::to_string(config_.port),
                    "MetricsServer::start"
                });
            }

            if (listen(server_fd_, 128) < 0) {
                close(server_fd_);
                server_fd_ = -1;
                running_.store(false, std::memory_order_release);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to listen on socket",
                    "MetricsServer::start"
                });
            }

            accept_thread_ = std::thread(&MetricsServer::accept_loop, this);

            ZATNETT_INFO("Metrics server started on {}:{}", config_.listen_address, config_.port);
            return {};
        }

        void MetricsServer::stop() {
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
                if (ret <= 0) continue;

                struct sockaddr_in client_addr{};
                socklen_t client_len = sizeof(client_addr);
                int client_fd = accept(server_fd_,
                                       reinterpret_cast<struct sockaddr*>(&client_addr),
                                       &client_len);
                if (client_fd < 0) continue;

                handle_request(client_fd);
            }
        }

        void MetricsServer::handle_request(int client_fd) {
            scrape_requests_.fetch_add(1, std::memory_order_relaxed);

            char buffer[4096];
            ssize_t n = recv(client_fd, buffer, sizeof(buffer) - 1, 0);

            if (n <= 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    errors_.fetch_add(1, std::memory_order_relaxed);
                }
                close(client_fd);
                return;
            }
            buffer[n] = '\0';

            // Parse request line
            std::string method, path;
            {
                std::istringstream iss(std::string(buffer, static_cast<size_t>(n)));
                iss >> method >> path;
            }

            if (method != "GET" || path != config_.metrics_path) {
                send_http_response(client_fd, 404, "Not Found", "text/plain", "Not Found\n");
                close(client_fd);
                return;
            }

            // Delegate to MetricsRegistry for exposition data
            std::string body = MetricsRegistry::instance().generate_exposition();
            send_http_response(client_fd, 200, "OK",
                               "text/plain; version=0.0.4; charset=utf-8", body);
            close(client_fd);
        }

        void MetricsServer::send_http_response(int fd, int status_code,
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
            send(fd, response.c_str(), response.size(), 0);
        }

    } // namespace monitoring
} // namespace zatnett