#include "prometheus_metrics.hpp"

#include "common/logging.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>
#include <fstream>

#include <chrono>

namespace zatnett {
    namespace monitoring {
        // ============================================================================
        // PrometheusMetricsServer Implementation
        // ============================================================================

        Result<std::unique_ptr<PrometheusMetricsServer> > PrometheusMetricsServer::create(
            const PrometheusConfig &config
        ) {
            if (config.metrics_path.empty()) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Metrics path is required",
                    "PrometheusMetricsServer::create"
                });
            }

            auto server = std::unique_ptr<PrometheusMetricsServer>(
                new PrometheusMetricsServer(config)
            );

            return server;
        }

        PrometheusMetricsServer::PrometheusMetricsServer(
            const PrometheusConfig &config
        )
            : config_(config)
              , server_fd_(-1)
              , running_(false) {
        }

        PrometheusMetricsServer::~PrometheusMetricsServer() {
            stop();

            if (server_fd_ >= 0) {
                close(server_fd_);
                server_fd_ = -1;
            }
        }

        Result<int> PrometheusMetricsServer::create_server_socket() {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to create socket",
                    "PrometheusMetricsServer::create_server_socket"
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
                    "Failed to bind to " + config_.listen_address + ":" +
                    std::to_string(config_.port),
                    "PrometheusMetricsServer::create_server_socket"
                });
            }

            if (listen(fd, 64) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to listen on socket",
                    "PrometheusMetricsServer::create_server_socket"
                });
            }

            ZATNETT_INFO("Prometheus metrics server socket created on {}:{}", config_.listen_address, config_.port);

            return fd;
        }

        Result<void> PrometheusMetricsServer::start() {
            if (running_.exchange(true, std::memory_order_acq_rel)) {
                return {}; // Already running
            }

            auto socket_result = create_server_socket();
            if (!socket_result.has_value()) {
                running_.store(false, std::memory_order_release);
                return std::unexpected(socket_result.error());
            }
            server_fd_ = *socket_result;

            accept_thread_ = std::thread(&PrometheusMetricsServer::accept_loop, this);

            ZATNETT_INFO("Prometheus metrics server started on port {}", config_.port);

            return {};
        }

        void PrometheusMetricsServer::stop() {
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

            ZATNETT_INFO("Prometheus metrics server stopped");
        }

        void PrometheusMetricsServer::accept_loop() {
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
                                       reinterpret_cast<struct sockaddr *>(&client_addr),
                                       &client_len);

                if (client_fd < 0) continue;

                handle_request(client_fd);
                requests_total_.fetch_add(1, std::memory_order_relaxed);
            }
        }

        void PrometheusMetricsServer::handle_request(int client_fd) {
            std::string request_data;
            char buffer[4096];
            ssize_t n = recv(client_fd, buffer, sizeof(buffer) - 1, 0);

            if (n <= 0) {
                close(client_fd);
                return;
            }

            request_data.assign(buffer, n);

            // Parse HTTP request line
            std::string method;
            std::string path;

            std::istringstream iss(request_data);
            if (!(std::getline(iss, method))) {
                send_http_response(client_fd, 400, "Bad Request", "text/plain");
                close(client_fd);
                return;
            }

            // Only GET /metrics is supported
            if (path != config_.metrics_path) {
                send_http_response(client_fd, 404, "Not Found", "text/plain");
                close(client_fd);
                return;
            }

            scrape_requests_.fetch_add(1, std::memory_order_relaxed);
            ZATNETT_DEBUG("Prometheus metrics request from {}", client_fd);

            // Generate metrics
            std::string metrics = generate_metrics();
            send_http_response(client_fd, 200, "OK", "text/plain; version=0.0.4; charset=utf-8\n" + metrics);

            requests_total_.fetch_add(1, std::memory_order_relaxed);
        }

        std::string PrometheusMetricsServer::generate_metrics() const {
            std::ostringstream oss;

            oss << "# HELP zatnett_build_info\n";
            oss << "# TYPE zatnett_gateway_info\n";
            oss << "# UNIT_TYPE gauge\n\n";

            // Gateway info metrics
            oss << "zatnett_gateway_info{version=\"0.1.0\"}\n";
            oss << "zatnett_gateway_uptime_seconds " << get_uptime_seconds() << "\n";
            oss << "zatnett_gateway_state 1}\n\n";

            // HTTP metrics
            oss << "# HELP zatnett_http_requests_total\n";
            oss << "# TYPE zatnett_http_requests_total\n";
            oss << "zatnett_http_requests_total " << requests_total_.load() << "\n";
            oss << "zatnett_http_requests_total{server=\"gateway\"}\n\n";

            // Scrape metrics
            oss << "# HELP zatnett_prometheus_scrape_requests_total\n";
            oss << "# TYPE zatnett_prometheus_scrape_requests_total\n";
            oss << "zatnett_prometheus_scrape_requests_total " << scrape_requests_.load() << "\n";

            oss << "# EOF\n";

            return oss.str();
        }

        uint64_t PrometheusMetricsServer::get_uptime_seconds() const {
            // Simple uptime counter - for MVP, just return reloads
            // In production, would track actual process start time
            return 0;
        }

        void PrometheusMetricsServer::send_http_response(
            int fd,
            int status_code,
            const std::string &status_text,
            const std::string &content_type,
            const std::string &body
        ) {
            std::ostringstream oss;
            oss << "HTTP/1.0 " << status_code << " " << status_text << "\r\n";
            oss << "Content-Type: " << content_type << "\r\n";
            oss << "Content-Length: " << body.size() << "\r\n";
            oss << "Connection: close\r\n";
            oss << "\r\n";
            oss << body;

            std::string response = oss.str();
            send(fd, response.c_str(), static_cast<int>(response.size()), 0);
        }

        std::string PrometheusMetricsServer::escape_label_value(const std::string &value) const {
            std::string result;
            result.reserve(value.length() * 2);

            for (char c: value) {
                switch (c) {
                    case '\\':
                        result += "\\\\";
                        break;
                    case '\"':
                        result += "\\\"";
                        break;
                    case '\n':
                        result += "\\n";
                        break;
                    case '\r':
                        result += "\\r";
                        break;
                    case '\t':
                        result += "\\t";
                        break;
                    default:
                        result += c;
                        break;
                }
            }

            return result;
        }

        std::string PrometheusMetricsServer::sanitize_metric_name(const std::string &name) const {
            std::string result;
            result.reserve(name.length());

            for (char c: name) {
                if (std::isalnum(c) || c == '_') {
                    result += c;
                } else {
                    result += '_';
                }
            }

            return result;
        }

        std::string PrometheusMetricsServer::format_prometheus_label(
            const std::string &name,
            const std::map<std::string, std::string> &labels
        ) const {
            std::string result = name;

            if (!labels.empty()) {
                result += "{";
                bool first = true;
                for (const auto &[key, value]: labels) {
                    if (!first) {
                        result += ", ";
                    }
                    result += escape_label_value(key);
                    result += "=\"" + escape_label_value(value) + "\"";
                    first = false;
                }
                result += "}";
            }

            return result;
        }

        void PrometheusMetricsServer::increment_counter(
            const std::string &name,
            const std::string &labels,
            double value
        ) {
            requests_total_.fetch_add(1, std::memory_order_relaxed);
        }

        void PrometheusMetricsServer::set_gauge(
            const std::string &name,
            const std::string &labels,
            double value
        ) {
            // Gauges are updated on each scrape
            // For MVP, we track in atomic variables but don't persist between scrapes
        }

        PrometheusMetricsServer::Stats PrometheusMetricsServer::get_stats() const {
            return Stats{
                .requests_total = requests_total_.load(std::memory_order_relaxed),
                .scrape_requests = scrape_requests_.load(std::memory_order_relaxed)
            };
        }
    } // namespace monitoring
} // namespace zatnett
