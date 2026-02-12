#include "prometheus_metrics.hpp"
#include "common/logging.hpp"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <sstream>
#include <fstream>
#include <chrono>
#include <dirent.h>

namespace zatnett {
    namespace monitoring {

        // ============================================================================
        // MetricsRegistry
        // ============================================================================

        MetricsRegistry::MetricsRegistry()
            : auth_latency_seconds({0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0})
            , policy_evaluation_latency_seconds({0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1})
            , session_duration_seconds({60, 300, 600, 1800, 3600, 7200, 14400, 28800})
            , tls_handshake_latency_seconds({0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 10.0})
            , admin_request_latency_seconds({0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0})
            , start_time_(std::chrono::steady_clock::now())
        {
        }

        void MetricsRegistry::update_system_gauges() {
            // Uptime
            auto now = std::chrono::steady_clock::now();
            double uptime = std::chrono::duration<double>(now - start_time_).count();
            uptime_seconds.set(uptime);

            // File descriptors — count entries in /proc/self/fd
            {
                int fd_count = 0;
                DIR* dir = opendir("/proc/self/fd");
                if (dir) {
                    while (readdir(dir) != nullptr) ++fd_count;
                    closedir(dir);
                    fd_count -= 2; // subtract . and ..
                }
                file_descriptors_used.set(static_cast<double>(fd_count));
            }

            // RSS from /proc/self/status
            {
                std::ifstream status("/proc/self/status");
                std::string line;
                while (std::getline(status, line)) {
                    if (line.rfind("VmRSS:", 0) == 0) {
                        // Format: "VmRSS:    12345 kB"
                        long kb = 0;
                        if (std::sscanf(line.c_str(), "VmRSS: %ld kB", &kb) == 1) {
                            memory_rss_bytes.set(static_cast<double>(kb) * 1024.0);
                        }
                        break;
                    }
                }
            }
        }

        std::string MetricsRegistry::render_counter(const std::string& name, const std::string& help,
                                                     double value) {
            std::ostringstream oss;
            oss << "# HELP " << name << " " << help << "\n";
            oss << "# TYPE " << name << " counter\n";
            oss << name << " " << value << "\n\n";
            return oss.str();
        }

        std::string MetricsRegistry::render_gauge(const std::string& name, const std::string& help,
                                                   double value) {
            std::ostringstream oss;
            oss << "# HELP " << name << " " << help << "\n";
            oss << "# TYPE " << name << " gauge\n";
            oss << name << " " << value << "\n\n";
            return oss.str();
        }

        std::string MetricsRegistry::render_labeled_counter(const std::string& name, const std::string& help,
                                                             const LabeledCounter& lc) {
            std::ostringstream oss;
            oss << "# HELP " << name << " " << help << "\n";
            oss << "# TYPE " << name << " counter\n";
            auto snap = lc.snapshot();
            if (snap.empty()) {
                oss << name << " 0\n";
            } else {
                for (auto& [labels, val] : snap) {
                    oss << name << "{" << labels << "} " << val << "\n";
                }
            }
            oss << "\n";
            return oss.str();
        }

        std::string MetricsRegistry::render_labeled_histogram(const std::string& name, const std::string& help,
                                                               const LabeledHistogram& lh) {
            std::ostringstream oss;
            oss << "# HELP " << name << " " << help << "\n";
            oss << "# TYPE " << name << " histogram\n";
            oss << lh.render(name);
            oss << "\n";
            return oss.str();
        }

        std::string MetricsRegistry::generate_exposition() const {
            // const_cast is safe here — update_system_gauges only writes gauges atomically
            const_cast<MetricsRegistry*>(this)->update_system_gauges();

            std::ostringstream oss;

            // ---- §3.2 Authentication Metrics ----
            oss << render_labeled_counter("zatnett_auth_attempts_total",
                    "Total authentication attempts.", auth_attempts_total);
            oss << render_labeled_counter("zatnett_auth_failure_total",
                    "Authentication failures by reason.", auth_failure_total);
            oss << render_labeled_histogram("zatnett_auth_latency_seconds",
                    "Authentication latency (token validation + cert issuance).", auth_latency_seconds);
            oss << render_counter("zatnett_auth_rate_limited_total",
                    "Auth rate limit triggers.", auth_rate_limited_total.value());
            oss << render_labeled_counter("zatnett_jwks_refresh_total",
                    "JWKS refresh attempts.", jwks_refresh_total);

            // ---- §3.3 Policy Metrics ----
            oss << render_labeled_counter("zatnett_policy_evaluations_total",
                    "Total policy evaluations.", policy_evaluations_total);
            oss << render_labeled_histogram("zatnett_policy_evaluation_latency_seconds",
                    "Policy evaluation latency.", policy_evaluation_latency_seconds);
            oss << render_counter("zatnett_policy_evaluation_slow_total",
                    "Evaluations exceeding 100ms.", policy_evaluation_slow_total.value());

            // policy_rules_total with effect label
            oss << "# HELP zatnett_policy_rules_total Current number of policy rules.\n";
            oss << "# TYPE zatnett_policy_rules_total gauge\n";
            oss << "zatnett_policy_rules_total{effect=\"allow\"} " << policy_rules_allow.value() << "\n";
            oss << "zatnett_policy_rules_total{effect=\"deny\"} " << policy_rules_deny.value() << "\n\n";

            // ---- §3.4 Session Metrics ----
            oss << render_gauge("zatnett_sessions_active",
                    "Currently active sessions.", sessions_active.value());
            oss << render_counter("zatnett_sessions_created_total",
                    "Total sessions created.", sessions_created_total.value());
            oss << render_labeled_counter("zatnett_sessions_terminated_total",
                    "Sessions terminated by reason.", sessions_terminated_total);
            oss << render_labeled_histogram("zatnett_session_duration_seconds",
                    "Session duration at termination.", session_duration_seconds);
            oss << render_labeled_counter("zatnett_session_bytes_total",
                    "Total bytes transferred through sessions.", session_bytes_total);
            oss << render_labeled_counter("zatnett_session_revalidations_total",
                    "Session revalidation outcomes.", session_revalidations_total);

            // ---- §3.5 TLS and Connection Metrics ----
            oss << render_labeled_counter("zatnett_tls_handshakes_total",
                    "TLS handshake outcomes.", tls_handshakes_total);
            oss << render_labeled_histogram("zatnett_tls_handshake_latency_seconds",
                    "TLS handshake latency.", tls_handshake_latency_seconds);
            oss << render_gauge("zatnett_connections_active",
                    "Currently active TCP connections.", connections_active.value());
            oss << render_labeled_counter("zatnett_connections_total",
                    "Total connection attempts.", connections_total);
            oss << render_counter("zatnett_connection_limit_reached_total",
                    "Times the connection limit was hit.", connection_limit_reached_total.value());

            // ---- §3.6 Certificate Metrics ----
            oss << render_labeled_counter("zatnett_certs_issued_total",
                    "Total certificates issued.", certs_issued_total);
            oss << render_counter("zatnett_certs_revoked_total",
                    "Total certificates revoked.", certs_revoked_total.value());

            oss << "# HELP zatnett_cert_expiry_seconds Seconds until certificate expiry.\n";
            oss << "# TYPE zatnett_cert_expiry_seconds gauge\n";
            oss << "zatnett_cert_expiry_seconds{type=\"ca\"} " << cert_expiry_ca_seconds.value() << "\n";
            oss << "zatnett_cert_expiry_seconds{type=\"gateway\"} " << cert_expiry_gateway_seconds.value() << "\n\n";

            oss << render_gauge("zatnett_crl_entries_total",
                    "Current number of entries in the CRL.", crl_entries_total.value());
            oss << render_gauge("zatnett_crl_last_update_timestamp",
                    "Unix timestamp of last CRL update.", crl_last_update_timestamp.value());

            // ---- §3.7 System Metrics ----
            oss << render_gauge("zatnett_uptime_seconds",
                    "Process uptime.", uptime_seconds.value());
            oss << render_labeled_counter("zatnett_config_reload_total",
                    "Configuration reload attempts.", config_reload_total);
            oss << render_gauge("zatnett_config_last_reload_timestamp",
                    "Unix timestamp of last successful config reload.", config_last_reload_timestamp.value());
            oss << render_gauge("zatnett_file_descriptors_used",
                    "Current file descriptor count.", file_descriptors_used.value());
            oss << render_gauge("zatnett_memory_rss_bytes",
                    "Resident set size in bytes.", memory_rss_bytes.value());
            oss << render_gauge("zatnett_buffer_pool_used",
                    "Number of buffers currently allocated from the pool.", buffer_pool_used.value());
            oss << render_gauge("zatnett_buffer_pool_total",
                    "Total buffer pool capacity.", buffer_pool_total.value());

            // ---- §3.8 Admin API Metrics ----
            oss << render_labeled_counter("zatnett_admin_requests_total",
                    "Admin API request count.", admin_requests_total);
            oss << render_labeled_histogram("zatnett_admin_request_latency_seconds",
                    "Admin API request latency.", admin_request_latency_seconds);
            oss << render_counter("zatnett_admin_rate_limited_total",
                    "Admin API rate limit triggers.", admin_rate_limited_total.value());

            return oss.str();
        }

        // ============================================================================
        // PrometheusMetricsServer
        // ============================================================================

        Result<std::unique_ptr<PrometheusMetricsServer>> PrometheusMetricsServer::create(
            const PrometheusConfig& config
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

        PrometheusMetricsServer::PrometheusMetricsServer(const PrometheusConfig& config)
            : config_(config)
            , server_fd_(-1)
        {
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

            if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
                close(fd);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to bind to " + config_.listen_address + ":" + std::to_string(config_.port),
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

            return fd;
        }

        Result<void> PrometheusMetricsServer::start() {
            if (running_.exchange(true, std::memory_order_acq_rel)) {
                return {};
            }

            MetricsRegistry::instance().record_start_time();

            auto socket_result = create_server_socket();
            if (!socket_result.has_value()) {
                running_.store(false, std::memory_order_release);
                return std::unexpected(socket_result.error());
            }
            server_fd_ = *socket_result;

            accept_thread_ = std::thread(&PrometheusMetricsServer::accept_loop, this);

            ZATNETT_INFO("Prometheus metrics server started on {}:{}", config_.listen_address, config_.port);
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
                                       reinterpret_cast<struct sockaddr*>(&client_addr),
                                       &client_len);
                if (client_fd < 0) continue;

                handle_request(client_fd);
                requests_total_.fetch_add(1, std::memory_order_relaxed);
            }
        }

        void PrometheusMetricsServer::handle_request(int client_fd) {
            char buffer[4096];
            ssize_t n = recv(client_fd, buffer, sizeof(buffer) - 1, 0);
            if (n <= 0) {
                close(client_fd);
                return;
            }
            buffer[n] = '\0';

            // Parse request line: "GET /metrics HTTP/1.1\r\n..."
            std::string request(buffer, static_cast<size_t>(n));
            std::string method, path;
            {
                std::istringstream iss(request);
                iss >> method >> path;
            }

            if (method != "GET" || path != config_.metrics_path) {
                send_http_response(client_fd, 404, "Not Found", "text/plain", "Not Found\n");
                close(client_fd);
                return;
            }

            scrape_requests_.fetch_add(1, std::memory_order_relaxed);

            std::string body = MetricsRegistry::instance().generate_exposition();
            send_http_response(client_fd, 200, "OK",
                               "text/plain; version=0.0.4; charset=utf-8", body);
            close(client_fd);
        }

        void PrometheusMetricsServer::send_http_response(
            int fd, int status_code, const std::string& status_text,
            const std::string& content_type, const std::string& body
        ) {
            std::ostringstream oss;
            oss << "HTTP/1.0 " << status_code << " " << status_text << "\r\n";
            oss << "Content-Type: " << content_type << "\r\n";
            oss << "Content-Length: " << body.size() << "\r\n";
            oss << "Connection: close\r\n";
            oss << "\r\n";
            oss << body;

            std::string response = oss.str();
            send(fd, response.c_str(), response.size(), 0);
        }

        PrometheusMetricsServer::Stats PrometheusMetricsServer::get_stats() const {
            return Stats{
                .requests_total = requests_total_.load(std::memory_order_relaxed),
                .scrape_requests = scrape_requests_.load(std::memory_order_relaxed)
            };
        }

        void PrometheusMetricsServer::increment_counter(
            const std::string& /*name*/, const std::string& /*labels*/, double /*value*/
        ) {
            // Deprecated — use MetricsRegistry::instance() directly
        }

        void PrometheusMetricsServer::set_gauge(
            const std::string& /*name*/, const std::string& /*labels*/, double /*value*/
        ) {
            // Deprecated — use MetricsRegistry::instance() directly
        }

    } // namespace monitoring
} // namespace zatnett
