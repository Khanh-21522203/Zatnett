#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/logging.hpp"
#include <string>
#include <memory>
#include <atomic>
#include <map>
#include <sstream>

namespace zatnett {
    namespace monitoring {
        /**
 * @brief Metrics server configuration
 */
        struct MetricsConfig {
            std::string listen_address = "127.0.0.1";
            uint16_t port = 9090;
            std::string metrics_path = "/metrics";
        };

        /**
 * @brief Metrics server
 *
 * Serves Prometheus exposition format on port 9090.
 * No authentication required (localhost only).
 *
 * Responsibilities:
 * - GET /metrics - Prometheus metrics in exposition format
 *
 * Per security-design.md, no authentication required for metrics.
 * This is for monitoring/observability, not security.
 */
        class MetricsServer {
        public:
            /**
     * @brief Create metrics server
     */
            static Result<std::unique_ptr<MetricsServer> > create(
                const MetricsConfig &config
            );

            ~MetricsServer();

            // Non-copyable, non-movable
            MetricsServer(const MetricsServer &) = delete;

            MetricsServer &operator=(const MetricsServer &) = delete;

            /**
     * @brief Start metrics server
     */
            Result<void> start();

            /**
     * @brief Stop metrics server
     */
            void stop();

            /**
     * @brief Check if server is running
     */
            bool is_running() const;

            /**
     * @brief Get server statistics
     */
            struct Stats {
                uint64_t scrape_requests;
                uint64_t errors;
            };

            Stats get_stats() const;

        private:
            explicit MetricsServer(const MetricsConfig &config);

            /**
     * @brief Create server socket
     */
            Result<int> create_server_socket();

            /**
     * @brief Accept loop thread
     */
            void accept_loop();

            /**
     * @brief Handle a single metrics request
     */
            void handle_request(int client_fd);

            /**
     * @brief Send HTTP response
     */
            void send_http_response(int fd, int status_code,
                                    const std::string &status_text,
                                    const std::string &content_type,
                                    const std::string &body);

            // Configuration
            MetricsConfig config_;

            // Server socket
            int server_fd_ = -1;

            std::atomic<bool> running_{false};

            // Thread
            std::thread accept_thread_;

            // Statistics
            std::atomic<uint64_t> scrape_requests_{0};
            std::atomic<uint64_t> errors_{0};
        };

        /**
     * @brief Prometheus metrics exposition format
     *
     * Implements standard Prometheus text format:
     * METRIC[lines...
     */
        std::string generate_prometheus_metrics();
    };
} // namespace monitoring
} // namespace zatnett