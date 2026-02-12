#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include <string>
#include <memory>
#include <atomic>
#include <thread>
#include <fstream>
#include <map>

namespace zatnett {
    namespace monitoring {
        /**
 * @brief Prometheus metrics server configuration
 *
 * Provides Prometheus-compatible metrics exposition on port 9090.
 * Per api-spec.md §4.2.
 */
        struct PrometheusConfig {
            std::string listen_address = "127.0.0.1";
            uint16_t port = 9090;
            std::string metrics_path = "/metrics";
        };

        /**
 * @brief Prometheus metrics server
 *
 * Implements Prometheus text format metrics exposition per:
 * https://prometheus.io/docs/instrumenting/format/
 */
        class PrometheusMetricsServer {
        public:
            /**
     * @brief Create prometheus metrics server
     */
            static Result<std::unique_ptr<PrometheusMetricsServer> > create(
                const PrometheusConfig &config
            );

            ~PrometheusMetricsServer();

            // Non-copyable, non-movable
            PrometheusMetricsServer(const PrometheusMetricsServer &) = delete;

            PrometheusMetricsServer &operator=(const PrometheusMetricsServer &) = delete;

            /**
     * @brief Start the metrics server
     */
            Result<void> start();

            /**
     * @brief Stop the metrics server
     */
            void stop();

            /**
     * @brief Check if server is running
     */
            bool is_running() const { return running_.load(std::memory_order_acquire); }

            /**
     * @brief Increment a counter metric
     */
            void increment_counter(
                const std::string &name,
                const std::string &labels,
                double value = 1.0
            );

            /**
     * @brief Set a gauge metric
     */
            void set_gauge(
                const std::string &name,
                const std::string &labels,
                double value
            );

            /**
     * @brief Get server statistics
     */
            struct Stats {
                uint64_t requests_total;
                uint64_t scrape_requests;
            };

            Stats get_stats() const;

        private:
            explicit PrometheusMetricsServer(const PrometheusConfig &config);

            /**
     * @brief Create server socket
     */
            Result<int> create_server_socket();

            /**
     * @brief Accept loop thread
     */
            void accept_loop();

            /**
     * @brief Handle a metrics request
     */
            void handle_request(int client_fd);

            /**
     * @brief Write metrics in Prometheus format
     */
            std::string generate_metrics() const;

            /**
     * @brief Send HTTP response
     */
            void send_http_response(
                int fd,
                int status_code,
                const std::string &status_text,
                const std::string &content_type,
                const std::string &body = ""
            );

            /**
     * @brief Get uptime in seconds
     */
            uint64_t get_uptime_seconds() const;

            /**
     * @brief Escape label value for Prometheus format
     */
            std::string escape_label_value(const std::string &value) const;

            /**
     * @brief Sanitize metric name for Prometheus format
     */
            std::string sanitize_metric_name(const std::string &name) const;

            /**
     * @brief Format metric with labels for Prometheus
     */
            std::string format_prometheus_label(
                const std::string &name,
                const std::map<std::string, std::string> &labels
            ) const;

            // Configuration
            PrometheusConfig config_;

            // Server socket
            int server_fd_;
            std::atomic<bool> running_{false};

            // Thread
            std::thread accept_thread_;

            // Metrics
            std::atomic<uint64_t> requests_total_{0};
            std::atomic<uint64_t> scrape_requests_{0};

            // Helpers
            std::string escape_label_value(const std::string &value);

            std::string sanitize_metric_name(const std::string &name);

            std::string format_prometheus_label(const std::string &name, const std::string &labels);
        };
    } // namespace monitoring
} // namespace zatnett