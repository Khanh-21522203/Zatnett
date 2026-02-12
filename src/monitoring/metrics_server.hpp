#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/logging.hpp"
#include <string>
#include <memory>
#include <atomic>
#include <thread>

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
         * Delegates to MetricsRegistry for actual metric data.
         */
        class MetricsServer {
        public:
            static Result<std::unique_ptr<MetricsServer>> create(const MetricsConfig& config);

            ~MetricsServer();

            MetricsServer(const MetricsServer&) = delete;
            MetricsServer& operator=(const MetricsServer&) = delete;

            Result<void> start();
            void stop();
            bool is_running() const;

            struct Stats {
                uint64_t scrape_requests;
                uint64_t errors;
            };
            Stats get_stats() const;

        private:
            explicit MetricsServer(const MetricsConfig& config);

            Result<int> create_server_socket();
            void accept_loop();
            void handle_request(int client_fd);
            void send_http_response(int fd, int status_code, const std::string& status_text,
                                    const std::string& content_type, const std::string& body);

            MetricsConfig config_;
            int server_fd_ = -1;
            std::atomic<bool> running_{false};
            std::thread accept_thread_;
            std::atomic<uint64_t> scrape_requests_{0};
            std::atomic<uint64_t> errors_{0};
        };

    } // namespace monitoring
} // namespace zatnett