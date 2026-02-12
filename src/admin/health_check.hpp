#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include <string>
#include <memory>
#include <atomic>
#include <thread>
#include <functional>

namespace zatnett {
    namespace admin {
        /**
 * @brief Health check configuration
 */
        struct HealthCheckConfig {
            std::string listen_address = "0.0.0.0";
            uint16_t port = 8080;

            std::string liveness_path = "/healthz";
            std::string readiness_path = "/readyz";
        };

        /**
 * @brief Health check endpoint provider per architecture spec
 *
 * Provides two endpoints:
 * - /healthz (liveness): HTTP 200 if process is alive
 * - /readyz (readiness): HTTP 200 if gateway can accept connections
 *
 * No authentication required - designed for load balancers and orchestrators.
 */
        class HealthCheckServer {
        public:
            /**
     * @brief Readiness callback type
     *
     * Returns true if the gateway is ready to accept connections
     */
            using ReadinessCallback = std::function<bool()>;

            /**
     * @brief Create health check server
     */
            static Result<std::unique_ptr<HealthCheckServer> > create(
                const HealthCheckConfig &config
            );

            ~HealthCheckServer();

            // Non-copyable, non-movable
            HealthCheckServer(const HealthCheckServer &) = delete;

            HealthCheckServer &operator=(const HealthCheckServer &) = delete;

            /**
     * @brief Set readiness callback
     *
     * The callback is invoked for each /readyz request to determine
     * if the gateway is ready to accept connections.
     */
            void set_readiness_callback(ReadinessCallback callback);

            /**
     * @brief Set ready state directly
     */
            void set_ready(bool ready);

            /**
     * @brief Start the health check server
     */
            Result<void> start();

            /**
     * @brief Stop the health check server
     */
            void stop();

            /**
     * @brief Check if server is running
     */
            bool is_running() const { return running_.load(std::memory_order_acquire); }

            /**
     * @brief Get server statistics
     */
            struct Stats {
                uint64_t liveness_checks;
                uint64_t readiness_checks;
                uint64_t readiness_failures;
            };

            Stats get_stats() const;

        private:
            explicit HealthCheckServer(const HealthCheckConfig &config);

            /**
     * @brief Create server socket
     */
            Result<int> create_server_socket();

            /**
     * @brief Accept loop thread
     */
            void accept_loop();

            /**
     * @brief Handle a single request
     */
            void handle_request(int client_fd);

            /**
     * @brief Send HTTP response
     */
            void send_http_response(int fd, int status_code,
                                    const std::string &status_text,
                                    const std::string &content_type,
                                    const std::string &body);

            /**
     * @brief Parse HTTP request line
     */
            bool parse_request_line(int fd, std::string &method, std::string &path);

            // Configuration
            HealthCheckConfig config_;

            // Server socket
            int server_fd_;
            std::atomic<bool> running_{false};
            std::atomic<bool> ready_{false};

            // Thread
            std::thread accept_thread_;

            // Callback
            ReadinessCallback on_readiness_;

            // Statistics
            std::atomic<uint64_t> liveness_checks_{0};
            std::atomic<uint64_t> readiness_checks_{0};
            std::atomic<uint64_t> readiness_failures_{0};
        };
    } // namespace admin
} // namespace zatnett