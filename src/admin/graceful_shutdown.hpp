#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "session/types.hpp"
#include "session/session_store.hpp"
#include "gateway/tunnel_listener.hpp"
#include "gateway/session_enforcer.hpp"
#include <memory>
#include <functional>
#include <atomic>
#include <vector>
#include <chrono>

namespace zatnett {
    namespace admin {
        /**
 * @brief Graceful shutdown handler per access-flow.md Step 8
 *
 * Responsibilities:
 * - Handle SIGTERM/SIGINT signals
 * - Coordinate graceful shutdown of all components
 * - Drain active sessions within timeout
 * - Force close remaining sessions if timeout exceeded
 * - Flush metrics and logs before exit
 */
        class GracefulShutdown {
        public:
            /**
     * @brief Shutdown configuration
     */
            struct Config {
                int drain_timeout_seconds = 30; // Max time for graceful drain
                int session_flush_timeout_ms = 5000; // Per-session flush timeout
            };

            /**
     * @brief Component to shutdown
     */
            struct Component {
                std::string name;
                std::function<void()> stop_func;
            };

            /**
     * @brief Create shutdown handler with default config
     */
            static Result<std::unique_ptr<GracefulShutdown> > create() {
                return create(Config{});
            }

            /**
     * @brief Create shutdown handler with custom config
     */
            static Result<std::unique_ptr<GracefulShutdown> > create(const Config &config);

            ~GracefulShutdown();

            // Non-copyable, non-movable
            GracefulShutdown(const GracefulShutdown &) = delete;

            GracefulShutdown &operator=(const GracefulShutdown &) = delete;

            /**
     * @brief Register a session store for draining
     */
            void register_session_store(std::shared_ptr<session::SessionStore> store);

            /**
     * @brief Register a component to stop during shutdown
     */
            void register_component(const std::string &name, std::function<void()> stop_func);

            /**
     * @brief Install signal handlers
     *
     * Installs handlers for SIGTERM and SIGINT.
     * Must be called before starting any components.
     */
            Result<void> install_signal_handlers();

            /**
     * @brief Check if shutdown has been requested
     */
            bool shutdown_requested() const {
                return shutdown_requested_.load(std::memory_order_acquire);
            }

            /**
     * @brief Wait for shutdown signal
     *
     * Blocks until shutdown is requested via signal.
     */
            void wait_for_shutdown();

            /**
     * @brief Initiate graceful shutdown
     *
     * Called automatically by signal handler, or can be called manually.
     */
            void initiate_shutdown();

            /**
     * @brief Execute shutdown procedure
     *
     * Performs the actual shutdown sequence:
     * 1. Stop accepting new connections
     * 2. Set state to DRAINING
     * 3. Drain active sessions
     * 4. Force close remaining sessions
     * 5. Stop all components
     * 6. Flush logs and metrics
     */
            void execute_shutdown();

            /**
     * @brief Set callback to be called during shutdown
     */
            void set_shutdown_callback(std::function<void()> callback);

            /**
     * @brief Get shutdown statistics
     */
            struct Stats {
                bool shutdown_requested;
                bool shutdown_complete;
                size_t sessions_drained;
                size_t sessions_force_closed;
                std::chrono::milliseconds drain_duration;
            };

            Stats get_stats() const;

        private:
            explicit GracefulShutdown(const Config &config);

            /**
     * @brief Signal handler function
     */
            static void signal_handler(int signal);

            /**
     * @brief Drain active sessions
     */
            std::pair<size_t, size_t> drain_sessions();

            /**
     * @brief Terminate a session gracefully
     */
            bool terminate_session_gracefully(session::Session *session);

            // Configuration
            Config config_;

            // Registered components
            std::vector<Component> components_;
            std::vector<std::shared_ptr<session::SessionStore> > session_stores_;

            // Shutdown state
            std::atomic<bool> shutdown_requested_{false};
            std::atomic<bool> shutdown_complete_{false};

            // Callback
            std::function<void()> shutdown_callback_;

            // Statistics
            std::atomic<size_t> sessions_drained_{0};
            std::atomic<size_t> sessions_force_closed_{0};
            std::chrono::steady_clock::time_point shutdown_start_time_;

            // Singleton instance for signal handler
            static GracefulShutdown *instance_;
        };
    } // namespace admin
} // namespace zatnett