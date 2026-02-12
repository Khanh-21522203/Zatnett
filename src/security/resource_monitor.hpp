#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "security_types.hpp"
#include <string>
#include <chrono>
#include <functional>
#include <atomic>
#include <thread>
#include <mutex>

namespace zatnett {
    namespace security {
        /**
 * @brief Resource Monitor for DoS protection per security-design.md §6
 *
 * Monitors system resources to detect and prevent resource exhaustion attacks:
 * - File descriptor usage (via /proc filesystem)
 * - Memory usage (via /proc/self/status)
 * - CPU usage (via /proc/stat or getrusage)
 * - Session count (via callback)
 *
 * Thresholds:
 * - Warning level: Log warnings, prepare for action
 * - Critical level: Stop accepting new connections
 *
 * Integration points:
 * - HealthCheckServer: Report readiness based on resource status
 * - TunnelListener: Reject connections when resources critical
 *
 * Thread-safe: Monitoring runs in a background thread.
 */
        class ResourceMonitor {
        public:
            using SessionCountCallback = std::function<uint64_t()>;
            using AlertCallback = std::function<void(const std::string & resource, double usage, bool critical)>;

            /**
     * @brief Create a resource monitor
     *
     * @param thresholds Thresholds for warning and critical levels
     * @return Result<std::unique_ptr<ResourceMonitor>> Created monitor or error
     */
            static Result<std::unique_ptr<ResourceMonitor> > create(
                const ResourceThresholds &thresholds = {}
            );

            ~ResourceMonitor();

            // Non-copyable, non-movable
            ResourceMonitor(const ResourceMonitor &) = delete;

            ResourceMonitor &operator=(const ResourceMonitor &) = delete;

            ResourceMonitor(ResourceMonitor &&) = delete;

            ResourceMonitor &operator=(ResourceMonitor &&) = delete;

            /**
     * @brief Set callback for session count
     *
     * @param callback Function that returns current session count
     */
            void set_session_count_callback(SessionCountCallback callback);

            /**
     * @brief Set callback for resource alerts
     *
     * Called when a resource crosses a threshold.
     *
     * @param callback Alert callback function
     */
            void set_alert_callback(AlertCallback callback);

            /**
     * @brief Set session limit
     *
     * @param limit Maximum number of sessions
     */
            void set_session_limit(uint64_t limit);

            /**
     * @brief Start monitoring thread
     *
     * Spawns a background thread that periodically collects resource stats.
     *
     * @param interval How often to collect stats (default: 10 seconds)
     * @return Result<void> Success or error
     */
            Result<void> start(std::chrono::seconds interval = std::chrono::seconds(10));

            /**
     * @brief Stop monitoring thread
     *
     * Blocks until the monitoring thread exits.
     */
            void stop();

            /**
     * @brief Get current resource status (thread-safe)
     *
     * Returns the most recently collected resource status.
     *
     * @return ResourceStatus Current status
     */
            ResourceStatus get_status() const;

            /**
     * @brief Check if system is healthy (no warnings or criticals)
     */
            bool is_healthy() const;

            /**
     * @brief Check if new connections should be accepted
     *
     * Returns false if any resource is at critical level.
     */
            bool should_accept_connections() const;

            /**
     * @brief Force an immediate status update
     *
     * Collects current resource stats and updates the cached status.
     *
     * @return ResourceStatus Updated status
     */
            ResourceStatus update_now();

            /**
     * @brief Get current thresholds
     */
            const ResourceThresholds &thresholds() const { return thresholds_; }

            /**
     * @brief Get statistics
     */
            struct Stats {
                uint64_t updates_count; ///< Total status updates
                uint64_t warning_events; ///< Warning threshold crossed events
                uint64_t critical_events; ///< Critical threshold crossed events
                uint64_t recovery_events; ///< Recovery from critical/warning
            };

            Stats get_stats() const;

        private:
            explicit ResourceMonitor(const ResourceThresholds &thresholds);

            /**
     * @brief Background monitoring loop
     */
            void monitor_loop();

            /**
     * @brief Collect current resource status
     */
            ResourceStatus collect_status() const;

            /**
     * @brief Platform-specific resource collection
     */
            double get_fd_usage(uint64_t &count, uint64_t &limit) const;

            double get_memory_usage(uint64_t &bytes, uint64_t &limit) const;

            double get_cpu_usage() const;

            double get_session_usage(uint64_t &count, uint64_t &limit) const;

            /**
     * @brief Check thresholds and emit alerts
     */
            void check_thresholds(const ResourceStatus &status);

            ResourceThresholds thresholds_;
            mutable std::mutex mutex_;
            ResourceStatus current_status_;

            SessionCountCallback session_count_callback_;
            AlertCallback alert_callback_;
            uint64_t session_limit_{10000};

            std::atomic<bool> running_{false};
            std::thread monitor_thread_;
            std::chrono::seconds interval_{10};

            // CPU calculation state
            mutable uint64_t last_cpu_time_ns_{0};
            mutable uint64_t last_wall_time_ns_{0};
            mutable std::chrono::steady_clock::time_point last_cpu_check_;

            // Memory limit
            uint64_t memory_limit_{2147483648}; // 2GB default

            // Statistics
            std::atomic<uint64_t> updates_count_{0};
            std::atomic<uint64_t> warning_events_{0};
            std::atomic<uint64_t> critical_events_{0};
            std::atomic<uint64_t> recovery_events_{0};

            // Track previous state for recovery detection
            bool was_warning_{false};
            bool was_critical_{false};
        };
    } // namespace security
} // namespace zatnett