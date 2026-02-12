#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "security_types.hpp"
#include <string>
#include <chrono>
#include <vector>
#include <map>
#include <mutex>
#include <atomic>
#include <functional>

namespace zatnett {
    namespace security {
        /**
 * @brief Abuse Detector for pattern-based threat detection per security-design.md §5.3
 *
 * Detects suspicious patterns that may indicate attacks:
 * - Repeated authentication failures (brute force)
 * - Connection flooding (DoS)
 * - Malformed message patterns (protocol attacks)
 * - Invalid token patterns (credential stuffing)
 *
 * Each pattern has configurable thresholds and time windows. When a pattern
 * is detected, the detector can:
 * - Log the event
 * - Trigger alerts via callback
 * - Automatically flag the IP for blocking
 * - Increase the abuse score
 *
 * Integration points:
 * - TunnelListener: Record connections and malformed messages
 * - TokenValidator: Record auth failures and invalid tokens
 * - SlidingWindowRateLimiter: Coordinate with rate limiting
 *
 * Thread-safe: All operations are thread-safe via mutex.
 */
        class AbuseDetector {
        public:
            using AlertCallback = std::function<void(const AbuseEvent &)>;

            /**
     * @brief Create an abuse detector
     *
     * @param thresholds Thresholds for pattern detection
     * @return std::unique_ptr<AbuseDetector> Created detector
     */
            static std::unique_ptr<AbuseDetector> create(
                const AbuseThresholds &thresholds = {}
            );

            ~AbuseDetector() = default;

            // Non-copyable, non-movable
            AbuseDetector(const AbuseDetector &) = delete;

            AbuseDetector &operator=(const AbuseDetector &) = delete;

            AbuseDetector(AbuseDetector &&) = delete;

            AbuseDetector &operator=(AbuseDetector &&) = delete;

            // ========================================================================
            // Event Recording
            // ========================================================================

            /**
     * @brief Record an authentication failure
     *
     * Call this whenever authentication fails (invalid token, bad cert, etc.)
     *
     * @param source_ip Client source IP
     * @param identity_id Associated identity (if known, empty otherwise)
     * @param reason Failure reason
     */
            void record_auth_failure(
                const std::string &source_ip,
                const std::string &identity_id,
                const std::string &reason
            );

            /**
     * @brief Record a new connection attempt
     *
     * Call this for each new connection to detect flooding.
     *
     * @param source_ip Client source IP
     */
            void record_connection(const std::string &source_ip);

            /**
     * @brief Record a malformed message
     *
     * Call this when protocol parsing fails.
     *
     * @param source_ip Client source IP
     * @param details Details about the malformed message
     */
            void record_malformed_message(
                const std::string &source_ip,
                const std::string &details
            );

            /**
     * @brief Record an invalid token submission
     *
     * Call this when token validation fails.
     *
     * @param source_ip Client source IP
     * @param reason Failure reason
     */
            void record_invalid_token(
                const std::string &source_ip,
                const std::string &reason
            );

            /**
     * @brief Record a rate limit event
     *
     * Call this when a client is rate limited.
     *
     * @param source_ip Client source IP
     */
            void record_rate_limited(const std::string &source_ip);

            /**
     * @brief Record a successful authentication
     *
     * This can help reset abuse scores for legitimate users.
     *
     * @param source_ip Client source IP
     * @param identity_id Authenticated identity
     */
            void record_auth_success(
                const std::string &source_ip,
                const std::string &identity_id
            );

            // ========================================================================
            // Status Query
            // ========================================================================

            /**
     * @brief Set callback for abuse alerts
     *
     * Called when an abuse pattern is detected.
     *
     * @param callback Alert callback function
     */
            void set_alert_callback(AlertCallback callback);

            /**
     * @brief Check if an IP is flagged for abuse
     *
     * @param source_ip IP to check
     * @return true if flagged
     */
            bool is_flagged(const std::string &source_ip) const;

            /**
     * @brief Get abuse score for an IP
     *
     * Higher scores indicate more suspicious activity.
     * Score >= threshold triggers flagging.
     *
     * @param source_ip IP to check
     * @return uint32_t Current abuse score
     */
            uint32_t get_abuse_score(const std::string &source_ip) const;

            /**
     * @brief Get the record for an IP (if any)
     *
     * @param source_ip IP to check
     * @return Optional abuse score and flag status
     */
            std::optional<std::pair<uint32_t, bool> > get_ip_status(const std::string &source_ip) const;

            /**
     * @brief Clear abuse record for an IP
     *
     * Used when an IP is unblocked or after successful authentication.
     *
     * @param source_ip IP to clear
     */
            void clear(const std::string &source_ip);

            /**
     * @brief Manually flag an IP for abuse
     *
     * @param source_ip IP to flag
     * @param reason Reason for flagging
     */
            void flag(const std::string &source_ip, const std::string &reason);

            // ========================================================================
            // Cleanup and Maintenance
            // ========================================================================

            /**
     * @brief Cleanup old entries
     *
     * Removes records that haven't been updated recently.
     * Should be called periodically (e.g., every 5 minutes).
     *
     * @return size_t Number of entries removed
     */
            size_t cleanup();

            /**
     * @brief Get recent abuse events
     *
     * Returns events from the specified time window.
     *
     * @param window Time window to search
     * @return std::vector<AbuseEvent> Recent events
     */
            std::vector<AbuseEvent> get_recent_events(
                std::chrono::seconds window = std::chrono::seconds(3600)
            ) const;

            // ========================================================================
            // Statistics
            // ========================================================================

            /**
     * @brief Get statistics
     */
            struct Stats {
                uint64_t total_auth_failures; ///< Total auth failures recorded
                uint64_t total_connections; ///< Total connections recorded
                uint64_t total_malformed; ///< Total malformed messages
                uint64_t total_invalid_tokens; ///< Total invalid tokens
                uint64_t total_abuse_detected; ///< Total abuse patterns detected
                uint64_t total_auto_blocked; ///< Total auto-blocked IPs
                uint64_t active_ips; ///< Currently tracked IPs
                uint64_t flagged_ips; ///< Currently flagged IPs
            };

            Stats get_stats() const;

            /**
     * @brief Get current thresholds
     */
            const AbuseThresholds &thresholds() const { return thresholds_; }

        private:
            explicit AbuseDetector(const AbuseThresholds &thresholds);

            /**
     * @brief Check if a pattern threshold is exceeded and alert if so
     */
            void check_and_alert(
                AbusePattern pattern,
                const std::string &source_ip,
                const std::string &identity_id,
                const std::string &details
            );

            /**
     * @brief Count events within a time window
     */
            size_t count_recent(
                const std::vector<std::chrono::steady_clock::time_point> &events,
                std::chrono::seconds window
            ) const;

            /**
     * @brief Remove old events from a vector
     */
            void prune_old_events(
                std::vector<std::chrono::steady_clock::time_point> &events,
                std::chrono::seconds window
            );

            /**
     * @brief Internal record structure per IP
     */
            struct IPRecord {
                std::vector<std::chrono::steady_clock::time_point> auth_failures;
                std::vector<std::chrono::steady_clock::time_point> connections;
                std::vector<std::chrono::steady_clock::time_point> malformed;
                std::vector<std::chrono::steady_clock::time_point> invalid_tokens;
                std::vector<std::chrono::steady_clock::time_point> rate_limits;

                uint32_t abuse_score{0};
                bool flagged{false};
                std::chrono::steady_clock::time_point last_activity;
                std::string last_identity;
            };

            AbuseThresholds thresholds_;
            mutable std::mutex mutex_;
            std::map<std::string, IPRecord> records_;
            std::vector<AbuseEvent> recent_events_;

            AlertCallback alert_callback_;

            // Statistics
            std::atomic<uint64_t> total_auth_failures_{0};
            std::atomic<uint64_t> total_connections_{0};
            std::atomic<uint64_t> total_malformed_{0};
            std::atomic<uint64_t> total_invalid_tokens_{0};
            std::atomic<uint64_t> total_abuse_detected_{0};
            std::atomic<uint64_t> total_auto_blocked_{0};
        };
    } // namespace security
} // namespace zatnett