#include "abuse_detector.hpp"
#include "common/logging.hpp"

namespace zatnett {
    namespace security {
        std::unique_ptr<AbuseDetector> AbuseDetector::create(
            const AbuseThresholds &thresholds
        ) {
            return std::unique_ptr<AbuseDetector>(new AbuseDetector(thresholds));
        }

        AbuseDetector::AbuseDetector(const AbuseThresholds &thresholds)
            : thresholds_(thresholds) {
            ZATNETT_DEBUG("AbuseDetector created: auth_failures={}, connections={}, malformed={}, invalid_tokens={}",
                          thresholds_.auth_failure_threshold, thresholds_.connection_flood_threshold,
                          thresholds_.malformed_message_threshold, thresholds_.invalid_token_threshold);
        }

        void AbuseDetector::record_auth_failure(
            const std::string &source_ip,
            const std::string &identity_id,
            const std::string &reason
        ) {
            if (source_ip.empty()) {
                return;
            }

            total_auth_failures_++;
            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto &record = records_[source_ip];
            record.auth_failures.push_back(now);
            record.last_activity = now;
            if (!identity_id.empty()) {
                record.last_identity = identity_id;
            }

            // Prune old events
            prune_old_events(record.auth_failures, thresholds_.auth_failure_window);

            // Check threshold
            check_and_alert(
                AbusePattern::RepeatedAuthFailures,
                source_ip,
                identity_id,
                "Auth failure: " + reason
            );

            ZATNETT_DEBUG("Auth failure recorded: ip={}, reason={}, recent_count={}",
                          source_ip, reason, record.auth_failures.size());
        }

        void AbuseDetector::record_connection(const std::string &source_ip) {
            if (source_ip.empty()) {
                return;
            }

            total_connections_++;
            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto &record = records_[source_ip];
            record.connections.push_back(now);
            record.last_activity = now;

            // Prune old events
            prune_old_events(record.connections, thresholds_.connection_flood_window);

            // Check threshold
            check_and_alert(
                AbusePattern::ConnectionFlood,
                source_ip,
                "",
                "Connection flood detected"
            );
        }

        void AbuseDetector::record_malformed_message(
            const std::string &source_ip,
            const std::string &details
        ) {
            if (source_ip.empty()) {
                return;
            }

            total_malformed_++;
            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto &record = records_[source_ip];
            record.malformed.push_back(now);
            record.last_activity = now;

            // Prune old events
            prune_old_events(record.malformed, thresholds_.malformed_window);

            // Check threshold
            check_and_alert(
                AbusePattern::MalformedMessages,
                source_ip,
                "",
                "Malformed message: " + details
            );

            ZATNETT_DEBUG("Malformed message recorded: ip={}, details={}", source_ip, details);
        }

        void AbuseDetector::record_invalid_token(
            const std::string &source_ip,
            const std::string &reason
        ) {
            if (source_ip.empty()) {
                return;
            }

            total_invalid_tokens_++;
            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto &record = records_[source_ip];
            record.invalid_tokens.push_back(now);
            record.last_activity = now;

            // Prune old events
            prune_old_events(record.invalid_tokens, thresholds_.invalid_token_window);

            // Check threshold
            check_and_alert(
                AbusePattern::InvalidTokenPattern,
                source_ip,
                "",
                "Invalid token: " + reason
            );

            ZATNETT_DEBUG("Invalid token recorded: ip={}, reason={}", source_ip, reason);
        }

        void AbuseDetector::record_rate_limited(const std::string &source_ip) {
            if (source_ip.empty()) {
                return;
            }

            auto now = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(mutex_);

            auto &record = records_[source_ip];
            record.rate_limits.push_back(now);
            record.last_activity = now;

            // Increase abuse score for rate limit violations
            record.abuse_score += 10;

            ZATNETT_DEBUG("Rate limited recorded: ip={}, abuse_score={}",
                          source_ip, record.abuse_score);
        }

        void AbuseDetector::record_auth_success(
            const std::string &source_ip,
            const std::string &identity_id
        ) {
            if (source_ip.empty()) {
                return;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = records_.find(source_ip);
            if (it == records_.end()) {
                return;
            }

            // Reduce abuse score for successful auth (but don't go negative)
            if (it->second.abuse_score > 20) {
                it->second.abuse_score -= 20;
            } else {
                it->second.abuse_score = 0;
            }

            // If score is now low enough, unflag
            if (it->second.flagged && it->second.abuse_score < thresholds_.auto_block_score / 2) {
                it->second.flagged = false;
                ZATNETT_INFO("Abuse flag cleared for IP {} after successful auth", source_ip);
            }

            it->second.last_identity = identity_id;
            ZATNETT_DEBUG("Auth success recorded: ip={}, abuse_score={}",
                          source_ip, it->second.abuse_score);
        }

        void AbuseDetector::set_alert_callback(AlertCallback callback) {
            std::lock_guard<std::mutex> lock(mutex_);
            alert_callback_ = std::move(callback);
        }

        bool AbuseDetector::is_flagged(const std::string &source_ip) const {
            if (source_ip.empty()) {
                return false;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = records_.find(source_ip);
            if (it == records_.end()) {
                return false;
            }

            return it->second.flagged;
        }

        uint32_t AbuseDetector::get_abuse_score(const std::string &source_ip) const {
            if (source_ip.empty()) {
                return 0;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = records_.find(source_ip);
            if (it == records_.end()) {
                return 0;
            }

            return it->second.abuse_score;
        }

        std::optional<std::pair<uint32_t, bool> > AbuseDetector::get_ip_status(
            const std::string &source_ip
        ) const {
            if (source_ip.empty()) {
                return std::nullopt;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = records_.find(source_ip);
            if (it == records_.end()) {
                return std::nullopt;
            }

            return std::make_pair(it->second.abuse_score, it->second.flagged);
        }

        void AbuseDetector::clear(const std::string &source_ip) {
            if (source_ip.empty()) {
                return;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = records_.find(source_ip);
            if (it != records_.end()) {
                it->second.abuse_score = 0;
                it->second.flagged = false;
                it->second.auth_failures.clear();
                it->second.connections.clear();
                it->second.malformed.clear();
                it->second.invalid_tokens.clear();
                it->second.rate_limits.clear();

                ZATNETT_INFO("Abuse record cleared for IP {}", source_ip);
            }
        }

        void AbuseDetector::flag(const std::string &source_ip, const std::string &reason) {
            if (source_ip.empty()) {
                return;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto &record = records_[source_ip];
            record.flagged = true;
            record.abuse_score = thresholds_.auto_block_score;

            ZATNETT_WARN("IP {} flagged for abuse: {}", source_ip, reason);

            // Create event
            AbuseEvent event;
            event.pattern = AbusePattern::SuspiciousTiming;
            event.source_ip = source_ip;
            event.details = reason;
            event.severity = Severity::Critical;
            event.timestamp = std::chrono::steady_clock::now();
            event.abuse_score = record.abuse_score;

            recent_events_.push_back(event);

            if (alert_callback_) {
                alert_callback_(event);
            }
        }

        size_t AbuseDetector::cleanup() {
            auto now = std::chrono::steady_clock::now();
            // Consider records expired if not updated for 1 hour
            auto expiry_time = now - std::chrono::hours(1);

            std::lock_guard<std::mutex> lock(mutex_);

            size_t removed = 0;
            auto it = records_.begin();
            while (it != records_.end()) {
                if (it->second.last_activity < expiry_time && !it->second.flagged) {
                    it = records_.erase(it);
                    removed++;
                } else {
                    ++it;
                }
            }

            // Also cleanup old events from the recent events list
            auto event_it = std::remove_if(recent_events_.begin(), recent_events_.end(),
                                           [now](const AbuseEvent &e) {
                                               return now - e.timestamp > std::chrono::hours(24);
                                           });
            recent_events_.erase(event_it, recent_events_.end());

            if (removed > 0) {
                ZATNETT_DEBUG("AbuseDetector cleanup removed {} entries, {} remaining",
                              removed, records_.size());
            }

            return removed;
        }

        std::vector<AbuseEvent> AbuseDetector::get_recent_events(
            std::chrono::seconds window
        ) const {
            auto cutoff = std::chrono::steady_clock::now() - window;

            std::lock_guard<std::mutex> lock(mutex_);

            std::vector<AbuseEvent> result;
            for (const auto &event: recent_events_) {
                if (event.timestamp >= cutoff) {
                    result.push_back(event);
                }
            }

            return result;
        }

        AbuseDetector::Stats AbuseDetector::get_stats() const {
            std::lock_guard<std::mutex> lock(mutex_);

            uint64_t flagged = 0;
            for (const auto &[ip, record]: records_) {
                if (record.flagged) {
                    flagged++;
                }
            }

            return Stats{
                total_auth_failures_.load(),
                total_connections_.load(),
                total_malformed_.load(),
                total_invalid_tokens_.load(),
                total_abuse_detected_.load(),
                total_auto_blocked_.load(),
                records_.size(),
                flagged
            };
        }

        void AbuseDetector::check_and_alert(
            AbusePattern pattern,
            const std::string &source_ip,
            const std::string &identity_id,
            const std::string &details
        ) {
            // NOTE: This is called with mutex already held
            auto &record = records_[source_ip];

            bool threshold_exceeded = false;
            size_t count = 0;

            switch (pattern) {
                case AbusePattern::RepeatedAuthFailures:
                    count = record.auth_failures.size();
                    threshold_exceeded = count >= thresholds_.auth_failure_threshold;
                    break;

                case AbusePattern::ConnectionFlood:
                    count = record.connections.size();
                    threshold_exceeded = count >= thresholds_.connection_flood_threshold;
                    break;

                case AbusePattern::MalformedMessages:
                    count = record.malformed.size();
                    threshold_exceeded = count >= thresholds_.malformed_message_threshold;
                    break;

                case AbusePattern::InvalidTokenPattern:
                    count = record.invalid_tokens.size();
                    threshold_exceeded = count >= thresholds_.invalid_token_threshold;
                    break;

                default:
                    break;
            }

            if (threshold_exceeded) {
                total_abuse_detected_++;

                // Increase abuse score based on pattern severity
                uint32_t score_increment = 0;
                switch (pattern) {
                    case AbusePattern::RepeatedAuthFailures:
                        score_increment = 20;
                        break;
                    case AbusePattern::ConnectionFlood:
                        score_increment = 30;
                        break;
                    case AbusePattern::MalformedMessages:
                        score_increment = 40;
                        break;
                    case AbusePattern::InvalidTokenPattern:
                        score_increment = 25;
                        break;
                    default:
                        score_increment = 10;
                        break;
                }

                record.abuse_score += score_increment;

                // Create event
                AbuseEvent event;
                event.pattern = pattern;
                event.source_ip = source_ip;
                event.identity_id = identity_id;
                event.details = details + " (count=" + std::to_string(count) + ")";
                event.severity = Severity::Warning;
                event.timestamp = std::chrono::steady_clock::now();
                event.abuse_score = record.abuse_score;

                recent_events_.push_back(event);

                // Log the detection
                ZATNETT_WARN("Abuse pattern detected: pattern={}, ip={}, count={}, score={}",
                             abuse_pattern_name(pattern), source_ip, count, record.abuse_score);

                // Check if should auto-block
                if (record.abuse_score >= thresholds_.auto_block_score && !record.flagged) {
                    record.flagged = true;
                    total_auto_blocked_++;

                    event.severity = Severity::Critical;
                    event.details = "Auto-blocked: " + details;

                    ZATNETT_LOG_ERROR("IP auto-blocked: ip={}, pattern={}, score={}",
                                      source_ip, abuse_pattern_name(pattern), record.abuse_score);
                }

                // Call alert callback
                if (alert_callback_) {
                    alert_callback_(event);
                }
            }
        }

        size_t AbuseDetector::count_recent(
            const std::vector<std::chrono::steady_clock::time_point> &events,
            std::chrono::seconds window
        ) const {
            auto cutoff = std::chrono::steady_clock::now() - window;

            size_t count = 0;
            for (const auto &tp: events) {
                if (tp >= cutoff) {
                    count++;
                }
            }

            return count;
        }

        void AbuseDetector::prune_old_events(
            std::vector<std::chrono::steady_clock::time_point> &events,
            std::chrono::seconds window
        ) {
            auto cutoff = std::chrono::steady_clock::now() - window;

            auto it = std::remove_if(events.begin(), events.end(),
                                     [cutoff](const std::chrono::steady_clock::time_point &tp) {
                                         return tp < cutoff;
                                     });
            events.erase(it, events.end());
        }
    } // namespace security
} // namespace zatnett