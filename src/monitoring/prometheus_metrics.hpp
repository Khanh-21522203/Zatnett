#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include <string>
#include <memory>
#include <atomic>
#include <thread>
#include <mutex>
#include <map>
#include <vector>
#include <chrono>
#include <sstream>
#include <cstring>
#include <cmath>

namespace zatnett {
    namespace monitoring {

        // ============================================================================
        // Metric primitives
        // ============================================================================

        /**
         * @brief Thread-safe counter (monotonically increasing)
         */
        class Counter {
        public:
            void increment(double v = 1.0) {
                uint64_t old_bits = value_.load(std::memory_order_relaxed);
                double old_val = from_bits(old_bits);
                while (!value_.compare_exchange_weak(old_bits, to_bits(old_val + v),
                       std::memory_order_relaxed)) {
                    old_val = from_bits(old_bits);
                }
            }
            double value() const { return from_bits(value_.load(std::memory_order_relaxed)); }
        private:
            static uint64_t to_bits(double v) { uint64_t b; std::memcpy(&b, &v, sizeof(b)); return b; }
            static double from_bits(uint64_t b) { double v; std::memcpy(&v, &b, sizeof(v)); return v; }
            std::atomic<uint64_t> value_{0};
        };

        /**
         * @brief Thread-safe gauge (can go up and down)
         */
        class Gauge {
        public:
            void set(double v) { value_.store(to_bits(v), std::memory_order_relaxed); }
            void increment(double v = 1.0) {
                uint64_t old_bits = value_.load(std::memory_order_relaxed);
                double old_val = from_bits(old_bits);
                while (!value_.compare_exchange_weak(old_bits, to_bits(old_val + v),
                       std::memory_order_relaxed)) {
                    old_val = from_bits(old_bits);
                }
            }
            void decrement(double v = 1.0) { increment(-v); }
            double value() const { return from_bits(value_.load(std::memory_order_relaxed)); }
        private:
            static uint64_t to_bits(double v) { uint64_t b; std::memcpy(&b, &v, sizeof(b)); return b; }
            static double from_bits(uint64_t b) { double v; std::memcpy(&v, &b, sizeof(v)); return v; }
            std::atomic<uint64_t> value_{0};
        };

        /**
         * @brief Thread-safe histogram with configurable buckets
         */
        class Histogram {
        public:
            explicit Histogram(std::vector<double> buckets)
                : bucket_bounds_(std::move(buckets))
                , bucket_counts_(bucket_bounds_.size() + 1) // +1 for +Inf
            {
                for (auto& c : bucket_counts_) c.store(0, std::memory_order_relaxed);
            }

            void observe(double value) {
                // CAS loop for correct double addition
                uint64_t old_bits = sum_.load(std::memory_order_relaxed);
                double old_val = from_bits(old_bits);
                while (!sum_.compare_exchange_weak(old_bits, to_bits(old_val + value),
                       std::memory_order_relaxed)) {
                    old_val = from_bits(old_bits);
                }
                count_.fetch_add(1, std::memory_order_relaxed);
                for (size_t i = 0; i < bucket_bounds_.size(); ++i) {
                    if (value <= bucket_bounds_[i]) {
                        bucket_counts_[i].fetch_add(1, std::memory_order_relaxed);
                    }
                }
                // +Inf bucket always incremented
                bucket_counts_.back().fetch_add(1, std::memory_order_relaxed);
            }

            std::string render(const std::string& name, const std::string& labels) const {
                std::ostringstream oss;
                uint64_t cumulative = 0;
                for (size_t i = 0; i < bucket_bounds_.size(); ++i) {
                    cumulative += bucket_counts_[i].load(std::memory_order_relaxed);
                    oss << name << "_bucket{";
                    if (!labels.empty()) oss << labels << ",";
                    oss << "le=\"" << bucket_bounds_[i] << "\"} " << cumulative << "\n";
                }
                uint64_t total = bucket_counts_.back().load(std::memory_order_relaxed);
                oss << name << "_bucket{";
                if (!labels.empty()) oss << labels << ",";
                oss << "le=\"+Inf\"} " << total << "\n";
                oss << name << "_sum";
                if (!labels.empty()) oss << "{" << labels << "}";
                oss << " " << from_bits(sum_.load(std::memory_order_relaxed)) << "\n";
                oss << name << "_count";
                if (!labels.empty()) oss << "{" << labels << "}";
                oss << " " << count_.load(std::memory_order_relaxed) << "\n";
                return oss.str();
            }

            uint64_t count() const { return count_.load(std::memory_order_relaxed); }

        private:
            static uint64_t to_bits(double v) { uint64_t b; std::memcpy(&b, &v, sizeof(b)); return b; }
            static double from_bits(uint64_t b) { double v; std::memcpy(&v, &b, sizeof(v)); return v; }

            std::vector<double> bucket_bounds_;
            std::vector<std::atomic<uint64_t>> bucket_counts_;
            std::atomic<uint64_t> sum_{0};
            std::atomic<uint64_t> count_{0};
        };

        /**
         * @brief Labeled counter family — one Counter per label combination
         */
        class LabeledCounter {
        public:
            void increment(const std::string& labels, double v = 1.0) {
                std::lock_guard<std::mutex> lock(mu_);
                counters_[labels].increment(v);
            }
            std::map<std::string, double> snapshot() const {
                std::lock_guard<std::mutex> lock(mu_);
                std::map<std::string, double> result;
                for (auto& [k, c] : counters_) result[k] = c.value();
                return result;
            }
        private:
            mutable std::mutex mu_;
            std::map<std::string, Counter> counters_;
        };

        /**
         * @brief Labeled histogram family — one Histogram per label combination
         */
        class LabeledHistogram {
        public:
            explicit LabeledHistogram(std::vector<double> buckets) : buckets_(std::move(buckets)) {}

            void observe(const std::string& labels, double value) {
                std::lock_guard<std::mutex> lock(mu_);
                auto it = histograms_.find(labels);
                if (it == histograms_.end()) {
                    it = histograms_.emplace(labels, std::make_unique<Histogram>(buckets_)).first;
                }
                it->second->observe(value);
            }

            std::string render(const std::string& name) const {
                std::lock_guard<std::mutex> lock(mu_);
                std::ostringstream oss;
                for (auto& [labels, h] : histograms_) {
                    oss << h->render(name, labels);
                }
                return oss.str();
            }

        private:
            mutable std::mutex mu_;
            std::vector<double> buckets_;
            std::map<std::string, std::unique_ptr<Histogram>> histograms_;
        };

        // ============================================================================
        // MetricsRegistry — singleton holding all 35 metrics per observability.md §3
        // ============================================================================

        class MetricsRegistry {
        public:
            static MetricsRegistry& instance() {
                static MetricsRegistry inst;
                return inst;
            }

            // ---- §3.2 Authentication Metrics ----
            LabeledCounter  auth_attempts_total;          // labels: result, reason
            LabeledCounter  auth_failure_total;           // labels: reason
            LabeledHistogram auth_latency_seconds;        // labels: result
            Counter         auth_rate_limited_total;
            LabeledCounter  jwks_refresh_total;           // labels: result

            // ---- §3.3 Policy Metrics ----
            LabeledCounter  policy_evaluations_total;     // labels: decision, reason
            LabeledHistogram policy_evaluation_latency_seconds; // labels: decision
            Counter         policy_evaluation_slow_total;
            Gauge           policy_rules_allow;
            Gauge           policy_rules_deny;

            // ---- §3.4 Session Metrics ----
            Gauge           sessions_active;
            Counter         sessions_created_total;
            LabeledCounter  sessions_terminated_total;    // labels: reason
            LabeledHistogram session_duration_seconds;    // labels: reason
            LabeledCounter  session_bytes_total;          // labels: direction
            LabeledCounter  session_revalidations_total;  // labels: result

            // ---- §3.5 TLS and Connection Metrics ----
            LabeledCounter  tls_handshakes_total;         // labels: result, reason
            LabeledHistogram tls_handshake_latency_seconds; // labels: result
            Gauge           connections_active;
            LabeledCounter  connections_total;            // labels: result
            Counter         connection_limit_reached_total;

            // ---- §3.6 Certificate Metrics ----
            LabeledCounter  certs_issued_total;           // labels: type
            Counter         certs_revoked_total;
            Gauge           cert_expiry_ca_seconds;
            Gauge           cert_expiry_gateway_seconds;
            Gauge           crl_entries_total;
            Gauge           crl_last_update_timestamp;

            // ---- §3.7 System Metrics ----
            Gauge           uptime_seconds;
            LabeledCounter  config_reload_total;          // labels: result
            Gauge           config_last_reload_timestamp;
            Gauge           file_descriptors_used;
            Gauge           memory_rss_bytes;
            Gauge           buffer_pool_used;
            Gauge           buffer_pool_total;

            // ---- §3.8 Admin API Metrics ----
            LabeledCounter  admin_requests_total;         // labels: method, path, status
            LabeledHistogram admin_request_latency_seconds; // labels: method, path
            Counter         admin_rate_limited_total;

            /**
             * @brief Record process start time
             */
            void record_start_time() {
                start_time_ = std::chrono::steady_clock::now();
            }

            /**
             * @brief Update dynamic gauges (uptime, FDs, RSS)
             */
            void update_system_gauges();

            /**
             * @brief Generate full Prometheus exposition text
             */
            std::string generate_exposition() const;

        private:
            MetricsRegistry();
            std::chrono::steady_clock::time_point start_time_;

            // Helpers
            static std::string render_counter(const std::string& name, const std::string& help,
                                              double value);
            static std::string render_gauge(const std::string& name, const std::string& help,
                                            double value);
            static std::string render_labeled_counter(const std::string& name, const std::string& help,
                                                      const LabeledCounter& lc);
            static std::string render_labeled_histogram(const std::string& name, const std::string& help,
                                                        const LabeledHistogram& lh);
        };

        // ============================================================================
        // PrometheusMetricsServer — HTTP server exposing /metrics
        // ============================================================================

        struct PrometheusConfig {
            std::string listen_address = "127.0.0.1";
            uint16_t port = 9090;
            std::string metrics_path = "/metrics";
        };

        class PrometheusMetricsServer {
        public:
            static Result<std::unique_ptr<PrometheusMetricsServer>> create(
                const PrometheusConfig& config
            );

            ~PrometheusMetricsServer();

            PrometheusMetricsServer(const PrometheusMetricsServer&) = delete;
            PrometheusMetricsServer& operator=(const PrometheusMetricsServer&) = delete;

            Result<void> start();
            void stop();
            bool is_running() const { return running_.load(std::memory_order_acquire); }

            struct Stats {
                uint64_t requests_total;
                uint64_t scrape_requests;
            };
            Stats get_stats() const;

            void increment_counter(const std::string& name, const std::string& labels,
                                   double value = 1.0);
            void set_gauge(const std::string& name, const std::string& labels, double value);

        private:
            explicit PrometheusMetricsServer(const PrometheusConfig& config);

            Result<int> create_server_socket();
            void accept_loop();
            void handle_request(int client_fd);
            void send_http_response(int fd, int status_code, const std::string& status_text,
                                    const std::string& content_type, const std::string& body = "");

            PrometheusConfig config_;
            int server_fd_;
            std::atomic<bool> running_{false};
            std::thread accept_thread_;
            std::atomic<uint64_t> requests_total_{0};
            std::atomic<uint64_t> scrape_requests_{0};
        };

    } // namespace monitoring
} // namespace zatnett