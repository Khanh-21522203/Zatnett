#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "common/logging.hpp"
#include "types.hpp"
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <shared_mutex>
#include <functional>
#include <mutex>
#include <chrono>

namespace zatnett {
    namespace policy {
        /**
         * @brief Policy Engine
         *
         * Implements ABAC with deny-overrides per control-plane.md §4.4:
         * - Rules loaded from YAML configuration
         * - Deny-overrides combining algorithm (any deny wins)
         * - Thread-safe rule storage with hot reload
         * - Default deny if no rules match
         */
        class PolicyEngine {
        public:
            /**
             * @brief Configuration for policy engine
             */
            struct Config {
                std::string rules_path; // Path to YAML rules file
                bool enable_hot_reload; // Enable hot reload via SIGHUP
            };

            /**
             * @brief Create policy engine
             *
             * @param config Engine configuration
             * @return Result<std::unique_ptr<PolicyEngine>> Engine instance
             */
            static Result<std::unique_ptr<PolicyEngine> > create(const Config &config);

            ~PolicyEngine();

            // Non-copyable, non-movable
            PolicyEngine(const PolicyEngine &) = delete;

            PolicyEngine &operator=(const PolicyEngine &) = delete;

            /**
             * @brief Evaluate access request against all rules
             *
             * Implements deny-overrides algorithm:
             * 1. Evaluate all rules in priority order
             * 2. If any deny rule matches, return deny
             * 3. If at least one allow rule matches, return allow
             * 4. Otherwise, return deny (default deny)
             *
             * @param subject User identity
             * @param resource Resource being accessed (e.g., "database://production/users")
             * @param action Action being performed (e.g., "read", "write")
             * @param context Additional context (time, location, device, etc.)
             * @return Decision Allow or Deny
             */
            Decision evaluate(
                const Identity &subject,
                const std::string &resource,
                const std::string &action,
                const std::map<std::string, std::string> &context = {}
            );

            /**
             * @brief Evaluate with detailed result
             *
             * @param subject User identity
             * @param resource Resource being accessed
             * @param action Action being performed
             * @param context Additional context
             * @return Result<Decision> Decision with error info
             */
            Result<Decision> evaluate_with_reason(
                const Identity &subject,
                const std::string &resource,
                const std::string &action,
                const std::map<std::string, std::string> &context = {}
            );

            /**
             * @brief Evaluate using PolicyContext (§6.2 interface)
             *
             * @param ctx Full policy evaluation context
             * @return PolicyDecision Detailed decision with matched rule, reason, duration
             */
            PolicyDecision evaluate(const PolicyContext &ctx);

            /**
             * @brief Evaluate using PolicyContext with detailed result (§6.2 interface)
             */
            PolicyDecision evaluate_detailed(const PolicyContext &ctx);

            /**
             * @brief Reload rules from file
             *
             * Thread-safe hot reload of policy rules.
             *
             * @return Result<void> Success or error
             */
            Result<void> reload();

            /**
             * @brief Add a rule programmatically
             *
             * @param rule Rule to add
             * @return Result<void> Success or error
             */
            Result<void> add_rule(const Rule &rule);

            /**
             * @brief Update an existing rule by ID (full replacement)
             *
             * @param rule_id Rule ID to update
             * @param rule New rule data (must have same ID)
             * @return Result<void> Success or error
             */
            Result<void> update_rule(const std::string &rule_id, const Rule &rule);

            /**
             * @brief Remove a rule by ID
             *
             * @param rule_id Rule ID to remove
             * @return Result<void> Success or error
             */
            Result<void> remove_rule(const std::string &rule_id);

            /**
             * @brief Get all rules (read-only)
             */
            std::vector<Rule> get_rules() const;

            /**
             * @brief Get rule by ID
             */
            std::optional<Rule> get_rule(const std::string &rule_id) const;

            /**
             * @brief Get statistics
             */
            struct Stats {
                size_t total_rules;
                size_t allow_rules;
                size_t deny_rules;
                size_t evaluations_count;
                size_t allow_decisions;
                size_t deny_decisions;
            };

            Stats get_stats() const;

        private:
            explicit PolicyEngine(const Config &config);

            /**
             * @brief Load rules from YAML file
             */
            Result<void> load_rules();

            Config config_;
            std::vector<Rule> rules_;
            mutable std::shared_mutex mutex_; // Thread-safe rule access

            // Statistics
            size_t evaluations_count_ = 0;
            size_t allow_decisions_ = 0;
            size_t deny_decisions_ = 0;
            mutable std::mutex stats_mutex_;
        };
    } // namespace policy
} // namespace zatnett
