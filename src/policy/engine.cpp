#include "policy/engine.hpp"
#include <algorithm>
#include <sstream>
#include <chrono>

namespace zatnett {
    namespace policy {
        // ============================================================================
        // Construction
        // ============================================================================

        Result<std::unique_ptr<PolicyEngine> > PolicyEngine::create(const Config &config) {
            if (config.rules_path.empty()) {
                return make_error<std::unique_ptr<PolicyEngine> >(Error{
                    ErrorCode::InvalidArgument,
                    "Rules path is required"
                });
            }

            auto engine = std::unique_ptr<PolicyEngine>(new PolicyEngine(config));

            // Load initial rules
            auto load_result = engine->load_rules();
            if (!load_result.has_value()) {
                return make_error<std::unique_ptr<PolicyEngine> >(load_result.error());
            }

            // TODO: Setup SIGHUP handler for hot reload if enabled
            // This would require signal handling infrastructure

            return engine;
        }

        PolicyEngine::PolicyEngine(const Config &config)
            : config_(config) {
        }

        PolicyEngine::~PolicyEngine() = default;

        // ============================================================================
        // Policy Evaluation (Deny-Overrides)
        // ============================================================================

        Decision PolicyEngine::evaluate(
            const Identity &subject,
            const std::string &resource,
            const std::string &action,
            const std::map<std::string, std::string> &context
        ) {
            auto result = evaluate_with_reason(subject, resource, action, context);
            return result.has_value() ? *result : Decision::Deny;
        }

        Result<Decision> PolicyEngine::evaluate_with_reason(
            const Identity &subject,
            const std::string &resource,
            const std::string &action,
            const std::map<std::string, std::string> &context
        ) {
            bool any_allow = false;
            std::string first_allow_rule_id;
            std::string first_deny_rule_id;

            // Read-lock for rule access
            {
                std::shared_lock<std::shared_mutex> lock(mutex_);

                // Evaluate all rules in priority order (already sorted)
                for (const auto &rule: rules_) {
                    if (rule.matches(subject, resource, action, context)) {
                        if (rule.decision == Decision::Deny) {
                            first_deny_rule_id = rule.id;
                            // Deny-overrides: any deny wins immediately
                            {
                                std::lock_guard<std::mutex> stats_lock(stats_mutex_);
                                evaluations_count_++;
                                deny_decisions_++;
                            }

                            // §3.1: Audit log every evaluation
                            log::policy_decision(subject.sub, resource,
                                                 "DENY", rule.id);

                            return Decision::Deny;
                        } else if (rule.decision == Decision::Allow) {
                            if (!any_allow) {
                                first_allow_rule_id = rule.id;
                            }
                            any_allow = true;
                        }
                    }
                }
            }

            // Update statistics
            {
                std::lock_guard<std::mutex> stats_lock(stats_mutex_);
                evaluations_count_++;

                if (any_allow) {
                    allow_decisions_++;
                } else {
                    deny_decisions_++; // Default deny
                }
            }

            // If at least one allow matched, allow access
            if (any_allow) {
                log::policy_decision(subject.sub, resource,
                                     "ALLOW", first_allow_rule_id);
                return Decision::Allow;
            }

            // Default deny - no rules matched (§3.4: fail-closed)
            log::policy_decision(subject.sub, resource,
                                 "DENY", "NO_MATCHING_RULE");
            return Decision::Deny;
        }

        PolicyDecision PolicyEngine::evaluate(const PolicyContext &ctx) {
            return evaluate_detailed(ctx);
        }

        PolicyDecision PolicyEngine::evaluate_detailed(const PolicyContext &ctx) {
            auto start = std::chrono::steady_clock::now();

            PolicyDecision result;
            result.effect = Decision::Deny;
            result.reason = "NO_MATCHING_RULE";

            bool any_allow = false; {
                std::shared_lock<std::shared_mutex> lock(mutex_);

                for (const auto &rule: rules_) {
                    // Build context map from PolicyContext
                    auto attrs = build_attribute_map(ctx);
                    std::string resource = ctx.target_service;
                    std::string action; // Not directly in PolicyContext, use empty

                    if (rule.matches(ctx.identity, resource, action, attrs)) {
                        if (rule.decision == Decision::Deny) {
                            result.effect = Decision::Deny;
                            result.matched_rule_id = rule.id;
                            result.reason = "Denied by rule: " + rule.id; {
                                std::lock_guard<std::mutex> stats_lock(stats_mutex_);
                                evaluations_count_++;
                                deny_decisions_++;
                            }

                            auto end = std::chrono::steady_clock::now();
                            result.evaluation_duration =
                                    std::chrono::duration_cast<std::chrono::microseconds>(end - start);

                            log::policy_decision(ctx.identity.sub, ctx.target_service,
                                                 "DENY", rule.id);
                            return result;
                        } else if (rule.decision == Decision::Allow && !any_allow) {
                            any_allow = true;
                            result.effect = Decision::Allow;
                            result.matched_rule_id = rule.id;
                            result.reason = "Allowed by rule: " + rule.id;
                        }
                    }
                }
            } {
                std::lock_guard<std::mutex> stats_lock(stats_mutex_);
                evaluations_count_++;
                if (any_allow) {
                    allow_decisions_++;
                } else {
                    deny_decisions_++;
                }
            }

            auto end = std::chrono::steady_clock::now();
            result.evaluation_duration =
                    std::chrono::duration_cast<std::chrono::microseconds>(end - start);

            log::policy_decision(ctx.identity.sub, ctx.target_service,
                                 any_allow ? "ALLOW" : "DENY",
                                 result.matched_rule_id.value_or("NO_MATCHING_RULE"));

            return result;
        }

        // ============================================================================
        // Rule Management
        // ============================================================================

        Result<void> PolicyEngine::reload() {
            return load_rules();
        }

        Result<void> PolicyEngine::load_rules() {
            auto rules_result = load_rules_from_yaml(config_.rules_path);
            if (!rules_result.has_value()) {
                return make_void_error(rules_result.error());
            }

            // Write-lock to update rules
            {
                std::unique_lock<std::shared_mutex> lock(mutex_);
                rules_ = std::move(*rules_result);

                // Re-sort by priority (should already be sorted, but ensure it)
                std::sort(rules_.begin(), rules_.end(), [](const Rule &a, const Rule &b) {
                    return a.priority > b.priority;
                });
            }

            return make_void_result();
        }

        Result<void> PolicyEngine::add_rule(const Rule &rule) {
            std::unique_lock<std::shared_mutex> lock(mutex_);

            // Check for duplicate ID
            for (const auto &existing: rules_) {
                if (existing.id == rule.id) {
                    return make_void_error(Error{
                        ErrorCode::PolicyLoadFailed,
                        "Rule with ID '" + rule.id + "' already exists"
                    });
                }
            }

            rules_.push_back(rule);

            // Re-sort by priority
            std::sort(rules_.begin(), rules_.end(), [](const Rule &a, const Rule &b) {
                return a.priority > b.priority;
            });

            return make_void_result();
        }

        Result<void> PolicyEngine::update_rule(const std::string &rule_id, const Rule &rule) {
            std::unique_lock<std::shared_mutex> lock(mutex_);

            auto it = std::find_if(rules_.begin(), rules_.end(), [&rule_id](const Rule &r) {
                return r.id == rule_id;
            });

            if (it == rules_.end()) {
                return make_void_error(Error{
                    ErrorCode::PolicyRuleNotFound,
                    "Rule with ID '" + rule_id + "' not found"
                });
            }

            *it = rule;
            it->id = rule_id; // Ensure ID stays the same

            // Re-sort by priority
            std::sort(rules_.begin(), rules_.end(), [](const Rule &a, const Rule &b) {
                return a.priority > b.priority;
            });

            return make_void_result();
        }

        Result<void> PolicyEngine::remove_rule(const std::string &rule_id) {
            std::unique_lock<std::shared_mutex> lock(mutex_);

            auto it = std::find_if(rules_.begin(), rules_.end(), [&rule_id](const Rule &rule) {
                return rule.id == rule_id;
            });

            if (it == rules_.end()) {
                return make_void_error(Error{
                    ErrorCode::PolicyLoadFailed,
                    "Rule with ID '" + rule_id + "' not found"
                });
            }

            rules_.erase(it);
            return make_void_result();
        }

        std::vector<Rule> PolicyEngine::get_rules() const {
            std::shared_lock<std::shared_mutex> lock(mutex_);
            return rules_;
        }

        std::optional<Rule> PolicyEngine::get_rule(const std::string &rule_id) const {
            std::shared_lock<std::shared_mutex> lock(mutex_);

            for (const auto &rule: rules_) {
                if (rule.id == rule_id) {
                    return rule;
                }
            }

            return std::nullopt;
        }

        // ============================================================================
        // Statistics
        // ============================================================================

        PolicyEngine::Stats PolicyEngine::get_stats() const {
            std::shared_lock<std::shared_mutex> rules_lock(mutex_);
            std::lock_guard<std::mutex> stats_lock(stats_mutex_);

            size_t allow_rules = 0;
            size_t deny_rules = 0;

            for (const auto &rule: rules_) {
                if (rule.decision == Decision::Allow) {
                    allow_rules++;
                } else if (rule.decision == Decision::Deny) {
                    deny_rules++;
                }
            }

            return Stats{
                rules_.size(),
                allow_rules,
                deny_rules,
                evaluations_count_,
                allow_decisions_,
                deny_decisions_
            };
        }
    } // namespace policy
} // namespace zatnett
