#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include <string>
#include <vector>
#include <map>
#include <optional>
#include <chrono>

namespace zatnett {
namespace policy {

/**
 * @brief Policy decision result
 */
enum class Decision {
    Allow,
    Deny,
    NotApplicable  // Rule doesn't match
};

/**
 * @brief Policy evaluation context per §6.2
 *
 * Contains all attributes needed for policy evaluation.
 */
struct PolicyContext {
    Identity identity;              // Authenticated user identity
    std::string target_service;     // Requested backend service name
    std::string target_host;        // Requested backend host
    uint16_t target_port{0};        // Requested backend port
    IPAddress source_ip;            // Client source IP address
    TimePoint timestamp;            // Current time (UTC)

    PolicyContext() : timestamp(Clock::now()) {}
};

/**
 * @brief Detailed policy decision result per §6.2
 */
struct PolicyDecision {
    Decision effect;                            // ALLOW or DENY
    std::optional<std::string> matched_rule_id; // ID of the matched rule
    std::string reason;                         // Human-readable reason
    std::chrono::microseconds evaluation_duration{0}; // How long evaluation took
};

/**
 * @brief Attribute matcher for ABAC
 *
 * Matches attributes in the access request against expected values.
 * Supported match types per §3.2:
 *   exact, contains, prefix, suffix, regex, in, between, cidr_match
 */
struct AttributeMatcher {
    std::string attribute;     // Attribute name (e.g., "identity.groups", "target.service")
    std::string value;         // Expected value (e.g., "admin", "database")
    std::string match_type;    // "exact", "contains", "regex", "prefix", "suffix",
                               // "in", "between", "cidr_match"

    /**
     * @brief Check if this matcher matches the given value
     */
    bool matches(const std::string& actual_value) const;
};

/**
 * @brief Access Control Rule
 *
 * Represents a single ABAC rule per control-plane.md §4.4.
 */
struct Rule {
    std::string id;                         // Unique rule identifier
    Decision decision;                       // Allow or Deny
    std::string description;                 // Human-readable description

    // Subject matchers (user attributes)
    std::vector<AttributeMatcher> subject_matchers;

    // Resource matchers (target attributes)
    std::vector<AttributeMatcher> resource_matchers;

    // Action matchers (operation type)
    std::vector<AttributeMatcher> action_matchers;

    // Context matchers (environment conditions)
    std::vector<AttributeMatcher> context_matchers;

    // Priority (higher = evaluated first)
    int priority = 0;

    /**
     * @brief Check if this rule matches an access request
     */
    bool matches(
        const Identity& subject,
        const std::string& resource,
        const std::string& action,
        const std::map<std::string, std::string>& context
    ) const;
};

/**
 * @brief Load rules from YAML file
 *
 * @param yaml_path Path to YAML rules file
 * @return Result<std::vector<Rule>> Loaded rules
 */
Result<std::vector<Rule>> load_rules_from_yaml(const std::string& yaml_path);

/**
 * @brief Build a flat attribute map from a PolicyContext for rule evaluation
 */
std::map<std::string, std::string> build_attribute_map(const PolicyContext& ctx);

} // namespace policy
} // namespace zatnett
