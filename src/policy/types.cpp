#include "policy/types.hpp"
#include "common/json_utils.hpp"
#include <yaml-cpp/yaml.h>
#include <regex>
#include <algorithm>
#include <sstream>
#include <arpa/inet.h>
#include <cstring>

namespace zatnett {
    namespace policy {
        // ============================================================================
        // Attribute Matcher
        // ============================================================================

        bool AttributeMatcher::matches(const std::string &actual_value) const {
            if (match_type == "exact" || match_type.empty()) {
                return actual_value == value;
            } else if (match_type == "contains") {
                return actual_value.find(value) != std::string::npos;
            } else if (match_type == "prefix") {
                return actual_value.find(value) == 0;
            } else if (match_type == "suffix") {
                if (actual_value.length() < value.length()) {
                    return false;
                }
                return actual_value.compare(
                           actual_value.length() - value.length(),
                           value.length(),
                           value
                       ) == 0;
            } else if (match_type == "regex") {
                try {
                    std::regex pattern(value);
                    return std::regex_match(actual_value, pattern);
                } catch (const std::regex_error &) {
                    return false;
                }
            } else if (match_type == "in") {
                // Value is comma-separated list, e.g. "443,8443,8080"
                std::istringstream ss(value);
                std::string item;
                while (std::getline(ss, item, ',')) {
                    // Trim whitespace
                    size_t start = item.find_first_not_of(" \t");
                    size_t end = item.find_last_not_of(" \t");
                    if (start != std::string::npos) {
                        item = item.substr(start, end - start + 1);
                    }
                    if (item == actual_value) return true;
                }
                return false;
            } else if (match_type == "between") {
                // Value is "lower,upper" e.g. "08:00,20:00"
                auto comma = value.find(',');
                if (comma == std::string::npos) return false;
                std::string lower = value.substr(0, comma);
                std::string upper = value.substr(comma + 1);
                // Trim whitespace
                auto trim = [](std::string &s) {
                    size_t start = s.find_first_not_of(" \t");
                    size_t end = s.find_last_not_of(" \t");
                    if (start != std::string::npos) s = s.substr(start, end - start + 1);
                };
                trim(lower);
                trim(upper);
                return actual_value >= lower && actual_value <= upper;
            } else if (match_type == "cidr_match") {
                // Value is CIDR notation e.g. "10.0.0.0/8"
                auto slash = value.find('/');
                if (slash == std::string::npos) {
                    return actual_value == value; // No prefix, exact match
                }
                std::string network = value.substr(0, slash);
                int prefix_len = std::stoi(value.substr(slash + 1));

                struct in_addr addr, net;
                if (inet_pton(AF_INET, actual_value.c_str(), &addr) != 1) return false;
                if (inet_pton(AF_INET, network.c_str(), &net) != 1) return false;

                uint32_t mask = (prefix_len == 0) ? 0 : htonl(~((1u << (32 - prefix_len)) - 1));
                return (addr.s_addr & mask) == (net.s_addr & mask);
            }

            return false;
        }

        // ============================================================================
        // Rule Matching
        // ============================================================================

        namespace {
            // Helper: Extract attribute value from identity
            std::string extract_subject_attribute(
                const Identity &identity,
                const std::string &attribute
            ) {
                if (attribute == "sub") return identity.sub;
                if (attribute == "email") return identity.email;
                if (attribute == "name") return identity.name;
                if (attribute == "preferred_username") return identity.preferred_username;

                // Handle nested attributes like "groups"
                if (attribute == "groups") {
                    // Return first group for simple matching
                    if (!identity.groups.empty()) {
                        return identity.groups[0];
                    }
                    return "";
                }

                // Handle groups[*] syntax for group membership check
                if (attribute.find("groups[") == 0) {
                    // Extract the group value to match
                    // Format: groups[*] means "any group"
                    // We'll handle this specially in the matching logic
                    return "GROUP_MEMBERSHIP_CHECK";
                }

                return "";
            }

            // Helper: Check if any value in a list matches
            bool any_matches(
                const std::vector<std::string> &values,
                const AttributeMatcher &matcher
            ) {
                for (const auto &value: values) {
                    if (matcher.matches(value)) {
                        return true;
                    }
                }
                return false;
            }
        } // anonymous namespace

        bool Rule::matches(
            const Identity &subject,
            const std::string &resource,
            const std::string &action,
            const std::map<std::string, std::string> &context
        ) const {
            // Check subject matchers
            for (const auto &matcher: subject_matchers) {
                // Special handling for group membership
                if (matcher.attribute == "groups" || matcher.attribute == "groups[*]") {
                    if (!any_matches(subject.groups, matcher)) {
                        return false;
                    }
                } else {
                    std::string actual = extract_subject_attribute(subject, matcher.attribute);
                    if (!matcher.matches(actual)) {
                        return false;
                    }
                }
            }

            // Check resource matchers
            for (const auto &matcher: resource_matchers) {
                // For MVP, resource is just a string identifier
                // In production, you'd have a Resource object with attributes
                if (!matcher.matches(resource)) {
                    return false;
                }
            }

            // Check action matchers
            for (const auto &matcher: action_matchers) {
                if (!matcher.matches(action)) {
                    return false;
                }
            }

            // Check context matchers
            for (const auto &matcher: context_matchers) {
                auto it = context.find(matcher.attribute);
                if (it == context.end()) {
                    return false; // Required context attribute not provided
                }
                if (!matcher.matches(it->second)) {
                    return false;
                }
            }

            return true;
        }

        // ============================================================================
        // YAML Loading
        // ============================================================================

        namespace {
            AttributeMatcher parse_matcher(const YAML::Node &node) {
                AttributeMatcher matcher;

                if (node.IsScalar()) {
                    // Simple format: "attribute: value" (exact match)
                    matcher.match_type = "exact";
                    matcher.value = node.as<std::string>();
                } else if (node.IsMap()) {
                    // Complex format with match type
                    if (node["value"]) {
                        matcher.value = node["value"].as<std::string>();
                    }
                    if (node["match"]) {
                        matcher.match_type = node["match"].as<std::string>();
                    } else {
                        matcher.match_type = "exact";
                    }
                }

                return matcher;
            }

            std::vector<AttributeMatcher> parse_matchers(const YAML::Node &node) {
                std::vector<AttributeMatcher> matchers;

                if (!node || !node.IsMap()) {
                    return matchers;
                }

                for (const auto &entry: node) {
                    AttributeMatcher matcher;
                    matcher.attribute = entry.first.as<std::string>();
                    matcher.value = entry.second.as<std::string>();
                    matcher.match_type = "exact";
                    matchers.push_back(matcher);
                }

                return matchers;
            }

            Rule parse_rule(const YAML::Node &node) {
                Rule rule;

                // Parse ID
                if (node["id"]) {
                    rule.id = node["id"].as<std::string>();
                }

                // Parse decision
                if (node["decision"]) {
                    std::string decision_str = node["decision"].as<std::string>();
                    if (decision_str == "allow") {
                        rule.decision = Decision::Allow;
                    } else if (decision_str == "deny") {
                        rule.decision = Decision::Deny;
                    }
                }

                // Parse description
                if (node["description"]) {
                    rule.description = node["description"].as<std::string>();
                }

                // Parse priority
                if (node["priority"]) {
                    rule.priority = node["priority"].as<int>();
                }

                // Parse subject matchers
                if (node["subject"]) {
                    rule.subject_matchers = parse_matchers(node["subject"]);
                }

                // Parse resource matchers
                if (node["resource"]) {
                    rule.resource_matchers = parse_matchers(node["resource"]);
                }

                // Parse action matchers
                if (node["action"]) {
                    rule.action_matchers = parse_matchers(node["action"]);
                }

                // Parse context matchers
                if (node["context"]) {
                    rule.context_matchers = parse_matchers(node["context"]);
                }

                return rule;
            }
        } // anonymous namespace

        Result<std::vector<Rule> > load_rules_from_yaml(const std::string &yaml_path) {
            try {
                YAML::Node config = YAML::LoadFile(yaml_path);

                if (!config["rules"] || !config["rules"].IsSequence()) {
                    return make_error<std::vector<Rule> >(Error{
                        ErrorCode::PolicyLoadFailed,
                        "YAML file must contain 'rules' array"
                    });
                }

                std::vector<Rule> rules;

                for (const auto &rule_node: config["rules"]) {
                    try {
                        Rule rule = parse_rule(rule_node);
                        rules.push_back(std::move(rule));
                    } catch (const YAML::Exception &e) {
                        return make_error<std::vector<Rule> >(Error{
                            ErrorCode::PolicyLoadFailed,
                            std::string("Failed to parse rule: ") + e.what()
                        });
                    }
                }

                // Sort by priority (descending)
                std::sort(rules.begin(), rules.end(), [](const Rule &a, const Rule &b) {
                    return a.priority > b.priority;
                });

                return rules;
            } catch (const YAML::Exception &e) {
                return make_error<std::vector<Rule> >(Error{
                    ErrorCode::PolicyLoadFailed,
                    std::string("Failed to load YAML file: ") + e.what()
                });
            }
        }

        std::map<std::string, std::string> build_attribute_map(const PolicyContext &ctx) {
            std::map<std::string, std::string> attrs;
            attrs["identity.sub"] = ctx.identity.sub;
            attrs["identity.email"] = ctx.identity.email;
            attrs["identity.preferred_username"] = ctx.identity.preferred_username;
            attrs["target.service"] = ctx.target_service;
            attrs["target.host"] = ctx.target_host;
            attrs["target.port"] = std::to_string(ctx.target_port);
            attrs["context.source_ip"] = ctx.source_ip.address;
            return attrs;
        }

        // ============================================================================
        // Rule JSON Serialization (API spec §1.5)
        // ============================================================================

        nlohmann::json Rule::to_json() const {
            nlohmann::json j;
            j["id"] = id;
            j["description"] = description;
            j["effect"] = (decision == Decision::Allow) ? "ALLOW" : "DENY";

            nlohmann::json conds = nlohmann::json::array();
            for (const auto &c: conditions) {
                nlohmann::json cj;
                cj["attribute"] = c.attribute;
                cj["operator"] = c.op;
                cj["value"] = c.value;
                conds.push_back(cj);
            }
            j["conditions"] = conds;

            if (!created_at.empty()) j["created_at"] = created_at;
            if (!created_by.empty()) j["created_by"] = created_by;
            if (!updated_at.empty()) j["updated_at"] = updated_at;
            if (!updated_by.empty()) j["updated_by"] = updated_by;

            return j;
        }

        Result<Rule> Rule::from_json(const nlohmann::json &j) {
            Rule rule;

            // Validate required fields
            if (!j.contains("id") || !j["id"].is_string()) {
                return make_error<Rule>(Error{
                    ErrorCode::PolicyInvalidRule,
                    "Missing or invalid 'id' field"
                });
            }
            rule.id = j["id"].get<std::string>();

            if (!is_valid_rule_id(rule.id)) {
                return make_error<Rule>(Error{
                    ErrorCode::PolicyInvalidRule,
                    "Invalid rule ID: must be 1-128 characters, alphanumeric with hyphens"
                });
            }

            if (j.contains("description") && j["description"].is_string()) {
                rule.description = j["description"].get<std::string>();
            }

            // Parse effect
            if (!j.contains("effect") || !j["effect"].is_string()) {
                return make_error<Rule>(Error{
                    ErrorCode::PolicyInvalidRule,
                    "Missing or invalid 'effect' field (must be ALLOW or DENY)"
                });
            }
            std::string effect = j["effect"].get<std::string>();
            if (effect == "ALLOW") {
                rule.decision = Decision::Allow;
            } else if (effect == "DENY") {
                rule.decision = Decision::Deny;
            } else {
                return make_error<Rule>(Error{
                    ErrorCode::PolicyInvalidRule,
                    "Invalid 'effect' value: must be ALLOW or DENY"
                });
            }

            // Parse conditions
            if (!j.contains("conditions") || !j["conditions"].is_array() || j["conditions"].empty()) {
                return make_error<Rule>(Error{
                    ErrorCode::PolicyInvalidRule,
                    "Missing or empty 'conditions' array"
                });
            }

            for (const auto &cj: j["conditions"]) {
                if (!cj.contains("attribute") || !cj["attribute"].is_string()) {
                    return make_error<Rule>(Error{
                        ErrorCode::PolicyInvalidRule,
                        "Each condition must have a string 'attribute' field"
                    });
                }
                if (!cj.contains("operator") || !cj["operator"].is_string()) {
                    return make_error<Rule>(Error{
                        ErrorCode::PolicyInvalidRule,
                        "Each condition must have a string 'operator' field"
                    });
                }
                if (!cj.contains("value")) {
                    return make_error<Rule>(Error{
                        ErrorCode::PolicyInvalidRule,
                        "Each condition must have a 'value' field"
                    });
                }

                Condition c;
                c.attribute = cj["attribute"].get<std::string>();
                c.op = cj["operator"].get<std::string>();
                c.value = cj["value"];
                rule.conditions.push_back(std::move(c));
            }

            return rule;
        }

        bool is_valid_rule_id(const std::string &id) {
            if (id.empty() || id.size() > 128) return false;
            for (char c: id) {
                if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-') {
                    return false;
                }
            }
            return true;
        }
    } // namespace policy
} // namespace zatnett
