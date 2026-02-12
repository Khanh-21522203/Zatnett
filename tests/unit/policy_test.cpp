#include <gtest/gtest.h>
#include "policy/types.hpp"
#include "policy/engine.hpp"
#include <fstream>

using namespace zatnett;
using namespace zatnett::policy;

// Test AttributeMatcher
class AttributeMatcherTest : public ::testing::Test {
protected:
    void SetUp() override {
        matcher.attribute = "test";
        matcher.value = "admin";
    }

    AttributeMatcher matcher;
};

TEST_F(AttributeMatcherTest, ExactMatch) {
    matcher.match_type = "exact";
    EXPECT_TRUE(matcher.matches("admin"));
    EXPECT_FALSE(matcher.matches("Admin"));
    EXPECT_FALSE(matcher.matches("administrator"));
    EXPECT_FALSE(matcher.matches("user"));
}

TEST_F(AttributeMatcherTest, ContainsMatch) {
    matcher.match_type = "contains";
    EXPECT_TRUE(matcher.matches("admin"));
    EXPECT_TRUE(matcher.matches("super-admin"));
    EXPECT_TRUE(matcher.matches("admin-user"));
    EXPECT_FALSE(matcher.matches("user"));
}

TEST_F(AttributeMatcherTest, PrefixMatch) {
    matcher.match_type = "prefix";
    EXPECT_TRUE(matcher.matches("admin"));
    EXPECT_TRUE(matcher.matches("administrator"));
    EXPECT_FALSE(matcher.matches("super-admin"));
    EXPECT_FALSE(matcher.matches("user"));
}

TEST_F(AttributeMatcherTest, SuffixMatch) {
    matcher.match_type = "suffix";
    EXPECT_TRUE(matcher.matches("admin"));
    EXPECT_TRUE(matcher.matches("super-admin"));
    EXPECT_FALSE(matcher.matches("administrator"));
    EXPECT_FALSE(matcher.matches("user"));
}

TEST_F(AttributeMatcherTest, RegexMatch) {
    matcher.match_type = "regex";
    matcher.value = "admin.*";
    EXPECT_TRUE(matcher.matches("admin"));
    EXPECT_TRUE(matcher.matches("administrator"));
    EXPECT_FALSE(matcher.matches("user"));
}

// Test Rule Matching
class RuleTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Create test rule: Allow admins to read any resource
        rule.id = "test-allow-admins";
        rule.decision = Decision::Allow;
        rule.description = "Allow admins to read";

        AttributeMatcher group_matcher;
        group_matcher.attribute = "groups";
        group_matcher.value = "admin";
        group_matcher.match_type = "contains";
        rule.subject_matchers.push_back(group_matcher);

        AttributeMatcher action_matcher;
        action_matcher.attribute = "action";
        action_matcher.value = "read";
        action_matcher.match_type = "exact";
        rule.action_matchers.push_back(action_matcher);
    }

    Rule rule;
};

TEST_F(RuleTest, MatchesAdminUser) {
    Identity admin_user;
    admin_user.sub = "admin-123";
    admin_user.groups = {"admin", "users"};

    EXPECT_TRUE(rule.matches(admin_user, "database://prod/users", "read", {}));
}

TEST_F(RuleTest, DoesNotMatchRegularUser) {
    Identity regular_user;
    regular_user.sub = "user-123";
    regular_user.groups = {"users"};

    EXPECT_FALSE(rule.matches(regular_user, "database://prod/users", "read", {}));
}

TEST_F(RuleTest, DoesNotMatchWriteAction) {
    Identity admin_user;
    admin_user.sub = "admin-123";
    admin_user.groups = {"admin", "users"};

    EXPECT_FALSE(rule.matches(admin_user, "database://prod/users", "write", {}));
}

// Test Policy Engine
class PolicyEngineTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Create test rules file
        test_rules_path = "/tmp/test_rules.yaml";

        std::ofstream file(test_rules_path);
        file << R"(
rules:
  - id: deny-guests
    decision: deny
    description: "Deny all guest access"
    priority: 100
    subject:
      groups: guest

  - id: allow-admins
    decision: allow
    description: "Allow admins full access"
    priority: 90
    subject:
      groups: admin

  - id: allow-users-read
    decision: allow
    description: "Allow users read access"
    priority: 80
    subject:
      groups: users
    action:
      action: read
)";
        file.close();
    }

    void TearDown() override {
        std::remove(test_rules_path.c_str());
    }

    std::string test_rules_path;
};

TEST_F(PolicyEngineTest, CreateEngine) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;
    config.enable_hot_reload = false;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());
    EXPECT_NE(*engine_result, nullptr);
}

TEST_F(PolicyEngineTest, ConfigValidation) {
    PolicyEngine::Config config;
    // Missing rules_path

    auto engine_result = PolicyEngine::create(config);
    EXPECT_FALSE(engine_result.has_value());
}

TEST_F(PolicyEngineTest, DenyGuests) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());

    Identity guest;
    guest.sub = "guest-123";
    guest.groups = {"guest"};

    Decision decision = (*engine_result)->evaluate(
        guest,
        "database://prod/users",
        "read",
        {}
    );

    EXPECT_EQ(decision, Decision::Deny);
}

TEST_F(PolicyEngineTest, AllowAdmins) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());

    Identity admin;
    admin.sub = "admin-123";
    admin.groups = {"admin"};

    Decision decision = (*engine_result)->evaluate(
        admin,
        "database://prod/users",
        "write",
        {}
    );

    EXPECT_EQ(decision, Decision::Allow);
}

TEST_F(PolicyEngineTest, AllowUsersRead) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());

    Identity user;
    user.sub = "user-123";
    user.groups = {"users"};

    Decision read_decision = (*engine_result)->evaluate(
        user,
        "database://prod/users",
        "read",
        {}
    );
    EXPECT_EQ(read_decision, Decision::Allow);

    Decision write_decision = (*engine_result)->evaluate(
        user,
        "database://prod/users",
        "write",
        {}
    );
    EXPECT_EQ(write_decision, Decision::Deny);  // Default deny - no rule matches
}

TEST_F(PolicyEngineTest, DenyOverridesAllow) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());

    // User who is both in "guest" and "users" groups
    // Deny rule for guests has higher priority
    Identity guest_user;
    guest_user.sub = "guest-user-123";
    guest_user.groups = {"guest", "users"};

    Decision decision = (*engine_result)->evaluate(
        guest_user,
        "database://prod/users",
        "read",
        {}
    );

    // Deny should win due to deny-overrides algorithm
    EXPECT_EQ(decision, Decision::Deny);
}

TEST_F(PolicyEngineTest, DefaultDeny) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());

    // User with no matching groups
    Identity unknown_user;
    unknown_user.sub = "unknown-123";
    unknown_user.groups = {"other"};

    Decision decision = (*engine_result)->evaluate(
        unknown_user,
        "database://prod/users",
        "read",
        {}
    );

    // Default deny - no rules match
    EXPECT_EQ(decision, Decision::Deny);
}

TEST_F(PolicyEngineTest, Statistics) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());

    Identity admin;
    admin.sub = "admin-123";
    admin.groups = {"admin"};

    // Make some evaluations
    (*engine_result)->evaluate(admin, "database://prod/users", "read", {});
    (*engine_result)->evaluate(admin, "database://prod/users", "write", {});

    auto stats = (*engine_result)->get_stats();
    EXPECT_EQ(stats.total_rules, 3);
    EXPECT_EQ(stats.allow_rules, 2);
    EXPECT_EQ(stats.deny_rules, 1);
    EXPECT_EQ(stats.evaluations_count, 2);
    EXPECT_EQ(stats.allow_decisions, 2);
}

TEST_F(PolicyEngineTest, AddRemoveRules) {
    PolicyEngine::Config config;
    config.rules_path = test_rules_path;

    auto engine_result = PolicyEngine::create(config);
    ASSERT_TRUE(engine_result.has_value());

    // Add new rule
    Rule new_rule;
    new_rule.id = "test-new-rule";
    new_rule.decision = Decision::Allow;
    new_rule.description = "Test rule";

    auto add_result = (*engine_result)->add_rule(new_rule);
    EXPECT_TRUE(add_result.has_value());

    auto rules = (*engine_result)->get_rules();
    EXPECT_EQ(rules.size(), 4);

    // Remove rule
    auto remove_result = (*engine_result)->remove_rule("test-new-rule");
    EXPECT_TRUE(remove_result.has_value());

    rules = (*engine_result)->get_rules();
    EXPECT_EQ(rules.size(), 3);

    // Try to remove non-existent rule
    remove_result = (*engine_result)->remove_rule("non-existent");
    EXPECT_FALSE(remove_result.has_value());
}
