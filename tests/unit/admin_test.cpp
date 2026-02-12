#include <gtest/gtest.h>
#include "common/json_utils.hpp"
#include "common/types.hpp"
#include "policy/types.hpp"
#include <nlohmann/json.hpp>

using namespace zatnett;
using json = nlohmann::json;

// ============================================================================
// Admin API JSON Envelope Tests — per testing-strategy.md §3.2 (admin/)
// ============================================================================

TEST(JsonEnvelopeTest, CreateSuccessResponseHasRequiredFields) {
    json data = {{"key", "value"}};
    json j = create_success_response(data);

    EXPECT_EQ(j["status"], "ok");
    EXPECT_TRUE(j.contains("data"));
    EXPECT_TRUE(j.contains("request_id"));
    EXPECT_TRUE(j.contains("timestamp"));
    EXPECT_EQ(j["data"]["key"], "value");
}

TEST(JsonEnvelopeTest, CreateErrorResponseHasRequiredFields) {
    json j = create_error_response("TEST_ERROR", "Something went wrong");

    EXPECT_EQ(j["status"], "error");
    EXPECT_TRUE(j.contains("error"));
    EXPECT_TRUE(j.contains("request_id"));
    EXPECT_TRUE(j.contains("timestamp"));
    EXPECT_EQ(j["error"]["code"], "TEST_ERROR");
    EXPECT_EQ(j["error"]["message"], "Something went wrong");
}

TEST(JsonEnvelopeTest, RequestIdIsUuidFormat) {
    json j = create_success_response(json::object());

    std::string request_id = j["request_id"];
    // UUID v4 format: 8-4-4-4-12 hex chars
    EXPECT_EQ(request_id.size(), 36);
    EXPECT_EQ(request_id[8], '-');
    EXPECT_EQ(request_id[13], '-');
    EXPECT_EQ(request_id[18], '-');
    EXPECT_EQ(request_id[23], '-');
}

TEST(JsonEnvelopeTest, TimestampIsISO8601) {
    json j = create_success_response(json::object());

    std::string ts = j["timestamp"];
    // Should contain 'T' separator and end with 'Z'
    EXPECT_NE(ts.find('T'), std::string::npos);
    EXPECT_EQ(ts.back(), 'Z');
}

TEST(JsonEnvelopeTest, SuccessResponseDataCanBeArray) {
    json data = json::array({1, 2, 3});
    json j = create_success_response(data);

    EXPECT_TRUE(j["data"].is_array());
    EXPECT_EQ(j["data"].size(), 3);
}

TEST(JsonEnvelopeTest, SuccessResponseDataCanBeNull) {
    json j = create_success_response(nullptr);

    // When data is null, create_response_envelope skips the "data" key
    EXPECT_FALSE(j.contains("data"));
}

// ============================================================================
// Format Timestamp Tests
// ============================================================================

TEST(FormatTimestampTest, ReturnsNonEmptyString) {
    std::string ts = format_timestamp(std::chrono::system_clock::now());
    EXPECT_FALSE(ts.empty());
}

TEST(FormatTimestampTest, ContainsMilliseconds) {
    std::string ts = format_timestamp(std::chrono::system_clock::now());
    // ISO 8601 with ms: "2024-01-01T00:00:00.000Z"
    auto dot_pos = ts.rfind('.');
    auto z_pos = ts.rfind('Z');
    EXPECT_NE(dot_pos, std::string::npos);
    EXPECT_NE(z_pos, std::string::npos);
    EXPECT_LT(dot_pos, z_pos);
}

// ============================================================================
// Policy Rule ID Validation Tests
// ============================================================================

TEST(PolicyRuleIdTest, ValidIds) {
    EXPECT_TRUE(policy::is_valid_rule_id("allow-admins"));
    EXPECT_TRUE(policy::is_valid_rule_id("deny-guests-123"));
    EXPECT_TRUE(policy::is_valid_rule_id("abc123"));
    EXPECT_TRUE(policy::is_valid_rule_id("a"));
}

TEST(PolicyRuleIdTest, InvalidIds) {
    EXPECT_FALSE(policy::is_valid_rule_id(""));
    EXPECT_FALSE(policy::is_valid_rule_id("rule with spaces"));
    EXPECT_FALSE(policy::is_valid_rule_id("rule/with/slashes"));
    EXPECT_FALSE(policy::is_valid_rule_id("rule_with_underscores"));
}
