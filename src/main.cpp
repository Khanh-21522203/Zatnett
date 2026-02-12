#include <iostream>
#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "common/secure_string.hpp"
#include "common/logging.hpp"

using namespace zatnett;

// Test function that returns Result
Result<int> divide(int a, int b) {
    if (b == 0) {
        return std::unexpected(Error{
            ErrorCode::InvalidArgument,
            "division by zero",
            "main.cpp:divide()"
        });
    }
    return a / b;
}

// Test function that uses SecureString
void test_secure_string() {
    SecureString password("my_secret_password");

    ZATNETT_INFO("Testing SecureString (size: {})", password.size());

    if (password.constant_time_equals("my_secret_password")) {
        ZATNETT_DEBUG("SecureString comparison works correctly");
    }
}

int main() {
    // Initialize logger
    LoggerConfig log_config;
    log_config.name = "zatnett";
    log_config.level = LogLevel::Debug;
    log_config.json_format = false;  // Use human-readable format for demo
    log_config.stdout_enabled = true;
    Logger::init(log_config);

    ZATNETT_INFO("Zatnett Control Plane - Foundation Test");
    ZATNETT_INFO("========================================");

    // Test Result type
    ZATNETT_INFO("Testing Result<T> pattern...");
    auto result1 = divide(10, 2);
    if (result1.has_value()) {
        ZATNETT_INFO("10 / 2 = {}", *result1);
    }

    auto result2 = divide(10, 0);
    if (!result2.has_value()) {
        ZATNETT_LOG_ERROR("Division failed: {}", result2.error().to_string());
    }

    // Test Identity struct
    ZATNETT_INFO("Testing Identity struct...");
    Identity id;
    id.sub = "user-123";
    id.email = "user@example.com";
    id.groups = {"engineering", "admin"};
    id.preferred_username = "johndoe";

    ZATNETT_INFO("Identity: sub={}, email={}, groups={}",
                 id.sub, id.email, id.groups.size());
    ZATNETT_INFO("Identity URI: {}", id.to_uri());

    // Test SecureString
    ZATNETT_INFO("Testing SecureString...");
    test_secure_string();

    // Test SessionId
    ZATNETT_INFO("Testing SessionId...");
    SessionId sid(0x1234567890ABCDEF, 0xFEDCBA0987654321);
    ZATNETT_INFO("Session ID: {}", sid.to_string());

    // Test structured logging helpers
    log::auth_event("User authenticated", id.sub);
    log::policy_decision(id.sub, "/api/v1/users", "ALLOW", "rule-001");
    log::cert_event("Certificate issued", "0x123456", id.sub);

    ZATNETT_INFO("========================================");
    ZATNETT_INFO("Foundation test completed successfully!");

    // Cleanup
    Logger::shutdown();

    return 0;
}
