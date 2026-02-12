#include <gtest/gtest.h>
#include "common/error.hpp"

using namespace zatnett;

// Test Error construction
TEST(ErrorTest, Construction) {
    Error error{ErrorCode::InvalidArgument, "test message"};

    EXPECT_EQ(error.code, ErrorCode::InvalidArgument);
    EXPECT_EQ(error.message, "test message");
    EXPECT_TRUE(error.context.empty());
}

// Test Error with context
TEST(ErrorTest, ConstructionWithContext) {
    Error error{ErrorCode::NotFound, "item not found", "file.cpp:42"};

    EXPECT_EQ(error.code, ErrorCode::NotFound);
    EXPECT_EQ(error.message, "item not found");
    EXPECT_EQ(error.context, "file.cpp:42");
}

// Test Error boolean operator
TEST(ErrorTest, BooleanOperator) {
    Error success{ErrorCode::Success, ""};
    Error error{ErrorCode::Unknown, "error"};

    EXPECT_FALSE(static_cast<bool>(success));
    EXPECT_TRUE(static_cast<bool>(error));
}

// Test Error to_string
TEST(ErrorTest, ToString) {
    Error error{ErrorCode::InvalidArgument, "bad argument", "test.cpp:10"};
    std::string str = error.to_string();

    EXPECT_TRUE(str.find("InvalidArgument") != std::string::npos);
    EXPECT_TRUE(str.find("bad argument") != std::string::npos);
    EXPECT_TRUE(str.find("test.cpp:10") != std::string::npos);
}

// Test Error category
TEST(ErrorTest, Category) {
    Error general{ErrorCode::Unknown, ""};
    Error config{ErrorCode::ConfigLoadFailed, ""};
    Error crypto{ErrorCode::CryptoInitializationFailed, ""};
    Error identity{ErrorCode::TokenInvalid, ""};
    Error policy{ErrorCode::PolicyDenied, ""};

    EXPECT_STREQ(general.category(), "General");
    EXPECT_STREQ(config.category(), "Configuration");
    EXPECT_STREQ(crypto.category(), "Crypto");
    EXPECT_STREQ(identity.category(), "Identity");
    EXPECT_STREQ(policy.category(), "Policy");
}

// Test Error code_name
TEST(ErrorTest, CodeName) {
    Error error1{ErrorCode::Success, ""};
    EXPECT_STREQ(error1.code_name(), "Success");

    Error error2{ErrorCode::InvalidArgument, ""};
    EXPECT_STREQ(error2.code_name(), "InvalidArgument");

    Error error3{ErrorCode::TokenExpired, ""};
    EXPECT_STREQ(error3.code_name(), "TokenExpired");
}

// Test ZATNETT_ERROR macro
TEST(ErrorTest, Macro) {
    auto error = ZATNETT_ERROR(ErrorCode::NotFound, "item missing");

    EXPECT_EQ(error.code, ErrorCode::NotFound);
    EXPECT_EQ(error.message, "item missing");
    EXPECT_FALSE(error.context.empty());  // Should contain file:line
}

// Test ZATNETT_ERROR_CTX macro
TEST(ErrorTest, MacroWithContext) {
    auto error = ZATNETT_ERROR_CTX(ErrorCode::IOError, "read failed", "config.yaml");

    EXPECT_EQ(error.code, ErrorCode::IOError);
    EXPECT_EQ(error.message, "read failed");
    EXPECT_TRUE(error.context.find("config.yaml") != std::string::npos);
}

// Test all error code ranges
TEST(ErrorTest, ErrorCodeRanges) {
    // General errors (1-99)
    EXPECT_GE(static_cast<int>(ErrorCode::Unknown), 1);
    EXPECT_LE(static_cast<int>(ErrorCode::InternalError), 99);

    // Configuration errors (100-199)
    EXPECT_GE(static_cast<int>(ErrorCode::ConfigLoadFailed), 100);
    EXPECT_LE(static_cast<int>(ErrorCode::ConfigHotReloadFailed), 199);

    // Crypto errors (200-299)
    EXPECT_GE(static_cast<int>(ErrorCode::CryptoInitializationFailed), 200);
    EXPECT_LE(static_cast<int>(ErrorCode::RootKeyDecryptionFailed), 299);

    // Identity errors (300-399)
    EXPECT_GE(static_cast<int>(ErrorCode::TokenInvalid), 300);
    EXPECT_LE(static_cast<int>(ErrorCode::AuthenticationFailed), 399);

    // Policy errors (400-499)
    EXPECT_GE(static_cast<int>(ErrorCode::PolicyLoadFailed), 400);
    EXPECT_LE(static_cast<int>(ErrorCode::PolicyNoMatchingRule), 499);

    // Session errors (500-599)
    EXPECT_GE(static_cast<int>(ErrorCode::SessionNotFound), 500);
    EXPECT_LE(static_cast<int>(ErrorCode::SessionRevalidationFailed), 599);

    // Network errors (600-699)
    EXPECT_GE(static_cast<int>(ErrorCode::TunnelEstablishmentFailed), 600);
    EXPECT_LE(static_cast<int>(ErrorCode::BackendUnreachable), 699);
}
