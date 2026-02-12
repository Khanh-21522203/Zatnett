#include <gtest/gtest.h>
#include "common/result.hpp"
#include "common/error.hpp"

using namespace zatnett;

// Test successful Result
TEST(ResultTest, SuccessCase) {
    auto result = make_result<int>(42);

    EXPECT_TRUE(result.has_value());
    EXPECT_EQ(*result, 42);
}

// Test error Result
TEST(ResultTest, ErrorCase) {
    auto result = make_error<int>(Error{
        ErrorCode::InvalidArgument,
        "test error"
    });

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::InvalidArgument);
    EXPECT_EQ(result.error().message, "test error");
}

// Test void Result
TEST(ResultTest, VoidResult) {
    auto success = make_void_result();
    EXPECT_TRUE(success.has_value());

    auto error = make_void_error(Error{ErrorCode::Unknown, "error"});
    EXPECT_FALSE(error.has_value());
}

// Test Result with complex type
TEST(ResultTest, ComplexType) {
    struct Data {
        int value;
        std::string name;
    };

    auto result = make_result<Data>(Data{42, "test"});

    EXPECT_TRUE(result.has_value());
    EXPECT_EQ(result->value, 42);
    EXPECT_EQ(result->name, "test");
}

// Test unwrap_or
TEST(ResultTest, UnwrapOr) {
    auto success = make_result<int>(42);
    EXPECT_EQ(unwrap_or(success, 0), 42);

    auto error = make_error<int>(Error{ErrorCode::Unknown, "error"});
    EXPECT_EQ(unwrap_or(error, 0), 0);
}

// Test map_result
TEST(ResultTest, MapResult) {
    auto result = make_result<int>(42);
    auto mapped = map_result<int, std::string>(result, [](int n) {
        return std::to_string(n);
    });

    EXPECT_TRUE(mapped.has_value());
    EXPECT_EQ(*mapped, "42");
}

// Test error propagation
TEST(ResultTest, ErrorPropagation) {
    auto failing_function = []() -> Result<int> {
        return std::unexpected(Error{ErrorCode::NotFound, "not found"});
    };

    auto calling_function = [&]() -> Result<int> {
        auto result = failing_function();
        if (!result.has_value()) {
            return std::unexpected(result.error());
        }
        return *result * 2;
    };

    auto result = calling_function();
    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::NotFound);
}

// Test macros
TEST(ResultTest, Macros) {
    auto result = make_result<int>(42);

    EXPECT_TRUE(ZATNETT_HAS_VALUE(result));
    EXPECT_EQ(ZATNETT_VALUE(result), 42);
}
