#pragma once

#include "error.hpp"
#include <expected>
#include <variant>
#include <utility>
#include <type_traits>

namespace zatnett {
    /**
 * @brief Result type using C++23 std::expected
 *
 * This is the primary error handling mechanism in Zatnett.
 * All functions that can fail should return Result<T, Error>.
 *
 * Usage:
 *   Result<int> divide(int a, int b) {
 *       if (b == 0) {
 *           return std::unexpected(Error{ErrorCode::InvalidArgument, "division by zero"});
 *       }
 *       return a / b;
 *   }
 *
 *   auto result = divide(10, 2);
 *   if (result.has_value()) {
 *       std::cout << *result << std::endl;
 *   } else {
 *       std::cerr << result.error().message << std::endl;
 *   }
 */
    template<typename T>
    using Result = std::expected<T, Error>;

    /**
 * @brief Specialization for void return type
 */
    using VoidResult = std::expected<void, Error>;

    /**
 * @brief Helper to create a successful Result
 */
    template<typename T, typename... Args>
    Result<T> make_result(Args &&... args) {
        return Result<T>{std::in_place, std::forward<Args>(args)...};
    }

    /**
 * @brief Helper to create an error Result
 */
    template<typename T>
    Result<T> make_error(Error error) {
        return Result<T>{std::unexpected{std::move(error)}};
    }

    /**
 * @brief Helper to create a successful void Result
 */
    inline VoidResult make_void_result() {
        return VoidResult{};
    }

    /**
 * @brief Helper to create an error void Result
 */
    inline VoidResult make_void_error(Error error) {
        return VoidResult{std::unexpected{std::move(error)}};
    }

    /**
 * @brief Macro to create an error Result with automatic file/line context
 */
#define ZATNETT_UNEXPECTED(code, message) \
    std::unexpected(ZATNETT_ERROR(code, message))

    /**
 * @brief Macro to create an error Result with custom context
 */
#define ZATNETT_UNEXPECTED_CTX(code, message, ctx) \
    std::unexpected(ZATNETT_ERROR_CTX(code, message, ctx))

    /**
 * @brief Helper macros for common Result operations
 */

    // Check if result has value
#define ZATNETT_HAS_VALUE(result) ((result).has_value())

    // Get value or return error (for propagating errors)
#define ZATNETT_TRY(result) \
    if (!ZATNETT_HAS_VALUE(result)) { \
        return std::unexpected((result).error()); \
    }

    // Get value (unsafe - only use after checking has_value())
#define ZATNETT_VALUE(result) (*(result))

    // Get error (only valid if !has_value())
#define ZATNETT_ERROR_REF(result) ((result).error())

    /**
 * @brief Helper to unwrap a Result or return a default value on error
 */
    template<typename T>
    T unwrap_or(Result<T> result, T default_value) {
        if (result.has_value()) {
            return std::move(*result);
        }
        return default_value;
    }

    /**
 * @brief Helper to map a Result<T> to Result<U>
 */
    template<typename T, typename U, typename F>
    Result<U> map_result(Result<T> result, F &&f) {
        if (result.has_value()) {
            return f(std::move(*result));
        }
        return std::unexpected(result.error());
    }
} // namespace zatnett