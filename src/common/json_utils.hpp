#pragma once

#include <string>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <random>

#include "nlohmann/json.hpp"

namespace zatnett {

/**
 * @brief Generate UUID v4
 *
 * Generates a random UUID v4 identifier for request tracking.
 */
inline std::string generate_uuid() {
    // Simple random UUID generation
    std::random_device rd;
    std::mt19937 gen(rd());

    std::uniform_int_distribution<uint32_t> dist(0, 0xFFFFFFFF);

    std::ostringstream oss;
    oss << std::hex << std::setw(8) << std::setfill('0') << dist(gen);
    oss << std::hex << std::setw(8) << std::setfill('0') << dist(gen);
    oss << "-";
    oss << std::hex << std::setw(8) << std::setfill('0') << dist(gen);
    oss << std::hex << std::setw(8) << std::setfill('0') << dist(gen);
    oss << std::hex << std::setw(8) << std::setfill('0') << dist(gen);
    oss << std::hex << std::setw(8) << std::setfill('0') << dist(gen);
    oss << std::hex << std::setw(8) << std::setfill('0') << dist(gen);

    return oss.str();
}

/**
 * @brief Format timestamp to ISO 8601
 *
 * Formats a time_point to ISO 8601 string (UTC).
 */
inline std::string format_timestamp(std::chrono::system_clock::time_point tp) {
    auto time_t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm = *std::gmtime(&time_t);

    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);

    return std::string(buf);
}

/**
 * @brief Create standard API response envelope
 *
 * Creates the standard JSON response envelope per API specification.
 */
inline nlohmann::json create_response_envelope(
    const std::string& status = "ok",
    const nlohmann::json& data = nullptr,
    const std::string& error_code = nullptr,
    const std::string& error_message = nullptr
) {
    nlohmann::json response;
    response["status"] = status;

    if (data != nullptr) {
        response["data"] = data;
    }

    if (error_code != nullptr) {
        nlohmann::json error;
        error["code"] = error_code;
        error["message"] = error_message;
        response["error"] = error;
    }

    response["request_id"] = generate_uuid();
    response["timestamp"] = format_timestamp(std::chrono::system_clock::now());

    return response;
}

/**
 * @brief Create success response with data
 *
 * Convenience function for successful responses with data.
 */
inline nlohmann::json create_success_response(
    const std::string& data_key,
    const nlohmann::json& data_value) {
    return create_response_envelope("ok", data_key, data_value);
}

/**
 * @brief Create error response
 *
 * Convenience function for error responses.
 */
inline nlohmann::json create_error_response(
    int http_status,
    const std::string& code,
    const std::string& message) {

    nlohmann::json error;
    error["code"] = code;
    error["message"] = message;

    return create_response_envelope("error", nullptr, nullptr, &error);
}

} // namespace zatnett
