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
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint32_t> dist(0, 0xFFFFFFFF);

        uint32_t a = dist(gen);
        uint32_t b = dist(gen);
        uint32_t c = dist(gen);
        uint32_t d = dist(gen);

        // Set version 4 bits
        b = (b & 0xFFFF0FFF) | 0x00004000;
        // Set variant bits
        c = (c & 0x3FFFFFFF) | 0x80000000;

        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        oss << std::setw(8) << a << "-";
        oss << std::setw(4) << (b >> 16) << "-";
        oss << std::setw(4) << (b & 0xFFFF) << "-";
        oss << std::setw(4) << (c >> 16) << "-";
        oss << std::setw(4) << (c & 0xFFFF);
        oss << std::setw(8) << d;

        return oss.str();
    }

    /**
     * @brief Format timestamp to ISO 8601 with milliseconds
     *
     * Formats a time_point to ISO 8601 string (UTC).
     */
    inline std::string format_timestamp(std::chrono::system_clock::time_point tp) {
        auto time_t_val = std::chrono::system_clock::to_time_t(tp);
        std::tm tm = *std::gmtime(&time_t_val);

        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      tp.time_since_epoch()) % 1000;

        char buf[32];
        std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);

        std::ostringstream oss;
        oss << buf << "." << std::setfill('0') << std::setw(3) << ms.count() << "Z";
        return oss.str();
    }

    /**
     * @brief Create standard API response envelope per API specification §1.3
     *
     * All responses follow:
     * {
     *   "status": "ok" | "error",
     *   "data": { ... },
     *   "error": { "code": "...", "message": "..." },
     *   "request_id": "uuid-v4",
     *   "timestamp": "ISO8601"
     * }
     */
    inline nlohmann::json create_response_envelope(
        const std::string &status,
        const nlohmann::json &data = nlohmann::json()
    ) {
        nlohmann::json response;
        response["status"] = status;

        if (!data.is_null()) {
            response["data"] = data;
        }

        response["request_id"] = generate_uuid();
        response["timestamp"] = format_timestamp(std::chrono::system_clock::now());

        return response;
    }

    /**
     * @brief Create success response with data
     */
    inline nlohmann::json create_success_response(const nlohmann::json &data) {
        return create_response_envelope("ok", data);
    }

    /**
     * @brief Create error response per API specification §1.4
     */
    inline nlohmann::json create_error_response(
        const std::string &error_code,
        const std::string &error_message
    ) {
        nlohmann::json response;
        response["status"] = "error";

        nlohmann::json error;
        error["code"] = error_code;
        error["message"] = error_message;
        response["error"] = error;

        response["request_id"] = generate_uuid();
        response["timestamp"] = format_timestamp(std::chrono::system_clock::now());

        return response;
    }
} // namespace zatnett
