#include "common/types.hpp"
#include <sstream>
#include <iomanip>
#include <cstdint>

namespace zatnett {
    // ============================================================================
    // SessionId implementation
    // ============================================================================

    std::string SessionId::to_string() const {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        oss << std::setw(16) << high << std::setw(16) << low;
        return oss.str();
    }

    std::optional<SessionId> SessionId::from_string(const std::string &str) {
        if (str.length() != 32) {
            return std::nullopt;
        }

        try {
            uint64_t h = std::stoull(str.substr(0, 16), nullptr, 16);
            uint64_t l = std::stoull(str.substr(16, 16), nullptr, 16);
            return SessionId(h, l);
        } catch (...) {
            return std::nullopt;
        }
    }

    // ============================================================================
    // CertificateSerial implementation
    // ============================================================================

    std::string CertificateSerial::to_hex() const {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (uint8_t byte: bytes) {
            oss << std::setw(2) << static_cast<int>(byte);
        }
        return oss.str();
    }

    std::optional<CertificateSerial> CertificateSerial::from_hex(const std::string &hex) {
        if (hex.length() % 2 != 0) {
            return std::nullopt;
        }

        try {
            std::vector<uint8_t> bytes;
            bytes.reserve(hex.length() / 2);

            for (size_t i = 0; i < hex.length(); i += 2) {
                uint8_t byte = static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16));
                bytes.push_back(byte);
            }

            return CertificateSerial(std::move(bytes));
        } catch (...) {
            return std::nullopt;
        }
    }
} // namespace zatnett