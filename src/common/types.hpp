#pragma once

#include <string>
#include <vector>
#include <chrono>
#include <optional>
#include <cstdint>

namespace zatnett {
    // ============================================================================
    // Type aliases for clarity
    // ============================================================================

    using Clock = std::chrono::system_clock;
    using TimePoint = std::chrono::system_clock::time_point;
    using Duration = std::chrono::seconds;

    // ============================================================================
    // IP Address representation
    // ============================================================================

    /**
 * @brief Simple IP address representation (IPv4 or IPv6)
 */
    struct IPAddress {
        std::string address; // String representation (e.g., "192.168.1.1" or "::1")
        bool is_ipv6;

        IPAddress() : is_ipv6(false) {
        }

        explicit IPAddress(std::string addr, bool ipv6 = false)
            : address(std::move(addr)), is_ipv6(ipv6) {
        }

        bool operator==(const IPAddress &other) const {
            return address == other.address;
        }

        bool operator!=(const IPAddress &other) const {
            return !(*this == other);
        }
    };

    // ============================================================================
    // Identity structure
    // ============================================================================

    /**
 * @brief Represents an authenticated user/device identity
 *
 * This is extracted from validated OIDC tokens and embedded
 * in client certificates as the Subject Alternative Name (SAN).
 */
    struct Identity {
        std::string sub; ///< Subject identifier (primary key)
        std::string email; ///< User email address
        bool email_verified{false}; ///< Whether email is verified
        std::string name; ///< Full name
        std::vector<std::string> groups; ///< Group memberships
        std::string preferred_username; ///< Display name

        // Token metadata
        TimePoint token_expiry; ///< When the OIDC token expires
        TimePoint authenticated_at; ///< When authentication occurred

        // Optional attributes
        std::optional<std::string> tenant_id; ///< Multi-tenant support
        std::optional<std::string> device_id; ///< Device identifier

        Identity() = default;

        /**
     * @brief Check if identity has a specific group
     */
        bool has_group(const std::string &group) const {
            return std::find(groups.begin(), groups.end(), group) != groups.end();
        }

        /**
     * @brief Get identity URI for certificate SAN
     *
     * Format: "zatnett://identity/{sub}"
     */
        std::string to_uri() const {
            return "zatnett://identity/" + sub;
        }

        bool operator==(const Identity &other) const {
            return sub == other.sub;
        }

        bool operator!=(const Identity &other) const {
            return !(*this == other);
        }
    };

    // ============================================================================
    // Target service representation
    // ============================================================================

    /**
 * @brief Represents a target backend service
 */
    struct TargetService {
        std::string name; ///< Service name (e.g., "api-server")
        std::string host; ///< Hostname or IP
        uint16_t port; ///< Port number

        TargetService() : port(0) {
        }

        TargetService(std::string n, std::string h, uint16_t p)
            : name(std::move(n)), host(std::move(h)), port(p) {
        }

        /**
     * @brief Get address string (host:port)
     */
        std::string to_string() const {
            return host + ":" + std::to_string(port);
        }

        bool operator==(const TargetService &other) const {
            return name == other.name && host == other.host && port == other.port;
        }

        bool operator!=(const TargetService &other) const {
            return !(*this == other);
        }
    };

    // ============================================================================
    // Session identifiers
    // ============================================================================

    /**
 * @brief Unique session identifier (128-bit)
 */
    struct SessionId {
        uint64_t high;
        uint64_t low;

        SessionId() : high(0), low(0) {
        }

        SessionId(uint64_t h, uint64_t l) : high(h), low(l) {
        }

        /**
     * @brief Convert to string representation (hex)
     */
        std::string to_string() const;

        /**
     * @brief Parse from string representation
     */
        static std::optional<SessionId> from_string(const std::string &str);

        bool operator==(const SessionId &other) const {
            return high == other.high && low == other.low;
        }

        bool operator!=(const SessionId &other) const {
            return !(*this == other);
        }

        bool operator<(const SessionId &other) const {
            return (high < other.high) || (high == other.high && low < other.low);
        }
    };

    // ============================================================================
    // Certificate serial number
    // ============================================================================

    /**
 * @brief Certificate serial number wrapper
 */
    struct CertificateSerial {
        std::vector<uint8_t> bytes; // Variable-length serial number

        CertificateSerial() = default;

        explicit CertificateSerial(std::vector<uint8_t> data)
            : bytes(std::move(data)) {
        }

        /**
     * @brief Convert to hex string
     */
        std::string to_hex() const;

        /**
     * @brief Parse from hex string
     */
        static std::optional<CertificateSerial> from_hex(const std::string &hex);

        bool operator==(const CertificateSerial &other) const {
            return bytes == other.bytes;
        }

        bool operator!=(const CertificateSerial &other) const {
            return !(*this == other);
        }
    };

    // ============================================================================
    // Connection statistics
    // ============================================================================

    /**
 * @brief Statistics for a session or connection
 */
    struct ConnectionStats {
        uint64_t bytes_sent{0};
        uint64_t bytes_received{0};
        uint64_t packets_sent{0};
        uint64_t packets_received{0};
        TimePoint start_time;
        TimePoint last_activity;

        ConnectionStats() {
            start_time = Clock::now();
            last_activity = start_time;
        }

        /**
     * @brief Get session duration
     */
        Duration duration() const {
            return std::chrono::duration_cast<Duration>(Clock::now() - start_time);
        }

        /**
     * @brief Get idle time
     */
        Duration idle_time() const {
            return std::chrono::duration_cast<Duration>(Clock::now() - last_activity);
        }

        void update_sent(size_t bytes) {
            bytes_sent += bytes;
            ++packets_sent;
            last_activity = Clock::now();
        }

        void update_received(size_t bytes) {
            bytes_received += bytes;
            ++packets_received;
            last_activity = Clock::now();
        }
    };
} // namespace zatnett