#include "wire_protocol.hpp"
#include "common/logging.hpp"
#include <cstring>
#include <arpa/inet.h>  // For htonl/ntohl

namespace zatnett {
    namespace wire {
        // ============================================================================
        // Helper Functions
        // ============================================================================

        /**
 * @brief Write uint32_t in big-endian (network byte order)
 */
        static void write_be32(uint8_t *buf, uint32_t value) {
            uint32_t be = htonl(value);
            std::memcpy(buf, &be, sizeof(be));
        }

        /**
 * @brief Read uint32_t from big-endian
 */
        static uint32_t read_be32(const uint8_t *buf) {
            uint32_t be;
            std::memcpy(&be, buf, sizeof(be));
            return ntohl(be);
        }

        /**
 * @brief Write uint64_t in big-endian
 */
        static void write_be64(uint8_t *buf, uint64_t value) {
            uint32_t high = htonl(static_cast<uint32_t>(value >> 32));
            uint32_t low = htonl(static_cast<uint32_t>(value & 0xFFFFFFFF));
            std::memcpy(buf, &high, sizeof(high));
            std::memcpy(buf + 4, &low, sizeof(low));
        }

        /**
 * @brief Read uint64_t from big-endian
 */
        static uint64_t read_be64(const uint8_t *buf) {
            uint32_t high, low;
            std::memcpy(&high, buf, sizeof(high));
            std::memcpy(&low, buf + 4, sizeof(low));
            return (static_cast<uint64_t>(ntohl(high)) << 32) | ntohl(low);
        }

        /**
 * @brief Write uint16_t in big-endian
 */
        static void write_be16(uint8_t *buf, uint16_t value) {
            uint16_t be = htons(value);
            std::memcpy(buf, &be, sizeof(be));
        }

        /**
 * @brief Read uint16_t from big-endian
 */
        static uint16_t read_be16(const uint8_t *buf) {
            uint16_t be;
            std::memcpy(&be, buf, sizeof(be));
            return ntohs(be);
        }

        /**
 * @brief Write a length-prefixed string (2-byte length prefix)
 */
        static void write_lp_string(std::vector<uint8_t> &buf, const std::string &str) {
            size_t len = std::min(str.size(), static_cast<size_t>(UINT16_MAX));
            buf.push_back(static_cast<uint8_t>(len >> 8));
            buf.push_back(static_cast<uint8_t>(len & 0xFF));
            buf.insert(buf.end(), str.begin(), str.begin() + len);
        }

        /**
 * @brief Read a length-prefixed string
 */
        static std::string read_lp_string(std::span<const uint8_t> &payload) {
            if (payload.size() < 2) {
                return "";
            }
            uint16_t len = read_be16(payload.data());
            payload = payload.subspan(2);

            if (payload.size() < len) {
                len = static_cast<uint16_t>(payload.size());
            }

            std::string result(reinterpret_cast<const char *>(payload.data()), len);
            payload = payload.subspan(len);
            return result;
        }

        // ============================================================================
        // ConnectMessage Implementation
        // ============================================================================

        std::vector<uint8_t> ConnectMessage::serialize() const {
            std::vector<uint8_t> payload;

            // Write service (length-prefixed)
            write_lp_string(payload, service);

            // Write host (length-prefixed)
            write_lp_string(payload, host);

            // Write port (2 bytes)
            uint8_t port_buf[2];
            write_be16(port_buf, port);
            payload.insert(payload.end(), port_buf, port_buf + 2);

            // Build full message
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));
            uint8_t len_buf[4];
            write_be32(len_buf, static_cast<uint32_t>(payload.size()));
            message.insert(message.end(), len_buf, len_buf + 4);
            message.insert(message.end(), payload.begin(), payload.end());

            return message;
        }

        size_t ConnectMessage::payload_size() const {
            // 2 + service.size() + 2 + host.size() + 2
            return 2 + std::min(service.size(), static_cast<size_t>(UINT16_MAX)) +
                   2 + std::min(host.size(), static_cast<size_t>(UINT16_MAX)) + 2;
        }

        Result<std::unique_ptr<ConnectMessage> > ConnectMessage::parse(std::span<const uint8_t> payload) {
            if (payload.size() < 6) {
                // Minimum: 2 + 0 + 2 + 0 + 2
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "CONNECT payload too short",
                    "ConnectMessage::parse"
                });
            }

            auto msg = std::make_unique<ConnectMessage>();

            auto remaining = payload;
            msg->service = read_lp_string(remaining);
            msg->host = read_lp_string(remaining);

            if (remaining.size() < 2) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "CONNECT payload missing port",
                    "ConnectMessage::parse"
                });
            }
            msg->port = read_be16(remaining.data());

            return msg;
        }

        // ============================================================================
        // ConnectOkMessage Implementation
        // ============================================================================

        std::vector<uint8_t> ConnectOkMessage::serialize() const {
            std::vector<uint8_t> payload;

            // Write session_id (length-prefixed)
            write_lp_string(payload, session_id);

            // Build full message
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));
            uint8_t len_buf[4];
            write_be32(len_buf, static_cast<uint32_t>(payload.size()));
            message.insert(message.end(), len_buf, len_buf + 4);
            message.insert(message.end(), payload.begin(), payload.end());

            return message;
        }

        size_t ConnectOkMessage::payload_size() const {
            return 2 + std::min(session_id.size(), static_cast<size_t>(UINT16_MAX));
        }

        Result<std::unique_ptr<ConnectOkMessage> > ConnectOkMessage::parse(std::span<const uint8_t> payload) {
            if (payload.size() < 2) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "CONNECT_OK payload too short",
                    "ConnectOkMessage::parse"
                });
            }

            auto msg = std::make_unique<ConnectOkMessage>();
            auto remaining = payload;
            msg->session_id = read_lp_string(remaining);

            return msg;
        }

        // ============================================================================
        // DenyMessage Implementation
        // ============================================================================

        std::vector<uint8_t> DenyMessage::serialize() const {
            std::vector<uint8_t> payload;

            // Write error code (4 bytes)
            uint8_t code_buf[4];
            write_be32(code_buf, static_cast<uint32_t>(code));
            payload.insert(payload.end(), code_buf, code_buf + 4);

            // Write reason (length-prefixed)
            write_lp_string(payload, reason);

            // Build full message
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));
            uint8_t len_buf[4];
            write_be32(len_buf, static_cast<uint32_t>(payload.size()));
            message.insert(message.end(), len_buf, len_buf + 4);
            message.insert(message.end(), payload.begin(), payload.end());

            return message;
        }

        size_t DenyMessage::payload_size() const {
            return 4 + 2 + std::min(reason.size(), static_cast<size_t>(UINT16_MAX));
        }

        Result<std::unique_ptr<DenyMessage> > DenyMessage::parse(std::span<const uint8_t> payload) {
            if (payload.size() < 6) {
                // 4 (code) + 2 (min reason length)
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "DENY payload too short",
                    "DenyMessage::parse"
                });
            }

            auto msg = std::make_unique<DenyMessage>();

            msg->code = static_cast<wire::ErrorCode>(read_be32(payload.data()));
            auto remaining = payload.subspan(4);
            msg->reason = read_lp_string(remaining);

            return msg;
        }

        // ============================================================================
        // DataMessage Implementation
        // ============================================================================

        std::vector<uint8_t> DataMessage::serialize() const {
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));

            uint8_t len_buf[4];
            write_be32(len_buf, static_cast<uint32_t>(data.size()));
            message.insert(message.end(), len_buf, len_buf + 4);
            message.insert(message.end(), data.begin(), data.end());

            return message;
        }

        Result<std::unique_ptr<DataMessage> > DataMessage::parse(std::span<const uint8_t> payload) {
            auto msg = std::make_unique<DataMessage>();
            msg->data.assign(payload.begin(), payload.end());
            return msg;
        }

        // ============================================================================
        // PingMessage Implementation
        // ============================================================================

        std::vector<uint8_t> PingMessage::serialize() const {
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));

            uint8_t len_buf[4];
            write_be32(len_buf, 8); // Payload is always 8 bytes
            message.insert(message.end(), len_buf, len_buf + 4);

            uint8_t ts_buf[8];
            write_be64(ts_buf, timestamp);
            message.insert(message.end(), ts_buf, ts_buf + 8);

            return message;
        }

        Result<std::unique_ptr<PingMessage> > PingMessage::parse(std::span<const uint8_t> payload) {
            if (payload.size() < 8) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "PING payload too short",
                    "PingMessage::parse"
                });
            }

            auto msg = std::make_unique<PingMessage>();
            msg->timestamp = read_be64(payload.data());
            return msg;
        }

        // ============================================================================
        // PongMessage Implementation
        // ============================================================================

        std::vector<uint8_t> PongMessage::serialize() const {
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));

            uint8_t len_buf[4];
            write_be32(len_buf, 8); // Payload is always 8 bytes
            message.insert(message.end(), len_buf, len_buf + 4);

            uint8_t ts_buf[8];
            write_be64(ts_buf, timestamp);
            message.insert(message.end(), ts_buf, ts_buf + 8);

            return message;
        }

        Result<std::unique_ptr<PongMessage> > PongMessage::parse(std::span<const uint8_t> payload) {
            if (payload.size() < 8) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "PONG payload too short",
                    "PongMessage::parse"
                });
            }

            auto msg = std::make_unique<PongMessage>();
            msg->timestamp = read_be64(payload.data());
            return msg;
        }

        // ============================================================================
        // TerminateMessage Implementation
        // ============================================================================

        std::vector<uint8_t> TerminateMessage::serialize() const {
            std::vector<uint8_t> payload;

            // Write reason (length-prefixed)
            write_lp_string(payload, reason);

            // Build full message
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));
            uint8_t len_buf[4];
            write_be32(len_buf, static_cast<uint32_t>(payload.size()));
            message.insert(message.end(), len_buf, len_buf + 4);
            message.insert(message.end(), payload.begin(), payload.end());

            return message;
        }

        size_t TerminateMessage::payload_size() const {
            return 2 + std::min(reason.size(), static_cast<size_t>(UINT16_MAX));
        }

        Result<std::unique_ptr<TerminateMessage> > TerminateMessage::parse(std::span<const uint8_t> payload) {
            if (payload.size() < 2) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "TERMINATE payload too short",
                    "TerminateMessage::parse"
                });
            }

            auto msg = std::make_unique<TerminateMessage>();
            auto remaining = payload;
            msg->reason = read_lp_string(remaining);

            return msg;
        }

        // ============================================================================
        // DisconnectMessage Implementation
        // ============================================================================

        std::vector<uint8_t> DisconnectMessage::serialize() const {
            std::vector<uint8_t> payload;

            // Write session_id (length-prefixed)
            write_lp_string(payload, session_id);

            // Build full message
            std::vector<uint8_t> message;
            message.push_back(static_cast<uint8_t>(type));
            uint8_t len_buf[4];
            write_be32(len_buf, static_cast<uint32_t>(payload.size()));
            message.insert(message.end(), len_buf, len_buf + 4);
            message.insert(message.end(), payload.begin(), payload.end());

            return message;
        }

        size_t DisconnectMessage::payload_size() const {
            return 2 + std::min(session_id.size(), static_cast<size_t>(UINT16_MAX));
        }

        Result<std::unique_ptr<DisconnectMessage> > DisconnectMessage::parse(std::span<const uint8_t> payload) {
            if (payload.size() < 2) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "DISCONNECT payload too short",
                    "DisconnectMessage::parse"
                });
            }

            auto msg = std::make_unique<DisconnectMessage>();
            auto remaining = payload;
            msg->session_id = read_lp_string(remaining);

            return msg;
        }

        // ============================================================================
        // Parser Functions
        // ============================================================================

        Result<MessageHeader> parse_header(std::span<const uint8_t> buffer) {
            if (buffer.size() < 5) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "Buffer too short for message header",
                    "wire::parse_header"
                });
            }

            MessageHeader header;
            header.type = static_cast<MessageType>(buffer[0]);
            header.length = read_be32(buffer.data() + 1);

            // Validate message type
            switch (header.type) {
                case MessageType::Connect:
                case MessageType::ConnectOk:
                case MessageType::Deny:
                case MessageType::Data:
                case MessageType::Ping:
                case MessageType::Pong:
                case MessageType::Terminate:
                case MessageType::Disconnect:
                    break;
                default:
                    return std::unexpected(Error{
                        zatnett::ErrorCode::InvalidTokenFormat,
                        "Invalid message type",
                        "wire::parse_header"
                    });
            }

            // Validate payload length
            if (header.length > MAX_PAYLOAD_SIZE) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "Payload exceeds maximum size",
                    "wire::parse_header"
                });
            }

            return header;
        }

        Result<std::unique_ptr<Message> > parse_message(std::span<const uint8_t> buffer) {
            auto header_result = parse_header(buffer);
            if (!header_result.has_value()) {
                return std::unexpected(header_result.error());
            }

            const auto &header = *header_result;

            // Check that buffer contains complete message
            if (buffer.size() < header.total_size()) {
                return std::unexpected(Error{
                    zatnett::ErrorCode::InvalidTokenFormat,
                    "Buffer does not contain complete message",
                    "wire::parse_message"
                });
            }

            // Extract payload
            auto payload = buffer.subspan(5, header.length);

            // Parse based on message type
            switch (header.type) {
                case MessageType::Connect:
                    return ConnectMessage::parse(payload);

                case MessageType::ConnectOk:
                    return ConnectOkMessage::parse(payload);

                case MessageType::Deny:
                    return DenyMessage::parse(payload);

                case MessageType::Data:
                    return DataMessage::parse(payload);

                case MessageType::Ping:
                    return PingMessage::parse(payload);

                case MessageType::Pong:
                    return PongMessage::parse(payload);

                case MessageType::Terminate:
                    return TerminateMessage::parse(payload);

                case MessageType::Disconnect:
                    return DisconnectMessage::parse(payload);

                default:
                    return std::unexpected(Error{
                        zatnett::ErrorCode::InvalidTokenFormat,
                        "Unknown message type",
                        "wire::parse_message"
                    });
            }
        }

        size_t get_message_size(std::span<const uint8_t> buffer) {
            if (buffer.size() < 5) {
                return 0;
            }

            MessageHeader header;
            header.type = static_cast<MessageType>(buffer[0]);
            header.length = read_be32(buffer.data() + 1);

            if (!header.is_valid()) {
                return 0;
            }

            return header.total_size();
        }
    } // namespace wire
} // namespace zatnett