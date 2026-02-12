#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include <cstdint>
#include <string>
#include <vector>
#include <optional>
#include <span>

namespace zatnett {
    namespace wire {
        /**
 * @brief Wire protocol message types per data-plane.md §3.4
 */
        enum class MessageType : uint8_t {
            Connect = 0x01, ///< Client → Gateway: { service, host, port }
            ConnectOk = 0x02, ///< Gateway → Client: { session_id }
            Deny = 0x03, ///< Gateway → Client: { reason, code }
            Data = 0x04, ///< Bidirectional: { raw bytes }
            Ping = 0x05, ///< Bidirectional: { timestamp }
            Pong = 0x06, ///< Bidirectional: { timestamp }
            Terminate = 0x07, ///< Gateway → Client: { reason }
            Disconnect = 0x08 ///< Client → Gateway: { session_id }
        };

        /**
 * @brief Get string name for message type
 */
        inline const char *message_type_name(MessageType type) {
            switch (type) {
                case MessageType::Connect: return "CONNECT";
                case MessageType::ConnectOk: return "CONNECT_OK";
                case MessageType::Deny: return "DENY";
                case MessageType::Data: return "DATA";
                case MessageType::Ping: return "PING";
                case MessageType::Pong: return "PONG";
                case MessageType::Terminate: return "TERMINATE";
                case MessageType::Disconnect: return "DISCONNECT";
            }
            return "UNKNOWN";
        }

        /**
 * @brief Wire protocol error codes for DENY messages
 */
        enum class ErrorCode : uint32_t {
            None = 0,
            BackendUnavailable = 1,
            PolicyDenied = 2,
            CapacityExceeded = 3,
            InvalidMessage = 4,
            SessionNotFound = 5,
            Unauthorized = 6,
            CertificateRequired = 7,
            RateLimited = 8,
            InternalError = 99
        };

        /**
 * @brief Maximum message payload size (64 KB per data-plane.md §3.4)
 */
        constexpr size_t MAX_PAYLOAD_SIZE = 64 * 1024;

        /**
 * @brief Maximum message size (header + payload)
 */
        constexpr size_t MAX_MESSAGE_SIZE = 1 + 4 + MAX_PAYLOAD_SIZE;

        /**
 * @brief Message header structure
 *
 * Format: Type (1B) | Length (4B, big-endian) | Payload (variable)
 */
        struct MessageHeader {
            MessageType type;
            uint32_t length; // Payload length

            /**
     * @brief Total message size including header
     */
            size_t total_size() const { return 1 + 4 + length; }

            /**
     * @brief Check if payload size is valid
     */
            bool is_valid() const { return length <= MAX_PAYLOAD_SIZE; }
        };

        /**
 * @brief Base message class
 */
        struct Message {
            MessageType type;

            explicit Message(MessageType t) : type(t) {
            }

            virtual ~Message() = default;

            /**
     * @brief Serialize message to bytes
     */
            virtual std::vector<uint8_t> serialize() const = 0;

            /**
     * @brief Get payload size
     */
            virtual size_t payload_size() const = 0;
        };

        /**
 * @brief CONNECT message from client
 *
 * Client → Gateway: Specifies target service to connect to.
 */
        struct ConnectMessage : Message {
            std::string service; ///< Service name (e.g., "database")
            std::string host; ///< Target hostname or IP
            uint16_t port; ///< Target port

            ConnectMessage() : Message(MessageType::Connect) {
            }

            ConnectMessage(std::string svc, std::string h, uint16_t p)
                : Message(MessageType::Connect), service(std::move(svc)), host(std::move(h)), port(p) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override;

            /**
     * @brief Parse from payload
     */
            static Result<std::unique_ptr<ConnectMessage> > parse(std::span<const uint8_t> payload);
        };

        /**
 * @brief CONNECT_OK response from gateway
 *
 * Gateway → Client: Confirms successful connection.
 */
        struct ConnectOkMessage : Message {
            std::string session_id; ///< Session ID (hex string)

            ConnectOkMessage() : Message(MessageType::ConnectOk) {
            }

            explicit ConnectOkMessage(std::string sid)
                : Message(MessageType::ConnectOk), session_id(std::move(sid)) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override;

            /**
     * @brief Parse from payload
     */
            static Result<std::unique_ptr<ConnectOkMessage> > parse(std::span<const uint8_t> payload);
        };

        /**
 * @brief DENY response from gateway
 *
 * Gateway → Client: Connection denied with reason.
 */
        struct DenyMessage : Message {
            std::string reason; ///< Human-readable reason
            wire::ErrorCode code; ///< Error code

            DenyMessage() : Message(MessageType::Deny), code(wire::ErrorCode::None) {
            }

            DenyMessage(std::string r, wire::ErrorCode c)
                : Message(MessageType::Deny), reason(std::move(r)), code(c) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override;

            /**
     * @brief Parse from payload
     */
            static Result<std::unique_ptr<DenyMessage> > parse(std::span<const uint8_t> payload);
        };

        /**
 * @brief DATA message for bidirectional data transfer
 *
 * Bidirectional: Carries raw application data through the tunnel.
 */
        struct DataMessage : Message {
            std::vector<uint8_t> data; ///< Raw payload bytes

            DataMessage() : Message(MessageType::Data) {
            }

            explicit DataMessage(std::vector<uint8_t> d)
                : Message(MessageType::Data), data(std::move(d)) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override { return data.size(); }

            /**
     * @brief Parse from payload (zero-copy view)
     */
            static Result<std::unique_ptr<DataMessage> > parse(std::span<const uint8_t> payload);
        };

        /**
 * @brief PING message for keepalive
 *
 * Bidirectional: Used for keepalive and latency measurement.
 */
        struct PingMessage : Message {
            uint64_t timestamp; ///< Unix timestamp (milliseconds)

            PingMessage() : Message(MessageType::Ping), timestamp(0) {
            }

            explicit PingMessage(uint64_t ts) : Message(MessageType::Ping), timestamp(ts) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override { return 8; }

            /**
     * @brief Parse from payload
     */
            static Result<std::unique_ptr<PingMessage> > parse(std::span<const uint8_t> payload);
        };

        /**
 * @brief PONG response to PING
 *
 * Bidirectional: Echoes back the timestamp from PING.
 */
        struct PongMessage : Message {
            uint64_t timestamp; ///< Echoed timestamp from PING

            PongMessage() : Message(MessageType::Pong), timestamp(0) {
            }

            explicit PongMessage(uint64_t ts) : Message(MessageType::Pong), timestamp(ts) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override { return 8; }

            /**
     * @brief Parse from payload
     */
            static Result<std::unique_ptr<PongMessage> > parse(std::span<const uint8_t> payload);
        };

        /**
 * @brief TERMINATE message from gateway
 *
 * Gateway → Client: Session is being terminated.
 */
        struct TerminateMessage : Message {
            std::string reason; ///< Human-readable termination reason

            TerminateMessage() : Message(MessageType::Terminate) {
            }

            explicit TerminateMessage(std::string r)
                : Message(MessageType::Terminate), reason(std::move(r)) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override;

            /**
     * @brief Parse from payload
     */
            static Result<std::unique_ptr<TerminateMessage> > parse(std::span<const uint8_t> payload);
        };

        /**
 * @brief DISCONNECT message from client
 *
 * Client → Gateway: Client is disconnecting gracefully.
 */
        struct DisconnectMessage : Message {
            std::string session_id; ///< Session being disconnected

            DisconnectMessage() : Message(MessageType::Disconnect) {
            }

            explicit DisconnectMessage(std::string sid)
                : Message(MessageType::Disconnect), session_id(std::move(sid)) {
            }

            std::vector<uint8_t> serialize() const override;

            size_t payload_size() const override;

            /**
     * @brief Parse from payload
     */
            static Result<std::unique_ptr<DisconnectMessage> > parse(std::span<const uint8_t> payload);
        };

        // ============================================================================
        // Message Parser
        // ============================================================================

        /**
 * @brief Parse message header from buffer
 *
 * @param buffer Raw bytes (at least 5 bytes)
 * @return Result<MessageHeader> Parsed header or error
 */
        Result<MessageHeader> parse_header(std::span<const uint8_t> buffer);

        /**
 * @brief Parse a complete message from buffer
 *
 * @param buffer Raw bytes containing complete message (header + payload)
 * @return Result<std::unique_ptr<Message>> Parsed message or error
 */
        Result<std::unique_ptr<Message> > parse_message(std::span<const uint8_t> buffer);

        /**
 * @brief Calculate total message size from header bytes
 *
 * @param buffer Raw header bytes (at least 5 bytes)
 * @return size_t Total message size (0 if invalid)
 */
        size_t get_message_size(std::span<const uint8_t> buffer);
    } // namespace wire
} // namespace zatnett