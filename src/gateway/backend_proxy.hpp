#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "session/session.hpp"
#include "session/types.hpp"
#include "buffer_pool.hpp"
#include <string>
#include <memory>
#include <thread>
#include <atomic>
#include <functional>
#include <map>
#include <sys/epoll.h>

namespace zatnett {
    namespace gateway {
        /**
 * @brief Backend Proxy configuration per data-plane.md §4
 */
        struct BackendProxyConfig {
            int connect_timeout_seconds = 5;
            int read_timeout_ms = 30000; // 30 seconds
            int write_timeout_ms = 30000; // 30 seconds
            size_t buffer_size = BUFFER_SIZE; // 16 KB
        };

        /**
 * @brief Relay event types
 */
        enum class RelayEventType {
            DataSent, ///< Data sent to backend
            DataReceived, ///< Data received from backend
            ClientDisconnected, ///< Client disconnected
            BackendDisconnected, ///< Backend disconnected
            Error ///< Relay error
        };

        /**
 * @brief Relay event data
 */
        struct RelayEvent {
            RelayEventType type;
            SessionId session_id;
            size_t bytes{0};
            std::string error_message;
        };

        using RelayEventCallback = std::function<void(const RelayEvent &)>;

        /**
 * @brief Backend Proxy per data-plane.md §4
 *
 * Responsibilities:
 * - Backend TCP connection establishment
 * - Bidirectional data relay (client ↔ backend)
 * - Buffer management with backpressure
 * - Metrics collection (bytes transferred)
 *
 * The proxy uses epoll for efficient I/O multiplexing and
 * handles backpressure when one side is slower than the other.
 */
        class BackendProxy {
        public:
            /**
     * @brief Create a backend proxy
     *
     * @param config Configuration
     * @param buffer_pool Buffer pool for data relay
     */
            static Result<std::unique_ptr<BackendProxy> > create(
                const BackendProxyConfig &config,
                std::shared_ptr<BufferPool> buffer_pool
            );

            ~BackendProxy();

            // Non-copyable, non-movable
            BackendProxy(const BackendProxy &) = delete;

            BackendProxy &operator=(const BackendProxy &) = delete;

            // ========================================================================
            // Relay Control
            // ========================================================================

            /**
     * @brief Start relay for a session
     *
     * Registers the session's client and backend connections with epoll
     * and begins bidirectional data relay.
     *
     * @param session Session to relay (must have valid client and backend connections)
     * @return Result<void> Success or error
     */
            Result<void> start_relay(session::Session *session);

            /**
     * @brief Stop relay for a session
     *
     * @param session_id Session to stop
     */
            void stop_relay(const SessionId &session_id);

            /**
     * @brief Start the relay worker thread(s)
     *
     * @param num_workers Number of worker threads (default: CPU cores)
     */
            void start(int num_workers = 0);

            /**
     * @brief Stop all relay workers
     */
            void stop();

            // ========================================================================
            // Event Handling
            // ========================================================================

            /**
     * @brief Set callback for relay events
     */
            void set_event_callback(RelayEventCallback callback);

            // ========================================================================
            // Statistics
            // ========================================================================

            /**
     * @brief Get proxy statistics
     */
            struct Stats {
                uint64_t total_bytes_sent; // Client → Backend
                uint64_t total_bytes_received; // Backend → Client
                uint64_t active_relays;
                uint64_t total_relays_started;
                uint64_t total_relays_stopped;
                uint64_t relay_errors;
            };

            Stats get_stats() const;

        private:
            explicit BackendProxy(
                const BackendProxyConfig &config,
                std::shared_ptr<BufferPool> buffer_pool
            );

            /**
     * @brief Worker thread main loop
     */
            void worker_loop(int worker_id);

            /**
     * @brief Handle epoll event for a session
     */
            void handle_event(session::Session *session, uint32_t events);

            /**
     * @brief Relay data from client to backend
     */
            void relay_client_to_backend(session::Session *session);

            /**
     * @brief Relay data from backend to client
     */
            void relay_backend_to_client(session::Session *session);

            /**
     * @brief Handle backpressure when write would block
     */
            void handle_backpressure(session::Session *session, bool client_side);

            /**
     * @brief Emit relay event
     */
            void emit_event(const RelayEvent &event);

            // Configuration
            BackendProxyConfig config_;
            std::shared_ptr<BufferPool> buffer_pool_;

            // Worker threads
            std::vector<std::thread> worker_threads_;
            std::vector<int> epoll_fds_; // One epoll fd per worker
            std::atomic<bool> running_{false};

            // Session tracking (for epoll event data)
            std::map<int, session::Session *> fd_to_session_;
            std::mutex session_map_mutex_;

            // Callbacks
            RelayEventCallback on_event_;

            // Statistics
            std::atomic<uint64_t> total_bytes_sent_{0};
            std::atomic<uint64_t> total_bytes_received_{0};
            std::atomic<uint64_t> active_relays_{0};
            std::atomic<uint64_t> total_relays_started_{0};
            std::atomic<uint64_t> total_relays_stopped_{0};
            std::atomic<uint64_t> relay_errors_{0};
        };
    } // namespace gateway
} // namespace zatnett