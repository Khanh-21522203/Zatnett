#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include "buffer_pool.hpp"
#include "crypto/ca.hpp"
#include <string>
#include <memory>
#include <vector>
#include <thread>
#include <atomic>
#include <functional>
#include <map>
#include <queue>
#include <condition_variable>
#include <openssl/ssl.h>

namespace zatnett {
    namespace gateway {
        // Forward declarations
        class SessionEnforcer;

        /**
 * @brief Tunnel Listener configuration per data-plane.md §2
 */
        struct TunnelConfig {
            std::string listen_address = "0.0.0.0";
            uint16_t port = 8443;

            int max_connections = 10000; // Maximum concurrent connections
            int max_connections_per_ip = 100; // Maximum connections per source IP
            int accept_backlog = 1024; // Kernel accept backlog
            int handshake_timeout_seconds = 10; // TLS handshake timeout

            // TLS configuration
            std::string gateway_cert_path;
            std::string gateway_key_path;
            std::string ca_cert_path;
            std::vector<std::string> cipher_suites = {
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256"
            };
        };

        /**
 * @brief Client connection info extracted during handshake
 */
        struct ClientConnection {
            int fd; ///< Client socket file descriptor
            SSL *ssl; ///< SSL connection (owned by caller)
            std::string identity_uri; ///< Extracted identity from certificate SAN
            std::string source_ip; ///< Client source IP address
            std::string cert_pem; ///< Client certificate PEM (for revalidation)
        };

        /**
 * @brief Callback type for new authenticated connections
 */
        using NewConnectionCallback = std::function<void(ClientConnection &&)>;

        /**
 * @brief Tunnel Listener per data-plane.md §2
 *
 * Responsibilities:
 * - Socket management (bind, listen, accept)
 * - TLS 1.3 termination with mTLS
 * - Client certificate validation and CRL checking
 * - Identity extraction from certificate SAN
 * - Connection handoff to Session Enforcer
 *
 * Threading model:
 * - 1 acceptor thread (accepts connections and distributes to workers)
 * - N worker threads (handles TLS handshake and data relay)
 */
        class TunnelListener {
        public:
            /**
     * @brief Create a tunnel listener
     *
     * @param config Tunnel configuration
     * @param ca Certificate authority for client cert validation
     * @param buffer_pool Shared buffer pool for data relay
     */
            static Result<std::unique_ptr<TunnelListener> > create(
                const TunnelConfig &config,
                std::shared_ptr<crypto::CertificateAuthority> ca,
                std::shared_ptr<BufferPool> buffer_pool
            );

            ~TunnelListener();

            // Non-copyable, non-movable
            TunnelListener(const TunnelListener &) = delete;

            TunnelListener &operator=(const TunnelListener &) = delete;

            /**
     * @brief Set callback for new authenticated connections
     */
            void set_new_connection_callback(NewConnectionCallback callback);

            /**
     * @brief Start listening for connections
     *
     * @param num_workers Number of worker threads (default: CPU cores)
     * @return Result<void> Success or error
     */
            Result<void> start(int num_workers = 0);

            /**
     * @brief Stop listening and shutdown
     *
     * @param timeout_ms Maximum time to wait for shutdown
     */
            void stop(int timeout_ms = 30000);

            /**
     * @brief Check if listener is running
     */
            bool is_running() const { return running_.load(std::memory_order_acquire); }

            /**
     * @brief Get current connection count
     */
            size_t connection_count() const;

            /**
     * @brief Get listener statistics
     */
            struct Stats {
                uint64_t total_accepts;
                uint64_t total_handshake_failures;
                uint64_t total_auth_failures;
                uint64_t total_connection_limit_reached;
                uint64_t active_connections;
                uint64_t connections_per_source_ip; // Current max
            };

            Stats get_stats() const;

        private:
            explicit TunnelListener(
                const TunnelConfig &config,
                std::shared_ptr<crypto::CertificateAuthority> ca,
                std::shared_ptr<BufferPool> buffer_pool
            );

            /**
     * @brief Initialize SSL context
     */
            Result<void> init_ssl_context();

            /**
     * @brief Create and configure server socket
     */
            Result<int> create_server_socket();

            /**
     * @brief Acceptor thread main loop
     */
            void acceptor_loop();

            /**
     * @brief Worker thread main loop
     */
            void worker_loop(int worker_id);

            /**
     * @brief Handle a new connection (TLS handshake + identity extraction)
     */
            void handle_connection(int client_fd, const std::string &source_ip);

            /**
     * @brief Check connection limits
     */
            bool check_connection_limit(const std::string &source_ip);

            /**
     * @brief Increment connection count for IP
     */
            void increment_connection_count(const std::string &source_ip);

            /**
     * @brief Decrement connection count for IP
     */
            void decrement_connection_count(const std::string &source_ip);

            // Configuration
            TunnelConfig config_;
            std::shared_ptr<crypto::CertificateAuthority> ca_;
            std::shared_ptr<BufferPool> buffer_pool_;

            // SSL context
            SSL_CTX *ssl_ctx_;

            // Server socket
            int server_fd_;
            std::atomic<bool> running_{false};

            // Threads
            std::thread acceptor_thread_;
            std::vector<std::thread> worker_threads_;

            // Connection tracking
            std::atomic<size_t> connection_count_{0};
            std::map<std::string, int> connections_per_ip_;
            mutable std::mutex connections_mutex_;

            // Callback
            NewConnectionCallback on_new_connection_;

            // Statistics
            std::atomic<uint64_t> total_accepts_{0};
            std::atomic<uint64_t> total_handshake_failures_{0};
            std::atomic<uint64_t> total_auth_failures_{0};
            std::atomic<uint64_t> total_connection_limit_reached_{0};

            // Worker queue
            struct WorkerTask {
                int fd;
                std::string source_ip;
            };

            std::vector<std::queue<WorkerTask> > worker_queues_;
            std::vector<std::unique_ptr<std::mutex> > worker_queue_mutexes_;
            std::vector<std::unique_ptr<std::condition_variable> > worker_queue_cvs_;
            std::atomic<int> next_worker_{0};
        };
    } // namespace gateway
} // namespace zatnett