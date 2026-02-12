#include "backend_proxy.hpp"
#include "common/logging.hpp"
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <poll.h>

namespace zatnett {
    namespace gateway {
        // ============================================================================
        // BackendProxy Implementation
        // ============================================================================

        Result<std::unique_ptr<BackendProxy> > BackendProxy::create(
            const BackendProxyConfig &config,
            std::shared_ptr<BufferPool> buffer_pool
        ) {
            if (!buffer_pool) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Buffer pool is required",
                    "BackendProxy::create"
                });
            }

            return std::unique_ptr<BackendProxy>(new BackendProxy(config, buffer_pool));
        }

        BackendProxy::BackendProxy(
            const BackendProxyConfig &config,
            std::shared_ptr<BufferPool> buffer_pool
        )
            : config_(config)
              , buffer_pool_(std::move(buffer_pool)) {
            ZATNETT_INFO("BackendProxy created");
        }

        BackendProxy::~BackendProxy() {
            stop();
            ZATNETT_INFO("BackendProxy destroyed");
        }

        void BackendProxy::start(int num_workers) {
            if (running_.exchange(true, std::memory_order_acq_rel)) {
                return; // Already running
            }

            // Default to number of CPU cores
            if (num_workers <= 0) {
                num_workers = static_cast<int>(std::thread::hardware_concurrency());
                if (num_workers == 0) num_workers = 4;
            }

            // Create epoll fds and start workers
            epoll_fds_.resize(num_workers);
            for (int i = 0; i < num_workers; ++i) {
                epoll_fds_[i] = epoll_create1(EPOLL_CLOEXEC);
                if (epoll_fds_[i] < 0) {
                    ZATNETT_LOG_ERROR("Failed to create epoll fd for worker {}: {}",
                                      i, std::strerror(errno));
                    // Clean up already created fds
                    for (int j = 0; j < i; ++j) {
                        close(epoll_fds_[j]);
                    }
                    epoll_fds_.clear();
                    running_.store(false, std::memory_order_release);
                    return;
                }

                worker_threads_.emplace_back(&BackendProxy::worker_loop, this, i);
            }

            ZATNETT_INFO("BackendProxy started with {} workers", num_workers);
        }

        void BackendProxy::stop() {
            if (!running_.exchange(false, std::memory_order_acq_rel)) {
                return; // Already stopped
            }

            // Join all worker threads
            for (auto &thread: worker_threads_) {
                if (thread.joinable()) {
                    thread.join();
                }
            }
            worker_threads_.clear();

            // Close epoll fds
            for (int fd: epoll_fds_) {
                close(fd);
            }
            epoll_fds_.clear();

            ZATNETT_INFO("BackendProxy stopped");
        }

        Result<void> BackendProxy::start_relay(session::Session *session) {
            if (!session) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Session is null",
                    "BackendProxy::start_relay"
                });
            }

            if (!session->client_connection() || !session->backend_connection()) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Session missing client or backend connection",
                    "BackendProxy::start_relay"
                });
            }

            // Choose worker (round-robin)
            int worker_id = (total_relays_started_.load(std::memory_order_relaxed) %
                             static_cast<int>(epoll_fds_.size()));

            int epoll_fd = epoll_fds_[worker_id];

            // Register client fd
            struct epoll_event ev{};
            ev.events = EPOLLIN | EPOLLET; // Edge-triggered
            ev.data.fd = session->client_connection().fd();

            if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, session->client_connection().fd(), &ev) < 0) {
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to add client fd to epoll",
                    "BackendProxy::start_relay"
                });
            }

            // Register backend fd
            ev.data.fd = session->backend_connection().fd();

            if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, session->backend_connection().fd(), &ev) < 0) {
                // Remove client fd on failure
                epoll_ctl(epoll_fd, EPOLL_CTL_DEL, session->client_connection().fd(), nullptr);
                return std::unexpected(Error{
                    ErrorCode::IOError,
                    "Failed to add backend fd to epoll",
                    "BackendProxy::start_relay"
                });
            }

            // Track session
            {
                std::lock_guard lock(session_map_mutex_);
                fd_to_session_[session->client_connection().fd()] = session;
                fd_to_session_[session->backend_connection().fd()] = session;
            }

            total_relays_started_.fetch_add(1, std::memory_order_relaxed);
            active_relays_.fetch_add(1, std::memory_order_relaxed);

            ZATNETT_DEBUG("Relay started for session {}", session->id().to_string());

            return {};
        }

        void BackendProxy::stop_relay(const SessionId & /*session_id*/) {
            // Find and remove session from tracking
            // Note: In a real implementation, we'd need to look up by session_id
            // For now, this is a placeholder
            active_relays_.fetch_sub(1, std::memory_order_relaxed);
            total_relays_stopped_.fetch_add(1, std::memory_order_relaxed);
        }

        void BackendProxy::worker_loop(int worker_id) {
            ZATNETT_DEBUG("BackendProxy worker {} started", worker_id);

            int epoll_fd = epoll_fds_[worker_id];
            constexpr int MAX_EVENTS = 64;
            struct epoll_event events[MAX_EVENTS];

            while (running_.load(std::memory_order_acquire)) {
                int nfds = epoll_wait(epoll_fd, events, MAX_EVENTS, 1000); // 1s timeout

                if (nfds < 0) {
                    if (errno == EINTR) continue;
                    ZATNETT_LOG_ERROR("epoll_wait error in worker {}: {}", worker_id, std::strerror(errno));
                    break;
                }

                for (int i = 0; i < nfds; ++i) {
                    int fd = events[i].data.fd;

                    // Look up session
                    session::Session *session = nullptr; {
                        std::lock_guard lock(session_map_mutex_);
                        auto it = fd_to_session_.find(fd);
                        if (it != fd_to_session_.end()) {
                            session = it->second;
                        }
                    }

                    if (!session) {
                        // Orphaned event, remove from epoll
                        epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
                        continue;
                    }

                    handle_event(session, events[i].events);
                }
            }

            ZATNETT_DEBUG("BackendProxy worker {} stopped", worker_id);
        }

        void BackendProxy::handle_event(session::Session *session, uint32_t events) {
            if (!session) return;

            // Check for errors
            if (events & (EPOLLERR | EPOLLHUP)) {
                ZATNETT_DEBUG("Error/hangup on session {}", session->id().to_string());
                relay_errors_.fetch_add(1, std::memory_order_relaxed);
                emit_event(RelayEvent{
                    .type = RelayEventType::Error,
                    .session_id = session->id(),
                    .error_message = "Socket error or hangup"
                });
                return;
            }

            // Determine which fd triggered the event
            int client_fd = session->client_connection().fd();
            int backend_fd = session->backend_connection().fd();

            // Note: With edge-triggered mode, we need to read/write until EAGAIN

            // Handle client data (read from client, write to backend)
            if (events & EPOLLIN) {
                // We can't easily determine which fd is readable from just events,
                // so we try both directions
                relay_client_to_backend(session);
                relay_backend_to_client(session);
            }
        }

        void BackendProxy::relay_client_to_backend(session::Session *session) {
            if (!session || session->state() != session::SessionState::Active) return;

            // Allocate buffer
            auto buffer = buffer_pool_->allocate();
            if (!buffer) {
                ZATNETT_WARN("Failed to allocate buffer for relay");
                return;
            }

            SSL *ssl = session->client_connection().get();
            int backend_fd = session->backend_connection().fd();

            // Read from client (TLS)
            int read_ret = SSL_read(ssl, buffer.data(), static_cast<int>(buffer.size()));

            if (read_ret > 0) {
                // Write to backend
                ssize_t written = 0;
                while (written < read_ret) {
                    ssize_t write_ret = write(backend_fd, buffer.data() + written, read_ret - written);

                    if (write_ret < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            // Backpressure - would need to buffer and wait for EPOLLOUT
                            // For simplicity, we just drop the remaining data here
                            // A full implementation would buffer and register for EPOLLOUT
                            ZATNETT_DEBUG("Backend write would block, {} bytes dropped",
                                          read_ret - written);
                            break;
                        }
                        // Error
                        emit_event(RelayEvent{
                            .type = RelayEventType::BackendDisconnected,
                            .session_id = session->id()
                        });
                        return;
                    }
                    written += write_ret;
                }

                session->add_bytes_sent(written);
                total_bytes_sent_.fetch_add(written, std::memory_order_relaxed);

                emit_event(RelayEvent{
                    .type = RelayEventType::DataSent,
                    .session_id = session->id(),
                    .bytes = static_cast<size_t>(written)
                });
            } else if (read_ret == 0) {
                // Client disconnected
                emit_event(RelayEvent{
                    .type = RelayEventType::ClientDisconnected,
                    .session_id = session->id()
                });
            } else {
                // SSL error
                int err = SSL_get_error(ssl, read_ret);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    emit_event(RelayEvent{
                        .type = RelayEventType::Error,
                        .session_id = session->id(),
                        .error_message = "SSL read error"
                    });
                }
            }
        }

        void BackendProxy::relay_backend_to_client(session::Session *session) {
            if (!session || session->state() != session::SessionState::Active) return;

            // Allocate buffer
            auto buffer = buffer_pool_->allocate();
            if (!buffer) {
                ZATNETT_WARN("Failed to allocate buffer for relay");
                return;
            }

            SSL *ssl = session->client_connection().get();
            int backend_fd = session->backend_connection().fd();

            // Read from backend (plain TCP)
            ssize_t read_ret = read(backend_fd, buffer.data(), buffer.size());

            if (read_ret > 0) {
                // Write to client (TLS)
                int written = SSL_write(ssl, buffer.data(), static_cast<int>(read_ret));

                if (written > 0) {
                    session->add_bytes_received(written);
                    total_bytes_received_.fetch_add(written, std::memory_order_relaxed);

                    emit_event(RelayEvent{
                        .type = RelayEventType::DataReceived,
                        .session_id = session->id(),
                        .bytes = static_cast<size_t>(written)
                    });
                } else {
                    int err = SSL_get_error(ssl, written);
                    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                        emit_event(RelayEvent{
                            .type = RelayEventType::Error,
                            .session_id = session->id(),
                            .error_message = "SSL write error"
                        });
                    }
                }
            } else if (read_ret == 0) {
                // Backend disconnected
                emit_event(RelayEvent{
                    .type = RelayEventType::BackendDisconnected,
                    .session_id = session->id()
                });
            } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                // Error
                emit_event(RelayEvent{
                    .type = RelayEventType::Error,
                    .session_id = session->id(),
                    .error_message = "Backend read error: " + std::string(std::strerror(errno))
                });
            }
        }

        void BackendProxy::handle_backpressure(session::Session *session, bool client_side) {
            // TODO: Implement full backpressure handling
            // For now, this is a placeholder for the full implementation described
            // in data-plane.md §4.4
            (void) session;
            (void) client_side;
        }

        void BackendProxy::set_event_callback(RelayEventCallback callback) {
            on_event_ = std::move(callback);
        }

        void BackendProxy::emit_event(const RelayEvent &event) {
            if (on_event_) {
                try {
                    on_event_(event);
                } catch (const std::exception &e) {
                    ZATNETT_WARN("Exception in relay event callback: {}", e.what());
                }
            }
        }

        BackendProxy::Stats BackendProxy::get_stats() const {
            return Stats{
                .total_bytes_sent = total_bytes_sent_.load(std::memory_order_relaxed),
                .total_bytes_received = total_bytes_received_.load(std::memory_order_relaxed),
                .active_relays = active_relays_.load(std::memory_order_relaxed),
                .total_relays_started = total_relays_started_.load(std::memory_order_relaxed),
                .total_relays_stopped = total_relays_stopped_.load(std::memory_order_relaxed),
                .relay_errors = relay_errors_.load(std::memory_order_relaxed)
            };
        }
    } // namespace gateway
} // namespace zatnett