#include "graceful_shutdown.hpp"
#include "common/logging.hpp"
#include <csignal>
#include <unistd.h>
#include <cstring>

// Using declarations for convenience
using namespace zatnett::session;

namespace zatnett {
    namespace admin {
        // Static instance for signal handler
        GracefulShutdown *GracefulShutdown::instance_ = nullptr;

        // ============================================================================
        // GracefulShutdown Implementation
        // ============================================================================

        Result<std::unique_ptr<GracefulShutdown> > GracefulShutdown::create(
            const Config &config
        ) {
            return std::unique_ptr<GracefulShutdown>(new GracefulShutdown(config));
        }

        GracefulShutdown::GracefulShutdown(const Config &config)
            : config_(config) {
        }

        GracefulShutdown::~GracefulShutdown() {
            if (instance_ == this) {
                instance_ = nullptr;
            }
        }

        void GracefulShutdown::register_session_store(
            std::shared_ptr<session::SessionStore> store
        ) {
            session_stores_.push_back(std::move(store));
        }

        void GracefulShutdown::register_component(
            const std::string &name,
            std::function<void()> stop_func
        ) {
            components_.push_back({name, std::move(stop_func)});
        }

        Result<void> GracefulShutdown::install_signal_handlers() {
            instance_ = this;

            struct sigaction sa{};
            sa.sa_handler = &GracefulShutdown::signal_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = 0;

            if (sigaction(SIGTERM, &sa, nullptr) < 0) {
                return std::unexpected(Error{
                    ErrorCode::InternalError,
                    "Failed to install SIGTERM handler: " + std::string(std::strerror(errno)),
                    "GracefulShutdown::install_signal_handlers"
                });
            }

            if (sigaction(SIGINT, &sa, nullptr) < 0) {
                return std::unexpected(Error{
                    ErrorCode::InternalError,
                    "Failed to install SIGINT handler: " + std::string(std::strerror(errno)),
                    "GracefulShutdown::install_signal_handlers"
                });
            }

            // Ignore SIGPIPE
            sa.sa_handler = SIG_IGN;
            if (sigaction(SIGPIPE, &sa, nullptr) < 0) {
                ZATNETT_WARN("Failed to ignore SIGPIPE: {}", std::strerror(errno));
            }

            ZATNETT_INFO("Signal handlers installed (SIGTERM, SIGINT)");

            return {};
        }

        void GracefulShutdown::signal_handler(int signal) {
            if (instance_) {
                const char *signal_name = (signal == SIGTERM) ? "SIGTERM" : (signal == SIGINT) ? "SIGINT" : "UNKNOWN";
                ZATNETT_INFO("Received {}, initiating shutdown", signal_name);
                instance_->initiate_shutdown();
            }
        }

        void GracefulShutdown::wait_for_shutdown() {
            while (!shutdown_requested_.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }

        void GracefulShutdown::initiate_shutdown() {
            shutdown_requested_.store(true, std::memory_order_release);
        }

        void GracefulShutdown::execute_shutdown() {
            if (shutdown_complete_.exchange(true, std::memory_order_acq_rel)) {
                return; // Already executed
            }

            shutdown_start_time_ = std::chrono::steady_clock::now();
            ZATNETT_INFO("Starting graceful shutdown...");

            // Step 1: Stop accepting new connections
            if (shutdown_callback_) {
                ZATNETT_INFO("Executing shutdown callback...");
                shutdown_callback_();
            }

            // Step 2: Set state to DRAINING for all active sessions
            for (auto &store: session_stores_) {
                auto sessions = store->get_all_active();
                ZATNETT_INFO("Setting {} active sessions to DRAINING state", sessions.size());
                for (auto *session: sessions) {
                    session->begin_draining(session::TerminationReason::Shutdown);
                }
            }

            // Step 3 & 4: Drain active sessions, force close remaining if timeout
            ZATNETT_INFO("Draining active sessions...");
            auto [drained, force_closed] = drain_sessions();
            sessions_drained_.store(drained, std::memory_order_release);
            sessions_force_closed_.store(force_closed, std::memory_order_release);

            // Step 5: Stop all components (listeners, proxies, etc.)
            ZATNETT_INFO("Stopping {} registered components...", components_.size());
            for (const auto &component: components_) {
                ZATNETT_DEBUG("Stopping component: {}", component.name);
                try {
                    component.stop_func();
                } catch (const std::exception &e) {
                    ZATNETT_WARN("Exception stopping component {}: {}", component.name, e.what());
                }
            }

            // Step 6: Flush logs and metrics
            auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - shutdown_start_time_
            );

            ZATNETT_INFO("Graceful shutdown complete: {} sessions drained, {} force closed, {}ms",
                         drained, force_closed, duration.count());

            spdlog::default_logger()->flush();
        }

        std::pair<size_t, size_t> GracefulShutdown::drain_sessions() {
            size_t drained = 0;
            size_t force_closed = 0;

            auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::seconds(config_.drain_timeout_seconds);

            for (auto &store: session_stores_) {
                // Get all active sessions
                auto sessions = store->get_all_active();
                ZATNETT_INFO("Draining {} active sessions from store", sessions.size());

                for (auto *session: sessions) {
                    if (std::chrono::steady_clock::now() >= deadline) {
                        // Timeout exceeded - force close remaining
                        force_closed += store->terminate_all(session::TerminationReason::Shutdown);
                        ZATNETT_WARN("Drain timeout exceeded, force closing remaining sessions");
                        break;
                    }

                    if (terminate_session_gracefully(session)) {
                        ++drained;
                    } else {
                        ++force_closed;
                    }

                    // Remove from store
                    store->remove(session->id());
                }
            }

            return {drained, force_closed};
        }

        bool GracefulShutdown::terminate_session_gracefully(session::Session *session) {
            if (!session) return false;

            // Session should already be in DRAINING state (set in step 2 of execute_shutdown)
            // Allow time for buffered data to flush
            auto flush_deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(config_.session_flush_timeout_ms);

            // Wait for session to enter terminated state or timeout
            while (session->state() != SessionState::Terminated) {
                if (std::chrono::steady_clock::now() >= flush_deadline) {
                    ZATNETT_DEBUG("Session {} flush timeout, forcing close",
                                  session->id().to_string());
                    return false;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }

            return true;
        }

        void GracefulShutdown::set_shutdown_callback(std::function<void()> callback) {
            shutdown_callback_ = std::move(callback);
        }

        GracefulShutdown::Stats GracefulShutdown::get_stats() const {
            auto duration = shutdown_complete_.load(std::memory_order_relaxed)
                                ? std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - shutdown_start_time_
                                )
                                : std::chrono::milliseconds(0);

            return Stats{
                .shutdown_requested = shutdown_requested_.load(std::memory_order_relaxed),
                .shutdown_complete = shutdown_complete_.load(std::memory_order_relaxed),
                .sessions_drained = sessions_drained_.load(std::memory_order_relaxed),
                .sessions_force_closed = sessions_force_closed_.load(std::memory_order_relaxed),
                .drain_duration = duration
            };
        }
    } // namespace admin
} // namespace zatnett