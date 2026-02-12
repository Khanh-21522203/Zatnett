#include "session_store.hpp"
#include "common/logging.hpp"
#include <algorithm>

namespace zatnett {
    namespace session {
        // ============================================================================
        // SessionStore Implementation
        // ============================================================================

        SessionStore::SessionStore(const SessionConfig &config)
            : config_(config) {
            ZATNETT_INFO("SessionStore created with max {} sessions, {} per identity",
                         config_.max_concurrent_sessions, config_.max_concurrent_per_identity);
        }

        SessionStore::~SessionStore() {
            // Terminate all sessions on destruction
            terminate_all(TerminationReason::Shutdown);
        }

        Result<void> SessionStore::add(SessionPtr session) {
            if (!session) {
                return std::unexpected(Error{
                    ErrorCode::InvalidArgument,
                    "Cannot add null session",
                    "SessionStore::add"
                });
            }

            std::unique_lock lock(mutex_);

            // Check capacity
            if (sessions_.size() >= static_cast<size_t>(config_.max_concurrent_sessions)) {
                return std::unexpected(Error{
                    ErrorCode::SessionLimitExceeded,
                    "Session store at capacity",
                    "SessionStore::add"
                });
            }

            // Check for duplicate session ID
            if (sessions_.contains(session->id())) {
                return std::unexpected(Error{
                    ErrorCode::AlreadyExists,
                    "Session ID already exists",
                    "SessionStore::add"
                });
            }

            // Check per-identity limit
            const auto &identity_id = session->identity().sub;
            size_t identity_count = identity_index_.count(identity_id) ? identity_index_.at(identity_id).size() : 0;
            if (identity_count >= static_cast<size_t>(config_.max_concurrent_per_identity)) {
                return std::unexpected(Error{
                    ErrorCode::SessionLimitExceeded,
                    "Maximum concurrent sessions exceeded for identity",
                    "SessionStore::add"
                });
            }

            SessionId session_id = session->id();

            // Add to primary storage
            sessions_.emplace(session_id, std::move(session));

            // Add to identity index
            identity_index_[identity_id].insert(session_id);

            ZATNETT_DEBUG("Session {} added to store (total: {})", session_id.to_string(), sessions_.size());

            return {};
        }

        Result<SessionStore::SessionPtr> SessionStore::remove(const SessionId &session_id) {
            std::unique_lock lock(mutex_);

            auto it = sessions_.find(session_id);
            if (it == sessions_.end()) {
                return std::unexpected(Error{
                    ErrorCode::SessionNotFound,
                    "Session not found",
                    "SessionStore::remove"
                });
            }

            SessionPtr session = std::move(it->second);
            const auto &identity_id = session->identity().sub;

            // Remove from primary storage
            sessions_.erase(it);

            // Remove from identity index
            auto identity_it = identity_index_.find(identity_id);
            if (identity_it != identity_index_.end()) {
                identity_it->second.erase(session_id);
                if (identity_it->second.empty()) {
                    identity_index_.erase(identity_it);
                }
            }

            ZATNETT_DEBUG("Session {} removed from store (total: {})", session_id.to_string(), sessions_.size());

            return session;
        }

        Session *SessionStore::get(const SessionId &session_id) const {
            std::shared_lock lock(mutex_);

            auto it = sessions_.find(session_id);
            return it != sessions_.end() ? it->second.get() : nullptr;
        }

        bool SessionStore::exists(const SessionId &session_id) const {
            std::shared_lock lock(mutex_);
            return sessions_.contains(session_id);
        }

        std::vector<Session *> SessionStore::get_by_identity(const std::string &identity_id) const {
            std::shared_lock lock(mutex_);

            std::vector<Session *> result;

            auto it = identity_index_.find(identity_id);
            if (it != identity_index_.end()) {
                result.reserve(it->second.size());
                for (const auto &session_id: it->second) {
                    auto session_it = sessions_.find(session_id);
                    if (session_it != sessions_.end()) {
                        result.push_back(session_it->second.get());
                    }
                }
            }

            return result;
        }

        size_t SessionStore::count_by_identity(const std::string &identity_id) const {
            std::shared_lock lock(mutex_);

            auto it = identity_index_.find(identity_id);
            return it != identity_index_.end() ? it->second.size() : 0;
        }

        size_t SessionStore::terminate_by_identity(
            const std::string &identity_id,
            TerminationReason reason
        ) {
            std::unique_lock lock(mutex_);

            auto it = identity_index_.find(identity_id);
            if (it == identity_index_.end()) {
                return 0;
            }

            // Copy session IDs to avoid modifying while iterating
            auto session_ids = it->second;
            size_t count = 0;

            for (const auto &session_id: session_ids) {
                auto session_it = sessions_.find(session_id);
                if (session_it != sessions_.end()) {
                    session_it->second->begin_draining(reason);
                    sessions_.erase(session_it);
                    ++count;
                }
            }

            identity_index_.erase(it);

            ZATNETT_INFO("Terminated {} sessions for identity {} (reason: {})",
                         count, identity_id, to_string(reason));

            return count;
        }

        std::vector<Session *> SessionStore::get_all_active() const {
            std::shared_lock lock(mutex_);

            std::vector<Session *> result;
            result.reserve(sessions_.size());

            for (const auto &[id, session]: sessions_) {
                if (session->state() == SessionState::Active) {
                    result.push_back(session.get());
                }
            }

            return result;
        }

        void SessionStore::for_each(SessionCallback callback) const {
            std::shared_lock lock(mutex_);

            for (const auto &[id, session]: sessions_) {
                callback(*session);
            }
        }

        void SessionStore::for_each_needing_revalidation(SessionCallback callback) {
            std::shared_lock lock(mutex_);

            for (const auto &[id, session]: sessions_) {
                if (session->needs_revalidation()) {
                    callback(*session);
                }
            }
        }

        size_t SessionStore::size() const {
            std::shared_lock lock(mutex_);
            return sessions_.size();
        }

        size_t SessionStore::active_count() const {
            std::shared_lock lock(mutex_);

            size_t count = 0;
            for (const auto &[id, session]: sessions_) {
                if (session->state() == SessionState::Active) {
                    ++count;
                }
            }
            return count;
        }

        size_t SessionStore::unique_identities() const {
            std::shared_lock lock(mutex_);
            return identity_index_.size();
        }

        bool SessionStore::at_capacity() const {
            std::shared_lock lock(mutex_);
            return sessions_.size() >= static_cast<size_t>(config_.max_concurrent_sessions);
        }

        SessionStore::Stats SessionStore::get_stats() const {
            std::shared_lock lock(mutex_);

            Stats stats{};
            stats.total_sessions = sessions_.size();
            stats.unique_identities = identity_index_.size();

            for (const auto &[id, session]: sessions_) {
                switch (session->state()) {
                    case SessionState::Active:
                        ++stats.active_sessions;
                        break;
                    case SessionState::Draining:
                        ++stats.draining_sessions;
                        break;
                    case SessionState::Terminated:
                        ++stats.terminated_sessions;
                        break;
                }
                stats.total_bytes_sent += session->stats().bytes_sent.load(std::memory_order_relaxed);
                stats.total_bytes_received += session->stats().bytes_received.load(std::memory_order_relaxed);
            }

            return stats;
        }

        Result<void> SessionStore::terminate(const SessionId &session_id, TerminationReason reason) {
            std::unique_lock lock(mutex_);

            auto it = sessions_.find(session_id);
            if (it == sessions_.end()) {
                return std::unexpected(Error{
                    ErrorCode::SessionNotFound,
                    "Session not found",
                    "SessionStore::terminate"
                });
            }

            Session *session = it->second.get();
            const auto &identity_id = session->identity().sub;

            session->begin_draining(reason);

            // Remove from identity index
            auto identity_it = identity_index_.find(identity_id);
            if (identity_it != identity_index_.end()) {
                identity_it->second.erase(session_id);
                if (identity_it->second.empty()) {
                    identity_index_.erase(identity_it);
                }
            }

            // Remove from primary storage
            sessions_.erase(it);

            ZATNETT_INFO("Session {} terminated (reason: {})", session_id.to_string(), to_string(reason));

            return {};
        }

        size_t SessionStore::terminate_all(TerminationReason reason) {
            std::unique_lock lock(mutex_);

            size_t count = sessions_.size();

            for (auto &[id, session]: sessions_) {
                session->begin_draining(reason);
            }

            sessions_.clear();
            identity_index_.clear();

            ZATNETT_INFO("Terminated all {} sessions (reason: {})", count, to_string(reason));

            return count;
        }
    } // namespace session
} // namespace zatnett