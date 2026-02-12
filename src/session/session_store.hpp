#pragma once

#include "session.hpp"
#include "common/result.hpp"
#include "common/error.hpp"
#include "common/types.hpp"
#include <unordered_map>
#include <unordered_set>
#include <shared_mutex>
#include <memory>
#include <vector>
#include <functional>

namespace zatnett {
    namespace session {
        /**
 * @brief Session ID hash for unordered containers
 */
        struct SessionIdHash {
            size_t operator()(const SessionId &id) const noexcept {
                // Combine high and low parts for hash
                size_t h1 = std::hash<uint64_t>{}(id.high);
                size_t h2 = std::hash<uint64_t>{}(id.low);
                return h1 ^ (h2 + 0x9e3779b9 + (h1 << 6) + (h1 >> 2));
            }
        };

        /**
 * @brief Session Store per data-plane.md §3.7
 *
 * Thread-safe session storage with:
 * - Primary index by session ID
 * - Secondary index by identity for per-identity lookups
 * - Read-write lock for concurrent access
 * - Memory budget: ~2KB per session × 10,000 sessions = ~20MB maximum
 */
        class SessionStore {
        public:
            using SessionPtr = std::unique_ptr<Session>;
            using SessionCallback = std::function<void(const Session &)>;

            /**
     * @brief Create a session store
     *
     * @param config Session configuration
     */
            explicit SessionStore(const SessionConfig &config);

            ~SessionStore();

            // Non-copyable, non-movable
            SessionStore(const SessionStore &) = delete;

            SessionStore &operator=(const SessionStore &) = delete;

            // ========================================================================
            // Session Lifecycle
            // ========================================================================

            /**
     * @brief Add a new session to the store
     *
     * @param session Session to add (takes ownership)
     * @return Result<void> Success or error (capacity exceeded, duplicate ID)
     */
            Result<void> add(SessionPtr session);

            /**
     * @brief Remove a session by ID
     *
     * @param session_id Session ID to remove
     * @return Result<SessionPtr> Removed session or error (not found)
     */
            Result<SessionPtr> remove(const SessionId &session_id);

            /**
     * @brief Get a session by ID (read-only)
     *
     * @param session_id Session ID
     * @return Session* Pointer to session or nullptr if not found
     */
            Session *get(const SessionId &session_id) const;

            /**
     * @brief Check if a session exists
     */
            bool exists(const SessionId &session_id) const;

            // ========================================================================
            // Identity-based Queries
            // ========================================================================

            /**
     * @brief Get all sessions for an identity
     *
     * @param identity_id Identity subject ID
     * @return std::vector<Session*> List of sessions (pointers valid while lock held)
     */
            std::vector<Session *> get_by_identity(const std::string &identity_id) const;

            /**
     * @brief Count sessions for an identity
     */
            size_t count_by_identity(const std::string &identity_id) const;

            /**
     * @brief Terminate all sessions for an identity
     *
     * @param identity_id Identity subject ID
     * @param reason Termination reason
     * @return size_t Number of sessions terminated
     */
            size_t terminate_by_identity(
                const std::string &identity_id,
                TerminationReason reason
            );

            // ========================================================================
            // Iteration and Queries
            // ========================================================================

            /**
     * @brief Get all active sessions
     *
     * @return std::vector<Session*> List of active sessions
     */
            std::vector<Session *> get_all_active() const;

            /**
     * @brief Iterate over all sessions with read lock held
     *
     * @param callback Function to call for each session
     */
            void for_each(SessionCallback callback) const;

            /**
     * @brief Iterate over sessions needing revalidation
     *
     * @param callback Function to call for each session needing revalidation
     */
            void for_each_needing_revalidation(SessionCallback callback);

            // ========================================================================
            // Statistics
            // ========================================================================

            /**
     * @brief Get total session count
     */
            size_t size() const;

            /**
     * @brief Get active session count
     */
            size_t active_count() const;

            /**
     * @brief Get count of unique identities
     */
            size_t unique_identities() const;

            /**
     * @brief Check if capacity is reached
     */
            bool at_capacity() const;

            /**
     * @brief Get session store statistics
     */
            struct Stats {
                size_t total_sessions;
                size_t active_sessions;
                size_t draining_sessions;
                size_t terminated_sessions;
                size_t unique_identities;
                uint64_t total_bytes_sent;
                uint64_t total_bytes_received;
            };

            Stats get_stats() const;

            // ========================================================================
            // Termination
            // ========================================================================

            /**
     * @brief Terminate a specific session
     *
     * @param session_id Session to terminate
     * @param reason Termination reason
     * @return Result<void> Success or error
     */
            Result<void> terminate(const SessionId &session_id, TerminationReason reason);

            /**
     * @brief Terminate all sessions (for shutdown)
     *
     * @param reason Termination reason
     * @return size_t Number of sessions terminated
     */
            size_t terminate_all(TerminationReason reason);

        private:
            SessionConfig config_;

            // Primary storage: session_id -> session
            std::unordered_map<SessionId, SessionPtr, SessionIdHash> sessions_;

            // Secondary index: identity_id -> set of session_ids
            std::unordered_map<std::string, std::unordered_set<SessionId, SessionIdHash> > identity_index_;

            // Read-write lock for thread-safe access
            mutable std::shared_mutex mutex_;
        };
    } // namespace session
} // namespace zatnett