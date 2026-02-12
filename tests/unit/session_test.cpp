#include <gtest/gtest.h>
#include "session/session_store.hpp"
#include "session/session.hpp"
#include "session/types.hpp"
#include "common/types.hpp"

using namespace zatnett;
using namespace zatnett::session;

// ============================================================================
// Session Store Tests — per testing-strategy.md §3.2 (session/)
// ============================================================================

class SessionStoreTest : public ::testing::Test {
protected:
    void SetUp() override {
        SessionConfig config;
        config.revalidation_interval_seconds = 300;
        config.max_session_duration_seconds = 28800;
        config.idle_timeout_seconds = 600;
        store_ = std::make_shared<SessionStore>(config);
    }

    std::shared_ptr<SessionStore> store_;
};

TEST_F(SessionStoreTest, EmptyStoreHasZeroSessions) {
    EXPECT_EQ(store_->size(), 0);
    EXPECT_EQ(store_->active_count(), 0);
    EXPECT_EQ(store_->unique_identities(), 0);
    EXPECT_FALSE(store_->at_capacity());
}

TEST_F(SessionStoreTest, EmptyStoreStats) {
    auto stats = store_->get_stats();
    EXPECT_EQ(stats.total_sessions, 0);
    EXPECT_EQ(stats.active_sessions, 0);
    EXPECT_EQ(stats.unique_identities, 0);
    EXPECT_EQ(stats.total_bytes_sent, 0);
    EXPECT_EQ(stats.total_bytes_received, 0);
}

TEST_F(SessionStoreTest, GetNonExistentSessionReturnsNull) {
    SessionId fake_id{};
    fake_id.high = 12345;
    fake_id.low = 67890;
    EXPECT_EQ(store_->get(fake_id), nullptr);
    EXPECT_FALSE(store_->exists(fake_id));
}

TEST_F(SessionStoreTest, RemoveNonExistentSessionFails) {
    SessionId fake_id{};
    fake_id.high = 12345;
    fake_id.low = 67890;
    auto result = store_->remove(fake_id);
    EXPECT_FALSE(result.has_value());
}

TEST_F(SessionStoreTest, TerminateNonExistentSessionFails) {
    SessionId fake_id{};
    fake_id.high = 12345;
    fake_id.low = 67890;
    auto result = store_->terminate(fake_id, TerminationReason::AdminRevoked);
    EXPECT_FALSE(result.has_value());
}

TEST_F(SessionStoreTest, TerminateAllOnEmptyStoreReturnsZero) {
    size_t count = store_->terminate_all(TerminationReason::Shutdown);
    EXPECT_EQ(count, 0);
}

TEST_F(SessionStoreTest, GetByIdentityOnEmptyStoreReturnsEmpty) {
    auto sessions = store_->get_by_identity("nonexistent");
    EXPECT_TRUE(sessions.empty());
}

TEST_F(SessionStoreTest, CountByIdentityOnEmptyStoreReturnsZero) {
    EXPECT_EQ(store_->count_by_identity("nonexistent"), 0);
}

TEST_F(SessionStoreTest, TerminateByIdentityOnEmptyStoreReturnsZero) {
    size_t count = store_->terminate_by_identity("nonexistent", TerminationReason::AdminRevoked);
    EXPECT_EQ(count, 0);
}

TEST_F(SessionStoreTest, GetAllActiveOnEmptyStoreReturnsEmpty) {
    auto sessions = store_->get_all_active();
    EXPECT_TRUE(sessions.empty());
}

// ============================================================================
// SessionId Tests
// ============================================================================

TEST(SessionIdTest, GenerateSessionId) {
    auto result = generate_session_id();
    ASSERT_TRUE(result.has_value());
    auto id = *result;
    // Should not be all zeros
    EXPECT_TRUE(id.high != 0 || id.low != 0);
}

TEST(SessionIdTest, GenerateUniqueIds) {
    auto r1 = generate_session_id();
    auto r2 = generate_session_id();
    ASSERT_TRUE(r1.has_value());
    ASSERT_TRUE(r2.has_value());
    // Two random 128-bit IDs should not collide
    EXPECT_FALSE(r1->high == r2->high && r1->low == r2->low);
}

TEST(SessionIdTest, ToStringRoundTrip) {
    auto result = generate_session_id();
    ASSERT_TRUE(result.has_value());
    auto id = *result;

    std::string str = id.to_string();
    EXPECT_FALSE(str.empty());

    auto parsed = SessionId::from_string(str);
    EXPECT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->high, id.high);
    EXPECT_EQ(parsed->low, id.low);
}

TEST(SessionIdTest, FromInvalidStringFails) {
    auto result = SessionId::from_string("not-a-valid-session-id");
    EXPECT_FALSE(result.has_value());
}

TEST(SessionIdTest, FromEmptyStringFails) {
    auto result = SessionId::from_string("");
    EXPECT_FALSE(result.has_value());
}

// ============================================================================
// SessionState and TerminationReason basic checks
// ============================================================================

TEST(SessionTypesTest, SessionStateValues) {
    EXPECT_NE(static_cast<int>(SessionState::Active), static_cast<int>(SessionState::Draining));
    EXPECT_NE(static_cast<int>(SessionState::Active), static_cast<int>(SessionState::Terminated));
}

TEST(SessionTypesTest, TerminationReasonValues) {
    EXPECT_NE(static_cast<int>(TerminationReason::None), static_cast<int>(TerminationReason::Shutdown));
    EXPECT_NE(static_cast<int>(TerminationReason::None), static_cast<int>(TerminationReason::AdminRevoked));
}
