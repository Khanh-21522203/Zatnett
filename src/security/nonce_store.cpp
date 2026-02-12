#include "nonce_store.hpp"
#include "common/logging.hpp"
#include <openssl/rand.h>
#include <sstream>
#include <iomanip>

namespace zatnett {
    namespace security {
        // Base64 URL-safe encoding table
        static const char base64_url_table[] =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

        std::unique_ptr<NonceStore> NonceStore::create() {
            return std::unique_ptr<NonceStore>(new NonceStore(Config{}));
        }

        std::unique_ptr<NonceStore> NonceStore::create(const Config &config) {
            return std::unique_ptr<NonceStore>(new NonceStore(config));
        }

        NonceStore::NonceStore(const Config &config)
            : config_(config) {
            ZATNETT_DEBUG("NonceStore created with TTL={}s, max_entries={}",
                          config_.ttl.count(), config_.max_entries);
        }

        NonceStore::~NonceStore() {
            ZATNETT_DEBUG("NonceStore destroyed, stats: stored={}, consumed={}, rejected={}, expired={}",
                          nonces_.size(), total_consumed_.load(),
                          total_rejected_.load(), total_expired_.load());
        }

        bool NonceStore::check_and_consume(const std::string &nonce) {
            if (nonce.empty()) {
                ZATNETT_DEBUG("Empty nonce rejected");
                return false;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto now = std::chrono::steady_clock::now();
            auto it = nonces_.find(nonce);

            if (it == nonces_.end()) {
                // Nonce not found - this could be a replay of an unknown/expired nonce
                // or the nonce was never registered
                ZATNETT_DEBUG("Nonce not found: {}", nonce.substr(0, 8) + "...");
                total_rejected_++;
                return false;
            }

            // Check if already consumed (replay attack detected)
            if (it->second.consumed) {
                ZATNETT_WARN("Nonce replay detected: {} (consumed at {})",
                             nonce.substr(0, 8) + "...",
                             std::chrono::duration_cast<std::chrono::seconds>(
                                 it->second.created_at.time_since_epoch()).count());
                total_rejected_++;
                return false;
            }

            // Check if expired (should have been cleaned up, but check anyway)
            if (now > it->second.expires_at) {
                ZATNETT_DEBUG("Nonce expired: {}", nonce.substr(0, 8) + "...");
                nonces_.erase(it);
                total_expired_++;
                total_rejected_++;
                return false;
            }

            // Mark as consumed
            it->second.consumed = true;
            total_consumed_++;

            ZATNETT_DEBUG("Nonce consumed successfully: {}", nonce.substr(0, 8) + "...");
            return true;
        }

        bool NonceStore::exists(const std::string &nonce) const {
            if (nonce.empty()) {
                return false;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            auto it = nonces_.find(nonce);
            if (it == nonces_.end()) {
                return false;
            }

            // Check if expired
            auto now = std::chrono::steady_clock::now();
            if (now > it->second.expires_at) {
                return false;
            }

            return true;
        }

        bool NonceStore::register_nonce(const std::string &nonce) {
            if (nonce.empty()) {
                ZATNETT_DEBUG("Cannot register empty nonce");
                return false;
            }

            std::lock_guard<std::mutex> lock(mutex_);

            // Check if already exists
            if (nonces_.find(nonce) != nonces_.end()) {
                ZATNETT_DEBUG("Nonce already registered: {}", nonce.substr(0, 8) + "...");
                return false;
            }

            // Check capacity
            if (nonces_.size() >= config_.max_entries) {
                ZATNETT_WARN("NonceStore at capacity ({}), cannot register new nonce",
                             config_.max_entries);
                return false;
            }

            auto now = std::chrono::steady_clock::now();
            NonceEntry entry;
            entry.created_at = now;
            entry.expires_at = now + config_.ttl;
            entry.consumed = false;

            nonces_[nonce] = entry;

            // Track max entries
            if (nonces_.size() > max_reached_.load()) {
                max_reached_ = nonces_.size();
            }

            ZATNETT_DEBUG("Nonce registered: {} (expires in {}s)",
                          nonce.substr(0, 8) + "...", config_.ttl.count());
            return true;
        }

        std::string NonceStore::generate() {
            return generate(32); // 32 bytes = 43 characters in base64url
        }

        std::string NonceStore::generate(size_t byte_count) {
            // Allocate buffer for random bytes
            std::vector<unsigned char> buffer(byte_count);

            // Generate cryptographically secure random bytes
            if (RAND_bytes(buffer.data(), static_cast<int>(byte_count)) != 1) {
                ZATNETT_LOG_ERROR("Failed to generate random bytes for nonce");
                // Throw or return empty - this should never happen in normal operation
                throw std::runtime_error("RAND_bytes failed");
            }

            // Encode as base64url (without padding)
            std::string result;
            result.reserve(((byte_count * 4) + 2) / 3); // Approximate size

            size_t i = 0;
            while (i < byte_count) {
                uint32_t octet_a = i < byte_count ? buffer[i++] : 0;
                uint32_t octet_b = i < byte_count ? buffer[i++] : 0;
                uint32_t octet_c = i < byte_count ? buffer[i++] : 0;

                uint32_t triple = (octet_a << 16) | (octet_b << 8) | octet_c;

                result += base64_url_table[(triple >> 18) & 0x3F];
                result += base64_url_table[(triple >> 12) & 0x3F];
                if (i - 2 < byte_count) {
                    // Only add if there was a second byte
                    result += base64_url_table[(triple >> 6) & 0x3F];
                }
                if (i - 1 < byte_count) {
                    // Only add if there was a third byte
                    result += base64_url_table[triple & 0x3F];
                }
            }

            return result;
        }

        size_t NonceStore::cleanup() {
            std::lock_guard<std::mutex> lock(mutex_);

            auto now = std::chrono::steady_clock::now();
            size_t removed = 0;

            auto it = nonces_.begin();
            while (it != nonces_.end()) {
                // Remove if expired (regardless of consumed state)
                if (now > it->second.expires_at) {
                    it = nonces_.erase(it);
                    removed++;
                    total_expired_++;
                } else {
                    ++it;
                }
            }

            if (removed > 0) {
                ZATNETT_DEBUG("NonceStore cleanup removed {} expired entries, {} remaining",
                              removed, nonces_.size());
            }

            return removed;
        }

        size_t NonceStore::size() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return nonces_.size();
        }

        bool NonceStore::empty() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return nonces_.empty();
        }

        void NonceStore::clear() {
            std::lock_guard<std::mutex> lock(mutex_);
            size_t cleared = nonces_.size();
            nonces_.clear();
            ZATNETT_WARN("NonceStore cleared {} entries", cleared);
        }

        NonceStore::Stats NonceStore::get_stats() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return Stats{
                nonces_.size(),
                total_consumed_.load(),
                total_rejected_.load(),
                total_expired_.load(),
                max_reached_.load()
            };
        }
    } // namespace security
} // namespace zatnett