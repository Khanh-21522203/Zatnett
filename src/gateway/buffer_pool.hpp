#pragma once

#include "common/result.hpp"
#include "common/error.hpp"
#include <vector>
#include <memory>
#include <mutex>
#include <atomic>
#include <span>
#include <cstring>

namespace zatnett {
    namespace gateway {
        /**
 * @brief Buffer size per data-plane.md §4.3 (16 KB)
 */
        constexpr size_t BUFFER_SIZE = 16 * 1024;

        /**
 * @brief Maximum buffers per pool
 */
        constexpr size_t MAX_BUFFERS_PER_POOL = 20000; // 10K sessions × 2 buffers each

        /**
 * @brief RAII buffer handle from BufferPool
 *
 * Automatically returns buffer to pool on destruction.
 */
        class BufferHandle {
        public:
            BufferHandle() : data_(nullptr), size_(0), pool_(nullptr) {
            }

            BufferHandle(std::span<uint8_t> data, class BufferPool *pool)
                : data_(data.data()), size_(data.size()), pool_(pool) {
            }

            // Non-copyable
            BufferHandle(const BufferHandle &) = delete;

            BufferHandle &operator=(const BufferHandle &) = delete;

            // Movable
            BufferHandle(BufferHandle &&other) noexcept
                : data_(other.data_), size_(other.size_), pool_(other.pool_) {
                other.data_ = nullptr;
                other.size_ = 0;
                other.pool_ = nullptr;
            }

            BufferHandle &operator=(BufferHandle &&other) noexcept {
                if (this != &other) {
                    release();
                    data_ = other.data_;
                    size_ = other.size_;
                    pool_ = other.pool_;
                    other.data_ = nullptr;
                    other.size_ = 0;
                    other.pool_ = nullptr;
                }
                return *this;
            }

            ~BufferHandle() {
                release();
            }

            /**
     * @brief Get pointer to buffer data
     */
            uint8_t *data() { return data_; }
            const uint8_t *data() const { return data_; }

            /**
     * @brief Get buffer size
     */
            size_t size() const { return size_; }

            /**
     * @brief Check if buffer is valid
     */
            explicit operator bool() const { return data_ != nullptr; }

            /**
     * @brief Get as span
     */
            std::span<uint8_t> span() { return {data_, size_}; }
            std::span<const uint8_t> span() const { return {data_, size_}; }

            /**
     * @brief Zero the buffer contents
     */
            void zero() {
                if (data_) {
                    std::memset(data_, 0, size_);
                }
            }

            /**
     * @brief Release buffer back to pool
     */
            void release();

        private:
            uint8_t *data_;
            size_t size_;
            class BufferPool *pool_;
        };

        /**
 * @brief Pre-allocated buffer pool per data-plane.md §4.3
 *
 * Manages a pool of fixed-size buffers for data relay.
 * - Buffers are allocated from a pre-allocated pool (no per-read allocation)
 * - Thread-safe allocation/deallocation
 * - Returns zeroed buffers for security
 *
 * Memory budget:
 * - 16 KB per buffer
 * - 2 buffers per session (client→backend, backend→client)
 * - 10,000 sessions × 2 buffers × 16 KB = 320 MB maximum
 */
        class BufferPool {
        public:
            /**
     * @brief Create a buffer pool
     *
     * @param initial_size Initial number of buffers to allocate
     * @param max_size Maximum number of buffers (will not grow beyond this)
     */
            explicit BufferPool(size_t initial_size = 1000, size_t max_size = MAX_BUFFERS_PER_POOL);

            ~BufferPool();

            // Non-copyable, non-movable
            BufferPool(const BufferPool &) = delete;

            BufferPool &operator=(const BufferPool &) = delete;

            /**
     * @brief Allocate a buffer from the pool
     *
     * @return BufferHandle RAII handle to buffer (check with operator bool)
     */
            BufferHandle allocate();

            /**
     * @brief Return a buffer to the pool (called automatically by BufferHandle)
     *
     * @param buffer Pointer to buffer data
     */
            void deallocate(uint8_t *buffer);

            /**
     * @brief Get pool statistics
     */
            struct Stats {
                size_t total_capacity; ///< Total buffer capacity
                size_t available_count; ///< Currently available buffers
                size_t in_use_count; ///< Currently in-use buffers
                size_t allocation_count; ///< Total allocations
                size_t allocation_failures; ///< Failed allocations (pool exhausted)
            };

            Stats get_stats() const;

            /**
     * @brief Pre-allocate more buffers
     *
     * @param count Number of additional buffers to allocate
     * @return Result<void> Success or error
     */
            Result<void> grow(size_t count);

        private:
            /**
     * @brief Allocate a new buffer block
     */
            Result<void> allocate_block();

            std::vector<std::vector<uint8_t> > blocks_; // Owning storage
            std::vector<uint8_t *> free_list_; // Available buffers
            mutable std::mutex mutex_;

            size_t max_size_;
            size_t buffer_size_;

            // Statistics
            mutable std::atomic<size_t> allocation_count_{0};
            mutable std::atomic<size_t> allocation_failures_{0};
        };

        // ============================================================================
        // BufferHandle Implementation
        // ============================================================================

        inline void BufferHandle::release() {
            if (data_ && pool_) {
                pool_->deallocate(data_);
            }
            data_ = nullptr;
            size_ = 0;
            pool_ = nullptr;
        }
    } // namespace gateway
} // namespace zatnett