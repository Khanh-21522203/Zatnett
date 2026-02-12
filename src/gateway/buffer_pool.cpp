#include "buffer_pool.hpp"
#include "common/logging.hpp"

namespace zatnett {
    namespace gateway {
        // ============================================================================
        // BufferPool Implementation
        // ============================================================================

        BufferPool::BufferPool(size_t initial_size, size_t max_size)
            : max_size_(max_size)
              , buffer_size_(BUFFER_SIZE) {
            std::lock_guard lock(mutex_);

            // Pre-allocate initial buffers
            size_t to_allocate = std::min(initial_size, max_size);

            blocks_.reserve((to_allocate * buffer_size_ / (1024 * 1024)) + 1); // Reserve ~1MB per block

            for (size_t i = 0; i < to_allocate; ++i) {
                if (!allocate_block().has_value()) {
                    ZATNETT_WARN("BufferPool: Failed to allocate initial buffer {}/{}", i, to_allocate);
                    break;
                }
            }

            ZATNETT_INFO("BufferPool created with {} buffers ({} MB), max {} buffers",
                         free_list_.size(),
                         (free_list_.size() * buffer_size_) / (1024 * 1024),
                         max_size_);
        }

        BufferPool::~BufferPool() {
            std::lock_guard lock(mutex_);
            // Buffers are owned by blocks_, which are automatically freed
            ZATNETT_DEBUG("BufferPool destroyed (allocations: {}, failures: {})",
                          allocation_count_.load(), allocation_failures_.load());
        }

        BufferHandle BufferPool::allocate() {
            std::lock_guard lock(mutex_);

            allocation_count_.fetch_add(1, std::memory_order_relaxed);

            // Try to get from free list
            if (!free_list_.empty()) {
                uint8_t *buffer = free_list_.back();
                free_list_.pop_back();

                // Zero the buffer for security
                std::memset(buffer, 0, buffer_size_);

                return BufferHandle({buffer, buffer_size_}, this);
            }

            // Pool exhausted - try to grow if allowed
            if (blocks_.size() < max_size_) {
                auto result = allocate_block();
                if (result.has_value() && !free_list_.empty()) {
                    uint8_t *buffer = free_list_.back();
                    free_list_.pop_back();
                    std::memset(buffer, 0, buffer_size_);
                    return BufferHandle({buffer, buffer_size_}, this);
                }
            }

            // Cannot allocate
            allocation_failures_.fetch_add(1, std::memory_order_relaxed);
            ZATNETT_WARN("BufferPool exhausted (capacity: {}, in use: {})",
                         blocks_.size(), blocks_.size() - free_list_.size());

            return BufferHandle();
        }

        void BufferPool::deallocate(uint8_t *buffer) {
            if (!buffer) return;

            std::lock_guard lock(mutex_);
            free_list_.push_back(buffer);
        }

        BufferPool::Stats BufferPool::get_stats() const {
            std::lock_guard lock(mutex_);

            return Stats{
                .total_capacity = blocks_.size(),
                .available_count = free_list_.size(),
                .in_use_count = blocks_.size() - free_list_.size(),
                .allocation_count = allocation_count_.load(std::memory_order_relaxed),
                .allocation_failures = allocation_failures_.load(std::memory_order_relaxed)
            };
        }

        Result<void> BufferPool::grow(size_t count) {
            std::lock_guard lock(mutex_);

            if (blocks_.size() + count > max_size_) {
                count = max_size_ - blocks_.size();
            }

            if (count == 0) {
                return std::unexpected(Error{
                    ErrorCode::SessionLimitExceeded,
                    "Buffer pool at maximum capacity",
                    "BufferPool::grow"
                });
            }

            for (size_t i = 0; i < count; ++i) {
                auto result = allocate_block();
                if (!result.has_value()) {
                    ZATNETT_WARN("BufferPool: Failed to grow pool at buffer {}/{}", i, count);
                    break;
                }
            }

            ZATNETT_DEBUG("BufferPool grew by {} buffers (total: {})", count, blocks_.size());
            return {};
        }

        Result<void> BufferPool::allocate_block() {
            // Note: This is called with mutex already held

            try {
                // Allocate a single buffer
                blocks_.emplace_back(buffer_size_);

                std::vector<uint8_t> &block = blocks_.back();
                free_list_.push_back(block.data());

                return {};
            } catch (const std::bad_alloc &) {
                return std::unexpected(Error{
                    ErrorCode::InternalError,
                    "Failed to allocate buffer memory",
                    "BufferPool::allocate_block"
                });
            }
        }
    } // namespace gateway
} // namespace zatnett