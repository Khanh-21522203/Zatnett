#include "common/secure_string.hpp"
#include <stdexcept>

#ifdef __unix__
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace zatnett {
    // ============================================================================
    // MemoryLocker implementation
    // ============================================================================

    MemoryLocker::MemoryLocker(void *ptr, size_t size)
        : ptr_(ptr), size_(size), locked_(false) {
#ifdef __unix__
        if (ptr && size > 0) {
            // mlock locks entire pages, so we may lock more than requested
            // This is acceptable for security-sensitive data
            if (mlock(ptr, size) == 0) {
                locked_ = true;
            } else {
                // Log warning but don't fail - mlock is best-effort
                // Failure could be due to RLIMIT_MEMLOCK or insufficient privileges
            }
        }
#endif
    }

    MemoryLocker::~MemoryLocker() {
#ifdef __unix__
        if (locked_ && ptr_ &&size_ 
        >
        0
        ) {
            munlock(ptr_, size_);
        }
#endif
    }

    MemoryLocker::MemoryLocker(MemoryLocker &&other) noexcept
        : ptr_(other.ptr_), size_(other.size_), locked_(other.locked_) {
        other.ptr_ = nullptr;
        other.size_ = 0;
        other.locked_ = false;
    }

    MemoryLocker &MemoryLocker::operator=(MemoryLocker &&other) noexcept {
        if (this != &other) {
            // Unlock current memory if locked
#ifdef __unix__
            if (locked_ && ptr_ &&size_ 
            >
            0
            ) {
                munlock(ptr_, size_);
            }
#endif

            // Move from other
            ptr_ = other.ptr_;
            size_ = other.size_;
            locked_ = other.locked_;

            // Reset other
            other.ptr_ = nullptr;
            other.size_ = 0;
            other.locked_ = false;
        }
        return *this;
    }
} // namespace zatnett