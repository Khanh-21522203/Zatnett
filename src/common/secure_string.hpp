#pragma once

#include <vector>
#include <string>
#include <cstring>
#include <cstdint>
#include <algorithm>

namespace zatnett {
    /**
 * @brief Secure buffer that zeros memory on destruction
 *
 * This class ensures that sensitive data (keys, passwords, tokens)
 * is securely wiped from memory when destroyed.
 *
 * Uses OPENSSL_cleanse() for secure memory zeroing if available,
 * otherwise uses a volatile pointer to prevent compiler optimization.
 */
    class SecureBuffer {
    public:
        SecureBuffer() = default;

        explicit SecureBuffer(size_t size)
            : data_(size) {
        }

        SecureBuffer(const uint8_t *data, size_t size)
            : data_(data, data + size) {
        }

        SecureBuffer(std::initializer_list<uint8_t> init)
            : data_(init) {
        }

        ~SecureBuffer() {
            clear();
        }

        // Move-only (prevent copying secrets)
        SecureBuffer(SecureBuffer &&other) noexcept
            : data_(std::move(other.data_)) {
            other.data_.clear();
        }

        SecureBuffer &operator=(SecureBuffer &&other) noexcept {
            if (this != &other) {
                clear(); // Clear current data before overwriting
                data_ = std::move(other.data_);
                other.data_.clear();
            }
            return *this;
        }

        // Delete copy operations
        SecureBuffer(const SecureBuffer &) = delete;

        SecureBuffer &operator=(const SecureBuffer &) = delete;

        // Accessors
        uint8_t *data() noexcept { return data_.data(); }
        const uint8_t *data() const noexcept { return data_.data(); }
        size_t size() const noexcept { return data_.size(); }
        bool empty() const noexcept { return data_.empty(); }

        uint8_t &operator[](size_t idx) { return data_[idx]; }
        const uint8_t &operator[](size_t idx) const { return data_[idx]; }

        // Iterators
        auto begin() noexcept { return data_.begin(); }
        auto end() noexcept { return data_.end(); }
        auto begin() const noexcept { return data_.begin(); }
        auto end() const noexcept { return data_.end(); }

        /**
     * @brief Securely clear the buffer
     *
     * Uses a platform-specific secure memory wipe if available.
     */
        void clear() {
            if (!data_.empty()) {
                secure_zero(data_.data(), data_.size());
                data_.clear();
                data_.shrink_to_fit();
            }
        }

        /**
     * @brief Resize the buffer (new bytes are zeroed)
     */
        void resize(size_t new_size) {
            if (new_size < data_.size()) {
                // Zero the bytes that will be removed
                secure_zero(data_.data() + new_size, data_.size() - new_size);
            }
            data_.resize(new_size);
        }

        /**
     * @brief Append data to the buffer
     */
        void append(const uint8_t *data, size_t size) {
            data_.insert(data_.end(), data, data + size);
        }

        /**
     * @brief Compare with another buffer (constant-time for security)
     */
        bool constant_time_equals(const SecureBuffer &other) const {
            if (data_.size() != other.data_.size()) {
                return false;
            }

            // Constant-time comparison to prevent timing attacks
            uint8_t result = 0;
            for (size_t i = 0; i < data_.size(); ++i) {
                result |= data_[i] ^ other.data_[i];
            }
            return result == 0;
        }

    private:
        std::vector<uint8_t> data_;

        /**
     * @brief Securely zero memory
     *
     * Uses OPENSSL_cleanse if available, otherwise uses a volatile
     * pointer to prevent compiler optimizations.
     */
        static void secure_zero(void *ptr, size_t len) {
            if (len == 0) return;

            // Try to use OPENSSL_cleanse if available
#ifdef OPENSSL_CLEANSE_AVAILABLE
            OPENSSL_cleanse(ptr, len);
#else
            // Fallback: use volatile pointer to prevent optimization
            volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
            while (len--) {
                *p++ = 0;
            }
#endif
        }
    };

    /**
 * @brief Secure string for passwords, tokens, and other secrets
 *
 * This is a null-terminated string wrapper that securely zeros
 * memory on destruction. It's designed for compatibility with
 * C APIs while maintaining security.
 */
    class SecureString {
    public:
        SecureString() = default;

        explicit SecureString(std::string_view str)
            : buffer_(str.size() + 1) {
            std::memcpy(buffer_.data(), str.data(), str.size());
            buffer_[str.size()] = '\0'; // Null-terminate
        }

        explicit SecureString(const char *str)
            : SecureString(std::string_view(str ? str : "")) {
        }

        explicit SecureString(const std::string &str)
            : SecureString(std::string_view(str)) {
        }

        // Move-only
        SecureString(SecureString &&) noexcept = default;

        SecureString &operator=(SecureString &&) noexcept = default;

        // Delete copy operations
        SecureString(const SecureString &) = delete;

        SecureString &operator=(const SecureString &) = delete;

        // Accessors
        const char *c_str() const noexcept {
            return buffer_.empty() ? "" : reinterpret_cast<const char *>(buffer_.data());
        }

        size_t size() const noexcept {
            return buffer_.empty() ? 0 : buffer_.size() - 1; // Exclude null terminator
        }

        bool empty() const noexcept {
            return size() == 0;
        }

        char operator[](size_t idx) const {
            return reinterpret_cast<const char *>(buffer_.data())[idx];
        }

        void clear() {
            buffer_.clear();
        }

        /**
     * @brief Compare with another string (constant-time for security)
     */
        bool constant_time_equals(const SecureString &other) const {
            return buffer_.constant_time_equals(other.buffer_);
        }

        /**
     * @brief Compare with a C string (constant-time)
     */
        bool constant_time_equals(const char *other) const {
            SecureString temp(other);
            return constant_time_equals(temp);
        }

    private:
        SecureBuffer buffer_; // Null-terminated for compatibility
    };

    /**
 * @brief RAII wrapper for mlock() to prevent swapping
 *
 * Locks memory pages containing the buffer to prevent them
 * from being written to swap space.
 */
    class MemoryLocker {
    public:
        explicit MemoryLocker(void *ptr, size_t size);

        ~MemoryLocker();

        // Move-only
        MemoryLocker(MemoryLocker &&other) noexcept;

        MemoryLocker &operator=(MemoryLocker &&other) noexcept;

        // Delete copy operations
        MemoryLocker(const MemoryLocker &) = delete;

        MemoryLocker &operator=(const MemoryLocker &) = delete;

        bool is_locked() const noexcept { return locked_; }

    private:
        void *ptr_;
        size_t size_;
        bool locked_;
    };
} // namespace zatnett