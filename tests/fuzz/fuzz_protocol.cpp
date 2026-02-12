// Fuzz target: Wire protocol parsing — per testing-strategy.md §5.4
// Tests robustness of wire protocol message parsing against malformed input

#include <cstdint>
#include <cstddef>
#include <string>
#include "session/wire_protocol.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 64 * 1024) return 0;

    // Try to parse as a wire protocol message
    try {
        auto result = zatnett::session::WireProtocol::parse_message(data, size);
        (void)result;
    } catch (...) {
        // Expected for malformed input
    }

    return 0;
}
