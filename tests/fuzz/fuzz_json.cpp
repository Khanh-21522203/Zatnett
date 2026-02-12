// Fuzz target: JSON parsing — per testing-strategy.md §5.4
// Tests robustness of JSON parsing against malformed input

#include <cstdint>
#include <cstddef>
#include <string>
#include <nlohmann/json.hpp>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 1024 * 1024) return 0;

    std::string input(reinterpret_cast<const char*>(data), size);

    try {
        auto j = nlohmann::json::parse(input);
        // Exercise serialization round-trip
        std::string dumped = j.dump();
        auto reparsed = nlohmann::json::parse(dumped);
        (void)reparsed;
    } catch (...) {
        // Expected for malformed input
    }

    return 0;
}
