// Fuzz target: Policy YAML parsing — per testing-strategy.md §5.4
// Tests robustness of policy rule loading against malformed YAML

#include <cstdint>
#include <cstddef>
#include <string>
#include <fstream>
#include <cstdio>
#include "policy/engine.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 256 * 1024) return 0;

    // Write fuzz data to a temp file
    std::string tmp_path = "/tmp/fuzz_policy_XXXXXX";
    int fd = mkstemp(tmp_path.data());
    if (fd < 0) return 0;

    write(fd, data, size);
    close(fd);

    // Try to load as policy rules
    zatnett::policy::PolicyEngine::Config config;
    config.rules_path = tmp_path;
    config.enable_hot_reload = false;

    auto result = zatnett::policy::PolicyEngine::create(config);
    // We don't care about the result — just that it doesn't crash

    std::remove(tmp_path.c_str());
    return 0;
}
