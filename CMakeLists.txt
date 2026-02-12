cmake_minimum_required(VERSION 3.20)
project(Zatnett VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(BUILD_TESTS "Build unit and integration tests" OFF)

# ============================================================================
# Dependencies
# ============================================================================
include(FetchContent)

FetchContent_Declare(spdlog
        GIT_REPOSITORY https://github.com/gabime/spdlog.git
        GIT_TAG v1.13.0
        GIT_SHALLOW TRUE
)

FetchContent_Declare(yaml_cpp
        GIT_REPOSITORY https://github.com/jbeder/yaml-cpp.git
        GIT_TAG 0.8.0
        GIT_SHALLOW TRUE
)

FetchContent_Declare(nlohmann_json
        GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG v3.11.3
        GIT_SHALLOW TRUE
)

if(BUILD_TESTS)
    FetchContent_Declare(googletest
            GIT_REPOSITORY https://github.com/google/googletest.git
            GIT_TAG v1.14.0
            GIT_SHALLOW TRUE
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(spdlog yaml_cpp nlohmann_json googletest)
    enable_testing()
else()
    FetchContent_MakeAvailable(spdlog yaml_cpp nlohmann_json)
endif()

find_package(OpenSSL 3.0 REQUIRED)

# ============================================================================
# Core Library
# ============================================================================
# QUAN TRỌNG: Liệt kê cả file .cpp và .hpp ở đây để IDE nhận diện
add_library(zatnett_core STATIC
        # Common
        src/common/error.cpp
        src/common/error.hpp
        src/common/types.cpp
        src/common/types.hpp
        src/common/secure_string.cpp
        src/common/secure_string.hpp
        src/common/logging.cpp
        src/common/logging.hpp
        src/common/result.hpp

        # Crypto
        src/crypto/openssl_wrapper.cpp
        src/crypto/openssl_wrapper.hpp
        src/crypto/ca.cpp
        src/crypto/ca.hpp

        # Identity
        src/identity/jwks_cache.cpp
        src/identity/jwks_cache.hpp
        src/identity/validator.cpp
        src/identity/validator.hpp

        # Policy
        src/policy/types.cpp
        src/policy/types.hpp
        src/policy/engine.cpp
        src/policy/engine.hpp

        # Config
        src/config/config_store.cpp
        src/config/config_store.hpp

        # Session
        src/session/types.hpp
        src/session/session.cpp
        src/session/session.hpp
        src/session/session_store.cpp
        src/session/session_store.hpp
        src/session/wire_protocol.cpp
        src/session/wire_protocol.hpp

        # Gateway (Data Plane)
        src/gateway/buffer_pool.cpp
        src/gateway/buffer_pool.hpp
        src/gateway/tunnel_listener.cpp
        src/gateway/tunnel_listener.hpp
        src/gateway/session_enforcer.cpp
        src/gateway/session_enforcer.hpp
        src/gateway/backend_proxy.cpp
        src/gateway/backend_proxy.hpp

        # Admin (Control Plane)
        src/admin/cert_issuer.cpp
        src/admin/cert_issuer.hpp
        src/admin/health_check.cpp
        src/admin/health_check.hpp
        src/admin/admin_api.cpp
        src/admin/admin_api.hpp
        src/admin/graceful_shutdown.cpp
        src/admin/graceful_shutdown.hpp

        # Monitoring
        src/monitoring/prometheus_metrics.cpp
        src/monitoring/prometheus_metrics.hpp
        src/monitoring/metrics_server.cpp
        src/monitoring/metrics_server.hpp

        # Security
        src/security/security_types.hpp
        src/security/nonce_store.cpp
        src/security/nonce_store.hpp
        src/security/rate_limiter.cpp
        src/security/rate_limiter.hpp
        src/security/resource_monitor.cpp
        src/security/resource_monitor.hpp
        src/security/abuse_detector.cpp
        src/security/abuse_detector.hpp
)

target_include_directories(zatnett_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

target_link_libraries(zatnett_core
        PUBLIC
        spdlog::spdlog
        yaml-cpp::yaml-cpp
        nlohmann_json::nlohmann_json
        OpenSSL::SSL
        OpenSSL::Crypto
)

target_compile_options(zatnett_core PRIVATE
        -Wall -Wextra -Wpedantic
        -Wno-deprecated-declarations
)

# ============================================================================
# Main Executable
# ============================================================================
add_executable(zatnett_server src/main.cpp)
target_link_libraries(zatnett_server PRIVATE zatnett_core)

# ============================================================================
# Sanitizer / Coverage build options (per cicd.md §2.3)
# ============================================================================
option(ENABLE_ASAN "Enable AddressSanitizer + UBSan" OFF)
option(ENABLE_COVERAGE "Enable code coverage instrumentation" OFF)

if(ENABLE_ASAN)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g -O0)
    add_link_options(-fsanitize=address,undefined)
endif()

if(ENABLE_COVERAGE)
    add_compile_options(--coverage -fprofile-arcs -ftest-coverage)
    add_link_options(--coverage)
endif()

# ============================================================================
# Tests (per testing-strategy.md §3)
# ============================================================================
if(BUILD_TESTS)
    set(TEST_SOURCES
            tests/unit/result_test.cpp
            tests/unit/error_test.cpp
            tests/unit/secure_string_test.cpp
            tests/unit/crypto_test.cpp
            tests/unit/identity_test.cpp
            tests/unit/policy_test.cpp
            tests/unit/session_test.cpp
            tests/unit/admin_test.cpp
            tests/unit/metrics_test.cpp
    )

    foreach(TEST_FILE ${TEST_SOURCES})
        get_filename_component(TEST_NAME ${TEST_FILE} NAME_WE)
        add_executable(${TEST_NAME} ${TEST_FILE})
        target_link_libraries(${TEST_NAME} PRIVATE zatnett_core GTest::gtest GTest::gtest_main)
        add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
    endforeach()
endif()

# ============================================================================
# Fuzz targets (per testing-strategy.md §5.4, requires clang + libFuzzer)
# ============================================================================
option(BUILD_FUZZ "Build fuzz targets (requires clang with libFuzzer)" OFF)

if(BUILD_FUZZ)
    set(FUZZ_SOURCES
            tests/fuzz/fuzz_json.cpp
            tests/fuzz/fuzz_policy.cpp
            tests/fuzz/fuzz_protocol.cpp
    )

    foreach(FUZZ_FILE ${FUZZ_SOURCES})
        get_filename_component(FUZZ_NAME ${FUZZ_FILE} NAME_WE)
        add_executable(${FUZZ_NAME} ${FUZZ_FILE})
        target_link_libraries(${FUZZ_NAME} PRIVATE zatnett_core)
        target_compile_options(${FUZZ_NAME} PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(${FUZZ_NAME} PRIVATE -fsanitize=fuzzer,address,undefined)
    endforeach()
endif()
