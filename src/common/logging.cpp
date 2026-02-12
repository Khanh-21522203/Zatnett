#include "common/logging.hpp"
#include <spdlog/sinks/basic_file_sink.h>
#include <vector>

namespace zatnett {
    // Static member initialization
    LoggerConfig Logger::config_;
    std::shared_ptr<spdlog::logger> Logger::default_logger_;
    bool Logger::initialized_ = false;

    void Logger::init(const LoggerConfig &config) {
        if (initialized_) {
            return; // Already initialized
        }

        config_ = config;
        std::vector<spdlog::sink_ptr> sinks;

        // Console sink (stdout)
        if (config.stdout_enabled) {
            auto console_sink = std::make_shared<spdlog::sinks::stdout_sink_mt>();
            console_sink->set_level(spdlog::level::trace);
            sinks.push_back(console_sink);
        }

        // File sink with rotation
        if (config.file_enabled) {
            try {
                auto file_sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                    config.file_path,
                    config.max_file_size,
                    config.max_files
                );
                file_sink->set_level(spdlog::level::trace);
                sinks.push_back(file_sink);
            } catch (const spdlog::spdlog_ex &ex) {
                // If file logging fails, log to stderr and continue
                fprintf(stderr, "Failed to initialize file logging: %s\n", ex.what());
            }
        }

        // Create multi-sink logger
        default_logger_ = std::make_shared<spdlog::logger>(config.name, sinks.begin(), sinks.end());

        // Set log pattern
        if (config.json_format) {
            // JSON pattern for structured logging
            default_logger_->set_pattern(
                "{\"timestamp\":\"%Y-%m-%dT%H:%M:%S.%fZ\","
                "\"level\":\"%^%l%$\","
                "\"logger\":\"%n\","
                "\"message\":\"%v\","
                "\"thread\":%t}"
            );
        } else {
            // Human-readable pattern
            default_logger_->set_pattern(config.pattern);
        }

        // Set log level
        default_logger_->set_level(static_cast<spdlog::level::level_enum>(config.level));

        // Register as default logger
        spdlog::register_logger(default_logger_);
        spdlog::set_default_logger(default_logger_);

        // Enable backtrace support for debugging (stores last 32 messages)
        if (config.level == LogLevel::Debug || config.level == LogLevel::Trace) {
            default_logger_->enable_backtrace(32);
        }

        initialized_ = true;

        ZATNETT_INFO("Logger initialized: level={}, stdout={}, file={}",
                     static_cast<int>(config.level),
                     config.stdout_enabled,
                     config.file_enabled);
    }

    std::shared_ptr<spdlog::logger> Logger::get() {
        if (!initialized_) {
            // Initialize with defaults if not already done
            init();
        }
        return default_logger_;
    }

    void Logger::set_level(LogLevel level) {
        if (default_logger_) {
            default_logger_->set_level(static_cast<spdlog::level::level_enum>(level));
            config_.level = level;
        }
    }

    void Logger::flush() {
        if (default_logger_) {
            default_logger_->flush();
        }
    }

    void Logger::shutdown() {
        if (initialized_) {
            spdlog::shutdown();
            default_logger_.reset();
            initialized_ = false;
        }
    }

    std::shared_ptr<spdlog::logger> Logger::create_logger(
        const std::string &name,
        const LoggerConfig &config
    ) {
        std::vector<spdlog::sink_ptr> sinks;

        // Console sink
        if (config.stdout_enabled) {
            auto console_sink = std::make_shared<spdlog::sinks::stdout_sink_mt>();
            console_sink->set_level(spdlog::level::trace);
            sinks.push_back(console_sink);
        }

        // File sink
        if (config.file_enabled) {
            try {
                auto file_sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                    config.file_path,
                    config.max_file_size,
                    config.max_files
                );
                file_sink->set_level(spdlog::level::trace);
                sinks.push_back(file_sink);
            } catch (const spdlog::spdlog_ex &ex) {
                fprintf(stderr, "Failed to create file sink for logger %s: %s\n",
                        name.c_str(), ex.what());
            }
        }

        auto logger = std::make_shared<spdlog::logger>(name, sinks.begin(), sinks.end());
        logger->set_level(static_cast<spdlog::level::level_enum>(config.level));
        logger->set_pattern(config.pattern);

        spdlog::register_logger(logger);
        return logger;
    }
} // namespace zatnett