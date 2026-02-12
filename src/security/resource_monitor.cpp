#include "resource_monitor.hpp"
#include "common/logging.hpp"
#include <fstream>
#include <sstream>
#include <unistd.h>
#include <sys/resource.h>
#include <dirent.h>

namespace zatnett {
    namespace security {
        Result<std::unique_ptr<ResourceMonitor> > ResourceMonitor::create(
            const ResourceThresholds &thresholds
        ) {
            return std::unique_ptr<ResourceMonitor>(new ResourceMonitor(thresholds));
        }

        ResourceMonitor::ResourceMonitor(const ResourceThresholds &thresholds)
            : thresholds_(thresholds)
              , last_cpu_check_(std::chrono::steady_clock::now()) {
            // Get system FD limit
            struct rlimit rl;
            if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
                // Use 90% of the soft limit as our tracking limit
                // We'll set our limit to be more conservative than the OS limit
            }

            ZATNETT_DEBUG("ResourceMonitor created: fd_warn={}%, fd_crit={}%, mem_warn={}%, mem_crit={}%",
                          thresholds_.fd_warning_percent, thresholds_.fd_critical_percent,
                          thresholds_.memory_warning_percent, thresholds_.memory_critical_percent);
        }

        ResourceMonitor::~ResourceMonitor() {
            stop();
        }

        void ResourceMonitor::set_session_count_callback(SessionCountCallback callback) {
            std::lock_guard<std::mutex> lock(mutex_);
            session_count_callback_ = std::move(callback);
        }

        void ResourceMonitor::set_alert_callback(AlertCallback callback) {
            std::lock_guard<std::mutex> lock(mutex_);
            alert_callback_ = std::move(callback);
        }

        void ResourceMonitor::set_session_limit(uint64_t limit) {
            std::lock_guard<std::mutex> lock(mutex_);
            session_limit_ = limit;
        }

        Result<void> ResourceMonitor::start(std::chrono::seconds interval) {
            std::lock_guard<std::mutex> lock(mutex_);

            if (running_.load()) {
                return std::unexpected(Error{
                    ErrorCode::AlreadyExists,
                    "ResourceMonitor already running",
                    "ResourceMonitor::start()"
                });
            }

            interval_ = interval;
            running_.store(true);
            monitor_thread_ = std::thread(&ResourceMonitor::monitor_loop, this);

            ZATNETT_INFO("ResourceMonitor started with interval={}s", interval.count());
            return {};
        }

        void ResourceMonitor::stop() {
            if (!running_.exchange(false)) {
                return; // Already stopped
            }

            if (monitor_thread_.joinable()) {
                monitor_thread_.join();
            }

            ZATNETT_INFO("ResourceMonitor stopped");
        }

        ResourceStatus ResourceMonitor::get_status() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return current_status_;
        }

        bool ResourceMonitor::is_healthy() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return current_status_.is_healthy();
        }

        bool ResourceMonitor::should_accept_connections() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return current_status_.should_accept();
        }

        ResourceStatus ResourceMonitor::update_now() {
            auto status = collect_status(); {
                std::lock_guard<std::mutex> lock(mutex_);
                current_status_ = status;
            }

            check_thresholds(status);
            updates_count_++;

            return status;
        }

        ResourceMonitor::Stats ResourceMonitor::get_stats() const {
            return Stats{
                updates_count_.load(),
                warning_events_.load(),
                critical_events_.load(),
                recovery_events_.load()
            };
        }

        void ResourceMonitor::monitor_loop() {
            ZATNETT_DEBUG("ResourceMonitor thread started");

            while (running_.load()) {
                update_now();

                // Sleep in small increments to allow quick shutdown
                for (int i = 0; i < interval_.count() && running_.load(); ++i) {
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                }
            }

            ZATNETT_DEBUG("ResourceMonitor thread exiting");
        }

        ResourceStatus ResourceMonitor::collect_status() const {
            ResourceStatus status;

            // Collect FD usage
            status.fd_usage_percent = get_fd_usage(status.fd_count, status.fd_limit);

            // Collect memory usage
            status.memory_usage_percent = get_memory_usage(status.memory_bytes, status.memory_limit);

            // Collect CPU usage
            status.cpu_usage_percent = get_cpu_usage();

            // Collect session usage
            status.session_usage_percent = get_session_usage(status.session_count, status.session_limit);

            // Check thresholds
            status.fd_warning = status.fd_usage_percent >= thresholds_.fd_warning_percent;
            status.fd_critical = status.fd_usage_percent >= thresholds_.fd_critical_percent;

            status.memory_warning = status.memory_usage_percent >= thresholds_.memory_warning_percent;
            status.memory_critical = status.memory_usage_percent >= thresholds_.memory_critical_percent;

            status.cpu_warning = status.cpu_usage_percent >= thresholds_.cpu_warning_percent;
            status.cpu_critical = status.cpu_usage_percent >= thresholds_.cpu_critical_percent;

            status.session_warning = status.session_usage_percent >= thresholds_.session_warning_percent;
            status.session_critical = status.session_usage_percent >= thresholds_.session_critical_percent;

            return status;
        }

        double ResourceMonitor::get_fd_usage(uint64_t &count, uint64_t &limit) const {
            // Get current FD count from /proc/self/fd
            count = 0;

            // Count entries in /proc/self/fd
            DIR *dir = opendir("/proc/self/fd");
            if (dir) {
                struct dirent *entry;
                while ((entry = readdir(dir)) != nullptr) {
                    if (entry->d_name[0] != '.') {
                        count++;
                    }
                }
                closedir(dir);
                // Subtract 3 for stdin, stdout, stderr and the dir fd itself
                if (count > 4) count -= 1; // Account for dir fd used during counting
            }

            // Get FD limit
            struct rlimit rl;
            if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
                limit = rl.rlim_cur;
            } else {
                limit = 1024; // Default assumption
            }

            if (limit == 0) return 0.0;
            return (static_cast<double>(count) / limit) * 100.0;
        }

        double ResourceMonitor::get_memory_usage(uint64_t &bytes, uint64_t &limit) const {
            bytes = 0;

            // Read RSS from /proc/self/status
            std::ifstream status("/proc/self/status");
            if (status.is_open()) {
                std::string line;
                while (std::getline(status, line)) {
                    if (line.substr(0, 6) == "VmRSS:") {
                        // VmRSS is in kB
                        std::istringstream iss(line.substr(6));
                        uint64_t kb;
                        if (iss >> kb) {
                            bytes = kb * 1024;
                        }
                        break;
                    }
                }
            }

            limit = memory_limit_;

            if (limit == 0) return 0.0;
            return (static_cast<double>(bytes) / limit) * 100.0;
        }

        double ResourceMonitor::get_cpu_usage() const {
            auto now = std::chrono::steady_clock::now();

            // Read CPU time from /proc/self/stat
            std::ifstream stat("/proc/self/stat");
            if (!stat.is_open()) {
                return 0.0;
            }

            std::string line;
            if (!std::getline(stat, line)) {
                return 0.0;
            }

            // Parse the stat line - we need utime (14) and stime (15)
            // Fields are space-separated, but comm (field 2) may contain spaces
            // Find the last ) to skip comm field
            size_t last_paren = line.rfind(')');
            if (last_paren == std::string::npos) {
                return 0.0;
            }

            std::istringstream iss(line.substr(last_paren + 2));
            std::string token;

            // Skip fields 3-13 (state, ppid, pgrp, session, tty_nr, tpgid, flags,
            // minflt, cminflt, majflt, cmajflt)
            for (int i = 0; i < 11; ++i) {
                iss >> token;
            }

            // Read utime and stime (in clock ticks)
            uint64_t utime, stime;
            iss >> utime >> stime;

            uint64_t current_cpu_time = (utime + stime) * (1000000000ULL / sysconf(_SC_CLK_TCK));
            uint64_t current_wall_time = std::chrono::duration_cast<std::chrono::nanoseconds>(
                now.time_since_epoch()).count();

            // Calculate CPU percentage
            double cpu_percent = 0.0;

            if (last_cpu_time_ns_ > 0 && last_wall_time_ns_ > 0) {
                uint64_t cpu_delta = current_cpu_time - last_cpu_time_ns_;
                uint64_t wall_delta = current_wall_time - last_wall_time_ns_;

                if (wall_delta > 0) {
                    // CPU usage as percentage of one core
                    cpu_percent = (static_cast<double>(cpu_delta) / wall_delta) * 100.0;

                    // Clamp to reasonable values
                    if (cpu_percent < 0.0) cpu_percent = 0.0;
                    if (cpu_percent > 100.0 * sysconf(_SC_NPROCESSORS_ONLN)) {
                        cpu_percent = 100.0 * sysconf(_SC_NPROCESSORS_ONLN);
                    }
                }
            }

            // Update last values (mutable for caching)
            last_cpu_time_ns_ = current_cpu_time;
            last_wall_time_ns_ = current_wall_time;
            last_cpu_check_ = now;

            return cpu_percent;
        }

        double ResourceMonitor::get_session_usage(uint64_t &count, uint64_t &limit) const {
            count = 0;

            if (session_count_callback_) {
                count = session_count_callback_();
            }

            limit = session_limit_;

            if (limit == 0) return 0.0;
            return (static_cast<double>(count) / limit) * 100.0;
        }

        void ResourceMonitor::check_thresholds(const ResourceStatus &status) {
            bool is_warning = status.any_warning();
            bool is_critical = status.any_critical();

            // Handle critical events
            if (is_critical && !was_critical_) {
                critical_events_++;

                ZATNETT_LOG_ERROR("Resource CRITICAL: fd={:.1f}%, mem={:.1f}%, cpu={:.1f}%, sessions={:.1f}%",
                                  status.fd_usage_percent, status.memory_usage_percent,
                                  status.cpu_usage_percent, status.session_usage_percent);

                if (alert_callback_) {
                    if (status.fd_critical) {
                        alert_callback_("file_descriptors", status.fd_usage_percent, true);
                    }
                    if (status.memory_critical) {
                        alert_callback_("memory", status.memory_usage_percent, true);
                    }
                    if (status.cpu_critical) {
                        alert_callback_("cpu", status.cpu_usage_percent, true);
                    }
                    if (status.session_critical) {
                        alert_callback_("sessions", status.session_usage_percent, true);
                    }
                }
            }
            // Handle warning events (only if not critical)
            else if (is_warning && !was_warning_ && !is_critical) {
                warning_events_++;

                ZATNETT_WARN("Resource WARNING: fd={:.1f}%, mem={:.1f}%, cpu={:.1f}%, sessions={:.1f}%",
                             status.fd_usage_percent, status.memory_usage_percent,
                             status.cpu_usage_percent, status.session_usage_percent);

                if (alert_callback_) {
                    if (status.fd_warning && !status.fd_critical) {
                        alert_callback_("file_descriptors", status.fd_usage_percent, false);
                    }
                    if (status.memory_warning && !status.memory_critical) {
                        alert_callback_("memory", status.memory_usage_percent, false);
                    }
                    if (status.cpu_warning && !status.cpu_critical) {
                        alert_callback_("cpu", status.cpu_usage_percent, false);
                    }
                    if (status.session_warning && !status.session_critical) {
                        alert_callback_("sessions", status.session_usage_percent, false);
                    }
                }
            }
            // Handle recovery
            else if (!is_warning && (was_warning_ || was_critical_)) {
                recovery_events_++;

                ZATNETT_INFO("Resource RECOVERED: fd={:.1f}%, mem={:.1f}%, cpu={:.1f}%, sessions={:.1f}%",
                             status.fd_usage_percent, status.memory_usage_percent,
                             status.cpu_usage_percent, status.session_usage_percent);
            }

            was_warning_ = is_warning;
            was_critical_ = is_critical;
        }
    } // namespace security
} // namespace zatnett