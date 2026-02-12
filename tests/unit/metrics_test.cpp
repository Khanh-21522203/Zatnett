#include <gtest/gtest.h>
#include "monitoring/prometheus_metrics.hpp"

using namespace zatnett::monitoring;

// ============================================================================
// Metric Primitives Tests — per testing-strategy.md §3.2 (monitoring/)
// ============================================================================

TEST(CounterTest, InitialValueIsZero) {
    Counter c;
    EXPECT_DOUBLE_EQ(c.value(), 0.0);
}

TEST(CounterTest, IncrementByDefault) {
    Counter c;
    c.increment();
    EXPECT_DOUBLE_EQ(c.value(), 1.0);
}

TEST(CounterTest, IncrementByValue) {
    Counter c;
    c.increment(5.0);
    EXPECT_DOUBLE_EQ(c.value(), 5.0);
}

TEST(CounterTest, MultipleIncrements) {
    Counter c;
    c.increment(1.0);
    c.increment(2.0);
    c.increment(3.0);
    EXPECT_DOUBLE_EQ(c.value(), 6.0);
}

TEST(GaugeTest, InitialValueIsZero) {
    Gauge g;
    EXPECT_DOUBLE_EQ(g.value(), 0.0);
}

TEST(GaugeTest, SetValue) {
    Gauge g;
    g.set(42.0);
    EXPECT_DOUBLE_EQ(g.value(), 42.0);
}

TEST(GaugeTest, IncrementAndDecrement) {
    Gauge g;
    g.set(10.0);
    g.increment(5.0);
    EXPECT_DOUBLE_EQ(g.value(), 15.0);
    g.decrement(3.0);
    EXPECT_DOUBLE_EQ(g.value(), 12.0);
}

TEST(GaugeTest, SetOverwritesPrevious) {
    Gauge g;
    g.set(100.0);
    g.set(42.0);
    EXPECT_DOUBLE_EQ(g.value(), 42.0);
}

TEST(HistogramTest, ObserveAndCount) {
    Histogram h({0.1, 0.5, 1.0, 5.0});
    h.observe(0.05);
    h.observe(0.3);
    h.observe(2.0);
    EXPECT_EQ(h.count(), 3);
}

TEST(HistogramTest, RenderContainsBuckets) {
    Histogram h({0.1, 0.5, 1.0});
    h.observe(0.05);
    h.observe(0.3);
    h.observe(2.0);

    std::string rendered = h.render("test_histogram", "");
    EXPECT_NE(rendered.find("test_histogram_bucket"), std::string::npos);
    EXPECT_NE(rendered.find("le=\"+Inf\""), std::string::npos);
    EXPECT_NE(rendered.find("test_histogram_sum"), std::string::npos);
    EXPECT_NE(rendered.find("test_histogram_count"), std::string::npos);
}

TEST(LabeledCounterTest, IncrementWithLabels) {
    LabeledCounter lc;
    lc.increment("result=\"success\"", 1.0);
    lc.increment("result=\"failure\"", 2.0);
    lc.increment("result=\"success\"", 3.0);

    auto snap = lc.snapshot();
    EXPECT_EQ(snap.size(), 2);
    EXPECT_DOUBLE_EQ(snap["result=\"success\""], 4.0);
    EXPECT_DOUBLE_EQ(snap["result=\"failure\""], 2.0);
}

TEST(LabeledCounterTest, EmptySnapshot) {
    LabeledCounter lc;
    auto snap = lc.snapshot();
    EXPECT_TRUE(snap.empty());
}

TEST(LabeledHistogramTest, ObserveWithLabels) {
    LabeledHistogram lh({0.1, 0.5, 1.0});
    lh.observe("method=\"GET\"", 0.05);
    lh.observe("method=\"POST\"", 0.3);
    lh.observe("method=\"GET\"", 0.8);

    std::string rendered = lh.render("test_labeled_hist");
    EXPECT_NE(rendered.find("method=\"GET\""), std::string::npos);
    EXPECT_NE(rendered.find("method=\"POST\""), std::string::npos);
}

// ============================================================================
// MetricsRegistry Tests
// ============================================================================

TEST(MetricsRegistryTest, SingletonInstance) {
    auto& r1 = MetricsRegistry::instance();
    auto& r2 = MetricsRegistry::instance();
    EXPECT_EQ(&r1, &r2);
}

TEST(MetricsRegistryTest, GenerateExpositionNotEmpty) {
    auto& reg = MetricsRegistry::instance();
    std::string exposition = reg.generate_exposition();
    EXPECT_FALSE(exposition.empty());
    // Should contain at least some metric names
    EXPECT_NE(exposition.find("zatnett_uptime_seconds"), std::string::npos);
    EXPECT_NE(exposition.find("zatnett_sessions_active"), std::string::npos);
    EXPECT_NE(exposition.find("zatnett_auth_attempts_total"), std::string::npos);
}

TEST(MetricsRegistryTest, ExpositionContainsHelpAndType) {
    auto& reg = MetricsRegistry::instance();
    std::string exposition = reg.generate_exposition();
    EXPECT_NE(exposition.find("# HELP"), std::string::npos);
    EXPECT_NE(exposition.find("# TYPE"), std::string::npos);
}

TEST(MetricsRegistryTest, IncrementAndExpose) {
    auto& reg = MetricsRegistry::instance();
    reg.auth_attempts_total.increment("result=\"success\"", 1.0);

    std::string exposition = reg.generate_exposition();
    EXPECT_NE(exposition.find("zatnett_auth_attempts_total"), std::string::npos);
}

TEST(MetricsRegistryTest, SystemGaugesUpdate) {
    auto& reg = MetricsRegistry::instance();
    reg.record_start_time();
    reg.update_system_gauges();

    // Uptime should be > 0 after recording start time
    EXPECT_GT(reg.uptime_seconds.value(), 0.0);
    // FD count should be > 0 (we at least have stdin/stdout/stderr)
    EXPECT_GT(reg.file_descriptors_used.value(), 0.0);
}
