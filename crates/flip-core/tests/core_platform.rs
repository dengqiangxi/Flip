// Consolidated integration test binary: core_platform (8 suites)

#[path = "suites/m3_integration.rs"]
mod m3_integration;

#[path = "suites/m4_integration.rs"]
mod m4_integration;

#[path = "suites/m5_integration.rs"]
mod m5_integration;

#[path = "suites/m6_integration.rs"]
mod m6_integration;

#[path = "suites/store_perf_bench.rs"]
mod store_perf_bench;

#[path = "suites/v02_phase5_window_layout.rs"]
mod v02_phase5_window_layout;

#[path = "suites/v03_phase1_assets.rs"]
mod v03_phase1_assets;

#[path = "suites/v05_m5_keepalive.rs"]
mod v05_m5_keepalive;
