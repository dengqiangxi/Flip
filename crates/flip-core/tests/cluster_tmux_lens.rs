// Consolidated integration test binary: cluster_tmux_lens (9 suites)

#[path = "suites/v04_cluster_m1.rs"]
mod v04_cluster_m1;

#[path = "suites/v04_cluster_m2.rs"]
mod v04_cluster_m2;

#[path = "suites/v04_cluster_m3.rs"]
mod v04_cluster_m3;

#[path = "suites/v04_cluster_m4.rs"]
mod v04_cluster_m4;

#[path = "suites/v04_cluster_m5.rs"]
mod v04_cluster_m5;

#[path = "suites/v04_cluster_m6_acceptance.rs"]
mod v04_cluster_m6_acceptance;

#[path = "suites/v051_m2_lenses.rs"]
mod v051_m2_lenses;

#[path = "suites/v052_rich_search_templates.rs"]
mod v052_rich_search_templates;

#[path = "suites/v060_tmux_integration.rs"]
mod v060_tmux_integration;
