// Consolidated integration test binary: mcp_ops_security (7 suites)

#[path = "suites/v02_phase3_governance.rs"]
mod v02_phase3_governance;

#[path = "suites/v02_phase4_mcp_sftp.rs"]
mod v02_phase4_mcp_sftp;

#[path = "suites/v05_m1_policy.rs"]
mod v05_m1_policy;

#[path = "suites/v05_m2_ops_center.rs"]
mod v05_m2_ops_center;

#[path = "suites/v05_m3_knowledge.rs"]
mod v05_m3_knowledge;

#[path = "suites/v05_m4_handoff.rs"]
mod v05_m4_handoff;

#[path = "suites/v051_m3_handoff_wait.rs"]
mod v051_m3_handoff_wait;
