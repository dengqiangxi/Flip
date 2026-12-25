// Consolidated integration test binary: ssh_sftp_session (10 suites)

#[path = "suites/binary_output_crash_regression.rs"]
mod binary_output_crash_regression;

#[path = "suites/media_preview_integration.rs"]
mod media_preview_integration;

#[path = "suites/recording_worker_offload.rs"]
mod recording_worker_offload;

#[path = "suites/ssh_integration.rs"]
mod ssh_integration;

#[path = "suites/v02_phase1_privacy.rs"]
mod v02_phase1_privacy;

#[path = "suites/v02_phase2_sftp.rs"]
mod v02_phase2_sftp;

#[path = "suites/v03_phase2_recovery.rs"]
mod v03_phase2_recovery;

#[path = "suites/v03_phase4_sftp_resume.rs"]
mod v03_phase4_sftp_resume;

#[path = "suites/v051_m1_osc_park.rs"]
mod v051_m1_osc_park;

#[path = "suites/v061_terminal_ux_integration.rs"]
mod v061_terminal_ux_integration;
