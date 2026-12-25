use serde::{Deserialize, Serialize};

use crate::lens::ClusterLensKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandSource {
    Osc1337,
    InputFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellIntegrationStatus {
    Disabled,
    Injecting,
    Active,
    Unsupported,
    Limited,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandBlock {
    pub id: String,
    pub block_seq: u64,
    pub session_id: String,
    pub host_id: Option<String>,
    pub command: String,
    pub command_source: CommandSource,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub duration_ms: u64,
    pub shell: Option<String>,
    pub secret_filtered: bool,
    #[serde(default)]
    pub has_captured_output: bool,
    #[serde(default)]
    pub output_truncated: bool,
    #[serde(default)]
    pub output_bytes: usize,
    #[serde(default)]
    pub alt_screen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_kind: Option<ClusterLensKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_row_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_anomaly_count: Option<usize>,
}

impl Default for CommandBlock {
    fn default() -> Self {
        Self {
            id: String::new(),
            block_seq: 0,
            session_id: String::new(),
            host_id: None,
            command: String::new(),
            command_source: CommandSource::Osc1337,
            cwd: String::new(),
            exit_code: None,
            started_at: String::new(),
            ended_at: None,
            duration_ms: 0,
            shell: None,
            secret_filtered: false,
            has_captured_output: false,
            output_truncated: false,
            output_bytes: 0,
            alt_screen: false,
            lens_kind: None,
            lens_row_count: None,
            lens_anomaly_count: None,
        }
    }
}
