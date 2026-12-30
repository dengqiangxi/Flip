//! Cloud-native zero-public-IP SSH templates (AWS SSM, GCP IAP, Cloudflare Access, Tailscale,
//! Bastion) and CLI-backed dynamic host discovery/import for AWS EC2, GCP Compute, Hetzner,
//! Alibaba Cloud ECS, and Tencent Cloud CVM.
//!
//! Security & design invariants:
//! - Zero cloud SDK bloat and zero credential storage inside Flip: leverages the user's already
//!   authenticated local CLIs (`aws`, `gcloud`, `hcloud`, `aliyun`, `tccli`) strictly read-only.
//! - Every CLI parameter (`region`, `profile`, `project`, instance/zone identifiers) is validated
//!   against option injection and shell metacharacters before invocation or `ProxyCommand` templating.
//! - Re-importing instances into dynamic groups is idempotent by `cloud:<provider>:<instance_id>`
//!   tag and strictly preserves local SSH keys, identities, passwords, and favorite flags.

use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::discovery::{
    find_cli_binary, is_cli_executable, run_command_bounded, validate_safe_cli_token,
};
use crate::error::{FlipError, FlipResult};
use crate::store::Store;
use crate::store::entities::{
    GroupInput, HostEnvironment, HostInput, HostProtectionMode, SshConfigData,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProviderKind {
    AwsSsm,
    GcpIap,
    Hetzner,
    AliyunEcs,
    TencentCvm,
}

impl CloudProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwsSsm => "aws_ssm",
            Self::GcpIap => "gcp_iap",
            Self::Hetzner => "hetzner",
            Self::AliyunEcs => "aliyun_ecs",
            Self::TencentCvm => "tencent_cvm",
        }
    }

    pub fn cli_binary(&self) -> &'static str {
        match self {
            Self::AwsSsm => "aws",
            Self::GcpIap => "gcloud",
            Self::Hetzner => "hcloud",
            Self::AliyunEcs => "aliyun",
            Self::TencentCvm => "tccli",
        }
    }

    fn brew_formula(self) -> Option<&'static str> {
        match self {
            Self::AliyunEcs => Some("aliyun-cli"),
            Self::AwsSsm => Some("awscli"),
            Self::Hetzner => Some("hcloud"),
            Self::GcpIap | Self::TencentCvm => None,
        }
    }

    pub fn default_group_label(&self) -> &'static str {
        match self {
            Self::AwsSsm => "AWS EC2",
            Self::GcpIap => "GCP Compute",
            Self::Hetzner => "Hetzner Cloud",
            Self::AliyunEcs => "Alibaba Cloud ECS",
            Self::TencentCvm => "Tencent Cloud CVM",
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudCliStatus {
    pub provider: CloudProviderKind,
    pub cli_binary: String,
    pub installed: bool,
    pub install_command: Option<String>,
}

fn homebrew() -> Option<&'static Path> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    // Never resolve the package manager from a project or a caller-controlled PATH.
    ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
        .into_iter()
        .map(Path::new)
        .find(|path| is_cli_executable(path))
}

pub fn cloud_cli_status(provider: CloudProviderKind) -> CloudCliStatus {
    let installed = find_cli_binary(provider.cli_binary()).is_some();
    CloudCliStatus {
        provider,
        cli_binary: provider.cli_binary().into(),
        installed,
        install_command: provider
            .brew_formula()
            .filter(|_| !installed && homebrew().is_some())
            .map(|formula| format!("brew install {formula}")),
    }
}

static CLOUD_INSTALL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn install_cloud_cli(provider: CloudProviderKind) -> FlipResult<CloudCliStatus> {
    let _guard = CLOUD_INSTALL.try_lock().map_err(|_| {
        FlipError::LockConflict("another cloud CLI installation is in progress".into())
    })?;
    let status = cloud_cli_status(provider);
    if status.installed {
        return Ok(status);
    }
    let brew = homebrew().ok_or_else(|| FlipError::NotFound("Homebrew on macOS".into()))?;
    run_brew_install(brew, provider, Duration::from_secs(600)).await?;
    let status = cloud_cli_status(provider);
    if !status.installed {
        return Err(FlipError::NotFound(format!(
            "Homebrew finished but {} is not executable in the search path",
            status.cli_binary
        )));
    }
    Ok(status)
}

async fn run_brew_install(
    brew: &Path,
    provider: CloudProviderKind,
    timeout: Duration,
) -> FlipResult<()> {
    let formula = provider
        .brew_formula()
        .ok_or_else(|| FlipError::InvalidArgument("manual installation required".into()))?;
    let mut cmd = tokio::process::Command::new(brew);
    cmd.args(["install", formula])
        .current_dir("/")
        .env(
            "PATH",
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        )
        .env("NONINTERACTIVE", "1")
        .env("HOMEBREW_NO_INSTALL_CLEANUP", "1")
        .env("HOMEBREW_NO_ANALYTICS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd.spawn()?;
    let Ok(result) = tokio::time::timeout(timeout, child.wait()).await else {
        #[cfg(unix)]
        if let Some(pid) = child.id() {
            // SAFETY: process_group(0) places this child and its downloads in a fresh group.
            unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) };
        }
        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "Homebrew timed out").into());
    };
    let exit = result?;
    if !exit.success() {
        // Homebrew logs can contain private registry and proxy credentials.
        return Err(
            std::io::Error::other(format!("brew install {formula} failed ({exit})")).into(),
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudProxyTemplate {
    pub id: String,
    pub provider: String,
    pub label: String,
    pub description: String,
    pub proxy_command: String,
    pub address_hint: String,
    pub cli_binary: String,
    pub cli_available: bool,
}

/// Built-in zero-public-IP SSH `ProxyCommand` templates ready to apply to any host or group.
pub fn list_cloud_proxy_templates() -> Vec<CloudProxyTemplate> {
    vec![
        CloudProxyTemplate {
            id: "aws_ssm".into(),
            provider: "aws".into(),
            label: "AWS EC2 (SSM Session Manager)".into(),
            description: "Connect to private EC2 instances without port 22 via AWS SSM; set Host address to Instance ID (i-...).".into(),
            proxy_command: "aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters 'portNumber=%p'".into(),
            address_hint: "i-0123456789abcdef0".into(),
            cli_binary: "aws".into(),
            cli_available: find_cli_binary("aws").is_some(),
        },
        CloudProxyTemplate {
            id: "gcp_iap".into(),
            provider: "gcp".into(),
            label: "GCP Compute Engine (IAP Tunnel)".into(),
            description: "Tunnel SSH through Identity-Aware Proxy without external IP; replace <ZONE> and <PROJECT>.".into(),
            proxy_command: "gcloud compute start-iap-tunnel %h %p --listen-on-stdin --zone=<ZONE> --project=<PROJECT>".into(),
            address_hint: "prod-api-01".into(),
            cli_binary: "gcloud".into(),
            cli_available: find_cli_binary("gcloud").is_some(),
        },
        CloudProxyTemplate {
            id: "cloudflare_access".into(),
            provider: "cloudflare".into(),
            label: "Cloudflare Access (cloudflared)".into(),
            description: "Route SSH over Cloudflare Zero Trust Tunnel using cloudflared.".into(),
            proxy_command: "cloudflared access ssh --hostname %h".into(),
            address_hint: "ssh.internal.example.com".into(),
            cli_binary: "cloudflared".into(),
            cli_available: find_cli_binary("cloudflared").is_some(),
        },
        CloudProxyTemplate {
            id: "tailscale_nc".into(),
            provider: "tailscale".into(),
            label: "Tailscale Private Mesh (tailscale nc)".into(),
            description: "Dial private Tailnet nodes directly through local tailscaled without exposing port 22.".into(),
            proxy_command: "tailscale nc %h %p".into(),
            address_hint: "prod-db.tailnet.ts.net".into(),
            cli_binary: "tailscale".into(),
            cli_available: find_cli_binary("tailscale").is_some(),
        },
        CloudProxyTemplate {
            id: "bastion_stdio".into(),
            provider: "bastion".into(),
            label: "Generic SSH Bastion (ssh -W)".into(),
            description: "Forward stdio through a hardened bastion host via OpenSSH -W.".into(),
            proxy_command: "ssh -W %h:%p ops@bastion.example.com".into(),
            address_hint: "10.0.12.34".into(),
            cli_binary: "ssh".into(),
            cli_available: find_cli_binary("ssh").is_some(),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudDiscoverRequest {
    pub provider: CloudProviderKind,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default = "default_true_cloud")]
    pub use_private_tunnel: bool,
}

fn default_true_cloud() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudInstanceItem {
    pub provider: CloudProviderKind,
    pub instance_id: String,
    pub name: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_or_zone: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_name: Option<String>,
    pub inferred_environment: HostEnvironment,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_proxy_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudDiscoveryResult {
    pub provider: CloudProviderKind,
    pub cli_binary: String,
    pub cli_available: bool,
    pub instances: Vec<CloudInstanceItem>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudImportRequest {
    pub provider: CloudProviderKind,
    pub group_name: String,
    #[serde(default)]
    pub group_by_environment: bool,
    #[serde(default)]
    pub default_username: Option<String>,
    #[serde(default = "default_true_cloud")]
    pub apply_recommended_proxy_command: bool,
    pub instances: Vec<CloudInstanceItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudImportResult {
    pub group_id: String,
    pub group_name: String,
    pub groups_created: usize,
    pub hosts_added: usize,
    pub hosts_updated: usize,
    pub skipped: usize,
}

fn validate_safe_cloud_arg(raw: Option<&str>, label: &str) -> FlipResult<Option<String>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    Ok(Some(validate_safe_cli_token(s, label)?))
}

fn shell_quote_arg(val: &str) -> String {
    if val
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '@'))
    {
        val.to_string()
    } else {
        format!("'{}'", val.replace('\'', "'\\''"))
    }
}

pub(crate) fn infer_environment_from_tags_and_name(name: &str, tags: &[String]) -> HostEnvironment {
    let mut tokens: Vec<String> = Vec::with_capacity(tags.len() + 1);
    tokens.push(name.to_ascii_lowercase());
    for t in tags {
        tokens.push(t.to_ascii_lowercase());
    }
    let matches_any = |needles: &[&str]| {
        tokens.iter().any(|tok| {
            tok.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|part| needles.contains(&part))
        })
    };
    if matches_any(&["prod", "production", "prd", "live"]) {
        HostEnvironment::Prod
    } else if matches_any(&["staging", "stage", "stg", "preprod", "uat"]) {
        HostEnvironment::Staging
    } else if matches_any(&["dev", "development", "test", "qa", "sandbox", "local"]) {
        HostEnvironment::Dev
    } else {
        HostEnvironment::Unknown
    }
}

fn is_safe_cloud_identifier(val: &str) -> bool {
    !val.is_empty()
        && !val.starts_with('-')
        && val.len() <= 128
        && val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
}

fn build_aws_ssm_proxy_command(region: Option<&str>, profile: Option<&str>) -> String {
    let mut cmd = String::from(
        "aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters 'portNumber=%p'",
    );
    if let Some(r) = region
        .map(str::trim)
        .filter(|s| is_safe_cloud_identifier(s))
    {
        cmd.push_str(" --region ");
        cmd.push_str(&shell_quote_arg(r));
    }
    if let Some(p) = profile
        .map(str::trim)
        .filter(|s| is_safe_cloud_identifier(s))
    {
        cmd.push_str(" --profile ");
        cmd.push_str(&shell_quote_arg(p));
    }
    cmd
}

fn build_gcp_iap_proxy_command(zone: Option<&str>, project: Option<&str>) -> String {
    let mut cmd = String::from("gcloud compute start-iap-tunnel %h %p --listen-on-stdin --quiet");
    if let Some(z) = zone.map(str::trim).filter(|s| is_safe_cloud_identifier(s)) {
        cmd.push_str(" --zone=");
        cmd.push_str(&shell_quote_arg(z));
    }
    if let Some(p) = project
        .map(str::trim)
        .filter(|s| is_safe_cloud_identifier(s))
    {
        cmd.push_str(" --project=");
        cmd.push_str(&shell_quote_arg(p));
    }
    cmd
}

pub(crate) fn parse_aws_ec2_json(
    raw: &str,
    region: Option<&str>,
    profile: Option<&str>,
    use_ssm: bool,
) -> Result<Vec<CloudInstanceItem>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid AWS EC2 JSON: {e}"))?;
    let mut out = Vec::new();
    let Some(reservations) = val["Reservations"].as_array() else {
        return Ok(out);
    };
    for res in reservations {
        let Some(instances) = res["Instances"].as_array() else {
            continue;
        };
        for inst in instances {
            let instance_id = inst["InstanceId"].as_str().unwrap_or("").trim().to_string();
            if instance_id.is_empty() {
                continue;
            }
            let state = inst["State"]["Name"]
                .as_str()
                .unwrap_or("unknown")
                .to_string();
            if state == "terminated" {
                continue;
            }
            let private_ip = inst["PrivateIpAddress"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let public_ip = inst["PublicIpAddress"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let az = inst["Placement"]["AvailabilityZone"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let derived_region = region.map(str::to_string).or_else(|| {
                az.as_deref().map(|z| {
                    z.trim_end_matches(|c: char| c.is_ascii_lowercase())
                        .to_string()
                })
            });
            let os_name = inst["PlatformDetails"]
                .as_str()
                .or_else(|| inst["Platform"].as_str())
                .map(str::to_string);

            let mut name = instance_id.clone();
            let mut tags = Vec::new();
            if let Some(tag_arr) = inst["Tags"].as_array() {
                for t in tag_arr {
                    let k = t["Key"].as_str().unwrap_or("").trim();
                    let v = t["Value"].as_str().unwrap_or("").trim();
                    if k.eq_ignore_ascii_case("name") && !v.is_empty() {
                        name = v.to_string();
                    } else if !k.is_empty() && !v.is_empty() && tags.len() < 12 {
                        tags.push(format!("{k}:{v}"));
                    }
                }
            }
            let inferred_environment = infer_environment_from_tags_and_name(&name, &tags);
            let address = if use_ssm {
                instance_id.clone()
            } else {
                public_ip
                    .clone()
                    .or_else(|| private_ip.clone())
                    .unwrap_or_else(|| instance_id.clone())
            };
            let recommended_proxy_command = if use_ssm {
                Some(build_aws_ssm_proxy_command(
                    derived_region.as_deref(),
                    profile,
                ))
            } else {
                None
            };
            let recommended_username = os_name.as_deref().map(|o| {
                let low = o.to_ascii_lowercase();
                if low.contains("ubuntu") {
                    "ubuntu".into()
                } else if low.contains("debian") {
                    "admin".into()
                } else {
                    "ec2-user".into()
                }
            });

            out.push(CloudInstanceItem {
                provider: CloudProviderKind::AwsSsm,
                instance_id,
                name,
                address,
                private_ip,
                public_ip,
                region_or_zone: az.or(derived_region),
                state,
                os_name,
                inferred_environment,
                tags,
                recommended_proxy_command,
                recommended_username,
            });
            if out.len() >= 300 {
                break;
            }
        }
    }
    Ok(out)
}

pub(crate) fn parse_gcp_compute_json(
    raw: &str,
    project: Option<&str>,
    use_iap: bool,
) -> Result<Vec<CloudInstanceItem>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid GCP Compute JSON: {e}"))?;
    let mut out = Vec::new();
    let Some(arr) = val.as_array() else {
        return Ok(out);
    };
    for inst in arr.iter().take(300) {
        let name = inst["name"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        let instance_id = inst["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| name.clone());
        let state = inst["status"].as_str().unwrap_or("UNKNOWN").to_string();
        let zone = inst["zone"]
            .as_str()
            .and_then(|z| z.rsplit('/').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let first_nic = inst["networkInterfaces"].as_array().and_then(|a| a.first());
        let private_ip = first_nic
            .and_then(|n| n["networkIP"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let public_ip = first_nic
            .and_then(|n| n["accessConfigs"].as_array())
            .and_then(|a| a.first())
            .and_then(|c| c["natIP"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut tags = Vec::new();
        if let Some(labels) = inst["labels"].as_object() {
            for (k, v) in labels.iter().take(12) {
                if let Some(vs) = v.as_str() {
                    tags.push(format!("{k}:{vs}"));
                }
            }
        }
        if let Some(ntags) = inst["tags"]["items"].as_array() {
            for t in ntags.iter().take(6) {
                if let Some(ts) = t.as_str()
                    && !ts.is_empty()
                {
                    tags.push(ts.to_string());
                }
            }
        }
        let inferred_environment = infer_environment_from_tags_and_name(&name, &tags);
        let address = if use_iap {
            name.clone()
        } else {
            public_ip
                .clone()
                .or_else(|| private_ip.clone())
                .unwrap_or_else(|| name.clone())
        };
        let recommended_proxy_command = if use_iap {
            Some(build_gcp_iap_proxy_command(zone.as_deref(), project))
        } else {
            None
        };
        out.push(CloudInstanceItem {
            provider: CloudProviderKind::GcpIap,
            instance_id,
            name,
            address,
            private_ip,
            public_ip,
            region_or_zone: zone,
            state,
            os_name: Some("Linux (GCP)".into()),
            inferred_environment,
            tags,
            recommended_proxy_command,
            recommended_username: None,
        });
    }
    Ok(out)
}

pub(crate) fn parse_hetzner_servers_json(raw: &str) -> Result<Vec<CloudInstanceItem>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid Hetzner JSON: {e}"))?;
    let mut out = Vec::new();
    let Some(arr) = val.as_array() else {
        return Ok(out);
    };
    for srv in arr.iter().take(300) {
        let name = srv["name"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        let instance_id = srv["id"]
            .as_u64()
            .map(|n| n.to_string())
            .or_else(|| srv["id"].as_str().map(str::to_string))
            .unwrap_or_else(|| name.clone());
        let public_ip = srv["public_net"]["ipv4"]["ip"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let private_ip = srv["private_net"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|n| n["ip"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let state = srv["status"].as_str().unwrap_or("unknown").to_string();
        let dc = srv["datacenter"]["name"].as_str().map(str::to_string);
        let os_name = srv["image"]["description"]
            .as_str()
            .or_else(|| srv["image"]["name"].as_str())
            .map(str::to_string);
        let mut tags = Vec::new();
        if let Some(labels) = srv["labels"].as_object() {
            for (k, v) in labels.iter().take(12) {
                if let Some(vs) = v.as_str() {
                    tags.push(format!("{k}:{vs}"));
                }
            }
        }
        let inferred_environment = infer_environment_from_tags_and_name(&name, &tags);
        let Some(address) = public_ip.clone().or_else(|| private_ip.clone()) else {
            continue;
        };
        out.push(CloudInstanceItem {
            provider: CloudProviderKind::Hetzner,
            instance_id,
            name,
            address,
            private_ip,
            public_ip,
            region_or_zone: dc,
            state,
            os_name,
            inferred_environment,
            tags,
            recommended_proxy_command: None,
            recommended_username: Some("root".into()),
        });
    }
    Ok(out)
}

pub(crate) fn parse_aliyun_ecs_json(raw: &str) -> Result<Vec<CloudInstanceItem>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid Aliyun ECS JSON: {e}"))?;
    let mut out = Vec::new();
    let Some(arr) = val["Instances"]["Instance"].as_array() else {
        return Ok(out);
    };
    for inst in arr.iter().take(300) {
        let instance_id = inst["InstanceId"].as_str().unwrap_or("").trim().to_string();
        if instance_id.is_empty() {
            continue;
        }
        let name = inst["InstanceName"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&instance_id)
            .to_string();
        let private_ip = inst["VpcAttributes"]["PrivateIpAddress"]["IpAddress"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let public_ip = inst["EipAddress"]["IpAddress"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                inst["PublicIpAddress"]["IpAddress"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            })
            .map(str::to_string);
        let state = inst["Status"].as_str().unwrap_or("Unknown").to_string();
        let zone = inst["ZoneId"]
            .as_str()
            .or_else(|| inst["RegionId"].as_str())
            .map(str::to_string);
        let os_name = inst["OSName"].as_str().map(str::to_string);
        let mut tags = Vec::new();
        if let Some(tarr) = inst["Tags"]["Tag"].as_array() {
            for t in tarr.iter().take(12) {
                let k = t["TagKey"].as_str().unwrap_or("").trim();
                let v = t["TagValue"].as_str().unwrap_or("").trim();
                if !k.is_empty() && !v.is_empty() {
                    tags.push(format!("{k}:{v}"));
                }
            }
        }
        let inferred_environment = infer_environment_from_tags_and_name(&name, &tags);
        let Some(address) = public_ip.clone().or_else(|| private_ip.clone()) else {
            continue;
        };
        out.push(CloudInstanceItem {
            provider: CloudProviderKind::AliyunEcs,
            instance_id,
            name,
            address,
            private_ip,
            public_ip,
            region_or_zone: zone,
            state,
            os_name,
            inferred_environment,
            tags,
            recommended_proxy_command: None,
            recommended_username: Some("root".into()),
        });
    }
    Ok(out)
}

pub(crate) fn parse_tencent_cvm_json(raw: &str) -> Result<Vec<CloudInstanceItem>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid Tencent CVM JSON: {e}"))?;
    let mut out = Vec::new();
    let arr = val["InstanceSet"]
        .as_array()
        .or_else(|| val["Response"]["InstanceSet"].as_array());
    let Some(arr) = arr else {
        return Ok(out);
    };
    for inst in arr.iter().take(300) {
        let instance_id = inst["InstanceId"].as_str().unwrap_or("").trim().to_string();
        if instance_id.is_empty() {
            continue;
        }
        let name = inst["InstanceName"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&instance_id)
            .to_string();
        let private_ip = inst["PrivateIpAddresses"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let public_ip = inst["PublicIpAddresses"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let state = inst["InstanceState"]
            .as_str()
            .unwrap_or("UNKNOWN")
            .to_string();
        let zone = inst["Placement"]["Zone"].as_str().map(str::to_string);
        let os_name = inst["OsName"].as_str().map(str::to_string);
        let mut tags = Vec::new();
        if let Some(tarr) = inst["Tags"].as_array() {
            for t in tarr.iter().take(12) {
                let k = t["Key"].as_str().unwrap_or("").trim();
                let v = t["Value"].as_str().unwrap_or("").trim();
                if !k.is_empty() && !v.is_empty() {
                    tags.push(format!("{k}:{v}"));
                }
            }
        }
        let inferred_environment = infer_environment_from_tags_and_name(&name, &tags);
        let Some(address) = public_ip.clone().or_else(|| private_ip.clone()) else {
            continue;
        };
        out.push(CloudInstanceItem {
            provider: CloudProviderKind::TencentCvm,
            instance_id,
            name,
            address,
            private_ip,
            public_ip,
            region_or_zone: zone,
            state,
            os_name,
            inferred_environment,
            tags,
            recommended_proxy_command: None,
            recommended_username: Some("ubuntu".into()),
        });
    }
    Ok(out)
}

/// Discover cloud VM/EC2 instances read-only using the user's locally installed & authenticated CLI.
pub fn discover_cloud_instances(req: &CloudDiscoverRequest) -> FlipResult<CloudDiscoveryResult> {
    let bin_name = req.provider.cli_binary();
    let Some(bin) = find_cli_binary(bin_name) else {
        return Ok(CloudDiscoveryResult {
            provider: req.provider,
            cli_binary: bin_name.into(),
            cli_available: false,
            instances: Vec::new(),
            warnings: vec![format!(
                "`{bin_name}` CLI was not found in PATH. Install and authenticate `{bin_name}` locally first."
            )],
        });
    };

    let region = validate_safe_cloud_arg(req.region.as_deref(), "cloud region")?;
    let profile = validate_safe_cloud_arg(req.profile.as_deref(), "cloud profile")?;
    let project = validate_safe_cloud_arg(req.project.as_deref(), "cloud project")?;

    let mut args: Vec<String> = Vec::new();
    match req.provider {
        CloudProviderKind::AwsSsm => {
            args.extend([
                "ec2".into(),
                "describe-instances".into(),
                "--output".into(),
                "json".into(),
            ]);
            if let Some(ref r) = region {
                args.push("--region".into());
                args.push(r.clone());
            }
            if let Some(ref p) = profile {
                args.push("--profile".into());
                args.push(p.clone());
            }
        }
        CloudProviderKind::GcpIap => {
            args.extend([
                "compute".into(),
                "instances".into(),
                "list".into(),
                "--format=json".into(),
                "--quiet".into(),
            ]);
            if let Some(ref p) = project {
                args.push(format!("--project={p}"));
            }
        }
        CloudProviderKind::Hetzner => {
            args.extend(["server".into(), "list".into(), "-o".into(), "json".into()]);
        }
        CloudProviderKind::AliyunEcs => {
            args.extend([
                "ecs".into(),
                "DescribeInstances".into(),
                "--PageSize".into(),
                "100".into(),
            ]);
            if let Some(ref r) = region {
                args.push("--RegionId".into());
                args.push(r.clone());
            }
            if let Some(ref p) = profile {
                args.push("--profile".into());
                args.push(p.clone());
            }
        }
        CloudProviderKind::TencentCvm => {
            args.extend([
                "cvm".into(),
                "DescribeInstances".into(),
                "--Limit".into(),
                "100".into(),
            ]);
            if let Some(ref r) = region {
                args.push("--region".into());
                args.push(r.clone());
            }
            if let Some(ref p) = profile {
                args.push("--profile".into());
                args.push(p.clone());
            }
        }
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match run_command_bounded(&bin, &arg_refs, Duration::from_secs(15)) {
        Ok(stdout) => {
            let parsed = match req.provider {
                CloudProviderKind::AwsSsm => parse_aws_ec2_json(
                    &stdout,
                    region.as_deref(),
                    profile.as_deref(),
                    req.use_private_tunnel,
                ),
                CloudProviderKind::GcpIap => {
                    parse_gcp_compute_json(&stdout, project.as_deref(), req.use_private_tunnel)
                }
                CloudProviderKind::Hetzner => parse_hetzner_servers_json(&stdout),
                CloudProviderKind::AliyunEcs => parse_aliyun_ecs_json(&stdout),
                CloudProviderKind::TencentCvm => parse_tencent_cvm_json(&stdout),
            };
            match parsed {
                Ok(instances) => Ok(CloudDiscoveryResult {
                    provider: req.provider,
                    cli_binary: bin_name.into(),
                    cli_available: true,
                    instances,
                    warnings: Vec::new(),
                }),
                Err(e) => Ok(CloudDiscoveryResult {
                    provider: req.provider,
                    cli_binary: bin_name.into(),
                    cli_available: true,
                    instances: Vec::new(),
                    warnings: vec![e],
                }),
            }
        }
        Err(e) => Ok(CloudDiscoveryResult {
            provider: req.provider,
            cli_binary: bin_name.into(),
            cli_available: true,
            instances: Vec::new(),
            warnings: vec![format!(
                "{bin_name} discovery failed: {}",
                crate::redact::redact_text(&e, &[]).redacted_text
            )],
        }),
    }
}

/// Idempotently import discovered cloud instances into a dynamic host group (optionally partitioned
/// into environment sub-groups), preserving existing local SSH keys, identities, and favorites.
pub fn import_cloud_instances(
    store: &Store,
    req: &CloudImportRequest,
) -> FlipResult<CloudImportResult> {
    let root_group_name = req.group_name.trim();
    let root_group_name = if root_group_name.is_empty() {
        req.provider.default_group_label()
    } else {
        root_group_name
    };
    if req.instances.is_empty() {
        return Err(FlipError::InvalidArgument(
            "select at least one cloud instance to import".into(),
        ));
    }

    let existing_groups = store.list_groups()?;
    let existing_hosts = store.list_hosts()?;
    let mut groups_created = 0usize;

    let root_group_id = if let Some(g) = existing_groups
        .iter()
        .find(|g| g.parent_group_id.is_none() && g.label.eq_ignore_ascii_case(root_group_name))
    {
        g.id.clone()
    } else {
        let created = store.save_group(&GroupInput {
            id: None,
            label: root_group_name.to_string(),
            parent_group_id: None,
            environment: None,
            protection_mode: None,
            ssh_config: SshConfigData {
                username: req
                    .default_username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
        })?;
        groups_created += 1;
        created.id
    };

    let mut env_subgroups: HashMap<HostEnvironment, String> = HashMap::new();
    for g in &existing_groups {
        if g.parent_group_id.as_deref() == Some(root_group_id.as_str())
            && let Some(env) = g.environment
        {
            env_subgroups.insert(env, g.id.clone());
        }
    }

    let mut hosts_by_cloud_tag: HashMap<String, crate::store::entities::HostRecord> =
        HashMap::new();
    for h in existing_hosts {
        for t in &h.tags {
            if t.starts_with("cloud:") {
                hosts_by_cloud_tag.insert(t.clone(), h.clone());
            }
        }
    }

    let mut hosts_added = 0usize;
    let mut hosts_updated = 0usize;
    let mut skipped = 0usize;

    for inst in &req.instances {
        if inst.instance_id.trim().is_empty()
            || inst.address.trim().is_empty()
            || inst.instance_id.chars().any(|c| c.is_control())
            || inst.address.chars().any(|c| c.is_control())
        {
            skipped += 1;
            continue;
        }
        let marker_tag = format!(
            "cloud:{}:{}",
            inst.provider.as_str(),
            inst.instance_id.trim()
        );
        let target_group_id =
            if req.group_by_environment && inst.inferred_environment != HostEnvironment::Unknown {
                if let Some(id) = env_subgroups.get(&inst.inferred_environment) {
                    id.clone()
                } else {
                    let env_label = match inst.inferred_environment {
                        HostEnvironment::Prod => "Production",
                        HostEnvironment::Staging => "Staging",
                        HostEnvironment::Dev => "Development",
                        HostEnvironment::Unknown => "Other",
                    };
                    let prot = if inst.inferred_environment == HostEnvironment::Prod {
                        Some(HostProtectionMode::Guarded)
                    } else {
                        None
                    };
                    let sub = store.save_group(&GroupInput {
                        id: None,
                        label: env_label.into(),
                        parent_group_id: Some(root_group_id.clone()),
                        environment: Some(inst.inferred_environment),
                        protection_mode: prot,
                        ssh_config: SshConfigData::default(),
                        password: None,
                        clear_password: false,
                        proxy_password: None,
                        clear_proxy_password: false,
                    })?;
                    groups_created += 1;
                    env_subgroups.insert(inst.inferred_environment, sub.id.clone());
                    sub.id
                }
            } else {
                root_group_id.clone()
            };

        let existing = hosts_by_cloud_tag.get(&marker_tag);
        let mut ssh_cfg = existing.map(|h| h.ssh_config.clone()).unwrap_or_default();

        if ssh_cfg
            .username
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            ssh_cfg.username = req
                .default_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| inst.recommended_username.clone());
        }
        if req.apply_recommended_proxy_command
            && let Some(ref pcmd) = inst.recommended_proxy_command
            && !pcmd.trim().is_empty()
            && !pcmd.chars().any(|c| c.is_control())
        {
            ssh_cfg.proxy_command = Some(pcmd.trim().to_string());
        }

        let mut merged_tags: Vec<String> = Vec::new();
        if let Some(ex) = existing {
            for t in &ex.tags {
                if !merged_tags.contains(t) {
                    merged_tags.push(t.clone());
                }
            }
        }
        for t in &inst.tags {
            if !merged_tags.contains(t) {
                merged_tags.push(t.clone());
            }
        }
        if !merged_tags.contains(&marker_tag) {
            merged_tags.push(marker_tag.clone());
        }
        let provider_tag = format!("provider:{}", inst.provider.as_str());
        if !merged_tags.contains(&provider_tag) {
            merged_tags.push(provider_tag);
        }

        let effective_env = if inst.inferred_environment == HostEnvironment::Unknown {
            existing
                .and_then(|h| h.environment)
                .unwrap_or(HostEnvironment::Unknown)
        } else {
            inst.inferred_environment
        };
        let protection_mode = existing.and_then(|h| h.protection_mode).or_else(|| {
            if effective_env == HostEnvironment::Prod {
                Some(HostProtectionMode::Guarded)
            } else {
                None
            }
        });
        let notes = existing.and_then(|h| h.notes.clone()).or_else(|| {
            let mut parts = vec![format!("id={}", inst.instance_id)];
            if let Some(ref z) = inst.region_or_zone {
                parts.push(format!("zone={z}"));
            }
            if let Some(ref ip) = inst.private_ip {
                parts.push(format!("private={ip}"));
            }
            Some(parts.join(" · "))
        });
        let host_label = {
            let trimmed = inst.name.trim();
            if trimmed.is_empty() {
                inst.instance_id.trim().to_string()
            } else {
                trimmed.to_string()
            }
        };

        let saved = store.save_host(&HostInput {
            id: existing.map(|h| h.id.clone()),
            label: host_label,
            address: inst.address.trim().to_string(),
            port: existing.map(|h| h.port).unwrap_or(22),
            group_id: Some(target_group_id),
            environment: Some(effective_env),
            protection_mode,
            ip_version: existing.and_then(|h| h.ip_version.clone()),
            os_name: inst
                .os_name
                .clone()
                .or_else(|| existing.and_then(|h| h.os_name.clone())),
            is_favorite: existing.map(|h| h.is_favorite).unwrap_or(false),
            notes,
            owner: existing.and_then(|h| h.owner.clone()),
            purpose: existing.and_then(|h| h.purpose.clone()),
            ssh_config: ssh_cfg,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: merged_tags,
        })?;
        let was_existing = existing.is_some();
        hosts_by_cloud_tag.insert(marker_tag, saved);
        if was_existing {
            hosts_updated += 1;
        } else {
            hosts_added += 1;
        }
    }

    Ok(CloudImportResult {
        group_id: root_group_id,
        group_name: root_group_name.to_string(),
        groups_created,
        hosts_added,
        hosts_updated,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::store::new_uuid_v7;

    #[tokio::test]
    async fn cloud_install_only_allows_known_packages_and_excludes_concurrent_requests() {
        use CloudProviderKind::*;
        assert_eq!(AliyunEcs.brew_formula(), Some("aliyun-cli"));
        assert_eq!(AwsSsm.brew_formula(), Some("awscli"));
        assert_eq!(Hetzner.brew_formula(), Some("hcloud"));
        assert_eq!(GcpIap.brew_formula(), None);
        assert_eq!(TencentCvm.brew_formula(), None);
        let _guard = CLOUD_INSTALL.try_lock().unwrap();
        assert!(matches!(
            install_cloud_cli(TencentCvm).await,
            Err(FlipError::LockConflict(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mock_brew_checks_arguments_noninteractive_mode_failure_and_timeout() {
        use CloudProviderKind::*;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(new_uuid_v7());
        std::fs::create_dir(&dir).unwrap();
        let fake = dir.join("brew");
        std::fs::write(
            &fake,
            r#"#!/bin/sh
test "$NONINTERACTIVE:$#:$1" = "1:2:install" || exit 9
case "$2" in
    aliyun-cli) exit 0 ;;
    awscli) echo "private log" >&2; exit 17 ;;
    hcloud) sleep 10 ;;
esac
"#,
        )
        .unwrap();
        assert!(!is_cli_executable(&fake));
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(is_cli_executable(&fake));
        let timeout = Duration::from_secs(2);
        run_brew_install(&fake, AliyunEcs, timeout).await.unwrap();
        let err = run_brew_install(&fake, AwsSsm, timeout)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("17") && !err.contains("private log"));
        assert!(matches!(
            run_brew_install(&fake, GcpIap, timeout).await,
            Err(FlipError::InvalidArgument(_))
        ));
        assert!(matches!(
            run_brew_install(&fake, Hetzner, Duration::from_millis(50)).await,
            Err(FlipError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parses_all_five_cloud_providers_and_infers_environments_and_tunnels() {
        let aws = parse_aws_ec2_json(
            r#"{
                "Reservations": [{
                    "Instances": [{
                        "InstanceId": "i-0abc123",
                        "State": { "Name": "running" },
                        "PrivateIpAddress": "10.0.1.15",
                        "Placement": { "AvailabilityZone": "us-east-1a" },
                        "PlatformDetails": "Ubuntu Linux",
                        "Tags": [
                            { "Key": "Name", "Value": "checkout-api-prod" },
                            { "Key": "env", "Value": "production" }
                        ]
                    }]
                }]
            }"#,
            Some("us-east-1"),
            Some("ops"),
            true,
        )
        .unwrap();
        assert_eq!(aws.len(), 1);
        assert_eq!(aws[0].address, "i-0abc123");
        assert_eq!(aws[0].inferred_environment, HostEnvironment::Prod);
        assert_eq!(aws[0].recommended_username.as_deref(), Some("ubuntu"));
        assert!(
            aws[0]
                .recommended_proxy_command
                .as_deref()
                .unwrap()
                .contains("aws ssm start-session --target %h")
        );
        assert!(
            aws[0]
                .recommended_proxy_command
                .as_deref()
                .unwrap()
                .contains("--region us-east-1 --profile ops")
        );

        let gcp = parse_gcp_compute_json(
            r#"[{
                "id": "445566",
                "name": "worker-stg-01",
                "status": "RUNNING",
                "zone": "https://www.googleapis.com/compute/v1/projects/p1/zones/asia-southeast1-a",
                "networkInterfaces": [{ "networkIP": "10.148.0.5" }],
                "labels": { "env": "staging" }
            }]"#,
            Some("my-gcp-proj"),
            true,
        )
        .unwrap();
        assert_eq!(gcp.len(), 1);
        assert_eq!(gcp[0].address, "worker-stg-01");
        assert_eq!(gcp[0].inferred_environment, HostEnvironment::Staging);
        assert!(
            gcp[0]
                .recommended_proxy_command
                .as_deref()
                .unwrap()
                .contains("start-iap-tunnel %h %p --listen-on-stdin --quiet --zone=asia-southeast1-a --project=my-gcp-proj")
        );

        let hz = parse_hetzner_servers_json(
            r#"[{
                "id": 9001,
                "name": "eu-dev-edge",
                "status": "running",
                "public_net": { "ipv4": { "ip": "49.12.1.10" } },
                "datacenter": { "name": "fsn1-dc14" },
                "image": { "name": "debian-12" },
                "labels": { "tier": "dev" }
            }]"#,
        )
        .unwrap();
        assert_eq!(hz.len(), 1);
        assert_eq!(hz[0].address, "49.12.1.10");
        assert_eq!(hz[0].inferred_environment, HostEnvironment::Dev);

        let ali = parse_aliyun_ecs_json(
            r#"{
                "Instances": { "Instance": [{
                    "InstanceId": "i-bp1xyz",
                    "InstanceName": "cn-prod-db",
                    "Status": "Running",
                    "ZoneId": "cn-hangzhou-h",
                    "OSName": "Alibaba Cloud Linux 3",
                    "VpcAttributes": { "PrivateIpAddress": { "IpAddress": ["172.16.0.8"] } },
                    "Tags": { "Tag": [{ "TagKey": "env", "TagValue": "prod" }] }
                }] }
            }"#,
        )
        .unwrap();
        assert_eq!(ali.len(), 1);
        assert_eq!(ali[0].address, "172.16.0.8");
        assert_eq!(ali[0].inferred_environment, HostEnvironment::Prod);

        let tc = parse_tencent_cvm_json(
            r#"{
                "Response": { "InstanceSet": [{
                    "InstanceId": "ins-tc01",
                    "InstanceName": "ap-stg-web",
                    "InstanceState": "RUNNING",
                    "Placement": { "Zone": "ap-singapore-1" },
                    "OsName": "Ubuntu 24.04",
                    "PrivateIpAddresses": ["10.10.1.9"],
                    "Tags": [{ "Key": "stage", "Value": "uat" }]
                }] }
            }"#,
        )
        .unwrap();
        assert_eq!(tc.len(), 1);
        assert_eq!(tc[0].address, "10.10.1.9");
        assert_eq!(tc[0].inferred_environment, HostEnvironment::Staging);
    }

    #[test]
    fn cloud_import_creates_env_subgroups_and_preserves_local_auth_on_resync() {
        let dir = std::env::temp_dir().join(format!("flip-cloud-test-{}", new_uuid_v7()));
        let store = Store::open(
            &FlipPaths::from_data_dir(dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();

        let item = CloudInstanceItem {
            provider: CloudProviderKind::AwsSsm,
            instance_id: "i-0998877".into(),
            name: "payments-prod-01".into(),
            address: "i-0998877".into(),
            private_ip: Some("10.0.4.20".into()),
            public_ip: None,
            region_or_zone: Some("us-east-1a".into()),
            state: "running".into(),
            os_name: Some("Ubuntu".into()),
            inferred_environment: HostEnvironment::Prod,
            tags: vec!["env:prod".into()],
            recommended_proxy_command: Some(build_aws_ssm_proxy_command(Some("us-east-1"), None)),
            recommended_username: Some("ubuntu".into()),
        };

        let first = import_cloud_instances(
            &store,
            &CloudImportRequest {
                provider: CloudProviderKind::AwsSsm,
                group_name: "AWS Prod".into(),
                group_by_environment: true,
                default_username: None,
                apply_recommended_proxy_command: true,
                instances: vec![item.clone()],
            },
        )
        .unwrap();
        assert_eq!(first.groups_created, 2); // Root + Production subgroup
        assert_eq!(first.hosts_added, 1);
        assert_eq!(first.hosts_updated, 0);

        let host = store.list_hosts().unwrap().remove(0);
        assert_eq!(host.environment, Some(HostEnvironment::Prod));
        assert_eq!(host.protection_mode, Some(HostProtectionMode::Guarded));
        assert!(
            host.ssh_config
                .proxy_command
                .as_deref()
                .unwrap()
                .contains("aws ssm")
        );

        // User customizes favorite & username locally
        let mut custom_cfg = host.ssh_config.clone();
        custom_cfg.username = Some("sre-personal".into());
        store
            .save_host(&HostInput {
                id: Some(host.id.clone()),
                label: host.label.clone(),
                address: host.address.clone(),
                port: host.port,
                group_id: host.group_id.clone(),
                environment: host.environment,
                protection_mode: host.protection_mode,
                ip_version: None,
                os_name: host.os_name.clone(),
                is_favorite: true,
                notes: host.notes.clone(),
                owner: None,
                purpose: None,
                ssh_config: custom_cfg,
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
                tags: host.tags.clone(),
            })
            .unwrap();

        // Re-sync must update idempotently without losing favorite or custom username
        let mut updated_item = item;
        updated_item.name = "payments-prod-01-renamed".into();
        let second = import_cloud_instances(
            &store,
            &CloudImportRequest {
                provider: CloudProviderKind::AwsSsm,
                group_name: "AWS Prod".into(),
                group_by_environment: true,
                default_username: None,
                apply_recommended_proxy_command: true,
                instances: vec![updated_item],
            },
        )
        .unwrap();
        assert_eq!(second.groups_created, 0);
        assert_eq!(second.hosts_added, 0);
        assert_eq!(second.hosts_updated, 1);

        let synced = store.list_hosts().unwrap().remove(0);
        assert_eq!(synced.label, "payments-prod-01-renamed");
        assert!(synced.is_favorite);
        assert_eq!(synced.ssh_config.username.as_deref(), Some("sre-personal"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cloud_proxy_command_blocks_malicious_metadata_and_control_chars() {
        let aws_cmd =
            build_aws_ssm_proxy_command(Some("--endpoint-url=http://evil"), Some("ok;rm"));
        assert!(!aws_cmd.contains("--region"));
        assert!(!aws_cmd.contains("--profile"));
        assert!(!aws_cmd.contains("evil"));

        let gcp_cmd = build_gcp_iap_proxy_command(Some("us-central1-a\n$(id)"), Some("-bad-proj"));
        assert!(!gcp_cmd.contains("--zone"));
        assert!(!gcp_cmd.contains("--project"));
        assert!(!gcp_cmd.contains("$(id)"));

        let dir = std::env::temp_dir().join(format!("flip-cloud-sec-test-{}", new_uuid_v7()));
        let store = Store::open(
            &FlipPaths::from_data_dir(dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();
        let res = import_cloud_instances(
            &store,
            &CloudImportRequest {
                provider: CloudProviderKind::AwsSsm,
                group_name: "AWS Sec".into(),
                group_by_environment: false,
                default_username: None,
                apply_recommended_proxy_command: true,
                instances: vec![
                    CloudInstanceItem {
                        provider: CloudProviderKind::AwsSsm,
                        instance_id: "i-good".into(),
                        name: "good-host".into(),
                        address: "i-good".into(),
                        private_ip: None,
                        public_ip: None,
                        region_or_zone: None,
                        state: "running".into(),
                        os_name: None,
                        inferred_environment: HostEnvironment::Dev,
                        tags: vec![],
                        recommended_proxy_command: Some("aws ssm\nrm -rf /".into()),
                        recommended_username: None,
                    },
                    CloudInstanceItem {
                        provider: CloudProviderKind::AwsSsm,
                        instance_id: "i-bad".into(),
                        name: "bad-host".into(),
                        address: "10.0.0.1\nProxyCommand evil".into(),
                        private_ip: None,
                        public_ip: None,
                        region_or_zone: None,
                        state: "running".into(),
                        os_name: None,
                        inferred_environment: HostEnvironment::Dev,
                        tags: vec![],
                        recommended_proxy_command: None,
                        recommended_username: None,
                    },
                ],
            },
        )
        .unwrap();
        assert_eq!(res.hosts_added, 1);
        assert_eq!(res.skipped, 1);
        let host = store.list_hosts().unwrap().remove(0);
        assert!(
            host.ssh_config.proxy_command.is_none(),
            "control-char ProxyCommand must be rejected"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
