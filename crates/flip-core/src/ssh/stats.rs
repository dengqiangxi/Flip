use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::client;
use serde::{Deserialize, Serialize};
use ssh_key::{Certificate, HashAlg};
use tokio::sync::watch;

use crate::cluster::ClusterHostStatus;
use crate::cluster::exec::run_ssh_exec_command;
use crate::error::{FlipError, FlipResult};
use crate::ssh::client::FlipSshHandler;
use crate::store::entities::SshCertificateRecord;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountDiskStat {
    pub mount_point: String,
    pub filesystem: String,
    pub used_kib: u64,
    pub total_kib: u64,
    pub used_pct: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteHostStats {
    pub os_name: String,
    pub hostname: String,
    pub uptime_secs: Option<u64>,
    pub load_avg_1m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_avg_5m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_avg_15m: Option<f64>,
    pub cpu_cores: Option<u32>,
    /// Unclamped `load_avg_1m / cpu_cores * 100` (may exceed 100% on overloaded hosts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_ratio_pct: Option<f64>,
    /// Instantaneous CPU utilization percentage (0..=100) when sampled via `/proc/stat` delta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_sample_pct: Option<f64>,
    /// Backward-compatible summary metric: prefers `cpu_sample_pct` when sampled, else unclamped `load_ratio_pct`.
    pub cpu_usage_pct: Option<f64>,
    pub mem_used_mib: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub disk_root_pct: Option<u8>,
    /// Multi-mount disk utilization collected by cluster health probes (empty for lightweight 5s single-pane polling).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<MountDiskStat>,
    pub sampled_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshCertificateSummary {
    pub id: String,
    pub ssh_key_id: String,
    pub label: String,
    pub key_id: String,
    pub cert_type: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub is_expired: bool,
    pub ca_fingerprint: String,
}

pub fn summarize_certificate(rec: &SshCertificateRecord) -> SshCertificateSummary {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    match rec.certificate.trim().parse::<Certificate>() {
        Ok(cert) => {
            let valid_after = cert.valid_after();
            let valid_before = cert.valid_before();
            let is_expired = valid_before != u64::MAX && now > valid_before;
            let ca_fp = cert.signature_key().fingerprint(HashAlg::Sha256).to_string();
            SshCertificateSummary {
                id: rec.id.clone(),
                ssh_key_id: rec.ssh_key_id.clone(),
                label: rec.label.clone(),
                key_id: cert.key_id().to_string(),
                cert_type: format!("{:?}", cert.cert_type()),
                principals: cert.valid_principals().to_vec(),
                valid_after,
                valid_before,
                is_expired,
                ca_fingerprint: ca_fp,
            }
        }
        Err(_) => SshCertificateSummary {
            id: rec.id.clone(),
            ssh_key_id: rec.ssh_key_id.clone(),
            label: rec.label.clone(),
            key_id: "unparseable".into(),
            cert_type: "unknown".into(),
            principals: Vec::new(),
            valid_after: 0,
            valid_before: 0,
            is_expired: false,
            ca_fingerprint: "invalid".into(),
        },
    }
}

/// Lightweight read-only, zero-agent POSIX shell probe for 5s single-pane telemetry (Linux & macOS).
/// Kept intentionally minimal (single root disk, zero sleep) so frequent polling stays low-overhead.
const STATS_PROBE_CMD: &str = r#"sh -c '
OS=$(uname -s 2>/dev/null || echo unknown)
HN=$(hostname 2>/dev/null || echo host)
DISK=$(df -Pk / 2>/dev/null | awk "NR==2{gsub(/%/,\"\",\$5); print \$5}")
echo "OS=$OS"
echo "HN=$HN"
echo "DISK=$DISK"
if [ "$OS" = "Linux" ] && [ -r /proc/loadavg ]; then
  echo "LOAD=$(awk "{print \$1,\$2,\$3}" /proc/loadavg)"
  echo "CORES=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)"
  echo "UP=$(awk "{print int(\$1)}" /proc/uptime 2>/dev/null)"
  awk "/^MemTotal:/{t=\$2} /^MemAvailable:/{a=\$2} END{if(t>0){printf \"MEM=%d/%d\\n\", int((t-a)/1024), int(t/1024)}}" /proc/meminfo 2>/dev/null
elif [ "$OS" = "Darwin" ]; then
  echo "LOAD=$(sysctl -n vm.loadavg 2>/dev/null | awk "{print \$2,\$3,\$4}")"
  echo "CORES=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)"
  TOT=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  if [ "$TOT" -gt 0 ]; then
    TOT_M=$((TOT / 1048576))
    USED_M=$(vm_stat 2>/dev/null | awk -v ps=$(pagesize 2>/dev/null || echo 4096) "/Pages active|Pages wired down|Pages occupied by compressor/{gsub(/\\./,\"\",\$NF); sum+=\$NF} END{printf \"%d\", (sum*ps)/1048576}")
    echo "MEM=${USED_M}/${TOT_M}"
  fi
fi
'"#;

/// Hardcoded built-in cluster health probe (fast mode: multi-mount real disks + 1m/5m/15m load + mem, zero sleep).
/// Strictly zero-write POSIX read-only probe safe for `StrictReadonly` ExecOnly health checks (Decision 1).
pub const CLUSTER_HEALTH_PROBE_FAST: &str = r#"sh -c '
OS=$(uname -s 2>/dev/null || echo unknown)
HN=$(hostname 2>/dev/null || echo host)
DISK=$(df -Pk / 2>/dev/null | awk "NR==2{gsub(/%/,\"\",\$5); print \$5}")
echo "OS=$OS"
echo "HN=$HN"
echo "DISK=$DISK"
df -Pk 2>/dev/null | awk "NR>1 && NF>=6 {
  fs=\$1; tot=\$2; used=\$3; pct=\$5; gsub(/%/,\"\",pct);
  mnt=\$6; for(i=7;i<=NF;i++) mnt=mnt \" \" \$i;
  if (fs ~ /^(tmpfs|devtmpfs|overlay|squashfs|proc|sysfs|cgroup|devfs|map|none|udev|shm|nsfs|autofs|fuse\\.|ramfs|efivarfs)/) next;
  if (mnt ~ /^\\/(proc|sys|dev|run|snap)(\\/|$)/) next;
  if (tot+0 <= 0) next;
  printf \"MNT=%s|%s|%s|%s|%s\\n\", pct, used, tot, fs, mnt;
}"
if [ "$OS" = "Linux" ] && [ -r /proc/loadavg ]; then
  echo "LOAD=$(awk "{print \$1,\$2,\$3}" /proc/loadavg)"
  echo "CORES=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)"
  echo "UP=$(awk "{print int(\$1)}" /proc/uptime 2>/dev/null)"
  awk "/^MemTotal:/{t=\$2} /^MemAvailable:/{a=\$2} END{if(t>0){printf \"MEM=%d/%d\\n\", int((t-a)/1024), int(t/1024)}}" /proc/meminfo 2>/dev/null
elif [ "$OS" = "Darwin" ]; then
  echo "LOAD=$(sysctl -n vm.loadavg 2>/dev/null | awk "{print \$2,\$3,\$4}")"
  echo "CORES=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)"
  TOT=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  if [ "$TOT" -gt 0 ]; then
    TOT_M=$((TOT / 1048576))
    USED_M=$(vm_stat 2>/dev/null | awk -v ps=$(pagesize 2>/dev/null || echo 4096) "/Pages active|Pages wired down|Pages occupied by compressor/{gsub(/\\./,\"\",\$NF); sum+=\$NF} END{printf \"%d\", (sum*ps)/1048576}")
    echo "MEM=${USED_M}/${TOT_M}"
  fi
fi
'"#;

/// Hardcoded built-in cluster health probe with opt-in Linux `/proc/stat` 200ms instantaneous CPU delta (Decision 3).
pub const CLUSTER_HEALTH_PROBE_WITH_CPU: &str = r#"sh -c '
OS=$(uname -s 2>/dev/null || echo unknown)
HN=$(hostname 2>/dev/null || echo host)
DISK=$(df -Pk / 2>/dev/null | awk "NR==2{gsub(/%/,\"\",\$5); print \$5}")
echo "OS=$OS"
echo "HN=$HN"
echo "DISK=$DISK"
df -Pk 2>/dev/null | awk "NR>1 && NF>=6 {
  fs=\$1; tot=\$2; used=\$3; pct=\$5; gsub(/%/,\"\",pct);
  mnt=\$6; for(i=7;i<=NF;i++) mnt=mnt \" \" \$i;
  if (fs ~ /^(tmpfs|devtmpfs|overlay|squashfs|proc|sysfs|cgroup|devfs|map|none|udev|shm|nsfs|autofs|fuse\\.|ramfs|efivarfs)/) next;
  if (mnt ~ /^\\/(proc|sys|dev|run|snap)(\\/|$)/) next;
  if (tot+0 <= 0) next;
  printf \"MNT=%s|%s|%s|%s|%s\\n\", pct, used, tot, fs, mnt;
}"
if [ "$OS" = "Linux" ] && [ -r /proc/loadavg ]; then
  if [ -r /proc/stat ]; then
    S1=$(awk "/^cpu /{print \$2,\$3,\$4,\$5,\$6,\$7,\$8,\$9}" /proc/stat)
    sleep 0.2 2>/dev/null || sleep 1
    S2=$(awk "/^cpu /{print \$2,\$3,\$4,\$5,\$6,\$7,\$8,\$9}" /proc/stat)
    printf "%s\n%s\n" "$S1" "$S2" | awk "NR==1{i1=\$4+\$5; t1=\$1+\$2+\$3+\$4+\$5+\$6+\$7+\$8} NR==2{i2=\$4+\$5; t2=\$1+\$2+\$3+\$4+\$5+\$6+\$7+\$8; dt=t2-t1; di=i2-i1; if(dt>0) printf \"CPU_PCT=%.1f\\n\", (dt-di)*100.0/dt}"
  fi
  echo "LOAD=$(awk "{print \$1,\$2,\$3}" /proc/loadavg)"
  echo "CORES=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)"
  echo "UP=$(awk "{print int(\$1)}" /proc/uptime 2>/dev/null)"
  awk "/^MemTotal:/{t=\$2} /^MemAvailable:/{a=\$2} END{if(t>0){printf \"MEM=%d/%d\\n\", int((t-a)/1024), int(t/1024)}}" /proc/meminfo 2>/dev/null
elif [ "$OS" = "Darwin" ]; then
  echo "LOAD=$(sysctl -n vm.loadavg 2>/dev/null | awk "{print \$2,\$3,\$4}")"
  echo "CORES=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)"
  TOT=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  if [ "$TOT" -gt 0 ]; then
    TOT_M=$((TOT / 1048576))
    USED_M=$(vm_stat 2>/dev/null | awk -v ps=$(pagesize 2>/dev/null || echo 4096) "/Pages active|Pages wired down|Pages occupied by compressor/{gsub(/\\./,\"\",\$NF); sum+=\$NF} END{printf \"%d\", (sum*ps)/1048576}")
    echo "MEM=${USED_M}/${TOT_M}"
  fi
fi
'"#;

fn is_pseudo_fs(fs: &str, mount: &str) -> bool {
    let fs_low = fs.to_ascii_lowercase();
    let pseudo_prefixes = [
        "tmpfs", "devtmpfs", "overlay", "squashfs", "proc", "sysfs", "cgroup", "devfs", "map ",
        "none", "udev", "shm", "nsfs", "autofs", "fuse.", "ramfs", "efivarfs",
    ];
    if pseudo_prefixes.iter().any(|p| fs_low.starts_with(p)) {
        return true;
    }
    matches!(mount, "/proc" | "/sys" | "/dev" | "/run" | "/snap")
        || mount.starts_with("/proc/")
        || mount.starts_with("/sys/")
        || mount.starts_with("/dev/")
        || mount.starts_with("/run/")
        || mount.starts_with("/snap/")
}

pub fn parse_stats_output(raw: &str) -> RemoteHostStats {
    let mut os_name = "unknown".to_string();
    let mut hostname = "host".to_string();
    let mut uptime_secs = None;
    let mut load_avg_1m = None;
    let mut load_avg_5m = None;
    let mut load_avg_15m = None;
    let mut cpu_cores = None;
    let mut cpu_sample_pct = None;
    let mut mem_used_mib = None;
    let mut mem_total_mib = None;
    let mut disk_root_pct = None;
    let mut disks: Vec<MountDiskStat> = Vec::new();
    let mut seen_mounts = std::collections::HashSet::new();

    for line in raw.lines().map(str::trim) {
        if let Some(v) = line.strip_prefix("OS=")
            && !v.is_empty()
        {
            os_name = v.to_string();
        } else if let Some(v) = line.strip_prefix("HN=")
            && !v.is_empty()
        {
            hostname = v.to_string();
        } else if let Some(v) = line.strip_prefix("UP=") {
            uptime_secs = v.parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("LOAD=") {
            let mut parts = v.split_whitespace();
            load_avg_1m = parts.next().and_then(|s| s.parse::<f64>().ok());
            load_avg_5m = parts.next().and_then(|s| s.parse::<f64>().ok());
            load_avg_15m = parts.next().and_then(|s| s.parse::<f64>().ok());
        } else if let Some(v) = line.strip_prefix("CORES=") {
            cpu_cores = v.parse::<u32>().ok().filter(|&c| c > 0);
        } else if let Some(v) = line.strip_prefix("CPU_PCT=") {
            cpu_sample_pct = v
                .parse::<f64>()
                .ok()
                .map(|p| (p.clamp(0.0, 100.0) * 10.0).round() / 10.0);
        } else if let Some(v) = line.strip_prefix("DISK=") {
            disk_root_pct = v.parse::<u8>().ok().map(|p| p.min(100));
        } else if let Some(v) = line.strip_prefix("MEM=")
            && let Some((u, t)) = v.split_once('/')
        {
            mem_used_mib = u.trim().parse::<u64>().ok();
            mem_total_mib = t.trim().parse::<u64>().ok().filter(|&m| m > 0);
        } else if let Some(v) = line.strip_prefix("MNT=") {
            // Format: MNT=<pct>|<used_kib>|<total_kib>|<fs>|<mount>
            let mut parts = v.splitn(5, '|');
            if let (Some(pct_s), Some(used_s), Some(tot_s), Some(fs), Some(mount)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) && let (Ok(pct), Ok(used_kib), Ok(total_kib)) = (
                pct_s.trim().parse::<u8>(),
                used_s.trim().parse::<u64>(),
                tot_s.trim().parse::<u64>(),
            ) && total_kib > 0
                && !mount.trim().is_empty()
                && !is_pseudo_fs(fs.trim(), mount.trim())
                && seen_mounts.insert(mount.trim().to_string())
            {
                let pct_clamped = pct.min(100);
                let mount_str = mount.trim().to_string();
                if mount_str == "/" && disk_root_pct.is_none() {
                    disk_root_pct = Some(pct_clamped);
                }
                disks.push(MountDiskStat {
                    mount_point: mount_str,
                    filesystem: fs.trim().to_string(),
                    used_kib,
                    total_kib,
                    used_pct: pct_clamped,
                });
            }
        }
    }

    // Decision 3: Do NOT clamp load_ratio_pct at 100% so overloaded hosts (e.g. 150% vs 400%)
    // remain clearly distinguishable in cluster monitoring!
    let load_ratio_pct = match (load_avg_1m, cpu_cores) {
        (Some(load), Some(cores)) if cores > 0 && load.is_finite() => {
            Some((((load.max(0.0) / cores as f64) * 100.0) * 10.0).round() / 10.0)
        }
        _ => None,
    };

    let cpu_usage_pct = cpu_sample_pct.or(load_ratio_pct);

    RemoteHostStats {
        os_name,
        hostname,
        uptime_secs,
        load_avg_1m,
        load_avg_5m,
        load_avg_15m,
        cpu_cores,
        load_ratio_pct,
        cpu_sample_pct,
        cpu_usage_pct,
        mem_used_mib,
        mem_total_mib,
        disk_root_pct,
        disks,
        sampled_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    }
}

/// Execute a built-in read-only probe over an independent SSH `exec` channel using the strict
/// RFC 4254 state machine (explicitly distinguishes timeout, exec rejection, and non-zero exit).
pub async fn collect_ssh_host_stats_with_probe(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    probe_cmd: &str,
    timeout: Duration,
    cancel_rx: watch::Receiver<bool>,
) -> FlipResult<RemoteHostStats> {
    let submitted = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        handle,
        probe_cmd,
        timeout,
        32 * 1024,
        true,
        cancel_rx,
        &submitted,
    )
    .await;

    match out.status {
        ClusterHostStatus::ExecRejectedBeforeSend => Err(FlipError::SshProtocol {
            stage: "stats_exec_restricted".into(),
            message: format!(
                "Remote host rejected SSH exec channel for stats probe (exec restricted): {}",
                out.error.unwrap_or_default()
            ),
        }),
        ClusterHostStatus::TimedOut => Err(FlipError::SshNetwork {
            stage: "stats_timeout".into(),
            message: out
                .error
                .unwrap_or_else(|| "host stats exec probe timed out".into()),
        }),
        ClusterHostStatus::CancelledBeforeStart | ClusterHostStatus::CancelledOutcomeUnknown => {
            Err(FlipError::Cancelled("host stats probe cancelled".into()))
        }
        ClusterHostStatus::ConnectFailed | ClusterHostStatus::OutcomeUnknown => {
            Err(FlipError::SshNetwork {
                stage: "stats".into(),
                message: out
                    .error
                    .unwrap_or_else(|| "host stats exec channel terminated unexpectedly".into()),
            })
        }
        ClusterHostStatus::Succeeded
        | ClusterHostStatus::Failed
        | ClusterHostStatus::CompletedMissingExit => {
            if !out.stdout.contains("OS=") && !out.stdout.contains("HN=") {
                let stderr_hint = if out.stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", out.stderr.trim())
                };
                return Err(FlipError::SshProtocol {
                    stage: "stats".into(),
                    message: format!(
                        "Remote host did not return telemetry output (exec may be restricted){stderr_hint}"
                    ),
                });
            }
            Ok(parse_stats_output(&out.stdout))
        }
        other => Err(FlipError::SshProtocol {
            stage: "stats".into(),
            message: format!(
                "host stats probe failed with status {other:?}: {}",
                out.error.unwrap_or_default()
            ),
        }),
    }
}

/// Lightweight 5s single-pane telemetry probe (root disk, zero sleep).
pub async fn collect_ssh_host_stats(
    handle: &Arc<client::Handle<FlipSshHandler>>,
) -> FlipResult<RemoteHostStats> {
    let (_tx, rx) = watch::channel(false);
    collect_ssh_host_stats_with_probe(handle, STATS_PROBE_CMD, Duration::from_secs(5), rx).await
}

/// Cluster health probe (multi-mount disks + 1m/5m/15m load + optional Linux `/proc/stat` 200ms CPU delta).
pub async fn collect_cluster_host_stats(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    sample_true_cpu: bool,
    timeout: Duration,
    cancel_rx: watch::Receiver<bool>,
) -> FlipResult<RemoteHostStats> {
    let probe = if sample_true_cpu {
        CLUSTER_HEALTH_PROBE_WITH_CPU
    } else {
        CLUSTER_HEALTH_PROBE_FAST
    };
    collect_ssh_host_stats_with_probe(handle, probe, timeout, cancel_rx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_linux_and_macos_stats_samples() {
        let linux = "OS=Linux\nHN=prod-api-01\nDISK=64\nLOAD=1.50\nCORES=4\nUP=86400\nMEM=4096/16384\n";
        let st = parse_stats_output(linux);
        assert_eq!(st.os_name, "Linux");
        assert_eq!(st.hostname, "prod-api-01");
        assert_eq!(st.disk_root_pct, Some(64));
        assert_eq!(st.cpu_cores, Some(4));
        assert_eq!(st.mem_used_mib, Some(4096));
        assert_eq!(st.mem_total_mib, Some(16384));
        assert!((st.cpu_usage_pct.unwrap() - 37.5).abs() < 0.1);

        let mac = "OS=Darwin\nHN=mac-studio\nDISK=41\nLOAD=2.0 1.5 1.1\nCORES=8\nMEM=12000/32768\n";
        let st_mac = parse_stats_output(mac);
        assert_eq!(st_mac.os_name, "Darwin");
        assert_eq!(st_mac.disk_root_pct, Some(41));
        assert_eq!(st_mac.mem_total_mib, Some(32768));
        assert_eq!(st_mac.load_avg_5m, Some(1.5));
        assert_eq!(st_mac.load_avg_15m, Some(1.1));

        // Unclamped load_ratio_pct > 100%, true CPU sample, and multi-mount disk filtering
        let overloaded = concat!(
            "OS=Linux\nHN=prod-hot-01\nDISK=72\n",
            "MNT=72|72000000|100000000|/dev/nvme0n1p1|/\n",
            "MNT=94|188000000|200000000|/dev/nvme1n1|/var/lib/docker\n",
            "MNT=50|1000|2000|tmpfs|/run\n",
            "MNT=99|99000|100000|overlay|/var/lib/docker/overlay2/abc\n",
            "CPU_PCT=88.4\n",
            "LOAD=10.00 8.50 6.25\nCORES=4\nUP=9999\nMEM=14000/16384\n"
        );
        let st_hot = parse_stats_output(overloaded);
        assert_eq!(st_hot.load_ratio_pct, Some(250.0));
        assert_eq!(st_hot.cpu_sample_pct, Some(88.4));
        assert_eq!(st_hot.cpu_usage_pct, Some(88.4));
        assert_eq!(st_hot.disks.len(), 2, "tmpfs & overlay must be filtered: {:?}", st_hot.disks);
        assert_eq!(st_hot.disks[1].mount_point, "/var/lib/docker");
        assert_eq!(st_hot.disks[1].used_pct, 94);
    }
}
