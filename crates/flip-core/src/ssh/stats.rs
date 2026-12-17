use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::{ChannelMsg, client};
use serde::{Deserialize, Serialize};
use ssh_key::{Certificate, HashAlg};

use crate::error::{FlipError, FlipResult};
use crate::ssh::client::FlipSshHandler;
use crate::store::entities::SshCertificateRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteHostStats {
    pub os_name: String,
    pub hostname: String,
    pub uptime_secs: Option<u64>,
    pub load_avg_1m: Option<f64>,
    pub cpu_cores: Option<u32>,
    pub cpu_usage_pct: Option<f64>,
    pub mem_used_mib: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub disk_root_pct: Option<u8>,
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

/// Read-only, zero-agent POSIX shell probe that works across Linux and macOS.
const STATS_PROBE_CMD: &str = r#"sh -c '
OS=$(uname -s 2>/dev/null || echo unknown)
HN=$(hostname 2>/dev/null || echo host)
DISK=$(df -Pk / 2>/dev/null | awk "NR==2{gsub(/%/,\"\",\$5); print \$5}")
echo "OS=$OS"
echo "HN=$HN"
echo "DISK=$DISK"
if [ "$OS" = "Linux" ] && [ -r /proc/loadavg ]; then
  echo "LOAD=$(awk "{print \$1}" /proc/loadavg)"
  echo "CORES=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)"
  echo "UP=$(awk "{print int(\$1)}" /proc/uptime 2>/dev/null)"
  awk "/^MemTotal:/{t=\$2} /^MemAvailable:/{a=\$2} END{if(t>0){printf \"MEM=%d/%d\\n\", int((t-a)/1024), int(t/1024)}}" /proc/meminfo 2>/dev/null
elif [ "$OS" = "Darwin" ]; then
  echo "LOAD=$(sysctl -n vm.loadavg 2>/dev/null | awk "{print \$2}")"
  echo "CORES=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)"
  TOT=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  if [ "$TOT" -gt 0 ]; then
    TOT_M=$((TOT / 1048576))
    USED_M=$(vm_stat 2>/dev/null | awk -v ps=$(pagesize 2>/dev/null || echo 4096) "/Pages active|Pages wired down|Pages occupied by compressor/{gsub(/\\./,\"\",\$NF); sum+=\$NF} END{printf \"%d\", (sum*ps)/1048576}")
    echo "MEM=${USED_M}/${TOT_M}"
  fi
fi
'"#;

pub fn parse_stats_output(raw: &str) -> RemoteHostStats {
    let mut os_name = "unknown".to_string();
    let mut hostname = "host".to_string();
    let mut uptime_secs = None;
    let mut load_avg_1m = None;
    let mut cpu_cores = None;
    let mut mem_used_mib = None;
    let mut mem_total_mib = None;
    let mut disk_root_pct = None;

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
            load_avg_1m = v.parse::<f64>().ok();
        } else if let Some(v) = line.strip_prefix("CORES=") {
            cpu_cores = v.parse::<u32>().ok().filter(|&c| c > 0);
        } else if let Some(v) = line.strip_prefix("DISK=") {
            disk_root_pct = v.parse::<u8>().ok().map(|p| p.min(100));
        } else if let Some(v) = line.strip_prefix("MEM=")
            && let Some((u, t)) = v.split_once('/')
        {
            mem_used_mib = u.trim().parse::<u64>().ok();
            mem_total_mib = t.trim().parse::<u64>().ok().filter(|&m| m > 0);
        }
    }

    let cpu_usage_pct = match (load_avg_1m, cpu_cores) {
        (Some(load), Some(cores)) if cores > 0 => {
            Some(((load / cores as f64) * 100.0).clamp(0.0, 100.0))
        }
        _ => None,
    };

    RemoteHostStats {
        os_name,
        hostname,
        uptime_secs,
        load_avg_1m,
        cpu_cores,
        cpu_usage_pct,
        mem_used_mib,
        mem_total_mib,
        disk_root_pct,
        sampled_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    }
}

pub async fn collect_ssh_host_stats(
    handle: &Arc<client::Handle<FlipSshHandler>>,
) -> FlipResult<RemoteHostStats> {
    let mut ch = tokio::time::timeout(Duration::from_secs(3), handle.channel_open_session())
        .await
        .map_err(|_| FlipError::SshNetwork {
            stage: "stats".into(),
            message: "host stats exec channel timed out".into(),
        })?
        .map_err(|e| FlipError::SshProtocol {
            stage: "stats".into(),
            message: format!("failed to open stats exec channel: {e}"),
        })?;

    ch.exec(true, STATS_PROBE_CMD)
        .await
        .map_err(|e| FlipError::SshProtocol {
            stage: "stats".into(),
            message: format!("failed to exec stats probe: {e}"),
        })?;

    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if out.len() < 8192 {
                        out.extend_from_slice(&data);
                    }
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await;
    let _ = ch.close().await;

    let text = String::from_utf8_lossy(&out);
    if !text.contains("OS=") && !text.contains("HN=") {
        return Err(FlipError::SshProtocol {
            stage: "stats".into(),
            message: "Remote host did not return telemetry output (exec may be restricted)".into(),
        });
    }
    Ok(parse_stats_output(&text))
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

        let mac = "OS=Darwin\nHN=mac-studio\nDISK=41\nLOAD=2.0\nCORES=8\nMEM=12000/32768\n";
        let st_mac = parse_stats_output(mac);
        assert_eq!(st_mac.os_name, "Darwin");
        assert_eq!(st_mac.disk_root_pct, Some(41));
        assert_eq!(st_mac.mem_total_mib, Some(32768));
    }
}
