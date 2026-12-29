use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

use crate::crypto::random_bytes;
use crate::error::{FlipError, FlipResult};
use crate::http_client::{
    https_redirect_updater_client, loopback_updater_client, read_response_bytes_bounded,
};
use crate::paths::write_atomic_0600;
use crate::store::now_iso_utc;

const MANIFEST_DOMAIN_PREFIX: &[u8] = b"flip-update-manifest-v1\n";
const ASSET_DOMAIN_PREFIX: &[u8] = b"flip-update-asset-sha256-v1\n";
const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

pub use flip_primitives::constants::DEFAULT_UPDATE_ENDPOINT;

/// Built-in default Ed25519 release verification public key (corresponding private key lives
/// exclusively in GitHub Actions Secret `FLIP_UPDATE_SECRET_KEY`).
pub const DEFAULT_UPDATE_PUBLIC_KEY: &str = "ZV4zRyVF5UTbL+blzvWnknQA+OZwx0Bvgd8fTVBvffQ=";

/// Optional build-time override Ed25519 release public key (raw 32B Base64 or Minisign format).
pub const EMBEDDED_UPDATE_PUBLIC_KEY: Option<&str> = option_env!("FLIP_UPDATE_PUBKEY");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePlatformAsset {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalManifestPayload<'a> {
    version: &'a str,
    pub_date: &'a str,
    notes: &'a str,
    platforms: &'a BTreeMap<String, UpdatePlatformAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateManifest {
    pub version: String,
    pub pub_date: String,
    #[serde(default)]
    pub notes: String,
    pub platforms: BTreeMap<String, UpdatePlatformAsset>,
    /// Base64-encoded 64-byte Ed25519 signature over `MANIFEST_DOMAIN_PREFIX || canonical_json`.
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateAvailability {
    UpToDate,
    UpdateAvailable,
    Skipped,
    DevAhead,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub platform: String,
    pub status: UpdateAvailability,
    pub pub_date: String,
    pub notes: String,
    pub asset: Option<UpdatePlatformAsset>,
    pub signature_verified: bool,
    pub endpoint_url: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadResult {
    pub saved_path: String,
    pub sha256: String,
    pub bytes: u64,
    pub signature_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<u8>,
    pub stage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInstallResult {
    pub installed: bool,
    pub target_app_path: Option<String>,
    pub fallback_revealed_in_finder: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateKeypair {
    pub public_key_base64: String,
    pub secret_key_base64: String,
}

pub fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "darwin-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "darwin-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-aarch64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "windows-aarch64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
    )))]
    {
        "unknown"
    }
}

pub fn generate_update_keypair() -> FlipResult<UpdateKeypair> {
    let seed = Zeroizing::new(random_bytes::<32>()?);
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok(UpdateKeypair {
        public_key_base64: BASE64.encode(verifying.as_bytes()),
        secret_key_base64: BASE64.encode(&*seed),
    })
}

pub fn save_update_keypair_files(
    secret_path: &Path,
    public_path: &Path,
) -> FlipResult<UpdateKeypair> {
    let kp = generate_update_keypair()?;
    write_atomic_0600(
        secret_path,
        format!("{}\n", kp.secret_key_base64).as_bytes(),
    )?;
    if let Some(parent) = public_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(public_path, format!("{}\n", kp.public_key_base64))?;
    Ok(kp)
}

/// Parse an Ed25519 public key from either:
/// - Raw 32-byte Base64 (e.g. `flip update keygen` output), OR
/// - Minisign public key (`RW...` single-line 42-byte Base64 or standard 2-line `.pub` content).
pub fn parse_public_key(raw: &str) -> FlipResult<VerifyingKey> {
    let candidate = raw
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .unwrap_or("")
        .trim();

    if candidate.is_empty() {
        return Err(FlipError::Crypto(
            "missing Ed25519 update verification public key".into(),
        ));
    }

    let decoded = BASE64
        .decode(candidate.as_bytes())
        .map_err(|e| FlipError::Crypto(format!("invalid Base64 public key: {e}")))?;

    let key_bytes: [u8; 32] = if decoded.len() == 32 {
        decoded.as_slice().try_into().unwrap()
    } else if decoded.len() == 42 && &decoded[0..2] == b"Ed" {
        // Minisign public key wire format: 2B algorithm ("Ed") || 8B key_id || 32B Ed25519 pubkey
        decoded[10..42].try_into().unwrap()
    } else {
        return Err(FlipError::Crypto(format!(
            "unsupported Ed25519 public key length {} (expected 32B raw or 42B minisign key)",
            decoded.len()
        )));
    };

    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| FlipError::Crypto(format!("invalid Ed25519 public key: {e}")))
}

pub fn parse_secret_key(raw: &str) -> FlipResult<SigningKey> {
    let trimmed = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("");
    let decoded = Zeroizing::new(
        BASE64
            .decode(trimmed.as_bytes())
            .map_err(|e| FlipError::Crypto(format!("invalid Base64 secret key: {e}")))?,
    );
    if decoded.len() != 32 {
        return Err(FlipError::Crypto(format!(
            "invalid Ed25519 secret key length {} (expected 32 bytes)",
            decoded.len()
        )));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(SigningKey::from_bytes(&seed))
}

fn canonical_manifest_bytes(
    version: &str,
    pub_date: &str,
    notes: &str,
    platforms: &BTreeMap<String, UpdatePlatformAsset>,
) -> FlipResult<Vec<u8>> {
    let payload = CanonicalManifestPayload {
        version,
        pub_date,
        notes,
        platforms,
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|e| FlipError::Crypto(format!("failed to serialize canonical manifest: {e}")))?;
    let mut out = Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len() + json.len());
    out.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
    out.extend_from_slice(&json);
    Ok(out)
}

fn canonical_asset_digest_bytes(sha256_hex_lower: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ASSET_DOMAIN_PREFIX.len() + sha256_hex_lower.len());
    out.extend_from_slice(ASSET_DOMAIN_PREFIX);
    out.extend_from_slice(sha256_hex_lower.as_bytes());
    out
}

pub fn sha256_file(path: &Path) -> FlipResult<(String, u64)> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((HEXLOWER.encode(&hasher.finalize()), total))
}

pub fn sign_manifest(
    version: String,
    pub_date: String,
    notes: String,
    platforms: BTreeMap<String, UpdatePlatformAsset>,
    signing_key: &SigningKey,
) -> FlipResult<UpdateManifest> {
    let msg = canonical_manifest_bytes(&version, &pub_date, &notes, &platforms)?;
    let sig = signing_key.sign(&msg);
    Ok(UpdateManifest {
        version,
        pub_date,
        notes,
        platforms,
        signature: BASE64.encode(&sig.to_bytes()),
    })
}

pub fn sign_asset_sha256(sha256_hex: &str, signing_key: &SigningKey) -> String {
    let norm = sha256_hex.trim().to_ascii_lowercase();
    let msg = canonical_asset_digest_bytes(&norm);
    let sig = signing_key.sign(&msg);
    BASE64.encode(&sig.to_bytes())
}

pub fn verify_manifest(manifest: &UpdateManifest, verifying_key: &VerifyingKey) -> FlipResult<()> {
    let sig_bytes = BASE64
        .decode(manifest.signature.trim().as_bytes())
        .map_err(|e| FlipError::Crypto(format!("invalid Base64 manifest signature: {e}")))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| FlipError::Crypto(format!("invalid Ed25519 signature bytes: {e}")))?;
    let msg = canonical_manifest_bytes(
        &manifest.version,
        &manifest.pub_date,
        &manifest.notes,
        &manifest.platforms,
    )?;
    verifying_key.verify_strict(&msg, &sig).map_err(|_| {
        FlipError::Crypto("update manifest Ed25519 signature verification failed".into())
    })
}

pub fn verify_asset_signature(
    sha256_hex: &str,
    signature_b64: &str,
    verifying_key: &VerifyingKey,
) -> FlipResult<()> {
    let sig_bytes = BASE64
        .decode(signature_b64.trim().as_bytes())
        .map_err(|e| FlipError::Crypto(format!("invalid Base64 asset signature: {e}")))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| FlipError::Crypto(format!("invalid Ed25519 asset signature bytes: {e}")))?;
    let norm = sha256_hex.trim().to_ascii_lowercase();
    let msg = canonical_asset_digest_bytes(&norm);
    verifying_key.verify_strict(&msg, &sig).map_err(|_| {
        FlipError::Crypto("downloaded artifact Ed25519 signature verification failed".into())
    })
}

pub fn sign_release_artifact(
    version: &str,
    platform: &str,
    artifact_path: &Path,
    download_url: &str,
    notes: &str,
    signing_key: &SigningKey,
    existing_manifest: Option<UpdateManifest>,
) -> FlipResult<UpdateManifest> {
    let (sha256, size) = sha256_file(artifact_path)?;
    let asset_sig = sign_asset_sha256(&sha256, signing_key);
    let version = version.trim().trim_start_matches('v');
    let mut platforms = existing_manifest
        .filter(|m| m.version.trim().trim_start_matches('v') == version)
        .map(|m| m.platforms)
        .unwrap_or_default();
    platforms.insert(
        platform.to_string(),
        UpdatePlatformAsset {
            url: download_url.to_string(),
            sha256,
            size,
            signature: Some(asset_sig),
        },
    );
    sign_manifest(
        version.to_string(),
        now_iso_utc(),
        notes.to_string(),
        platforms,
        signing_key,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

fn parse_semver(raw: &str) -> FlipResult<ParsedSemver> {
    let s = raw.trim().trim_start_matches('v');
    let without_build = s.split('+').next().unwrap_or(s);
    let mut parts = without_build.splitn(2, '-');
    let core = parts.next().unwrap_or("");
    let pre_raw = parts.next();

    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3 {
        return Err(FlipError::InvalidArgument(format!(
            "invalid semver '{raw}'"
        )));
    }
    let major = nums[0]
        .parse::<u64>()
        .map_err(|_| FlipError::InvalidArgument(format!("invalid semver major '{raw}'")))?;
    let minor = nums[1]
        .parse::<u64>()
        .map_err(|_| FlipError::InvalidArgument(format!("invalid semver minor '{raw}'")))?;
    let patch = nums[2]
        .parse::<u64>()
        .map_err(|_| FlipError::InvalidArgument(format!("invalid semver patch '{raw}'")))?;
    let pre = pre_raw
        .map(|p| p.split('.').map(|seg| seg.to_string()).collect())
        .unwrap_or_default();

    Ok(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

pub fn compare_semver(a: &str, b: &str) -> FlipResult<Ordering> {
    let pa = parse_semver(a)?;
    let pb = parse_semver(b)?;
    let core_ord = (pa.major, pa.minor, pa.patch).cmp(&(pb.major, pb.minor, pb.patch));
    if core_ord != Ordering::Equal {
        return Ok(core_ord);
    }
    match (pa.pre.is_empty(), pb.pre.is_empty()) {
        (true, true) => Ok(Ordering::Equal),
        (true, false) => Ok(Ordering::Greater), // stable > prerelease
        (false, true) => Ok(Ordering::Less),
        (false, false) => {
            for (sa, sb) in pa.pre.iter().zip(pb.pre.iter()) {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return Ok(ord);
                }
            }
            Ok(pa.pre.len().cmp(&pb.pre.len()))
        }
    }
}

fn is_loopback_http(url: &str) -> bool {
    url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://127.0.0.1/")
        || url.starts_with("http://localhost:")
        || url.starts_with("http://localhost/")
        || url.starts_with("http://[::1]:")
}

fn validate_update_url(url: &str, allow_local: bool) -> FlipResult<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "更新源 URL 不能为空，请先配置 latest.json 地址".into(),
        ));
    }
    if trimmed.starts_with("https://") {
        return Ok(());
    }
    if allow_local && (trimmed.starts_with("file://") || is_loopback_http(trimmed)) {
        return Ok(());
    }
    Err(FlipError::InvalidArgument(format!(
        "出于安全限制，更新地址仅支持 https://（本地调试允许 file:// 或 127.0.0.1），当前地址：{trimmed}"
    )))
}

fn parse_file_url(url: &str) -> FlipResult<PathBuf> {
    let raw = url
        .strip_prefix("file://")
        .ok_or_else(|| FlipError::InvalidArgument("not a file:// URL".into()))?;
    let decoded = raw.replace("%20", " ");
    let path = PathBuf::from(decoded);
    if !path.is_file() {
        return Err(FlipError::Storage(format!(
            "local file not found: {}",
            path.display()
        )));
    }
    Ok(path)
}

#[cfg(test)]
fn parse_scutil_proxy_output(raw: &str) -> Option<String> {
    let mut map = BTreeMap::<String, String>::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    if map.get("HTTPSEnable").map(String::as_str) == Some("1")
        && let (Some(host), Some(port)) = (map.get("HTTPSProxy"), map.get("HTTPSPort"))
        && !host.is_empty()
        && port.parse::<u16>().is_ok()
    {
        return Some(format!("http://{host}:{port}"));
    }
    if map.get("HTTPEnable").map(String::as_str) == Some("1")
        && let (Some(host), Some(port)) = (map.get("HTTPProxy"), map.get("HTTPPort"))
        && !host.is_empty()
        && port.parse::<u16>().is_ok()
    {
        return Some(format!("http://{host}:{port}"));
    }
    if map.get("SOCKSEnable").map(String::as_str) == Some("1")
        && let (Some(host), Some(port)) = (map.get("SOCKSProxy"), map.get("SOCKSPort"))
        && !host.is_empty()
        && port.parse::<u16>().is_ok()
    {
        return Some(format!("socks5h://{host}:{port}"));
    }
    None
}

fn run_updater_future<T: Send + 'static>(
    fut: impl std::future::Future<Output = FlipResult<T>> + Send + 'static,
) -> FlipResult<T> {
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| FlipError::Storage(format!("updater runtime init failed: {e}")))?;
            rt.block_on(fut)
        })
        .join()
        .map_err(|_| FlipError::Storage("updater worker thread panicked".into()))?
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| FlipError::Storage(format!("updater runtime init failed: {e}")))?;
        rt.block_on(fut)
    }
}

async fn fetch_bytes_bounded_async(url: &str, max_bytes: usize) -> FlipResult<Vec<u8>> {
    validate_update_url(url, true)?;
    if url.starts_with("file://") {
        let p = parse_file_url(url)?;
        let meta = tokio::fs::metadata(&p).await?;
        if meta.len() as usize > max_bytes {
            return Err(FlipError::Storage(format!(
                "manifest exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        return Ok(tokio::fs::read(&p).await?);
    }

    let client = if is_loopback_http(url) {
        loopback_updater_client()?
    } else {
        https_redirect_updater_client()?
    };

    let resp = tokio::time::timeout(Duration::from_secs(20), client.get(url).send())
        .await
        .map_err(|_| FlipError::Cancelled("获取更新清单超时 (20s)".into()))?
        .map_err(|e| FlipError::Storage(format!("获取更新清单失败: {e}")))?;

    if !resp.status().is_success() {
        return Err(FlipError::Storage(format!(
            "获取更新清单失败: HTTP {}",
            resp.status().as_u16()
        )));
    }

    tokio::time::timeout(
        Duration::from_secs(20),
        read_response_bytes_bounded(resp, max_bytes, "manifest"),
    )
    .await
    .map_err(|_| FlipError::Cancelled("读取更新清单超时 (20s)".into()))?
}

async fn download_to_file_streaming_async<F>(
    url: &str,
    dest_tmp: &Path,
    max_bytes: u64,
    cancel_flag: Option<Arc<AtomicBool>>,
    on_progress: &F,
) -> FlipResult<(String, u64)>
where
    F: Fn(UpdateDownloadProgress) + Send + Sync,
{
    validate_update_url(url, true)?;
    let is_cancelled = || {
        cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(AtomicOrdering::Acquire))
    };

    if url.starts_with("file://") {
        let src = parse_file_url(url)?;
        let meta = tokio::fs::metadata(&src).await?;
        let total = meta.len();
        if total > max_bytes {
            return Err(FlipError::Storage(format!(
                "update artifact exceeds size limit ({max_bytes} bytes)"
            )));
        }
        let mut src_f = tokio::fs::File::open(&src).await?;
        let mut dst_f = tokio::fs::File::create(dest_tmp).await?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            if is_cancelled() {
                drop(dst_f);
                let _ = tokio::fs::remove_file(dest_tmp).await;
                return Err(FlipError::Cancelled("更新下载已取消".into()));
            }
            let n = tokio::io::AsyncReadExt::read(&mut src_f, &mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            dst_f.write_all(&buf[..n]).await?;
            written += n as u64;
        }
        dst_f.flush().await?;
        on_progress(UpdateDownloadProgress {
            downloaded_bytes: written,
            total_bytes: Some(total),
            percent: Some(100),
            stage: "verifying".into(),
        });
        return Ok((HEXLOWER.encode(&hasher.finalize()), written));
    }

    let client = if is_loopback_http(url) {
        loopback_updater_client()?
    } else {
        https_redirect_updater_client()?
    };

    let mut resp = tokio::time::timeout(Duration::from_secs(30), client.get(url).send())
        .await
        .map_err(|_| FlipError::Cancelled("连接更新服务器超时 (30s)".into()))?
        .map_err(|e| FlipError::Storage(format!("下载安装包失败: {e}")))?;

    if !resp.status().is_success() {
        return Err(FlipError::Storage(format!(
            "下载安装包失败: HTTP {}",
            resp.status().as_u16()
        )));
    }

    let total_bytes = resp.content_length();
    if let Some(cl) = total_bytes
        && cl > max_bytes
    {
        return Err(FlipError::Storage(format!(
            "update artifact exceeds size limit ({max_bytes} bytes)"
        )));
    }

    let mut dst_f = tokio::fs::File::create(dest_tmp).await?;
    let mut hasher = Sha256::new();
    let mut downloaded = 0u64;
    let mut last_emit = Instant::now();
    on_progress(UpdateDownloadProgress {
        downloaded_bytes: 0,
        total_bytes,
        percent: total_bytes.map(|_| 0),
        stage: "downloading".into(),
    });

    let read_res: FlipResult<()> = async {
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(60), resp.chunk())
            .await
            .map_err(|_| FlipError::Cancelled("下载安装包数据流超时 (60s)".into()))?
            .map_err(|e| FlipError::Storage(format!("下载安装包失败: {e}")))?
        {
            if is_cancelled() {
                return Err(FlipError::Cancelled("更新下载已取消".into()));
            }
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if downloaded > max_bytes {
                return Err(FlipError::Storage(format!(
                    "update artifact exceeds size limit ({max_bytes} bytes)"
                )));
            }
            hasher.update(&chunk);
            dst_f.write_all(&chunk).await?;
            if last_emit.elapsed() >= Duration::from_millis(50) {
                let percent = total_bytes
                    .filter(|&t| t > 0)
                    .map(|t| ((downloaded.saturating_mul(100)) / t).min(100) as u8);
                on_progress(UpdateDownloadProgress {
                    downloaded_bytes: downloaded,
                    total_bytes,
                    percent,
                    stage: "downloading".into(),
                });
                last_emit = Instant::now();
            }
        }
        dst_f.flush().await?;
        Ok(())
    }
    .await;

    if let Err(err) = read_res {
        drop(dst_f);
        let _ = tokio::fs::remove_file(dest_tmp).await;
        return Err(err);
    }

    on_progress(UpdateDownloadProgress {
        downloaded_bytes: downloaded,
        total_bytes,
        percent: Some(100),
        stage: "verifying".into(),
    });

    Ok((HEXLOWER.encode(&hasher.finalize()), downloaded))
}

pub fn resolve_effective_endpoint(configured_endpoint: &str) -> String {
    let trimmed = configured_endpoint.trim();
    if trimmed.is_empty() {
        DEFAULT_UPDATE_ENDPOINT.to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn resolve_effective_public_key(configured_key: &str) -> FlipResult<VerifyingKey> {
    let trimmed = configured_key.trim();
    if !trimmed.is_empty() {
        return parse_public_key(trimmed);
    }
    if let Some(embedded) = EMBEDDED_UPDATE_PUBLIC_KEY
        && !embedded.trim().is_empty()
    {
        return parse_public_key(embedded);
    }
    if !DEFAULT_UPDATE_PUBLIC_KEY.trim().is_empty() {
        return parse_public_key(DEFAULT_UPDATE_PUBLIC_KEY);
    }
    Err(FlipError::Crypto(
        "未配置更新验签 Ed25519 公钥，请在设置中填写公钥或使用内置公钥重新打包".into(),
    ))
}

pub async fn check_for_updates_async(
    endpoint_url: &str,
    configured_public_key: &str,
    current_version: &str,
    skipped_version: Option<&str>,
) -> FlipResult<UpdateCheckResult> {
    let endpoint_owned = resolve_effective_endpoint(endpoint_url);
    let endpoint = endpoint_owned.as_str();
    validate_update_url(endpoint, true)?;
    let verifying_key = resolve_effective_public_key(configured_public_key)?;
    let raw_bytes = fetch_bytes_bounded_async(endpoint, MAX_MANIFEST_BYTES).await?;
    let manifest: UpdateManifest = serde_json::from_slice(&raw_bytes)
        .map_err(|e| FlipError::Storage(format!("latest.json 格式无效: {e}")))?;

    // CRITICAL: verify Ed25519 signature BEFORE trusting version/url/notes!
    verify_manifest(&manifest, &verifying_key)?;

    let platform = current_platform_key().to_string();
    let asset = manifest
        .platforms
        .get(&platform)
        .or_else(|| manifest.platforms.get("darwin-universal"))
        .cloned();

    let manifest_is_local = endpoint.starts_with("file://") || is_loopback_http(endpoint);
    if let Some(ref a) = asset {
        validate_update_url(&a.url, manifest_is_local)?;
        if a.sha256.len() != 64 || !a.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FlipError::Crypto(
                "manifest asset sha256 must be a valid 64-char hex digest".into(),
            ));
        }
    }

    let status = match compare_semver(&manifest.version, current_version)? {
        Ordering::Greater => {
            if skipped_version.is_some_and(|sv| {
                sv.trim().trim_start_matches('v') == manifest.version.trim().trim_start_matches('v')
            }) {
                UpdateAvailability::Skipped
            } else {
                UpdateAvailability::UpdateAvailable
            }
        }
        Ordering::Equal => UpdateAvailability::UpToDate,
        Ordering::Less => UpdateAvailability::DevAhead,
    };

    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: manifest.version,
        platform,
        status,
        pub_date: manifest.pub_date,
        notes: manifest.notes,
        asset,
        signature_verified: true,
        endpoint_url: endpoint.to_string(),
        checked_at: now_iso_utc(),
    })
}

pub fn check_for_updates(
    endpoint_url: &str,
    configured_public_key: &str,
    current_version: &str,
    skipped_version: Option<&str>,
) -> FlipResult<UpdateCheckResult> {
    let ep = endpoint_url.to_string();
    let pk = configured_public_key.to_string();
    let cur = current_version.to_string();
    let skip = skipped_version.map(str::to_string);
    run_updater_future(
        async move { check_for_updates_async(&ep, &pk, &cur, skip.as_deref()).await },
    )
}

fn sanitize_download_filename(url: &str, version: &str) -> String {
    let raw_name = url
        .split('?')
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("");
    let cleaned: String = raw_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if !cleaned.is_empty() && !cleaned.starts_with('.') {
        cleaned
    } else {
        let ext = if cfg!(target_os = "windows") {
            "exe"
        } else if cfg!(target_os = "linux") {
            "AppImage"
        } else {
            "dmg"
        };
        format!("flip_{}_{}.{}", version, current_platform_key(), ext)
    }
}

pub async fn download_verified_update_async<F>(
    endpoint_url: &str,
    configured_public_key: &str,
    dest_dir_override: Option<&Path>,
    cancel_flag: Option<Arc<AtomicBool>>,
    on_progress: F,
) -> FlipResult<UpdateDownloadResult>
where
    F: Fn(UpdateDownloadProgress) + Send + Sync,
{
    on_progress(UpdateDownloadProgress {
        downloaded_bytes: 0,
        total_bytes: None,
        percent: None,
        stage: "checking".into(),
    });
    let verifying_key = resolve_effective_public_key(configured_public_key)?;
    let check = check_for_updates_async(
        endpoint_url,
        configured_public_key,
        env!("CARGO_PKG_VERSION"),
        None,
    )
    .await?;
    let asset = check.asset.ok_or_else(|| {
        FlipError::Storage(format!(
            "当前平台 {} 在更新清单中无对应安装包",
            check.platform
        ))
    })?;

    let dest_dir = if let Some(d) = dest_dir_override {
        d.to_path_buf()
    } else {
        dirs::download_dir()
            .or_else(dirs::home_dir)
            .ok_or_else(|| FlipError::Storage("cannot locate Downloads directory".into()))?
    };
    tokio::fs::create_dir_all(&dest_dir).await?;

    let filename = sanitize_download_filename(&asset.url, &check.latest_version);
    let final_path = dest_dir.join(&filename);
    let tmp_path = dest_dir.join(format!(".{filename}.{}.tmp", crate::store::new_uuid_v7()));

    let (actual_sha256, actual_bytes) = download_to_file_streaming_async(
        &asset.url,
        &tmp_path,
        MAX_DOWNLOAD_BYTES,
        cancel_flag,
        &on_progress,
    )
    .await?;

    let expected_sha256 = asset.sha256.trim().to_ascii_lowercase();
    if actual_sha256 != expected_sha256 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(FlipError::Crypto(format!(
            "安装包 SHA-256 校验失败（预期 {expected_sha256}，实际 {actual_sha256}），已自动删除损坏/被篡改文件"
        )));
    }

    if let Some(ref asset_sig) = asset.signature
        && let Err(e) = verify_asset_signature(&actual_sha256, asset_sig, &verifying_key)
    {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(e);
    }

    tokio::fs::rename(&tmp_path, &final_path).await?;
    on_progress(UpdateDownloadProgress {
        downloaded_bytes: actual_bytes,
        total_bytes: Some(actual_bytes),
        percent: Some(100),
        stage: "completed".into(),
    });

    Ok(UpdateDownloadResult {
        saved_path: final_path.display().to_string(),
        sha256: actual_sha256,
        bytes: actual_bytes,
        signature_verified: true,
    })
}

pub fn download_verified_update(
    endpoint_url: &str,
    configured_public_key: &str,
    dest_dir_override: Option<&Path>,
) -> FlipResult<UpdateDownloadResult> {
    let ep = endpoint_url.to_string();
    let pk = configured_public_key.to_string();
    let dir = dest_dir_override.map(Path::to_path_buf);
    run_updater_future(async move {
        download_verified_update_async(&ep, &pk, dir.as_deref(), None, |_| {}).await
    })
}

/// Parse the first `<key>mount-point</key><string>...</string>` path from `hdiutil attach -plist` output.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_hdiutil_mount_point(plist_xml: &str) -> Option<PathBuf> {
    let key = "<key>mount-point</key>";
    let after_key = plist_xml.split_once(key)?.1;
    let after_open = after_key.split_once("<string>")?.1;
    let raw = after_open.split_once("</string>")?.0.trim();
    if raw.is_empty() {
        return None;
    }
    let decoded = raw
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    Some(PathBuf::from(decoded))
}

#[cfg(target_os = "macos")]
struct DmgMountGuard {
    mount_point: PathBuf,
}

#[cfg(target_os = "macos")]
impl Drop for DmgMountGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&self.mount_point)
            .status();
    }
}

/// Install a verified macOS `.dmg` update bundle:
/// 1. Mounts the DMG read-only (`hdiutil attach -nobrowse -readonly -plist`).
/// 2. Verifies the `.app` code signature strictly (`codesign --verify --deep --strict`).
/// 3. Atomically replaces `/Applications/<App>.app` (rollback on failure).
/// 4. If `/Applications` is not writable, cleanly detaches and reveals the `.dmg` in Finder.
#[cfg(target_os = "macos")]
pub fn install_verified_update_macos(dmg_path: &Path) -> FlipResult<UpdateInstallResult> {
    if !dmg_path.is_file() {
        return Err(FlipError::NotFound(format!(
            "update artifact not found: {}",
            dmg_path.display()
        )));
    }
    if dmg_path
        .extension()
        .and_then(|s| s.to_str())
        .is_none_or(|e| !e.eq_ignore_ascii_case("dmg"))
    {
        let _ = Command::new("/usr/bin/open")
            .arg("-R")
            .arg(dmg_path)
            .status();
        return Ok(UpdateInstallResult {
            installed: false,
            target_app_path: None,
            fallback_revealed_in_finder: true,
            message: "已校验安装包并在 Finder 中显示，请手动安装。".into(),
        });
    }

    let attach_out = Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nobrowse", "-readonly", "-plist"])
        .arg(dmg_path)
        .output()
        .map_err(|e| FlipError::Storage(format!("hdiutil attach failed: {e}")))?;
    if !attach_out.status.success() {
        let stderr = String::from_utf8_lossy(&attach_out.stderr);
        return Err(FlipError::Storage(format!(
            "挂载 DMG 失败: {}",
            stderr.trim()
        )));
    }
    let plist = String::from_utf8_lossy(&attach_out.stdout);
    let mount_point = parse_hdiutil_mount_point(&plist)
        .ok_or_else(|| FlipError::Storage("无法解析 DMG 挂载路径".into()))?;
    let _guard = DmgMountGuard {
        mount_point: mount_point.clone(),
    };

    let mut app_bundle: Option<PathBuf> = None;
    for entry in fs::read_dir(&mount_point)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            app_bundle = Some(p);
            break;
        }
    }
    let src_app =
        app_bundle.ok_or_else(|| FlipError::Storage("DMG 镜像中未找到 .app 应用包".into()))?;
    let app_name = src_app
        .file_name()
        .ok_or_else(|| FlipError::Storage("invalid .app bundle filename".into()))?;

    // Strict code-signature verification before touching `/Applications`!
    let verify_out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&src_app)
        .output()
        .map_err(|e| FlipError::Storage(format!("codesign verify failed to start: {e}")))?;
    if !verify_out.status.success() {
        let stderr = String::from_utf8_lossy(&verify_out.stderr);
        return Err(FlipError::Crypto(format!(
            "应用签名校验失败（拒绝自动覆盖安装）: {}",
            stderr.trim()
        )));
    }

    let apps_dir = PathBuf::from("/Applications");
    let target_app = apps_dir.join(app_name);
    let probe_path = apps_dir.join(format!(
        ".flip-install-probe-{}",
        crate::store::new_uuid_v7()
    ));
    let writable = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe_path)
        .is_ok();
    let _ = fs::remove_file(&probe_path);

    if !writable {
        drop(_guard);
        let _ = Command::new("/usr/bin/open")
            .arg("-R")
            .arg(dmg_path)
            .status();
        return Ok(UpdateInstallResult {
            installed: false,
            target_app_path: Some(target_app.display().to_string()),
            fallback_revealed_in_finder: true,
            message: "无 /Applications 写入权限，已校验签名并在 Finder 中打开安装包，请拖拽安装。"
                .into(),
        });
    }

    let stage_id = crate::store::new_uuid_v7();
    let staged_new = apps_dir.join(format!(".{}.new.{stage_id}", app_name.to_string_lossy()));
    let staged_old = apps_dir.join(format!(".{}.old.{stage_id}", app_name.to_string_lossy()));

    let ditto_out = Command::new("/usr/bin/ditto")
        .arg(&src_app)
        .arg(&staged_new)
        .output()
        .map_err(|e| FlipError::Storage(format!("ditto copy failed: {e}")))?;
    if !ditto_out.status.success() {
        let _ = fs::remove_dir_all(&staged_new);
        let stderr = String::from_utf8_lossy(&ditto_out.stderr);
        return Err(FlipError::Storage(format!(
            "复制新版本到 /Applications 失败: {}",
            stderr.trim()
        )));
    }

    let had_existing = target_app.exists();
    if had_existing && let Err(e) = fs::rename(&target_app, &staged_old) {
        let _ = fs::remove_dir_all(&staged_new);
        return Err(FlipError::Io(e));
    }
    if let Err(e) = fs::rename(&staged_new, &target_app) {
        if had_existing {
            let _ = fs::rename(&staged_old, &target_app);
        }
        let _ = fs::remove_dir_all(&staged_new);
        return Err(FlipError::Io(e));
    }
    if had_existing {
        let _ = fs::remove_dir_all(&staged_old);
    }

    Ok(UpdateInstallResult {
        installed: true,
        target_app_path: Some(target_app.display().to_string()),
        fallback_revealed_in_finder: false,
        message: format!(
            "已验签并完成原子替换安装：{}，请重启 Flip 以生效。",
            target_app.display()
        ),
    })
}

#[cfg(not(target_os = "macos"))]
pub fn install_verified_update_macos(artifact_path: &Path) -> FlipResult<UpdateInstallResult> {
    if !artifact_path.is_file() {
        return Err(FlipError::NotFound(format!(
            "update artifact not found: {}",
            artifact_path.display()
        )));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        if artifact_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("appimage"))
        {
            let _ = fs::set_permissions(artifact_path, fs::Permissions::from_mode(0o755));
        }
        let target_dir = artifact_path.parent().unwrap_or(artifact_path);
        let _ = Command::new("xdg-open").arg(target_dir).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let abs = fs::canonicalize(artifact_path).unwrap_or_else(|_| artifact_path.to_path_buf());
        let clean = abs.display().to_string();
        let clean = clean.strip_prefix(r"\\?\").unwrap_or(&clean);
        let _ = Command::new("explorer.exe")
            .arg(format!("/select,{clean}"))
            .spawn();
    }
    Ok(UpdateInstallResult {
        installed: false,
        target_app_path: Some(artifact_path.display().to_string()),
        fallback_revealed_in_finder: true,
        message: format!(
            "已完成 SHA-256 与签名校验并在系统文件管理器中定位安装包：{}，请双击运行完成升级。",
            artifact_path.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_handles_stable_and_prerelease() {
        assert_eq!(compare_semver("0.2.0", "0.1.0").unwrap(), Ordering::Greater);
        assert_eq!(compare_semver("v0.1.0", "0.1.0").unwrap(), Ordering::Equal);
        assert_eq!(
            compare_semver("0.2.0", "0.2.0-rc.1").unwrap(),
            Ordering::Greater
        );
        assert_eq!(
            compare_semver("0.2.0-beta.2", "0.2.0-beta.10").unwrap(),
            Ordering::Less
        );
        assert_eq!(compare_semver("0.1.0", "0.1.1").unwrap(), Ordering::Less);
    }

    #[test]
    fn signed_manifest_roundtrip_tamper_detection_and_verified_download() {
        let tmp = std::env::temp_dir().join(format!("flip-upd-{}", crate::store::new_uuid_v7()));
        fs::create_dir_all(&tmp).unwrap();

        let kp = generate_update_keypair().unwrap();
        let sk = parse_secret_key(&kp.secret_key_base64).unwrap();
        let vk = parse_public_key(&kp.public_key_base64).unwrap();

        // Also verify Minisign 42-byte public key parsing ("Ed" + 8B keyid + 32B pubkey)
        let mut minisign_wire = Vec::with_capacity(42);
        minisign_wire.extend_from_slice(b"Ed");
        minisign_wire.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        minisign_wire.extend_from_slice(vk.as_bytes());
        let minisign_text = format!(
            "untrusted comment: flip release key\n{}\n",
            BASE64.encode(&minisign_wire)
        );
        assert_eq!(
            parse_public_key(&minisign_text).unwrap().as_bytes(),
            vk.as_bytes()
        );

        let fake_dmg = tmp.join("flip_0.2.0_aarch64.dmg");
        fs::write(&fake_dmg, b"FLIP-TEST-DMG-CONTENT-V0.2.0").unwrap();
        let dmg_url = format!("file://{}", fake_dmg.display());

        let manifest = sign_release_artifact(
            "0.2.0",
            current_platform_key(),
            &fake_dmg,
            &dmg_url,
            "- Zero white flash\n- Fixed signing",
            &sk,
            None,
        )
        .unwrap();

        verify_manifest(&manifest, &vk).unwrap();

        for (version, expected_platforms) in [("0.2.0", 2), ("0.2.1", 1)] {
            let merged = sign_release_artifact(
                version,
                "another-platform",
                &fake_dmg,
                &dmg_url,
                "",
                &sk,
                Some(manifest.clone()),
            )
            .unwrap();
            assert_eq!(merged.platforms.len(), expected_platforms);
            verify_manifest(&merged, &vk).unwrap();
        }

        // Tampering with URL or version MUST fail strict signature verification
        let mut tampered = manifest.clone();
        tampered.version = "9.9.9".into();
        assert!(verify_manifest(&tampered, &vk).is_err());

        let mut tampered_url = manifest.clone();
        tampered_url
            .platforms
            .get_mut(current_platform_key())
            .unwrap()
            .url = "https://evil.example/malware.dmg".into();
        assert!(verify_manifest(&tampered_url, &vk).is_err());

        // Write valid signed latest.json and run full end-to-end check + verified download
        let manifest_path = tmp.join("latest.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let manifest_url = format!("file://{}", manifest_path.display());

        let checked =
            check_for_updates(&manifest_url, &kp.public_key_base64, "0.1.0", None).unwrap();
        assert_eq!(checked.status, UpdateAvailability::UpdateAvailable);
        assert!(checked.signature_verified);
        assert_eq!(checked.latest_version, "0.2.0");

        let checked_skipped =
            check_for_updates(&manifest_url, &kp.public_key_base64, "0.1.0", Some("0.2.0"))
                .unwrap();
        assert_eq!(checked_skipped.status, UpdateAvailability::Skipped);

        let dl_dir = tmp.join("downloads");
        let dl =
            download_verified_update(&manifest_url, &kp.public_key_base64, Some(&dl_dir)).unwrap();
        assert!(dl.signature_verified);
        assert!(Path::new(&dl.saved_path).is_file());

        // Corrupting the DMG on disk MUST fail SHA-256 check and leave no corrupted file behind
        fs::write(&fake_dmg, b"CORRUPTED-DMG-BYTES").unwrap();
        let dl_dir2 = tmp.join("downloads2");
        assert!(
            download_verified_update(&manifest_url, &kp.public_key_base64, Some(&dl_dir2)).is_err()
        );
        assert!(!dl_dir2.join("flip_0.2.0_aarch64.dmg").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_scutil_proxy_prefers_https_and_falls_back_to_socks() {
        let https_out = r#"
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
}
"#;
        assert_eq!(
            parse_scutil_proxy_output(https_out).as_deref(),
            Some("http://127.0.0.1:7890")
        );

        let socks_only = r#"
<dictionary> {
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 127.0.0.1
}
"#;
        assert_eq!(
            parse_scutil_proxy_output(socks_only).as_deref(),
            Some("socks5h://127.0.0.1:1080")
        );

        let disabled = "HTTPEnable : 0\nHTTPSEnable : 0\nSOCKSEnable : 0\n";
        assert_eq!(parse_scutil_proxy_output(disabled), None);

        // Built-in public key and default endpoint must always parse validly
        assert!(resolve_effective_public_key("").is_ok());
        assert_eq!(resolve_effective_endpoint(""), DEFAULT_UPDATE_ENDPOINT);
    }

    #[test]
    fn parse_hdiutil_mount_point_extracts_escaped_volume_path() {
        let plist = r#"
<plist version="1.0">
<dict>
  <key>system-entities</key>
  <array>
    <dict>
      <key>dev-entry</key><string>/dev/disk4s1</string>
      <key>mount-point</key><string>/Volumes/Flip &amp; Co</string>
    </dict>
  </array>
</dict>
</plist>
"#;
        assert_eq!(
            parse_hdiutil_mount_point(plist),
            Some(PathBuf::from("/Volumes/Flip & Co"))
        );
        assert_eq!(parse_hdiutil_mount_point("<plist></plist>"), None);
    }

    #[tokio::test]
    async fn streaming_updater_emits_progress_and_honors_cancel_flag() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tmp =
            std::env::temp_dir().join(format!("flip-upd-stream-{}", crate::store::new_uuid_v7()));
        fs::create_dir_all(&tmp).unwrap();

        let kp = generate_update_keypair().unwrap();
        let sk = parse_secret_key(&kp.secret_key_base64).unwrap();
        let payload = vec![0xABu8; 256 * 1024];
        let dmg_src = tmp.join("flip_0.9.0_aarch64.dmg");
        fs::write(&dmg_src, &payload).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asset_url = format!("http://127.0.0.1:{port}/flip_0.9.0_aarch64.dmg");
        let manifest_url = format!("http://127.0.0.1:{port}/latest.json");

        let manifest = sign_release_artifact(
            "0.9.0",
            current_platform_key(),
            &dmg_src,
            &asset_url,
            "Streaming test",
            &sk,
            None,
        )
        .unwrap();
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();

        let payload_bg = payload.clone();
        let manifest_bg = manifest_bytes.clone();
        let srv = tokio::spawn(async move {
            // Serve 4 requests: manifest + dmg (full download), then manifest + dmg (cancelled)
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&req_buf[..n]);
                if head.contains("/latest.json") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        manifest_bg.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&manifest_bg).await;
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload_bg.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&payload_bg).await;
                }
            }
        });

        let stages = std::sync::Mutex::new(Vec::<String>::new());
        let dl_dir = tmp.join("dl");
        let res = download_verified_update_async(
            &manifest_url,
            &kp.public_key_base64,
            Some(&dl_dir),
            None,
            |p| {
                stages.lock().unwrap().push(p.stage);
            },
        )
        .await
        .unwrap();
        assert!(res.signature_verified);
        assert_eq!(res.bytes, payload.len() as u64);
        assert!(stages.lock().unwrap().iter().any(|s| s == "completed"));

        // Pre-set cancel flag -> cancels cleanly & leaves no leftover temp/final file
        let cancel = Arc::new(AtomicBool::new(true));
        let dl_dir2 = tmp.join("dl-cancel");
        let err = download_verified_update_async(
            &manifest_url,
            &kp.public_key_base64,
            Some(&dl_dir2),
            Some(cancel),
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(matches!(err, FlipError::Cancelled(_)));
        assert!(!dl_dir2.join("flip_0.9.0_aarch64.dmg").exists());

        srv.abort();
        let _ = fs::remove_dir_all(&tmp);
    }
}
