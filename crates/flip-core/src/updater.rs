use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bundle::write_atomic_0600;
use crate::crypto::random_bytes;
use crate::error::{FlipError, FlipResult};
use crate::store::now_iso_utc;

const MANIFEST_DOMAIN_PREFIX: &[u8] = b"flip-update-manifest-v1\n";
const ASSET_DOMAIN_PREFIX: &[u8] = b"flip-update-asset-sha256-v1\n";
const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Official GitHub Releases signed manifest endpoint used when no custom endpoint is set.
pub const DEFAULT_UPDATE_ENDPOINT: &str =
    "https://github.com/dengqiangxi/flip/releases/latest/download/latest.json";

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
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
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
    write_atomic_0600(secret_path, format!("{}\n", kp.secret_key_base64).as_bytes())?;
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
        .filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .next_back()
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
    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| FlipError::Crypto("update manifest Ed25519 signature verification failed".into()))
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
    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| FlipError::Crypto("downloaded artifact Ed25519 signature verification failed".into()))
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
    let mut platforms = existing_manifest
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
        version.trim().trim_start_matches('v').to_string(),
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
        return Err(FlipError::InvalidArgument(format!("invalid semver '{raw}'")));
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

fn detect_system_proxy_for_url(url: &str) -> Option<String> {
    if url.starts_with("file://") || is_loopback_http(url) {
        return None;
    }
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if std::env::var(key)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return None;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/sbin/scutil").arg("--proxy").output().ok()?;
        if !out.status.success() {
            return None;
        }
        parse_scutil_proxy_output(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn fetch_bytes_bounded(url: &str, max_bytes: usize) -> FlipResult<Vec<u8>> {
    validate_update_url(url, true)?;
    if url.starts_with("file://") {
        let p = parse_file_url(url)?;
        let meta = fs::metadata(&p)?;
        if meta.len() as usize > max_bytes {
            return Err(FlipError::Storage(format!(
                "manifest exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        return Ok(fs::read(&p)?);
    }

    let ua = format!("flip/{}", env!("CARGO_PKG_VERSION"));
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--max-redirs",
        "5",
        "--connect-timeout",
        "10",
        "--max-time",
        "20",
        "--max-filesize",
        &max_bytes.to_string(),
        "--user-agent",
        &ua,
    ]);
    if let Some(proxy) = detect_system_proxy_for_url(url) {
        cmd.args(["--proxy", &proxy]);
    }
    let out = cmd
        .args(["--", url])
        .output()
        .map_err(|e| FlipError::Storage(format!("failed to invoke curl: {e}")))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(FlipError::Storage(format!("获取更新清单失败: {err}")));
    }
    if out.stdout.len() > max_bytes {
        return Err(FlipError::Storage(format!(
            "manifest response exceeded {max_bytes} bytes"
        )));
    }
    Ok(out.stdout)
}

fn download_to_file(url: &str, dest_tmp: &Path, max_bytes: u64) -> FlipResult<()> {
    validate_update_url(url, true)?;
    if url.starts_with("file://") {
        let src = parse_file_url(url)?;
        let meta = fs::metadata(&src)?;
        if meta.len() > max_bytes {
            return Err(FlipError::Storage(format!(
                "update artifact exceeds size limit ({max_bytes} bytes)"
            )));
        }
        fs::copy(&src, dest_tmp)?;
        return Ok(());
    }

    let ua = format!("flip/{}", env!("CARGO_PKG_VERSION"));
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--max-redirs",
        "5",
        "--connect-timeout",
        "15",
        "--max-time",
        "600",
        "--max-filesize",
        &max_bytes.to_string(),
        "--user-agent",
        &ua,
    ]);
    if let Some(proxy) = detect_system_proxy_for_url(url) {
        cmd.args(["--proxy", &proxy]);
    }
    let out = cmd
        .arg("--output")
        .arg(dest_tmp)
        .args(["--", url])
        .output()
        .map_err(|e| FlipError::Storage(format!("failed to invoke curl: {e}")))?;

    if !out.status.success() {
        let _ = fs::remove_file(dest_tmp);
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(FlipError::Storage(format!("下载安装包失败: {err}")));
    }
    Ok(())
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

pub fn check_for_updates(
    endpoint_url: &str,
    configured_public_key: &str,
    current_version: &str,
    skipped_version: Option<&str>,
) -> FlipResult<UpdateCheckResult> {
    let endpoint_owned = resolve_effective_endpoint(endpoint_url);
    let endpoint = endpoint_owned.as_str();
    validate_update_url(endpoint, true)?;
    let verifying_key = resolve_effective_public_key(configured_public_key)?;
    let raw_bytes = fetch_bytes_bounded(endpoint, MAX_MANIFEST_BYTES)?;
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
            if skipped_version.is_some_and(|sv| sv.trim().trim_start_matches('v') == manifest.version.trim().trim_start_matches('v')) {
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
        format!("flip_{}_{}.dmg", version, current_platform_key())
    }
}

pub fn download_verified_update(
    endpoint_url: &str,
    configured_public_key: &str,
    dest_dir_override: Option<&Path>,
) -> FlipResult<UpdateDownloadResult> {
    let verifying_key = resolve_effective_public_key(configured_public_key)?;
    let check = check_for_updates(
        endpoint_url,
        configured_public_key,
        env!("CARGO_PKG_VERSION"),
        None,
    )?;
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
    fs::create_dir_all(&dest_dir)?;

    let filename = sanitize_download_filename(&asset.url, &check.latest_version);
    let final_path = dest_dir.join(&filename);
    let tmp_path = dest_dir.join(format!(".{filename}.{}.tmp", crate::store::new_uuid_v7()));

    download_to_file(&asset.url, &tmp_path, MAX_DOWNLOAD_BYTES)?;

    let (actual_sha256, actual_bytes) = match sha256_file(&tmp_path) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    let expected_sha256 = asset.sha256.trim().to_ascii_lowercase();
    if actual_sha256 != expected_sha256 {
        let _ = fs::remove_file(&tmp_path);
        return Err(FlipError::Crypto(format!(
            "安装包 SHA-256 校验失败（预期 {expected_sha256}，实际 {actual_sha256}），已自动删除损坏/被篡改文件"
        )));
    }

    if let Some(ref asset_sig) = asset.signature
        && let Err(e) = verify_asset_signature(&actual_sha256, asset_sig, &verifying_key)
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    fs::rename(&tmp_path, &final_path)?;

    Ok(UpdateDownloadResult {
        saved_path: final_path.display().to_string(),
        sha256: actual_sha256,
        bytes: actual_bytes,
        signature_verified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_handles_stable_and_prerelease() {
        assert_eq!(compare_semver("0.2.0", "0.1.0").unwrap(), Ordering::Greater);
        assert_eq!(compare_semver("v0.1.0", "0.1.0").unwrap(), Ordering::Equal);
        assert_eq!(compare_semver("0.2.0", "0.2.0-rc.1").unwrap(), Ordering::Greater);
        assert_eq!(compare_semver("0.2.0-beta.2", "0.2.0-beta.10").unwrap(), Ordering::Less);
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
        fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
        let manifest_url = format!("file://{}", manifest_path.display());

        let checked = check_for_updates(
            &manifest_url,
            &kp.public_key_base64,
            "0.1.0",
            None,
        )
        .unwrap();
        assert_eq!(checked.status, UpdateAvailability::UpdateAvailable);
        assert!(checked.signature_verified);
        assert_eq!(checked.latest_version, "0.2.0");

        let checked_skipped = check_for_updates(
            &manifest_url,
            &kp.public_key_base64,
            "0.1.0",
            Some("0.2.0"),
        )
        .unwrap();
        assert_eq!(checked_skipped.status, UpdateAvailability::Skipped);

        let dl_dir = tmp.join("downloads");
        let dl = download_verified_update(&manifest_url, &kp.public_key_base64, Some(&dl_dir)).unwrap();
        assert!(dl.signature_verified);
        assert!(Path::new(&dl.saved_path).is_file());

        // Corrupting the DMG on disk MUST fail SHA-256 check and leave no corrupted file behind
        fs::write(&fake_dmg, b"CORRUPTED-DMG-BYTES").unwrap();
        let dl_dir2 = tmp.join("downloads2");
        assert!(download_verified_update(&manifest_url, &kp.public_key_base64, Some(&dl_dir2)).is_err());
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
}
