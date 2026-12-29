use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{FlipError, FlipResult};
use crate::http_client::client_for_url;
use crate::paths::set_mode_0600;
use crate::store::new_uuid_v7;
use crate::store::settings::{S3SyncConfig, SyncTransportKind};

use super::webdav::percent_encode_path_segment;
use super::{
    MAX_SYNC_BUNDLE_BYTES, PushOutcome, RemoteBundleMeta, SyncTransport, run_sync_future,
    sha256_file, validate_sync_http_endpoint, validate_sync_remote_path,
};

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> FlipResult<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| FlipError::Crypto(format!("SigV4 HMAC init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Format UTC timestamp `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` from Unix epoch seconds (Howard Hinnant algorithm).
pub(crate) fn format_amz_date(unix_secs: u64) -> (String, String) {
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

/// Normalize HTTP `Host` header for SigV4 canonicalization: lowercase and strip default port
/// (`:443` for `https`, `:80` for `http`) to match the exact wire header `reqwest` emits.
pub(crate) fn normalize_sigv4_host(scheme: &str, authority: &str) -> String {
    let lower = authority.to_ascii_lowercase();
    if scheme.eq_ignore_ascii_case("https") {
        lower.strip_suffix(":443").unwrap_or(&lower).to_string()
    } else if scheme.eq_ignore_ascii_case("http") {
        lower.strip_suffix(":80").unwrap_or(&lower).to_string()
    } else {
        lower
    }
}

/// Pure-Rust AWS Signature Version 4 (SigV4) request signer for S3 / R2 / MinIO.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_s3_request(
    method: &str,
    host_header: &str,
    canonical_uri: &str,
    payload_sha256: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    unix_secs: u64,
) -> FlipResult<HeaderMap> {
    let (amz_date, date_stamp) = format_amz_date(unix_secs);
    let canonical_headers = format!(
        "host:{host_header}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let canonical_req_hash = HEXLOWER.encode(&Sha256::digest(canonical_request.as_bytes()));

    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

    let signing_key_seed = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256(signing_key_seed.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;
    let signature = HEXLOWER.encode(&sig_bytes);

    let auth_value = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date)
            .map_err(|_| FlipError::Crypto("invalid x-amz-date header".into()))?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(payload_sha256)
            .map_err(|_| FlipError::Crypto("invalid x-amz-content-sha256 header".into()))?,
    );
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auth_value)
            .map_err(|_| FlipError::Crypto("invalid SigV4 Authorization header".into()))?,
    );
    Ok(headers)
}

fn validate_bucket_name(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 63 {
        return Err(FlipError::InvalidArgument(
            "S3 bucket name must be 3..=63 characters".into(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
    {
        return Err(FlipError::InvalidArgument(format!(
            "Invalid S3 bucket name '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

fn parse_scheme_and_authority(endpoint: &str) -> FlipResult<(&str, &str, &str)> {
    let (scheme, rest) = endpoint.split_once("://").ok_or_else(|| {
        FlipError::InvalidArgument("S3 endpoint URL must include scheme (https://)".into())
    })?;
    let (authority, path_prefix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(FlipError::InvalidArgument(
            "S3 endpoint URL missing host authority".into(),
        ));
    }
    Ok((scheme, authority, path_prefix))
}

pub struct S3SyncTransport {
    endpoint_url: String,
    region: String,
    bucket: String,
    object_key: String,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    force_path_style: bool,
}

impl S3SyncTransport {
    pub fn new(
        config: S3SyncConfig,
        secret_access_key: Option<Zeroizing<String>>,
    ) -> FlipResult<Self> {
        let endpoint_url = validate_sync_http_endpoint(&config.endpoint_url, "S3")?;
        let bucket = validate_bucket_name(&config.bucket)?;
        let object_key = validate_sync_remote_path(&config.object_key, "S3 object key")?;
        let region = config.region.trim().to_string();
        if region.is_empty()
            || !region
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(FlipError::InvalidArgument(
                "S3 region must be non-empty ASCII alphanumeric/hyphen (e.g. 'auto', 'us-east-1')"
                    .into(),
            ));
        }
        let access_key_id = config.access_key_id.trim().to_string();
        if access_key_id.is_empty() {
            return Err(FlipError::InvalidArgument(
                "S3 accessKeyId must not be empty".into(),
            ));
        }
        let secret = secret_access_key
            .map(|s| Zeroizing::new(s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                FlipError::InvalidArgument(
                    "S3 secret access key is not configured in Vault yet".into(),
                )
            })?;

        Ok(Self {
            endpoint_url,
            region,
            bucket,
            object_key,
            access_key_id,
            secret_access_key: secret,
            force_path_style: config.force_path_style,
        })
    }

    pub(crate) fn build_request_target(&self, key: &str) -> FlipResult<(String, String, String)> {
        let (scheme, authority, base_path) = parse_scheme_and_authority(&self.endpoint_url)?;
        let encoded_key = key
            .split('/')
            .filter(|s| !s.is_empty())
            .map(percent_encode_path_segment)
            .collect::<Vec<_>>()
            .join("/");
        if self.force_path_style {
            let canonical_uri = if base_path.is_empty() {
                format!("/{}/{}", self.bucket, encoded_key)
            } else {
                format!("{base_path}/{}/{}", self.bucket, encoded_key)
            };
            let url = format!("{scheme}://{authority}{canonical_uri}");
            let host_header = normalize_sigv4_host(scheme, authority);
            Ok((url, host_header, canonical_uri))
        } else {
            let vhost = format!("{}.{authority}", self.bucket);
            let canonical_uri = if base_path.is_empty() {
                format!("/{encoded_key}")
            } else {
                format!("{base_path}/{encoded_key}")
            };
            let url = format!("{scheme}://{vhost}{canonical_uri}");
            let host_header = normalize_sigv4_host(scheme, &vhost);
            Ok((url, host_header, canonical_uri))
        }
    }

    async fn get_object_bytes(
        url: &str,
        host_header: &str,
        canonical_uri: &str,
        region: &str,
        access_key_id: &str,
        secret_access_key: &str,
    ) -> FlipResult<Option<(Vec<u8>, Option<String>)>> {
        let empty_hash = HEXLOWER.encode(&Sha256::digest(b""));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let headers = sign_s3_request(
            "GET",
            host_header,
            canonical_uri,
            &empty_hash,
            region,
            access_key_id,
            secret_access_key,
            now,
        )?;
        let client = client_for_url(url)?;
        let resp = client
            .get(url)
            .headers(headers)
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .map_err(|e| FlipError::Storage(format!("S3 GET failed: {e}")))?;

        let status = resp.status();
        if status.as_u16() == 404 {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(FlipError::Storage(format!(
                "S3 GET returned HTTP {}",
                status.as_u16()
            )));
        }
        let updated_at = resp
            .headers()
            .get("last-modified")
            .or_else(|| resp.headers().get("etag"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(cl) = resp.content_length()
            && cl > MAX_SYNC_BUNDLE_BYTES
        {
            return Err(FlipError::Constraint(format!(
                "Remote S3 sync bundle ({cl} bytes) exceeds {} byte safety cap",
                MAX_SYNC_BUNDLE_BYTES
            )));
        }
        let mut resp = resp;
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| FlipError::Storage(format!("S3 read chunk failed: {e}")))?
        {
            if (buf.len() as u64).saturating_add(chunk.len() as u64) > MAX_SYNC_BUNDLE_BYTES {
                return Err(FlipError::Constraint(format!(
                    "Remote S3 sync bundle exceeds {} byte safety cap",
                    MAX_SYNC_BUNDLE_BYTES
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Some((buf, updated_at)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn put_object_bytes(
        url: &str,
        host_header: &str,
        canonical_uri: &str,
        region: &str,
        access_key_id: &str,
        secret_access_key: &str,
        body: Vec<u8>,
    ) -> FlipResult<()> {
        let payload_hash = HEXLOWER.encode(&Sha256::digest(&body));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut headers = sign_s3_request(
            "PUT",
            host_header,
            canonical_uri,
            &payload_hash,
            region,
            access_key_id,
            secret_access_key,
            now,
        )?;
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let client = client_for_url(url)?;
        let resp = client
            .put(url)
            .headers(headers)
            .body(body)
            .timeout(Duration::from_secs(90))
            .send()
            .await
            .map_err(|e| FlipError::Storage(format!("S3 PUT failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(FlipError::Storage(format!(
                "S3 PUT returned HTTP {}",
                status.as_u16()
            )));
        }
        Ok(())
    }
}

impl SyncTransport for S3SyncTransport {
    fn kind(&self) -> SyncTransportKind {
        SyncTransportKind::S3
    }

    fn location_label(&self) -> String {
        format!("s3://{}/{}", self.bucket, self.object_key)
    }

    fn inspect(&self) -> FlipResult<RemoteBundleMeta> {
        let (url, host, uri) = self.build_request_target(&self.object_key)?;
        let region = self.region.clone();
        let ak = self.access_key_id.clone();
        let sk = self.secret_access_key.clone();
        let label = self.location_label();
        run_sync_future(async move {
            match Self::get_object_bytes(&url, &host, &uri, &region, &ak, &sk).await? {
                None => Ok(RemoteBundleMeta {
                    exists: false,
                    bytes: 0,
                    sha256: None,
                    updated_at: None,
                    location_label: label,
                }),
                Some((bytes_vec, updated_at)) => {
                    let sha = HEXLOWER.encode(&Sha256::digest(&bytes_vec));
                    Ok(RemoteBundleMeta {
                        exists: true,
                        bytes: bytes_vec.len() as u64,
                        sha256: Some(sha),
                        updated_at,
                        location_label: label,
                    })
                }
            }
        })
    }

    fn download_to(&self, local_dest: &Path) -> FlipResult<RemoteBundleMeta> {
        let (url, host, uri) = self.build_request_target(&self.object_key)?;
        let region = self.region.clone();
        let ak = self.access_key_id.clone();
        let sk = self.secret_access_key.clone();
        let label = self.location_label();
        let dest = local_dest.to_path_buf();
        run_sync_future(async move {
            let Some((bytes_vec, updated_at)) =
                Self::get_object_bytes(&url, &host, &uri, &region, &ak, &sk).await?
            else {
                return Err(FlipError::NotFound(format!(
                    "no sync bundle found at {label}"
                )));
            };
            let sha = HEXLOWER.encode(&Sha256::digest(&bytes_vec));
            let len = bytes_vec.len() as u64;
            fs::write(&dest, &bytes_vec)?;
            set_mode_0600(&dest)?;
            Ok(RemoteBundleMeta {
                exists: true,
                bytes: len,
                sha256: Some(sha),
                updated_at,
                location_label: label,
            })
        })
    }

    fn upload_from(
        &self,
        local_src: &Path,
        expected_remote_sha: Option<&str>,
        last_known_sha: Option<&str>,
    ) -> FlipResult<PushOutcome> {
        let (url, host, uri) = self.build_request_target(&self.object_key)?;
        let conflict_key = match self.object_key.rsplit_once('/') {
            Some((dir, _)) => format!("{dir}/flip-sync.conflict-{}.flip", new_uuid_v7()),
            None => format!("flip-sync.conflict-{}.flip", new_uuid_v7()),
        };
        let (conflict_url, conflict_host, conflict_uri) =
            self.build_request_target(&conflict_key)?;
        let region = self.region.clone();
        let ak = self.access_key_id.clone();
        let sk = self.secret_access_key.clone();
        let label = self.location_label();
        let conflict_label = format!("s3://{}/{conflict_key}", self.bucket);
        let (new_sha, new_bytes) = sha256_file(local_src)?;
        let body = fs::read(local_src)?;
        let expected_owned = expected_remote_sha.map(str::to_string);
        let last_known_owned = last_known_sha.map(str::to_string);

        run_sync_future(async move {
            let current = Self::get_object_bytes(&url, &host, &uri, &region, &ak, &sk).await?;
            let current_sha = current
                .as_ref()
                .map(|(b, _)| HEXLOWER.encode(&Sha256::digest(b)));
            if current_sha.as_deref() != expected_owned.as_deref() {
                return Err(FlipError::Storage(
                    "Remote S3 sync bundle changed concurrently. Retry sync.".into(),
                ));
            }

            let mut conflict_backup_path = None;
            if let Some((prior_bytes, _)) = current
                && last_known_owned.as_deref() != current_sha.as_deref()
            {
                Self::put_object_bytes(
                    &conflict_url,
                    &conflict_host,
                    &conflict_uri,
                    &region,
                    &ak,
                    &sk,
                    prior_bytes,
                )
                .await?;
                conflict_backup_path = Some(conflict_label);
            }

            Self::put_object_bytes(&url, &host, &uri, &region, &ak, &sk, body).await?;
            Ok(PushOutcome {
                location_label: label,
                sha256: new_sha,
                bytes: new_bytes,
                conflict_backup_path,
            })
        })
    }
}
