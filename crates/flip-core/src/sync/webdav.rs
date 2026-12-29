use std::fs;
use std::path::Path;
use std::time::Duration;

use data_encoding::{BASE64, HEXLOWER};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{FlipError, FlipResult};
use crate::http_client::client_for_url;
use crate::paths::set_mode_0600;
use crate::store::new_uuid_v7;
use crate::store::settings::{SyncTransportKind, WebDavSyncConfig};

use super::{
    MAX_SYNC_BUNDLE_BYTES, PushOutcome, RemoteBundleMeta, SyncTransport, run_sync_future,
    sha256_file, validate_sync_http_endpoint, validate_sync_remote_path,
};

pub struct WebDavSyncTransport {
    endpoint_url: String,
    remote_path: String,
    username: Option<String>,
    auth_mode: String,
    secret: Option<Zeroizing<String>>,
}

impl WebDavSyncTransport {
    pub fn new(config: WebDavSyncConfig, secret: Option<Zeroizing<String>>) -> FlipResult<Self> {
        let endpoint_url = validate_sync_http_endpoint(&config.endpoint_url, "WebDAV")?;
        let remote_path = validate_sync_remote_path(&config.remote_path, "WebDAV remote path")?;
        let auth_mode = match config.auth_mode.trim().to_ascii_lowercase().as_str() {
            "" | "basic" => "basic".to_string(),
            "bearer" => "bearer".to_string(),
            other => {
                return Err(FlipError::InvalidArgument(format!(
                    "unsupported WebDAV authMode '{other}'; expected 'basic' or 'bearer'"
                )));
            }
        };
        Ok(Self {
            endpoint_url,
            remote_path,
            username: config
                .username
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            auth_mode,
            secret: secret
                .map(|s| Zeroizing::new(s.trim().to_string()))
                .filter(|s| !s.is_empty()),
        })
    }

    fn target_url(&self, rel_path: &str) -> String {
        let base = self.endpoint_url.trim_end_matches('/');
        let encoded_segments: Vec<String> = rel_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(percent_encode_path_segment)
            .collect();
        format!("{base}/{}", encoded_segments.join("/"))
    }

    fn auth_headers(&self) -> FlipResult<HeaderMap> {
        let mut headers = HeaderMap::new();
        if let Some(ref secret) = self.secret {
            let val = Zeroizing::new(if self.auth_mode == "bearer" {
                format!("Bearer {}", secret.as_str())
            } else {
                let user = self.username.as_deref().unwrap_or("");
                let encoded = BASE64.encode(format!("{user}:{}", secret.as_str()).as_bytes());
                format!("Basic {encoded}")
            });
            let hv = HeaderValue::from_str(&val).map_err(|_| {
                FlipError::InvalidArgument(
                    "WebDAV credentials contain invalid header characters".into(),
                )
            })?;
            headers.insert(AUTHORIZATION, hv);
        }
        Ok(headers)
    }

    async fn fetch_remote_bytes(
        url: &str,
        headers: &HeaderMap,
    ) -> FlipResult<Option<(Vec<u8>, Option<String>)>> {
        let client = client_for_url(url)?;
        let resp = client
            .get(url)
            .headers(headers.clone())
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .map_err(|e| FlipError::Storage(format!("WebDAV GET failed: {e}")))?;

        let status = resp.status();
        if status.as_u16() == 404 {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(FlipError::Storage(format!(
                "WebDAV GET returned HTTP {}",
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
                "Remote WebDAV sync bundle ({cl} bytes) exceeds {} byte safety cap",
                MAX_SYNC_BUNDLE_BYTES
            )));
        }

        let mut resp = resp;
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| FlipError::Storage(format!("WebDAV read chunk failed: {e}")))?
        {
            if (buf.len() as u64).saturating_add(chunk.len() as u64) > MAX_SYNC_BUNDLE_BYTES {
                return Err(FlipError::Constraint(format!(
                    "Remote WebDAV sync bundle exceeds {} byte safety cap",
                    MAX_SYNC_BUNDLE_BYTES
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Some((buf, updated_at)))
    }

    async fn put_remote_bytes(url: &str, headers: &HeaderMap, body: Vec<u8>) -> FlipResult<()> {
        let client = client_for_url(url)?;
        let mut h = headers.clone();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let resp = client
            .put(url)
            .headers(h)
            .body(body)
            .timeout(Duration::from_secs(90))
            .send()
            .await
            .map_err(|e| FlipError::Storage(format!("WebDAV PUT failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(FlipError::Storage(format!(
                "WebDAV PUT returned HTTP {}",
                status.as_u16()
            )));
        }
        Ok(())
    }
}

pub(crate) fn percent_encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

impl SyncTransport for WebDavSyncTransport {
    fn kind(&self) -> SyncTransportKind {
        SyncTransportKind::Webdav
    }

    fn location_label(&self) -> String {
        format!("webdav:{}", self.target_url(&self.remote_path))
    }

    fn inspect(&self) -> FlipResult<RemoteBundleMeta> {
        let url = self.target_url(&self.remote_path);
        let headers = self.auth_headers()?;
        let label = self.location_label();
        run_sync_future(async move {
            match Self::fetch_remote_bytes(&url, &headers).await? {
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
        let url = self.target_url(&self.remote_path);
        let headers = self.auth_headers()?;
        let label = self.location_label();
        let dest = local_dest.to_path_buf();
        run_sync_future(async move {
            let Some((bytes_vec, updated_at)) = Self::fetch_remote_bytes(&url, &headers).await?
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
        let url = self.target_url(&self.remote_path);
        let headers = self.auth_headers()?;
        let label = self.location_label();
        let (new_sha, new_bytes) = sha256_file(local_src)?;
        let body = fs::read(local_src)?;
        let expected_owned = expected_remote_sha.map(str::to_string);
        let last_known_owned = last_known_sha.map(str::to_string);
        let conflict_rel = match self.remote_path.rsplit_once('/') {
            Some((dir, _)) => format!("{dir}/flip-sync.conflict-{}.flip", new_uuid_v7()),
            None => format!("flip-sync.conflict-{}.flip", new_uuid_v7()),
        };
        let conflict_url = self.target_url(&conflict_rel);

        run_sync_future(async move {
            let current = Self::fetch_remote_bytes(&url, &headers).await?;
            let current_sha = current
                .as_ref()
                .map(|(b, _)| HEXLOWER.encode(&Sha256::digest(b)));
            if current_sha.as_deref() != expected_owned.as_deref() {
                return Err(FlipError::Storage(
                    "Remote WebDAV sync bundle changed concurrently. Retry sync.".into(),
                ));
            }

            let mut conflict_backup_path = None;
            if let Some((prior_bytes, _)) = current
                && last_known_owned.as_deref() != current_sha.as_deref()
            {
                Self::put_remote_bytes(&conflict_url, &headers, prior_bytes).await?;
                conflict_backup_path = Some(conflict_url);
            }

            Self::put_remote_bytes(&url, &headers, body).await?;
            Ok(PushOutcome {
                location_label: label,
                sha256: new_sha,
                bytes: new_bytes,
                conflict_backup_path,
            })
        })
    }
}
