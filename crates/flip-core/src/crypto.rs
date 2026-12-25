use argon2::{Algorithm as ArgonAlg, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{FlipError, FlipResult};

const ENVELOPE_VERSION: u8 = 0x01;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Argon2id parameters (§7.6): m=64 MiB, t=3, p=4 (verified ~72ms on Apple M5 in E3.3).
pub const ARGON2_M_KIB: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMode {
    Keychain,
    Passphrase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    pub unlocked: bool,
    pub mode: UnlockMode,
    pub key_version: u32,
    pub keychain_available: bool,
    pub warning: Option<String>,
}

pub fn random_bytes<const N: usize>() -> FlipResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| FlipError::Crypto(format!("CSPRNG failed: {e}")))?;
    Ok(out)
}

pub fn random_key32() -> FlipResult<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(random_bytes::<32>()?))
}

/// Format: `0x01 || 24B nonce || ciphertext || 16B tag`.
pub fn aead_encrypt(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> FlipResult<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| FlipError::Crypto("XChaCha20-Poly1305 encryption failed".into()))?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn aead_decrypt(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> FlipResult<Zeroizing<Vec<u8>>> {
    if blob.len() < 1 + NONCE_LEN + TAG_LEN || blob[0] != ENVELOPE_VERSION {
        return Err(FlipError::Crypto("invalid ciphertext envelope".into()));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nb = [0u8; NONCE_LEN];
    nb.copy_from_slice(&blob[1..1 + NONCE_LEN]);
    let nonce = XNonce::from(nb);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &blob[1 + NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| {
            FlipError::Crypto("AEAD authentication failed (wrong key or tampered AAD)".into())
        })?;
    Ok(Zeroizing::new(pt))
}

/// Bind row/column context AAD to prevent cross-row / cross-column ciphertext transplantation (§7.6).
pub fn field_aad(table: &str, row_id: &str, column: &str) -> Vec<u8> {
    format!("v1|{table}|{row_id}|{column}").into_bytes()
}

pub fn dek_wrap_aad(key_version: u32) -> Vec<u8> {
    format!("flip:dek:v1:{key_version}").into_bytes()
}

pub fn encrypt_db_field(
    dek: &[u8; 32],
    table: &str,
    row_id: &str,
    column: &str,
    plaintext: &[u8],
) -> FlipResult<Vec<u8>> {
    let aad = field_aad(table, row_id, column);
    aead_encrypt(dek, &aad, plaintext)
}

pub fn decrypt_db_field(
    dek: &[u8; 32],
    table: &str,
    row_id: &str,
    column: &str,
    blob: &[u8],
) -> FlipResult<Zeroizing<Vec<u8>>> {
    let aad = field_aad(table, row_id, column);
    aead_decrypt(dek, &aad, blob)
}

pub fn wrap_dek(kek: &[u8; 32], key_version: u32, dek: &[u8; 32]) -> FlipResult<Vec<u8>> {
    aead_encrypt(kek, &dek_wrap_aad(key_version), dek)
}

pub fn unwrap_dek(
    kek: &[u8; 32],
    key_version: u32,
    wrapped: &[u8],
) -> FlipResult<Zeroizing<[u8; 32]>> {
    let raw = aead_decrypt(kek, &dek_wrap_aad(key_version), wrapped)?;
    if raw.len() != 32 {
        return Err(FlipError::Crypto("unwrapped DEK has invalid length".into()));
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&raw);
    Ok(dek)
}

pub fn derive_kek_from_passphrase(
    passphrase: &[u8],
    salt: &[u8; 16],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> FlipResult<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|e| FlipError::Crypto(format!("invalid argon2 params: {e}")))?;
    let a2 = Argon2::new(ArgonAlg::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase, salt, &mut *out)
        .map_err(|e| FlipError::Crypto(format!("argon2id derivation failed: {e}")))?;
    Ok(out)
}

/// HKDF-SHA256 domain-separated key derivation (used for sidecar / export key separation).
pub fn hkdf_derive_32(
    ikm: &[u8],
    salt: &[u8],
    domain_info: &[u8],
) -> FlipResult<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(domain_info, &mut *okm)
        .map_err(|_| FlipError::Crypto("HKDF expand failed".into()))?;
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_aad_blocks_cross_row_and_cross_column_transplant() {
        let dek = random_key32().unwrap();
        let ct =
            encrypt_db_field(&dek, "identities", "row-1", "password_enc", b"top-secret").unwrap();
        assert_eq!(
            decrypt_db_field(&dek, "identities", "row-1", "password_enc", &ct)
                .unwrap()
                .as_slice(),
            b"top-secret"
        );
        // Cross-column tamper MUST fail
        assert!(decrypt_db_field(&dek, "hosts", "row-1", "proxy_password_enc", &ct).is_err());
        // Cross-row tamper MUST fail
        assert!(decrypt_db_field(&dek, "identities", "row-2", "password_enc", &ct).is_err());
    }

    #[test]
    fn kek_rotation_and_passphrase_rewrap_preserve_dek() {
        let kek1 = random_key32().unwrap();
        let dek = random_key32().unwrap();
        let wrapped1 = wrap_dek(&kek1, 1, &dek).unwrap();
        assert_eq!(*unwrap_dek(&kek1, 1, &wrapped1).unwrap(), *dek);

        let salt = random_bytes::<16>().unwrap();
        let kek_pw = derive_kek_from_passphrase(b"passphrase-test", &salt, 8192, 1, 1).unwrap();
        let wrapped2 = wrap_dek(&kek_pw, 2, &dek).unwrap();
        assert!(unwrap_dek(&kek1, 2, &wrapped2).is_err());
        assert_eq!(*unwrap_dek(&kek_pw, 2, &wrapped2).unwrap(), *dek);
    }
}
