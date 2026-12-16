use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unified structured error payload exposed across IPC & CLI (§6.15).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlipErrorPayload {
    pub code: String,
    pub stage: String,
    pub message_key: String,
    pub params: BTreeMap<String, String>,
    pub retryable: bool,
    pub detail: String,
}

#[derive(Debug, Error)]
pub enum FlipError {
    #[error("storage error: {0}")]
    Storage(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("keychain error: {0}")]
    Keychain(String),

    #[error("vault locked: {0}")]
    VaultLocked(String),

    #[error("lock conflict: {0}")]
    LockConflict(String),

    #[error("pty error: {0}")]
    Pty(String),

    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("input queue full: {0}")]
    InputQueueFull(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl FlipError {
    pub fn to_payload(&self) -> FlipErrorPayload {
        let (code, stage, message_key, retryable) = match self {
            FlipError::Storage(_) => ("STORAGE_ERROR", "storage", "err.storage", false),
            FlipError::Crypto(_) => ("CRYPTO_ERROR", "crypto", "err.crypto", false),
            FlipError::Keychain(_) => ("KEYCHAIN_ERROR", "keychain", "err.keychain", true),
            FlipError::VaultLocked(_) => ("VAULT_LOCKED", "vault", "err.vault_locked", true),
            FlipError::LockConflict(_) => ("LOCK_CONFLICT", "storage", "err.lock_conflict", true),
            FlipError::Pty(_) => ("PTY_ERROR", "pty", "err.pty", true),
            FlipError::SessionNotFound(_) => {
                ("SESSION_NOT_FOUND", "session", "err.session_not_found", false)
            }
            FlipError::InputQueueFull(_) => {
                ("INPUT_QUEUE_FULL", "input", "err.input_queue_full", true)
            }
            FlipError::InvalidArgument(_) => {
                ("INVALID_ARGUMENT", "validation", "err.invalid_argument", false)
            }
            FlipError::Io(_) => ("IO_ERROR", "io", "err.io", true),
        };
        FlipErrorPayload {
            code: code.to_string(),
            stage: stage.to_string(),
            message_key: message_key.to_string(),
            params: BTreeMap::new(),
            retryable,
            detail: self.to_string(),
        }
    }
}

pub type FlipResult<T> = Result<T, FlipError>;
