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

    #[error("constraint error: {0}")]
    Constraint(String),

    #[error("not found: {0}")]
    NotFound(String),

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

    #[error("policy denied ({code}): {message}")]
    PolicyDenied {
        code: String,
        stage: String,
        message: String,
    },

    #[error("ssh network error ({stage}): {message}")]
    SshNetwork { stage: String, message: String },

    #[error("ssh auth failed ({stage}): {message}")]
    SshAuthFailed { stage: String, message: String },

    #[error("ssh auth methods exhausted: {0}")]
    SshAuthMethodsExhausted(String),

    #[error("host key mismatch: {0}")]
    HostKeyMismatch(String),

    #[error("host key revoked: {0}")]
    HostKeyRevoked(String),

    #[error("host key rejected by user: {0}")]
    HostKeyRejected(String),

    #[error("host key query error: {0}")]
    HostKeyQueryError(String),

    #[error("ssh protocol error ({stage}): {message}")]
    SshProtocol { stage: String, message: String },

    #[error("cancelled: {0}")]
    Cancelled(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl FlipError {
    /// Whether this error category qualifies for configurable automatic reconnection (§6.3).
    pub fn is_auto_reconnectable(&self) -> bool {
        matches!(self, FlipError::SshNetwork { .. })
    }

    pub fn to_payload(&self) -> FlipErrorPayload {
        let (code, stage, message_key, retryable) = match self {
            FlipError::Storage(_) => ("STORAGE_ERROR", "storage", "err.storage", false),
            FlipError::Constraint(_) => ("CONSTRAINT_ERROR", "storage", "err.constraint", false),
            FlipError::NotFound(_) => ("NOT_FOUND", "storage", "err.not_found", false),
            FlipError::Crypto(_) => ("CRYPTO_ERROR", "crypto", "err.crypto", false),
            FlipError::Keychain(_) => ("KEYCHAIN_ERROR", "keychain", "err.keychain", true),
            FlipError::VaultLocked(_) => ("VAULT_LOCKED", "vault", "err.vault_locked", true),
            FlipError::LockConflict(_) => ("LOCK_CONFLICT", "storage", "err.lock_conflict", true),
            FlipError::Pty(_) => ("PTY_ERROR", "pty", "err.pty", true),
            FlipError::SessionNotFound(_) => (
                "SESSION_NOT_FOUND",
                "session",
                "err.session_not_found",
                false,
            ),
            FlipError::InputQueueFull(_) => (
                "INPUT_QUEUE_FULL",
                "input",
                "err.input_queue_full",
                true,
            ),
            FlipError::InvalidArgument(_) => (
                "INVALID_ARGUMENT",
                "validation",
                "err.invalid_argument",
                false,
            ),
            FlipError::PolicyDenied { code, stage, .. } => (
                code.as_str(),
                stage.as_str(),
                "err.policy_denied",
                false,
            ),
            FlipError::SshNetwork { stage, .. } => {
                ("NETWORK_ERROR", stage.as_str(), "err.ssh_network", true)
            }
            FlipError::SshAuthFailed { stage, .. } => {
                ("AUTH_FAILED", stage.as_str(), "err.ssh_auth_failed", true)
            }
            FlipError::SshAuthMethodsExhausted(_) => (
                "AUTH_METHODS_EXHAUSTED",
                "authenticating",
                "err.ssh_auth_exhausted",
                false,
            ),
            FlipError::HostKeyMismatch(_) => (
                "HOST_KEY_MISMATCH",
                "host_key_verify",
                "err.host_key_mismatch",
                false,
            ),
            FlipError::HostKeyRevoked(_) => (
                "HOST_KEY_REVOKED",
                "host_key_verify",
                "err.host_key_revoked",
                false,
            ),
            FlipError::HostKeyRejected(_) => (
                "HOST_KEY_REJECTED",
                "host_key_verify",
                "err.host_key_rejected",
                false,
            ),
            FlipError::HostKeyQueryError(_) => (
                "HOST_KEY_QUERY_ERROR",
                "host_key_verify",
                "err.host_key_query",
                false,
            ),
            FlipError::SshProtocol { stage, .. } => {
                ("SSH_PROTOCOL_ERROR", stage.as_str(), "err.ssh_protocol", true)
            }
            FlipError::Cancelled(_) => ("CANCELLED", "connection", "err.cancelled", true),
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
