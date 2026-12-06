use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidArgument,
    ImageNotFound,
    ImageAlreadyExists,
    SandboxNotFound,
    SandboxAlreadyExists,
    SandboxBusy,
    SnapshotNotFound,
    PathEscapeDenied,
    FileNotFound,
    PatchConflict,
    QuotaExceeded,
    CliBinaryNotFound,
    CliTampered,
    CliNetDenied,
    NetRuleInvalid,
    CommandNotAllowed,
    ExecTimeout,
    SyncConflict,
    LeaseFenced,
    LocalChangesUnsynced,
    ObjectStoreError,
    RegistryError,
    CryptoKeyRequired,
    CryptoAuthFailed,
    IsolationFailed,
    UnsupportedPlatform,
    IoError,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::ImageNotFound => "IMAGE_NOT_FOUND",
            Self::ImageAlreadyExists => "IMAGE_ALREADY_EXISTS",
            Self::SandboxNotFound => "SANDBOX_NOT_FOUND",
            Self::SandboxAlreadyExists => "SANDBOX_ALREADY_EXISTS",
            Self::SandboxBusy => "SANDBOX_BUSY",
            Self::SnapshotNotFound => "SNAPSHOT_NOT_FOUND",
            Self::PathEscapeDenied => "PATH_ESCAPE_DENIED",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::PatchConflict => "PATCH_CONFLICT",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::CliBinaryNotFound => "CLI_BINARY_NOT_FOUND",
            Self::CliTampered => "CLI_TAMPERED",
            Self::CliNetDenied => "CLI_NET_DENIED",
            Self::NetRuleInvalid => "NET_RULE_INVALID",
            Self::CommandNotAllowed => "COMMAND_NOT_ALLOWED",
            Self::ExecTimeout => "EXEC_TIMEOUT",
            Self::SyncConflict => "SYNC_CONFLICT",
            Self::LeaseFenced => "LEASE_FENCED",
            Self::LocalChangesUnsynced => "LOCAL_CHANGES_UNSYNCED",
            Self::ObjectStoreError => "OBJECT_STORE_ERROR",
            Self::RegistryError => "REGISTRY_ERROR",
            Self::CryptoKeyRequired => "CRYPTO_KEY_REQUIRED",
            Self::CryptoAuthFailed => "CRYPTO_AUTH_FAILED",
            Self::IsolationFailed => "ISOLATION_FAILED",
            Self::UnsupportedPlatform => "UNSUPPORTED_PLATFORM",
            Self::IoError => "IO_ERROR",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Self::InvalidArgument | Self::NetRuleInvalid => 2,
            Self::ImageNotFound | Self::SandboxNotFound | Self::SnapshotNotFound | Self::FileNotFound | Self::CliBinaryNotFound => 3,
            Self::ImageAlreadyExists | Self::SandboxAlreadyExists => 4,
            Self::SandboxBusy | Self::SyncConflict | Self::LocalChangesUnsynced | Self::PatchConflict => 5,
            Self::LeaseFenced => 11,
            Self::PathEscapeDenied
            | Self::CliTampered
            | Self::CliNetDenied
            | Self::CommandNotAllowed
            | Self::CryptoKeyRequired
            | Self::CryptoAuthFailed => 6,
            Self::QuotaExceeded => 7,
            Self::ExecTimeout => 124,
            Self::ObjectStoreError | Self::RegistryError => 8,
            Self::IsolationFailed => 9,
            Self::UnsupportedPlatform => 10,
            Self::IoError => 1,
        }
    }
}

#[derive(Debug, Error)]
#[error("[{code}] {message}")]
pub struct SandboxError {
    pub code: ErrorCode,
    pub message: String,
}

impl SandboxError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid_arg(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, msg)
    }

    pub fn io(context: impl fmt::Display, err: std::io::Error) -> Self {
        if let Some(inner) = find_embedded_sandbox_error(&err) {
            return Self::new(inner.code, format!("{context}: {}", inner.message));
        }
        let code = if err.kind() == std::io::ErrorKind::NotFound {
            ErrorCode::FileNotFound
        } else {
            ErrorCode::IoError
        };
        Self::new(code, format!("{context}: {err}"))
    }
}

fn find_embedded_sandbox_error(err: &std::io::Error) -> Option<&SandboxError> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> =
        err.get_ref().map(|e| e as &(dyn std::error::Error + 'static));
    while let Some(e) = cur {
        if let Some(sbx_err) = e.downcast_ref::<SandboxError>() {
            return Some(sbx_err);
        }
        cur = e.source();
    }
    None
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<std::io::Error> for SandboxError {
    fn from(err: std::io::Error) -> Self {
        if let Some(inner) = find_embedded_sandbox_error(&err) {
            return Self::new(inner.code, inner.message.clone());
        }
        let code = if err.kind() == std::io::ErrorKind::NotFound {
            ErrorCode::FileNotFound
        } else {
            ErrorCode::IoError
        };
        Self::new(code, err.to_string())
    }
}

impl From<serde_json::Error> for SandboxError {
    fn from(err: serde_json::Error) -> Self {
        Self::new(ErrorCode::InvalidArgument, format!("JSON serialization error: {err}"))
    }
}

pub type Result<T> = std::result::Result<T, SandboxError>;
