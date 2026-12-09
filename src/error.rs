use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

macro_rules! define_error_codes {
    ($($variant:ident => ($name:literal, $exit:literal)),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        pub enum ErrorCode { $($variant,)* }

        impl ErrorCode {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }
            pub fn exit_code(self) -> i32 {
                match self { $(Self::$variant => $exit,)* }
            }
        }
    };
}

define_error_codes! {
    InvalidArgument => ("INVALID_ARGUMENT", 2),
    ImageNotFound => ("IMAGE_NOT_FOUND", 3),
    ImageAlreadyExists => ("IMAGE_ALREADY_EXISTS", 4),
    SandboxNotFound => ("SANDBOX_NOT_FOUND", 3),
    SandboxAlreadyExists => ("SANDBOX_ALREADY_EXISTS", 4),
    SandboxBusy => ("SANDBOX_BUSY", 5),
    SnapshotNotFound => ("SNAPSHOT_NOT_FOUND", 3),
    PathEscapeDenied => ("PATH_ESCAPE_DENIED", 6),
    FileNotFound => ("FILE_NOT_FOUND", 3),
    FileAlreadyExists => ("FILE_ALREADY_EXISTS", 4),
    PatchConflict => ("PATCH_CONFLICT", 5),
    QuotaExceeded => ("QUOTA_EXCEEDED", 7),
    CliBinaryNotFound => ("CLI_BINARY_NOT_FOUND", 3),
    CliTampered => ("CLI_TAMPERED", 6),
    CliNetDenied => ("CLI_NET_DENIED", 6),
    NetRuleInvalid => ("NET_RULE_INVALID", 2),
    CommandNotAllowed => ("COMMAND_NOT_ALLOWED", 6),
    ExecTimeout => ("EXEC_TIMEOUT", 124),
    SyncConflict => ("SYNC_CONFLICT", 5),
    LeaseFenced => ("LEASE_FENCED", 11),
    LocalChangesUnsynced => ("LOCAL_CHANGES_UNSYNCED", 5),
    ObjectStoreError => ("OBJECT_STORE_ERROR", 8),
    RegistryError => ("REGISTRY_ERROR", 8),
    VaultError => ("VAULT_ERROR", 8),
    CryptoKeyRequired => ("CRYPTO_KEY_REQUIRED", 6),
    CryptoAuthFailed => ("CRYPTO_AUTH_FAILED", 6),
    IsolationFailed => ("ISOLATION_FAILED", 9),
    UnsupportedPlatform => ("UNSUPPORTED_PLATFORM", 10),
    IoError => ("IO_ERROR", 1),
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error)]
#[error("[{code}] {message}")]
pub struct SandboxError {
    pub code: ErrorCode,
    pub message: String,
}

macro_rules! err_ctors {
    ($($fn_name:ident => $variant:ident),* $(,)?) => {
        $(
            #[allow(dead_code)]
            pub(crate) fn $fn_name(msg: impl Into<String>) -> Self {
                Self::new(ErrorCode::$variant, msg)
            }
        )*
    };
}

impl SandboxError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    pub fn invalid_arg(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, msg)
    }

    pub fn vault(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::VaultError, msg)
    }

    pub fn io(context: impl fmt::Display, err: std::io::Error) -> Self {
        let base = Self::from(err);
        Self::new(base.code, format!("{context}: {}", base.message))
    }

    err_ctors! {
        io_err => IoError,
        obj_store => ObjectStoreError,
        registry => RegistryError,
        isolation => IsolationFailed,
        conflict => SyncConflict,
        fenced => LeaseFenced,
        unsynced => LocalChangesUnsynced,
        not_found => FileNotFound,
        file_exists => FileAlreadyExists,
        sbx_not_found => SandboxNotFound,
        sbx_exists => SandboxAlreadyExists,
        img_not_found => ImageNotFound,
        img_exists => ImageAlreadyExists,
        snap_not_found => SnapshotNotFound,
        crypto_key => CryptoKeyRequired,
        crypto_auth => CryptoAuthFailed,
        path_escape => PathEscapeDenied,
        quota => QuotaExceeded,
        net_rule => NetRuleInvalid,
        cmd_denied => CommandNotAllowed,
        busy => SandboxBusy,
        unsupported => UnsupportedPlatform,
        patch_conflict => PatchConflict,
        cli_not_found => CliBinaryNotFound,
        cli_tampered => CliTampered,
    }
}

fn find_embedded_sandbox_error(err: &std::io::Error) -> Option<&SandboxError> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> =
        err.get_ref().map(|e| e as &(dyn std::error::Error + 'static));
    while let Some(e) = cur {
        if let Some(sbx) = e.downcast_ref::<SandboxError>() {
            return Some(sbx);
        }
        cur = e.source();
    }
    None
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
        Self::invalid_arg(format!("JSON serialization error: {err}"))
    }
}

pub type Result<T> = std::result::Result<T, SandboxError>;
