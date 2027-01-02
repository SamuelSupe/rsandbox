use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use thiserror::Error;

macro_rules! define_error_codes {
    ($( $var:ident => ($name:literal, $status:ident) ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        pub enum OrchErrorCode { $($var,)* }

        impl OrchErrorCode {
            pub fn as_str(self) -> &'static str {
                match self { $( Self::$var => $name, )* }
            }
            pub fn from_code_str(code: &str) -> Self {
                match code { $( $name => Self::$var, )* _ => Self::Internal }
            }
            pub fn http_status(self) -> StatusCode {
                match self { $( Self::$var => StatusCode::$status, )* }
            }
        }
    };
}

define_error_codes! {
    BadRequest        => ("BAD_REQUEST",        BAD_REQUEST),
    Unauthorized      => ("UNAUTHORIZED",       UNAUTHORIZED),
    Forbidden         => ("FORBIDDEN",          FORBIDDEN),
    NotFound          => ("NOT_FOUND",          NOT_FOUND),
    Conflict          => ("CONFLICT",           CONFLICT),
    LeaseFenced       => ("LEASE_FENCED",       CONFLICT),
    TooManyRequests   => ("TOO_MANY_REQUESTS",  TOO_MANY_REQUESTS),
    NoCapacity        => ("NO_CAPACITY",        SERVICE_UNAVAILABLE),
    WorkerUnavailable => ("WORKER_UNAVAILABLE", SERVICE_UNAVAILABLE),
    UpstreamError     => ("UPSTREAM_ERROR",     BAD_GATEWAY),
    OutcomeUnknown    => ("OUTCOME_UNKNOWN",    BAD_GATEWAY),
    Timeout           => ("TIMEOUT",            GATEWAY_TIMEOUT),
    Internal          => ("INTERNAL",           INTERNAL_SERVER_ERROR),
}

/// Structured direct-worker header indicating the request was rejected strictly
/// before any command, file, SQLite, or session mutation started on the worker,
/// making Controller fallback safe even for non-idempotent operations.
pub const HEADER_FALLBACK_SAFE: &str = "x-rsandbox-fallback-safe";
pub const FALLBACK_SAFE_PRE_EXEC: &str = "pre-exec";

/// Internal Axum response extension attached by `OrchError::into_response` when an error
/// occurred strictly pre-execution; direct worker routes (`/worker/v1/...`) convert this
/// extension into `X-Rsandbox-Fallback-Safe: pre-exec`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreExecFallbackSafe;

#[derive(Debug, Clone, Error)]
#[error("[{code:?}] {message}")]
pub struct OrchError {
    pub code: OrchErrorCode,
    pub message: String,
    fallback_safe_pre_exec: bool,
}

macro_rules! orch_ctors {
    ($( $fn_name:ident => $var:ident ),* $(,)?) => {
        impl OrchError {
            pub fn new(code: OrchErrorCode, message: impl Into<String>) -> Self {
                Self { code, message: message.into(), fallback_safe_pre_exec: false }
            }
            pub fn with_pre_exec_fallback_safe(mut self) -> Self {
                self.fallback_safe_pre_exec = true;
                self
            }
            pub fn without_pre_exec_fallback_safe(mut self) -> Self {
                self.fallback_safe_pre_exec = false;
                self
            }
            pub fn is_pre_exec_fallback_safe(&self) -> bool {
                self.fallback_safe_pre_exec
            }
            $( pub fn $fn_name(msg: impl Into<String>) -> Self { Self::new(OrchErrorCode::$var, msg) } )*
        }
    };
}

orch_ctors! {
    bad_request => BadRequest, unauthorized => Unauthorized, forbidden => Forbidden,
    not_found => NotFound, conflict => Conflict, lease_fenced => LeaseFenced,
    too_many_requests => TooManyRequests, no_capacity => NoCapacity,
    worker_unavailable => WorkerUnavailable, timeout => Timeout,
    outcome_unknown => OutcomeUnknown, internal => Internal,
}

impl From<std::io::Error> for OrchError {
    fn from(e: std::io::Error) -> Self { Self::internal(format!("io error: {e}")) }
}

impl From<serde_json::Error> for OrchError {
    fn from(e: serde_json::Error) -> Self { Self::internal(format!("json serialization error: {e}")) }
}

impl From<rsandbox::error::SandboxError> for OrchError {
    fn from(e: rsandbox::error::SandboxError) -> Self {
        use rsandbox::error::ErrorCode as Sc;
        let code = match e.code {
            Sc::InvalidArgument | Sc::NetRuleInvalid | Sc::UnsupportedPlatform => OrchErrorCode::BadRequest,
            Sc::SandboxNotFound | Sc::ImageNotFound | Sc::FileNotFound | Sc::SnapshotNotFound | Sc::CliBinaryNotFound => OrchErrorCode::NotFound,
            Sc::SandboxAlreadyExists | Sc::ImageAlreadyExists | Sc::FileAlreadyExists | Sc::SandboxBusy | Sc::SyncConflict | Sc::LocalChangesUnsynced | Sc::PatchConflict => OrchErrorCode::Conflict,
            Sc::LeaseFenced => OrchErrorCode::LeaseFenced,
            Sc::PathEscapeDenied | Sc::CliTampered | Sc::CliNetDenied | Sc::CommandNotAllowed | Sc::CryptoKeyRequired | Sc::CryptoAuthFailed | Sc::QuotaExceeded => OrchErrorCode::Forbidden,
            Sc::ExecTimeout => OrchErrorCode::Timeout,
            Sc::RegistryError | Sc::ObjectStoreError | Sc::VaultError => OrchErrorCode::UpstreamError,
            _ => OrchErrorCode::Internal,
        };
        Self::new(code, e.message)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiErrorEnvelope { pub ok: bool, pub error: ApiErrorBody }

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiErrorBody { pub code: OrchErrorCode, pub message: String }

impl IntoResponse for OrchError {
    fn into_response(self) -> Response {
        let (status, code, pre_exec_safe) = (self.code.http_status(), self.code, self.fallback_safe_pre_exec);
        let body = ApiErrorEnvelope { ok: false, error: ApiErrorBody { code, message: self.message } };
        let mut resp = (status, Json(body)).into_response();
        if code == OrchErrorCode::TooManyRequests {
            resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        } else if code == OrchErrorCode::Unauthorized {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if pre_exec_safe {
            resp.extensions_mut().insert(PreExecFallbackSafe);
        }
        resp
    }
}

pub type Result<T> = std::result::Result<T, OrchError>;
