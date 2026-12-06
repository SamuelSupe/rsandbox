use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OrchErrorCode {
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    LeaseFenced,
    TooManyRequests,
    NoCapacity,
    WorkerUnavailable,
    UpstreamError,
    OutcomeUnknown,
    Timeout,
    Internal,
}

impl OrchErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "BAD_REQUEST",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden => "FORBIDDEN",
            Self::NotFound => "NOT_FOUND",
            Self::Conflict => "CONFLICT",
            Self::LeaseFenced => "LEASE_FENCED",
            Self::TooManyRequests => "TOO_MANY_REQUESTS",
            Self::NoCapacity => "NO_CAPACITY",
            Self::WorkerUnavailable => "WORKER_UNAVAILABLE",
            Self::UpstreamError => "UPSTREAM_ERROR",
            Self::OutcomeUnknown => "OUTCOME_UNKNOWN",
            Self::Timeout => "TIMEOUT",
            Self::Internal => "INTERNAL",
        }
    }

    pub fn from_code_str(code: &str) -> Self {
        match code {
            "BAD_REQUEST" => Self::BadRequest,
            "UNAUTHORIZED" => Self::Unauthorized,
            "FORBIDDEN" => Self::Forbidden,
            "NOT_FOUND" => Self::NotFound,
            "CONFLICT" => Self::Conflict,
            "LEASE_FENCED" => Self::LeaseFenced,
            "TOO_MANY_REQUESTS" => Self::TooManyRequests,
            "NO_CAPACITY" => Self::NoCapacity,
            "WORKER_UNAVAILABLE" => Self::WorkerUnavailable,
            "UPSTREAM_ERROR" => Self::UpstreamError,
            "OUTCOME_UNKNOWN" => Self::OutcomeUnknown,
            "TIMEOUT" => Self::Timeout,
            _ => Self::Internal,
        }
    }

    pub fn http_status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict | Self::LeaseFenced => StatusCode::CONFLICT,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::NoCapacity | Self::WorkerUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::UpstreamError | Self::OutcomeUnknown => StatusCode::BAD_GATEWAY,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[derive(Debug, Clone, Error)]
#[error("[{code:?}] {message}")]
pub struct OrchError {
    pub code: OrchErrorCode,
    pub message: String,
}

impl OrchError {
    pub fn new(code: OrchErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::BadRequest, msg)
    }

    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::Unauthorized, msg)
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::Forbidden, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::NotFound, msg)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::Conflict, msg)
    }

    pub fn lease_fenced(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::LeaseFenced, msg)
    }

    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::TooManyRequests, msg)
    }

    pub fn no_capacity(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::NoCapacity, msg)
    }

    pub fn worker_unavailable(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::WorkerUnavailable, msg)
    }

    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::Timeout, msg)
    }

    pub fn outcome_unknown(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::OutcomeUnknown, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(OrchErrorCode::Internal, msg)
    }
}

impl From<std::io::Error> for OrchError {
    fn from(e: std::io::Error) -> Self {
        Self::internal(format!("io error: {e}"))
    }
}

impl From<serde_json::Error> for OrchError {
    fn from(e: serde_json::Error) -> Self {
        Self::internal(format!("json serialization error: {e}"))
    }
}

impl From<rsandbox::error::SandboxError> for OrchError {
    fn from(e: rsandbox::error::SandboxError) -> Self {
        use rsandbox::error::ErrorCode as Sc;
        let code = match e.code {
            Sc::InvalidArgument | Sc::NetRuleInvalid | Sc::UnsupportedPlatform => {
                OrchErrorCode::BadRequest
            }
            Sc::SandboxNotFound
            | Sc::ImageNotFound
            | Sc::FileNotFound
            | Sc::SnapshotNotFound
            | Sc::CliBinaryNotFound => OrchErrorCode::NotFound,
            Sc::SandboxAlreadyExists
            | Sc::ImageAlreadyExists
            | Sc::SandboxBusy
            | Sc::SyncConflict
            | Sc::LocalChangesUnsynced
            | Sc::PatchConflict => OrchErrorCode::Conflict,
            Sc::LeaseFenced => OrchErrorCode::LeaseFenced,
            Sc::PathEscapeDenied
            | Sc::CliTampered
            | Sc::CliNetDenied
            | Sc::CommandNotAllowed
            | Sc::CryptoKeyRequired
            | Sc::CryptoAuthFailed
            | Sc::QuotaExceeded => OrchErrorCode::Forbidden,
            Sc::ExecTimeout => OrchErrorCode::Timeout,
            Sc::RegistryError | Sc::ObjectStoreError => OrchErrorCode::UpstreamError,
            _ => OrchErrorCode::Internal,
        };
        Self::new(code, e.message)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiErrorEnvelope {
    pub ok: bool,
    pub error: ApiErrorBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: OrchErrorCode,
    pub message: String,
}

impl IntoResponse for OrchError {
    fn into_response(self) -> Response {
        let status = self.code.http_status();
        let is_rate_limited = self.code == OrchErrorCode::TooManyRequests;
        let is_unauthorized = self.code == OrchErrorCode::Unauthorized;
        let body = ApiErrorEnvelope {
            ok: false,
            error: ApiErrorBody {
                code: self.code,
                message: self.message,
            },
        };
        let mut resp = (status, Json(body)).into_response();
        if is_rate_limited {
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("1"),
            );
        }
        if is_unauthorized {
            resp.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer"),
            );
        }
        resp
    }
}

pub type Result<T> = std::result::Result<T, OrchError>;
