use crate::error::{ErrorCode, SandboxError};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponseEnvelope<T: Serialize> {
    pub ok: bool,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorPayload>,
}

impl<T: Serialize> ResponseEnvelope<T> {
    pub fn success(
        command: impl Into<String>,
        sandbox_id: Option<String>,
        sync_revision: Option<u64>,
        data: T,
    ) -> Self {
        Self {
            ok: true,
            command: command.into(),
            sandbox_id,
            sync_revision,
            data: Some(data),
            error: None,
        }
    }
}

pub fn emit_success<T: Serialize>(
    json_mode: bool,
    command: &str,
    sandbox_id: Option<String>,
    sync_revision: Option<u64>,
    data: T,
    human_render: impl FnOnce(&T) -> String,
) {
    if json_mode {
        let env = ResponseEnvelope::success(command, sandbox_id, sync_revision, data);
        println!(
            "{}",
            serde_json::to_string_pretty(&env).expect("failed to serialize response envelope")
        );
    } else {
        let rendered = human_render(&data);
        if !rendered.is_empty() {
            println!("{rendered}");
        }
    }
}

pub fn emit_error(json_mode: bool, command: &str, sandbox_id: Option<String>, err: &SandboxError) {
    if json_mode {
        let env: ResponseEnvelope<serde_json::Value> = ResponseEnvelope {
            ok: false,
            command: command.to_string(),
            sandbox_id,
            sync_revision: None,
            data: None,
            error: Some(ErrorPayload {
                code: err.code,
                message: err.message.clone(),
            }),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&env).expect("failed to serialize error envelope")
        );
    } else {
        eprintln!("error [{}]: {}", err.code, err.message);
    }
}
