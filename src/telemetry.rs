//! Unified observability foundation shared by `rsandbox` and `rsandbox-orch`:
//! - Structured `tracing` logging (`stderr` only, default `info`, `text` or `json` format)
//! - Standard OpenTelemetry OTLP distributed tracing (`http-protobuf`, `http-json`, or `grpc`),
//!   disabled by default and configurable via CLI flags or standard `OTEL_*` / `RSANDBOX*` env vars
//! - Zero-thread synchronous buffering processor for sync CLI commands (`rsandbox exec` `fork()` safe!)
//!   and batched background processors for async daemons (`rsandboxd`)
//! - Independent per-layer `EnvFilter` so log verbosity (`--log-level warn`/`off`) never drops OTLP spans
//! - W3C Trace Context (`traceparent` / `tracestate`) and `X-Request-Id` propagation across HTTP
//!   boundaries and `WorkerEngine -> rsandbox` subprocesses.

use crate::error::{Result, SandboxError};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::{Context, KeyValue};
use opentelemetry_http::{HttpClient, HttpError};
use opentelemetry_otlp::{Protocol, SpanExporter, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{
    Sampler, SdkTracerProvider, Span, SpanData, SpanExporter as SdkSpanExporter, SpanProcessor,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

pub const HEADER_REQUEST_ID: &str = "x-request-id";
pub const ENV_REQUEST_ID: &str = "RSANDBOX_REQUEST_ID";
pub const ENV_TRACEPARENT: &str = "TRACEPARENT";
pub const ENV_TRACESTATE: &str = "TRACESTATE";

pub const DEFAULT_LOG_LEVEL: &str = "info";
pub const DEFAULT_OTLP_HTTP_ENDPOINT: &str = "http://127.0.0.1:4318/v1/traces";
pub const DEFAULT_OTLP_GRPC_ENDPOINT: &str = "http://127.0.0.1:4317";
const MAX_REQUEST_ID_LEN: usize = 128;
const MAX_OTLP_RESPONSE_BYTES: u64 = 1024 * 1024;
const OTLP_DAEMON_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
const OTLP_SYNC_EXPORT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SYNC_BUFFERED_SPANS: usize = 2048;

const NOISY_DEP_FILTERS: &str =
    "hyper=warn,hyper_util=warn,h2=warn,tower=warn,tonic=warn,rustls=warn,tokio_postgres=warn,ureq=warn";

pub type SubprocessEnvPairs = Arc<[(String, String)]>;

static REQUEST_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static ACTIVE_OTLP_SUBPROCESS_ENV: RwLock<Option<SubprocessEnvPairs>> = RwLock::new(None);

/// Parses `RSANDBOX_OWNER_EPOCH` uniformly across CLI and runtime:
/// unset or empty/whitespace -> `Ok(None)`, valid `u64` -> `Ok(Some(epoch))`, invalid -> `InvalidArgument`.
pub fn parse_owner_epoch_env() -> Result<Option<u64>> {
    let Ok(raw) = std::env::var("RSANDBOX_OWNER_EPOCH") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed.parse::<u64>().map(Some).map_err(|_| {
        SandboxError::invalid_arg(format!("invalid RSANDBOX_OWNER_EPOCH '{trimmed}'"))
    })
}

/// Output format for structured `tracing` logs written to `stderr`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum LogFormat {
    /// Human-readable compact structured key-value log lines.
    #[default]
    Text,
    /// Machine-readable newline-delimited JSON with flattened span fields.
    Json,
}

/// Standard OpenTelemetry OTLP transport protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum OtlpProtocol {
    /// OTLP over HTTP with binary protobuf (`application/x-protobuf`, default `:4318/v1/traces`).
    #[default]
    #[value(name = "http-protobuf", alias = "http/protobuf", alias = "http")]
    HttpProtobuf,
    /// OTLP over HTTP with JSON payload (`application/json`, default `:4318/v1/traces`).
    #[value(name = "http-json", alias = "http/json")]
    HttpJson,
    /// OTLP over gRPC (`tonic`, default `:4317`).
    #[value(name = "grpc")]
    Grpc,
}

impl OtlpProtocol {
    pub fn as_env_value(self) -> &'static str {
        match self {
            Self::HttpProtobuf => "http-protobuf",
            Self::HttpJson => "http-json",
            Self::Grpc => "grpc",
        }
    }

    pub fn default_endpoint(self) -> &'static str {
        match self {
            Self::HttpProtobuf | Self::HttpJson => DEFAULT_OTLP_HTTP_ENDPOINT,
            Self::Grpc => DEFAULT_OTLP_GRPC_ENDPOINT,
        }
    }
}

impl FromStr for OtlpProtocol {
    type Err = SandboxError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http-protobuf" | "http/protobuf" | "http" => Ok(Self::HttpProtobuf),
            "http-json" | "http/json" => Ok(Self::HttpJson),
            "grpc" => Ok(Self::Grpc),
            other => Err(SandboxError::invalid_arg(format!(
                "unsupported OTLP protocol '{other}' (expected http-protobuf, http-json, or grpc)"
            ))),
        }
    }
}

/// Complete observability configuration with production-ready defaults:
/// - Metrics: **enabled** by default (`metrics_enabled = true`)
/// - Structured logs: **enabled** at **`info`** level by default (`default_log_level = "info"`)
/// - Distributed tracing (OTLP): **disabled** by default (`otlp_enabled = false`), opt-in configurable.
#[derive(Debug, Clone)]
pub struct ObservabilityConfig {
    pub service_name: String,
    pub log_enabled: bool,
    /// Explicit CLI / `RSANDBOX*_LOG_LEVEL` override (takes precedence over `RUST_LOG`).
    pub log_level: Option<String>,
    /// Fallback log level when neither `log_level` nor `RUST_LOG` is set (default `"info"`).
    pub default_log_level: String,
    pub log_format: LogFormat,
    pub metrics_enabled: bool,
    pub otlp_enabled: bool,
    pub otlp_endpoint: Option<String>,
    pub otlp_protocol: OtlpProtocol,
    pub otlp_sample_ratio: f64,
    pub otlp_headers: BTreeMap<String, String>,
    /// Set `true` for long-running async daemons (`rsandboxd`); leave `false` for sync CLI
    /// commands (`rsandbox`, `rsandboxd ctl`, `rsandboxd mcp-stdio`) so zero background threads
    /// are spawned before `fork()`.
    pub async_runtime: bool,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            service_name: "rsandbox".to_string(),
            log_enabled: true,
            log_level: None,
            default_log_level: DEFAULT_LOG_LEVEL.to_string(),
            log_format: LogFormat::Text,
            metrics_enabled: true,
            otlp_enabled: false,
            otlp_endpoint: None,
            otlp_protocol: OtlpProtocol::HttpProtobuf,
            otlp_sample_ratio: 1.0,
            otlp_headers: BTreeMap::new(),
            async_runtime: false,
        }
    }
}

impl ObservabilityConfig {
    /// Resolves `service.name` using precedence: explicit flag/env > `OTEL_SERVICE_NAME` > `fallback`.
    pub fn resolve_service_name(explicit: Option<&str>, fallback: &str) -> String {
        if let Some(s) = explicit
            && !s.trim().is_empty()
        {
            return s.trim().to_string();
        }
        if let Ok(s) = std::env::var("OTEL_SERVICE_NAME")
            && !s.trim().is_empty()
        {
            return s.trim().to_string();
        }
        fallback.to_string()
    }

    /// Resolves CSV OTLP headers env var: `primary_env` > `OTEL_EXPORTER_OTLP_TRACES_HEADERS`
    /// > `OTEL_EXPORTER_OTLP_HEADERS`, skipping empty/whitespace values.
    pub fn resolve_env_otlp_headers(primary_env: &str) -> Option<String> {
        for var in [
            primary_env,
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
            "OTEL_EXPORTER_OTLP_HEADERS",
        ] {
            if let Ok(val) = std::env::var(var)
                && !val.trim().is_empty()
            {
                return Some(val);
            }
        }
        None
    }

    /// Returns the effective OTLP collector endpoint URL.
    pub fn resolved_otlp_endpoint(&self) -> String {
        if let Some(ref ep) = self.otlp_endpoint {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if let Ok(ep) = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
            && !ep.trim().is_empty()
        {
            return ep.trim().to_string();
        }
        if let Ok(ep) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
            && !ep.trim().is_empty()
        {
            let base = ep.trim().trim_end_matches('/');
            return match self.otlp_protocol {
                OtlpProtocol::Grpc => base.to_string(),
                OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => {
                    if base.ends_with("/v1/traces") {
                        base.to_string()
                    } else {
                        format!("{base}/v1/traces")
                    }
                }
            };
        }
        self.otlp_protocol.default_endpoint().to_string()
    }

    /// Validates log filter syntax, OTLP sampling ratio, header validity, and OTLP endpoint scheme.
    pub fn validate(&self) -> Result<()> {
        if self.log_enabled {
            build_log_env_filter(self.log_level.as_deref(), &self.default_log_level)?;
        }
        if !self.otlp_sample_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.otlp_sample_ratio)
        {
            return Err(SandboxError::invalid_arg(format!(
                "otlp_sample_ratio ({}) must be a finite number in 0.0..=1.0",
                self.otlp_sample_ratio
            )));
        }
        for (k, v) in &self.otlp_headers {
            validate_header_kv(k, v)?;
        }
        if self.otlp_enabled {
            let ep = self.resolved_otlp_endpoint();
            if !(ep.starts_with("http://") || ep.starts_with("https://")) {
                return Err(SandboxError::invalid_arg(format!(
                    "otlp_endpoint '{ep}' must start with http:// or https://"
                )));
            }
            if self.otlp_protocol == OtlpProtocol::Grpc {
                if !cfg!(feature = "otlp-grpc") {
                    return Err(SandboxError::invalid_arg(
                        "OTLP gRPC protocol is not enabled in this binary; use --otlp-protocol http-protobuf or http-json",
                    ));
                }
                if ep.starts_with("https://") {
                    return Err(SandboxError::invalid_arg(
                        "OTLP gRPC currently supports http:// endpoints (plaintext/in-cluster collector or local TLS sidecar); use --otlp-protocol http-protobuf or http-json for https:// endpoints",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_header_kv(raw_key: &str, raw_val: &str) -> Result<(String, String)> {
    let key = raw_key.trim().to_ascii_lowercase();
    let val = raw_val.trim();
    if key.is_empty() {
        return Err(SandboxError::invalid_arg("OTLP header name cannot be empty"));
    }
    HeaderName::from_bytes(key.as_bytes()).map_err(|e| {
        SandboxError::invalid_arg(format!("invalid OTLP header name '{key}': {e}"))
    })?;
    HeaderValue::from_str(val).map_err(|e| {
        SandboxError::invalid_arg(format!("invalid OTLP header value for '{key}': {e}"))
    })?;
    Ok((key, val.to_string()))
}

fn percent_encode_csv_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '%' => out.push_str("%25"),
            ',' => out.push_str("%2C"),
            _ => out.push(ch),
        }
    }
    out
}

fn percent_decode_csv_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_header_pair(pair: &str, decode_percent: bool, src: &str) -> Result<(String, String)> {
    let (k, v) = pair.split_once('=').ok_or_else(|| {
        SandboxError::invalid_arg(format!("invalid OTLP header '{pair}' in {src}: expected KEY=VALUE"))
    })?;
    let val = if decode_percent {
        percent_decode_csv_value(v.trim())
    } else {
        v.trim().to_string()
    };
    validate_header_kv(k, &val)
}

/// Parses `KEY=VALUE` header pairs from CLI `--otlp-header` flags and optional comma-separated
/// `OTEL_EXPORTER_OTLP_HEADERS` / `RSANDBOX*_OTLP_HEADERS` environment variable.
///
/// Keys are normalized to lowercase and validated as HTTP header names/values. CLI pairs take
/// precedence over env pairs. Env CSV supports standard OTel `%2C`/`%25` percent-encoding.
pub fn parse_otlp_headers(
    cli_pairs: &[String],
    env_csv: Option<&str>,
) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    if let Some(csv) = env_csv {
        for piece in csv.split(',') {
            let p = piece.trim();
            if p.is_empty() {
                continue;
            }
            let (k, v) = parse_header_pair(p, true, "env")?;
            map.insert(k, v);
        }
    }
    for pair in cli_pairs {
        let (k, v) = parse_header_pair(pair, false, "--otlp-header")?;
        map.insert(k, v);
    }
    Ok(map)
}

fn encode_otlp_headers_csv(headers: &BTreeMap<String, String>) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}={}", percent_encode_csv_value(v)))
        .collect::<Vec<_>>()
        .join(",")
}

fn compile_env_filter_spec(spec_input: &str) -> Result<EnvFilter> {
    let level = spec_input.trim();
    if level.is_empty() {
        return Err(SandboxError::invalid_arg("log level cannot be empty"));
    }
    let spec = if level.contains('=') || level.contains(',') {
        level.to_string()
    } else {
        format!("{level},{NOISY_DEP_FILTERS}")
    };
    EnvFilter::try_new(spec)
        .map_err(|e| SandboxError::invalid_arg(format!("invalid log level '{level}': {e}")))
}

/// Builds the stderr logging `EnvFilter` with strict precedence:
/// explicit `--log-level` / `RSANDBOX*_LOG_LEVEL` > `RUST_LOG` > `default_level`.
pub fn build_log_env_filter(
    explicit_level: Option<&str>,
    default_level: &str,
) -> Result<EnvFilter> {
    if let Some(explicit) = explicit_level
        && !explicit.trim().is_empty()
    {
        return compile_env_filter_spec(explicit);
    }
    if let Ok(rust_log) = std::env::var("RUST_LOG")
        && !rust_log.trim().is_empty()
    {
        return EnvFilter::try_new(rust_log.trim()).map_err(|e| {
            SandboxError::invalid_arg(format!("invalid RUST_LOG filter directive: {e}"))
        });
    }
    compile_env_filter_spec(default_level)
}

/// Builds the independent per-layer OTLP trace filter so user log verbosity (`--log-level warn`/`off`
/// or `log_enabled = false`) never suppresses distributed OTLP spans or W3C `traceparent`.
fn build_trace_env_filter() -> EnvFilter {
    if let Ok(custom) = std::env::var("RSANDBOX_OTLP_FILTER")
        && !custom.trim().is_empty()
        && let Ok(f) = EnvFilter::try_new(custom.trim())
    {
        return f;
    }
    EnvFilter::new(format!("{DEFAULT_LOG_LEVEL},{NOISY_DEP_FILTERS}"))
}

/// Lightweight OTLP/HTTP client backed by `ureq` (with rustls native certs), avoiding any
/// `reqwest`/`openssl` dependency bloat and running cleanly in both sync CLI and async daemons.
///
/// NOTE: `send_bytes` executes synchronous blocking I/O and MUST only be invoked from
/// `SyncBufferingSpanProcessor` (sync CLI shutdown) or `BatchSpanProcessor`'s dedicated OS thread.
#[derive(Debug, Clone)]
struct UreqOtlpHttpClient {
    agent: ureq::Agent,
    /// Explicit CLI/config headers re-applied after `opentelemetry-otlp`'s internal env merge so
    /// `--otlp-header` / `RSANDBOX*_OTLP_HEADERS` always win over ambient `OTEL_EXPORTER_OTLP_*`.
    override_headers: Vec<(String, String)>,
}

impl UreqOtlpHttpClient {
    fn new(timeout: Duration, override_headers: Vec<(String, String)>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout.min(Duration::from_secs(3)))
            .timeout(timeout)
            .build();
        Self {
            agent,
            override_headers,
        }
    }
}

impl HttpClient for UreqOtlpHttpClient {
    fn send_bytes<'life0, 'async_trait>(
        &'life0 self,
        request: http::Request<Bytes>,
    ) -> Pin<
        Box<
            dyn Future<Output = std::result::Result<http::Response<Bytes>, HttpError>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let agent = self.agent.clone();
        let override_headers = self.override_headers.clone();
        Box::pin(async move {
            let method = request.method().as_str();
            let uri = request.uri().to_string();
            let mut req = agent.request(method, &uri);
            for (name, val) in request.headers() {
                if let Ok(s) = val.to_str() {
                    req = req.set(name.as_str(), s);
                }
            }
            for (k, v) in &override_headers {
                req = req.set(k, v);
            }
            let body = request.into_body();
            let resp = match req.send_bytes(&body) {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(Box::new(e) as HttpError),
            };
            let status = http::StatusCode::from_u16(resp.status())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
            let mut builder = http::Response::builder().status(status);
            let mut seen_headers = HashSet::new();
            for name in resp.headers_names() {
                let lower = name.to_ascii_lowercase();
                if !seen_headers.insert(lower) {
                    continue;
                }
                let Ok(hname) = HeaderName::from_bytes(name.as_bytes()) else {
                    continue;
                };
                for val in resp.all(&name) {
                    if let Ok(hval) = HeaderValue::from_str(val) {
                        builder = builder.header(hname.clone(), hval);
                    }
                }
            }
            let mut out = Vec::new();
            let _ = resp
                .into_reader()
                .take(MAX_OTLP_RESPONSE_BYTES)
                .read_to_end(&mut out);
            builder
                .body(Bytes::from(out))
                .map_err(|e| Box::new(e) as HttpError)
        })
    }
}

/// Polls an immediately-resolving future (used for synchronous `UreqOtlpHttpClient`-backed
/// `SpanExporter::export` without spawning any background thread or async executor).
fn poll_immediate<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = TaskContext::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => {
            unreachable!("UreqOtlpHttpClient OTLP HTTP export future never yields Pending")
        }
    }
}

/// Thread-less buffering `SpanProcessor` for synchronous CLI invocations (`rsandbox`, `rsandboxd ctl`,
/// `rsandboxd mcp-stdio`).
///
/// Spawns **zero** background OS threads, making it 100% safe across `rsandbox exec`'s `fork()`
/// boundary (preventing glibc malloc-arena deadlocks), and exports all buffered spans in a single
/// bounded HTTP batch on `force_flush()` / `shutdown()`.
#[derive(Debug)]
struct SyncBufferingSpanProcessor {
    exporter: Mutex<SpanExporter>,
    pending: Mutex<Vec<SpanData>>,
    is_shutdown: AtomicBool,
}

impl SyncBufferingSpanProcessor {
    fn new(exporter: SpanExporter) -> Self {
        Self {
            exporter: Mutex::new(exporter),
            pending: Mutex::new(Vec::new()),
            is_shutdown: AtomicBool::new(false),
        }
    }
}

impl SpanProcessor for SyncBufferingSpanProcessor {
    fn on_start(&self, _span: &mut Span, _cx: &Context) {}

    fn on_end(&self, span: SpanData) {
        if !span.span_context.is_sampled() || self.is_shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut pending) = self.pending.lock()
            && pending.len() < MAX_SYNC_BUFFERED_SPANS
        {
            pending.push(span);
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        let batch = {
            let mut pending = self.pending.lock().map_err(|_| {
                OTelSdkError::InternalFailure("SyncBufferingSpanProcessor pending mutex poison".into())
            })?;
            if pending.is_empty() {
                return Ok(());
            }
            std::mem::take(&mut *pending)
        };
        let exporter = self.exporter.lock().map_err(|_| {
            OTelSdkError::InternalFailure("SyncBufferingSpanProcessor exporter mutex poison".into())
        })?;
        poll_immediate(exporter.export(batch))
    }

    fn shutdown(&self) -> OTelSdkResult {
        if self.is_shutdown.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let flush_res = self.force_flush();
        let shut_res = match self.exporter.lock() {
            Ok(mut exporter) => exporter.shutdown(),
            Err(_) => Err(OTelSdkError::InternalFailure(
                "SyncBufferingSpanProcessor exporter mutex poison at shutdown".into(),
            )),
        };
        flush_res.and(shut_res)
    }

    fn set_resource(&mut self, resource: &Resource) {
        if let Ok(mut exporter) = self.exporter.lock() {
            exporter.set_resource(resource);
        }
    }
}

/// Builds a configured OpenTelemetry `SdkTracerProvider` exporting spans over standard OTLP
/// (`http-protobuf`, `http-json`, or `grpc`).
pub fn build_otlp_tracer_provider(cfg: &ObservabilityConfig) -> Result<SdkTracerProvider> {
    cfg.validate()?;
    let endpoint = cfg.resolved_otlp_endpoint();
    let resource = Resource::builder()
        .with_service_name(cfg.service_name.clone())
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .build();
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
        cfg.otlp_sample_ratio,
    )));

    match cfg.otlp_protocol {
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => {
            let proto = match cfg.otlp_protocol {
                OtlpProtocol::HttpProtobuf => Protocol::HttpBinary,
                OtlpProtocol::HttpJson => Protocol::HttpJson,
                OtlpProtocol::Grpc => unreachable!(),
            };
            let timeout = if cfg.async_runtime {
                OTLP_DAEMON_EXPORT_TIMEOUT
            } else {
                OTLP_SYNC_EXPORT_TIMEOUT
            };
            let headers: HashMap<String, String> = cfg
                .otlp_headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let override_headers: Vec<(String, String)> = cfg
                .otlp_headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let exporter = SpanExporter::builder()
                .with_http()
                .with_protocol(proto)
                .with_endpoint(endpoint)
                .with_timeout(timeout)
                .with_headers(headers)
                .with_http_client(UreqOtlpHttpClient::new(timeout, override_headers))
                .build()
                .map_err(|e| {
                    SandboxError::invalid_arg(format!("failed to build OTLP/HTTP span exporter: {e}"))
                })?;

            let builder = SdkTracerProvider::builder()
                .with_resource(resource)
                .with_sampler(sampler);
            if cfg.async_runtime {
                Ok(builder.with_batch_exporter(exporter).build())
            } else {
                Ok(builder
                    .with_span_processor(SyncBufferingSpanProcessor::new(exporter))
                    .build())
            }
        }
        OtlpProtocol::Grpc => {
            #[cfg(feature = "otlp-grpc")]
            {
                use opentelemetry_otlp::WithTonicConfig;
                use opentelemetry_sdk::runtime::Tokio;
                use opentelemetry_sdk::trace::BatchConfigBuilder;
                use opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor;
                use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};

                if tokio::runtime::Handle::try_current().is_err() {
                    return Err(SandboxError::invalid_arg(
                        "OTLP gRPC protocol requires an async daemon subcommand; use --otlp-protocol http-protobuf or http-json for synchronous CLI commands",
                    ));
                }

                let mut md = MetadataMap::new();
                for (k, v) in &cfg.otlp_headers {
                    let key = MetadataKey::<tonic::metadata::Ascii>::from_bytes(
                        k.to_ascii_lowercase().as_bytes(),
                    )
                    .map_err(|e| {
                        SandboxError::invalid_arg(format!(
                            "invalid OTLP gRPC header name '{k}': {e}"
                        ))
                    })?;
                    let val = MetadataValue::try_from(v.as_str()).map_err(|e| {
                        SandboxError::invalid_arg(format!(
                            "invalid OTLP gRPC header value for '{k}': {e}"
                        ))
                    })?;
                    md.insert(key, val);
                }
                let exporter = SpanExporter::builder()
                    .with_tonic()
                    .with_endpoint(endpoint)
                    .with_timeout(OTLP_DAEMON_EXPORT_TIMEOUT)
                    .with_metadata(md)
                    .build()
                    .map_err(|e| {
                        SandboxError::invalid_arg(format!(
                            "failed to build OTLP/gRPC span exporter: {e}"
                        ))
                    })?;
                let batch_cfg = BatchConfigBuilder::default()
                    .with_max_export_timeout(OTLP_DAEMON_EXPORT_TIMEOUT)
                    .build();
                let processor = BatchSpanProcessor::builder(exporter, Tokio)
                    .with_batch_config(batch_cfg)
                    .build();
                Ok(SdkTracerProvider::builder()
                    .with_resource(resource)
                    .with_sampler(sampler)
                    .with_span_processor(processor)
                    .build())
            }
            #[cfg(not(feature = "otlp-grpc"))]
            {
                Err(SandboxError::invalid_arg(
                    "OTLP gRPC protocol is not enabled in this binary; use --otlp-protocol http-protobuf or http-json",
                ))
            }
        }
    }
}

/// RAII handle returned by [`init_tracing`]; flushes and shuts down the OTLP exporter cleanly on
/// `shutdown()` or `Drop` (without double-flushing).
pub struct TelemetryGuard {
    tracer_provider: Option<SdkTracerProvider>,
    owns_subprocess_env: bool,
}

impl TelemetryGuard {
    pub fn disabled() -> Self {
        Self {
            tracer_provider: None,
            owns_subprocess_env: false,
        }
    }

    pub fn otlp_enabled(&self) -> bool {
        self.tracer_provider.is_some()
    }

    pub fn force_flush(&self) {
        if let Some(ref provider) = self.tracer_provider {
            let _ = provider.force_flush();
        }
    }

    fn shutdown_inner(&mut self) {
        if self.owns_subprocess_env {
            self.owns_subprocess_env = false;
            if let Ok(mut guard) = ACTIVE_OTLP_SUBPROCESS_ENV.write() {
                *guard = None;
            }
        }
        if let Some(provider) = self.tracer_provider.take() {
            // `SdkTracerProvider::shutdown()` flushes pending spans before tearing down the
            // processor/exporter, avoiding redundant double-flush hangs on unreachable collectors.
            let _ = provider.shutdown();
        }
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Initializes process-wide `tracing` structured logging (`stderr`) and optional OTLP tracing
/// with independent per-layer filtering.
///
/// Safe to call multiple times (e.g. in tests): if a global subscriber is already installed,
/// returns `TelemetryGuard::disabled()` without leaking background threads or mutating global state.
pub fn init_tracing(cfg: &ObservabilityConfig) -> Result<TelemetryGuard> {
    cfg.validate()?;

    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());

    if tracing::dispatcher::has_been_set() {
        return Ok(TelemetryGuard::disabled());
    }

    let log_filter = if cfg.log_enabled {
        Some(build_log_env_filter(
            cfg.log_level.as_deref(),
            &cfg.default_log_level,
        )?)
    } else {
        None
    };

    let (provider, otel_layer, pending_sub_env) = if cfg.otlp_enabled {
        let provider = build_otlp_tracer_provider(cfg)?;
        let tracer = provider.tracer(cfg.service_name.clone());
        let trace_filter = build_trace_env_filter();
        let sub_env = if cfg.otlp_protocol != OtlpProtocol::Grpc {
            let mut env_pairs = vec![
                ("RSANDBOX_OTLP_ENABLED".to_string(), "true".to_string()),
                (
                    "RSANDBOX_OTLP_SAMPLE_RATIO".to_string(),
                    cfg.otlp_sample_ratio.to_string(),
                ),
                (
                    "RSANDBOX_OTLP_PROTOCOL".to_string(),
                    cfg.otlp_protocol.as_env_value().to_string(),
                ),
                (
                    "RSANDBOX_OTLP_ENDPOINT".to_string(),
                    cfg.resolved_otlp_endpoint(),
                ),
            ];
            if !cfg.otlp_headers.is_empty() {
                env_pairs.push((
                    "RSANDBOX_OTLP_HEADERS".to_string(),
                    encode_otlp_headers_csv(&cfg.otlp_headers),
                ));
            }
            Some(Arc::<[(String, String)]>::from(env_pairs))
        } else {
            None
        };
        (
            Some(provider),
            Some(
                tracing_opentelemetry::layer()
                    .with_tracer(tracer)
                    .with_filter(trace_filter),
            ),
            sub_env,
        )
    } else {
        (None, None, None)
    };

    let (fmt_text_layer, fmt_json_layer) = match (log_filter, cfg.log_format) {
        (Some(filter), LogFormat::Text) => (
            Some(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_target(true)
                    .with_ansi(false)
                    .compact()
                    .with_filter(filter),
            ),
            None,
        ),
        (Some(filter), LogFormat::Json) => (
            None,
            Some(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_target(true)
                    .json()
                    .flatten_event(true)
                    .with_current_span(true)
                    .with_span_list(false)
                    .with_filter(filter),
            ),
        ),
        (None, _) => (None, None),
    };

    let installed = tracing_subscriber::registry()
        .with(otel_layer)
        .with(fmt_text_layer)
        .with(fmt_json_layer)
        .try_init()
        .is_ok();

    if !installed {
        if let Some(p) = provider {
            let _ = p.shutdown();
        }
        return Ok(TelemetryGuard::disabled());
    }

    if let Some(ref p) = provider {
        opentelemetry::global::set_tracer_provider(p.clone());
    }
    let owns_subprocess_env = if let Ok(mut guard) = ACTIVE_OTLP_SUBPROCESS_ENV.write() {
        *guard = pending_sub_env;
        true
    } else {
        false
    };

    Ok(TelemetryGuard {
        tracer_provider: provider,
        owns_subprocess_env,
    })
}

// ================================================================================================
// Request ID & W3C Trace Context Propagation
// ================================================================================================

/// Validates an inbound `X-Request-Id` header (rejecting empty, oversized, or control characters)
/// or generates a fresh compact unique request ID (`req_<ts_hex>_<pid_hex>_<seq_hex>`).
pub fn sanitize_or_generate_request_id(inbound: Option<&str>) -> String {
    if let Some(raw) = inbound {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= MAX_REQUEST_ID_LEN
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        {
            return trimmed.to_string();
        }
    }
    generate_request_id()
}

pub fn generate_request_id() -> String {
    let seq = REQUEST_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    format!("req_{:x}_{:x}_{:x}", ts_ms & 0xffff_ffff, std::process::id(), seq)
}

struct HeaderMapExtractor<'a>(&'a http::HeaderMap);

impl Extractor for HeaderMapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

struct VecHeaderInjector<'a>(&'a mut Vec<(String, String)>);

impl Injector for VecHeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        // W3C Trace Context forbids empty `tracestate` headers; skip empty values cleanly.
        if value.is_empty() {
            return;
        }
        self.0.push((key.to_string(), value));
    }
}

struct EnvTraceExtractor {
    traceparent: Option<String>,
    tracestate: Option<String>,
}

impl Extractor for EnvTraceExtractor {
    fn get(&self, key: &str) -> Option<&str> {
        if key.eq_ignore_ascii_case("traceparent") {
            self.traceparent.as_deref()
        } else if key.eq_ignore_ascii_case("tracestate") {
            self.tracestate.as_deref()
        } else {
            None
        }
    }

    fn keys(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(2);
        if self.traceparent.is_some() {
            out.push("traceparent");
        }
        if self.tracestate.is_some() {
            out.push("tracestate");
        }
        out
    }
}

/// Extracts W3C `traceparent` / `tracestate` context from inbound HTTP headers onto a clean
/// root `Context::new()` (preventing ambient thread-local context bleed).
pub fn extract_http_trace_context(headers: &http::HeaderMap) -> Context {
    let propagator = TraceContextPropagator::new();
    propagator.extract_with_context(&Context::new(), &HeaderMapExtractor(headers))
}

/// Attaches the extracted OpenTelemetry parent context onto a `tracing::Span`.
pub fn set_span_parent_from_http(span: &tracing::Span, headers: &http::HeaderMap) {
    let cx = extract_http_trace_context(headers);
    span.set_parent(cx);
}

/// Injects W3C `traceparent` / `tracestate` headers for the currently active `tracing::Span`.
pub fn inject_current_trace_headers(headers: &mut Vec<(String, String)>) {
    let cx = tracing::Span::current().context();
    let propagator = TraceContextPropagator::new();
    propagator.inject_context(&cx, &mut VecHeaderInjector(headers));
}

/// Returns uppercase `TRACEPARENT` / `TRACESTATE` environment variables from the active span
/// so `WorkerEngine` can propagate distributed trace context into `rsandbox` subprocesses.
pub fn current_trace_env_vars() -> Vec<(String, String)> {
    let mut pairs = Vec::with_capacity(2);
    inject_current_trace_headers(&mut pairs);
    pairs
        .into_iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v))
        .collect()
}

/// Returns shared subprocess OTLP configuration environment variables if OTLP HTTP tracing is active
/// (zero per-call String clones via `Arc`).
pub fn current_otlp_subprocess_env() -> Option<SubprocessEnvPairs> {
    ACTIVE_OTLP_SUBPROCESS_ENV
        .read()
        .ok()
        .and_then(|g| g.clone())
}

/// Extracts W3C `TRACEPARENT` / `TRACESTATE` from process environment variables and attaches it
/// as the parent of `span`.
pub fn set_span_parent_from_env(span: &tracing::Span) {
    let traceparent = std::env::var(ENV_TRACEPARENT)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let tracestate = std::env::var(ENV_TRACESTATE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if traceparent.is_some() {
        let extractor = EnvTraceExtractor {
            traceparent,
            tracestate,
        };
        let propagator = TraceContextPropagator::new();
        let cx = propagator.extract_with_context(&Context::new(), &extractor);
        span.set_parent(cx);
    }
}

/// Reads an optional `RSANDBOX_REQUEST_ID` from environment or generates one for standalone CLI runs.
pub fn env_or_generate_request_id() -> String {
    let env_val = std::env::var(ENV_REQUEST_ID).ok();
    sanitize_or_generate_request_id(env_val.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn observability_config_defaults_and_validation() {
        let cfg = ObservabilityConfig::default();
        assert!(cfg.metrics_enabled, "metrics must be enabled by default");
        assert!(cfg.log_enabled, "logging must be enabled by default");
        assert!(cfg.log_level.is_none());
        assert_eq!(cfg.default_log_level, "info", "log level must default to info");
        assert!(!cfg.otlp_enabled, "OTLP tracing must be disabled by default");
        assert!(!cfg.async_runtime);
        assert!(cfg.validate().is_ok());

        let mut bad_ratio = cfg.clone();
        bad_ratio.otlp_sample_ratio = 1.5;
        assert!(bad_ratio.validate().is_err());

        let mut bad_ep = cfg.clone();
        bad_ep.otlp_enabled = true;
        bad_ep.otlp_endpoint = Some("ftp://collector:4318/v1/traces".into());
        assert!(bad_ep.validate().is_err());

        let mut grpc_https = cfg.clone();
        grpc_https.otlp_enabled = true;
        grpc_https.otlp_protocol = OtlpProtocol::Grpc;
        grpc_https.otlp_endpoint = Some("https://collector:4317".into());
        assert!(grpc_https.validate().is_err());

        // Comma-in-value percent-encoding roundtrip + lowercase normalization + CLI precedence.
        let mut orig = BTreeMap::new();
        orig.insert("authorization".into(), "Bearer tok".into());
        orig.insert("x-multi".into(), "a,b%c".into());
        let encoded = encode_otlp_headers_csv(&orig);
        let parsed = parse_otlp_headers(
            &["X-Multi=override,val".into(), "X-Custom=val2".into()],
            Some(&encoded),
        )
        .unwrap();
        assert_eq!(parsed.get("authorization").map(String::as_str), Some("Bearer tok"));
        assert_eq!(parsed.get("x-multi").map(String::as_str), Some("override,val"));
        assert_eq!(parsed.get("x-custom").map(String::as_str), Some("val2"));

        // Env CSV roundtrip without CLI override preserves comma & percent cleanly.
        let roundtrip = parse_otlp_headers(&[], Some(&encoded)).unwrap();
        assert_eq!(roundtrip.get("x-multi").map(String::as_str), Some("a,b%c"));

        // Invalid header name/value rejected cleanly.
        assert!(parse_otlp_headers(&["bad:name=val".into()], None).is_err());
        assert!(parse_otlp_headers(&["x-bad=line1\r\nline2".into()], None).is_err());
    }

    #[test]
    fn request_id_sanitization_and_generation() {
        assert_eq!(
            sanitize_or_generate_request_id(Some("req-abc-123")),
            "req-abc-123"
        );
        // Rejects control chars / whitespace / quotes and generates fresh ID
        let bad1 = sanitize_or_generate_request_id(Some("bad\r\nid"));
        assert!(bad1.starts_with("req_"));
        let bad2 = sanitize_or_generate_request_id(Some(""));
        assert!(bad2.starts_with("req_"));
        assert_ne!(bad1, bad2);
    }

    #[test]
    fn otlp_http_json_real_wire_export_to_local_collector() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);

        let server = std::thread::spawn(move || {
            listener.set_nonblocking(false).unwrap();
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().ok();
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len)
                        && raw.len() >= he + cl
                    {
                        break;
                    }
                }
                let (hdr_part, body_part) = match header_end {
                    Some(he) => (
                        String::from_utf8_lossy(&raw[..he]).into_owned(),
                        String::from_utf8_lossy(&raw[he..]).into_owned(),
                    ),
                    None => (String::new(), String::from_utf8_lossy(&raw).into_owned()),
                };
                cap_clone.lock().unwrap().push((hdr_part, body_part));
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Dup: first\r\nX-Dup: second\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
            }
        });

        // Exercises the zero-thread SyncBufferingSpanProcessor (async_runtime: false) AND
        // per-layer filtering (log filter = "warn", OTLP trace layer still exports info_span!).
        let mut otlp_headers = BTreeMap::new();
        otlp_headers.insert("x-otlp-test".to_string(), "ok,comma".to_string());
        let cfg = ObservabilityConfig {
            service_name: "rsandbox-test-svc".to_string(),
            log_enabled: false,
            log_level: Some("warn".to_string()),
            default_log_level: "info".to_string(),
            log_format: LogFormat::Text,
            metrics_enabled: true,
            otlp_enabled: true,
            otlp_endpoint: Some(format!("http://{addr}/v1/traces")),
            otlp_protocol: OtlpProtocol::HttpJson,
            otlp_sample_ratio: 1.0,
            otlp_headers,
            async_runtime: false,
        };
        let provider = build_otlp_tracer_provider(&cfg).unwrap();
        let tracer = provider.tracer("rsandbox-test-svc");
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_opentelemetry::layer()
                    .with_tracer(tracer)
                    .with_filter(build_trace_env_filter()),
            )
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::sink)
                    .with_filter(EnvFilter::new("warn")),
            );

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "sandbox.exec",
                request_id = "req_test_42",
                sandbox_id = "sbx_otlp_1",
                node_id = "node_alpha",
                lease_epoch = 7u64,
            );
            let _enter = span.enter();
            tracing::info!("executing sandbox command");
            let mut outbound = Vec::new();
            inject_current_trace_headers(&mut outbound);
            assert!(
                outbound.iter().any(|(k, v)| k == "traceparent" && v.starts_with("00-")),
                "active OTLP span must inject valid W3C traceparent header: {outbound:?}"
            );
            assert!(
                !outbound.iter().any(|(k, v)| k == "tracestate" && v.is_empty()),
                "must never emit empty W3C tracestate header: {outbound:?}"
            );
        });

        provider.shutdown().unwrap();
        server.join().unwrap();

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1, "expected 1 OTLP export request");
        let (headers_raw, payload) = &captured[0];
        assert!(
            headers_raw.to_ascii_lowercase().contains("x-otlp-test: ok,comma"),
            "custom OTLP header must arrive intact: {headers_raw}"
        );
        assert!(payload.contains("rsandbox-test-svc"), "missing service name: {payload}");
        assert!(payload.contains("sandbox.exec"), "missing span name: {payload}");
        assert!(payload.contains("req_test_42"), "missing request_id: {payload}");
        assert!(payload.contains("sbx_otlp_1"), "missing sandbox_id: {payload}");
        assert!(payload.contains("node_alpha"), "missing node_id: {payload}");
    }
}
