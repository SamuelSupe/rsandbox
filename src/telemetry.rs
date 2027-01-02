//! Unified observability foundation shared by `rsandbox` and `rsandbox-orch`:
//! structured `tracing` logs, opt-in OTLP tracing, zero-thread sync span buffering, and W3C Trace Context propagation.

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
use zeroize::Zeroize;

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
const NOISY_DEP_FILTERS: &str = "hyper=warn,hyper_util=warn,h2=warn,tower=warn,tonic=warn,rustls=warn,tokio_postgres=warn,ureq=warn";

pub type SubprocessEnvPairs = Arc<[(String, String)]>;
static REQUEST_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static ACTIVE_OTLP_SUBPROCESS_ENV: RwLock<Option<SubprocessEnvPairs>> = RwLock::new(None);

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn parse_owner_epoch_env() -> Result<Option<u64>> {
    non_empty_env("RSANDBOX_OWNER_EPOCH")
        .map(|t| t.parse::<u64>().map_err(|_| SandboxError::invalid_arg(format!("invalid RSANDBOX_OWNER_EPOCH '{t}'"))))
        .transpose()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum LogFormat { #[default] Text, Json }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum OtlpProtocol {
    #[default]
    #[value(name = "http-protobuf", alias = "http/protobuf", alias = "http")] HttpProtobuf,
    #[value(name = "http-json", alias = "http/json")] HttpJson,
    #[value(name = "grpc")] Grpc,
}

impl OtlpProtocol {
    pub fn as_env_value(self) -> &'static str {
        match self { Self::HttpProtobuf => "http-protobuf", Self::HttpJson => "http-json", Self::Grpc => "grpc" }
    }
    pub fn default_endpoint(self) -> &'static str {
        match self { Self::HttpProtobuf | Self::HttpJson => DEFAULT_OTLP_HTTP_ENDPOINT, Self::Grpc => DEFAULT_OTLP_GRPC_ENDPOINT }
    }
}

impl FromStr for OtlpProtocol {
    type Err = SandboxError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http-protobuf" | "http/protobuf" | "http" => Ok(Self::HttpProtobuf),
            "http-json" | "http/json" => Ok(Self::HttpJson),
            "grpc" => Ok(Self::Grpc),
            other => Err(SandboxError::invalid_arg(format!("unsupported OTLP protocol '{other}' (expected http-protobuf, http-json, or grpc)"))),
        }
    }
}

#[derive(Clone)]
pub struct ObservabilityConfig {
    pub service_name: String,
    pub log_enabled: bool,
    pub log_level: Option<String>,
    pub default_log_level: String,
    pub log_format: LogFormat,
    pub metrics_enabled: bool,
    pub otlp_enabled: bool,
    pub otlp_endpoint: Option<String>,
    pub otlp_protocol: OtlpProtocol,
    pub otlp_sample_ratio: f64,
    pub otlp_headers: BTreeMap<String, String>,
    pub async_runtime: bool,
}

impl std::fmt::Debug for ObservabilityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .otlp_headers
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("ObservabilityConfig")
            .field("service_name", &self.service_name)
            .field("log_enabled", &self.log_enabled)
            .field("log_level", &self.log_level)
            .field("default_log_level", &self.default_log_level)
            .field("log_format", &self.log_format)
            .field("metrics_enabled", &self.metrics_enabled)
            .field("otlp_enabled", &self.otlp_enabled)
            .field("otlp_endpoint", &self.otlp_endpoint)
            .field("otlp_protocol", &self.otlp_protocol)
            .field("otlp_sample_ratio", &self.otlp_sample_ratio)
            .field("otlp_headers", &redacted_headers)
            .field("async_runtime", &self.async_runtime)
            .finish()
    }
}

impl Drop for ObservabilityConfig {
    fn drop(&mut self) {
        for v in self.otlp_headers.values_mut() {
            v.zeroize();
        }
    }
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            service_name: "rsandbox".into(), log_enabled: true, log_level: None,
            default_log_level: DEFAULT_LOG_LEVEL.into(), log_format: LogFormat::Text, metrics_enabled: true,
            otlp_enabled: false, otlp_endpoint: None, otlp_protocol: OtlpProtocol::HttpProtobuf,
            otlp_sample_ratio: 1.0, otlp_headers: BTreeMap::new(), async_runtime: false,
        }
    }
}

impl ObservabilityConfig {
    pub fn resolve_service_name(explicit: Option<&str>, fallback: &str) -> String {
        explicit.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
            .or_else(|| non_empty_env("OTEL_SERVICE_NAME"))
            .unwrap_or_else(|| fallback.to_string())
    }

    pub fn resolve_env_otlp_headers(primary_env: &str) -> Option<String> {
        [primary_env, "OTEL_EXPORTER_OTLP_TRACES_HEADERS", "OTEL_EXPORTER_OTLP_HEADERS"]
            .into_iter().find_map(|v| std::env::var(v).ok().filter(|s| !s.trim().is_empty()))
    }

    pub fn resolved_otlp_endpoint(&self) -> String {
        if let Some(ep) = self.otlp_endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) { return ep.to_string(); }
        if let Some(ep) = non_empty_env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") { return ep; }
        if let Some(ep) = non_empty_env("OTEL_EXPORTER_OTLP_ENDPOINT") {
            let base = ep.trim_end_matches('/');
            return match self.otlp_protocol {
                OtlpProtocol::Grpc => base.to_string(),
                _ if base.ends_with("/v1/traces") => base.to_string(),
                _ => format!("{base}/v1/traces"),
            };
        }
        self.otlp_protocol.default_endpoint().to_string()
    }

    pub fn validate(&self) -> Result<()> {
        if self.log_enabled { build_log_env_filter(self.log_level.as_deref(), &self.default_log_level)?; }
        if !self.otlp_sample_ratio.is_finite() || !(0.0..=1.0).contains(&self.otlp_sample_ratio) {
            return Err(SandboxError::invalid_arg(format!("otlp_sample_ratio ({}) must be a finite number in 0.0..=1.0", self.otlp_sample_ratio)));
        }
        for (k, v) in &self.otlp_headers { validate_header_kv(k, v)?; }
        if self.otlp_enabled {
            let ep = self.resolved_otlp_endpoint();
            if !(ep.starts_with("http://") || ep.starts_with("https://")) {
                return Err(SandboxError::invalid_arg(format!("otlp_endpoint '{ep}' must start with http:// or https://")));
            }
            if self.otlp_protocol == OtlpProtocol::Grpc {
                if !cfg!(feature = "otlp-grpc") {
                    return Err(SandboxError::invalid_arg("OTLP gRPC protocol is not enabled in this binary; use --otlp-protocol http-protobuf or http-json"));
                }
                if ep.starts_with("https://") {
                    return Err(SandboxError::invalid_arg("OTLP gRPC currently supports http:// endpoints (plaintext/in-cluster collector or local TLS sidecar); use --otlp-protocol http-protobuf or http-json for https:// endpoints"));
                }
            }
        }
        Ok(())
    }
}

fn validate_header_kv(raw_key: &str, raw_val: &str) -> Result<(String, String)> {
    let (key, val) = (raw_key.trim().to_ascii_lowercase(), raw_val.trim());
    if key.is_empty() { return Err(SandboxError::invalid_arg("OTLP header name cannot be empty")); }
    HeaderName::from_bytes(key.as_bytes()).map_err(|e| SandboxError::invalid_arg(format!("invalid OTLP header name '{key}': {e}")))?;
    HeaderValue::from_str(val).map_err(|e| SandboxError::invalid_arg(format!("invalid OTLP header value for '{key}': {e}")))?;
    Ok((key, val.to_string()))
}

fn parse_header_pair(pair: &str, decode_percent: bool, src: &str) -> Result<(String, String)> {
    let (k, v) = pair.split_once('=').ok_or_else(|| {
        SandboxError::invalid_arg(format!("invalid OTLP header entry in {src}: expected KEY=VALUE"))
    })?;
    let val = if decode_percent { crate::util::percent_decode_lossy(v.trim()) } else { v.trim().to_string() };
    validate_header_kv(k, &val)
}

pub fn parse_otlp_headers(cli_pairs: &[String], env_csv: Option<&str>) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    if let Some(csv) = env_csv {
        for p in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) { let (k, v) = parse_header_pair(p, true, "env")?; map.insert(k, v); }
    }
    for pair in cli_pairs { let (k, v) = parse_header_pair(pair, false, "--otlp-header")?; map.insert(k, v); }
    Ok(map)
}

fn encode_otlp_headers_csv(headers: &BTreeMap<String, String>) -> String {
    headers.iter().map(|(k, v)| format!("{k}={}", v.replace('%', "%25").replace(',', "%2C"))).collect::<Vec<_>>().join(",")
}

fn compile_env_filter_spec(spec_input: &str) -> Result<EnvFilter> {
    let level = spec_input.trim();
    if level.is_empty() { return Err(SandboxError::invalid_arg("log level cannot be empty")); }
    let spec = if level.contains(['=', ',']) { level.to_string() } else { format!("{level},{NOISY_DEP_FILTERS}") };
    EnvFilter::try_new(spec).map_err(|e| SandboxError::invalid_arg(format!("invalid log level '{level}': {e}")))
}

pub fn build_log_env_filter(explicit_level: Option<&str>, default_level: &str) -> Result<EnvFilter> {
    if let Some(explicit) = explicit_level.map(str::trim).filter(|s| !s.is_empty()) { return compile_env_filter_spec(explicit); }
    if let Some(rust_log) = non_empty_env("RUST_LOG") {
        return EnvFilter::try_new(rust_log).map_err(|e| SandboxError::invalid_arg(format!("invalid RUST_LOG filter directive: {e}")));
    }
    compile_env_filter_spec(default_level)
}

fn build_trace_env_filter() -> EnvFilter {
    non_empty_env("RSANDBOX_OTLP_FILTER").and_then(|s| EnvFilter::try_new(s).ok())
        .unwrap_or_else(|| EnvFilter::new(format!("{DEFAULT_LOG_LEVEL},{NOISY_DEP_FILTERS}")))
}

#[derive(Clone)]
struct UreqOtlpHttpClient { agent: ureq::Agent, override_headers: Vec<(String, String)> }

impl std::fmt::Debug for UreqOtlpHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.override_headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("UreqOtlpHttpClient")
            .field("override_header_keys", &keys)
            .finish()
    }
}

impl Drop for UreqOtlpHttpClient {
    fn drop(&mut self) {
        for (_, v) in &mut self.override_headers {
            v.zeroize();
        }
    }
}

impl UreqOtlpHttpClient {
    fn new(timeout: Duration, override_headers: Vec<(String, String)>) -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .redirects(0)
                .timeout_connect(timeout.min(Duration::from_secs(3)))
                .timeout(timeout)
                .build(),
            override_headers,
        }
    }
}

impl HttpClient for UreqOtlpHttpClient {
    fn send_bytes<'life0, 'async_trait>(
        &'life0 self, request: http::Request<Bytes>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<http::Response<Bytes>, HttpError>> + Send + 'async_trait>>
    where 'life0: 'async_trait, Self: 'async_trait {
        let (agent, override_headers) = (self.agent.clone(), self.override_headers.clone());
        Box::pin(async move {
            let mut req = agent.request(request.method().as_str(), &request.uri().to_string());
            for (name, val) in request.headers() { if let Ok(s) = val.to_str() { req = req.set(name.as_str(), s); } }
            for (k, v) in &override_headers { req = req.set(k, v); }
            let resp = match req.send_bytes(&request.into_body()) {
                Ok(r) | Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(Box::new(e) as HttpError),
            };
            let mut builder = http::Response::builder().status(http::StatusCode::from_u16(resp.status()).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR));
            let mut seen = HashSet::new();
            for name in resp.headers_names() {
                if seen.insert(name.to_ascii_lowercase()) && let Ok(hname) = HeaderName::from_bytes(name.as_bytes()) {
                    for val in resp.all(&name) { if let Ok(hval) = HeaderValue::from_str(val) { builder = builder.header(hname.clone(), hval); } }
                }
            }
            let mut out = Vec::new();
            let _ = resp.into_reader().take(MAX_OTLP_RESPONSE_BYTES).read_to_end(&mut out);
            builder.body(Bytes::from(out)).map_err(|e| Box::new(e) as HttpError)
        })
    }
}

fn poll_immediate<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = TaskContext::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => unreachable!("UreqOtlpHttpClient OTLP HTTP export future never yields Pending"),
    }
}

#[derive(Debug)]
struct SyncBufferingSpanProcessor { exporter: Mutex<SpanExporter>, pending: Mutex<Vec<SpanData>>, is_shutdown: AtomicBool }

impl SyncBufferingSpanProcessor {
    fn new(exporter: SpanExporter) -> Self {
        Self { exporter: Mutex::new(exporter), pending: Mutex::new(Vec::new()), is_shutdown: AtomicBool::new(false) }
    }
}

impl SpanProcessor for SyncBufferingSpanProcessor {
    fn on_start(&self, _span: &mut Span, _cx: &Context) {}
    fn on_end(&self, span: SpanData) {
        if span.span_context.is_sampled() && !self.is_shutdown.load(Ordering::Acquire)
            && let Ok(mut pending) = self.pending.lock() && pending.len() < MAX_SYNC_BUFFERED_SPANS
        { pending.push(span); }
    }
    fn force_flush(&self) -> OTelSdkResult {
        let batch = {
            let mut pending = self.pending.lock().map_err(|_| OTelSdkError::InternalFailure("SyncBufferingSpanProcessor pending mutex poison".into()))?;
            if pending.is_empty() { return Ok(()); }
            std::mem::take(&mut *pending)
        };
        let exporter = self.exporter.lock().map_err(|_| OTelSdkError::InternalFailure("SyncBufferingSpanProcessor exporter mutex poison".into()))?;
        poll_immediate(exporter.export(batch))
    }
    fn shutdown(&self) -> OTelSdkResult {
        if self.is_shutdown.swap(true, Ordering::SeqCst) { return Ok(()); }
        let flush_res = self.force_flush();
        let shut_res = self.exporter.lock()
            .map_err(|_| OTelSdkError::InternalFailure("SyncBufferingSpanProcessor exporter mutex poison at shutdown".into()))
            .and_then(|mut e| e.shutdown());
        flush_res.and(shut_res)
    }
    fn set_resource(&mut self, resource: &Resource) {
        if let Ok(mut exporter) = self.exporter.lock() { exporter.set_resource(resource); }
    }
}

pub fn build_otlp_tracer_provider(cfg: &ObservabilityConfig) -> Result<SdkTracerProvider> {
    cfg.validate()?;
    let endpoint = cfg.resolved_otlp_endpoint();
    let resource = Resource::builder().with_service_name(cfg.service_name.clone())
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION"))).build();
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(cfg.otlp_sample_ratio)));
    let builder = SdkTracerProvider::builder().with_resource(resource).with_sampler(sampler);

    match cfg.otlp_protocol {
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => {
            let proto = if cfg.otlp_protocol == OtlpProtocol::HttpProtobuf { Protocol::HttpBinary } else { Protocol::HttpJson };
            let timeout = if cfg.async_runtime { OTLP_DAEMON_EXPORT_TIMEOUT } else { OTLP_SYNC_EXPORT_TIMEOUT };
            let headers: HashMap<_, _> = cfg.otlp_headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let overrides: Vec<_> = cfg.otlp_headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let exporter = SpanExporter::builder().with_http().with_protocol(proto).with_endpoint(endpoint)
                .with_timeout(timeout).with_headers(headers).with_http_client(UreqOtlpHttpClient::new(timeout, overrides)).build()
                .map_err(|e| SandboxError::invalid_arg(format!("failed to build OTLP/HTTP span exporter: {e}")))?;
            Ok(if cfg.async_runtime { builder.with_batch_exporter(exporter).build() } else { builder.with_span_processor(SyncBufferingSpanProcessor::new(exporter)).build() })
        }
        OtlpProtocol::Grpc => {
            #[cfg(feature = "otlp-grpc")]
            {
                use opentelemetry_otlp::WithTonicConfig;
                use opentelemetry_sdk::runtime::Tokio;
                use opentelemetry_sdk::trace::{BatchConfigBuilder, span_processor_with_async_runtime::BatchSpanProcessor};
                use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};
                if tokio::runtime::Handle::try_current().is_err() {
                    return Err(SandboxError::invalid_arg("OTLP gRPC protocol requires an async daemon subcommand; use --otlp-protocol http-protobuf or http-json for synchronous CLI commands"));
                }
                let mut md = MetadataMap::new();
                for (k, v) in &cfg.otlp_headers {
                    let key = MetadataKey::<tonic::metadata::Ascii>::from_bytes(k.to_ascii_lowercase().as_bytes())
                        .map_err(|e| SandboxError::invalid_arg(format!("invalid OTLP gRPC header name '{k}': {e}")))?;
                    let val = MetadataValue::try_from(v.as_str())
                        .map_err(|e| SandboxError::invalid_arg(format!("invalid OTLP gRPC header value for '{k}': {e}")))?;
                    md.insert(key, val);
                }
                let exporter = SpanExporter::builder().with_tonic().with_endpoint(endpoint).with_timeout(OTLP_DAEMON_EXPORT_TIMEOUT).with_metadata(md).build()
                    .map_err(|e| SandboxError::invalid_arg(format!("failed to build OTLP/gRPC span exporter: {e}")))?;
                let batch_cfg = BatchConfigBuilder::default().with_max_export_timeout(OTLP_DAEMON_EXPORT_TIMEOUT).build();
                Ok(builder.with_span_processor(BatchSpanProcessor::builder(exporter, Tokio).with_batch_config(batch_cfg).build()).build())
            }
            #[cfg(not(feature = "otlp-grpc"))]
            Err(SandboxError::invalid_arg("OTLP gRPC protocol is not enabled in this binary; use --otlp-protocol http-protobuf or http-json"))
        }
    }
}

pub struct TelemetryGuard { tracer_provider: Option<SdkTracerProvider>, owns_subprocess_env: bool }

impl TelemetryGuard {
    pub fn disabled() -> Self { Self { tracer_provider: None, owns_subprocess_env: false } }
    pub fn otlp_enabled(&self) -> bool { self.tracer_provider.is_some() }
    pub fn force_flush(&self) { if let Some(ref p) = self.tracer_provider { let _ = p.force_flush(); } }
    fn shutdown_inner(&mut self) {
        if self.owns_subprocess_env {
            self.owns_subprocess_env = false;
            if let Ok(mut g) = ACTIVE_OTLP_SUBPROCESS_ENV.write() { *g = None; }
        }
        if let Some(p) = self.tracer_provider.take() { let _ = p.shutdown(); }
    }
    pub fn shutdown(mut self) { self.shutdown_inner(); }
}

impl Drop for TelemetryGuard { fn drop(&mut self) { self.shutdown_inner(); } }

pub fn init_tracing(cfg: &ObservabilityConfig) -> Result<TelemetryGuard> {
    cfg.validate()?;
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    if tracing::dispatcher::has_been_set() { return Ok(TelemetryGuard::disabled()); }
    let log_filter = cfg.log_enabled.then(|| build_log_env_filter(cfg.log_level.as_deref(), &cfg.default_log_level)).transpose()?;

    let (provider, otel_layer, pending_sub_env) = if cfg.otlp_enabled {
        let provider = build_otlp_tracer_provider(cfg)?;
        let tracer = provider.tracer(cfg.service_name.clone());
        let sub_env = (cfg.otlp_protocol != OtlpProtocol::Grpc).then(|| {
            let mut env_pairs = vec![
                ("RSANDBOX_OTLP_ENABLED".into(), "true".into()),
                ("RSANDBOX_OTLP_SAMPLE_RATIO".into(), cfg.otlp_sample_ratio.to_string()),
                ("RSANDBOX_OTLP_PROTOCOL".into(), cfg.otlp_protocol.as_env_value().into()),
                ("RSANDBOX_OTLP_ENDPOINT".into(), cfg.resolved_otlp_endpoint()),
            ];
            if !cfg.otlp_headers.is_empty() { env_pairs.push(("RSANDBOX_OTLP_HEADERS".into(), encode_otlp_headers_csv(&cfg.otlp_headers))); }
            Arc::<[(String, String)]>::from(env_pairs)
        });
        (Some(provider), Some(tracing_opentelemetry::layer().with_tracer(tracer).with_filter(build_trace_env_filter())), sub_env)
    } else { (None, None, None) };

    let (fmt_text, fmt_json) = match (log_filter, cfg.log_format) {
        (Some(f), LogFormat::Text) => (Some(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_target(true).with_ansi(false).compact().with_filter(f)), None),
        (Some(f), LogFormat::Json) => (None, Some(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_target(true).json().flatten_event(true).with_current_span(true).with_span_list(false).with_filter(f))),
        (None, _) => (None, None),
    };

    if tracing_subscriber::registry().with(otel_layer).with(fmt_text).with(fmt_json).try_init().is_err() {
        if let Some(p) = provider { let _ = p.shutdown(); }
        return Ok(TelemetryGuard::disabled());
    }
    if let Some(ref p) = provider { opentelemetry::global::set_tracer_provider(p.clone()); }
    let owns_subprocess_env = ACTIVE_OTLP_SUBPROCESS_ENV.write().map(|mut g| *g = pending_sub_env).is_ok();
    Ok(TelemetryGuard { tracer_provider: provider, owns_subprocess_env })
}

pub fn sanitize_or_generate_request_id(inbound: Option<&str>) -> String {
    if let Some(t) = inbound.map(str::trim) && !t.is_empty() && t.len() <= MAX_REQUEST_ID_LEN
        && t.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
    { return t.to_string(); }
    generate_request_id()
}

pub fn generate_request_id() -> String {
    let seq = REQUEST_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    format!("req_{:x}_{:x}_{:x}", ts_ms & 0xffff_ffff, std::process::id(), seq)
}

struct HeaderMapExtractor<'a>(&'a http::HeaderMap);
impl Extractor for HeaderMapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> { self.0.get(key).and_then(|v| v.to_str().ok()) }
    fn keys(&self) -> Vec<&str> { self.0.keys().map(|k| k.as_str()).collect() }
}

struct VecHeaderInjector<'a>(&'a mut Vec<(String, String)>);
impl Injector for VecHeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) { if !value.is_empty() { self.0.push((key.to_string(), value)); } }
}

struct EnvTraceExtractor { traceparent: Option<String>, tracestate: Option<String> }
impl Extractor for EnvTraceExtractor {
    fn get(&self, key: &str) -> Option<&str> {
        if key.eq_ignore_ascii_case("traceparent") { self.traceparent.as_deref() }
        else if key.eq_ignore_ascii_case("tracestate") { self.tracestate.as_deref() }
        else { None }
    }
    fn keys(&self) -> Vec<&str> {
        [self.traceparent.as_ref().map(|_| "traceparent"), self.tracestate.as_ref().map(|_| "tracestate")].into_iter().flatten().collect()
    }
}

pub fn extract_http_trace_context(headers: &http::HeaderMap) -> Context {
    TraceContextPropagator::new().extract_with_context(&Context::new(), &HeaderMapExtractor(headers))
}
pub fn set_span_parent_from_http(span: &tracing::Span, headers: &http::HeaderMap) { span.set_parent(extract_http_trace_context(headers)); }
pub fn inject_current_trace_headers(headers: &mut Vec<(String, String)>) {
    let cx = tracing::Span::current().context();
    TraceContextPropagator::new().inject_context(&cx, &mut VecHeaderInjector(headers));
}
pub fn current_trace_env_vars() -> Vec<(String, String)> {
    let mut pairs = Vec::with_capacity(2);
    inject_current_trace_headers(&mut pairs);
    pairs.into_iter().map(|(k, v)| (k.to_ascii_uppercase(), v)).collect()
}
pub fn current_otlp_subprocess_env() -> Option<SubprocessEnvPairs> { ACTIVE_OTLP_SUBPROCESS_ENV.read().ok().and_then(|g| g.clone()) }
pub fn set_span_parent_from_env(span: &tracing::Span) {
    if let Some(traceparent) = non_empty_env(ENV_TRACEPARENT) {
        let ex = EnvTraceExtractor { traceparent: Some(traceparent), tracestate: non_empty_env(ENV_TRACESTATE) };
        span.set_parent(TraceContextPropagator::new().extract_with_context(&Context::new(), &ex));
    }
}
pub fn env_or_generate_request_id() -> String { sanitize_or_generate_request_id(std::env::var(ENV_REQUEST_ID).ok().as_deref()) }

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn observability_config_defaults_and_validation() {
        let cfg = ObservabilityConfig::default();
        assert!(cfg.metrics_enabled && cfg.log_enabled && cfg.log_level.is_none() && cfg.default_log_level == "info" && !cfg.otlp_enabled && !cfg.async_runtime);
        assert!(cfg.validate().is_ok());

        let mut bad_ratio = cfg.clone();
        bad_ratio.otlp_sample_ratio = 1.5;
        assert!(bad_ratio.validate().is_err());

        let mut bad_scheme = cfg.clone();
        bad_scheme.otlp_enabled = true;
        bad_scheme.otlp_endpoint = Some("ftp://collector:4318/v1/traces".into());
        assert!(bad_scheme.validate().is_err());

        let mut bad_grpc = cfg;
        bad_grpc.otlp_enabled = true;
        bad_grpc.otlp_protocol = OtlpProtocol::Grpc;
        bad_grpc.otlp_endpoint = Some("https://collector:4317".into());
        assert!(bad_grpc.validate().is_err());

        let orig = BTreeMap::from([("authorization".into(), "Bearer tok".into()), ("x-multi".into(), "a,b%c".into())]);
        let encoded = encode_otlp_headers_csv(&orig);
        let parsed = parse_otlp_headers(&["X-Multi=override,val".into(), "X-Custom=val2".into()], Some(&encoded)).unwrap();
        assert_eq!((parsed["authorization"].as_str(), parsed["x-multi"].as_str(), parsed["x-custom"].as_str()), ("Bearer tok", "override,val", "val2"));
        assert_eq!(parse_otlp_headers(&[], Some(&encoded)).unwrap()["x-multi"], "a,b%c");
        assert!(parse_otlp_headers(&["bad:name=val".into()], None).is_err());
        assert!(parse_otlp_headers(&["x-bad=line1\r\nline2".into()], None).is_err());
    }

    #[test]
    fn request_id_sanitization_and_generation() {
        assert_eq!(sanitize_or_generate_request_id(Some("req-abc-123")), "req-abc-123");
        let (bad1, bad2) = (sanitize_or_generate_request_id(Some("bad\r\nid")), sanitize_or_generate_request_id(Some("")));
        assert!(bad1.starts_with("req_") && bad2.starts_with("req_") && bad1 != bad2);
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
                let (mut raw, mut buf) = (Vec::new(), [0u8; 4096]);
                let (mut content_len, mut header_end): (Option<usize>, Option<usize>) = (None, None);
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 { break; }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        for line in String::from_utf8_lossy(&raw[..pos]).lines() {
                            if let Some((k, v)) = line.split_once(':') && k.eq_ignore_ascii_case("content-length") { content_len = v.trim().parse().ok(); }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len) && raw.len() >= he + cl { break; }
                }
                let pair = match header_end {
                    Some(he) => (String::from_utf8_lossy(&raw[..he]).into_owned(), String::from_utf8_lossy(&raw[he..]).into_owned()),
                    None => (String::new(), String::from_utf8_lossy(&raw).into_owned()),
                };
                cap_clone.lock().unwrap().push(pair);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Dup: first\r\nX-Dup: second\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            }
        });

        let mut cfg = ObservabilityConfig::default();
        cfg.service_name = "rsandbox-test-svc".into();
        cfg.log_enabled = false;
        cfg.log_level = Some("warn".into());
        cfg.otlp_enabled = true;
        cfg.otlp_endpoint = Some(format!("http://{addr}/v1/traces"));
        cfg.otlp_protocol = OtlpProtocol::HttpJson;
        cfg.otlp_headers = BTreeMap::from([("x-otlp-test".into(), "ok,comma".into())]);
        let provider = build_otlp_tracer_provider(&cfg).unwrap();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("rsandbox-test-svc")).with_filter(build_trace_env_filter()))
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::sink).with_filter(EnvFilter::new("warn")));

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("sandbox.exec", request_id = "req_test_42", sandbox_id = "sbx_otlp_1", node_id = "node_alpha", lease_epoch = 7u64);
            let _enter = span.enter();
            tracing::info!("executing sandbox command");
            let mut outbound = Vec::new();
            inject_current_trace_headers(&mut outbound);
            assert!(outbound.iter().any(|(k, v)| k == "traceparent" && v.starts_with("00-")));
            assert!(!outbound.iter().any(|(k, v)| k == "tracestate" && v.is_empty()));
        });

        provider.shutdown().unwrap();
        server.join().unwrap();
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let (headers_raw, payload) = &captured[0];
        assert!(headers_raw.to_ascii_lowercase().contains("x-otlp-test: ok,comma"));
        for expected in ["rsandbox-test-svc", "sandbox.exec", "req_test_42", "sbx_otlp_1", "node_alpha"] {
            assert!(payload.contains(expected), "missing {expected}: {payload}");
        }
    }

    #[test]
    fn st05_otlp_blocks_redirects_and_redacts_secrets_in_debug_and_errors() {
        // 1) Debug output of ObservabilityConfig and UreqOtlpHttpClient must redact header values.
        let secret_val = "Bearer SUPER_SECRET_OTLP_TOKEN_987654";
        let mut cfg = ObservabilityConfig::default();
        cfg.otlp_headers.insert("authorization".into(), secret_val.into());
        cfg.otlp_headers.insert("x-api-key".into(), "TOP_SECRET_API_KEY_123".into());
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains(secret_val), "ObservabilityConfig Debug leaked secret: {cfg_dbg}");
        assert!(!cfg_dbg.contains("TOP_SECRET_API_KEY_123"), "ObservabilityConfig Debug leaked api key: {cfg_dbg}");
        assert!(cfg_dbg.contains("[REDACTED]"), "expected [REDACTED] in Debug: {cfg_dbg}");

        let client = UreqOtlpHttpClient::new(
            Duration::from_secs(2),
            vec![("x-api-key".into(), "TOP_SECRET_API_KEY_123".into())],
        );
        let client_dbg = format!("{client:?}");
        assert!(!client_dbg.contains("TOP_SECRET_API_KEY_123"), "UreqOtlpHttpClient Debug leaked secret: {client_dbg}");

        // 2) Malformed header fragment must not echo raw secret token in error message.
        let err = parse_otlp_headers(&[], Some("x-ok=1,MALFORMED_SECRET_TOKEN_XYZ")).unwrap_err();
        let err_msg = err.to_string();
        assert!(!err_msg.contains("MALFORMED_SECRET_TOKEN_XYZ"), "parse error leaked secret: {err_msg}");

        // 3) 307 Temporary Redirect must NOT be followed and must NOT leak x-api-key to target.
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hit = Arc::new(AtomicBool::new(false));
        let target_hit_clone = Arc::clone(&target_hit);
        target_listener.set_nonblocking(true).unwrap();
        let stop_target = Arc::new(AtomicBool::new(false));
        let stop_target_clone = Arc::clone(&stop_target);
        let target_srv = std::thread::spawn(move || {
            while !stop_target_clone.load(Ordering::Relaxed) {
                match target_listener.accept() {
                    Ok((mut s, _)) => {
                        target_hit_clone.store(true, Ordering::SeqCst);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let redir_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = redir_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let req = http::Request::builder()
            .method("POST")
            .uri(format!("http://{redir_addr}/v1/traces"))
            .header("content-type", "application/json")
            .body(Bytes::from_static(b"{}"))
            .unwrap();
        let resp = poll_immediate(client.send_bytes(req)).expect("307 returned directly without following");
        assert_eq!(resp.status(), http::StatusCode::TEMPORARY_REDIRECT);
        std::thread::sleep(Duration::from_millis(50));
        stop_target.store(true, Ordering::Relaxed);
        redir_srv.join().unwrap();
        target_srv.join().unwrap();
        assert!(!target_hit.load(Ordering::SeqCst), "OTLP HTTP client followed 307 redirect and leaked credentials!");
    }
}
