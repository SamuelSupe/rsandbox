use crate::config::AppContext;
use crate::crypto::{HashingReader, HashingWriter};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::import::{
    DEFAULT_OCI_MAX_UNPACKED_BYTES, HARD_CAP_OCI_MAX_UNPACKED_BYTES, OciUnpackBudget,
    ensure_fhs_skeleton, unpack_oci_layer_reader,
};
use crate::image::{
    ImageManager, ImageManifest, count_tree_stats, sha256_file, validate_identifier,
};
use crate::storage::SandboxLock;
use crate::storage::object_store::ObjectStore;
use crate::util::{
    MAX_TAR_TRAILER_BYTES, STANDARD_SYSTEM_BIN_DIRS, drain_bounded, is_forbidden_system_path,
    percent_encode,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::read::MultiGzDecoder;
use ruzstd::frame::ReadFrameHeaderError;
use ruzstd::frame_decoder::FrameDecoderError;
use ruzstd::{BlockDecodingStrategy, FrameDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

const DEFAULT_DOCKER_REGISTRY: &str = "registry-1.docker.io";
const MAX_REDIRECTS: usize = 10;
const MAX_INDEX_DEPTH: usize = 2;
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024; // 8 MiB
const MAX_CONFIG_BYTES: usize = 8 * 1024 * 1024; // 8 MiB
const MAX_TOKEN_BODY_BYTES: usize = 256 * 1024; // 256 KiB
const MAX_CONCURRENT_BLOB_DOWNLOADS: usize = 4;
const MAX_OCI_ENV_ENTRIES: usize = 256;
const MAX_OCI_ENV_TOTAL_BYTES: usize = 64 * 1024;
const DEFAULT_BLOB_CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
const DEFAULT_PULL_DEADLINE: Duration = Duration::from_secs(900); // 15 min overall cap
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(120);

const ACCEPT_MANIFEST_HEADERS: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciReference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl OciReference {
    /// Parses an OCI / Docker image reference (optionally prefixed with `oci://` or `docker://`):
    /// - `oci://python:3.12-slim` -> `registry-1.docker.io` / `library/python` : `3.12-slim`
    /// - `astral/uv:0.6-alpine` -> `registry-1.docker.io` / `astral/uv` : `0.6-alpine`
    /// - `ghcr.io/org/tool:v1.2@sha256:...` -> `ghcr.io` / `org/tool` : `v1.2` @ `sha256:...`
    /// - `localhost:5000/app:dev` -> `localhost:5000` / `app` : `dev`
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SandboxError::invalid_arg("OCI image reference cannot be empty"));
        }
        if trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('\\')
        {
            return Err(SandboxError::invalid_arg(format!(
                "invalid OCI image reference '{trimmed}': contains whitespace, control, or query characters"
            )));
        }

        let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
            match scheme.to_ascii_lowercase().as_str() {
                "oci" | "docker" => rest,
                other => {
                    return Err(SandboxError::invalid_arg(format!(
                        "unsupported OCI reference scheme '{other}://' in '{trimmed}' (use 'oci://' or omit scheme; pass --insecure-http for plain HTTP registries)"
                    )));
                }
            }
        } else {
            trimmed
        };

        let without_scheme = without_scheme.trim_start_matches('/');
        if without_scheme.is_empty() {
            return Err(SandboxError::invalid_arg(format!(
                "invalid OCI image reference '{trimmed}'"
            )));
        }

        let (before_digest, digest) = if let Some((left, right)) = without_scheme.split_once('@') {
            let norm_digest = normalize_sha256_digest(right)?;
            (left, Some(norm_digest))
        } else {
            (without_scheme, None)
        };

        let (raw_registry, repo_and_tag) = match before_digest.split_once('/') {
            Some((first, rest))
                if !rest.is_empty()
                    && (first.eq_ignore_ascii_case("localhost")
                        || first.contains('.')
                        || first.contains(':')) =>
            {
                (Some(first), rest)
            }
            _ => (None, before_digest),
        };

        let registry = match raw_registry {
            Some(host) => normalize_registry_host(host)?,
            None => DEFAULT_DOCKER_REGISTRY.to_string(),
        };

        let (raw_repo, tag) = if let Some((repo_part, tag_part)) = repo_and_tag.rsplit_once(':') {
            if tag_part.contains('/') {
                return Err(SandboxError::invalid_arg(format!(
                    "invalid OCI image reference '{trimmed}': malformed tag"
                )));
            }
            validate_oci_tag(tag_part)?;
            (repo_part, Some(tag_part.to_string()))
        } else {
            (repo_and_tag, None)
        };

        let mut repository = raw_repo.to_string();
        if registry == DEFAULT_DOCKER_REGISTRY && !repository.contains('/') {
            repository = format!("library/{repository}");
        }
        validate_oci_repository(&repository)?;

        let final_tag = if tag.is_none() && digest.is_none() {
            Some("latest".to_string())
        } else {
            tag
        };

        Ok(Self {
            registry,
            repository,
            tag: final_tag,
            digest,
        })
    }

    pub fn manifest_ref(&self) -> &str {
        if let Some(ref d) = self.digest {
            d.as_str()
        } else if let Some(ref t) = self.tag {
            t.as_str()
        } else {
            "latest"
        }
    }

    pub fn canonical_string(&self) -> String {
        let mut s = format!("{}/{}", self.registry, self.repository);
        if let Some(ref t) = self.tag {
            s.push(':');
            s.push_str(t);
        }
        if let Some(ref d) = self.digest {
            s.push('@');
            s.push_str(d);
        }
        s
    }
}

/// Derives a deterministic, human-friendly local `rsandbox` image identifier from an `OciReference`
/// guaranteed to pass `validate_identifier` (`[A-Za-z0-9_-]{1,64}`).
pub fn derive_local_image_name(reference: &OciReference) -> String {
    let short_repo = if reference.registry == DEFAULT_DOCKER_REGISTRY {
        reference
            .repository
            .strip_prefix("library/")
            .unwrap_or(&reference.repository)
    } else {
        reference.repository.as_str()
    };

    let suffix = if let Some(ref t) = reference.tag {
        t.as_str()
    } else if let Some(ref d) = reference.digest {
        d.strip_prefix("sha256:")
            .map(|h| &h[..12.min(h.len())])
            .unwrap_or("digest")
    } else {
        "latest"
    };

    let raw = format!("{short_repo}-{suffix}");
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' || ch == '/' || ch == ':' {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    while out.starts_with('-') || out.starts_with('_') {
        out.remove(0);
    }
    while out.ends_with('-') || out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        out = "oci-image".to_string();
    }
    if out.len() > 64 {
        let hash_hex = hex::encode(Sha256::digest(reference.canonical_string().as_bytes()));
        out.truncate(55);
        while out.ends_with('-') || out.ends_with('_') {
            out.pop();
        }
        if out.is_empty() {
            out = "oci".to_string();
        }
        out.push('_');
        out.push_str(&hash_hex[..8]);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciPlatform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

impl OciPlatform {
    pub fn default_linux_host() -> Self {
        let (arch, variant) = match std::env::consts::ARCH {
            "x86_64" => ("amd64", None),
            "aarch64" => ("arm64", None),
            "arm" => ("arm", Some("v7".to_string())),
            "riscv64" => ("riscv64", None),
            "s390x" => ("s390x", None),
            "powerpc64" => ("ppc64le", None),
            other => (other, None),
        };
        Self {
            os: "linux".to_string(),
            architecture: arch.to_string(),
            variant,
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let parts: Vec<&str> = raw.trim().split('/').collect();
        if !(2..=3).contains(&parts.len()) || parts.iter().any(|p| p.trim().is_empty()) {
            return Err(SandboxError::invalid_arg(format!(
                "invalid OCI platform '{raw}': expected 'os/arch' or 'os/arch/variant' (e.g. 'linux/amd64', 'linux/arm64')"
            )));
        }
        let os = parts[0].trim().to_ascii_lowercase();
        let arch = normalize_oci_arch(parts[1].trim());
        let variant = parts.get(2).map(|v| v.trim().to_ascii_lowercase());
        Ok(Self {
            os,
            architecture: arch,
            variant,
        })
    }

    pub fn display_string(&self) -> String {
        match &self.variant {
            Some(v) => format!("{}/{}/{}", self.os, self.architecture, v),
            None => format!("{}/{}", self.os, self.architecture),
        }
    }

    /// Scores how well `candidate` matches `self` (higher is better; `None` means incompatible).
    /// Exact matches (`None == None` or `v8 == v8`) score higher than variant fallbacks so e.g.
    /// `linux/amd64` is preferred over `linux/amd64/v3` (which requires AVX2).
    fn match_score(&self, candidate: &OciDescriptorPlatform) -> Option<u8> {
        if !candidate.os.eq_ignore_ascii_case(&self.os) {
            return None;
        }
        if normalize_oci_arch(&candidate.architecture) != self.architecture {
            return None;
        }
        let cand_var = candidate
            .variant
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase);
        match (&self.variant, &cand_var) {
            (Some(want), Some(have)) if want == have => Some(3),
            (None, None) => Some(3),
            (None, Some(have)) if self.architecture == "arm64" && have == "v8" => Some(2),
            (Some(want), None) if self.architecture == "arm64" && want == "v8" => Some(2),
            // Only fall back to arbitrary non-matching variant when caller requested no variant
            // AND no exact match exists (e.g. single arm/v6 entry).
            (None, Some(_)) => Some(1),
            _ => None,
        }
    }
}

fn normalize_oci_arch(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "amd64".to_string(),
        "aarch64" | "arm64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

pub fn oci_arch_to_rust_arch(oci_arch: &str) -> String {
    match oci_arch.to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => "x86_64".to_string(),
        "arm64" | "aarch64" => "aarch64".to_string(),
        other => other.to_string(),
    }
}

#[derive(Clone)]
pub struct OciPullOptions {
    pub reference: String,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub registry_token: Option<Zeroizing<String>>,
    pub auth_file: Option<PathBuf>,
    pub use_docker_config: bool,
    pub insecure_http: bool,
    pub max_unpacked_bytes: u64,
    pub use_blob_cache: bool,
    /// Optional external shared blob cache directory (e.g. Controller-side bounded blob cache when
    /// staging unpacked rootfs inside a per-pull `TempDir`).
    pub shared_blob_cache_dir: Option<PathBuf>,
    /// Optional overall wall-clock pull deadline (defaults to 15 minutes).
    pub pull_timeout: Option<Duration>,
    pub force: bool,
}

impl Default for OciPullOptions {
    fn default() -> Self {
        Self {
            reference: String::new(),
            name: None,
            platform: None,
            username: None,
            password: None,
            registry_token: None,
            auth_file: None,
            use_docker_config: true,
            insecure_http: false,
            max_unpacked_bytes: DEFAULT_OCI_MAX_UNPACKED_BYTES,
            use_blob_cache: true,
            shared_blob_cache_dir: None,
            pull_timeout: None,
            force: false,
        }
    }
}

impl fmt::Debug for OciPullOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciPullOptions")
            .field("reference", &self.reference)
            .field("name", &self.name)
            .field("platform", &self.platform)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "registry_token",
                &self.registry_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auth_file", &self.auth_file)
            .field("use_docker_config", &self.use_docker_config)
            .field("insecure_http", &self.insecure_http)
            .field("max_unpacked_bytes", &self.max_unpacked_bytes)
            .field("use_blob_cache", &self.use_blob_cache)
            .field("shared_blob_cache_dir", &self.shared_blob_cache_dir)
            .field("pull_timeout", &self.pull_timeout)
            .field("force", &self.force)
            .finish()
    }
}

/// Structured progress events emitted during `pull_oci_image_with_progress`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum OciPullProgress {
    Resolving {
        reference: String,
        local_name: String,
        platform: String,
    },
    ManifestResolved {
        digest: String,
        layer_count: usize,
        cached_layers: usize,
        to_download_layers: usize,
    },
    Layer {
        index: usize,
        total: usize,
        digest: String,
        status: String,
    },
    Publishing {
        local_name: String,
        file_count: usize,
        total_bytes: u64,
    },
}

/// Pulls an OCI / Docker image directly from a remote registry without Docker daemon,
/// verifies manifests, config, compressed layer blobs and uncompressed `diff_id`s,
/// applies all layers rootlessly (handling usrmerge symlinks, OCI whiteouts, multi-member gzip,
/// multi-frame/skippable zstd, raw tar), and atomically stages & publishes the flattened image.
pub fn pull_oci_image(
    ctx: &AppContext,
    opts: &OciPullOptions,
    store: Option<&dyn ObjectStore>,
) -> Result<ImageManifest> {
    pull_oci_image_with_progress(ctx, opts, store, None::<&fn(OciPullProgress)>)
}

/// Same as [`pull_oci_image`], while emitting structured [`OciPullProgress`] callbacks at each phase.
pub fn pull_oci_image_with_progress<F>(
    ctx: &AppContext,
    opts: &OciPullOptions,
    store: Option<&dyn ObjectStore>,
    on_progress: Option<&F>,
) -> Result<ImageManifest>
where
    F: Fn(OciPullProgress) + Send + Sync,
{
    let started = Instant::now();
    let reference = OciReference::parse(&opts.reference)?;
    let local_name = match &opts.name {
        Some(n) => {
            validate_identifier(n, "image name")?;
            n.clone()
        }
        None => derive_local_image_name(&reference),
    };
    let platform = match &opts.platform {
        Some(p) => OciPlatform::parse(p)?,
        None => OciPlatform::default_linux_host(),
    };
    if opts.max_unpacked_bytes == 0 || opts.max_unpacked_bytes > HARD_CAP_OCI_MAX_UNPACKED_BYTES {
        return Err(SandboxError::invalid_arg(format!(
            "max_unpacked_bytes must be between 1 and {HARD_CAP_OCI_MAX_UNPACKED_BYTES} bytes"
        )));
    }

    // Fast pre-flight existence check BEFORE contacting remote registries when `--force` is false
    // (the locked check inside `stage_and_publish` remains the authoritative race guard).
    if !opts.force {
        if ImageManager::image_dir(ctx, &local_name)?.exists() {
            return Err(SandboxError::new(
                ErrorCode::ImageAlreadyExists,
                format!("image '{local_name}' already exists (pass --force to overwrite)"),
            ));
        }
        if let Some(st) = store
            && st.head(&format!("images/{local_name}/manifest.json"))?.is_some()
        {
            return Err(SandboxError::new(
                ErrorCode::ImageAlreadyExists,
                format!(
                    "image '{local_name}' already exists in remote object store (pass --force to overwrite)"
                ),
            ));
        }
    }

    let deadline = started
        .checked_add(opts.pull_timeout.unwrap_or(DEFAULT_PULL_DEADLINE))
        .unwrap_or(started + DEFAULT_PULL_DEADLINE);

    let span = tracing::info_span!(
        "rsandbox.image.oci_pull",
        image = %local_name,
        reference = %reference.canonical_string(),
        platform = %platform.display_string()
    );
    let _enter = span.enter();

    if let Some(cb) = on_progress {
        cb(OciPullProgress::Resolving {
            reference: reference.canonical_string(),
            local_name: local_name.clone(),
            platform: platform.display_string(),
        });
    }

    let result = pull_oci_image_inner(
        ctx,
        opts,
        &reference,
        &local_name,
        &platform,
        deadline,
        store,
        on_progress,
    );
    let elapsed_secs = started.elapsed().as_secs_f64();
    let label = if result.is_ok() { "ok" } else { "error" };
    metrics::counter!("rsandbox_oci_image_pulls_total", "result" => label).increment(1);
    metrics::histogram!("rsandbox_oci_pull_duration_seconds").record(elapsed_secs);
    result
}

#[allow(clippy::too_many_arguments)]
fn pull_oci_image_inner<F>(
    ctx: &AppContext,
    opts: &OciPullOptions,
    reference: &OciReference,
    local_name: &str,
    platform: &OciPlatform,
    deadline: Instant,
    store: Option<&dyn ObjectStore>,
    on_progress: Option<&F>,
) -> Result<ImageManifest>
where
    F: Fn(OciPullProgress) + Send + Sync,
{
    let creds = resolve_registry_credentials(&reference.registry, opts)?;
    let client = OciRegistryClient::new(
        reference.registry.clone(),
        creds,
        opts.insecure_http,
        opts.use_docker_config,
        deadline,
    )?;

    // 1) Resolve Manifest (handling single manifests, Image Index, Manifest List, & nested Indexes)
    let (manifest_digest, image_manifest) =
        client.fetch_image_manifest(reference, platform, 0)?;
    if image_manifest.layers.is_empty() {
        return Err(SandboxError::new(
            ErrorCode::RegistryError,
            format!(
                "OCI manifest for '{}' contains no filesystem layers",
                reference.canonical_string()
            ),
        ));
    }

    // 2) Fetch & SHA-256 verify OCI Image Config blob (OS/Arch, Env, WorkingDir, diff_ids)
    let config_digest = normalize_sha256_digest(&image_manifest.config.digest)?;
    let config_bytes = client.fetch_blob_bytes(
        &reference.repository,
        &config_digest,
        MAX_CONFIG_BYTES,
    )?;
    let img_config: OciImageConfigBlob = serde_json::from_slice(&config_bytes).map_err(|e| {
        SandboxError::new(
            ErrorCode::RegistryError,
            format!("invalid OCI image config JSON: {e}"),
        )
    })?;

    // Validate single-manifest OS/architecture against requested platform (prevents pulling e.g.
    // windows/amd64 or wrong-arch images silently when the registry returned a non-index manifest).
    if let Some(ref cfg_os) = img_config.os
        && !cfg_os.trim().is_empty()
        && !cfg_os.eq_ignore_ascii_case(&platform.os)
    {
        return Err(SandboxError::new(
            ErrorCode::UnsupportedPlatform,
            format!(
                "OCI image '{}' targets OS '{}' which does not match requested platform '{}'",
                reference.canonical_string(),
                cfg_os,
                platform.display_string()
            ),
        ));
    }
    if let Some(ref cfg_arch) = img_config.architecture
        && !cfg_arch.trim().is_empty()
        && normalize_oci_arch(cfg_arch) != platform.architecture
    {
        return Err(SandboxError::new(
            ErrorCode::UnsupportedPlatform,
            format!(
                "OCI image '{}' targets architecture '{}' which does not match requested platform '{}'",
                reference.canonical_string(),
                cfg_arch,
                platform.display_string()
            ),
        ));
    }

    // Fail closed if `rootfs.diff_ids` is missing or mismatched with manifest layer count.
    let rootfs_cfg = img_config.rootfs.as_ref().ok_or_else(|| {
        SandboxError::new(
            ErrorCode::RegistryError,
            format!(
                "OCI image config for '{}' is missing required 'rootfs.diff_ids'",
                reference.canonical_string()
            ),
        )
    })?;
    if let Some(ref rtype) = rootfs_cfg.rootfs_type
        && !rtype.is_empty()
        && rtype != "layers"
    {
        return Err(SandboxError::new(
            ErrorCode::RegistryError,
            format!("unsupported OCI rootfs.type '{rtype}' (expected 'layers')"),
        ));
    }
    if rootfs_cfg.diff_ids.len() != image_manifest.layers.len() {
        return Err(SandboxError::new(
            ErrorCode::RegistryError,
            format!(
                "OCI image config diff_ids count ({}) does not match manifest layer count ({})",
                rootfs_cfg.diff_ids.len(),
                image_manifest.layers.len()
            ),
        ));
    }
    let diff_ids: Vec<String> = rootfs_cfg
        .diff_ids
        .iter()
        .map(|d| normalize_sha256_digest(d))
        .collect::<Result<Vec<_>>>()?;

    let default_env = sanitize_oci_env(
        img_config
            .config
            .as_ref()
            .and_then(|c| c.env.as_deref())
            .unwrap_or(&[]),
    );
    let oci_workdir = img_config
        .config
        .as_ref()
        .and_then(|c| c.working_dir.as_deref())
        .map(str::trim)
        .filter(|w| !w.is_empty() && w.starts_with('/') && !w.contains('\0'))
        .map(str::to_string);
    let effective_arch = img_config
        .architecture
        .as_deref()
        .filter(|a| !a.trim().is_empty())
        .map(oci_arch_to_rust_arch)
        .unwrap_or_else(|| oci_arch_to_rust_arch(&platform.architecture));

    // 3) Stage & publish atomically (leaves existing image untouched on any error!)
    let blob_cache_dir = opts
        .shared_blob_cache_dir
        .clone()
        .unwrap_or_else(|| ctx.images_dir().join(".oci_blobs").join("sha256"));
    let single_blob_cap = opts.max_unpacked_bytes;
    let canonical_ref = reference.canonical_string();
    let platform_str = platform.display_string();

    let manifest = ImageManager::stage_and_publish(ctx, local_name, opts.force, store, |rootfs| {
        let ephemeral_dir = tempfile::Builder::new()
            .prefix(".oci_layers_")
            .tempdir_in(ctx.images_dir())?;
        let cache_lock = if opts.use_blob_cache {
            fs::create_dir_all(&blob_cache_dir)?;
            Some(SandboxLock::shared(&blob_cache_dir.join(".cache.lock"))?)
        } else {
            None
        };

        let total_layers = image_manifest.layers.len();
        let mut layer_digests: Vec<(String, String)> = Vec::with_capacity(total_layers);
        let mut unique_to_download: Vec<String> = Vec::new();
        let mut seen_unique: HashSet<String> = HashSet::new();
        let mut cached_digests: HashSet<String> = HashSet::new();
        for layer in &image_manifest.layers {
            let norm = normalize_sha256_digest(&layer.digest)?;
            let hex_only = norm.strip_prefix("sha256:").unwrap_or(&norm).to_string();
            layer_digests.push((norm.clone(), layer.media_type.clone()));
            if seen_unique.insert(norm.clone()) {
                let cached = blob_cache_dir.join(&hex_only);
                let hit = opts.use_blob_cache
                    && cached.is_file()
                    && sha256_file(&cached).ok().as_deref() == Some(hex_only.as_str());
                if hit {
                    touch_file_mtime(&cached);
                    cached_digests.insert(norm);
                    metrics::counter!("rsandbox_oci_blob_cache_total", "result" => "hit")
                        .increment(1);
                } else {
                    if opts.use_blob_cache && cached.exists() {
                        let _ = fs::remove_file(&cached);
                    }
                    metrics::counter!("rsandbox_oci_blob_cache_total", "result" => "miss")
                        .increment(1);
                    unique_to_download.push(norm);
                }
            }
        }

        if let Some(cb) = on_progress {
            let cached_count = layer_digests
                .iter()
                .filter(|(d, _)| cached_digests.contains(d))
                .count();
            cb(OciPullProgress::ManifestResolved {
                digest: manifest_digest.clone(),
                layer_count: total_layers,
                cached_layers: cached_count,
                to_download_layers: unique_to_download.len(),
            });
            for (idx, (norm_digest, _)) in layer_digests.iter().enumerate() {
                if cached_digests.contains(norm_digest) {
                    cb(OciPullProgress::Layer {
                        index: idx,
                        total: total_layers,
                        digest: norm_digest.clone(),
                        status: "cached".to_string(),
                    });
                }
            }
        }

        let digest_first_index: HashMap<String, usize> = {
            let mut map = HashMap::new();
            for (idx, (d, _)) in layer_digests.iter().enumerate() {
                map.entry(d.clone()).or_insert(idx);
            }
            map
        };

        // 4) Download missing unique blobs concurrently (up to MAX_CONCURRENT_BLOB_DOWNLOADS)
        let downloaded_paths = download_blobs_parallel(
            &client,
            &reference.repository,
            &unique_to_download,
            if opts.use_blob_cache {
                &blob_cache_dir
            } else {
                ephemeral_dir.path()
            },
            opts.use_blob_cache,
            single_blob_cap,
            total_layers,
            &digest_first_index,
            on_progress,
        )?;

        // 5) Apply layers strictly in order 0..N with cumulative decompression budget + diff_id check
        let mut budget = OciUnpackBudget::new(opts.max_unpacked_bytes);
        let mut used_cache_hexes: HashSet<String> = HashSet::new();
        for (idx, (norm_digest, media_type)) in layer_digests.iter().enumerate() {
            check_pull_deadline(deadline)?;
            if let Some(cb) = on_progress {
                cb(OciPullProgress::Layer {
                    index: idx,
                    total: total_layers,
                    digest: norm_digest.clone(),
                    status: "unpacking".to_string(),
                });
            }
            let hex_only = norm_digest.strip_prefix("sha256:").unwrap_or(norm_digest);
            used_cache_hexes.insert(hex_only.to_string());
            let blob_path = if let Some(p) = downloaded_paths.get(norm_digest) {
                p.clone()
            } else {
                blob_cache_dir.join(hex_only)
            };
            apply_oci_layer_blob(&blob_path, media_type, &diff_ids[idx], rootfs, &mut budget)?;
            if let Some(cb) = on_progress {
                cb(OciPullProgress::Layer {
                    index: idx,
                    total: total_layers,
                    digest: norm_digest.clone(),
                    status: "unpacked".to_string(),
                });
            }
        }

        drop(cache_lock);
        ensure_fhs_skeleton(rootfs)?;

        // Prune blob cache only if we can acquire an exclusive nonblocking lock (never disrupts
        // concurrent pulls holding the shared cache lock).
        if opts.use_blob_cache
            && let Ok(_excl) = SandboxLock::exclusive_nonblock(
                &blob_cache_dir.join(".cache.lock"),
                "oci-blob-cache",
            )
        {
            let _ =
                prune_blob_cache(&blob_cache_dir, DEFAULT_BLOB_CACHE_MAX_BYTES, &used_cache_hexes);
        }

        let (file_count, total_bytes) = count_tree_stats(rootfs);
        if let Some(cb) = on_progress {
            cb(OciPullProgress::Publishing {
                local_name: local_name.to_string(),
                file_count,
                total_bytes,
            });
        }
        tracing::info!(
            image = %local_name,
            oci_reference = %canonical_ref,
            oci_digest = %manifest_digest,
            platform = %platform_str,
            layers = layer_digests.len(),
            downloaded_blobs = unique_to_download.len(),
            file_count,
            total_bytes,
            "pulled and unpacked OCI image"
        );

        let mut manifest = ImageManifest::new(
            local_name.to_string(),
            effective_arch,
            format!("oci://{canonical_ref}"),
            file_count,
            total_bytes,
        );
        manifest.oci_reference = Some(canonical_ref);
        manifest.oci_digest = Some(manifest_digest);
        manifest.oci_platform = Some(platform_str);
        manifest.default_env = default_env;
        manifest.oci_workdir = oci_workdir;
        Ok(manifest)
    })?;

    Ok(manifest)
}

fn check_pull_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(SandboxError::new(
            ErrorCode::ExecTimeout,
            "OCI image pull exceeded overall deadline",
        ));
    }
    Ok(())
}

fn touch_file_mtime(path: &Path) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_modified(SystemTime::now());
    }
}

#[allow(clippy::too_many_arguments)]
fn download_blobs_parallel<F>(
    client: &OciRegistryClient,
    repository: &str,
    digests: &[String],
    dest_dir: &Path,
    persist_in_cache: bool,
    max_blob_bytes: u64,
    total_layers: usize,
    digest_first_index: &HashMap<String, usize>,
    on_progress: Option<&F>,
) -> Result<HashMap<String, PathBuf>>
where
    F: Fn(OciPullProgress) + Send + Sync,
{
    if digests.is_empty() {
        return Ok(HashMap::new());
    }
    let worker_count = digests.len().min(MAX_CONCURRENT_BLOB_DOWNLOADS);
    let queue = Mutex::new(digests.to_vec());
    let results: Mutex<HashMap<String, PathBuf>> = Mutex::new(HashMap::new());
    let first_error: Mutex<Option<SandboxError>> = Mutex::new(None);

    std::thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| loop {
                if first_error.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                    break;
                }
                let next_digest = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop()
                };
                let Some(digest) = next_digest else {
                    break;
                };
                let layer_idx = digest_first_index.get(&digest).copied().unwrap_or(0);
                if let Some(cb) = on_progress {
                    cb(OciPullProgress::Layer {
                        index: layer_idx,
                        total: total_layers,
                        digest: digest.clone(),
                        status: "downloading".to_string(),
                    });
                }
                match client.download_blob_to_dir(
                    repository,
                    &digest,
                    dest_dir,
                    persist_in_cache,
                    max_blob_bytes,
                ) {
                    Ok(path) => {
                        if let Some(cb) = on_progress {
                            cb(OciPullProgress::Layer {
                                index: layer_idx,
                                total: total_layers,
                                digest: digest.clone(),
                                status: "downloaded".to_string(),
                            });
                        }
                        results
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(digest, path);
                    }
                    Err(err) => {
                        let mut slot = first_error.lock().unwrap_or_else(|e| e.into_inner());
                        if slot.is_none() {
                            *slot = Some(err);
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_error.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    Ok(results.into_inner().unwrap_or_else(|e| e.into_inner()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LayerCompression {
    Gzip,
    Zstd,
    Tar,
}

fn detect_layer_compression(media_type: &str, magic: &[u8]) -> Result<LayerCompression> {
    if magic.len() >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok(LayerCompression::Gzip);
    }
    // Standard Zstd frame magic (0xFD2FB528 LE) OR Zstd skippable frame magic (0x184D2A50..=5F LE)
    let is_zstd_magic = magic.len() >= 4
        && (magic[0..4] == [0x28, 0xb5, 0x2f, 0xfd]
            || ((magic[0] & 0xF0) == 0x50 && magic[1..4] == [0x2A, 0x4D, 0x18]));
    if is_zstd_magic {
        return Ok(LayerCompression::Zstd);
    }
    let mt = media_type.to_ascii_lowercase();
    if mt.contains("zstd") {
        return Ok(LayerCompression::Zstd);
    }
    if mt.contains("gzip") || mt.ends_with("+gz") {
        return Ok(LayerCompression::Gzip);
    }
    if mt.contains("tar") || mt.is_empty() {
        return Ok(LayerCompression::Tar);
    }
    Err(SandboxError::new(
        ErrorCode::RegistryError,
        format!("unsupported OCI layer mediaType '{media_type}'"),
    ))
}

fn unpack_and_hash_layer<R: Read>(
    reader: R,
    dest_rootfs: &Path,
    budget: &mut OciUnpackBudget,
) -> Result<String> {
    let mut hr = HashingReader::new(reader);
    unpack_oci_layer_reader(&mut hr, dest_rootfs, budget)?;
    // Strictly bound trailing drain after tar EOF (prevents trailing decompression bombs).
    let trailer_cap = budget.remaining_bytes().min(MAX_TAR_TRAILER_BYTES);
    let drained = drain_bounded(&mut hr, trailer_cap, "OCI layer")?;
    budget.bytes_used = budget.bytes_used.saturating_add(drained);
    let (_, hex) = hr.finalize_hex();
    Ok(hex)
}

fn apply_oci_layer_blob(
    blob_path: &Path,
    media_type: &str,
    expected_diff_id: &str,
    dest_rootfs: &Path,
    budget: &mut OciUnpackBudget,
) -> Result<()> {
    let f = fs::File::open(blob_path)?;
    let mut br = BufReader::with_capacity(64 * 1024, f);
    let magic: Vec<u8> = {
        let peek = br.fill_buf()?;
        peek[..peek.len().min(4)].to_vec()
    };
    let comp = detect_layer_compression(media_type, &magic)?;

    let computed_diff_hex = match comp {
        LayerCompression::Gzip => {
            unpack_and_hash_layer(MultiGzDecoder::new(br), dest_rootfs, budget)?
        }
        LayerCompression::Zstd => {
            unpack_and_hash_layer(MultiFrameZstdReader::new(br), dest_rootfs, budget)?
        }
        LayerCompression::Tar => unpack_and_hash_layer(br, dest_rootfs, budget)?,
    };

    let actual = format!("sha256:{computed_diff_hex}");
    if actual != expected_diff_id {
        return Err(SandboxError::new(
            ErrorCode::RegistryError,
            format!(
                "OCI layer uncompressed diff_id mismatch: expected {expected_diff_id}, got {actual}"
            ),
        ));
    }
    Ok(())
}

/// Pure-Rust multi-frame Zstandard reader supporting concatenated frames and skippable frames
/// (required for `zstd:chunked` / BuildKit / Podman OCI image layers).
struct MultiFrameZstdReader<R: BufRead> {
    source: R,
    decoder: FrameDecoder,
    frame_active: bool,
}

impl<R: BufRead> MultiFrameZstdReader<R> {
    fn new(source: R) -> Self {
        Self {
            source,
            decoder: FrameDecoder::new(),
            frame_active: false,
        }
    }
}

impl<R: BufRead> Read for MultiFrameZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.frame_active {
                if self.source.fill_buf()?.is_empty() {
                    return Ok(0);
                }
                match self.decoder.reset(&mut self.source) {
                    Ok(()) => {
                        self.frame_active = true;
                    }
                    Err(FrameDecoderError::ReadFrameHeaderError(
                        ReadFrameHeaderError::SkipFrame { length, .. },
                    )) => {
                        let skipped = io::copy(
                            &mut (&mut self.source).take(u64::from(length)),
                            &mut io::sink(),
                        )?;
                        if skipped < u64::from(length) {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated zstd skippable frame",
                            ));
                        }
                        continue;
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("zstd frame header error: {e}"),
                        ));
                    }
                }
            }

            if self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                let finished = self
                    .decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBytes(64 * 1024))
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("zstd decode error: {e}"),
                        )
                    })?;
                if !finished
                    && self.decoder.can_collect() == 0
                    && !self.decoder.is_finished()
                    && self.source.fill_buf()?.is_empty()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated zstd frame before end-of-frame block",
                    ));
                }
            }

            let n = self.decoder.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            if self.decoder.is_finished() {
                self.frame_active = false;
                continue;
            }
            // Valid 0-byte zstd block (e.g. empty raw/RLE block): continue decoding next block.
        }
    }
}

fn prune_blob_cache(cache_dir: &Path, max_bytes: u64, keep_hexes: &HashSet<String>) -> Result<()> {
    let mut entries: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    let mut total: u64 = 0;
    for entry in fs::read_dir(cache_dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if fname.starts_with('.') {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let len = meta.len();
        total = total.saturating_add(len);
        if !keep_hexes.contains(&fname) {
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            entries.push((path, len, mtime));
        }
    }
    if total <= max_bytes {
        return Ok(());
    }
    entries.sort_by_key(|(_, _, mtime)| *mtime);
    for (path, len, _) in entries {
        if total <= max_bytes {
            break;
        }
        if fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(len);
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// OCI Registry Credentials & Docker config.json lookup
// -----------------------------------------------------------------------------

#[derive(Clone, Default)]
struct RegistryCredentials {
    basic_auth: Option<(String, Zeroizing<String>)>,
    static_bearer: Option<Zeroizing<String>>,
    creds_helper_hint: Option<String>,
}

fn resolve_registry_credentials(registry: &str, opts: &OciPullOptions) -> Result<RegistryCredentials> {
    if let Some(ref token) = opts.registry_token {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Ok(RegistryCredentials {
                basic_auth: None,
                static_bearer: Some(Zeroizing::new(trimmed.to_string())),
                creds_helper_hint: None,
            });
        }
    }
    if opts.username.is_some() || opts.password.is_some() {
        let user = opts.username.clone().unwrap_or_default();
        let pass = opts
            .password
            .clone()
            .unwrap_or_else(|| Zeroizing::new(String::new()));
        return Ok(RegistryCredentials {
            basic_auth: Some((user, pass)),
            static_bearer: None,
            creds_helper_hint: None,
        });
    }

    // Explicit `--auth-file` always takes effect (even with `--no-docker-config`) and fails fast
    // if missing or malformed!
    if let Some(ref explicit_path) = opts.auth_file {
        if !explicit_path.is_file() {
            return Err(SandboxError::new(
                ErrorCode::FileNotFound,
                format!("OCI --auth-file '{}' does not exist", explicit_path.display()),
            ));
        }
        return Ok(
            load_credentials_from_docker_config(explicit_path, registry, true)?
                .unwrap_or_default(),
        );
    }

    if !opts.use_docker_config {
        return Ok(RegistryCredentials::default());
    }

    let mut fallback_hint: Option<String> = None;
    for path in docker_config_candidate_paths() {
        if !path.is_file() {
            continue;
        }
        if let Some(creds) = load_credentials_from_docker_config(&path, registry, false)? {
            if creds.basic_auth.is_some() || creds.static_bearer.is_some() {
                return Ok(creds);
            }
            if fallback_hint.is_none() {
                fallback_hint = creds.creds_helper_hint;
            }
        }
    }
    Ok(RegistryCredentials {
        basic_auth: None,
        static_bearer: None,
        creds_helper_hint: fallback_hint,
    })
}

fn docker_config_candidate_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(dc) = std::env::var("DOCKER_CONFIG")
        && !dc.trim().is_empty()
    {
        out.push(PathBuf::from(dc).join("config.json"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        out.push(PathBuf::from(home).join(".docker").join("config.json"));
    }
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        out.push(PathBuf::from(xdg).join("containers").join("auth.json"));
    }
    out
}

#[derive(Deserialize)]
struct DockerConfigFile {
    #[serde(default)]
    auths: HashMap<String, DockerAuthEntry>,
    #[serde(default, rename = "credsStore")]
    creds_store: Option<String>,
    #[serde(default, rename = "credHelpers")]
    cred_helpers: HashMap<String, String>,
}

#[derive(Deserialize)]
struct DockerAuthEntry {
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    identitytoken: Option<String>,
}

fn load_credentials_from_docker_config(
    path: &Path,
    target_registry: &str,
    strict: bool,
) -> Result<Option<RegistryCredentials>> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if strict => {
            return Err(SandboxError::io(
                format!("read OCI auth file '{}'", path.display()),
                e,
            ));
        }
        Err(_) => return Ok(None),
    };
    let parsed: DockerConfigFile = match serde_json::from_str(&raw) {
        Ok(cfg) => cfg,
        Err(e) if strict => {
            return Err(SandboxError::invalid_arg(format!(
                "invalid OCI auth file '{}': {e}",
                path.display()
            )));
        }
        Err(_) => return Ok(None),
    };

    for (raw_key, entry) in &parsed.auths {
        if !docker_config_key_matches_registry(raw_key, target_registry) {
            continue;
        }
        if let Some(ref b64) = entry.auth
            && !b64.trim().is_empty()
            && let Ok(decoded_bytes) = BASE64.decode(b64.trim())
            && let Ok(decoded) = String::from_utf8(decoded_bytes)
        {
            let decoded = Zeroizing::new(decoded);
            if let Some((user, pass)) = decoded.split_once(':') {
                return Ok(Some(RegistryCredentials {
                    basic_auth: Some((user.to_string(), Zeroizing::new(pass.to_string()))),
                    static_bearer: None,
                    creds_helper_hint: None,
                }));
            }
        }
        if let Some(ref tok) = entry.identitytoken
            && !tok.trim().is_empty()
        {
            return Ok(Some(RegistryCredentials {
                basic_auth: None,
                static_bearer: Some(Zeroizing::new(tok.trim().to_string())),
                creds_helper_hint: None,
            }));
        }
    }

    // Never implicitly spawn external `docker-credential-*` host binaries; surface a clear hint on 401.
    // Per Docker spec, an explicit empty string `""` in `credHelpers` disables helper delegation.
    let helper = parsed
        .cred_helpers
        .iter()
        .find(|(k, _)| docker_config_key_matches_registry(k, target_registry))
        .and_then(|(_, v)| {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        })
        .or_else(|| {
            parsed
                .creds_store
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    if let Some(h) = helper {
        return Ok(Some(RegistryCredentials {
            basic_auth: None,
            static_bearer: None,
            creds_helper_hint: Some(h),
        }));
    }
    Ok(None)
}

fn docker_config_key_matches_registry(raw_key: &str, target_registry: &str) -> bool {
    let trimmed = raw_key.trim();
    let lower = trimmed.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let host = stripped.split('/').next().unwrap_or("");
    let norm_key = normalize_registry_host(host).ok();
    let norm_target = normalize_registry_host(target_registry).ok();
    norm_key.is_some() && norm_key == norm_target
}

// -----------------------------------------------------------------------------
// OCI Distribution v2 HTTP Client (Bearer negotiation + Safe Redirects)
// -----------------------------------------------------------------------------

struct AuthState {
    bearer: Option<Zeroizing<String>>,
    use_basic_on_v2: bool,
    generation: u64,
}

struct OciRegistryClient {
    agent: ureq::Agent,
    registry: String,
    scheme: &'static str,
    creds: RegistryCredentials,
    insecure_http: bool,
    use_docker_config: bool,
    deadline: Instant,
    auth: Mutex<AuthState>,
    refresh_lock: Mutex<()>,
}

impl OciRegistryClient {
    fn new(
        registry: String,
        creds: RegistryCredentials,
        insecure_http: bool,
        use_docker_config: bool,
        deadline: Instant,
    ) -> Result<Self> {
        let scheme = if insecure_http { "http" } else { "https" };
        let initial_bearer = creds.static_bearer.clone();
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout_read(READ_TIMEOUT)
            .redirects(0)
            .user_agent(concat!("rsandbox/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Self {
            agent,
            registry,
            scheme,
            creds,
            insecure_http,
            use_docker_config,
            deadline,
            auth: Mutex::new(AuthState {
                bearer: initial_bearer,
                use_basic_on_v2: false,
                generation: 0,
            }),
            refresh_lock: Mutex::new(()),
        })
    }

    fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.registry)
    }

    fn fetch_image_manifest(
        &self,
        reference: &OciReference,
        platform: &OciPlatform,
        depth: usize,
    ) -> Result<(String, OciImageManifest)> {
        self.fetch_manifest_by_ref(
            reference,
            reference.manifest_ref(),
            reference.digest.as_deref(),
            platform,
            depth,
        )
    }

    fn fetch_manifest_by_ref(
        &self,
        reference: &OciReference,
        manifest_ref: &str,
        expected_digest: Option<&str>,
        platform: &OciPlatform,
        depth: usize,
    ) -> Result<(String, OciImageManifest)> {
        if depth > MAX_INDEX_DEPTH {
            return Err(SandboxError::new(
                ErrorCode::RegistryError,
                format!(
                    "OCI image index nesting exceeded maximum depth ({MAX_INDEX_DEPTH}) for '{}'",
                    reference.canonical_string()
                ),
            ));
        }
        let url = format!(
            "{}/v2/{}/manifests/{}",
            self.base_url(),
            reference.repository,
            manifest_ref
        );
        let (body, content_type, header_digest) =
            self.get_bytes_with_auth(&url, ACCEPT_MANIFEST_HEADERS, MAX_MANIFEST_BYTES)?;

        let computed_digest = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
        if let Some(pinned) = expected_digest
            && computed_digest != pinned
        {
            return Err(SandboxError::new(
                ErrorCode::RegistryError,
                format!(
                    "OCI manifest digest mismatch for '{}': expected {pinned}, got {computed_digest}",
                    reference.canonical_string()
                ),
            ));
        }

        let probe: OciManifestProbe = serde_json::from_slice(&body).map_err(|e| {
            SandboxError::new(
                ErrorCode::RegistryError,
                format!("invalid OCI manifest JSON: {e}"),
            )
        })?;

        let is_index = probe.manifests.is_some()
            || content_type.contains("manifest.list")
            || content_type.contains("image.index");
        if is_index {
            let index: OciImageIndex = serde_json::from_slice(&body).map_err(|e| {
                SandboxError::new(
                    ErrorCode::RegistryError,
                    format!("invalid OCI image index JSON: {e}"),
                )
            })?;
            let selected = select_platform_descriptor(&index, platform, reference)?;
            let selected_digest = normalize_sha256_digest(&selected.digest)?;
            return self.fetch_manifest_by_ref(
                reference,
                &selected_digest,
                Some(&selected_digest),
                platform,
                depth + 1,
            );
        }

        let manifest: OciImageManifest = serde_json::from_slice(&body).map_err(|e| {
            SandboxError::new(
                ErrorCode::RegistryError,
                format!("invalid OCI manifest JSON: {e}"),
            )
        })?;
        let final_digest = header_digest
            .and_then(|d| normalize_sha256_digest(&d).ok())
            .filter(|d| *d == computed_digest)
            .unwrap_or(computed_digest);
        Ok((final_digest, manifest))
    }

    fn fetch_blob_bytes(
        &self,
        repository: &str,
        expected_digest: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let url = format!("{}/v2/{repository}/blobs/{expected_digest}", self.base_url());
        let (bytes, _, _) = self.get_bytes_with_auth(&url, "*/*", max_bytes)?;
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        if actual != expected_digest {
            return Err(SandboxError::new(
                ErrorCode::RegistryError,
                format!("OCI blob digest mismatch: expected {expected_digest}, got {actual}"),
            ));
        }
        Ok(bytes)
    }

    fn download_blob_to_dir(
        &self,
        repository: &str,
        expected_digest: &str,
        dest_dir: &Path,
        persist_in_cache: bool,
        max_blob_bytes: u64,
    ) -> Result<PathBuf> {
        let hex_only = expected_digest
            .strip_prefix("sha256:")
            .unwrap_or(expected_digest);
        let url = format!("{}/v2/{repository}/blobs/{expected_digest}", self.base_url());

        let mut last_err = None;
        for attempt in 0..=2usize {
            check_pull_deadline(self.deadline)?;
            let resp = self.send_authed_get(&url, "*/*")?;
            let tmp = tempfile::Builder::new()
                .prefix(&format!(".blob_{}_", &hex_only[..12.min(hex_only.len())]))
                .tempfile_in(dest_dir)?;

            let copy_res: Result<String> = (|| {
                let file = tmp.as_file();
                let bw = BufWriter::with_capacity(64 * 1024, file);
                let mut hw = HashingWriter::new(bw);
                let mut reader = resp.into_reader();
                let mut buf = [0u8; 64 * 1024];
                let mut copied: u64 = 0;
                loop {
                    check_pull_deadline(self.deadline)?;
                    let n = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                            return Err(SandboxError::new(
                                ErrorCode::ExecTimeout,
                                format!("timed out streaming OCI blob {expected_digest}: {e}"),
                            ));
                        }
                        Err(e) => {
                            return Err(SandboxError::new(
                                ErrorCode::RegistryError,
                                format!("network read failed streaming OCI blob {expected_digest}: {e}"),
                            ));
                        }
                    };
                    copied = copied.saturating_add(n as u64);
                    if copied > max_blob_bytes {
                        return Err(SandboxError::invalid_arg(format!(
                            "OCI layer blob {expected_digest} exceeds maximum allowed size ({max_blob_bytes} bytes)"
                        )));
                    }
                    hw.write_all(&buf[..n])?;
                }
                hw.flush()?;
                let (_, _, hex) = hw.into_inner_and_hex();
                Ok(hex)
            })();

            match copy_res {
                Ok(actual_hex) => {
                    let actual_digest = format!("sha256:{actual_hex}");
                    if actual_digest != expected_digest {
                        return Err(SandboxError::new(
                            ErrorCode::RegistryError,
                            format!(
                                "OCI layer blob integrity failure: expected {expected_digest}, got {actual_digest}"
                            ),
                        ));
                    }
                    let target = dest_dir.join(hex_only);
                    if persist_in_cache {
                        match tmp.persist(&target) {
                            Ok(_) => return Ok(target),
                            Err(e) => {
                                if target.is_file()
                                    && sha256_file(&target).ok().as_deref() == Some(hex_only)
                                {
                                    return Ok(target);
                                }
                                return Err(SandboxError::io("persist OCI blob to cache", e.error));
                            }
                        }
                    } else {
                        let (_file, kept_path) = tmp
                            .keep()
                            .map_err(|e| SandboxError::io("keep temp blob", e.error))?;
                        return Ok(kept_path);
                    }
                }
                Err(e) if e.code == ErrorCode::RegistryError && attempt < 2 => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            SandboxError::new(ErrorCode::RegistryError, "OCI blob download failed")
        }))
    }

    fn get_bytes_with_auth(
        &self,
        url: &str,
        accept: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, String, Option<String>)> {
        let resp = self.send_authed_get(url, accept)?;
        let content_type = resp
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let digest_hdr = resp.header("docker-content-digest").map(str::to_string);
        let mut buf = Vec::new();
        let mut limited = resp.into_reader().take((max_bytes as u64).saturating_add(1));
        limited.read_to_end(&mut buf).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                SandboxError::new(
                    ErrorCode::ExecTimeout,
                    format!("timed out reading registry response from '{url}': {e}"),
                )
            } else {
                SandboxError::new(
                    ErrorCode::RegistryError,
                    format!("failed reading registry response from '{url}': {e}"),
                )
            }
        })?;
        if buf.len() > max_bytes {
            return Err(SandboxError::new(
                ErrorCode::RegistryError,
                format!("registry response from '{url}' exceeded {max_bytes} byte limit"),
            ));
        }
        Ok((buf, content_type, digest_hdr))
    }

    fn send_authed_get(&self, url: &str, accept: &str) -> Result<ureq::Response> {
        let mut auth_refreshed = false;
        let mut transient_retries = 0usize;
        loop {
            check_pull_deadline(self.deadline)?;
            let (auth_header, seen_gen) = self.current_auth_header();
            let outcome = match self.send_get_following_redirects(
                url,
                accept,
                auth_header.as_deref().map(String::as_str),
            ) {
                Ok(r) => r,
                Err(e) if e.code == ErrorCode::RegistryError && transient_retries < 2 => {
                    transient_retries += 1;
                    std::thread::sleep(Duration::from_millis(400 * transient_retries as u64));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let status = outcome.status();
            if (200..300).contains(&status) {
                return Ok(outcome);
            }
            if status == 401 && !auth_refreshed {
                auth_refreshed = true;
                let www_headers: Vec<&str> = outcome.all("www-authenticate");
                let bearer_challenge = www_headers
                    .iter()
                    .find_map(|h| parse_www_authenticate_bearer(h));
                let has_basic_challenge = www_headers
                    .iter()
                    .any(|h| has_www_authenticate_basic(h));

                // Coordinate token refresh across parallel download threads via `refresh_lock`
                // and `generation` so expired tokens never cause a 4-thread thundering herd!
                let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
                let cur_gen = self.auth.lock().unwrap_or_else(|e| e.into_inner()).generation;
                if cur_gen != seen_gen {
                    continue;
                }

                if let Some(challenge) = bearer_challenge {
                    let token = self.exchange_bearer_token(&challenge)?;
                    let mut st = self.auth.lock().unwrap_or_else(|e| e.into_inner());
                    st.bearer = Some(token);
                    st.use_basic_on_v2 = false;
                    st.generation = st.generation.wrapping_add(1);
                    continue;
                }
                if (has_basic_challenge || www_headers.is_empty()) && self.creds.basic_auth.is_some()
                {
                    let mut st = self.auth.lock().unwrap_or_else(|e| e.into_inner());
                    if !st.use_basic_on_v2 || st.bearer.is_some() {
                        st.bearer = None;
                        st.use_basic_on_v2 = true;
                        st.generation = st.generation.wrapping_add(1);
                        continue;
                    }
                }
            }
            if matches!(status, 429 | 500 | 502 | 503 | 504) && transient_retries < 2 {
                transient_retries += 1;
                std::thread::sleep(Duration::from_millis(500 * transient_retries as u64));
                continue;
            }
            return Err(map_registry_http_error(
                status,
                url,
                self.creds.creds_helper_hint.as_deref(),
                self.use_docker_config,
            ));
        }
    }

    fn current_auth_header(&self) -> (Option<Zeroizing<String>>, u64) {
        let st = self.auth.lock().unwrap_or_else(|e| e.into_inner());
        let hdr = if let Some(ref tok) = st.bearer {
            Some(Zeroizing::new(format!("Bearer {}", tok.as_str())))
        } else if st.use_basic_on_v2
            && let Some((ref user, ref pass)) = self.creds.basic_auth
        {
            let raw = Zeroizing::new(format!("{user}:{}", pass.as_str()));
            let encoded = BASE64.encode(raw.as_bytes());
            Some(Zeroizing::new(format!("Basic {encoded}")))
        } else {
            None
        };
        (hdr, st.generation)
    }

    fn exchange_bearer_token(&self, challenge: &BearerChallenge) -> Result<Zeroizing<String>> {
        enforce_https_unless_insecure(&challenge.realm, self.insecure_http)?;
        let mut token_url = challenge.realm.clone();
        let mut has_query = token_url.contains('?');
        if let Some(ref svc) = challenge.service {
            token_url.push(if has_query { '&' } else { '?' });
            has_query = true;
            token_url.push_str("service=");
            token_url.push_str(&percent_encode(svc, true));
        }
        if let Some(ref scope) = challenge.scope {
            token_url.push(if has_query { '&' } else { '?' });
            token_url.push_str("scope=");
            token_url.push_str(&percent_encode(scope, true));
        }

        let auth_for_token_endpoint = if let Some((ref user, ref pass)) = self.creds.basic_auth {
            let raw = Zeroizing::new(format!("{user}:{}", pass.as_str()));
            Some(Zeroizing::new(format!("Basic {}", BASE64.encode(raw.as_bytes()))))
        } else {
            self.creds
                .static_bearer
                .as_ref()
                .map(|tok| Zeroizing::new(format!("Bearer {}", tok.as_str())))
        };
        let resp = self.send_get_following_redirects(
            &token_url,
            "application/json",
            auth_for_token_endpoint.as_deref().map(String::as_str),
        )?;
        let status = resp.status();
        if !(200..300).contains(&status) {
            return Err(map_registry_http_error(
                status,
                &challenge.realm,
                self.creds.creds_helper_hint.as_deref(),
                self.use_docker_config,
            ));
        }
        let buf = crate::util::read_bounded_bytes(
            resp.into_reader(),
            MAX_TOKEN_BODY_BYTES,
            "registry token endpoint response",
        )
        .map_err(|e| {
            if e.code == ErrorCode::InvalidArgument {
                SandboxError::new(ErrorCode::RegistryError, e.message)
            } else {
                e
            }
        })?;
        let parsed: BearerTokenResponse = serde_json::from_slice(&buf).map_err(|e| {
            SandboxError::new(
                ErrorCode::RegistryError,
                format!("invalid registry bearer token JSON: {e}"),
            )
        })?;
        let token = parsed
            .token
            .or(parsed.access_token)
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::RegistryError,
                    "registry token endpoint returned empty token",
                )
            })?;
        Ok(Zeroizing::new(token))
    }

    /// Executes an HTTP GET following up to `MAX_REDIRECTS` redirects while:
    /// - Stripping `Authorization` whenever redirecting to a different `(scheme, host, port)` origin
    ///   (prevents leaking private registry PATs / Basic Auth to S3/CDN blob URLs);
    /// - Rejecting plain HTTP / HTTPS->HTTP downgrades unless `insecure_http` is enabled.
    fn send_get_following_redirects(
        &self,
        initial_url: &str,
        accept: &str,
        auth_header: Option<&str>,
    ) -> Result<ureq::Response> {
        check_pull_deadline(self.deadline)?;
        enforce_https_unless_insecure(initial_url, self.insecure_http)?;
        let initial_origin = parse_url_origin(initial_url)?;
        let mut current_url = initial_url.to_string();

        for _ in 0..=MAX_REDIRECTS {
            check_pull_deadline(self.deadline)?;
            let current_origin = parse_url_origin(&current_url)?;
            let same_origin = current_origin == initial_origin;
            let mut req = self.agent.get(&current_url).set("Accept", accept);
            if same_origin
                && let Some(auth) = auth_header
            {
                req = req.set("Authorization", auth);
            }
            let resp = match req.call() {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(ureq::Error::Transport(t)) => {
                    let is_timeout = matches!(
                        t.kind(),
                        ureq::ErrorKind::Io
                    ) && t
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("timed out");
                    let code = if is_timeout {
                        ErrorCode::ExecTimeout
                    } else {
                        ErrorCode::RegistryError
                    };
                    return Err(SandboxError::new(
                        code,
                        format!("registry request to '{current_url}' failed: {t}"),
                    ));
                }
            };
            if matches!(resp.status(), 301 | 302 | 303 | 307 | 308) {
                let Some(loc) = resp.header("location") else {
                    return Err(SandboxError::new(
                        ErrorCode::RegistryError,
                        format!("registry returned HTTP {} without Location header", resp.status()),
                    ));
                };
                let next_url = resolve_redirect_url(&current_url, loc)?;
                enforce_https_unless_insecure(&next_url, self.insecure_http)?;
                current_url = next_url;
                continue;
            }
            return Ok(resp);
        }
        Err(SandboxError::new(
            ErrorCode::RegistryError,
            format!("registry exceeded maximum redirects ({MAX_REDIRECTS})"),
        ))
    }
}

fn map_registry_http_error(
    status: u16,
    url: &str,
    creds_helper: Option<&str>,
    use_docker_config: bool,
) -> SandboxError {
    match status {
        404 => SandboxError::new(
            ErrorCode::ImageNotFound,
            format!("OCI image or blob not found at '{url}' (HTTP 404)"),
        ),
        401 | 403 => {
            let hint = match creds_helper {
                Some(helper) => format!(
                    "; Docker config delegates auth to external helper '{helper}' (not executed by rsandbox for security) — pass --username/--password-stdin, RSANDBOX_OCI_USERNAME/RSANDBOX_OCI_PASSWORD, or --registry-token"
                ),
                None if use_docker_config => "; pass --username/--password-stdin, --registry-token, or configure ~/.docker/config.json".to_string(),
                None => "; pass registry credentials (username/password or registry_token)".to_string(),
            };
            SandboxError::new(
                ErrorCode::RegistryError,
                format!("registry authentication failed at '{url}' (HTTP {status}){hint}"),
            )
        }
        other => SandboxError::new(
            ErrorCode::RegistryError,
            format!("registry request to '{url}' failed with HTTP {other}"),
        ),
    }
}

// -----------------------------------------------------------------------------
// OCI JSON Models & Platform Selection
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct OciManifestProbe {
    #[serde(default)]
    manifests: Option<Vec<serde_json::Value>>,
}

#[derive(Deserialize)]
struct OciImageIndex {
    #[serde(default)]
    manifests: Vec<OciIndexDescriptor>,
}

#[derive(Deserialize)]
struct OciIndexDescriptor {
    #[serde(default, rename = "mediaType")]
    media_type: String,
    digest: String,
    #[serde(default)]
    platform: Option<OciDescriptorPlatform>,
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Deserialize)]
struct OciDescriptorPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    variant: Option<String>,
}

#[derive(Deserialize)]
struct OciImageManifest {
    config: OciBlobDescriptor,
    #[serde(default)]
    layers: Vec<OciBlobDescriptor>,
}

#[derive(Deserialize)]
struct OciBlobDescriptor {
    #[serde(default, rename = "mediaType")]
    media_type: String,
    digest: String,
}

#[derive(Deserialize)]
struct OciImageConfigBlob {
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    architecture: Option<String>,
    #[serde(default)]
    config: Option<OciContainerConfig>,
    #[serde(default)]
    rootfs: Option<OciRootfsConfig>,
}

#[derive(Deserialize)]
struct OciContainerConfig {
    #[serde(default, rename = "Env")]
    env: Option<Vec<String>>,
    #[serde(default, rename = "WorkingDir")]
    working_dir: Option<String>,
}

#[derive(Deserialize)]
struct OciRootfsConfig {
    #[serde(default, rename = "type")]
    rootfs_type: Option<String>,
    #[serde(default)]
    diff_ids: Vec<String>,
}

#[derive(Deserialize)]
struct BearerTokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

fn is_image_manifest_media_type(mt: &str) -> bool {
    if mt.is_empty() {
        return true;
    }
    let lower = mt.to_ascii_lowercase();
    lower.contains("image.manifest")
        || lower.contains("distribution.manifest")
        || lower.contains("image.index")
}

fn select_platform_descriptor<'a>(
    index: &'a OciImageIndex,
    target: &OciPlatform,
    reference: &OciReference,
) -> Result<&'a OciIndexDescriptor> {
    let mut available: Vec<String> = Vec::new();
    let mut best: Option<(u8, &'a OciIndexDescriptor)> = None;
    for desc in &index.manifests {
        if !is_image_manifest_media_type(&desc.media_type) {
            continue;
        }
        if desc
            .annotations
            .get("vnd.docker.reference.type")
            .is_some_and(|v| v == "attestation-manifest")
        {
            continue;
        }
        let Some(ref plat) = desc.platform else {
            continue;
        };
        if plat.os.is_empty()
            || plat.os.eq_ignore_ascii_case("unknown")
            || plat.architecture.is_empty()
            || plat.architecture.eq_ignore_ascii_case("unknown")
        {
            continue;
        }
        let label = match &plat.variant {
            Some(v) if !v.is_empty() => format!("{}/{}/{}", plat.os, plat.architecture, v),
            _ => format!("{}/{}", plat.os, plat.architecture),
        };
        available.push(label);
        if let Some(score) = target.match_score(plat)
            && best.is_none_or(|(best_score, _)| score > best_score)
        {
            best = Some((score, desc));
        }
    }
    best.map(|(_, d)| d).ok_or_else(|| {
        SandboxError::new(
            ErrorCode::UnsupportedPlatform,
            format!(
                "OCI image '{}' does not publish a manifest for platform '{}' (available: [{}])",
                reference.canonical_string(),
                target.display_string(),
                available.join(", ")
            ),
        )
    })
}

// -----------------------------------------------------------------------------
// Validation, URL/Origin, Challenge Parser & Env Sanitization Helpers
// -----------------------------------------------------------------------------

/// Filters untrusted OCI `config.Env` entries, stripping dynamic-linker/shell-hook injection
/// variables, proxy overrides, and internal `RSANDBOX_*` keys, and sanitizing/deduplicating `PATH`.
pub fn sanitize_oci_env(raw_env: &[String]) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut total_bytes = 0usize;
    for entry in raw_env {
        let Some((k, v)) = entry.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty()
            || key.contains('\0')
            || key.contains('=')
            || v.contains('\0')
            || is_forbidden_oci_env_key(key)
        {
            continue;
        }
        let normalized_val = if key == "PATH" {
            let mut dirs = safe_readonly_path_dirs(v);
            for std_dir in STANDARD_SYSTEM_BIN_DIRS {
                if !dirs.iter().any(|d| d == std_dir) {
                    dirs.push((*std_dir).to_string());
                }
            }
            dirs.join(":")
        } else {
            v.to_string()
        };
        if !out.contains_key(key) && out.len() >= MAX_OCI_ENV_ENTRIES {
            continue;
        }
        let prev_bytes = out
            .get(key)
            .map(|old| key.len().saturating_add(old.len()))
            .unwrap_or(0);
        let new_bytes = key.len().saturating_add(normalized_val.len());
        let next_total = total_bytes
            .saturating_sub(prev_bytes)
            .saturating_add(new_bytes);
        if next_total > MAX_OCI_ENV_TOTAL_BYTES {
            continue;
        }
        total_bytes = next_total;
        out.insert(key.to_string(), normalized_val);
    }
    out
}

/// Extracts safe, read-only absolute system directories from a colon-separated `PATH` value,
/// rejecting relative segments, `..`, and writable/pseudo-fs locations (`/workspace`, `/tmp`, `/data`, etc.).
pub fn safe_readonly_path_dirs(path_env: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in path_env.split(':') {
        let trimmed = raw.trim();
        let norm = if trimmed == "/" {
            "/"
        } else {
            trimmed.trim_end_matches('/')
        };
        if !norm.starts_with('/')
            || norm.contains('\0')
            || norm.split('/').any(|seg| seg == ".." || seg == ".")
            || is_forbidden_system_path(norm)
        {
            continue;
        }
        if !out.iter().any(|existing| existing == norm) {
            out.push(norm.to_string());
        }
    }
    out
}

/// Merges sanitized image default environment variables with explicit user-provided env vars.
/// Image `PATH` is sanitized to read-only system dirs and combined with the standard sandbox `PATH`;
/// explicit user env vars always take precedence.
pub fn merge_safe_oci_env(
    image_default_env: &BTreeMap<String, String>,
    user_env: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::new();
    for (k, v) in image_default_env {
        let key = k.trim();
        if key.is_empty()
            || key.contains('\0')
            || key.contains('=')
            || v.contains('\0')
            || is_forbidden_oci_env_key(key)
        {
            continue;
        }
        if key == "PATH" {
            let mut dirs = safe_readonly_path_dirs(v);
            for std_dir in STANDARD_SYSTEM_BIN_DIRS {
                if !dirs.iter().any(|d| d == std_dir) {
                    dirs.push((*std_dir).to_string());
                }
            }
            if !dirs.is_empty() {
                merged.insert("PATH".to_string(), dirs.join(":"));
            }
        } else {
            merged.insert(key.to_string(), v.clone());
        }
    }
    for (k, v) in user_env {
        merged.insert(k, v);
    }
    merged
}

/// Strict superset of `is_forbidden_cli_bound_env_key`: strips all dynamic-linker, TLS engine,
/// shell/interpreter startup hook, proxy, and internal sandbox variables from untrusted OCI configs.
pub(crate) fn is_forbidden_oci_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("RSANDBOX_")
        || upper.starts_with("RSANDBOXD_")
        || matches!(
            upper.as_str(),
            "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "FTP_PROXY"
                | "SANDBOX_ID"
                | "OPENSSL_CONF"
                | "OPENSSL_ENGINES"
                | "OPENSSL_MODULES"
                | "GCONV_PATH"
                | "LOCPATH"
                | "HOSTALIASES"
                | "BASH_ENV"
                | "ENV"
                | "PYTHONSTARTUP"
                | "NODE_OPTIONS"
                | "GIT_SSH_COMMAND"
        )
}

fn normalize_sha256_digest(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let Some(hex_part) = trimmed.strip_prefix("sha256:") else {
        return Err(SandboxError::invalid_arg(format!(
            "unsupported OCI digest '{trimmed}': expected 'sha256:<64-hex>'"
        )));
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SandboxError::invalid_arg(format!(
            "invalid OCI sha256 digest '{trimmed}'"
        )));
    }
    Ok(format!("sha256:{}", hex_part.to_ascii_lowercase()))
}

fn normalize_registry_host(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.contains('/')
        || lower.contains('\\')
        || lower.contains('@')
        || lower.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SandboxError::invalid_arg(format!(
            "invalid OCI registry host '{raw}'"
        )));
    }
    // Validate optional port syntax and normalize explicit default `:443`.
    let normalized = if let Some(bracketed) = lower.strip_prefix('[') {
        let Some((host, tail)) = bracketed.split_once(']') else {
            return Err(SandboxError::invalid_arg(format!(
                "invalid IPv6 OCI registry host '{raw}'"
            )));
        };
        if host.is_empty() {
            return Err(SandboxError::invalid_arg(format!(
                "invalid IPv6 OCI registry host '{raw}'"
            )));
        }
        if tail.is_empty() {
            format!("[{host}]")
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let port: u16 = port_str.parse().map_err(|_| {
                SandboxError::invalid_arg(format!("invalid port in OCI registry host '{raw}'"))
            })?;
            if port == 443 {
                format!("[{host}]")
            } else {
                format!("[{host}]:{port}")
            }
        } else {
            return Err(SandboxError::invalid_arg(format!(
                "invalid IPv6 OCI registry host '{raw}'"
            )));
        }
    } else if let Some((host, port_str)) = lower.rsplit_once(':') {
        if host.is_empty() {
            return Err(SandboxError::invalid_arg(format!(
                "invalid OCI registry host '{raw}'"
            )));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            SandboxError::invalid_arg(format!("invalid port in OCI registry host '{raw}'"))
        })?;
        if port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        }
    } else {
        lower
    };

    match normalized.as_str() {
        "docker.io" | "index.docker.io" | "registry.hub.docker.com" => {
            Ok(DEFAULT_DOCKER_REGISTRY.to_string())
        }
        _ => Ok(normalized),
    }
}

fn validate_oci_repository(repo: &str) -> Result<()> {
    if repo.is_empty() || repo.len() > 256 || repo.starts_with('/') || repo.ends_with('/') {
        return Err(SandboxError::invalid_arg(format!(
            "invalid OCI repository path '{repo}'"
        )));
    }
    for seg in repo.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
            })
        {
            return Err(SandboxError::invalid_arg(format!(
                "invalid OCI repository segment '{seg}' in '{repo}'"
            )));
        }
    }
    Ok(())
}

fn validate_oci_tag(tag: &str) -> Result<()> {
    if tag.is_empty()
        || tag.len() > 128
        || tag.starts_with('.')
        || tag.starts_with('-')
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(SandboxError::invalid_arg(format!(
            "invalid OCI image tag '{tag}'"
        )));
    }
    Ok(())
}

fn has_ascii_prefix_ignore_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn enforce_https_unless_insecure(url: &str, insecure_http: bool) -> Result<()> {
    if has_ascii_prefix_ignore_case(url, "https://") {
        return Ok(());
    }
    if has_ascii_prefix_ignore_case(url, "http://") {
        if insecure_http {
            return Ok(());
        }
        return Err(SandboxError::invalid_arg(format!(
            "refusing plain HTTP registry URL '{url}' without --insecure-http"
        )));
    }
    Err(SandboxError::invalid_arg(format!(
        "unsupported URL scheme in '{url}'"
    )))
}

#[derive(Debug, PartialEq, Eq)]
struct UrlOrigin {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_url_origin(url: &str) -> Result<UrlOrigin> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        SandboxError::new(ErrorCode::RegistryError, format!("malformed URL '{url}'"))
    })?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "https" => 443,
        "http" => 80,
        _ => {
            return Err(SandboxError::new(
                ErrorCode::RegistryError,
                format!("unsupported URL scheme '{scheme_lower}'"),
            ));
        }
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
        let (h, tail) = bracketed.split_once(']').ok_or_else(|| {
            SandboxError::new(ErrorCode::RegistryError, format!("malformed IPv6 URL '{url}'"))
        })?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| {
                SandboxError::new(ErrorCode::RegistryError, format!("invalid port in '{url}'"))
            })?
        } else {
            default_port
        };
        (h.to_ascii_lowercase(), port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            SandboxError::new(ErrorCode::RegistryError, format!("invalid port in '{url}'"))
        })?;
        (h.to_ascii_lowercase(), port)
    } else {
        (host_port.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() {
        return Err(SandboxError::new(
            ErrorCode::RegistryError,
            format!("missing host in URL '{url}'"),
        ));
    }
    Ok(UrlOrigin {
        scheme: scheme_lower,
        host,
        port,
    })
}

fn resolve_redirect_url(base_url: &str, location: &str) -> Result<String> {
    let loc = location.trim();
    if has_ascii_prefix_ignore_case(loc, "https://") || has_ascii_prefix_ignore_case(loc, "http://")
    {
        return Ok(loc.to_string());
    }
    let origin = parse_url_origin(base_url)?;
    let origin_prefix = if (origin.scheme == "https" && origin.port == 443)
        || (origin.scheme == "http" && origin.port == 80)
    {
        if origin.host.contains(':') {
            format!("{}://[{}]", origin.scheme, origin.host)
        } else {
            format!("{}://{}", origin.scheme, origin.host)
        }
    } else if origin.host.contains(':') {
        format!("{}://[{}]:{}", origin.scheme, origin.host, origin.port)
    } else {
        format!("{}://{}:{}", origin.scheme, origin.host, origin.port)
    };
    if let Some(scheme_rel) = loc.strip_prefix("//") {
        return Ok(format!("{}://{scheme_rel}", origin.scheme));
    }
    if loc.starts_with('/') {
        return Ok(format!("{origin_prefix}{loc}"));
    }
    let path_end = base_url.find(['?', '#']).unwrap_or(base_url.len());
    let base_no_query = &base_url[..path_end];
    if loc.starts_with('?') {
        return Ok(format!("{base_no_query}{loc}"));
    }
    let dir_prefix = match base_no_query.rfind('/') {
        Some(idx) if idx >= origin_prefix.len() => &base_no_query[..=idx],
        _ => return Ok(format!("{origin_prefix}/{loc}")),
    };
    Ok(format!("{dir_prefix}{loc}"))
}

#[derive(Debug, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

/// Tokenizes an RFC 7235 `WWW-Authenticate` header (supporting multiple comma-separated challenges
/// in a single header without matching inside quoted strings) and returns the first `Bearer` challenge.
fn parse_www_authenticate_bearer(header: &str) -> Option<BearerChallenge> {
    for (scheme, params) in parse_www_authenticate_challenges(header) {
        if scheme.eq_ignore_ascii_case("bearer") {
            let mut realm = None;
            let mut service = None;
            let mut scope = None;
            for (k, v) in params {
                match k.as_str() {
                    "realm" => realm = Some(v),
                    "service" => service = Some(v),
                    "scope" => scope = Some(v),
                    _ => {}
                }
            }
            if let Some(realm) = realm.filter(|r| !r.is_empty()) {
                return Some(BearerChallenge {
                    realm,
                    service,
                    scope,
                });
            }
        }
    }
    None
}

fn has_www_authenticate_basic(header: &str) -> bool {
    parse_www_authenticate_challenges(header)
        .iter()
        .any(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
}

fn parse_www_authenticate_challenges(header: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let bytes = header.as_bytes();
    let mut i = 0usize;

    let skip_ws_commas = |idx: &mut usize| {
        while *idx < bytes.len()
            && (bytes[*idx].is_ascii_whitespace() || bytes[*idx] == b',')
        {
            *idx += 1;
        }
    };

    while i < bytes.len() {
        skip_ws_commas(&mut i);
        if i >= bytes.len() {
            break;
        }
        // Read auth scheme token (stops at whitespace, ',', or '=')
        let scheme_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b','
            && bytes[i] != b'='
        {
            i += 1;
        }
        if i == scheme_start {
            break;
        }
        let scheme = header[scheme_start..i].to_string();
        let mut params = Vec::new();

        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            // Look ahead to distinguish `key=val` parameter vs start of a new auth scheme!
            let token_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'='
                && bytes[i] != b','
            {
                i += 1;
            }
            let token_end = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'=' {
                let key = header[token_start..token_end].to_ascii_lowercase();
                i += 1; // consume '='
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let val = if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    let mut v = String::new();
                    let mut escaped = false;
                    while i < bytes.len() {
                        let ch = header[i..].chars().next().unwrap();
                        i += ch.len_utf8();
                        if escaped {
                            v.push(ch);
                            escaped = false;
                        } else if ch == '\\' {
                            escaped = true;
                        } else if ch == '"' {
                            break;
                        } else {
                            v.push(ch);
                        }
                    }
                    v
                } else {
                    let v_start = i;
                    while i < bytes.len() && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    header[v_start..i].to_string()
                };
                params.push((key, val));
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b',' {
                    i += 1;
                    continue;
                }
            } else {
                // Rewind to `token_start`: this token begins the next challenge scheme!
                i = token_start;
                break;
            }
        }
        out.push((scheme, params));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_oci_references_and_derive_valid_local_names() {
        let r1 = OciReference::parse("oci://python:3.12-slim").unwrap();
        assert_eq!(r1.registry, "registry-1.docker.io");
        assert_eq!(r1.repository, "library/python");
        assert_eq!(r1.tag.as_deref(), Some("3.12-slim"));
        assert_eq!(r1.digest, None);
        let n1 = derive_local_image_name(&r1);
        assert_eq!(n1, "python-3_12-slim");
        validate_identifier(&n1, "image name").unwrap();

        let r2 = OciReference::parse("docker.io/astral/uv:0.6-alpine").unwrap();
        assert_eq!(r2.registry, "registry-1.docker.io");
        assert_eq!(r2.repository, "astral/uv");
        assert_eq!(derive_local_image_name(&r2), "astral-uv-0_6-alpine");

        let digest = format!("sha256:{}", "a".repeat(64));
        let r3 = OciReference::parse(&format!("ghcr.io:443/org/team/tool:v1.2@{digest}")).unwrap();
        assert_eq!(r3.registry, "ghcr.io");
        assert_eq!(r3.repository, "org/team/tool");
        assert_eq!(r3.manifest_ref(), digest);
        validate_identifier(&derive_local_image_name(&r3), "image name").unwrap();

        let r4 = OciReference::parse("localhost:5000/my-app").unwrap();
        assert_eq!(r4.registry, "localhost:5000");
        assert_eq!(r4.repository, "my-app");
        assert_eq!(r4.tag.as_deref(), Some("latest"));

        assert!(OciReference::parse("http://example.com/foo:bar").is_err());
        assert!(OciReference::parse("python:3.12?evil=1").is_err());
        assert!(OciReference::parse("registry:badport/app:v1").is_err());
    }

    #[test]
    fn parse_www_authenticate_bearer_and_sanitize_oci_env() {
        // Multi-challenge header where Basic quotes contain "Bearer realm=" trap!
        let ch = parse_www_authenticate_bearer(
            r#"Basic realm="Bearer realm=trap", Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/python:pull", Basic realm="other""#,
        )
        .unwrap();
        assert_eq!(ch.realm, "https://auth.docker.io/token");
        assert_eq!(ch.service.as_deref(), Some("registry.docker.io"));
        assert_eq!(ch.scope.as_deref(), Some("repository:library/python:pull"));

        let env = sanitize_oci_env(&[
            "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/tmp/evil:/usr/bin:/bin"
                .to_string(),
            "PYTHONUNBUFFERED=1".to_string(),
            "LD_PRELOAD=/tmp/evil.so".to_string(),
            "LD_LIBRARY_PATH=/workspace/lib".to_string(),
            "BASH_ENV=/workspace/pwn.sh".to_string(),
            "OPENSSL_CONF=/workspace/openssl.cnf".to_string(),
            "http_proxy=http://attacker:8080".to_string(),
            "HTTPS_PROXY=http://attacker:8080".to_string(),
            "RSANDBOX_KEYCHAIN_TOKEN=stolen".to_string(),
            "SANDBOX_ID=fake".to_string(),
        ]);
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin")
        );
        assert_eq!(env.get("PYTHONUNBUFFERED").map(String::as_str), Some("1"));
        for blocked in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "BASH_ENV",
            "OPENSSL_CONF",
            "http_proxy",
            "HTTPS_PROXY",
            "RSANDBOX_KEYCHAIN_TOKEN",
            "SANDBOX_ID",
        ] {
            assert!(!env.contains_key(blocked), "{blocked} must be stripped");
        }
    }
}
