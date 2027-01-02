use crate::config::AppContext;
use crate::crypto::{HashingReader, HashingWriter};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::import::{
    DEFAULT_OCI_MAX_UNPACKED_BYTES, HARD_CAP_OCI_MAX_UNPACKED_BYTES, OciUnpackBudget,
    ensure_fhs_skeleton, unpack_oci_layer_reader,
};
use crate::image::{ImageManager, ImageManifest, count_tree_stats, sha256_file, validate_identifier};
use crate::storage::object_store::sync::run_parallel_items_bounded;
use crate::storage::{SandboxLock, object_store::ObjectStore};
use crate::util::{
    MAX_TAR_TRAILER_BYTES, STANDARD_SYSTEM_BIN_DIRS, drain_bounded, is_forbidden_system_path,
    lock_unpoisoned, percent_encode,
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use flate2::read::MultiGzDecoder;
use ruzstd::{BlockDecodingStrategy, FrameDecoder, frame::ReadFrameHeaderError, frame_decoder::FrameDecoderError};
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
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOKEN_BODY_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_BLOB_DOWNLOADS: usize = 4;
const MAX_OCI_ENV_ENTRIES: usize = 256;
const MAX_OCI_ENV_TOTAL_BYTES: usize = 64 * 1024;
const DEFAULT_BLOB_CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_PULL_DEADLINE: Duration = Duration::from_secs(900);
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
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() { return Err(SandboxError::invalid_arg("OCI image reference cannot be empty")); }
        if trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) || trimmed.contains(['?', '#', '\\']) {
            return Err(SandboxError::invalid_arg(format!("invalid OCI image reference '{trimmed}': contains whitespace, control, or query characters")));
        }
        let without_scheme = match trimmed.split_once("://") {
            Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
                "oci" | "docker" => rest,
                other => return Err(SandboxError::invalid_arg(format!(
                    "unsupported OCI reference scheme '{other}://' in '{trimmed}' (use 'oci://' or omit scheme; pass --insecure-http for plain HTTP registries)"
                ))),
            },
            None => trimmed,
        }.trim_start_matches('/');
        if without_scheme.is_empty() { return Err(SandboxError::invalid_arg(format!("invalid OCI image reference '{trimmed}'"))); }

        let (before_digest, digest) = match without_scheme.split_once('@') {
            Some((l, r)) => (l, Some(normalize_sha256_digest(r)?)),
            None => (without_scheme, None),
        };
        let (raw_registry, repo_and_tag) = match before_digest.split_once('/') {
            Some((first, rest)) if !rest.is_empty() && (first.eq_ignore_ascii_case("localhost") || first.contains(['.', ':'])) => (Some(first), rest),
            _ => (None, before_digest),
        };
        let registry = match raw_registry {
            Some(host) => normalize_registry_host(host)?,
            None => DEFAULT_DOCKER_REGISTRY.to_string(),
        };
        let (raw_repo, tag) = if let Some((repo_part, tag_part)) = repo_and_tag.rsplit_once(':') {
            if tag_part.contains('/') { return Err(SandboxError::invalid_arg(format!("invalid OCI image reference '{trimmed}': malformed tag"))); }
            validate_oci_tag(tag_part)?;
            (repo_part, Some(tag_part.to_string()))
        } else {
            (repo_and_tag, None)
        };
        let mut repository = raw_repo.to_string();
        if registry == DEFAULT_DOCKER_REGISTRY && !repository.contains('/') { repository = format!("library/{repository}"); }
        validate_oci_repository(&repository)?;
        let final_tag = if tag.is_none() && digest.is_none() { Some("latest".to_string()) } else { tag };
        Ok(Self { registry, repository, tag: final_tag, digest })
    }

    pub fn manifest_ref(&self) -> &str { self.digest.as_deref().or(self.tag.as_deref()).unwrap_or("latest") }

    pub fn canonical_string(&self) -> String {
        let mut s = format!("{}/{}", self.registry, self.repository);
        if let Some(ref t) = self.tag { s.push(':'); s.push_str(t); }
        if let Some(ref d) = self.digest { s.push('@'); s.push_str(d); }
        s
    }
}

pub fn derive_local_image_name(reference: &OciReference) -> String {
    let short_repo = if reference.registry == DEFAULT_DOCKER_REGISTRY {
        reference.repository.strip_prefix("library/").unwrap_or(&reference.repository)
    } else {
        reference.repository.as_str()
    };
    let suffix = reference.tag.as_deref()
        .or_else(|| reference.digest.as_deref().map(|d| d.strip_prefix("sha256:").map_or("digest", |h| &h[..12.min(h.len())])))
        .unwrap_or("latest");
    let raw = format!("{short_repo}-{suffix}");
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() { out.push(ch.to_ascii_lowercase()); }
        else if matches!(ch, '-' | '/' | ':') { if !out.ends_with('-') { out.push('-'); } }
        else if !out.ends_with('_') { out.push('_'); }
    }
    let mut out = out.trim_matches(['-', '_']).to_string();
    if out.is_empty() { out = "oci-image".into(); }
    if out.len() > 64 {
        let hash_hex = hex::encode(Sha256::digest(reference.canonical_string().as_bytes()));
        out.truncate(55);
        out = out.trim_end_matches(['-', '_']).to_string();
        if out.is_empty() { out = "oci".into(); }
        out.push('_');
        out.push_str(&hash_hex[..8]);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciPlatform { pub os: String, pub architecture: String, pub variant: Option<String> }

impl OciPlatform {
    pub fn default_linux_host() -> Self {
        let (arch, variant) = match std::env::consts::ARCH {
            "x86_64" => ("amd64", None),
            "aarch64" => ("arm64", None),
            "arm" => ("arm", Some("v7".into())),
            "powerpc64" => ("ppc64le", None),
            other => (other, None),
        };
        Self { os: "linux".into(), architecture: arch.into(), variant }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let parts: Vec<&str> = raw.trim().split('/').collect();
        if !(2..=3).contains(&parts.len()) || parts.iter().any(|p| p.trim().is_empty()) {
            return Err(SandboxError::invalid_arg(format!("invalid OCI platform '{raw}': expected 'os/arch' or 'os/arch/variant' (e.g. 'linux/amd64', 'linux/arm64')")));
        }
        Ok(Self {
            os: parts[0].trim().to_ascii_lowercase(),
            architecture: normalize_oci_arch(parts[1].trim()),
            variant: parts.get(2).map(|v| v.trim().to_ascii_lowercase()),
        })
    }

    pub fn display_string(&self) -> String {
        match &self.variant {
            Some(v) => format!("{}/{}/{}", self.os, self.architecture, v),
            None => format!("{}/{}", self.os, self.architecture),
        }
    }

    fn match_score(&self, candidate: &OciDescriptorPlatform) -> Option<u8> {
        if !candidate.os.eq_ignore_ascii_case(&self.os) || normalize_oci_arch(&candidate.architecture) != self.architecture { return None; }
        let cand_var = candidate.variant.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_ascii_lowercase);
        match (&self.variant, &cand_var) {
            (Some(w), Some(h)) if w == h => Some(3),
            (None, None) => Some(3),
            (None, Some(h)) if self.architecture == "arm64" && h == "v8" => Some(2),
            (Some(w), None) if self.architecture == "arm64" && w == "v8" => Some(2),
            (None, Some(_)) => Some(1),
            _ => None,
        }
    }
}

fn normalize_oci_arch(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() { "x86_64" | "amd64" => "amd64".into(), "aarch64" | "arm64" => "arm64".into(), o => o.into() }
}

pub fn oci_arch_to_rust_arch(oci_arch: &str) -> String {
    match oci_arch.to_ascii_lowercase().as_str() { "amd64" | "x86_64" => "x86_64".into(), "arm64" | "aarch64" => "aarch64".into(), o => o.into() }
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
    pub shared_blob_cache_dir: Option<PathBuf>,
    pub pull_timeout: Option<Duration>,
    pub force: bool,
}

impl Default for OciPullOptions {
    fn default() -> Self {
        Self {
            reference: String::new(), name: None, platform: None, username: None, password: None,
            registry_token: None, auth_file: None, use_docker_config: true, insecure_http: false,
            max_unpacked_bytes: DEFAULT_OCI_MAX_UNPACKED_BYTES, use_blob_cache: true,
            shared_blob_cache_dir: None, pull_timeout: None, force: false,
        }
    }
}

impl fmt::Debug for OciPullOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciPullOptions")
            .field("reference", &self.reference).field("name", &self.name).field("platform", &self.platform)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("registry_token", &self.registry_token.as_ref().map(|_| "[REDACTED]"))
            .field("auth_file", &self.auth_file).field("use_docker_config", &self.use_docker_config)
            .field("insecure_http", &self.insecure_http).field("max_unpacked_bytes", &self.max_unpacked_bytes)
            .field("use_blob_cache", &self.use_blob_cache).field("shared_blob_cache_dir", &self.shared_blob_cache_dir)
            .field("pull_timeout", &self.pull_timeout).field("force", &self.force).finish()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum OciPullProgress {
    Resolving { reference: String, local_name: String, platform: String },
    ManifestResolved { digest: String, layer_count: usize, cached_layers: usize, to_download_layers: usize },
    Layer { index: usize, total: usize, digest: String, status: String },
    Publishing { local_name: String, file_count: usize, total_bytes: u64 },
}

fn emit_layer<F: Fn(OciPullProgress)>(cb: Option<&F>, index: usize, total: usize, digest: &str, status: &str) {
    if let Some(f) = cb { f(OciPullProgress::Layer { index, total, digest: digest.into(), status: status.into() }); }
}

pub fn pull_oci_image(ctx: &AppContext, opts: &OciPullOptions, store: Option<&dyn ObjectStore>) -> Result<ImageManifest> {
    pull_oci_image_with_progress(ctx, opts, store, None::<&fn(OciPullProgress)>)
}

pub fn pull_oci_image_with_progress<F: Fn(OciPullProgress) + Send + Sync>(
    ctx: &AppContext, opts: &OciPullOptions, store: Option<&dyn ObjectStore>, on_progress: Option<&F>,
) -> Result<ImageManifest> {
    let started = Instant::now();
    let reference = OciReference::parse(&opts.reference)?;
    let local_name = match &opts.name {
        Some(n) => { validate_identifier(n, "image name")?; n.clone() }
        None => derive_local_image_name(&reference),
    };
    let platform = match &opts.platform {
        Some(p) => OciPlatform::parse(p)?,
        None => OciPlatform::default_linux_host(),
    };
    if opts.max_unpacked_bytes == 0 || opts.max_unpacked_bytes > HARD_CAP_OCI_MAX_UNPACKED_BYTES {
        return Err(SandboxError::invalid_arg(format!("max_unpacked_bytes must be between 1 and {HARD_CAP_OCI_MAX_UNPACKED_BYTES} bytes")));
    }
    if !opts.force {
        if ImageManager::image_dir(ctx, &local_name)?.exists() {
            return Err(SandboxError::img_exists(format!("image '{local_name}' already exists (pass --force to overwrite)")));
        }
        if let Some(st) = store && st.head(&format!("images/{local_name}/manifest.json"))?.is_some() {
            return Err(SandboxError::img_exists(format!("image '{local_name}' already exists in remote object store (pass --force to overwrite)")));
        }
    }
    let deadline = started.checked_add(opts.pull_timeout.unwrap_or(DEFAULT_PULL_DEADLINE)).unwrap_or(started + DEFAULT_PULL_DEADLINE);
    let span = tracing::info_span!("rsandbox.image.oci_pull", image = %local_name, reference = %reference.canonical_string(), platform = %platform.display_string());
    let _enter = span.enter();
    if let Some(cb) = on_progress {
        cb(OciPullProgress::Resolving { reference: reference.canonical_string(), local_name: local_name.clone(), platform: platform.display_string() });
    }
    let result = pull_oci_image_inner(ctx, opts, &reference, &local_name, &platform, deadline, store, on_progress);
    metrics::counter!("rsandbox_oci_image_pulls_total", "result" => if result.is_ok() { "ok" } else { "error" }).increment(1);
    metrics::histogram!("rsandbox_oci_pull_duration_seconds").record(started.elapsed().as_secs_f64());
    result
}

#[allow(clippy::too_many_arguments)]
fn pull_oci_image_inner<F: Fn(OciPullProgress) + Send + Sync>(
    ctx: &AppContext, opts: &OciPullOptions, reference: &OciReference, local_name: &str,
    platform: &OciPlatform, deadline: Instant, store: Option<&dyn ObjectStore>, on_progress: Option<&F>,
) -> Result<ImageManifest> {
    let creds = resolve_registry_credentials(&reference.registry, opts)?;
    let client = OciRegistryClient::new(reference.registry.clone(), creds, opts.insecure_http, opts.use_docker_config, deadline);

    let (manifest_digest, image_manifest) = client.fetch_manifest_by_ref(reference, reference.manifest_ref(), reference.digest.as_deref(), platform, 0)?;
    const MAX_OCI_LAYERS: usize = 256;
    if image_manifest.layers.is_empty() {
        return Err(SandboxError::registry(format!("OCI manifest for '{}' contains no filesystem layers", reference.canonical_string())));
    }
    if image_manifest.layers.len() > MAX_OCI_LAYERS {
        return Err(SandboxError::registry(format!(
            "OCI manifest for '{}' exceeds maximum supported layer count ({} > {MAX_OCI_LAYERS})",
            reference.canonical_string(),
            image_manifest.layers.len()
        )));
    }
    let config_digest = normalize_sha256_digest(&image_manifest.config.digest)?;
    let config_bytes = client.fetch_blob_bytes(&reference.repository, &config_digest, MAX_CONFIG_BYTES)?;
    let img_config: OciImageConfigBlob = serde_json::from_slice(&config_bytes).map_err(|e| SandboxError::registry(format!("invalid OCI image config JSON: {e}")))?;

    if let Some(ref cfg_os) = img_config.os && !cfg_os.trim().is_empty() && !cfg_os.eq_ignore_ascii_case(&platform.os) {
        return Err(SandboxError::unsupported(format!("OCI image '{}' targets OS '{}' which does not match requested platform '{}'", reference.canonical_string(), cfg_os, platform.display_string())));
    }
    if let Some(ref cfg_arch) = img_config.architecture && !cfg_arch.trim().is_empty() && normalize_oci_arch(cfg_arch) != platform.architecture {
        return Err(SandboxError::unsupported(format!("OCI image '{}' targets architecture '{}' which does not match requested platform '{}'", reference.canonical_string(), cfg_arch, platform.display_string())));
    }
    let rootfs_cfg = img_config.rootfs.as_ref().ok_or_else(|| SandboxError::registry(format!("OCI image config for '{}' is missing required 'rootfs.diff_ids'", reference.canonical_string())))?;
    if let Some(ref rt) = rootfs_cfg.rootfs_type && !rt.is_empty() && rt != "layers" {
        return Err(SandboxError::registry(format!("unsupported OCI rootfs.type '{rt}' (expected 'layers')")));
    }
    if rootfs_cfg.diff_ids.len() != image_manifest.layers.len() {
        return Err(SandboxError::registry(format!("OCI image config diff_ids count ({}) does not match manifest layer count ({})", rootfs_cfg.diff_ids.len(), image_manifest.layers.len())));
    }
    let diff_ids: Vec<String> = rootfs_cfg.diff_ids.iter().map(|d| normalize_sha256_digest(d)).collect::<Result<_>>()?;
    let default_env = sanitize_oci_env(img_config.config.as_ref().and_then(|c| c.env.as_deref()).unwrap_or(&[]));
    let oci_workdir = img_config.config.as_ref().and_then(|c| c.working_dir.as_deref()).map(str::trim)
        .filter(|w| !w.is_empty() && w.starts_with('/') && !w.contains('\0')).map(str::to_string);
    let effective_arch = img_config.architecture.as_deref().filter(|a| !a.trim().is_empty())
        .map(oci_arch_to_rust_arch).unwrap_or_else(|| oci_arch_to_rust_arch(&platform.architecture));

    let blob_cache_dir = opts.shared_blob_cache_dir.clone().unwrap_or_else(|| ctx.images_dir().join(".oci_blobs").join("sha256"));
    let (canonical_ref, platform_str) = (reference.canonical_string(), platform.display_string());

    ImageManager::stage_and_publish(ctx, local_name, opts.force, store, |rootfs| {
        let ephemeral_dir = tempfile::Builder::new().prefix(".oci_layers_").tempdir_in(ctx.images_dir())?;
        let cache_lock = if opts.use_blob_cache {
            fs::create_dir_all(&blob_cache_dir)?;
            Some(SandboxLock::shared(&blob_cache_dir.join(".cache.lock"))?)
        } else { None };

        let total_layers = image_manifest.layers.len();
        let (mut layer_digests, mut unique_to_download) = (Vec::with_capacity(total_layers), Vec::new());
        let (mut seen_unique, mut cached_digests) = (HashSet::new(), HashSet::new());
        for layer in &image_manifest.layers {
            let norm = normalize_sha256_digest(&layer.digest)?;
            let hex_only = norm.strip_prefix("sha256:").unwrap_or(&norm);
            layer_digests.push((norm.clone(), layer.media_type.clone()));
            if seen_unique.insert(norm.clone()) {
                let cached = blob_cache_dir.join(hex_only);
                if opts.use_blob_cache && cached.is_file() && sha256_file(&cached).ok().as_deref() == Some(hex_only) {
                    touch_file_mtime(&cached);
                    cached_digests.insert(norm);
                    metrics::counter!("rsandbox_oci_blob_cache_total", "result" => "hit").increment(1);
                } else {
                    if opts.use_blob_cache && cached.exists() { let _ = fs::remove_file(&cached); }
                    metrics::counter!("rsandbox_oci_blob_cache_total", "result" => "miss").increment(1);
                    unique_to_download.push(norm);
                }
            }
        }
        if let Some(cb) = on_progress {
            let cached_layers = layer_digests.iter().filter(|(d, _)| cached_digests.contains(d)).count();
            cb(OciPullProgress::ManifestResolved { digest: manifest_digest.clone(), layer_count: total_layers, cached_layers, to_download_layers: unique_to_download.len() });
            for (idx, (d, _)) in layer_digests.iter().enumerate() {
                if cached_digests.contains(d) { emit_layer(on_progress, idx, total_layers, d, "cached"); }
            }
        }
        let mut digest_first_index = HashMap::new();
        for (idx, (d, _)) in layer_digests.iter().enumerate() { digest_first_index.entry(d.clone()).or_insert(idx); }

        let dl_dir = if opts.use_blob_cache { &blob_cache_dir } else { ephemeral_dir.path() };
        let downloaded_map = Mutex::new(HashMap::with_capacity(unique_to_download.len()));
        run_parallel_items_bounded(&unique_to_download, MAX_CONCURRENT_BLOB_DOWNLOADS, |digest| {
            let idx = digest_first_index.get(digest).copied().unwrap_or(0);
            emit_layer(on_progress, idx, total_layers, digest, "downloading");
            let path = client.download_blob_to_dir(&reference.repository, digest, dl_dir, opts.use_blob_cache, opts.max_unpacked_bytes)?;
            emit_layer(on_progress, idx, total_layers, digest, "downloaded");
            lock_unpoisoned(&downloaded_map).insert(digest.clone(), path);
            Ok::<(), SandboxError>(())
        })?;
        let downloaded = downloaded_map.into_inner().unwrap_or_else(|e| e.into_inner());

        let mut budget = OciUnpackBudget::new(opts.max_unpacked_bytes);
        let mut used_cache_hexes = HashSet::new();
        for (idx, (norm_digest, media_type)) in layer_digests.iter().enumerate() {
            check_pull_deadline(deadline)?;
            emit_layer(on_progress, idx, total_layers, norm_digest, "unpacking");
            let hex_only = norm_digest.strip_prefix("sha256:").unwrap_or(norm_digest);
            used_cache_hexes.insert(hex_only.to_string());
            let blob_path = downloaded.get(norm_digest).cloned().unwrap_or_else(|| blob_cache_dir.join(hex_only));
            apply_oci_layer_blob(&blob_path, media_type, &diff_ids[idx], rootfs, &mut budget)?;
            emit_layer(on_progress, idx, total_layers, norm_digest, "unpacked");
        }
        drop(cache_lock);
        ensure_fhs_skeleton(rootfs)?;

        if opts.use_blob_cache && let Ok(_excl) = SandboxLock::exclusive_nonblock(&blob_cache_dir.join(".cache.lock"), "oci-blob-cache") {
            let _ = prune_blob_cache(&blob_cache_dir, DEFAULT_BLOB_CACHE_MAX_BYTES, &used_cache_hexes);
        }

        let (file_count, total_bytes) = count_tree_stats(rootfs);
        if let Some(cb) = on_progress {
            cb(OciPullProgress::Publishing { local_name: local_name.to_string(), file_count, total_bytes });
        }
        tracing::info!(image = %local_name, oci_reference = %canonical_ref, oci_digest = %manifest_digest, platform = %platform_str, layers = layer_digests.len(), downloaded_blobs = unique_to_download.len(), file_count, total_bytes, "pulled and unpacked OCI image");

        let mut manifest = ImageManifest::new(local_name.to_string(), effective_arch, format!("oci://{canonical_ref}"), file_count, total_bytes);
        manifest.oci_reference = Some(canonical_ref);
        manifest.oci_digest = Some(manifest_digest);
        manifest.oci_platform = Some(platform_str);
        manifest.default_env = default_env;
        manifest.oci_workdir = oci_workdir;
        Ok(manifest)
    })
}

fn check_pull_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline { return Err(SandboxError::new(ErrorCode::ExecTimeout, "OCI image pull exceeded overall deadline")); }
    Ok(())
}

fn touch_file_mtime(path: &Path) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) { let _ = f.set_modified(SystemTime::now()); }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LayerCompression { Gzip, Zstd, Tar }

fn detect_layer_compression(media_type: &str, magic: &[u8]) -> Result<LayerCompression> {
    if magic.len() >= 2 && magic[0] == 0x1f && magic[1] == 0x8b { return Ok(LayerCompression::Gzip); }
    if magic.len() >= 4 && (magic[..4] == [0x28, 0xb5, 0x2f, 0xfd] || ((magic[0] & 0xF0) == 0x50 && magic[1..4] == [0x2A, 0x4D, 0x18])) {
        return Ok(LayerCompression::Zstd);
    }
    let mt = media_type.to_ascii_lowercase();
    if mt.contains("zstd") { Ok(LayerCompression::Zstd) }
    else if mt.contains("gzip") || mt.ends_with("+gz") { Ok(LayerCompression::Gzip) }
    else if mt.contains("tar") || mt.is_empty() { Ok(LayerCompression::Tar) }
    else { Err(SandboxError::registry(format!("unsupported OCI layer mediaType '{media_type}'"))) }
}

fn unpack_and_hash_layer<R: Read>(reader: R, dest_rootfs: &Path, budget: &mut OciUnpackBudget) -> Result<String> {
    let mut hr = HashingReader::new(reader);
    unpack_oci_layer_reader(&mut hr, dest_rootfs, budget)?;
    let drained = drain_bounded(&mut hr, budget.remaining_bytes().min(MAX_TAR_TRAILER_BYTES), "OCI layer")?;
    budget.bytes_used = budget.bytes_used.saturating_add(drained);
    Ok(hr.finalize_hex().1)
}

fn apply_oci_layer_blob(blob_path: &Path, media_type: &str, expected_diff_id: &str, dest_rootfs: &Path, budget: &mut OciUnpackBudget) -> Result<()> {
    let mut br = BufReader::with_capacity(64 * 1024, fs::File::open(blob_path)?);
    let magic = { let p = br.fill_buf()?; p[..p.len().min(4)].to_vec() };
    let hex = match detect_layer_compression(media_type, &magic)? {
        LayerCompression::Gzip => unpack_and_hash_layer(MultiGzDecoder::new(br), dest_rootfs, budget)?,
        LayerCompression::Zstd => unpack_and_hash_layer(MultiFrameZstdReader::new(br), dest_rootfs, budget)?,
        LayerCompression::Tar => unpack_and_hash_layer(br, dest_rootfs, budget)?,
    };
    let actual = format!("sha256:{hex}");
    if actual != expected_diff_id {
        return Err(SandboxError::registry(format!("OCI layer uncompressed diff_id mismatch: expected {expected_diff_id}, got {actual}")));
    }
    Ok(())
}

struct MultiFrameZstdReader<R: BufRead> { source: R, decoder: FrameDecoder, frame_active: bool }

impl<R: BufRead> MultiFrameZstdReader<R> {
    fn new(source: R) -> Self { Self { source, decoder: FrameDecoder::new(), frame_active: false } }
}

impl<R: BufRead> Read for MultiFrameZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        loop {
            if !self.frame_active {
                if self.source.fill_buf()?.is_empty() { return Ok(0); }
                match self.decoder.reset(&mut self.source) {
                    Ok(()) => self.frame_active = true,
                    Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame { length, .. })) => {
                        if io::copy(&mut (&mut self.source).take(u64::from(length)), &mut io::sink())? < u64::from(length) {
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated zstd skippable frame"));
                        }
                        continue;
                    }
                    Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("zstd frame header error: {e}"))),
                }
            }
            if self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                let finished = self.decoder.decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBytes(64 * 1024))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("zstd decode error: {e}")))?;
                if !finished && self.decoder.can_collect() == 0 && !self.decoder.is_finished() && self.source.fill_buf()?.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated zstd frame before end-of-frame block"));
                }
            }
            let n = self.decoder.read(buf)?;
            if n > 0 { return Ok(n); }
            if self.decoder.is_finished() { self.frame_active = false; }
        }
    }
}

fn prune_blob_cache(cache_dir: &Path, max_bytes: u64, keep_hexes: &HashSet<String>) -> Result<()> {
    let (mut entries, mut total) = (Vec::new(), 0u64);
    for entry in fs::read_dir(cache_dir)? {
        let entry = entry?;
        let Some(fname) = entry.file_name().to_str().map(str::to_string) else { continue };
        // Caller holds exclusive `.cache.lock`, so any `.blob_*` temp file is an orphan from a crashed download.
        if fname.starts_with(".blob_") {
            let _ = fs::remove_file(entry.path());
            continue;
        }
        if fname.starts_with('.') { continue; }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() { continue; }
        let len = meta.len();
        total = total.saturating_add(len);
        if !keep_hexes.contains(&fname) { entries.push((entry.path(), len, meta.modified().unwrap_or(SystemTime::UNIX_EPOCH))); }
    }
    if total <= max_bytes { return Ok(()); }
    entries.sort_by_key(|(_, _, m)| *m);
    for (path, len, _) in entries {
        if total <= max_bytes { break; }
        if fs::remove_file(&path).is_ok() { total = total.saturating_sub(len); }
    }
    Ok(())
}

#[derive(Clone, Default)]
struct RegistryCredentials {
    basic_auth: Option<(String, Zeroizing<String>)>,
    static_bearer: Option<Zeroizing<String>>,
    creds_helper_hint: Option<String>,
}

fn resolve_registry_credentials(registry: &str, opts: &OciPullOptions) -> Result<RegistryCredentials> {
    if let Some(tok) = opts.registry_token.as_deref().map(|s| s.trim()).filter(|t| !t.is_empty()) {
        return Ok(RegistryCredentials { static_bearer: Some(Zeroizing::new(tok.to_string())), ..Default::default() });
    }
    if opts.username.is_some() || opts.password.is_some() {
        return Ok(RegistryCredentials {
            basic_auth: Some((opts.username.clone().unwrap_or_default(), opts.password.clone().unwrap_or_else(|| Zeroizing::new(String::new())))),
            ..Default::default()
        });
    }
    if let Some(ref explicit_path) = opts.auth_file {
        if !explicit_path.is_file() { return Err(SandboxError::not_found(format!("OCI --auth-file '{}' does not exist", explicit_path.display()))); }
        return Ok(load_credentials_from_docker_config(explicit_path, registry, true)?.unwrap_or_default());
    }
    if !opts.use_docker_config { return Ok(RegistryCredentials::default()); }

    let mut fallback_hint = None;
    for path in docker_config_candidate_paths() {
        if path.is_file() && let Some(creds) = load_credentials_from_docker_config(&path, registry, false)? {
            if creds.basic_auth.is_some() || creds.static_bearer.is_some() { return Ok(creds); }
            fallback_hint = fallback_hint.or(creds.creds_helper_hint);
        }
    }
    Ok(RegistryCredentials { creds_helper_hint: fallback_hint, ..Default::default() })
}

fn docker_config_candidate_paths() -> Vec<PathBuf> {
    [("DOCKER_CONFIG", &["config.json"][..]), ("HOME", &[".docker", "config.json"][..]), ("XDG_RUNTIME_DIR", &["containers", "auth.json"][..])]
        .into_iter()
        .filter_map(|(var, segs)| {
            let mut p = PathBuf::from(std::env::var(var).ok().filter(|s| !s.trim().is_empty())?);
            for s in segs { p.push(s); }
            Some(p)
        })
        .collect()
}

#[derive(Deserialize)]
struct DockerConfigFile {
    #[serde(default)] auths: HashMap<String, DockerAuthEntry>,
    #[serde(default, rename = "credsStore")] creds_store: Option<String>,
    #[serde(default, rename = "credHelpers")] cred_helpers: HashMap<String, String>,
}
#[derive(Deserialize)]
struct DockerAuthEntry { #[serde(default)] auth: Option<String>, #[serde(default)] identitytoken: Option<String> }

fn load_credentials_from_docker_config(path: &Path, target_registry: &str, strict: bool) -> Result<Option<RegistryCredentials>> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if strict => return Err(SandboxError::io(format!("read OCI auth file '{}'", path.display()), e)),
        Err(_) => return Ok(None),
    };
    let parsed: DockerConfigFile = match serde_json::from_str(&raw) {
        Ok(cfg) => cfg,
        Err(e) if strict => return Err(SandboxError::invalid_arg(format!("invalid OCI auth file '{}': {e}", path.display()))),
        Err(_) => return Ok(None),
    };
    for (raw_key, entry) in &parsed.auths {
        if !docker_config_key_matches_registry(raw_key, target_registry) { continue; }
        if let Some(b64) = entry.auth.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let Ok(bytes) = BASE64.decode(b64) && let Ok(decoded) = String::from_utf8(bytes)
        {
            let decoded = Zeroizing::new(decoded);
            if let Some((u, p)) = decoded.split_once(':') {
                return Ok(Some(RegistryCredentials { basic_auth: Some((u.to_string(), Zeroizing::new(p.to_string()))), ..Default::default() }));
            }
        }
        if let Some(tok) = entry.identitytoken.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(Some(RegistryCredentials { static_bearer: Some(Zeroizing::new(tok.to_string())), ..Default::default() }));
        }
    }
    let helper = parsed.cred_helpers.iter()
        .find(|(k, _)| docker_config_key_matches_registry(k, target_registry))
        .and_then(|(_, v)| Some(v.trim()).filter(|s| !s.is_empty()).map(str::to_string))
        .or_else(|| parsed.creds_store.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string));
    Ok(helper.map(|h| RegistryCredentials { creds_helper_hint: Some(h), ..Default::default() }))
}

fn docker_config_key_matches_registry(raw_key: &str, target_registry: &str) -> bool {
    let lower = raw_key.trim().to_ascii_lowercase();
    let host = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")).unwrap_or(&lower).split('/').next().unwrap_or("");
    normalize_registry_host(host).ok().is_some_and(|nk| Some(nk) == normalize_registry_host(target_registry).ok())
}

fn encode_basic_auth(user: &str, pass: &Zeroizing<String>) -> Zeroizing<String> {
    let raw = Zeroizing::new(format!("{user}:{}", pass.as_str()));
    Zeroizing::new(format!("Basic {}", BASE64.encode(raw.as_bytes())))
}

struct AuthState { bearer: Option<Zeroizing<String>>, use_basic_on_v2: bool, generation: u64 }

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
    fn new(registry: String, creds: RegistryCredentials, insecure_http: bool, use_docker_config: bool, deadline: Instant) -> Self {
        let initial_bearer = creds.static_bearer.clone();
        let mut ab = ureq::AgentBuilder::new()
            .timeout_connect(CONNECT_TIMEOUT).timeout_read(READ_TIMEOUT).redirects(0)
            .user_agent(concat!("rsandbox/", env!("CARGO_PKG_VERSION")));
        if !insecure_http {
            ab = ab.resolver(PublicOnlyResolver);
        }
        let agent = ab.build();
        Self {
            agent, registry, scheme: if insecure_http { "http" } else { "https" }, creds, insecure_http, use_docker_config, deadline,
            auth: Mutex::new(AuthState { bearer: initial_bearer, use_basic_on_v2: false, generation: 0 }),
            refresh_lock: Mutex::new(()),
        }
    }

    fn base_url(&self) -> String { format!("{}://{}", self.scheme, self.registry) }

    fn fetch_manifest_by_ref(&self, reference: &OciReference, manifest_ref: &str, expected_digest: Option<&str>, platform: &OciPlatform, depth: usize) -> Result<(String, OciImageManifest)> {
        if depth > MAX_INDEX_DEPTH {
            return Err(SandboxError::registry(format!("OCI image index nesting exceeded maximum depth ({MAX_INDEX_DEPTH}) for '{}'", reference.canonical_string())));
        }
        let url = format!("{}/v2/{}/manifests/{manifest_ref}", self.base_url(), reference.repository);
        let (body, content_type, header_digest) = self.get_bytes_with_auth(&url, ACCEPT_MANIFEST_HEADERS, MAX_MANIFEST_BYTES)?;
        let computed = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
        if let Some(pinned) = expected_digest && computed != pinned {
            return Err(SandboxError::registry(format!("OCI manifest digest mismatch for '{}': expected {pinned}, got {computed}", reference.canonical_string())));
        }
        let probe: OciManifestProbe = serde_json::from_slice(&body).map_err(|e| SandboxError::registry(format!("invalid OCI manifest JSON: {e}")))?;
        if probe.manifests.is_some() || content_type.contains("manifest.list") || content_type.contains("image.index") {
            let index: OciImageIndex = serde_json::from_slice(&body).map_err(|e| SandboxError::registry(format!("invalid OCI image index JSON: {e}")))?;
            let sel = normalize_sha256_digest(&select_platform_descriptor(&index, platform, reference)?.digest)?;
            return self.fetch_manifest_by_ref(reference, &sel, Some(&sel), platform, depth + 1);
        }
        let manifest: OciImageManifest = serde_json::from_slice(&body).map_err(|e| SandboxError::registry(format!("invalid OCI manifest JSON: {e}")))?;
        let final_digest = header_digest.and_then(|d| normalize_sha256_digest(&d).ok()).filter(|d| *d == computed).unwrap_or(computed);
        Ok((final_digest, manifest))
    }

    fn fetch_blob_bytes(&self, repository: &str, expected_digest: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let (bytes, _, _) = self.get_bytes_with_auth(&format!("{}/v2/{repository}/blobs/{expected_digest}", self.base_url()), "*/*", max_bytes)?;
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        if actual != expected_digest { return Err(SandboxError::registry(format!("OCI blob digest mismatch: expected {expected_digest}, got {actual}"))); }
        Ok(bytes)
    }

    fn download_blob_to_dir(&self, repository: &str, expected_digest: &str, dest_dir: &Path, persist_in_cache: bool, max_blob_bytes: u64) -> Result<PathBuf> {
        let hex_only = expected_digest.strip_prefix("sha256:").unwrap_or(expected_digest);
        let url = format!("{}/v2/{repository}/blobs/{expected_digest}", self.base_url());
        let mut last_err = None;
        for attempt in 0..=2usize {
            check_pull_deadline(self.deadline)?;
            let resp = self.send_authed_get(&url, "*/*")?;
            let tmp = tempfile::Builder::new().prefix(&format!(".blob_{}_", &hex_only[..12.min(hex_only.len())])).tempfile_in(dest_dir)?;
            let copy_res: Result<String> = (|| {
                let mut hw = HashingWriter::new(BufWriter::with_capacity(64 * 1024, tmp.as_file()));
                let (mut reader, mut buf, mut copied) = (resp.into_reader(), [0u8; 64 * 1024], 0u64);
                loop {
                    check_pull_deadline(self.deadline)?;
                    let n = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(SandboxError::new(ErrorCode::ExecTimeout, format!("timed out streaming OCI blob {expected_digest}: {e}"))),
                        Err(e) => return Err(SandboxError::registry(format!("network read failed streaming OCI blob {expected_digest}: {e}"))),
                    };
                    copied = copied.saturating_add(n as u64);
                    if copied > max_blob_bytes {
                        return Err(SandboxError::invalid_arg(format!("OCI layer blob {expected_digest} exceeds maximum allowed size ({max_blob_bytes} bytes)")));
                    }
                    hw.write_all(&buf[..n])?;
                }
                hw.flush()?;
                Ok(hw.into_inner_and_hex().2)
            })();
            match copy_res {
                Ok(actual_hex) => {
                    let actual_digest = format!("sha256:{actual_hex}");
                    if actual_digest != expected_digest {
                        return Err(SandboxError::registry(format!("OCI layer blob integrity failure: expected {expected_digest}, got {actual_digest}")));
                    }
                    let target = dest_dir.join(hex_only);
                    if persist_in_cache {
                        return match tmp.persist(&target) {
                            Ok(_) => Ok(target),
                            Err(_) if target.is_file() && sha256_file(&target).ok().as_deref() == Some(hex_only) => Ok(target),
                            Err(e) => Err(SandboxError::io("persist OCI blob to cache", e.error)),
                        };
                    }
                    return tmp.keep().map(|(_, p)| p).map_err(|e| SandboxError::io("keep temp blob", e.error));
                }
                Err(e) if e.code == ErrorCode::RegistryError && attempt < 2 => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| SandboxError::registry("OCI blob download failed")))
    }

    fn get_bytes_with_auth(&self, url: &str, accept: &str, max_bytes: usize) -> Result<(Vec<u8>, String, Option<String>)> {
        let resp = self.send_authed_get(url, accept)?;
        let content_type = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
        let digest_hdr = resp.header("docker-content-digest").map(str::to_string);
        let mut buf = Vec::new();
        resp.into_reader().take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf).map_err(|e| {
            let code = if e.kind() == io::ErrorKind::TimedOut { ErrorCode::ExecTimeout } else { ErrorCode::RegistryError };
            SandboxError::new(code, format!("failed reading registry response from '{url}': {e}"))
        })?;
        if buf.len() > max_bytes { return Err(SandboxError::registry(format!("registry response from '{url}' exceeded {max_bytes} byte limit"))); }
        Ok((buf, content_type, digest_hdr))
    }

    fn send_authed_get(&self, url: &str, accept: &str) -> Result<ureq::Response> {
        let (mut auth_refreshed, mut retries) = (false, 0usize);
        loop {
            check_pull_deadline(self.deadline)?;
            let (auth_header, seen_gen) = self.current_auth_header();
            let outcome = match self.send_get_following_redirects(url, accept, auth_header.as_deref().map(String::as_str)) {
                Ok(r) => r,
                Err(e) if e.code == ErrorCode::RegistryError
                    && !e.message.contains("refusing ")
                    && retries < 2 =>
                {
                    retries += 1;
                    std::thread::sleep(Duration::from_millis(400 * retries as u64));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let status = outcome.status();
            if (200..300).contains(&status) { return Ok(outcome); }
            if status == 401 && !auth_refreshed {
                auth_refreshed = true;
                let www = outcome.all("www-authenticate");
                let bearer = www.iter().find_map(|h| parse_www_authenticate_bearer(h));
                let has_basic = www.iter().any(|h| has_www_authenticate_basic(h));

                let _rg = lock_unpoisoned(&self.refresh_lock);
                if lock_unpoisoned(&self.auth).generation != seen_gen { continue; }
                if let Some(ch) = bearer {
                    let token = self.exchange_bearer_token(&ch)?;
                    let mut st = lock_unpoisoned(&self.auth);
                    st.bearer = Some(token);
                    st.use_basic_on_v2 = false;
                    st.generation = st.generation.wrapping_add(1);
                    continue;
                }
                if (has_basic || www.is_empty()) && self.creds.basic_auth.is_some() {
                    let mut st = lock_unpoisoned(&self.auth);
                    if !st.use_basic_on_v2 || st.bearer.is_some() {
                        st.bearer = None;
                        st.use_basic_on_v2 = true;
                        st.generation = st.generation.wrapping_add(1);
                        continue;
                    }
                }
            }
            if matches!(status, 429 | 500 | 502 | 503 | 504) && retries < 2 {
                retries += 1;
                std::thread::sleep(Duration::from_millis(500 * retries as u64));
                continue;
            }
            return Err(map_registry_http_error(status, url, self.creds.creds_helper_hint.as_deref(), self.use_docker_config));
        }
    }

    fn current_auth_header(&self) -> (Option<Zeroizing<String>>, u64) {
        let st = lock_unpoisoned(&self.auth);
        let hdr = if let Some(ref tok) = st.bearer { Some(Zeroizing::new(format!("Bearer {}", tok.as_str()))) }
            else if st.use_basic_on_v2 && let Some((ref u, ref p)) = self.creds.basic_auth { Some(encode_basic_auth(u, p)) }
            else { None };
        (hdr, st.generation)
    }

    fn exchange_bearer_token(&self, challenge: &BearerChallenge) -> Result<Zeroizing<String>> {
        validate_public_remote_url(&challenge.realm, self.insecure_http)?;
        let mut token_url = challenge.realm.clone();
        let mut has_q = token_url.contains('?');
        for (k, val) in [("service", &challenge.service), ("scope", &challenge.scope)] {
            if let Some(v) = val {
                token_url.push(if has_q { '&' } else { '?' });
                has_q = true;
                token_url.push_str(k); token_url.push('='); token_url.push_str(&percent_encode(v, true));
            }
        }
        let auth_hdr = match (&self.creds.basic_auth, &self.creds.static_bearer) {
            (Some((u, p)), _) => Some(encode_basic_auth(u, p)),
            (None, Some(tok)) => Some(Zeroizing::new(format!("Bearer {}", tok.as_str()))),
            _ => None,
        };
        let resp = self.send_get_following_redirects(&token_url, "application/json", auth_hdr.as_deref().map(String::as_str))?;
        if !(200..300).contains(&resp.status()) {
            return Err(map_registry_http_error(resp.status(), &challenge.realm, self.creds.creds_helper_hint.as_deref(), self.use_docker_config));
        }
        let buf = crate::util::read_bounded_bytes(resp.into_reader(), MAX_TOKEN_BODY_BYTES, "registry token endpoint response")
            .map_err(|e| if e.code == ErrorCode::InvalidArgument { SandboxError::registry(e.message) } else { e })?;
        let parsed: BearerTokenResponse = serde_json::from_slice(&buf).map_err(|e| SandboxError::registry(format!("invalid registry bearer token JSON: {e}")))?;
        let token = parsed.token.or(parsed.access_token).filter(|t| !t.trim().is_empty())
            .ok_or_else(|| SandboxError::registry("registry token endpoint returned empty token"))?;
        Ok(Zeroizing::new(token))
    }

    fn send_get_following_redirects(&self, initial_url: &str, accept: &str, auth_header: Option<&str>) -> Result<ureq::Response> {
        check_pull_deadline(self.deadline)?;
        validate_public_remote_url(initial_url, self.insecure_http)?;
        let initial_origin = parse_url_origin(initial_url)?;
        let mut current_url = initial_url.to_string();

        for _ in 0..=MAX_REDIRECTS {
            check_pull_deadline(self.deadline)?;
            let same_origin = parse_url_origin(&current_url)? == initial_origin;
            let mut req = self.agent.get(&current_url).set("Accept", accept);
            if same_origin && let Some(auth) = auth_header { req = req.set("Authorization", auth); }
            let resp = match req.call() {
                Ok(r) | Err(ureq::Error::Status(_, r)) => r,
                Err(ureq::Error::Transport(t)) => {
                    let is_to = matches!(t.kind(), ureq::ErrorKind::Io) && t.to_string().to_ascii_lowercase().contains("timed out");
                    return Err(SandboxError::new(if is_to { ErrorCode::ExecTimeout } else { ErrorCode::RegistryError }, format!("registry request to '{current_url}' failed: {t}")));
                }
            };
            if matches!(resp.status(), 301 | 302 | 303 | 307 | 308) {
                let loc = resp.header("location").ok_or_else(|| SandboxError::registry(format!("registry returned HTTP {} without Location header", resp.status())))?;
                let next_url = resolve_redirect_url(&current_url, loc)?;
                validate_public_remote_url(&next_url, self.insecure_http)?;
                current_url = next_url;
                continue;
            }
            return Ok(resp);
        }
        Err(SandboxError::registry(format!("registry exceeded maximum redirects ({MAX_REDIRECTS})")))
    }
}

fn map_registry_http_error(status: u16, url: &str, creds_helper: Option<&str>, use_docker_config: bool) -> SandboxError {
    match status {
        404 => SandboxError::img_not_found(format!("OCI image or blob not found at '{url}' (HTTP 404)")),
        401 | 403 => {
            let hint = match creds_helper {
                Some(h) => format!("; Docker config delegates auth to external helper '{h}' (not executed by rsandbox for security) — pass --username/--password-stdin, RSANDBOX_OCI_USERNAME/RSANDBOX_OCI_PASSWORD, or --registry-token"),
                None if use_docker_config => "; pass --username/--password-stdin, --registry-token, or configure ~/.docker/config.json".into(),
                None => "; pass registry credentials (username/password or registry_token)".into(),
            };
            SandboxError::registry(format!("registry authentication failed at '{url}' (HTTP {status}){hint}"))
        }
        other => SandboxError::registry(format!("registry request to '{url}' failed with HTTP {other}")),
    }
}

#[derive(Deserialize)] struct OciManifestProbe { #[serde(default)] manifests: Option<Vec<serde_json::Value>> }
#[derive(Deserialize)] struct OciImageIndex { #[serde(default)] manifests: Vec<OciIndexDescriptor> }
#[derive(Deserialize)] struct OciIndexDescriptor {
    #[serde(default, rename = "mediaType")] media_type: String,
    digest: String,
    #[serde(default)] platform: Option<OciDescriptorPlatform>,
    #[serde(default)] annotations: HashMap<String, String>,
}
#[derive(Deserialize)] struct OciDescriptorPlatform { #[serde(default)] os: String, #[serde(default)] architecture: String, #[serde(default)] variant: Option<String> }
#[derive(Deserialize)] struct OciImageManifest { config: OciBlobDescriptor, #[serde(default)] layers: Vec<OciBlobDescriptor> }
#[derive(Deserialize)] struct OciBlobDescriptor { #[serde(default, rename = "mediaType")] media_type: String, digest: String }
#[derive(Deserialize)] struct OciImageConfigBlob {
    #[serde(default)] os: Option<String>,
    #[serde(default)] architecture: Option<String>,
    #[serde(default)] config: Option<OciContainerConfig>,
    #[serde(default)] rootfs: Option<OciRootfsConfig>,
}
#[derive(Deserialize)] struct OciContainerConfig { #[serde(default, rename = "Env")] env: Option<Vec<String>>, #[serde(default, rename = "WorkingDir")] working_dir: Option<String> }
#[derive(Deserialize)] struct OciRootfsConfig { #[serde(default, rename = "type")] rootfs_type: Option<String>, #[serde(default)] diff_ids: Vec<String> }
#[derive(Deserialize)] struct BearerTokenResponse { #[serde(default)] token: Option<String>, #[serde(default)] access_token: Option<String> }

fn select_platform_descriptor<'a>(index: &'a OciImageIndex, target: &OciPlatform, reference: &OciReference) -> Result<&'a OciIndexDescriptor> {
    let (mut available, mut best): (Vec<String>, Option<(u8, &'a OciIndexDescriptor)>) = (Vec::new(), None);
    for desc in &index.manifests {
        let mt = desc.media_type.to_ascii_lowercase();
        let is_img = mt.is_empty() || mt.contains("image.manifest") || mt.contains("distribution.manifest") || mt.contains("image.index");
        if !is_img || desc.annotations.get("vnd.docker.reference.type").is_some_and(|v| v == "attestation-manifest") { continue; }
        let Some(ref plat) = desc.platform else { continue };
        if plat.os.is_empty() || plat.os.eq_ignore_ascii_case("unknown") || plat.architecture.is_empty() || plat.architecture.eq_ignore_ascii_case("unknown") { continue; }
        available.push(match &plat.variant { Some(v) if !v.is_empty() => format!("{}/{}/{}", plat.os, plat.architecture, v), _ => format!("{}/{}", plat.os, plat.architecture) });
        if let Some(score) = target.match_score(plat) && best.is_none_or(|(bs, _)| score > bs) { best = Some((score, desc)); }
    }
    best.map(|(_, d)| d).ok_or_else(|| SandboxError::unsupported(format!(
        "OCI image '{}' does not publish a manifest for platform '{}' (available: [{}])", reference.canonical_string(), target.display_string(), available.join(", ")
    )))
}

fn normalize_path_with_std_dirs(path_val: &str) -> String {
    let mut dirs = safe_readonly_path_dirs(path_val);
    for std_dir in STANDARD_SYSTEM_BIN_DIRS { if !dirs.iter().any(|d| d == std_dir) { dirs.push((*std_dir).into()); } }
    dirs.join(":")
}

fn is_valid_oci_env_kv(key: &str, val: &str) -> bool {
    !key.is_empty() && !key.contains(['\0', '=']) && !val.contains('\0') && !is_forbidden_oci_env_key(key)
}

pub fn sanitize_oci_env(raw_env: &[String]) -> BTreeMap<String, String> {
    let (mut out, mut total_bytes) = (BTreeMap::<String, String>::new(), 0usize);
    for entry in raw_env {
        let Some((k, v)) = entry.split_once('=') else { continue };
        let key = k.trim();
        if !is_valid_oci_env_kv(key, v) { continue; }
        let val = if key == "PATH" { normalize_path_with_std_dirs(v) } else { v.to_string() };
        if !out.contains_key(key) && out.len() >= MAX_OCI_ENV_ENTRIES { continue; }
        let prev = out.get(key).map_or(0, |old| key.len().saturating_add(old.len()));
        let next = total_bytes.saturating_sub(prev).saturating_add(key.len().saturating_add(val.len()));
        if next > MAX_OCI_ENV_TOTAL_BYTES { continue; }
        total_bytes = next;
        out.insert(key.to_string(), val);
    }
    out
}

pub fn safe_readonly_path_dirs(path_env: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in path_env.split(':') {
        let t = raw.trim();
        let norm = if t == "/" { "/" } else { t.trim_end_matches('/') };
        if norm.starts_with('/') && !norm.contains('\0') && !norm.split('/').any(|s| s == ".." || s == ".")
            && !is_forbidden_system_path(norm) && !out.iter().any(|e| e == norm)
        { out.push(norm.to_string()); }
    }
    out
}

pub fn merge_safe_oci_env(image_default_env: &BTreeMap<String, String>, user_env: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::new();
    for (k, v) in image_default_env {
        let key = k.trim();
        if !is_valid_oci_env_kv(key, v) { continue; }
        if key == "PATH" {
            let p = normalize_path_with_std_dirs(v);
            if !p.is_empty() { merged.insert("PATH".into(), p); }
        } else { merged.insert(key.to_string(), v.clone()); }
    }
    merged.extend(user_env);
    merged
}

pub(crate) fn is_forbidden_oci_env_key(key: &str) -> bool {
    let u = key.to_ascii_uppercase();
    crate::runtime::is_forbidden_cli_bound_env_key(&u)
        || u.starts_with("RSANDBOX_")
        || u.starts_with("RSANDBOXD_")
        || matches!(
            u.as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY" | "FTP_PROXY"
                | "SANDBOX_ID" | "PYTHONSTARTUP" | "NODE_OPTIONS" | "GIT_SSH_COMMAND"
        )
}

fn normalize_sha256_digest(raw: &str) -> Result<String> {
    let t = raw.trim();
    let hex_part = t.strip_prefix("sha256:").ok_or_else(|| SandboxError::invalid_arg(format!("unsupported OCI digest '{t}': expected 'sha256:<64-hex>'")))?;
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SandboxError::invalid_arg(format!("invalid OCI sha256 digest '{t}'")));
    }
    Ok(format!("sha256:{}", hex_part.to_ascii_lowercase()))
}

fn split_authority_host_port(authority: &str, default_port: u16, allow_zero_port: bool, mk_err: impl Fn(String) -> SandboxError) -> Result<(String, u16, bool)> {
    let parse_port = |p: &str| {
        p.parse::<u16>().ok().filter(|&v| allow_zero_port || v > 0).ok_or_else(|| mk_err(format!("invalid port in '{authority}'")))
    };
    let (host, port, is_v6) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (h, tail) = bracketed.split_once(']').filter(|(h, _)| !h.is_empty()).ok_or_else(|| mk_err(format!("malformed IPv6 host '{authority}'")))?;
        let port = if tail.is_empty() { default_port }
            else if let Some(p) = tail.strip_prefix(':') { parse_port(p)? }
            else { return Err(mk_err(format!("malformed IPv6 suffix in '{authority}'"))); };
        (h.to_ascii_lowercase(), port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_ascii_lowercase(), parse_port(p)?, false)
    } else {
        (authority.to_ascii_lowercase(), default_port, false)
    };
    if host.is_empty() { return Err(mk_err(format!("missing host in '{authority}'"))); }
    Ok((host, port, is_v6))
}

fn normalize_registry_host(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains(['/', '\\', '@']) || lower.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(SandboxError::invalid_arg(format!("invalid OCI registry host '{raw}'")));
    }
    let (host, port, is_v6) = split_authority_host_port(&lower, 443, true, SandboxError::invalid_arg)?;
    let formatted_host = if is_v6 { format!("[{host}]") } else { host };
    let normalized = if port == 443 { formatted_host } else { format!("{formatted_host}:{port}") };
    Ok(match normalized.as_str() {
        "docker.io" | "index.docker.io" | "registry.hub.docker.com" => DEFAULT_DOCKER_REGISTRY.to_string(),
        _ => normalized,
    })
}

fn validate_oci_repository(repo: &str) -> Result<()> {
    if repo.is_empty() || repo.len() > 256 || repo.starts_with('/') || repo.ends_with('/') {
        return Err(SandboxError::invalid_arg(format!("invalid OCI repository path '{repo}'")));
    }
    for seg in repo.split('/') {
        if seg.is_empty() || matches!(seg, "." | "..") || !seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')) {
            return Err(SandboxError::invalid_arg(format!("invalid OCI repository segment '{seg}' in '{repo}'")));
        }
    }
    Ok(())
}

fn validate_oci_tag(tag: &str) -> Result<()> {
    if tag.is_empty() || tag.len() > 128 || tag.starts_with(['.', '-']) || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
        return Err(SandboxError::invalid_arg(format!("invalid OCI image tag '{tag}'")));
    }
    Ok(())
}

fn has_ascii_prefix_ignore_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn enforce_https_unless_insecure(url: &str, insecure_http: bool) -> Result<()> {
    if has_ascii_prefix_ignore_case(url, "https://") { return Ok(()); }
    if has_ascii_prefix_ignore_case(url, "http://") {
        return if insecure_http { Ok(()) } else { Err(SandboxError::invalid_arg(format!("refusing plain HTTP registry URL '{url}' without --insecure-http"))) };
    }
    Err(SandboxError::invalid_arg(format!("unsupported URL scheme in '{url}'")))
}

/// Single-resolution SSRF-safe socket resolver for `ureq`: resolves `netloc` once and
/// rejects loopback names and any RFC 6890 non-public IP (`crate::config::is_private_or_special_ip`),
/// eliminating DNS rebinding TOCTOU between validation and TCP dial.
pub fn resolve_public_socket_addrs(netloc: &str) -> io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let host = if let Some(rest) = netloc.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h).unwrap_or(netloc)
    } else {
        netloc.rsplit_once(':').map(|(h, _)| h).unwrap_or(netloc)
    };
    let host_trim = host.trim_end_matches('.');
    if host_trim.is_empty()
        || host_trim.eq_ignore_ascii_case("localhost")
        || host_trim.to_ascii_lowercase().ends_with(".localhost")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-public loopback host '{host}'"),
        ));
    }
    let addrs: Vec<std::net::SocketAddr> = netloc.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("remote host '{host}' resolved to no addresses"),
        ));
    }
    for addr in &addrs {
        if crate::config::is_private_or_special_ip(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing non-public IP address '{}' resolved for '{host}'", addr.ip()),
            ));
        }
    }
    Ok(addrs)
}

pub(super) struct PublicOnlyResolver;

impl ureq::Resolver for PublicOnlyResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<std::net::SocketAddr>> {
        resolve_public_socket_addrs(netloc)
    }
}

/// Validates remote URL scheme, origin syntax, loopback names, and literal RFC 6890 non-public IPs.
/// Hostname DNS resolution + IP verification is enforced atomically at dial time by `PublicOnlyResolver`.
pub fn validate_public_remote_url(url: &str, insecure_http: bool) -> Result<()> {
    enforce_https_unless_insecure(url, insecure_http)?;
    let origin = parse_url_origin(url)?;
    if insecure_http {
        return Ok(());
    }
    let host_trim = origin.host.trim_end_matches('.');
    if host_trim.is_empty()
        || host_trim.eq_ignore_ascii_case("localhost")
        || host_trim.to_ascii_lowercase().ends_with(".localhost")
    {
        return Err(SandboxError::registry(format!(
            "refusing remote URL '{url}' targeting loopback host '{}'",
            origin.host
        )));
    }
    if let Ok(ip) = host_trim.parse::<std::net::IpAddr>()
        && crate::config::is_private_or_special_ip(ip)
    {
        return Err(SandboxError::registry(format!(
            "refusing remote URL '{url}' targeting non-public IP address '{ip}'"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlOrigin { pub scheme: String, pub host: String, pub port: u16 }

/// Strictly parses HTTP(S) origins rejecting `\`, `@`, whitespace, control bytes, and trailing IPv6 garbage.
pub fn parse_url_origin(url: &str) -> Result<UrlOrigin> {
    if url.bytes().any(|b| b == b'\\' || b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(SandboxError::registry(format!("malformed URL '{url}': forbidden backslash or control/whitespace character")));
    }
    let (scheme, rest) = url.split_once("://").ok_or_else(|| SandboxError::registry(format!("malformed URL '{url}'")))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() { "https" => 443, "http" => 80, _ => return Err(SandboxError::registry(format!("unsupported URL scheme '{scheme_lower}'"))) };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(SandboxError::registry(format!("invalid or userinfo-bearing authority in URL '{url}'")));
    }
    let (host, port, _) = split_authority_host_port(authority, default_port, false, SandboxError::registry)?;
    Ok(UrlOrigin { scheme: scheme_lower, host, port })
}

pub(super) fn resolve_redirect_url(base_url: &str, location: &str) -> Result<String> {
    let loc = location.trim();
    if loc.bytes().any(|b| b == b'\\' || b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(SandboxError::registry(format!("malformed redirect Location '{loc}'")));
    }
    if has_ascii_prefix_ignore_case(loc, "https://") || has_ascii_prefix_ignore_case(loc, "http://") {
        parse_url_origin(loc)?;
        return Ok(loc.to_string());
    }
    let origin = parse_url_origin(base_url)?;
    let host_fmt = if origin.host.contains(':') { format!("[{}]", origin.host) } else { origin.host.clone() };
    let is_def = (origin.scheme == "https" && origin.port == 443) || (origin.scheme == "http" && origin.port == 80);
    let origin_prefix = if is_def { format!("{}://{host_fmt}", origin.scheme) } else { format!("{}://{host_fmt}:{}", origin.scheme, origin.port) };
    if let Some(scheme_rel) = loc.strip_prefix("//") {
        let full = format!("{}://{scheme_rel}", origin.scheme);
        parse_url_origin(&full)?;
        return Ok(full);
    }
    if loc.starts_with('/') { return Ok(format!("{origin_prefix}{loc}")); }
    let base_no_query = &base_url[..base_url.find(['?', '#']).unwrap_or(base_url.len())];
    if loc.starts_with('?') { return Ok(format!("{base_no_query}{loc}")); }
    match base_no_query.rfind('/') {
        Some(idx) if idx >= origin_prefix.len() => Ok(format!("{}{loc}", &base_no_query[..=idx])),
        _ => Ok(format!("{origin_prefix}/{loc}")),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct BearerChallenge { realm: String, service: Option<String>, scope: Option<String> }

fn parse_www_authenticate_bearer(header: &str) -> Option<BearerChallenge> {
    for (scheme, params) in parse_www_authenticate_challenges(header) {
        if scheme.eq_ignore_ascii_case("bearer") {
            let (mut realm, mut service, mut scope) = (None, None, None);
            for (k, v) in params {
                match k.as_str() { "realm" => realm = Some(v), "service" => service = Some(v), "scope" => scope = Some(v), _ => {} }
            }
            if let Some(realm) = realm.filter(|r| !r.is_empty()) { return Some(BearerChallenge { realm, service, scope }); }
        }
    }
    None
}

fn has_www_authenticate_basic(header: &str) -> bool {
    parse_www_authenticate_challenges(header).iter().any(|(s, _)| s.eq_ignore_ascii_case("basic"))
}

fn parse_www_authenticate_challenges(header: &str) -> Vec<(String, Vec<(String, String)>)> {
    let (mut out, bytes, mut i) = (Vec::new(), header.as_bytes(), 0usize);
    let skip_ws = |idx: &mut usize| while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() { *idx += 1; };
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') { i += 1; }
        let s0 = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b',' | b'=') { i += 1; }
        if i == s0 { break; }
        let scheme = header[s0..i].to_string();
        let mut params = Vec::new();
        loop {
            skip_ws(&mut i);
            if i >= bytes.len() { break; }
            let t0 = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'=' | b',') { i += 1; }
            let t1 = i;
            skip_ws(&mut i);
            if i < bytes.len() && bytes[i] == b'=' {
                let key = header[t0..t1].to_ascii_lowercase();
                i += 1;
                skip_ws(&mut i);
                let val = if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    let (mut v, mut esc) = (String::new(), false);
                    while i < bytes.len() {
                        let ch = header[i..].chars().next().unwrap();
                        i += ch.len_utf8();
                        if esc { v.push(ch); esc = false; }
                        else if ch == '\\' { esc = true; }
                        else if ch == '"' { break; }
                        else { v.push(ch); }
                    }
                    v
                } else {
                    let v0 = i;
                    while i < bytes.len() && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() { i += 1; }
                    header[v0..i].to_string()
                };
                params.push((key, val));
                skip_ws(&mut i);
                if i < bytes.len() && bytes[i] == b',' { i += 1; continue; }
            } else { i = t0; break; }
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
        assert_eq!((r1.registry.as_str(), r1.repository.as_str(), r1.tag.as_deref(), &r1.digest), ("registry-1.docker.io", "library/python", Some("3.12-slim"), &None));
        let n1 = derive_local_image_name(&r1);
        assert_eq!(n1, "python-3_12-slim");
        validate_identifier(&n1, "image name").unwrap();

        let r2 = OciReference::parse("docker.io/astral/uv:0.6-alpine").unwrap();
        assert_eq!((r2.registry.as_str(), r2.repository.as_str(), derive_local_image_name(&r2).as_str()), ("registry-1.docker.io", "astral/uv", "astral-uv-0_6-alpine"));

        let digest = format!("sha256:{}", "a".repeat(64));
        let r3 = OciReference::parse(&format!("ghcr.io:443/org/team/tool:v1.2@{digest}")).unwrap();
        assert_eq!((r3.registry.as_str(), r3.repository.as_str(), r3.manifest_ref()), ("ghcr.io", "org/team/tool", digest.as_str()));
        validate_identifier(&derive_local_image_name(&r3), "image name").unwrap();

        let r4 = OciReference::parse("localhost:5000/my-app").unwrap();
        assert_eq!((r4.registry.as_str(), r4.repository.as_str(), r4.tag.as_deref()), ("localhost:5000", "my-app", Some("latest")));

        for bad in ["http://example.com/foo:bar", "python:3.12?evil=1", "registry:badport/app:v1"] {
            assert!(OciReference::parse(bad).is_err());
        }
    }

    #[test]
    fn parse_www_authenticate_bearer_and_sanitize_oci_env() {
        let ch = parse_www_authenticate_bearer(
            r#"Basic realm="Bearer realm=trap", Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/python:pull", Basic realm="other""#,
        ).unwrap();
        assert_eq!((ch.realm.as_str(), ch.service.as_deref(), ch.scope.as_deref()), ("https://auth.docker.io/token", Some("registry.docker.io"), Some("repository:library/python:pull")));

        let env = sanitize_oci_env(&[
            "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/tmp/evil:/usr/bin:/bin".into(),
            "PYTHONUNBUFFERED=1".into(), "LD_PRELOAD=/tmp/evil.so".into(), "LD_LIBRARY_PATH=/workspace/lib".into(),
            "BASH_ENV=/workspace/pwn.sh".into(), "OPENSSL_CONF=/workspace/openssl.cnf".into(),
            "http_proxy=http://attacker:8080".into(), "HTTPS_PROXY=http://attacker:8080".into(),
            "RSANDBOX_KEYCHAIN_TOKEN=stolen".into(), "SANDBOX_ID=fake".into(),
        ]);
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"));
        assert_eq!(env.get("PYTHONUNBUFFERED").map(String::as_str), Some("1"));
        for blocked in ["LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "OPENSSL_CONF", "http_proxy", "HTTPS_PROXY", "RSANDBOX_KEYCHAIN_TOKEN", "SANDBOX_ID"] {
            assert!(!env.contains_key(blocked), "{blocked} must be stripped");
        }
    }

    #[test]
    fn phase2_validate_public_remote_url_blocks_ssrf_targets() {
        for bad in [
            "https://127.0.0.1/token",
            "https://localhost/token",
            "https://foo.localhost/token",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.5/token",
            "https://172.16.1.1/token",
            "https://192.168.1.1/token",
            "https://100.100.100.200/latest/meta-data/",
            "https://[::1]/token",
            "https://[fe80::1]/token",
            "https://[fc00::1]/token",
            "https://[::ffff:169.254.169.254]/token",
            "http://example.com/token",
        ] {
            assert!(
                validate_public_remote_url(bad, false).is_err(),
                "SSRF / plain-HTTP URL '{bad}' must be rejected when insecure_http=false"
            );
        }
        // When insecure_http=true (local mock registry), loopback HTTP is permitted.
        assert!(validate_public_remote_url("http://127.0.0.1:5000/v2/", true).is_ok());
        // Public IP literal over HTTPS is permitted.
        assert!(validate_public_remote_url("https://1.1.1.1/token", false).is_ok());
        // RT-02: RFC 6890 IPv6 transition/special ranges & scheme-relative authority confusion must be blocked.
        for extra_bad in [
            "https://[64:ff9b::169.254.169.254]/token",
            "https://[64:ff9b:1::1]/token",
            "https://[2002:a9fe:a9fe::1]/token",
            "https://[2001:0000::1]/token",
            "https://[::ffff:0:169.254.169.254]/token",
            "https://[fec0::1]/token",
            "https://[100::1]/token",
            "https://[2001:2::1]/token",
            "https://[2001:db8::1]/token",
            "https://198.18.0.1/token",
            "https://240.0.0.1/token",
        ] {
            assert!(
                validate_public_remote_url(extra_bad, false).is_err(),
                "RFC 6890 special URL '{extra_bad}' must be rejected"
            );
        }
        assert!(resolve_redirect_url("https://registry.example/v2/", "//evil@registry.example/x").is_err());
        assert!(resolve_redirect_url("https://registry.example/v2/", "//[::1]garbage/x").is_err());
    }
}
