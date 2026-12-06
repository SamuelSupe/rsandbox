pub mod bootstrap;
pub mod import;
pub mod oci;
pub mod sealed_cli;

use crate::config::AppContext;
use crate::crypto::HashingWriter;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::object_store::ObjectStore;
use crate::storage::{atomic_write_file, swap_dir_atomic};
use crate::util::{
    MAX_TAR_TRAILER_BYTES, STANDARD_SYSTEM_BIN_REL_DIRS, drain_bounded, is_forbidden_system_path,
};
use chrono::{DateTime, Utc};
use flate2::{Compression, GzBuilder};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageManifest {
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub source: String,
    pub file_count: usize,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_platform: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub default_env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_workdir: Option<String>,
}

impl ImageManifest {
    pub fn new(
        name: String,
        arch: String,
        source: String,
        file_count: usize,
        total_bytes: u64,
    ) -> Self {
        Self {
            name,
            created_at: Utc::now(),
            arch,
            digest: None,
            source,
            file_count,
            total_bytes,
            oci_reference: None,
            oci_digest: None,
            oci_platform: None,
            default_env: BTreeMap::new(),
            oci_workdir: None,
        }
    }
}

fn validate_image_digest(digest: &str) -> Result<()> {
    if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(SandboxError::invalid_arg("invalid pinned image digest"));
    }
    Ok(())
}

pub struct ImageManager;

impl ImageManager {
    pub fn image_dir(ctx: &AppContext, name: &str) -> Result<PathBuf> {
        validate_identifier(name, "image name")?;
        Ok(ctx.images_dir().join(name))
    }

    pub fn rootfs_dir(ctx: &AppContext, name: &str) -> Result<PathBuf> {
        Ok(Self::image_dir(ctx, name)?.join("rootfs"))
    }

    pub fn manifest_path(ctx: &AppContext, name: &str) -> Result<PathBuf> {
        Ok(Self::image_dir(ctx, name)?.join("manifest.json"))
    }

    pub fn list(ctx: &AppContext) -> Result<Vec<ImageManifest>> {
        let dir = ctx.images_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| SandboxError::io("read images dir", e))? {
            let entry = entry?;
            let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if fname.starts_with('.') || validate_identifier(&fname, "image name").is_err() {
                continue;
            }
            let manifest_file = entry.path().join("manifest.json");
            if manifest_file.is_file() {
                let raw = fs::read_to_string(&manifest_file)?;
                if let Ok(m) = serde_json::from_str::<ImageManifest>(&raw) {
                    out.push(m);
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn hydrated_image_digests(home_dir: &Path) -> BTreeMap<String, String> {
        let images = home_dir.join("images");
        let Ok(aliases) = fs::read_dir(images.join(".hydrated")) else {
            return BTreeMap::new();
        };
        aliases
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                validate_identifier(&name, "image name").ok()?;
                let digest = fs::read_to_string(entry.path()).ok()?;
                validate_image_digest(&digest).ok()?;
                images
                    .join(".versions")
                    .join(&digest)
                    .join("rootfs")
                    .is_dir()
                    .then_some((name, digest))
            })
            .collect()
    }

    pub fn ensure_local(
        ctx: &AppContext,
        name: &str,
        store: Option<&dyn ObjectStore>,
    ) -> Result<PathBuf> {
        let rootfs = Self::rootfs_dir(ctx, name)?;
        let manifest_path = Self::manifest_path(ctx, name)?;
        if rootfs.is_dir() && manifest_path.is_file() {
            return Ok(rootfs);
        }

        // Attempt remote pull from Object Storage if configured, serialized across concurrent
        // processes via exclusive flock + double-checked locking to prevent cold-worker races!
        if let Some(st) = store {
            let remote_manifest_key = format!("images/{name}/manifest.json");
            if let Some(manifest_bytes) = st.get(&remote_manifest_key)? {
                let manifest: ImageManifest = serde_json::from_slice(&manifest_bytes)?;
                let remote_archive_key = match &manifest.digest {
                    Some(digest) => {
                        validate_image_digest(digest)?;
                        format!("images/_versions/{digest}.tar.gz")
                    }
                    None => format!("images/{name}/rootfs.tar.gz"),
                };
                let img_dir = Self::image_dir(ctx, name)?;
                fs::create_dir_all(ctx.images_dir())?;
                let lock_path = ctx.images_dir().join(format!(".pull_{name}.lock"));
                let _lock = crate::storage::SandboxLock::exclusive_blocking(&lock_path)?;

                // Double-check after acquiring cross-process lock: another process may have finished pulling!
                if rootfs.is_dir() && manifest_path.is_file() {
                    return Ok(rootfs);
                }

                // Stage pull inside `ctx.images_dir()` BEFORE creating `images/<name>/` so a failed
                // remote fetch or checksum mismatch never leaves an empty `images/<name>/` directory.
                let tmp_tar = tempfile::Builder::new()
                    .prefix(".pull_rootfs_")
                    .suffix(".tar.gz")
                    .tempfile_in(ctx.images_dir())?;
                let stage_img = tempfile::Builder::new()
                    .prefix(".pull_img_stage_")
                    .tempdir_in(ctx.images_dir())?;
                let stage_rootfs = stage_img.path().join("rootfs");
                fs::create_dir_all(&stage_rootfs)?;
                if st.get_to_file(&remote_archive_key, tmp_tar.path())? {
                    if let Some(digest) = &manifest.digest
                        && sha256_file(tmp_tar.path())? != *digest
                    {
                        return Err(SandboxError::new(
                            ErrorCode::ImageNotFound,
                            "image archive failed integrity verification",
                        ));
                    }
                    import::unpack_archive_rootless(tmp_tar.path(), &stage_rootfs)?;
                    // Populate `.versions/<digest>/` alongside `images/<name>/` so subsequent
                    // offline `resolve_generation` calls always find the pinned digest locally.
                    if let Some(digest) = &manifest.digest {
                        let versions_root = ctx.images_dir().join(".versions");
                        fs::create_dir_all(&versions_root)?;
                        let ver_dir = versions_root.join(digest);
                        let _vlock = crate::storage::SandboxLock::exclusive_blocking(
                            &ver_dir.with_extension("lock"),
                        )?;
                        if !ver_dir.join("rootfs").is_dir() {
                            if ver_dir.exists() {
                                let _ = force_remove_dir_all(&ver_dir);
                            }
                            let ver_stage = tempfile::tempdir_in(&versions_root)?;
                            fs::copy(tmp_tar.path(), ver_stage.path().join("rootfs.tar.gz"))?;
                            let _ = atomic_write_file(
                                &ver_stage.path().join("manifest.json"),
                                &manifest_bytes,
                                None,
                                true,
                            );
                            hardlink_or_copy_dir(&stage_rootfs, &ver_stage.path().join("rootfs"))?;
                            let kept_ver = ver_stage.keep();
                            if fs::rename(&kept_ver, &ver_dir).is_err() {
                                let _ = force_remove_dir_all(&kept_ver);
                            }
                        }
                    }
                    drop(tmp_tar);
                    atomic_write_file(
                        &stage_img.path().join("manifest.json"),
                        &manifest_bytes,
                        None,
                        true,
                    )?;
                    let kept_stage = stage_img.keep();
                    if let Err(e) = swap_dir_atomic(&kept_stage, &img_dir) {
                        let _ = force_remove_dir_all(&kept_stage);
                        return Err(e);
                    }
                    return Ok(rootfs);
                }
            }
        }

        Err(SandboxError::new(
            ErrorCode::ImageNotFound,
            format!(
                "image '{name}' not found locally (run `rsandbox image pull oci://... --as {name}`, `rsandbox image bootstrap {name}`, or `rsandbox image import {name} --from ...`)"
            ),
        ))
    }

    /// Unified atomic image staging & publishing helper shared by `import_image` and `bootstrap_image`.
    /// Packs, hashes, populates `.versions/<digest>`, pushes to object storage, and writes
    /// `manifest.json` inside the staging directory BEFORE swapping into `images/<name>` so any
    /// failure leaves existing local image state completely intact.
    pub(super) fn stage_and_publish<F>(
        ctx: &AppContext,
        name: &str,
        force: bool,
        store: Option<&dyn ObjectStore>,
        build_rootfs: F,
    ) -> Result<ImageManifest>
    where
        F: FnOnce(&Path) -> Result<ImageManifest>,
    {
        let img_dir = Self::image_dir(ctx, name)?;
        fs::create_dir_all(ctx.images_dir())?;
        let _lock = crate::storage::SandboxLock::exclusive_blocking(
            &ctx.images_dir().join(format!(".pull_{name}.lock")),
        )?;
        if !force && img_dir.exists() {
            return Err(SandboxError::new(
                ErrorCode::ImageAlreadyExists,
                format!("image '{name}' already exists (pass --force to overwrite)"),
            ));
        }

        let stage = tempfile::Builder::new()
            .prefix(".img_stage_")
            .tempdir_in(ctx.images_dir())?;
        let stage_rootfs = stage.path().join("rootfs");
        fs::create_dir_all(&stage_rootfs)?;
        let manifest = build_rootfs(&stage_rootfs)?;

        let create_remote_oci_alias = manifest.oci_digest.is_some() && !force;
        let (manifest, manifest_bytes) =
            Self::publish_from_rootfs(ctx, &stage_rootfs, manifest, store, create_remote_oci_alias)?;
        atomic_write_file(&stage.path().join("manifest.json"), &manifest_bytes, None, true)?;

        let kept_stage = stage.keep();
        if let Err(e) = swap_dir_atomic(&kept_stage, &img_dir) {
            let _ = force_remove_dir_all(&kept_stage);
            return Err(e);
        }
        let _ = fs::remove_file(ctx.images_dir().join(".hydrated").join(name));
        Ok(manifest)
    }

    fn publish_from_rootfs(
        ctx: &AppContext,
        src_rootfs: &Path,
        mut manifest: ImageManifest,
        store: Option<&dyn ObjectStore>,
        create_remote_oci_alias: bool,
    ) -> Result<(ImageManifest, Vec<u8>)> {
        let name = manifest.name.clone();
        let versions_root = ctx.images_dir().join(".versions");
        fs::create_dir_all(&versions_root)?;
        let tmp = tempfile::tempdir_in(&versions_root)?;

        // When publishing to an Object Store, pack a deterministic `rootfs.tar.gz` and compute its
        // SHA-256 in a single pass. When running purely locally (`store.is_none()`), skip expensive
        // single-threaded gzip compression and compute a fast deterministic tree digest instead;
        // `push_to_store` / `resolve_generation` lazily packs `rootfs.tar.gz` on first remote sync.
        // A change to OCI defaults must retire warm instances even when the layer bytes are identical.
        let oci_revision = manifest
            .oci_digest
            .as_ref()
            .map(|source| serde_json::to_vec(&(source, &manifest.default_env, &manifest.oci_workdir)))
            .transpose()?
            .map(|metadata| hex::encode(Sha256::digest(metadata)));
        let digest = if store.is_some() {
            let archive = tmp.path().join("rootfs.tar.gz");
            pack_image_archive(src_rootfs, &archive, oci_revision.as_deref())?
        } else {
            compute_deterministic_tree_digest(src_rootfs, oci_revision.as_deref())?
        };
        let dir = versions_root.join(&digest);
        let _lock = crate::storage::SandboxLock::exclusive_blocking(&dir.with_extension("lock"))?;
        if !dir.join("rootfs").is_dir() {
            if dir.exists() {
                let _ = force_remove_dir_all(&dir);
            }
            hardlink_or_copy_dir(src_rootfs, &tmp.path().join("rootfs"))?;
            let kept = tmp.keep();
            if let Err(e) = fs::rename(&kept, &dir) {
                let _ = force_remove_dir_all(&kept);
                return Err(e.into());
            }
        } else if store.is_some() && !dir.join("rootfs.tar.gz").is_file() {
            // Upgrade an existing local-only `.versions/<digest>` entry with its archive before S3 upload.
            let archive = tmp.path().join("rootfs.tar.gz");
            let dst_archive = dir.join("rootfs.tar.gz");
            if fs::rename(&archive, &dst_archive).is_err() {
                fs::copy(&archive, &dst_archive)?;
            }
        }
        manifest.digest = Some(digest.clone());
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        let _ = atomic_write_file(&dir.join("manifest.json"), &bytes, None, true);
        if let Some(st) = store {
            let remote_manifest_key = format!("images/{name}/manifest.json");
            let remote_matches_digest = st
                .get(&remote_manifest_key)?
                .and_then(|raw| serde_json::from_slice::<ImageManifest>(&raw).ok())
                .and_then(|m| m.digest)
                .as_deref()
                == Some(digest.as_str());
            if create_remote_oci_alias || !remote_matches_digest {
                let archive_path = dir.join("rootfs.tar.gz");
                let version_key = format!("images/_versions/{digest}.tar.gz");
                if st.head(&version_key)?.is_none() {
                    st.put_file_with_sha256(&version_key, &archive_path, Some(&digest))?;
                }
                if manifest.oci_digest.is_none() {
                    st.put_file_with_sha256(
                        &format!("images/{name}/rootfs.tar.gz"),
                        &archive_path,
                        Some(&digest),
                    )?;
                }
                if create_remote_oci_alias {
                    // Different Controllers have different staging directories and local locks.
                    st.put_conditional(&remote_manifest_key, &bytes, None)
                        .map_err(|error| {
                            if error.code == ErrorCode::SyncConflict {
                                SandboxError::new(
                                    ErrorCode::ImageAlreadyExists,
                                    format!("image '{name}' already exists (pass --force to overwrite)"),
                                )
                            } else {
                                error
                            }
                        })?;
                } else {
                    st.put(&remote_manifest_key, &bytes, Some("application/json"))?;
                }
            }
        }
        Ok((manifest, bytes))
    }

    pub(super) fn publish_image(
        ctx: &AppContext,
        manifest: ImageManifest,
        store: Option<&dyn ObjectStore>,
    ) -> Result<ImageManifest> {
        let name = manifest.name.clone();
        let src_rootfs = Self::rootfs_dir(ctx, &name)?;
        let (manifest, bytes) = Self::publish_from_rootfs(ctx, &src_rootfs, manifest, store, false)?;
        let path = Self::manifest_path(ctx, &name)?;
        atomic_write_file(&path, &bytes, None, true)?;
        Ok(manifest)
    }

    pub fn push_to_store(ctx: &AppContext, name: &str, store: &dyn ObjectStore) -> Result<()> {
        let path = Self::manifest_path(ctx, name)?;
        let _guard = crate::storage::SandboxLock::exclusive_blocking(
            &ctx.images_dir().join(format!(".pull_{name}.lock")),
        )?;
        let manifest = serde_json::from_slice(&fs::read(path)?)?;
        Self::publish_image(ctx, manifest, Some(store))?;
        Ok(())
    }

    pub fn resolve_generation(
        ctx: &AppContext,
        name: &str,
        pinned: Option<&str>,
        store: Option<&dyn ObjectStore>,
    ) -> Result<(String, PathBuf)> {
        Self::image_dir(ctx, name)?;
        let mut prefetched_remote_manifest: Option<Vec<u8>> = None;
        let digest = if let Some(pin) = pinned {
            pin.to_owned()
        } else {
            let remote = store
                .map(|st| st.get(&format!("images/{name}/manifest.json")))
                .transpose()?
                .flatten();
            let remote_digest = remote
                .as_deref()
                .map(serde_json::from_slice::<ImageManifest>)
                .transpose()?
                .and_then(|m| m.digest);
            if let Some(d) = remote_digest {
                prefetched_remote_manifest = remote;
                d
            } else {
                Self::ensure_local(ctx, name, store)?;
                let _lock = crate::storage::SandboxLock::exclusive_blocking(
                    &ctx.images_dir().join(format!(".pull_{name}.lock")),
                )?;
                let manifest: ImageManifest =
                    serde_json::from_slice(&fs::read(Self::manifest_path(ctx, name)?)?)?;
                if let Some(d) = manifest.digest.clone() {
                    validate_image_digest(&d)?;
                    let archive_path = ctx
                        .images_dir()
                        .join(".versions")
                        .join(&d)
                        .join("rootfs.tar.gz");
                    if let Some(st) = store
                        && st.head(&format!("images/_versions/{d}.tar.gz"))?.is_none()
                    {
                        if archive_path.is_file() {
                            st.put_file_with_sha256(
                                &format!("images/_versions/{d}.tar.gz"),
                                &archive_path,
                                Some(&d),
                            )?;
                        } else {
                            // Local `.versions/<d>/rootfs.tar.gz` was pruned; re-publish cleanly
                            // and return the immutable `.versions/<new_digest>/rootfs` directory.
                            let new_digest =
                                Self::publish_image(ctx, manifest, store)?.digest.unwrap();
                            let new_root = ctx
                                .images_dir()
                                .join(".versions")
                                .join(&new_digest)
                                .join("rootfs");
                            return Ok((new_digest, new_root));
                        }
                    }
                    d
                } else {
                    Self::publish_image(ctx, manifest, store)?.digest.unwrap()
                }
            }
        };
        validate_image_digest(&digest)?;
        let dir = ctx.images_dir().join(".versions").join(&digest);
        let root = dir.join("rootfs");
        if !root.is_dir() {
            fs::create_dir_all(ctx.images_dir().join(".versions"))?;
            let _lock =
                crate::storage::SandboxLock::exclusive_blocking(&dir.with_extension("lock"))?;
            if !root.is_dir() {
                if dir.exists() {
                    let _ = force_remove_dir_all(&dir);
                }
                let tmp = tempfile::tempdir_in(ctx.images_dir().join(".versions"))?;
                let archive = tmp.path().join("rootfs.tar.gz");
                let st = store.ok_or_else(|| {
                    SandboxError::new(
                        ErrorCode::ImageNotFound,
                        "pinned image is unavailable locally",
                    )
                })?;
                if !st.get_to_file(&format!("images/_versions/{digest}.tar.gz"), &archive)?
                    || sha256_file(&archive)? != digest
                {
                    return Err(SandboxError::new(
                        ErrorCode::ImageNotFound,
                        "pinned image is missing or failed integrity verification",
                    ));
                }
                import::unpack_archive_rootless(&archive, &tmp.path().join("rootfs"))?;
                if let Some(ref raw_manifest) = prefetched_remote_manifest {
                    let _ = atomic_write_file(
                        &tmp.path().join("manifest.json"),
                        raw_manifest,
                        None,
                        true,
                    );
                }
                let kept = tmp.keep();
                if let Err(e) = fs::rename(&kept, &dir) {
                    let _ = force_remove_dir_all(&kept);
                    return Err(e.into());
                }
            }
        }
        if let Some(ref raw_manifest) = prefetched_remote_manifest
            && !dir.join("manifest.json").is_file()
        {
            let _ = atomic_write_file(&dir.join("manifest.json"), raw_manifest, None, true);
        }
        if prefetched_remote_manifest.is_some() {
            let aliases = ctx.images_dir().join(".hydrated");
            let alias = aliases.join(name);
            if fs::read_to_string(&alias).ok().as_deref() != Some(digest.as_str())
                && let Err(error) = fs::create_dir_all(&aliases)
                    .map_err(SandboxError::from)
                    .and_then(|()| atomic_write_file(&alias, digest.as_bytes(), None, true))
            {
                tracing::warn!(image = name, %error, "could not record hydrated image alias");
            }
        }
        Ok((digest, root))
    }

    /// Loads the `ImageManifest` for a pinned digest (if cached under `.versions/<digest>`) or
    /// the named local/remote image manifest, returning `Ok(None)` if unavailable.
    pub fn load_manifest(
        ctx: &AppContext,
        name: &str,
        pinned_digest: Option<&str>,
        store: Option<&dyn ObjectStore>,
    ) -> Result<Option<ImageManifest>> {
        if let Some(d) = pinned_digest
            && validate_image_digest(d).is_ok()
        {
            let ver_manifest = ctx.images_dir().join(".versions").join(d).join("manifest.json");
            if ver_manifest.is_file()
                && let Ok(raw) = fs::read(&ver_manifest)
                && let Ok(m) = serde_json::from_slice::<ImageManifest>(&raw)
                && m.name == name
                && m.digest.as_deref() == Some(d)
            {
                return Ok(Some(m));
            }
        }
        if let Ok(local_path) = Self::manifest_path(ctx, name)
            && local_path.is_file()
            && let Ok(raw) = fs::read(&local_path)
            && let Ok(m) = serde_json::from_slice::<ImageManifest>(&raw)
            && (pinned_digest.is_none() || m.digest.as_deref() == pinned_digest)
        {
            return Ok(Some(m));
        }
        if let Some(st) = store
            && validate_identifier(name, "image name").is_ok()
            && let Some(raw) = st.get(&format!("images/{name}/manifest.json"))?
            && let Ok(m) = serde_json::from_slice::<ImageManifest>(&raw)
            && (pinned_digest.is_none() || m.digest.as_deref() == pinned_digest)
        {
            if let Some(d) = pinned_digest
                && validate_image_digest(d).is_ok()
            {
                let ver_dir = ctx.images_dir().join(".versions").join(d);
                if ver_dir.is_dir() {
                    let _ = atomic_write_file(&ver_dir.join("manifest.json"), &raw, None, true);
                }
            }
            return Ok(Some(m));
        }
        Ok(None)
    }

    pub fn remove(ctx: &AppContext, name: &str) -> Result<()> {
        let dir = Self::image_dir(ctx, name)?;
        let _lock = crate::storage::SandboxLock::exclusive_blocking(
            &ctx.images_dir().join(format!(".pull_{name}.lock")),
        )?;
        if !dir.exists() {
            return Err(SandboxError::new(
                ErrorCode::ImageNotFound,
                format!("image '{name}' not found"),
            ));
        }
        force_remove_dir_all(&dir)?;
        Ok(())
    }

    /// Removes the published image alias and its legacy archive. Immutable generations remain
    /// available to sandboxes that were created before the alias was removed.
    pub fn remove_from_store(name: &str, store: &dyn ObjectStore) -> Result<bool> {
        validate_identifier(name, "image name")?;
        let mut removed = false;
        for file in ["manifest.json", "rootfs.tar.gz"] {
            let key = format!("images/{name}/{file}");
            if store.head(&key)?.is_some() {
                store.delete(&key)?;
                removed = true;
            }
        }
        Ok(removed)
    }

    /// Scans `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` across layers (top-most first).
    pub fn scan_commands(layer_roots: &[PathBuf]) -> Vec<(String, String)> {
        Self::scan_commands_with_extra_dirs(layer_roots, &[])
    }

    /// Scans standard bin directories plus any extra read-only `PATH` directories (e.g. from OCI
    /// image `default_env`, such as `/usr/local/go/bin` or `/opt/venv/bin`), resolving every
    /// directory strictly confined inside each rootfs layer (never escaping through symlinks onto host).
    pub fn scan_commands_with_extra_dirs(
        layer_roots: &[PathBuf],
        extra_bin_dirs: &[String],
    ) -> Vec<(String, String)> {
        let mut bin_dirs: Vec<String> = STANDARD_SYSTEM_BIN_REL_DIRS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for extra in extra_bin_dirs {
            let trimmed = extra.trim();
            let abs = if trimmed.starts_with('/') {
                trimmed.to_string()
            } else {
                format!("/{trimmed}")
            };
            if is_forbidden_system_path(&abs) {
                continue;
            }
            let rel = abs.trim_start_matches('/').trim_end_matches('/');
            if rel.is_empty() || rel.split('/').any(|seg| seg == ".." || seg == ".") {
                continue;
            }
            if !bin_dirs.iter().any(|d| d == rel) {
                bin_dirs.push(rel.to_string());
            }
        }
        let mut seen_names = BTreeSet::new();
        let mut results = Vec::new();

        for root in layer_roots {
            for rel_bin in &bin_dirs {
                let Some(dir) =
                    sealed_cli::resolve_existing_confined_dir(root, Path::new(rel_bin))
                else {
                    continue;
                };
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let Some(name) = fname.to_str() else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    let path = entry.path();
                    let is_exec = match fs::symlink_metadata(&path) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                true
                            } else if meta.is_file() {
                                (meta.permissions().mode() & 0o111) != 0
                            } else {
                                false
                            }
                        }
                        Err(_) => false,
                    };
                    if is_exec && seen_names.insert(name.to_string()) {
                        results.push((name.to_string(), format!("/{rel_bin}/{name}")));
                    }
                }
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        results
    }
}

pub fn validate_identifier(s: &str, kind: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 64
        || s != s.trim()
        || s.starts_with('-')
        || s.starts_with('.')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(SandboxError::invalid_arg(format!(
            "invalid {kind} '{s}': use 1..64 ASCII alphanumeric, '-', or '_' characters"
        )));
    }
    Ok(())
}

pub use crate::crypto::sha256_file;

fn hardlink_or_copy_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            hardlink_or_copy_dir(&sp, &dp)?;
            let _ = fs::set_permissions(
                &dp,
                fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700),
            );
        } else if ft.is_symlink() {
            let target = fs::read_link(&sp)?;
            if fs::symlink_metadata(&dp).is_ok() {
                let _ = fs::remove_file(&dp);
            }
            symlink(target, &dp)?;
        } else if ft.is_file() && fs::hard_link(&sp, &dp).is_err() {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

pub fn pack_dir_targz_to_writer<W: Write>(src_dir: &Path, writer: W) -> Result<W> {
    pack_dir_targz_with_header(src_dir, writer, GzBuilder::new())
}

fn pack_dir_targz_with_header<W: Write>(
    src_dir: &Path,
    writer: W,
    header: GzBuilder,
) -> Result<W> {
    let enc = header.write(writer, Compression::fast());
    let mut builder = tar::Builder::new(enc);
    builder.follow_symlinks(false);
    let mut seen_inodes: HashMap<(u64, u64), PathBuf> = HashMap::new();
    append_dir_deterministic(&mut builder, src_dir, Path::new("."), &mut seen_inodes)?;
    let enc = builder.into_inner()?;
    let mut inner = enc.finish()?;
    inner.flush()?;
    Ok(inner)
}

/// Recursively packs `src_dir` into a deterministic tar archive:
/// - Entries sorted lexicographically per directory
/// - Normalized `mtime=0`, `uid=0`, `gid=0` (deterministic SHA-256 across nodes/re-pulls)
/// - Deduplicates multi-link regular files via `EntryType::Link` (prevents hardlink blowup)
/// - Cleanly skips Unix domain sockets (`S_IFSOCK`)
fn append_dir_deterministic<W: Write>(
    builder: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
    seen_inodes: &mut HashMap<(u64, u64), PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let mut entries: Vec<_> = fs::read_dir(src_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_socket() {
            continue;
        }
        let rel = if archive_prefix == Path::new(".") {
            PathBuf::from(entry.file_name())
        } else {
            archive_prefix.join(entry.file_name())
        };
        let mode = meta.permissions().mode() & 0o7777;

        if ft.is_dir() {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Directory);
            hdr.set_mode(mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_mtime(0);
            hdr.set_size(0);
            builder.append_data(&mut hdr, &rel, std::io::empty())?;
            append_dir_deterministic(builder, &path, &rel, seen_inodes)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?;
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_mode(0o777);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_mtime(0);
            hdr.set_size(0);
            builder.append_link(&mut hdr, &rel, &target)?;
        } else if ft.is_file() {
            let key = (meta.dev(), meta.ino());
            if meta.nlink() > 1
                && let Some(first_rel) = seen_inodes.get(&key)
            {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Link);
                hdr.set_mode(mode);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_mtime(0);
                hdr.set_size(0);
                builder.append_link(&mut hdr, &rel, first_rel)?;
                continue;
            }
            if meta.nlink() > 1 {
                seen_inodes.insert(key, rel.clone());
            }
            let mut f = fs::File::open(&path)?;
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_mode(mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_mtime(0);
            hdr.set_size(meta.len());
            builder.append_data(&mut hdr, &rel, &mut f)?;
        } else if ft.is_char_device() && meta.rdev() == 0 {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Char);
            hdr.set_mode(mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_mtime(0);
            hdr.set_size(0);
            let _ = hdr.set_device_major(0);
            let _ = hdr.set_device_minor(0);
            builder.append_data(&mut hdr, &rel, std::io::empty())?;
        }
    }
    Ok(())
}

/// Computes a fast deterministic SHA-256 digest of a rootfs directory tree (sorted paths, types,
/// modes, symlink targets, and file contents) without running gzip compression.
fn compute_deterministic_tree_digest(src_dir: &Path, oci_revision: Option<&str>) -> Result<String> {
    fn walk(
        cur: &Path,
        prefix: &Path,
        hasher: &mut Sha256,
        buf: &mut [u8],
        seen_inodes: &mut HashMap<(u64, u64), [u8; 32]>,
    ) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            let ft = meta.file_type();
            let rel = if prefix.as_os_str().is_empty() {
                PathBuf::from(entry.file_name())
            } else {
                prefix.join(entry.file_name())
            };
            hasher.update(rel.as_os_str().as_bytes());
            hasher.update(b"\0");
            hasher.update((meta.permissions().mode() & 0o7777).to_le_bytes());
            if ft.is_dir() {
                hasher.update(b"D");
                walk(&path, &rel, hasher, buf, seen_inodes)?;
            } else if ft.is_symlink() {
                hasher.update(b"L");
                let target = fs::read_link(&path)?;
                hasher.update(target.as_os_str().as_bytes());
                hasher.update(b"\0");
            } else if ft.is_file() {
                hasher.update(b"F");
                hasher.update(meta.len().to_le_bytes());
                let key = (meta.dev(), meta.ino());
                if meta.nlink() > 1
                    && let Some(cached_digest) = seen_inodes.get(&key)
                {
                    hasher.update(cached_digest);
                    continue;
                }
                let mut f = fs::File::open(&path)?;
                let mut file_hasher = Sha256::new();
                loop {
                    let n = f.read(buf)?;
                    if n == 0 {
                        break;
                    }
                    file_hasher.update(&buf[..n]);
                }
                let d: [u8; 32] = file_hasher.finalize().into();
                if meta.nlink() > 1 {
                    seen_inodes.insert(key, d);
                }
                hasher.update(d);
            }
        }
        Ok(())
    }
    let mut hasher = Sha256::new();
    hasher.update(b"RSBX_TREE_V1\0");
    if let Some(revision) = oci_revision {
        hasher.update(b"oci\0");
        hasher.update(revision);
        hasher.update(b"\0");
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut seen_inodes = HashMap::new();
    walk(src_dir, Path::new(""), &mut hasher, &mut buf, &mut seen_inodes)?;
    Ok(hex::encode(hasher.finalize()))
}

pub fn pack_dir_targz_with_sha256(src_dir: &Path, dst_tar_gz: &Path) -> Result<String> {
    pack_image_archive(src_dir, dst_tar_gz, None)
}

fn pack_image_archive(
    src_dir: &Path,
    dst_tar_gz: &Path,
    oci_revision: Option<&str>,
) -> Result<String> {
    let f = fs::File::create(dst_tar_gz)?;
    let bw = BufWriter::with_capacity(64 * 1024, f);
    let hw = HashingWriter::new(bw);
    // Keep the archive checksum verifiable by every reader, including older workers.
    let header = match oci_revision {
        Some(revision) => GzBuilder::new().comment(revision.as_bytes()),
        None => GzBuilder::new(),
    };
    let hw = pack_dir_targz_with_header(src_dir, hw, header)?;
    let (_, _, sha256) = hw.into_inner_and_hex();
    Ok(sha256)
}

pub fn pack_dir_targz(src_dir: &Path, dst_tar_gz: &Path) -> Result<()> {
    let _ = pack_dir_targz_with_sha256(src_dir, dst_tar_gz)?;
    Ok(())
}

pub fn unpack_targz_to_dir(src_tar_gz: &Path, dst_dir: &Path) -> Result<()> {
    import::unpack_archive_rootless(src_tar_gz, dst_dir)
}

pub(crate) fn unpack_overlay_upper_targz(src_tar_gz: &Path, dst_dir: &Path) -> Result<Vec<String>> {
    import::unpack_overlay_upper_targz(src_tar_gz, dst_dir)
}

pub fn unpack_targz_from_reader<R: Read>(reader: R, dst_dir: &Path) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    let mut gz = MultiGzDecoder::new(reader);
    import::unpack_tar_reader(&mut gz, dst_dir)?;
    // Drain trailing gzip trailer bytes strictly bounded so decompression bombs cannot spin CPU.
    drain_bounded(&mut gz, MAX_TAR_TRAILER_BYTES, "gzip stream")?;
    Ok(())
}

pub fn is_gzip_file(path: &Path) -> Result<bool> {
    let mut f = fs::File::open(path)?;
    let mut magic = [0u8; 2];
    if f.read(&mut magic)? < 2 {
        return Ok(false);
    }
    Ok(magic == [0x1f, 0x8b])
}

/// Makes all directories user-writable before recursive removal so rootless read-only dirs (`0555`) never fail `rm -rf`.
pub fn force_remove_dir_all(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    make_tree_user_writable(dir);
    fs::remove_dir_all(dir).map_err(|e| SandboxError::io(format!("remove {}", dir.display()), e))
}

fn make_tree_user_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        let mode = meta.permissions().mode();
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700));
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                make_tree_user_writable(&entry.path());
            }
        }
    } else {
        let mode = meta.permissions().mode();
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o600));
    }
}

pub fn count_tree_stats(dir: &Path) -> (usize, u64) {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    fn walk(cur: &Path, seen_inodes: &mut HashSet<(u64, u64)>) -> (usize, u64) {
        let mut files = 0usize;
        let mut bytes = 0u64;
        let Ok(entries) = fs::read_dir(cur) else {
            return (0, 0);
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                let (f, b) = walk(&p, seen_inodes);
                files += f;
                bytes += b;
            } else {
                files += 1;
                if meta.is_file() && seen_inodes.insert((meta.dev(), meta.ino())) {
                    bytes = bytes.saturating_add(meta.len());
                }
            }
        }
        (files, bytes)
    }
    let mut seen_inodes = HashSet::new();
    walk(dir, &mut seen_inodes)
}
