pub mod bootstrap;
pub mod import;
pub mod oci;
pub mod sealed_cli;

use crate::config::AppContext;
use crate::crypto::HashingWriter;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::{SandboxLock, atomic_write_file, object_store::ObjectStore, swap_dir_atomic};
use crate::util::{MAX_TAR_TRAILER_BYTES, STANDARD_SYSTEM_BIN_REL_DIRS, drain_bounded, is_forbidden_system_path};
use chrono::{DateTime, Utc};
use flate2::{Compression, GzBuilder, read::MultiGzDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

pub use crate::crypto::sha256_file;
pub(crate) use import::unpack_overlay_upper_targz;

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
    pub fn new(name: String, arch: String, source: String, file_count: usize, total_bytes: u64) -> Self {
        Self {
            name, created_at: Utc::now(), arch, digest: None, source, file_count, total_bytes,
            oci_reference: None, oci_digest: None, oci_platform: None, default_env: BTreeMap::new(), oci_workdir: None,
        }
    }
}

pub(crate) fn validate_image_digest(digest: &str) -> Result<()> {
    if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(SandboxError::invalid_arg("invalid pinned image digest"));
    }
    Ok(())
}

pub(crate) fn collect_bin_rel_dirs(extra_bin_dirs: &[String]) -> Vec<String> {
    let mut bin_dirs: Vec<String> = STANDARD_SYSTEM_BIN_REL_DIRS.iter().map(|s| (*s).to_string()).collect();
    for extra in extra_bin_dirs {
        let t = extra.trim();
        let abs = if t.starts_with('/') { t.to_string() } else { format!("/{t}") };
        if is_forbidden_system_path(&abs) { continue; }
        let rel = abs.trim_start_matches('/').trim_end_matches('/');
        if !rel.is_empty() && !rel.split('/').any(|seg| seg == ".." || seg == ".") && !bin_dirs.iter().any(|d| d == rel) {
            bin_dirs.push(rel.to_string());
        }
    }
    bin_dirs
}

fn commit_stage_dir(stage: tempfile::TempDir, dst: &Path, atomic_swap: bool) -> Result<()> {
    let kept = stage.keep();
    let res = if atomic_swap { swap_dir_atomic(&kept, dst) } else { fs::rename(&kept, dst).map_err(SandboxError::from) };
    if let Err(e) = res { let _ = force_remove_dir_all(&kept); return Err(e); }
    Ok(())
}

pub struct ImageManager;

impl ImageManager {
    pub fn image_dir(ctx: &AppContext, name: &str) -> Result<PathBuf> {
        validate_identifier(name, "image name")?;
        Ok(ctx.images_dir().join(name))
    }
    pub fn rootfs_dir(ctx: &AppContext, name: &str) -> Result<PathBuf> { Ok(Self::image_dir(ctx, name)?.join("rootfs")) }
    pub fn manifest_path(ctx: &AppContext, name: &str) -> Result<PathBuf> { Ok(Self::image_dir(ctx, name)?.join("manifest.json")) }

    fn pull_lock(ctx: &AppContext, name: &str) -> Result<SandboxLock> {
        fs::create_dir_all(ctx.images_dir())?;
        SandboxLock::exclusive_blocking(&ctx.images_dir().join(format!(".pull_{name}.lock")))
    }

    pub fn list(ctx: &AppContext) -> Result<Vec<ImageManifest>> {
        let dir = ctx.images_dir();
        if !dir.exists() { return Ok(Vec::new()); }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| SandboxError::io("read images dir", e))? {
            let entry = entry?;
            let Some(fname) = entry.file_name().to_str().map(str::to_string) else { continue };
            if fname.starts_with('.') || validate_identifier(&fname, "image name").is_err() { continue; }
            let mf = entry.path().join("manifest.json");
            if mf.is_file() && let Ok(m) = serde_json::from_str::<ImageManifest>(&fs::read_to_string(&mf)?) { out.push(m); }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn hydrated_image_digests(home_dir: &Path) -> BTreeMap<String, String> {
        let images = home_dir.join("images");
        let Ok(aliases) = fs::read_dir(images.join(".hydrated")) else { return BTreeMap::new() };
        aliases.flatten().filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            validate_identifier(&name, "image name").ok()?;
            let digest = fs::read_to_string(e.path()).ok()?;
            validate_image_digest(&digest).ok()?;
            images.join(".versions").join(&digest).join("rootfs").is_dir().then_some((name, digest))
        }).collect()
    }

    pub fn ensure_local(ctx: &AppContext, name: &str, store: Option<&dyn ObjectStore>) -> Result<PathBuf> {
        let (rootfs, manifest_path) = (Self::rootfs_dir(ctx, name)?, Self::manifest_path(ctx, name)?);
        if rootfs.is_dir() && manifest_path.is_file() { return Ok(rootfs); }

        if let Some(st) = store && let Some(manifest_bytes) = st.get(&format!("images/{name}/manifest.json"))? {
            let manifest: ImageManifest = serde_json::from_slice(&manifest_bytes)?;
            let remote_archive_key = match &manifest.digest {
                Some(d) => { validate_image_digest(d)?; format!("images/_versions/{d}.tar.gz") }
                None => format!("images/{name}/rootfs.tar.gz"),
            };
            let img_dir = Self::image_dir(ctx, name)?;
            let _lock = Self::pull_lock(ctx, name)?;
            if rootfs.is_dir() && manifest_path.is_file() { return Ok(rootfs); }

            let tmp_tar = tempfile::Builder::new().prefix(".pull_rootfs_").suffix(".tar.gz").tempfile_in(ctx.images_dir())?;
            let stage_img = tempfile::Builder::new().prefix(".pull_img_stage_").tempdir_in(ctx.images_dir())?;
            let stage_rootfs = stage_img.path().join("rootfs");
            fs::create_dir_all(&stage_rootfs)?;
            if st.get_to_file(&remote_archive_key, tmp_tar.path())? {
                if let Some(d) = &manifest.digest && sha256_file(tmp_tar.path())? != *d {
                    return Err(SandboxError::img_not_found("image archive failed integrity verification"));
                }
                import::unpack_archive_rootless(tmp_tar.path(), &stage_rootfs)?;
                if let Some(d) = &manifest.digest {
                    let versions_root = ctx.images_dir().join(".versions");
                    fs::create_dir_all(&versions_root)?;
                    let ver_dir = versions_root.join(d);
                    let _vlock = SandboxLock::exclusive_blocking(&ver_dir.with_extension("lock"))?;
                    if !ver_dir.join("rootfs").is_dir() {
                        if ver_dir.exists() { let _ = force_remove_dir_all(&ver_dir); }
                        let ver_stage = tempfile::tempdir_in(&versions_root)?;
                        fs::copy(tmp_tar.path(), ver_stage.path().join("rootfs.tar.gz"))?;
                        let _ = atomic_write_file(&ver_stage.path().join("manifest.json"), &manifest_bytes, None, true);
                        hardlink_or_copy_dir(&stage_rootfs, &ver_stage.path().join("rootfs"))?;
                        let _ = commit_stage_dir(ver_stage, &ver_dir, false);
                    }
                }
                drop(tmp_tar);
                atomic_write_file(&stage_img.path().join("manifest.json"), &manifest_bytes, None, true)?;
                commit_stage_dir(stage_img, &img_dir, true)?;
                return Ok(rootfs);
            }
        }
        if name == "default" && store.is_none() && bootstrap::ensure_bundled_default(ctx)? {
            return Ok(rootfs);
        }
        Err(SandboxError::img_not_found(format!(
            "image '{name}' not found locally (run `rsandbox image pull oci://... --as {name}`, `rsandbox image bootstrap {name}`, or `rsandbox image import {name} --from ...`)"
        )))
    }

    pub(super) fn stage_and_publish<F>(
        ctx: &AppContext,
        name: &str,
        force: bool,
        store: Option<&dyn ObjectStore>,
        build_rootfs: F,
    ) -> Result<ImageManifest>
    where F: FnOnce(&Path) -> Result<ImageManifest> {
        let img_dir = Self::image_dir(ctx, name)?;
        let _lock = Self::pull_lock(ctx, name)?;
        if !force && img_dir.exists() {
            return Err(SandboxError::img_exists(format!("image '{name}' already exists (pass --force to overwrite)")));
        }
        let stage = tempfile::Builder::new().prefix(".img_stage_").tempdir_in(ctx.images_dir())?;
        let stage_rootfs = stage.path().join("rootfs");
        fs::create_dir_all(&stage_rootfs)?;
        let manifest = build_rootfs(&stage_rootfs)?;
        let create_remote_oci_alias = manifest.oci_digest.is_some() && !force;
        let (manifest, manifest_bytes) = Self::publish_from_rootfs(ctx, &stage_rootfs, manifest, store, create_remote_oci_alias)?;
        atomic_write_file(&stage.path().join("manifest.json"), &manifest_bytes, None, true)?;
        commit_stage_dir(stage, &img_dir, true)?;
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
        let (name, versions_root) = (manifest.name.clone(), ctx.images_dir().join(".versions"));
        fs::create_dir_all(&versions_root)?;
        let tmp = tempfile::tempdir_in(&versions_root)?;
        let oci_revision = manifest.oci_digest.as_ref()
            .map(|src| serde_json::to_vec(&(src, &manifest.default_env, &manifest.oci_workdir)))
            .transpose()?.map(|meta| hex::encode(Sha256::digest(meta)));
        let digest = if store.is_some() {
            pack_image_archive(src_rootfs, &tmp.path().join("rootfs.tar.gz"), oci_revision.as_deref())?
        } else {
            compute_deterministic_tree_digest(src_rootfs, oci_revision.as_deref())?
        };
        let dir = versions_root.join(&digest);
        let _lock = SandboxLock::exclusive_blocking(&dir.with_extension("lock"))?;
        manifest.digest = Some(digest.clone());
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        if !dir.join("rootfs").is_dir() {
            if dir.exists() { let _ = force_remove_dir_all(&dir); }
            hardlink_or_copy_dir(src_rootfs, &tmp.path().join("rootfs"))?;
            // Write manifest.json INSIDE the staging dir before atomic rename so concurrent
            // `resolve_generation` / `load_manifest` callers never observe an incomplete version dir.
            atomic_write_file(&tmp.path().join("manifest.json"), &bytes, None, true)?;
            commit_stage_dir(tmp, &dir, false)?;
        } else {
            if store.is_some() && !dir.join("rootfs.tar.gz").is_file() {
                let (src_a, dst_a) = (tmp.path().join("rootfs.tar.gz"), dir.join("rootfs.tar.gz"));
                if fs::rename(&src_a, &dst_a).is_err() { fs::copy(&src_a, &dst_a)?; }
            }
            let _ = atomic_write_file(&dir.join("manifest.json"), &bytes, None, true);
        }
        if let Some(st) = store {
            let remote_key = format!("images/{name}/manifest.json");
            let remote_matches = st.get(&remote_key)?.and_then(|r| serde_json::from_slice::<ImageManifest>(&r).ok())
                .and_then(|m| m.digest).as_deref() == Some(digest.as_str());
            if create_remote_oci_alias || !remote_matches {
                let (archive_path, ver_key) = (dir.join("rootfs.tar.gz"), format!("images/_versions/{digest}.tar.gz"));
                if st.head(&ver_key)?.is_none() { st.put_file_with_sha256(&ver_key, &archive_path, Some(&digest))?; }
                if manifest.oci_digest.is_none() {
                    st.put_file_with_sha256(&format!("images/{name}/rootfs.tar.gz"), &archive_path, Some(&digest))?;
                }
                if create_remote_oci_alias {
                    st.put_conditional(&remote_key, &bytes, None).map_err(|e| {
                        if e.code == ErrorCode::SyncConflict {
                            SandboxError::img_exists(format!("image '{name}' already exists (pass --force to overwrite)"))
                        } else { e }
                    })?;
                } else {
                    st.put(&remote_key, &bytes, Some("application/json"))?;
                }
            }
        }
        Ok((manifest, bytes))
    }

    /// Packs a local offline-created image generation (`RSBX_TREE_V1` digest) into a deterministic
    /// `.tar.gz` archive, registers it under `.versions/{tar_digest}`, and uploads
    /// `images/_versions/{tar_digest}.tar.gz` to `store` without clobbering any existing remote tag.
    pub(crate) fn publish_generation_archive_only(
        ctx: &AppContext,
        src_rootfs: &Path,
        mut manifest: ImageManifest,
        store: &dyn ObjectStore,
    ) -> Result<String> {
        let versions_root = ctx.images_dir().join(".versions");
        fs::create_dir_all(&versions_root)?;
        let tmp = tempfile::tempdir_in(&versions_root)?;
        let oci_revision = manifest.oci_digest.as_ref()
            .map(|src| serde_json::to_vec(&(src, &manifest.default_env, &manifest.oci_workdir)))
            .transpose()?.map(|meta| hex::encode(Sha256::digest(meta)));
        let digest = pack_image_archive(src_rootfs, &tmp.path().join("rootfs.tar.gz"), oci_revision.as_deref())?;
        let dir = versions_root.join(&digest);
        let _lock = SandboxLock::exclusive_blocking(&dir.with_extension("lock"))?;
        manifest.digest = Some(digest.clone());
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        if !dir.join("rootfs").is_dir() {
            if dir.exists() { let _ = force_remove_dir_all(&dir); }
            hardlink_or_copy_dir(src_rootfs, &tmp.path().join("rootfs"))?;
            atomic_write_file(&tmp.path().join("manifest.json"), &bytes, None, true)?;
            commit_stage_dir(tmp, &dir, false)?;
        } else {
            if !dir.join("rootfs.tar.gz").is_file() {
                let (src_a, dst_a) = (tmp.path().join("rootfs.tar.gz"), dir.join("rootfs.tar.gz"));
                if fs::rename(&src_a, &dst_a).is_err() { fs::copy(&src_a, &dst_a)?; }
            }
            let _ = atomic_write_file(&dir.join("manifest.json"), &bytes, None, true);
        }
        let (archive_path, ver_key) = (dir.join("rootfs.tar.gz"), format!("images/_versions/{digest}.tar.gz"));
        if store.head(&ver_key)?.is_none() {
            store.put_file_with_sha256(&ver_key, &archive_path, Some(&digest))?;
        }
        Ok(digest)
    }

    pub(super) fn publish_image(ctx: &AppContext, manifest: ImageManifest, store: Option<&dyn ObjectStore>) -> Result<ImageManifest> {
        let name = manifest.name.clone();
        let (manifest, bytes) = Self::publish_from_rootfs(ctx, &Self::rootfs_dir(ctx, &name)?, manifest, store, false)?;
        atomic_write_file(&Self::manifest_path(ctx, &name)?, &bytes, None, true)?;
        Ok(manifest)
    }

    pub fn push_to_store(ctx: &AppContext, name: &str, store: &dyn ObjectStore) -> Result<()> {
        let path = Self::manifest_path(ctx, name)?;
        let _guard = Self::pull_lock(ctx, name)?;
        Self::publish_image(ctx, serde_json::from_slice(&fs::read(path)?)?, Some(store))?;
        Ok(())
    }

    pub fn resolve_generation(ctx: &AppContext, name: &str, pinned: Option<&str>, store: Option<&dyn ObjectStore>) -> Result<(String, PathBuf)> {
        Self::image_dir(ctx, name)?;
        let mut prefetched_remote: Option<Vec<u8>> = None;
        let digest = if let Some(pin) = pinned {
            pin.to_owned()
        } else {
            let remote = store.map(|st| st.get(&format!("images/{name}/manifest.json"))).transpose()?.flatten();
            if let Some(d) = remote.as_deref().map(serde_json::from_slice::<ImageManifest>).transpose()?.and_then(|m| m.digest) {
                prefetched_remote = remote;
                d
            } else {
                Self::ensure_local(ctx, name, store)?;
                let _lock = Self::pull_lock(ctx, name)?;
                let manifest: ImageManifest = serde_json::from_slice(&fs::read(Self::manifest_path(ctx, name)?)?)?;
                if let Some(d) = manifest.digest.clone() {
                    validate_image_digest(&d)?;
                    let archive_path = ctx.images_dir().join(".versions").join(&d).join("rootfs.tar.gz");
                    if let Some(st) = store && st.head(&format!("images/_versions/{d}.tar.gz"))?.is_none() {
                        if archive_path.is_file() {
                            st.put_file_with_sha256(&format!("images/_versions/{d}.tar.gz"), &archive_path, Some(&d))?;
                        } else {
                            let new_d = Self::publish_image(ctx, manifest, store)?.digest.unwrap();
                            return Ok((new_d.clone(), ctx.images_dir().join(".versions").join(&new_d).join("rootfs")));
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
            let _lock = SandboxLock::exclusive_blocking(&dir.with_extension("lock"))?;
            if !root.is_dir() {
                if dir.exists() { let _ = force_remove_dir_all(&dir); }
                let tmp = tempfile::tempdir_in(ctx.images_dir().join(".versions"))?;
                let archive = tmp.path().join("rootfs.tar.gz");
                let st = store.ok_or_else(|| SandboxError::img_not_found("pinned image is unavailable locally"))?;
                if !st.get_to_file(&format!("images/_versions/{digest}.tar.gz"), &archive)? || sha256_file(&archive)? != digest {
                    return Err(SandboxError::img_not_found("pinned image is missing or failed integrity verification"));
                }
                import::unpack_archive_rootless(&archive, &tmp.path().join("rootfs"))?;
                if let Some(ref raw) = prefetched_remote { let _ = atomic_write_file(&tmp.path().join("manifest.json"), raw, None, true); }
                commit_stage_dir(tmp, &dir, false)?;
            }
        }
        if let Some(ref raw) = prefetched_remote {
            if !dir.join("manifest.json").is_file() { let _ = atomic_write_file(&dir.join("manifest.json"), raw, None, true); }
            let aliases = ctx.images_dir().join(".hydrated");
            let alias = aliases.join(name);
            if fs::read_to_string(&alias).ok().as_deref() != Some(digest.as_str())
                && let Err(error) = fs::create_dir_all(&aliases).map_err(SandboxError::from)
                    .and_then(|()| atomic_write_file(&alias, digest.as_bytes(), None, true))
            {
                tracing::warn!(image = name, %error, "could not record hydrated image alias");
            }
        }
        Ok((digest, root))
    }

    pub fn load_manifest(ctx: &AppContext, name: &str, pinned_digest: Option<&str>, store: Option<&dyn ObjectStore>) -> Result<Option<ImageManifest>> {
        if let Some(d) = pinned_digest && validate_image_digest(d).is_ok() {
            let p = ctx.images_dir().join(".versions").join(d).join("manifest.json");
            if p.is_file() && let Some(m) = fs::read(&p).ok().and_then(|r| serde_json::from_slice::<ImageManifest>(&r).ok())
                && m.name == name && m.digest.as_deref() == Some(d)
            {
                return Ok(Some(m));
            }
        }
        if let Ok(p) = Self::manifest_path(ctx, name) && p.is_file()
            && let Some(m) = fs::read(&p).ok().and_then(|r| serde_json::from_slice::<ImageManifest>(&r).ok())
            && (pinned_digest.is_none() || m.digest.as_deref() == pinned_digest)
        {
            return Ok(Some(m));
        }
        if let Some(st) = store && validate_identifier(name, "image name").is_ok()
            && let Some(raw) = st.get(&format!("images/{name}/manifest.json"))?
            && let Ok(m) = serde_json::from_slice::<ImageManifest>(&raw)
            && (pinned_digest.is_none() || m.digest.as_deref() == pinned_digest)
        {
            if let Some(d) = pinned_digest && validate_image_digest(d).is_ok() {
                let ver_dir = ctx.images_dir().join(".versions").join(d);
                if ver_dir.is_dir() { let _ = atomic_write_file(&ver_dir.join("manifest.json"), &raw, None, true); }
            }
            return Ok(Some(m));
        }
        Ok(None)
    }

    pub fn remove(ctx: &AppContext, name: &str) -> Result<()> {
        let dir = Self::image_dir(ctx, name)?;
        let _lock = Self::pull_lock(ctx, name)?;
        let hydrated_alias = ctx.images_dir().join(".hydrated").join(name);
        if !dir.exists() {
            if hydrated_alias.exists() {
                let _ = fs::remove_file(&hydrated_alias);
                return Ok(());
            }
            return Err(SandboxError::img_not_found(format!("image '{name}' not found")));
        }
        let res = force_remove_dir_all(&dir);
        let _ = fs::remove_file(&hydrated_alias);
        res
    }

    pub fn remove_from_store(name: &str, store: &dyn ObjectStore) -> Result<bool> {
        validate_identifier(name, "image name")?;
        let mut removed = false;
        for file in ["manifest.json", "rootfs.tar.gz"] {
            let key = format!("images/{name}/{file}");
            if store.head(&key)?.is_some() { store.delete(&key)?; removed = true; }
        }
        Ok(removed)
    }

    pub fn scan_commands(layer_roots: &[PathBuf]) -> Vec<(String, String)> { Self::scan_commands_with_extra_dirs(layer_roots, &[]) }

    pub fn scan_commands_with_extra_dirs(layer_roots: &[PathBuf], extra_bin_dirs: &[String]) -> Vec<(String, String)> {
        let (bin_dirs, mut seen, mut results) = (collect_bin_rel_dirs(extra_bin_dirs), BTreeSet::new(), Vec::new());
        for root in layer_roots {
            for rel_bin in &bin_dirs {
                let Some(dir) = sealed_cli::resolve_existing_confined_dir(root, Path::new(rel_bin)) else { continue };
                let Ok(entries) = fs::read_dir(&dir) else { continue };
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let Some(name) = fname.to_str().filter(|n| !n.starts_with('.')) else { continue };
                    let is_exec = fs::symlink_metadata(entry.path())
                        .is_ok_and(|m| m.file_type().is_symlink() || (m.is_file() && (m.permissions().mode() & 0o111) != 0));
                    if is_exec && seen.insert(name.to_string()) { results.push((name.to_string(), format!("/{rel_bin}/{name}"))); }
                }
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        results
    }
}

pub fn validate_identifier(s: &str, kind: &str) -> Result<()> {
    if s.is_empty() || s.len() > 64 || s != s.trim() || s.starts_with('-') || s.starts_with('.')
        || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(SandboxError::invalid_arg(format!("invalid {kind} '{s}': use 1..64 ASCII alphanumeric, '-', or '_' characters")));
    }
    Ok(())
}

struct ModeRestoreGuard {
    entries: Vec<(PathBuf, u32)>,
}

impl ModeRestoreGuard {
    fn new() -> Self { Self { entries: Vec::new() } }
    fn temp_chmod_dir(&mut self, dir: &Path) -> Option<u32> {
        let meta = fs::symlink_metadata(dir).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() { return None; }
        let orig = meta.permissions().mode() & 0o7777;
        if (orig & 0o700) == 0o700 { return None; }
        if fs::set_permissions(dir, fs::Permissions::from_mode(orig | 0o700)).is_ok() {
            self.entries.push((dir.to_path_buf(), orig));
            Some(orig)
        } else {
            None
        }
    }
    fn temp_chmod_file(&mut self, file: &Path) -> Option<u32> {
        let meta = fs::symlink_metadata(file).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() { return None; }
        let orig = meta.permissions().mode() & 0o7777;
        if (orig & 0o400) == 0o400 { return None; }
        if fs::set_permissions(file, fs::Permissions::from_mode(orig | 0o400)).is_ok() {
            self.entries.push((file.to_path_buf(), orig));
            Some(orig)
        } else {
            None
        }
    }
}

impl Drop for ModeRestoreGuard {
    fn drop(&mut self) {
        for (p, orig) in self.entries.drain(..).rev() {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(orig));
        }
    }
}

fn read_dir_handling_eacces(dir: &Path, guard: &mut ModeRestoreGuard) -> std::io::Result<Vec<fs::DirEntry>> {
    if let Ok(sm) = fs::symlink_metadata(dir) && !sm.file_type().is_symlink() && sm.is_dir() && (sm.permissions().mode() & 0o500) != 0o500 {
        let _ = guard.temp_chmod_dir(dir);
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && guard.temp_chmod_dir(dir).is_some() => fs::read_dir(dir)?,
        Err(e) => return Err(e),
    };
    rd.collect::<std::io::Result<Vec<_>>>()
}

fn hardlink_or_copy_dir(src: &Path, dst: &Path) -> Result<()> {
    let mut restore = ModeRestoreGuard::new();
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(src.to_path_buf(), dst.to_path_buf(), 0)];
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    while let Some((cur_src, cur_dst, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        fs::create_dir_all(&cur_dst)?;
        let entries = read_dir_handling_eacces(&cur_src, &mut restore)?;
        for entry in entries {
            let (sp, dp) = (entry.path(), cur_dst.join(entry.file_name()));
            let meta = fs::symlink_metadata(&sp)?;
            let ft = meta.file_type();
            if ft.is_dir() {
                dir_modes.push((dp.clone(), (meta.permissions().mode() & 0o0777) | 0o700));
                stack.push((sp, dp, depth + 1));
            } else if ft.is_symlink() {
                if fs::symlink_metadata(&dp).is_ok() { let _ = fs::remove_file(&dp); }
                symlink(fs::read_link(&sp)?, &dp)?;
            } else if ft.is_file() && fs::hard_link(&sp, &dp).is_err()
                && let Err(e) = fs::copy(&sp, &dp)
            {
                if e.kind() == std::io::ErrorKind::PermissionDenied && restore.temp_chmod_file(&sp).is_some() {
                    fs::copy(&sp, &dp)?;
                } else {
                    return Err(e.into());
                }
            }
        }
    }
    for (dp, mode) in dir_modes.into_iter().rev() {
        let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(mode));
    }
    Ok(())
}

pub fn pack_dir_targz_to_writer<W: Write>(src_dir: &Path, writer: W) -> Result<W> {
    pack_dir_targz_with_header(src_dir, writer, GzBuilder::new())
}

fn pack_dir_targz_with_header<W: Write>(src_dir: &Path, writer: W, header: GzBuilder) -> Result<W> {
    let mut builder = tar::Builder::new(header.write(writer, Compression::fast()));
    builder.follow_symlinks(false);
    append_dir_deterministic(&mut builder, src_dir, Path::new("."), &mut HashMap::new())?;
    let mut inner = builder.into_inner()?.finish()?;
    inner.flush()?;
    Ok(inner)
}

fn gnu_tar_header(kind: tar::EntryType, mode: u32, size: u64) -> tar::Header {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(kind);
    hdr.set_mode(mode);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_mtime(0);
    hdr.set_size(size);
    hdr
}

/// Reads exactly `remaining` bytes from an open file, zero-padding if a concurrently
/// mutated live file shrinks mid-read so tar serialization never aborts with size mismatch.
struct ExactLenFileReader {
    file: fs::File,
    remaining: u64,
    #[cfg(target_os = "linux")]
    orig_mode: Option<u32>,
}
#[cfg(target_os = "linux")]
impl Drop for ExactLenFileReader {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        if let Some(orig) = self.orig_mode {
            unsafe { let _ = libc::fchmod(self.file.as_raw_fd(), orig as libc::mode_t); }
        }
    }
}
impl Read for ExactLenFileReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() { return Ok(0); }
        let cap = buf.len().min(self.remaining as usize);
        let n = self.file.read(&mut buf[..cap])?;
        if n == 0 {
            buf[..cap].fill(0);
            self.remaining -= cap as u64;
            return Ok(cap);
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[cfg(target_os = "linux")]
fn linux_readlinkat(dir_fd: libc::c_int, cname: &std::ffi::CStr) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut cap = 4096usize;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe { libc::readlinkat(dir_fd, cname.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 { return Err(std::io::Error::last_os_error()); }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)));
        }
        if cap >= 65536 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "symlink target exceeds 64 KiB"));
        }
        cap *= 2;
    }
}

#[cfg(target_os = "linux")]
fn linux_is_overlay_opaque_at(dir_fd: libc::c_int, cname: &std::ffi::CStr) -> bool {
    let mut path_bytes = format!("/proc/self/fd/{dir_fd}/").into_bytes();
    path_bytes.extend_from_slice(cname.to_bytes());
    let Ok(cpath) = std::ffi::CString::new(path_bytes) else { return false };
    for attr in [c"user.overlay.opaque", c"trusted.overlay.opaque"] {
        let mut buf = [0u8; 8];
        let n = unsafe { libc::lgetxattr(cpath.as_ptr(), attr.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n == 1 && buf[0] == b'y' { return true; }
    }
    false
}

#[cfg(target_os = "linux")]
fn linux_open_reg_at_lifting_mode(
    dir_fd: libc::c_int,
    cname: &std::ffi::CStr,
    root_dev: u64,
) -> std::io::Result<(fs::File, Option<u32>)> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(dir_fd, cname.as_ptr(), flags) };
    if fd >= 0 {
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if st.st_dev != root_dev {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "file crossed filesystem device boundary"));
        }
        return Ok((file, None));
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::EACCES) {
        return Err(err);
    }
    let pfd = unsafe { libc::openat(dir_fd, cname.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if pfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let pfile = unsafe { fs::File::from_raw_fd(pfd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(pfile.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
    }
    if st.st_dev != root_dev {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "file crossed filesystem device boundary"));
    }
    let orig = (st.st_mode as u32) & 0o7777;
    linux_chmod_opath_fd(pfile.as_raw_fd(), orig | 0o400)?;
    let proc_fd = std::ffi::CString::new(format!("/proc/self/fd/{}", pfile.as_raw_fd()))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in fd path"))?;
    let reopened = unsafe { libc::open(proc_fd.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if reopened < 0 {
        let e2 = std::io::Error::last_os_error();
        let _ = linux_chmod_opath_fd(pfile.as_raw_fd(), orig);
        return Err(e2);
    }
    Ok((unsafe { fs::File::from_raw_fd(reopened) }, Some(orig)))
}

#[cfg(target_os = "linux")]
fn append_dir_deterministic<W: Write>(
    builder: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
    seen_inodes: &mut HashMap<(u64, u64), PathBuf>,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    struct DirRestoreHandle {
        file: fs::File,
        orig_mode: Option<u32>,
    }
    impl Drop for DirRestoreHandle {
        fn drop(&mut self) {
            if let Some(orig) = self.orig_mode {
                unsafe { let _ = libc::fchmod(self.file.as_raw_fd(), orig as libc::mode_t); }
            }
        }
    }
    struct Frame {
        dir: DirRestoreHandle,
        depth: usize,
        pending_dirs_rev: Vec<(std::ffi::CString, PathBuf)>,
    }
    fn is_benign_race(e: &std::io::Error) -> bool {
        matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EINVAL))
    }

    let c_root = std::ffi::CString::new(src_dir.as_os_str().as_bytes())
        .map_err(|_| SandboxError::invalid_arg("archive source directory contains NUL"))?;
    let (root_f, root_orig) = linux_open_dir_at_lifting_mode_checked(libc::AT_FDCWD, &c_root, 0o500, 0o700, None)?;
    let mut root_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(root_f.as_raw_fd(), &mut root_st) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let root_dev = root_st.st_dev;

    fn emit_dir_entries<W: Write>(
        builder: &mut tar::Builder<W>,
        dir: DirRestoreHandle,
        cur_prefix: &Path,
        depth: usize,
        root_dev: u64,
        seen_inodes: &mut HashMap<(u64, u64), PathBuf>,
    ) -> Result<Frame> {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "archive directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        let dir_fd = dir.file.as_raw_fd();
        let mut names: Vec<std::ffi::OsString> = match fs::read_dir(format!("/proc/self/fd/{dir_fd}")) {
            Ok(rd) => rd.map(|r| r.map(|e| e.file_name())).collect::<std::io::Result<_>>()?,
            Err(e) if is_benign_race(&e) => return Ok(Frame { dir, depth, pending_dirs_rev: Vec::new() }),
            Err(e) => return Err(e.into()),
        };
        names.sort();
        let mut child_dirs: Vec<(std::ffi::CString, PathBuf)> = Vec::new();
        for fname in names {
            if fname == "." || fname == ".." { continue; }
            let Ok(cname) = std::ffi::CString::new(fname.as_bytes()) else { continue };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                let err = std::io::Error::last_os_error();
                if is_benign_race(&err) { continue; }
                return Err(err.into());
            }
            let rel = if cur_prefix == Path::new(".") { PathBuf::from(&fname) } else { cur_prefix.join(&fname) };
            if st.st_dev != root_dev {
                return Err(SandboxError::path_escape(format!(
                    "refusing cross-device archive entry '{}'",
                    rel.display()
                )));
            }
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFSOCK { continue; }
            let mode = (st.st_mode as u32) & 0o7777;
            if ftype == libc::S_IFDIR {
                if linux_is_overlay_opaque_at(dir_fd, &cname) {
                    builder.append_pax_extensions([("SCHILY.xattr.user.overlay.opaque", &b"y"[..])])?;
                }
                builder.append_data(&mut gnu_tar_header(tar::EntryType::Directory, mode, 0), &rel, std::io::empty())?;
                child_dirs.push((cname, rel));
            } else if ftype == libc::S_IFLNK {
                let target = match linux_readlinkat(dir_fd, &cname) {
                    Ok(t) => t,
                    Err(e) if is_benign_race(&e) => continue,
                    Err(e) => return Err(e.into()),
                };
                builder.append_link(&mut gnu_tar_header(tar::EntryType::Symlink, 0o777, 0), &rel, &target)?;
            } else if ftype == libc::S_IFREG {
                let key = (st.st_dev, st.st_ino);
                if st.st_nlink > 1 && let Some(first_rel) = seen_inodes.get(&key) {
                    builder.append_link(&mut gnu_tar_header(tar::EntryType::Link, mode, 0), &rel, first_rel)?;
                    continue;
                }
                let (file, orig_mode) = match linux_open_reg_at_lifting_mode(dir_fd, &cname, root_dev) {
                    Ok(pair) => pair,
                    Err(e) if is_benign_race(&e) => continue,
                    Err(e) => return Err(e.into()),
                };
                let fm = file.metadata()?;
                if !fm.file_type().is_file() || fm.dev() != root_dev { continue; }
                let len = fm.len();
                let mut reader = ExactLenFileReader { file, remaining: len, orig_mode };
                builder.append_data(&mut gnu_tar_header(tar::EntryType::Regular, mode, len), &rel, &mut reader)?;
                if st.st_nlink > 1 { seen_inodes.insert(key, rel); }
            } else if ftype == libc::S_IFCHR && st.st_rdev == 0 {
                let mut hdr = gnu_tar_header(tar::EntryType::Char, mode, 0);
                let _ = hdr.set_device_major(0);
                let _ = hdr.set_device_minor(0);
                builder.append_data(&mut hdr, &rel, std::io::empty())?;
            }
        }
        child_dirs.reverse();
        Ok(Frame { dir, depth, pending_dirs_rev: child_dirs })
    }

    let root_frame = emit_dir_entries(
        builder,
        DirRestoreHandle { file: root_f, orig_mode: root_orig },
        archive_prefix,
        0,
        root_dev,
        seen_inodes,
    )?;
    let mut stack = vec![root_frame];
    while let Some(top) = stack.last_mut() {
        if let Some((cname, child_rel)) = top.pending_dirs_rev.pop() {
            let parent_fd = top.dir.file.as_raw_fd();
            let child_depth = top.depth + 1;
            let (child_f, child_orig) = match linux_open_dir_at_lifting_mode_checked(parent_fd, &cname, 0o500, 0o700, Some(root_dev)) {
                Ok(pair) => pair,
                Err(e) if is_benign_race(&e) => continue,
                Err(e) => return Err(e.into()),
            };
            let child_frame = emit_dir_entries(
                builder,
                DirRestoreHandle { file: child_f, orig_mode: child_orig },
                &child_rel,
                child_depth,
                root_dev,
                seen_inodes,
            )?;
            stack.push(child_frame);
        } else {
            stack.pop();
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn append_dir_deterministic<W: Write>(
    builder: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
    seen_inodes: &mut HashMap<(u64, u64), PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut restore = ModeRestoreGuard::new();
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(src_dir.to_path_buf(), archive_prefix.to_path_buf(), 0)];
    while let Some((cur_dir, cur_prefix, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "archive directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        let mut entries = read_dir_handling_eacces(&cur_dir, &mut restore)?;
        entries.sort_by_key(|e| e.file_name());
        // Collect subdirectories in sorted order and push in reverse so pre-order traversal stays deterministic.
        let mut child_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
        for entry in entries {
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let ft = meta.file_type();
            if ft.is_socket() { continue; }
            let rel = if cur_prefix == Path::new(".") { PathBuf::from(entry.file_name()) } else { cur_prefix.join(entry.file_name()) };
            let mode = meta.permissions().mode() & 0o7777;
            if ft.is_dir() {
                if import::is_overlay_opaque_dir(&path) {
                    builder.append_pax_extensions([("SCHILY.xattr.user.overlay.opaque", &b"y"[..])])?;
                }
                builder.append_data(&mut gnu_tar_header(tar::EntryType::Directory, mode, 0), &rel, std::io::empty())?;
                child_dirs.push((path, rel));
            } else if ft.is_symlink() {
                builder.append_link(&mut gnu_tar_header(tar::EntryType::Symlink, 0o777, 0), &rel, &fs::read_link(&path)?)?;
            } else if ft.is_file() {
                let key = (meta.dev(), meta.ino());
                if meta.nlink() > 1 && let Some(first_rel) = seen_inodes.get(&key) {
                    builder.append_link(&mut gnu_tar_header(tar::EntryType::Link, mode, 0), &rel, first_rel)?;
                    continue;
                }
                let open_file = |p: &Path| {
                    fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(p)
                };
                let file = match open_file(&path) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && restore.temp_chmod_file(&path).is_some() => match open_file(&path) {
                        Ok(f) => f,
                        Err(e2) if matches!(e2.kind(), std::io::ErrorKind::NotFound) || matches!(e2.raw_os_error(), Some(libc::ELOOP)) => continue,
                        Err(e2) => return Err(e2.into()),
                    },
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound) || matches!(e.raw_os_error(), Some(libc::ELOOP)) => continue,
                    Err(e) => return Err(e.into()),
                };
                let fm = file.metadata()?;
                if !fm.file_type().is_file() { continue; }
                let len = fm.len();
                let mut reader = ExactLenFileReader { file, remaining: len };
                builder.append_data(&mut gnu_tar_header(tar::EntryType::Regular, mode, len), &rel, &mut reader)?;
                if meta.nlink() > 1 { seen_inodes.insert(key, rel); }
            } else if ft.is_char_device() && meta.rdev() == 0 {
                let mut hdr = gnu_tar_header(tar::EntryType::Char, mode, 0);
                let _ = hdr.set_device_major(0);
                let _ = hdr.set_device_minor(0);
                builder.append_data(&mut hdr, &rel, std::io::empty())?;
            }
        }
        for (p, r) in child_dirs.into_iter().rev() {
            stack.push((p, r, depth + 1));
        }
    }
    Ok(())
}

fn compute_deterministic_tree_digest(src_dir: &Path, oci_revision: Option<&str>) -> Result<String> {
    fn walk(cur: &Path, prefix: &Path, depth: usize, hasher: &mut Sha256, buf: &mut [u8], seen: &mut HashMap<(u64, u64), [u8; 32]>) -> Result<()> {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "image directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            let ft = meta.file_type();
            let rel = if prefix.as_os_str().is_empty() { PathBuf::from(entry.file_name()) } else { prefix.join(entry.file_name()) };
            hasher.update(rel.as_os_str().as_bytes());
            hasher.update(b"\0");
            hasher.update((meta.permissions().mode() & 0o7777).to_le_bytes());
            if ft.is_dir() {
                hasher.update(b"D");
                walk(&path, &rel, depth + 1, hasher, buf, seen)?;
            } else if ft.is_symlink() {
                hasher.update(b"L");
                hasher.update(fs::read_link(&path)?.as_os_str().as_bytes());
                hasher.update(b"\0");
            } else if ft.is_file() {
                hasher.update(b"F");
                hasher.update(meta.len().to_le_bytes());
                let key = (meta.dev(), meta.ino());
                if meta.nlink() > 1 && let Some(cached) = seen.get(&key) { hasher.update(cached); continue; }
                let (mut f, mut fh) = (fs::File::open(&path)?, Sha256::new());
                loop {
                    let n = f.read(buf)?;
                    if n == 0 { break; }
                    fh.update(&buf[..n]);
                }
                let d: [u8; 32] = fh.finalize().into();
                if meta.nlink() > 1 { seen.insert(key, d); }
                hasher.update(d);
            }
        }
        Ok(())
    }
    let mut hasher = Sha256::new();
    hasher.update(b"RSBX_TREE_V1\0");
    if let Some(rev) = oci_revision { hasher.update(b"oci\0"); hasher.update(rev); hasher.update(b"\0"); }
    walk(src_dir, Path::new(""), 0, &mut hasher, &mut vec![0u8; 64 * 1024], &mut HashMap::new())?;
    Ok(hex::encode(hasher.finalize()))
}

pub fn pack_dir_targz_with_sha256(src_dir: &Path, dst_tar_gz: &Path) -> Result<String> { pack_image_archive(src_dir, dst_tar_gz, None) }

fn pack_image_archive(src_dir: &Path, dst_tar_gz: &Path, oci_revision: Option<&str>) -> Result<String> {
    let hw = HashingWriter::new(BufWriter::with_capacity(64 * 1024, fs::File::create(dst_tar_gz)?));
    let header = oci_revision.map_or_else(GzBuilder::new, |rev| GzBuilder::new().comment(rev.as_bytes()));
    Ok(pack_dir_targz_with_header(src_dir, hw, header)?.into_inner_and_hex().2)
}

pub fn pack_dir_targz(src_dir: &Path, dst_tar_gz: &Path) -> Result<()> { pack_dir_targz_with_sha256(src_dir, dst_tar_gz).map(|_| ()) }
pub fn unpack_targz_to_dir(src_tar_gz: &Path, dst_dir: &Path) -> Result<()> { import::unpack_archive_rootless(src_tar_gz, dst_dir) }

pub fn unpack_targz_from_reader<R: Read>(reader: R, dst_dir: &Path) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    let mut gz = MultiGzDecoder::new(reader);
    import::unpack_tar_reader(&mut gz, dst_dir)?;
    drain_bounded(&mut gz, MAX_TAR_TRAILER_BYTES, "gzip stream")?;
    Ok(())
}

pub(crate) fn unpack_overlay_upper_targz_from_reader<R: Read>(reader: R, dst_dir: &Path) -> Result<import::OverlayUnpackSkipped> {
    fs::create_dir_all(dst_dir)?;
    let mut gz = MultiGzDecoder::new(reader);
    let skipped = import::unpack_overlay_upper_tar_reader(&mut gz, dst_dir)?;
    drain_bounded(&mut gz, MAX_TAR_TRAILER_BYTES, "gzip stream")?;
    Ok(skipped)
}

pub fn is_gzip_file(path: &Path) -> Result<bool> {
    let mut magic = [0u8; 2];
    Ok(fs::File::open(path)?.read(&mut magic)? >= 2 && magic == [0x1f, 0x8b])
}

pub fn force_remove_dir_all(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            make_dirs_user_writable(dir);
            match fs::remove_dir_all(dir) {
                Ok(()) => Ok(()),
                Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e2) => Err(SandboxError::io(format!("remove {}", dir.display()), e2)),
            }
        }
        Err(e) => Err(SandboxError::io(format!("remove {}", dir.display()), e)),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_chmod_opath_fd(opath_fd: libc::c_int, new_mode: u32) -> std::io::Result<()> {
    let proc_fd = std::ffi::CString::new(format!("/proc/self/fd/{opath_fd}"))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in fd path"))?;
    if unsafe { libc::chmod(proc_fd.as_ptr(), new_mode as libc::mode_t) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_open_dir_at_lifting_mode(
    parent_fd: libc::c_int,
    cname: &std::ffi::CStr,
    required_bits: u32,
    lift_bits: u32,
) -> std::io::Result<(fs::File, Option<u32>)> {
    linux_open_dir_at_lifting_mode_checked(parent_fd, cname, required_bits, lift_bits, None)
}

#[cfg(target_os = "linux")]
fn linux_open_dir_at_lifting_mode_checked(
    parent_fd: libc::c_int,
    cname: &std::ffi::CStr,
    required_bits: u32,
    lift_bits: u32,
    expected_dev: Option<u64>,
) -> std::io::Result<(fs::File, Option<u32>)> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent_fd, cname.as_ptr(), flags) };
    if fd >= 0 {
        let dir_f = unsafe { fs::File::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if expected_dev.is_some_and(|d| st.st_dev != d) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "directory crossed filesystem device boundary"));
        }
        let orig = (st.st_mode as u32) & 0o7777;
        if (orig & required_bits) != required_bits
            && unsafe { libc::fchmod(dir_f.as_raw_fd(), (orig | lift_bits) as libc::mode_t) } == 0
        {
            return Ok((dir_f, Some(orig)));
        }
        return Ok((dir_f, None));
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::EACCES) {
        return Err(err);
    }
    let pfd = unsafe { libc::openat(parent_fd, cname.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if pfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let pfile = unsafe { fs::File::from_raw_fd(pfd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(pfile.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
    }
    if expected_dev.is_some_and(|d| st.st_dev != d) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "directory crossed filesystem device boundary"));
    }
    let orig = (st.st_mode as u32) & 0o7777;
    linux_chmod_opath_fd(pfile.as_raw_fd(), orig | lift_bits)?;
    let proc_fd = std::ffi::CString::new(format!("/proc/self/fd/{}", pfile.as_raw_fd()))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in fd path"))?;
    let reopened = unsafe { libc::open(proc_fd.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if reopened < 0 {
        let e2 = std::io::Error::last_os_error();
        let _ = linux_chmod_opath_fd(pfile.as_raw_fd(), orig);
        return Err(e2);
    }
    Ok((unsafe { fs::File::from_raw_fd(reopened) }, Some(orig)))
}

#[cfg(target_os = "linux")]
fn read_dir_entry_names_fd(dir_fd: libc::c_int) -> std::io::Result<Vec<std::ffi::CString>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{dir_fd}"))? {
        let entry = entry?;
        if let Ok(c) = std::ffi::CString::new(entry.file_name().as_bytes()) {
            out.push(c);
        }
    }
    Ok(out)
}

fn make_dirs_user_writable(path: &Path) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return };
        let Ok((root_f, _)) = linux_open_dir_at_lifting_mode(libc::AT_FDCWD, &cpath, 0o700, 0o700) else { return };
        let Ok(root_names) = read_dir_entry_names_fd(root_f.as_raw_fd()) else { return };
        let mut stack: Vec<(fs::File, Vec<std::ffi::CString>, usize)> = vec![(root_f, root_names, 0)];
        while let Some((dir_f, mut names, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH { continue; }
            while let Some(cname) = names.pop() {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(dir_f.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    continue;
                }
                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR { continue; }
                let Ok((child_f, _)) = linux_open_dir_at_lifting_mode(dir_f.as_raw_fd(), &cname, 0o700, 0o700) else { continue };
                let Ok(child_names) = read_dir_entry_names_fd(child_f.as_raw_fd()) else { continue };
                stack.push((dir_f, names, depth));
                stack.push((child_f, child_names, depth + 1));
                break;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut stack = vec![(path.to_path_buf(), 0usize)];
        while let Some((cur, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH { continue; }
            let Ok(meta) = fs::symlink_metadata(&cur) else { continue };
            if meta.file_type().is_symlink() || !meta.is_dir() { continue; }
            let mode = meta.permissions().mode();
            if (mode & 0o700) != 0o700 { let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(mode | 0o700)); }
            if let Ok(entries) = fs::read_dir(&cur) {
                let children: Vec<(PathBuf, usize)> = entries
                    .flatten()
                    .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir() && !ft.is_symlink()))
                    .map(|e| (e.path(), depth + 1))
                    .collect();
                stack.extend(children);
            }
        }
    }
}

pub fn count_tree_stats(dir: &Path) -> (usize, u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        struct DirRestoreHandle {
            file: fs::File,
            orig_mode: Option<u32>,
        }
        impl Drop for DirRestoreHandle {
            fn drop(&mut self) {
                if let Some(orig) = self.orig_mode {
                    let _ = unsafe { libc::fchmod(self.file.as_raw_fd(), orig as libc::mode_t) };
                }
            }
        }
        let Ok(croot) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return (0, 0) };
        let Ok((root_f, root_orig)) = linux_open_dir_at_lifting_mode(libc::AT_FDCWD, &croot, 0o500, 0o700) else { return (0, 0) };
        let root_h = DirRestoreHandle { file: root_f, orig_mode: root_orig };
        let Ok(root_names) = read_dir_entry_names_fd(root_h.file.as_raw_fd()) else { return (0, 0) };
        let mut seen: HashSet<(u64, u64)> = HashSet::new();
        let (mut files, mut bytes) = (0usize, 0u64);
        let mut stack: Vec<(DirRestoreHandle, Vec<std::ffi::CString>, usize)> = vec![(root_h, root_names, 0)];
        while let Some((dir_h, mut names, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH { continue; }
            while let Some(cname) = names.pop() {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(dir_h.file.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    continue;
                }
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFDIR {
                    let Ok((child_f, child_orig)) = linux_open_dir_at_lifting_mode(dir_h.file.as_raw_fd(), &cname, 0o500, 0o700) else { continue };
                    let child_h = DirRestoreHandle { file: child_f, orig_mode: child_orig };
                    let Ok(child_names) = read_dir_entry_names_fd(child_h.file.as_raw_fd()) else { continue };
                    stack.push((dir_h, names, depth));
                    stack.push((child_h, child_names, depth + 1));
                    break;
                } else {
                    files += 1;
                    if ftype == libc::S_IFREG && seen.insert((st.st_dev, st.st_ino)) {
                        bytes = bytes.saturating_add(st.st_size.max(0) as u64);
                    }
                }
            }
        }
        (files, bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut seen: HashSet<(u64, u64)> = HashSet::new();
        let mut restore = ModeRestoreGuard::new();
        let (mut files, mut bytes) = (0usize, 0u64);
        let mut stack = vec![(dir.to_path_buf(), 0usize)];
        while let Some((cur, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH { continue; }
            let entries = match read_dir_handling_eacces(&cur, &mut restore) {
                Ok(v) => v,
                Err(_) => continue,
            };
            for entry in entries {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else { continue };
                if meta.file_type().is_dir() {
                    stack.push((p, depth + 1));
                } else {
                    files += 1;
                    if meta.file_type().is_file() && seen.insert((meta.dev(), meta.ino())) {
                        bytes = bytes.saturating_add(meta.len());
                    }
                }
            }
        }
        (files, bytes)
    }
}
