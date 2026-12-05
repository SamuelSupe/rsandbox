pub mod bootstrap;
pub mod import;
pub mod sealed_cli;

use crate::config::AppContext;
use crate::crypto::HashingWriter;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::{atomic_write_file, swap_dir_atomic};
use crate::storage::object_store::ObjectStore;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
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
                "image '{name}' not found locally (run `rsandbox image bootstrap {name}` or `rsandbox image import {name} --from ...`)"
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
        if img_dir.exists() && !force {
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

        let (manifest, manifest_bytes) =
            Self::publish_from_rootfs(ctx, &stage_rootfs, manifest, store)?;
        atomic_write_file(&stage.path().join("manifest.json"), &manifest_bytes, None, true)?;

        let kept_stage = stage.keep();
        if let Err(e) = swap_dir_atomic(&kept_stage, &img_dir) {
            let _ = force_remove_dir_all(&kept_stage);
            return Err(e);
        }
        Ok(manifest)
    }

    fn publish_from_rootfs(
        ctx: &AppContext,
        src_rootfs: &Path,
        mut manifest: ImageManifest,
        store: Option<&dyn ObjectStore>,
    ) -> Result<(ImageManifest, Vec<u8>)> {
        let name = manifest.name.clone();
        let versions_root = ctx.images_dir().join(".versions");
        fs::create_dir_all(&versions_root)?;
        let tmp = tempfile::tempdir_in(&versions_root)?;
        let archive = tmp.path().join("rootfs.tar.gz");
        // Compute SHA-256 while compressing in a single pass, and hardlink existing rootfs
        // into `.versions/<digest>/rootfs` instead of decompressing and unpacking a second time!
        let digest = pack_dir_targz_with_sha256(src_rootfs, &archive)?;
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
        }
        manifest.digest = Some(digest.clone());
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        if let Some(st) = store {
            let archive_path = dir.join("rootfs.tar.gz");
            let version_key = format!("images/_versions/{digest}.tar.gz");
            if st.head(&version_key)?.is_none() {
                st.put_file_with_sha256(&version_key, &archive_path, Some(&digest))?;
            }
            st.put_file_with_sha256(
                &format!("images/{name}/rootfs.tar.gz"),
                &archive_path,
                Some(&digest),
            )?;
            st.put(
                &format!("images/{name}/manifest.json"),
                &bytes,
                Some("application/json"),
            )?;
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
        let (manifest, bytes) = Self::publish_from_rootfs(ctx, &src_rootfs, manifest, store)?;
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
        let digest = if let Some(pin) = pinned {
            pin.to_owned()
        } else {
            let remote = store
                .map(|st| st.get(&format!("images/{name}/manifest.json")))
                .transpose()?
                .flatten();
            let remote_digest = remote
                .map(|raw| serde_json::from_slice::<ImageManifest>(&raw))
                .transpose()?
                .and_then(|m| m.digest);
            if let Some(d) = remote_digest {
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
                let kept = tmp.keep();
                if let Err(e) = fs::rename(&kept, &dir) {
                    let _ = force_remove_dir_all(&kept);
                    return Err(e.into());
                }
            }
        }
        Ok((digest, root))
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

    /// Scans `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` across layers (top-most first).
    pub fn scan_commands(layer_roots: &[PathBuf]) -> Vec<(String, String)> {
        let bin_dirs = ["usr/local/bin", "usr/bin", "bin", "usr/sbin", "sbin"];
        let mut seen_names = BTreeSet::new();
        let mut results = Vec::new();

        for root in layer_roots {
            for rel_bin in &bin_dirs {
                let dir = root.join(rel_bin);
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

pub fn sha256_file(path: &Path) -> Result<String> {
    crate::crypto::sha256_file(path)
}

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
    let enc = GzEncoder::new(writer, Compression::fast());
    let mut builder = tar::Builder::new(enc);
    builder.follow_symlinks(false);
    append_dir_skip_sockets(&mut builder, src_dir, Path::new("."))?;
    let enc = builder.into_inner()?;
    let mut inner = enc.finish()?;
    inner.flush()?;
    Ok(inner)
}

/// Recursively packs `src_dir` into a tar archive while cleanly skipping Unix domain sockets
/// (`S_IFSOCK`, which `tar::Builder::append_dir_all` otherwise aborts on with an I/O error).
fn append_dir_skip_sockets<W: Write>(
    builder: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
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
        if ft.is_dir() {
            builder.append_dir(&rel, &path)?;
            append_dir_skip_sockets(builder, &path, &rel)?;
        } else {
            builder.append_path_with_name(&path, &rel)?;
        }
    }
    Ok(())
}

pub fn pack_dir_targz_with_sha256(src_dir: &Path, dst_tar_gz: &Path) -> Result<String> {
    let f = fs::File::create(dst_tar_gz)?;
    let bw = BufWriter::with_capacity(64 * 1024, f);
    let hw = HashingWriter::new(bw);
    let hw = pack_dir_targz_to_writer(src_dir, hw)?;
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
    let mut gz = flate2::read::GzDecoder::new(reader);
    import::unpack_tar_reader(&mut gz, dst_dir)?;
    // Drain trailing gzip trailer bytes so CRC32/ISIZE and underlying AEAD readers verify EOF.
    std::io::copy(&mut gz, &mut std::io::sink())?;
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
