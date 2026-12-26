use crate::config::AppContext;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::sealed_cli::expand_symlink_into_worklist;
use crate::image::{ImageManager, ImageManifest, count_tree_stats, force_remove_dir_all};
use crate::storage::object_store::ObjectStore;
use crate::util::{MAX_TAR_TRAILER_BYTES, drain_bounded};
use flate2::read::MultiGzDecoder;
use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use tar::{Archive, EntryType};

pub const DEFAULT_OCI_MAX_ENTRIES: usize = 200_000;
pub const DEFAULT_OCI_MAX_UNPACKED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const HARD_CAP_OCI_MAX_UNPACKED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_OVERLAY_UPPER_ENTRIES: usize = 100_000;
const MAX_OVERLAY_UPPER_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_OCI_SYMLINK_HOPS: usize = 16;

#[derive(Debug, Clone)]
pub struct OciUnpackBudget {
    pub entries_used: usize,
    pub max_entries: usize,
    pub bytes_used: u64,
    pub max_bytes: u64,
    pub stream_bytes_used: u64,
    pub max_stream_bytes: u64,
}
impl OciUnpackBudget {
    pub fn new(max_bytes: u64) -> Self {
        Self::with_limits(DEFAULT_OCI_MAX_ENTRIES, max_bytes)
    }
    pub fn with_limits(max_entries: usize, max_bytes: u64) -> Self {
        let cap = max_bytes.min(HARD_CAP_OCI_MAX_UNPACKED_BYTES);
        let max_stream_bytes = cap
            .saturating_mul(4)
            .saturating_add(16 * 1024 * 1024)
            .min(HARD_CAP_OCI_MAX_UNPACKED_BYTES.saturating_mul(2));
        Self {
            entries_used: 0,
            max_entries,
            bytes_used: 0,
            max_bytes: cap,
            stream_bytes_used: 0,
            max_stream_bytes,
        }
    }
    pub fn remaining_bytes(&self) -> u64 { self.max_bytes.saturating_sub(self.bytes_used) }
    pub fn remaining_stream_bytes(&self) -> u64 { self.max_stream_bytes.saturating_sub(self.stream_bytes_used) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarUnpackMode { StrictArchive, OverlayUpper, OciLayer }

pub fn import_image(ctx: &AppContext, name: &str, from: &Path, force: bool, store: Option<&dyn ObjectStore>) -> Result<ImageManifest> {
    if !from.exists() { return Err(SandboxError::not_found(format!("import source '{}' does not exist", from.display()))); }
    let source = format!("import:{}", from.display());
    ImageManager::stage_and_publish(ctx, name, force, store, |rootfs| {
        if from.is_dir() { copy_dir_rootless(from, rootfs)?; } else { unpack_archive_rootless(from, rootfs)?; }
        ensure_fhs_skeleton(rootfs)?;
        let (file_count, total_bytes) = count_tree_stats(rootfs);
        Ok(ImageManifest::new(name.to_string(), std::env::consts::ARCH.to_string(), source, file_count, total_bytes))
    })
}

pub fn unpack_archive_rootless(archive_path: &Path, dest_rootfs: &Path) -> Result<()> {
    unpack_archive_with_opts(archive_path, dest_rootfs, TarUnpackMode::StrictArchive, &mut OciUnpackBudget::new(HARD_CAP_OCI_MAX_UNPACKED_BYTES))?;
    Ok(())
}

#[derive(Debug, Default)]
pub(crate) struct OverlayUnpackSkipped {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub whiteouts: Vec<String>,
    #[allow(dead_code)]
    pub opaque_dirs: Vec<String>,
}

pub(crate) fn unpack_overlay_upper_targz(archive_path: &Path, dest_upper: &Path) -> Result<OverlayUnpackSkipped> {
    let mut budget = OciUnpackBudget::with_limits(MAX_OVERLAY_UPPER_ENTRIES, MAX_OVERLAY_UPPER_BYTES);
    unpack_archive_with_opts(archive_path, dest_upper, TarUnpackMode::OverlayUpper, &mut budget)
}

fn unpack_archive_with_opts(archive_path: &Path, dest_rootfs: &Path, mode: TarUnpackMode, budget: &mut OciUnpackBudget) -> Result<OverlayUnpackSkipped> {
    fs::create_dir_all(dest_rootfs)?;
    let mut reader = BufReader::with_capacity(64 * 1024, fs::File::open(archive_path)?);
    let is_gz = { let p = reader.fill_buf()?; p.len() >= 2 && p[0] == 0x1f && p[1] == 0x8b };
    if is_gz {
        let mut gz = MultiGzDecoder::new(reader);
        let skipped = unpack_tar_stream(&mut gz, dest_rootfs, mode, budget)?;
        drain_bounded(&mut gz, budget.remaining_bytes().min(MAX_TAR_TRAILER_BYTES), "gzip archive")?;
        Ok(skipped)
    } else {
        unpack_tar_stream(reader, dest_rootfs, mode, budget)
    }
}

pub(crate) fn ensure_no_symlink_ancestors(root: &Path, clean_rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = clean_rel.components().filter_map(|c| match c { Component::Normal(s) => Some(s), _ => None }).collect();
    for seg in &comps[..comps.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SandboxError::path_escape(format!("archive entry '{}' traverses symlink ancestor '{}'", clean_rel.display(), cur.display())));
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(SandboxError::path_escape(format!("archive entry '{}' has non-directory ancestor '{}'", clean_rel.display(), cur.display())));
            }
            Ok(meta) => {
                let mode = meta.permissions().mode();
                if (mode & 0o700) != 0o700 { let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(mode | 0o700)); }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(crate) fn unpack_tar_reader<R: Read>(reader: R, dest_rootfs: &Path) -> Result<()> {
    unpack_tar_stream(reader, dest_rootfs, TarUnpackMode::StrictArchive, &mut OciUnpackBudget::new(MAX_OVERLAY_UPPER_BYTES))?;
    Ok(())
}

pub(crate) fn unpack_overlay_upper_tar_reader<R: Read>(reader: R, dest_upper: &Path) -> Result<OverlayUnpackSkipped> {
    let mut budget = OciUnpackBudget::with_limits(MAX_OVERLAY_UPPER_ENTRIES, MAX_OVERLAY_UPPER_BYTES);
    unpack_tar_stream(reader, dest_upper, TarUnpackMode::OverlayUpper, &mut budget)
}

pub fn unpack_oci_layer_reader<R: Read>(reader: R, dest_rootfs: &Path, budget: &mut OciUnpackBudget) -> Result<()> {
    unpack_tar_stream(reader, dest_rootfs, TarUnpackMode::OciLayer, budget)?;
    Ok(())
}

pub(crate) fn is_overlay_opaque_dir(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
        for attr in [c"user.overlay.opaque", c"trusted.overlay.opaque"] {
            let mut buf = [0u8; 8];
            let n = unsafe { libc::lgetxattr(cpath.as_ptr(), attr.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
            if n == 1 && buf[0] == b'y' { return true; }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = path; false }
}

pub(crate) fn try_set_overlay_opaque_dir(path: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        let val = b"y";
        let mut set_any = false;
        let mut last_err = None;
        for attr in [c"user.overlay.opaque", c"trusted.overlay.opaque"] {
            let rc = unsafe { libc::lsetxattr(cpath.as_ptr(), attr.as_ptr(), val.as_ptr().cast(), val.len(), 0) };
            if rc == 0 {
                set_any = true;
            } else {
                let err = std::io::Error::last_os_error();
                if !matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES | libc::EOPNOTSUPP)) {
                    last_err = Some(err);
                }
            }
        }
        if set_any { Ok(true) }
        else if let Some(err) = last_err { Err(err) }
        else { Ok(false) }
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = path; Ok(false) }
}

pub(crate) fn try_create_overlay_whiteout(target_path: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let cpath = std::ffi::CString::new(target_path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        if unsafe { libc::mknod(cpath.as_ptr(), libc::S_IFCHR, 0) } == 0 { Ok(true) }
        else {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES | libc::EOPNOTSUPP | libc::EINVAL)) { Ok(false) } else { Err(err) }
        }
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = target_path; Ok(false) }
}

/// Bounds cumulative decompressed stream bytes across ALL tar headers, PAX extensions, skipped
/// payloads, and across multiple OCI layers sharing the same `OciUnpackBudget`.
struct BudgetedTarReader<R> {
    inner: R,
    used: std::rc::Rc<std::cell::Cell<u64>>,
    max_stream_bytes: u64,
}
impl<R: Read> Read for BudgetedTarReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        let next = self.used.get().saturating_add(n as u64);
        self.used.set(next);
        if next > self.max_stream_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("archive decompressed stream exceeds maximum limit ({} bytes)", self.max_stream_bytes),
            ));
        }
        Ok(n)
    }
}

fn unpack_tar_stream<R: Read>(reader: R, dest_rootfs: &Path, mode: TarUnpackMode, budget: &mut OciUnpackBudget) -> Result<OverlayUnpackSkipped> {
    fs::create_dir_all(dest_rootfs)?;
    if budget.stream_bytes_used > budget.max_stream_bytes {
        return Err(SandboxError::invalid_arg(format!(
            "archive decompressed stream exceeds maximum limit ({} bytes)",
            budget.max_stream_bytes
        )));
    }
    let stream_used = std::rc::Rc::new(std::cell::Cell::new(budget.stream_bytes_used));
    let mut archive = Archive::new(BudgetedTarReader {
        inner: reader,
        used: std::rc::Rc::clone(&stream_used),
        max_stream_bytes: budget.max_stream_bytes,
    });
    let res: Result<OverlayUnpackSkipped> = (|| {
        #[cfg_attr(target_os = "linux", allow(unused_mut))]
        let (mut deferred_hardlinks, mut skipped, mut current_layer_paths) = (Vec::new(), OverlayUnpackSkipped::default(), HashSet::new());
        let is_oci = mode == TarUnpackMode::OciLayer;

        for entry_res in archive.entries()? {
            budget.entries_used = budget.entries_used.saturating_add(1);
            if budget.entries_used > budget.max_entries {
                return Err(SandboxError::invalid_arg(format!("archive exceeds maximum entry count ({})", budget.max_entries)));
            }
            let mut entry = entry_res?;
            let Some(clean_rel) = sanitize_rel_tar_path(entry.path()?.as_ref())? else { continue };
            let entry_type = entry.header().entry_type();

            if matches!(
                entry_type,
                EntryType::Directory | EntryType::Fifo | EntryType::Block | EntryType::Char | EntryType::Symlink
            ) && entry.size() > 0
            {
                return Err(SandboxError::invalid_arg(format!(
                    "archive non-regular entry '{}' has non-zero payload size ({} bytes)",
                    clean_rel.display(),
                    entry.size()
                )));
            }

        if entry_type == EntryType::Char {
            if mode == TarUnpackMode::OverlayUpper
                && entry.header().device_major().ok().flatten() == Some(0)
                && entry.header().device_minor().ok().flatten() == Some(0)
            {
                ensure_no_symlink_ancestors(dest_rootfs, &clean_rel)?;
                let target_path = dest_rootfs.join(&clean_rel);
                remove_existing_path(&target_path)?;
                if !try_create_overlay_whiteout(&target_path)? {
                    #[cfg(target_os = "linux")]
                    return Err(SandboxError::io_err(format!(
                        "cannot preserve overlay whiteout '{}': target filesystem disallowed mknod(0,0)",
                        clean_rel.display()
                    )));
                    #[cfg(not(target_os = "linux"))]
                    skipped.whiteouts.push(crate::storage::rel_to_str(&clean_rel)?);
                }
            }
            continue;
        }
        if matches!(entry_type, EntryType::Block | EntryType::Fifo | EntryType::GNUSparse)
            || entry_type.is_pax_global_extensions() || entry_type.is_pax_local_extensions()
        { continue; }

        let Some(file_name) = clean_rel.file_name().map(std::ffi::OsStr::to_os_string) else { continue };
        let (parent_rel, parent_abs) = if is_oci {
            resolve_and_ensure_oci_parent(dest_rootfs, clean_rel.parent().unwrap_or_else(|| Path::new("")))?
        } else {
            ensure_no_symlink_ancestors(dest_rootfs, &clean_rel)?;
            let pr = clean_rel.parent().map(Path::to_path_buf).unwrap_or_default();
            let pa = dest_rootfs.join(&pr);
            (pr, pa)
        };
        if is_oci && handle_oci_whiteout(&file_name, &clean_rel, &parent_rel, &parent_abs, &current_layer_paths)? { continue; }

        let (resolved_rel, target_path, raw_mode) = (parent_rel.join(&file_name), parent_abs.join(&file_name), entry.header().mode().unwrap_or(0o644) & 0o0777);
        match entry_type {
            EntryType::Directory => {
                let is_opaque = mode == TarUnpackMode::OverlayUpper
                    && entry.pax_extensions().ok().flatten().is_some_and(|exts| {
                        exts.flatten().any(|ext| {
                            matches!(ext.key(), Ok("SCHILY.xattr.user.overlay.opaque" | "SCHILY.xattr.trusted.overlay.opaque"))
                                && ext.value_bytes() == b"y"
                        })
                    });
                let mut extra_record: Option<PathBuf> = None;
                match fs::symlink_metadata(&target_path) {
                    Ok(m) if m.file_type().is_symlink() => {
                        if !is_oci {
                            return Err(SandboxError::path_escape(format!("archive directory entry '{}' conflicts with existing symlink", clean_rel.display())));
                        }
                        if let Some((dir_rel, dir_abs)) = try_resolve_oci_symlink_dir(dest_rootfs, &resolved_rel)? {
                            let _ = fs::set_permissions(&dir_abs, fs::Permissions::from_mode(raw_mode | 0o700));
                            extra_record = Some(dir_rel);
                        } else {
                            fs::remove_file(&target_path)?;
                            fs::create_dir(&target_path)?;
                            let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(raw_mode | 0o700));
                        }
                    }
                    Ok(m) if m.file_type().is_dir() => { let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(raw_mode | 0o700)); }
                    Ok(_) => { fs::remove_file(&target_path)?; fs::create_dir(&target_path)?; let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(raw_mode | 0o700)); }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => { fs::create_dir(&target_path)?; let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(raw_mode | 0o700)); }
                    Err(e) => return Err(e.into()),
                }
                if is_opaque && !try_set_overlay_opaque_dir(&target_path)? {
                    #[cfg(target_os = "linux")]
                    return Err(SandboxError::io_err(format!(
                        "cannot preserve overlay opaque directory '{}': target filesystem does not support user.overlay.opaque extended attributes",
                        clean_rel.display()
                    )));
                    #[cfg(not(target_os = "linux"))]
                    skipped.opaque_dirs.push(crate::storage::rel_to_str(&resolved_rel)?);
                }
                if is_oci {
                    record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                    if let Some(dr) = extra_record { record_current_layer_ancestors(&mut current_layer_paths, &dr); }
                }
            }
            EntryType::Regular | EntryType::Continuous => {
                remove_existing_path(&target_path)?;
                let remaining = budget.remaining_bytes();
                let out_file = fs::OpenOptions::new().create_new(true).write(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&target_path)?;
                let copied = {
                    let mut w = BufWriter::with_capacity(64 * 1024, &out_file);
                    let n = std::io::copy(&mut (&mut entry).take(remaining.saturating_add(1)), &mut w)?;
                    w.flush()?;
                    n
                };
                if copied > remaining {
                    let _ = fs::remove_file(&target_path);
                    return Err(SandboxError::invalid_arg(format!("archive extracted size exceeds maximum limit ({} bytes)", budget.max_bytes)));
                }
                budget.bytes_used = budget.bytes_used.saturating_add(copied);
                out_file.set_permissions(fs::Permissions::from_mode((raw_mode | 0o600) & 0o0777))?;
                if is_oci { record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel); }
            }
            EntryType::Symlink => {
                if let Some(link_name) = entry.link_name()? && !link_name.as_os_str().as_bytes().contains(&0) {
                    remove_existing_path(&target_path)?;
                    symlink(link_name.as_ref(), &target_path)?;
                    if is_oci { record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel); }
                }
            }
            EntryType::Link => {
                if let Some(link_name) = entry.link_name()? && let Some(src_rel) = sanitize_rel_tar_path(&link_name)? {
                    if !try_apply_hardlink(dest_rootfs, &src_rel, &resolved_rel, is_oci, budget)? {
                        deferred_hardlinks.push((src_rel, resolved_rel.clone()));
                    }
                    if is_oci { record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel); }
                }
            }
            _ => {}
        }
    }
        for (src_rel, dst_rel) in deferred_hardlinks { let _ = try_apply_hardlink(dest_rootfs, &src_rel, &dst_rel, is_oci, budget)?; }
        Ok(skipped)
    })();
    budget.stream_bytes_used = stream_used.get();
    res
}

fn handle_oci_whiteout(
    file_name: &std::ffi::OsStr,
    clean_rel: &Path,
    parent_rel: &Path,
    parent_abs: &Path,
    current_layer_paths: &HashSet<PathBuf>,
) -> Result<bool> {
    let bytes = file_name.as_bytes();
    if bytes == b".wh..wh..opq" { prune_dir_except_current(parent_rel, parent_abs, current_layer_paths)?; return Ok(true); }
    let Some(target_bytes) = bytes.strip_prefix(b".wh.") else { return Ok(false); };
    if target_bytes.starts_with(b".wh.") { return Ok(true); }
    if target_bytes.is_empty() || target_bytes == b"." || target_bytes == b".." || target_bytes.contains(&b'/') || target_bytes.contains(&0) {
        return Err(SandboxError::path_escape(format!("invalid OCI whiteout entry '{}'", clean_rel.display())));
    }
    let target_os = std::ffi::OsStr::from_bytes(target_bytes);
    let (victim_rel, victim_abs) = (parent_rel.join(target_os), parent_abs.join(target_os));
    if !current_layer_paths.contains(&victim_rel) { remove_existing_path(&victim_abs)?; }
    else if fs::symlink_metadata(&victim_abs).is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink()) {
        prune_dir_except_current(&victim_rel, &victim_abs, current_layer_paths)?;
    }
    Ok(true)
}

fn try_apply_hardlink(dest_rootfs: &Path, src_rel: &Path, dst_rel: &Path, is_oci: bool, budget: &mut OciUnpackBudget) -> Result<bool> {
    let src = if is_oci {
        let Some(fname) = src_rel.file_name() else { return Ok(true) };
        let Ok((_, par_abs)) = resolve_existing_oci_parent(dest_rootfs, src_rel.parent().unwrap_or_else(|| Path::new(""))) else { return Ok(false); };
        par_abs.join(fname)
    } else {
        if ensure_no_symlink_ancestors(dest_rootfs, src_rel).is_err() { return Ok(true); }
        dest_rootfs.join(src_rel)
    };
    let Ok(src_meta) = fs::symlink_metadata(&src) else { return Ok(false) };
    let src_ft = src_meta.file_type();
    if !src_ft.is_file() && !src_ft.is_symlink() { return Ok(true); }

    let dst = if is_oci {
        let Some(fname) = dst_rel.file_name() else { return Ok(true) };
        resolve_and_ensure_oci_parent(dest_rootfs, dst_rel.parent().unwrap_or_else(|| Path::new("")))?.1.join(fname)
    } else {
        ensure_no_symlink_ancestors(dest_rootfs, dst_rel)?;
        dest_rootfs.join(dst_rel)
    };
    // Self-hardlink (`a -> a`) or already linked to same inode is a no-op; never unlink `src`!
    if src == dst || fs::symlink_metadata(&dst).is_ok_and(|m| m.dev() == src_meta.dev() && m.ino() == src_meta.ino()) { return Ok(true); }
    if src_ft.is_symlink() {
        let _ = remove_existing_path(&dst);
        if fs::hard_link(&src, &dst).is_err() { symlink(fs::read_link(&src)?, &dst)?; }
        return Ok(true);
    }
    let link_bytes = src_meta.len();
    if budget.bytes_used.saturating_add(link_bytes) > budget.max_bytes {
        return Err(SandboxError::invalid_arg(format!("archive extracted size exceeds maximum limit ({} bytes)", budget.max_bytes)));
    }
    let _ = remove_existing_path(&dst);
    if fs::hard_link(&src, &dst).is_ok() {
        budget.bytes_used = budget.bytes_used.saturating_add(link_bytes);
    } else {
        let remaining = budget.remaining_bytes();
        let src_f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&src)?;
        let mut dst_f = fs::OpenOptions::new().create_new(true).write(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&dst)?;
        let copied = std::io::copy(&mut src_f.take(remaining.saturating_add(1)), &mut dst_f)?;
        if copied > remaining {
            drop(dst_f);
            let _ = fs::remove_file(&dst);
            return Err(SandboxError::invalid_arg(format!("archive extracted size exceeds maximum limit ({} bytes)", budget.max_bytes)));
        }
        budget.bytes_used = budget.bytes_used.saturating_add(copied);
        dst_f.set_permissions(fs::Permissions::from_mode((src_meta.permissions().mode() & 0o0777) | 0o600))?;
    }
    Ok(true)
}

fn record_current_layer_ancestors(set: &mut HashSet<PathBuf>, rel: &Path) {
    let mut cur = PathBuf::new();
    for c in rel.components() { if let Component::Normal(seg) = c { cur.push(seg); set.insert(cur.clone()); } }
}

fn prune_dir_except_current(dir_rel: &Path, dir_abs: &Path, current_layer_paths: &HashSet<PathBuf>) -> Result<()> {
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(dir_rel.to_path_buf(), dir_abs.to_path_buf(), 0)];
    while let Some((cur_rel, cur_abs, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "archive directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        let Ok(entries) = fs::read_dir(&cur_abs) else { continue };
        for entry in entries {
            let entry = entry?;
            let (child_rel, child_abs) = (cur_rel.join(entry.file_name()), entry.path());
            if !current_layer_paths.contains(&child_rel) {
                remove_existing_path(&child_abs)?;
            } else if fs::symlink_metadata(&child_abs).is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink()) {
                stack.push((child_rel, child_abs, depth + 1));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OciDirResolveMode { CreateAndReplace, ExistingOnly, SymlinkDirPreserve }

fn resolve_and_ensure_oci_parent(dest_rootfs: &Path, parent_rel: &Path) -> Result<(PathBuf, PathBuf)> {
    resolve_oci_dir_confined(dest_rootfs, parent_rel, OciDirResolveMode::CreateAndReplace)?
        .ok_or_else(|| SandboxError::path_escape(format!("failed to resolve OCI parent '{}'", parent_rel.display())))
}
fn resolve_existing_oci_parent(dest_rootfs: &Path, parent_rel: &Path) -> Result<(PathBuf, PathBuf)> {
    resolve_oci_dir_confined(dest_rootfs, parent_rel, OciDirResolveMode::ExistingOnly)?
        .ok_or_else(|| SandboxError::not_found(format!("missing ancestor '{}' in OCI layer", parent_rel.display())))
}
fn try_resolve_oci_symlink_dir(dest_rootfs: &Path, rel: &Path) -> Result<Option<(PathBuf, PathBuf)>> {
    match resolve_oci_dir_confined(dest_rootfs, rel, OciDirResolveMode::SymlinkDirPreserve) {
        Ok(opt) => Ok(opt),
        Err(e) if e.code == ErrorCode::PathEscapeDenied => Ok(None),
        Err(e) => Err(e),
    }
}

fn resolve_oci_dir_confined(dest_rootfs: &Path, rel: &Path, mode: OciDirResolveMode) -> Result<Option<(PathBuf, PathBuf)>> {
    let mut worklist: VecDeque<OsString> = rel.components().filter_map(|c| match c { Component::Normal(s) => Some(s.to_os_string()), _ => None }).collect();
    let (mut stack, mut hops) = (Vec::new(), 0usize);
    while let Some(seg) = worklist.pop_front() {
        if seg == ".." { stack.pop(); continue; }
        let mut cand = dest_rootfs.to_path_buf();
        cand.extend(&stack);
        cand.push(&seg);
        match fs::symlink_metadata(&cand) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_OCI_SYMLINK_HOPS {
                    return Err(SandboxError::path_escape(format!("OCI layer symlink loop while resolving '{}'", rel.display())));
                }
                expand_symlink_into_worklist(&fs::read_link(&cand)?, &mut stack, &mut worklist, "invalid symlink prefix in OCI layer")?;
            }
            Ok(meta) if meta.file_type().is_dir() => {
                let perms = meta.permissions().mode();
                if mode != OciDirResolveMode::ExistingOnly && (perms & 0o700) != 0o700 {
                    let _ = fs::set_permissions(&cand, fs::Permissions::from_mode(perms | 0o700));
                }
                stack.push(seg);
            }
            Ok(_) => match mode {
                OciDirResolveMode::CreateAndReplace => { fs::remove_file(&cand)?; fs::create_dir(&cand)?; stack.push(seg); }
                _ => return Ok(None),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match mode {
                OciDirResolveMode::ExistingOnly => return Ok(None),
                _ => { fs::create_dir(&cand)?; stack.push(seg); }
            },
            Err(e) => return Err(e.into()),
        }
    }
    let (mut out_rel, mut out_abs) = (PathBuf::new(), dest_rootfs.to_path_buf());
    for s in stack { out_rel.push(&s); out_abs.push(&s); }
    Ok(Some((out_rel, out_abs)))
}

pub fn copy_dir_rootless(src: &Path, dst: &Path) -> Result<()> { copy_dir_rootless_opts(src, dst, false) }
pub(crate) fn copy_dir_rootless_with_whiteouts(src: &Path, dst: &Path) -> Result<()> { copy_dir_rootless_opts(src, dst, true) }

fn copy_dir_rootless_opts(src: &Path, dst: &Path, preserve_whiteouts: bool) -> Result<()> {
    let mut restored_src: Vec<(PathBuf, u32)> = Vec::new();
    struct RestoreGuard<'a>(&'a mut Vec<(PathBuf, u32)>);
    impl Drop for RestoreGuard<'_> {
        fn drop(&mut self) {
            for (p, m) in self.0.drain(..).rev() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(m));
            }
        }
    }
    let guard = RestoreGuard(&mut restored_src);
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(src.to_path_buf(), dst.to_path_buf(), 0)];
    let mut post_dirs: Vec<(PathBuf, PathBuf, u32)> = Vec::new();
    while let Some((cur_src, cur_dst, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        fs::create_dir_all(&cur_dst)?;
        if let Ok(sm) = fs::symlink_metadata(&cur_src)
            && !sm.file_type().is_symlink()
            && sm.is_dir()
            && (sm.permissions().mode() & 0o500) != 0o500
        {
            let orig = sm.permissions().mode() & 0o7777;
            fs::set_permissions(&cur_src, fs::Permissions::from_mode(orig | 0o700))?;
            guard.0.push((cur_src.clone(), orig));
        }
        let entries: Vec<_> = match fs::read_dir(&cur_src) {
            Ok(rd) => rd.collect::<std::io::Result<Vec<_>>>()?,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let sm = fs::symlink_metadata(&cur_src)?;
                if !sm.file_type().is_symlink() && sm.is_dir() {
                    let orig = sm.permissions().mode() & 0o7777;
                    fs::set_permissions(&cur_src, fs::Permissions::from_mode(orig | 0o700))?;
                    guard.0.push((cur_src.clone(), orig));
                    fs::read_dir(&cur_src)?.collect::<std::io::Result<Vec<_>>>()?
                } else {
                    return Err(e.into());
                }
            }
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let (sp, dp) = (entry.path(), cur_dst.join(entry.file_name()));
            let meta = fs::symlink_metadata(&sp)?;
            let ft = meta.file_type();
            if ft.is_dir() {
                post_dirs.push((sp.clone(), dp.clone(), (meta.permissions().mode() & 0o0777) | 0o700));
                stack.push((sp, dp, depth + 1));
            } else if ft.is_symlink() {
                remove_existing_path(&dp)?;
                symlink(fs::read_link(&sp)?, &dp)?;
            } else if ft.is_file() {
                remove_existing_path(&dp)?;
                if let Err(e) = fs::copy(&sp, &dp) {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        let orig = meta.permissions().mode() & 0o7777;
                        fs::set_permissions(&sp, fs::Permissions::from_mode(orig | 0o400))?;
                        guard.0.push((sp.clone(), orig));
                        fs::copy(&sp, &dp)?;
                    } else {
                        return Err(e.into());
                    }
                }
                fs::set_permissions(&dp, fs::Permissions::from_mode(((meta.permissions().mode() & 0o0777) | 0o600) & 0o0777))?;
            } else if preserve_whiteouts && ft.is_char_device() && meta.rdev() == 0 {
                remove_existing_path(&dp)?;
                if !try_create_overlay_whiteout(&dp)? {
                    #[cfg(target_os = "linux")]
                    return Err(SandboxError::io_err(format!(
                        "cannot preserve overlay whiteout '{}': target filesystem disallowed mknod(0,0)",
                        dp.display()
                    )));
                }
            }
        }
    }
    for (sp, dp, dst_mode) in post_dirs.into_iter().rev() {
        if preserve_whiteouts && is_overlay_opaque_dir(&sp) && !try_set_overlay_opaque_dir(&dp)? {
            #[cfg(target_os = "linux")]
            return Err(SandboxError::io_err(format!(
                "cannot preserve overlay opaque directory '{}': target filesystem does not support user.overlay.opaque extended attributes",
                dp.display()
            )));
        }
        let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(dst_mode));
    }
    drop(guard);
    Ok(())
}

fn write_skeleton_file_if_missing(rootfs: &Path, rel: &str, content: &[u8]) -> Result<()> {
    let rel_p = Path::new(rel);
    ensure_no_symlink_ancestors(rootfs, rel_p)?;
    let dst = rootfs.join(rel_p);
    match fs::symlink_metadata(&dst) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::OpenOptions::new().create_new(true).write(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&dst)?.write_all(content)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

pub fn ensure_fhs_skeleton(rootfs: &Path) -> Result<()> {
    const DIRS: &[(&str, bool)] = &[
        ("bin", false), ("sbin", false), ("usr/bin", false), ("usr/sbin", false),
        ("usr/local/bin", false), ("usr/local/sbin", false), ("lib", false), ("etc", false), ("root", false),
        ("proc", true), ("dev", true), ("dev/pts", true), ("sys", true), ("tmp", true), ("workspace", true), ("data", true),
    ];
    for &(rel, is_req_mp) in DIRS {
        let rel_p = Path::new(rel);
        if ensure_no_symlink_ancestors(rootfs, rel_p).is_err() { continue; }
        let p = rootfs.join(rel_p);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) if is_req_mp => { remove_existing_path(&p)?; fs::create_dir(&p)?; }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&p)?,
            Err(e) => return Err(e.into()),
        }
    }
    if fs::symlink_metadata(rootfs.join("etc")).is_ok_and(|m| m.file_type().is_dir()) {
        for &(rel, content) in &[
            ("etc/passwd", &b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n"[..]),
            ("etc/group", b"root:x:0:\nnogroup:x:65534:\n"),
            ("etc/hosts", b"127.0.0.1\tlocalhost\n::1\tlocalhost\n"),
            ("etc/nsswitch.conf", b"passwd: files\ngroup: files\nhosts: files dns\n"),
        ] { write_skeleton_file_if_missing(rootfs, rel, content)?; }
        let resolv = rootfs.join("etc/resolv.conf");
        if fs::symlink_metadata(&resolv).is_ok_and(|m| !m.file_type().is_file()) { remove_existing_path(&resolv)?; }
        write_skeleton_file_if_missing(rootfs, "etc/resolv.conf", b"# managed by rsandbox\n")?;
    }
    Ok(())
}

fn sanitize_rel_tar_path(path: &Path) -> Result<Option<PathBuf>> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(seg) => {
                if seg.as_bytes().contains(&0) { return Err(SandboxError::path_escape("archive entry contains NUL byte")); }
                clean.push(seg);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(SandboxError::path_escape(format!("archive entry '{}' attempts '..' path traversal", path.display())));
            }
        }
    }
    Ok((!clean.as_os_str().is_empty()).then_some(clean))
}

fn remove_existing_path(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() && !meta.file_type().is_symlink() { force_remove_dir_all(path)?; } else { fs::remove_file(path)?; }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod pass4_tests {
    use super::*;
    use crate::image::pack_dir_targz_to_writer;
    use flate2::read::MultiGzDecoder;
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    #[test]
    fn test_pass4_pack_dir_targz_skips_unix_socket() {
        let tmp = TempDir::new().unwrap();
        let (src, dst) = (tmp.path().join("src"), tmp.path().join("dst"));
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("keep.txt"), b"ok").unwrap();
        let _listener = UnixListener::bind(src.join("daemon.sock")).unwrap();
        let mut tar_gz = Vec::new();
        pack_dir_targz_to_writer(&src, &mut tar_gz).unwrap();
        fs::create_dir_all(&dst).unwrap();
        unpack_tar_reader(MultiGzDecoder::new(std::io::Cursor::new(tar_gz)), &dst).unwrap();
        assert_eq!(fs::read_to_string(dst.join("keep.txt")).unwrap(), "ok");
        assert!(!dst.join("daemon.sock").exists());
    }
}
