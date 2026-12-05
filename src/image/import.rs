use crate::config::AppContext;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::{ImageManager, ImageManifest, count_tree_stats, force_remove_dir_all};
use crate::storage::object_store::ObjectStore;
use crate::util::{MAX_TAR_TRAILER_BYTES, drain_bounded};
use flate2::read::MultiGzDecoder;
use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use tar::{Archive, EntryType};

pub const DEFAULT_OCI_MAX_ENTRIES: usize = 200_000;
pub const DEFAULT_OCI_MAX_UNPACKED_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const HARD_CAP_OCI_MAX_UNPACKED_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
const MAX_OVERLAY_UPPER_ENTRIES: usize = 100_000;
const MAX_OVERLAY_UPPER_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const MAX_OCI_SYMLINK_HOPS: usize = 16;

/// Cumulative entry and byte budget enforced across archive or multi-layer OCI unpacks.
#[derive(Debug, Clone)]
pub struct OciUnpackBudget {
    pub entries_used: usize,
    pub max_entries: usize,
    pub bytes_used: u64,
    pub max_bytes: u64,
}

impl OciUnpackBudget {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            entries_used: 0,
            max_entries: DEFAULT_OCI_MAX_ENTRIES,
            bytes_used: 0,
            max_bytes: max_bytes.min(HARD_CAP_OCI_MAX_UNPACKED_BYTES),
        }
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.max_bytes.saturating_sub(self.bytes_used)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarUnpackMode {
    /// Strict archive unpack (rejects symlink ancestors, skips device nodes/whiteouts).
    StrictArchive,
    /// OverlayFS upper layer unpack (rejects symlink ancestors, recreates `0:0` char whiteouts).
    OverlayUpper,
    /// Multi-layer OCI rootfs unpack (follows in-rootfs confined usrmerge symlinks, applies `.wh.*`).
    OciLayer,
}

pub fn import_image(
    ctx: &AppContext,
    name: &str,
    from: &Path,
    force: bool,
    store: Option<&dyn ObjectStore>,
) -> Result<ImageManifest> {
    if !from.exists() {
        return Err(SandboxError::new(
            ErrorCode::FileNotFound,
            format!("import source '{}' does not exist", from.display()),
        ));
    }
    let source = format!("import:{}", from.display());
    ImageManager::stage_and_publish(ctx, name, force, store, |rootfs| {
        if from.is_dir() {
            copy_dir_rootless(from, rootfs)?;
        } else {
            unpack_archive_rootless(from, rootfs)?;
        }
        ensure_fhs_skeleton(rootfs)?;
        let (file_count, total_bytes) = count_tree_stats(rootfs);
        Ok(ImageManifest::new(
            name.to_string(),
            std::env::consts::ARCH.to_string(),
            source,
            file_count,
            total_bytes,
        ))
    })
}

/// Safely unpacks `.tar` or `.tar.gz` into `dest_rootfs` without requiring root privileges:
/// - Rejects `..` path traversal and symlink-ancestor traversal (tar-slip / zip-slip defense)
/// - Enforces entry count & extracted byte limits (including bounded trailing stream drain)
/// - Skips block/char devices & FIFOs (`/dev` is dynamically mounted per sandbox)
/// - Strips `setuid` / `setgid` bits (`0o777` mask)
/// - Ensures host owner read/write bits so rootless management never hits EACCES
pub fn unpack_archive_rootless(archive_path: &Path, dest_rootfs: &Path) -> Result<()> {
    let mut budget = OciUnpackBudget {
        entries_used: 0,
        max_entries: DEFAULT_OCI_MAX_ENTRIES,
        bytes_used: 0,
        max_bytes: HARD_CAP_OCI_MAX_UNPACKED_BYTES,
    };
    let _ = unpack_archive_with_opts(archive_path, dest_rootfs, TarUnpackMode::StrictArchive, &mut budget)?;
    Ok(())
}

/// Unpacks an OverlayFS `upper.tar.gz` layer, recreating `0:0` character-device whiteouts via
/// `mknod(S_IFCHR, 0)` on Linux when permitted and returning any whiteout relative paths that an
/// unprivileged host could not `mknod` (so callers can still cryptographically verify the layer
/// tree digest without false checksum failures).
pub(crate) fn unpack_overlay_upper_targz(
    archive_path: &Path,
    dest_upper: &Path,
) -> Result<Vec<String>> {
    let mut budget = OciUnpackBudget {
        entries_used: 0,
        max_entries: MAX_OVERLAY_UPPER_ENTRIES,
        bytes_used: 0,
        max_bytes: MAX_OVERLAY_UPPER_BYTES,
    };
    unpack_archive_with_opts(archive_path, dest_upper, TarUnpackMode::OverlayUpper, &mut budget)
}

fn unpack_archive_with_opts(
    archive_path: &Path,
    dest_rootfs: &Path,
    mode: TarUnpackMode,
    budget: &mut OciUnpackBudget,
) -> Result<Vec<String>> {
    fs::create_dir_all(dest_rootfs)?;
    let f = fs::File::open(archive_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    let is_gz = {
        let peek = reader.fill_buf()?;
        peek.len() >= 2 && peek[0] == 0x1f && peek[1] == 0x8b
    };
    if is_gz {
        let mut gz = MultiGzDecoder::new(reader);
        let skipped = unpack_tar_stream(&mut gz, dest_rootfs, mode, budget)?;
        let trailer_cap = budget.remaining_bytes().min(MAX_TAR_TRAILER_BYTES);
        drain_bounded(&mut gz, trailer_cap, "gzip archive")?;
        Ok(skipped)
    } else {
        unpack_tar_stream(reader, dest_rootfs, mode, budget)
    }
}

/// Ensures every ancestor component of `clean_rel` beneath `root` is a real non-symlink
/// directory (creating missing directories component-by-component) so crafted tarballs with
/// symlink entries can never write, `chmod`, or delete arbitrary host files.
pub(crate) fn ensure_no_symlink_ancestors(root: &Path, clean_rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = clean_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    for seg in &comps[..comps.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!(
                            "archive entry '{}' traverses symlink ancestor '{}'",
                            clean_rel.display(),
                            cur.display()
                        ),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!(
                            "archive entry '{}' has non-directory ancestor '{}'",
                            clean_rel.display(),
                            cur.display()
                        ),
                    ));
                }
                let mode = meta.permissions().mode();
                if (mode & 0o700) != 0o700 {
                    let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(mode | 0o700));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(crate) fn unpack_tar_reader<R: Read>(reader: R, dest_rootfs: &Path) -> Result<()> {
    let mut budget = OciUnpackBudget {
        entries_used: 0,
        max_entries: DEFAULT_OCI_MAX_ENTRIES,
        bytes_used: 0,
        max_bytes: MAX_OVERLAY_UPPER_BYTES,
    };
    let _ = unpack_tar_stream(reader, dest_rootfs, TarUnpackMode::StrictArchive, &mut budget)?;
    Ok(())
}

/// Applies a single decompressed OCI image layer tar stream onto `dest_rootfs` rootlessly:
/// - Follows existing in-rootfs symlink ancestors strictly confined inside `dest_rootfs`
///   (required by usrmerge images such as Debian/Ubuntu `python:3.12-slim` where `/bin -> usr/bin`,
///   `/lib -> usr/lib`, `/var/run -> /run`), clamping absolute symlinks and `..` inside `dest_rootfs`.
/// - Implements OCI whiteouts (`.wh.<name>` and `.wh..wh..opq` opaque directory pruning).
/// - Enforces cumulative entry and extracted byte limits across all layers via `budget`.
/// - Strips `setuid`/`setgid` bits, skips device nodes/FIFOs/sockets, and maintains host owner R/W bits.
pub fn unpack_oci_layer_reader<R: Read>(
    reader: R,
    dest_rootfs: &Path,
    budget: &mut OciUnpackBudget,
) -> Result<()> {
    let _ = unpack_tar_stream(reader, dest_rootfs, TarUnpackMode::OciLayer, budget)?;
    Ok(())
}

fn try_create_overlay_whiteout(target_path: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        let cpath = CString::new(target_path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        let rc = unsafe { libc::mknod(cpath.as_ptr(), libc::S_IFCHR, 0) };
        if rc == 0 {
            Ok(true)
        } else {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target_path;
        Ok(false)
    }
}

fn unpack_tar_stream<R: Read>(
    reader: R,
    dest_rootfs: &Path,
    mode: TarUnpackMode,
    budget: &mut OciUnpackBudget,
) -> Result<Vec<String>> {
    fs::create_dir_all(dest_rootfs)?;
    let mut archive = Archive::new(reader);
    let mut deferred_hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut unmaterializable_whiteouts: Vec<String> = Vec::new();
    let mut current_layer_paths: HashSet<PathBuf> = HashSet::new();
    let is_oci = mode == TarUnpackMode::OciLayer;

    for entry_res in archive.entries()? {
        budget.entries_used = budget.entries_used.saturating_add(1);
        if budget.entries_used > budget.max_entries {
            return Err(SandboxError::invalid_arg(format!(
                "archive exceeds maximum entry count ({})",
                budget.max_entries
            )));
        }
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let Some(clean_rel) = sanitize_rel_tar_path(&raw_path)? else {
            continue;
        };
        let entry_type = entry.header().entry_type();

        // Preserve OverlayFS 0:0 char-device whiteouts ONLY for explicit upper-layer unpacks;
        // skip all other kernel device nodes / FIFOs in rootless unpack.
        if entry_type == EntryType::Char {
            let is_whiteout = mode == TarUnpackMode::OverlayUpper
                && entry.header().device_major().ok().flatten() == Some(0)
                && entry.header().device_minor().ok().flatten() == Some(0);
            if !is_whiteout {
                continue;
            }
            ensure_no_symlink_ancestors(dest_rootfs, &clean_rel)?;
            let target_path = dest_rootfs.join(&clean_rel);
            remove_existing_path(&target_path)?;
            if !try_create_overlay_whiteout(&target_path)? {
                let rel_str = crate::storage::rel_to_str(&clean_rel)?;
                unmaterializable_whiteouts.push(rel_str);
            }
            continue;
        }
        if matches!(
            entry_type,
            EntryType::Block | EntryType::Fifo | EntryType::GNUSparse
        ) {
            continue;
        }
        if entry_type.is_pax_global_extensions() || entry_type.is_pax_local_extensions() {
            continue;
        }

        let Some(file_name) = clean_rel.file_name().map(std::ffi::OsStr::to_os_string) else {
            continue;
        };
        let (resolved_parent_rel, resolved_parent_abs) = if is_oci {
            let parent_rel = clean_rel.parent().unwrap_or_else(|| Path::new(""));
            resolve_and_ensure_oci_parent(dest_rootfs, parent_rel)?
        } else {
            ensure_no_symlink_ancestors(dest_rootfs, &clean_rel)?;
            let parent_rel = clean_rel
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default();
            let parent_abs = dest_rootfs.join(&parent_rel);
            (parent_rel, parent_abs)
        };

        // OCI whiteouts (byte-level check so non-UTF-8 `.wh.*` entries are never missed).
        if is_oci {
            let fname_bytes = file_name.as_bytes();
            if fname_bytes == b".wh..wh..opq" {
                prune_dir_except_current(
                    &resolved_parent_rel,
                    &resolved_parent_abs,
                    &current_layer_paths,
                )?;
                continue;
            }
            if let Some(target_bytes) = fname_bytes.strip_prefix(b".wh.") {
                if target_bytes.starts_with(b".wh.") {
                    continue;
                }
                if target_bytes.is_empty()
                    || target_bytes == b"."
                    || target_bytes == b".."
                    || target_bytes.contains(&b'/')
                    || target_bytes.contains(&0)
                {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!("invalid OCI whiteout entry '{}'", clean_rel.display()),
                    ));
                }
                let target_os = std::ffi::OsStr::from_bytes(target_bytes);
                let victim_rel = resolved_parent_rel.join(target_os);
                let victim_abs = resolved_parent_abs.join(target_os);
                // Whiteouts apply strictly to lower layers: never delete paths extracted earlier
                // in the same layer; if a directory has current-layer descendants, prune only
                // lower-layer children inside it.
                if !current_layer_paths.contains(&victim_rel) {
                    remove_existing_path(&victim_abs)?;
                } else if let Ok(meta) = fs::symlink_metadata(&victim_abs)
                    && meta.file_type().is_dir()
                    && !meta.file_type().is_symlink()
                {
                    prune_dir_except_current(&victim_rel, &victim_abs, &current_layer_paths)?;
                }
                continue;
            }
        }

        let resolved_rel = resolved_parent_rel.join(&file_name);
        let target_path = resolved_parent_abs.join(&file_name);
        let raw_mode = entry.header().mode().unwrap_or(0o644) & 0o0777;

        match entry_type {
            EntryType::Directory => {
                match fs::symlink_metadata(&target_path) {
                    Ok(m) if m.file_type().is_symlink() => {
                        if !is_oci {
                            return Err(SandboxError::new(
                                ErrorCode::PathEscapeDenied,
                                format!(
                                    "archive directory entry '{}' conflicts with existing symlink",
                                    clean_rel.display()
                                ),
                            ));
                        }
                        // Preserve usrmerge directory symlinks (`/bin -> usr/bin`, `/var/run -> /run`)
                        // when resolvable strictly inside `dest_rootfs`; replace file/loop symlinks
                        // with a real directory per OCI layer rules.
                        match try_resolve_oci_symlink_dir(dest_rootfs, &resolved_rel)? {
                            Some((dir_rel, dir_abs)) => {
                                let _ = fs::set_permissions(
                                    &dir_abs,
                                    fs::Permissions::from_mode(raw_mode | 0o700),
                                );
                                record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                                record_current_layer_ancestors(&mut current_layer_paths, &dir_rel);
                            }
                            None => {
                                fs::remove_file(&target_path)?;
                                fs::create_dir(&target_path)?;
                                let _ = fs::set_permissions(
                                    &target_path,
                                    fs::Permissions::from_mode(raw_mode | 0o700),
                                );
                                record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                            }
                        }
                    }
                    Ok(m) if m.file_type().is_dir() => {
                        let _ = fs::set_permissions(
                            &target_path,
                            fs::Permissions::from_mode(raw_mode | 0o700),
                        );
                        if is_oci {
                            record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                        }
                    }
                    Ok(_) => {
                        fs::remove_file(&target_path)?;
                        fs::create_dir(&target_path)?;
                        let _ = fs::set_permissions(
                            &target_path,
                            fs::Permissions::from_mode(raw_mode | 0o700),
                        );
                        if is_oci {
                            record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&target_path)?;
                        let _ = fs::set_permissions(
                            &target_path,
                            fs::Permissions::from_mode(raw_mode | 0o700),
                        );
                        if is_oci {
                            record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            EntryType::Regular | EntryType::Continuous => {
                remove_existing_path(&target_path)?;
                let remaining = budget.remaining_bytes();
                let out_file = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&target_path)?;
                let copied = {
                    let mut limited = (&mut entry).take(remaining.saturating_add(1));
                    let mut writer = BufWriter::with_capacity(64 * 1024, &out_file);
                    let n = std::io::copy(&mut limited, &mut writer)?;
                    writer.flush()?;
                    n
                };
                if copied > remaining {
                    let _ = fs::remove_file(&target_path);
                    return Err(SandboxError::invalid_arg(format!(
                        "archive extracted size exceeds maximum limit ({} bytes)",
                        budget.max_bytes
                    )));
                }
                budget.bytes_used = budget.bytes_used.saturating_add(copied);
                let mode_bits = (raw_mode | 0o600) & 0o0777;
                out_file.set_permissions(fs::Permissions::from_mode(mode_bits))?;
                if is_oci {
                    record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                }
            }
            EntryType::Symlink => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                if link_name.as_os_str().as_bytes().contains(&0) {
                    continue;
                }
                remove_existing_path(&target_path)?;
                symlink(link_name.as_ref(), &target_path)?;
                if is_oci {
                    record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                }
            }
            EntryType::Link => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                if let Some(clean_link_target) = sanitize_rel_tar_path(&link_name)? {
                    // Apply immediately when the hardlink target already exists so subsequent
                    // same-layer entries that overwrite `resolved_rel` are never clobbered at EOF.
                    if !try_apply_hardlink(
                        dest_rootfs,
                        &clean_link_target,
                        &resolved_rel,
                        is_oci,
                        budget,
                    )? {
                        deferred_hardlinks.push((clean_link_target, resolved_rel.clone()));
                    }
                    if is_oci {
                        record_current_layer_ancestors(&mut current_layer_paths, &resolved_rel);
                    }
                }
            }
            _ => {}
        }
    }

    // Resolve forward-referenced hardlinks (e.g. target appeared later in the same tar stream).
    for (src_rel_raw, dst_rel) in deferred_hardlinks {
        let _ = try_apply_hardlink(dest_rootfs, &src_rel_raw, &dst_rel, is_oci, budget)?;
    }

    Ok(unmaterializable_whiteouts)
}

/// Attempts to materialize a hardlink from `src_rel_raw` to `dst_rel` strictly confined inside
/// `dest_rootfs`. Returns `Ok(true)` if the source existed and the link was created, `Ok(false)`
/// if the source does not exist yet (caller may defer to end of layer).
fn try_apply_hardlink(
    dest_rootfs: &Path,
    src_rel_raw: &Path,
    dst_rel: &Path,
    is_oci: bool,
    budget: &mut OciUnpackBudget,
) -> Result<bool> {
    let src = if is_oci {
        let Some(src_fname) = src_rel_raw.file_name().map(std::ffi::OsStr::to_os_string) else {
            return Ok(true);
        };
        let src_parent_raw = src_rel_raw.parent().unwrap_or_else(|| Path::new(""));
        let Ok((_, src_parent_abs)) = resolve_existing_oci_parent(dest_rootfs, src_parent_raw)
        else {
            return Ok(false);
        };
        src_parent_abs.join(src_fname)
    } else {
        if ensure_no_symlink_ancestors(dest_rootfs, src_rel_raw).is_err() {
            return Ok(true);
        }
        dest_rootfs.join(src_rel_raw)
    };

    let Ok(src_meta) = fs::symlink_metadata(&src) else {
        return Ok(false);
    };
    let src_ft = src_meta.file_type();
    if !src_ft.is_file() && !src_ft.is_symlink() {
        return Ok(true);
    }

    let dst = if is_oci {
        let Some(dst_fname) = dst_rel.file_name().map(std::ffi::OsStr::to_os_string) else {
            return Ok(true);
        };
        let dst_parent_rel = dst_rel.parent().unwrap_or_else(|| Path::new(""));
        let (_, dst_parent_abs) = resolve_and_ensure_oci_parent(dest_rootfs, dst_parent_rel)?;
        dst_parent_abs.join(dst_fname)
    } else {
        ensure_no_symlink_ancestors(dest_rootfs, dst_rel)?;
        dest_rootfs.join(dst_rel)
    };

    // Support hardlinks to symlinks (common in Debian/Ubuntu tzdata/perl layers).
    if src_ft.is_symlink() {
        let _ = remove_existing_path(&dst);
        if fs::hard_link(&src, &dst).is_err() {
            let link_target = fs::read_link(&src)?;
            symlink(link_target, &dst)?;
        }
        return Ok(true);
    }

    // Charge hardlink expansion size against budget even when hard_link succeeds, preventing
    // hardlink bombs from expanding during subsequent tar/copy/VFS passes.
    let link_bytes = src_meta.len();
    if budget.bytes_used.saturating_add(link_bytes) > budget.max_bytes {
        return Err(SandboxError::invalid_arg(format!(
            "archive extracted size exceeds maximum limit ({} bytes)",
            budget.max_bytes
        )));
    }
    let _ = remove_existing_path(&dst);
    if fs::hard_link(&src, &dst).is_ok() {
        budget.bytes_used = budget.bytes_used.saturating_add(link_bytes);
    } else {
        let remaining = budget.remaining_bytes();
        let src_f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&src)?;
        let mut dst_f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&dst)?;
        let copied = std::io::copy(&mut src_f.take(remaining.saturating_add(1)), &mut dst_f)?;
        if copied > remaining {
            drop(dst_f);
            let _ = fs::remove_file(&dst);
            return Err(SandboxError::invalid_arg(format!(
                "archive extracted size exceeds maximum limit ({} bytes)",
                budget.max_bytes
            )));
        }
        budget.bytes_used = budget.bytes_used.saturating_add(copied);
        let mode_bits = (src_meta.permissions().mode() & 0o0777) | 0o600;
        dst_f.set_permissions(fs::Permissions::from_mode(mode_bits))?;
    }
    Ok(true)
}

fn record_current_layer_ancestors(set: &mut HashSet<PathBuf>, rel: &Path) {
    let mut cur = PathBuf::new();
    for c in rel.components() {
        if let Component::Normal(seg) = c {
            cur.push(seg);
            set.insert(cur.clone());
        }
    }
}

fn prune_dir_except_current(
    dir_rel: &Path,
    dir_abs: &Path,
    current_layer_paths: &HashSet<PathBuf>,
) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir_abs) else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry?;
        let child_name = entry.file_name();
        let child_rel = dir_rel.join(&child_name);
        let child_abs = entry.path();
        if !current_layer_paths.contains(&child_rel) {
            remove_existing_path(&child_abs)?;
        } else if let Ok(meta) = fs::symlink_metadata(&child_abs)
            && meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            prune_dir_except_current(&child_rel, &child_abs, current_layer_paths)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OciDirResolveMode {
    CreateAndReplace,
    ExistingOnly,
    SymlinkDirPreserve,
}

fn resolve_and_ensure_oci_parent(dest_rootfs: &Path, parent_rel: &Path) -> Result<(PathBuf, PathBuf)> {
    resolve_oci_dir_confined(dest_rootfs, parent_rel, OciDirResolveMode::CreateAndReplace)?
        .ok_or_else(|| {
            SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!("failed to resolve OCI parent '{}'", parent_rel.display()),
            )
        })
}

fn resolve_existing_oci_parent(dest_rootfs: &Path, parent_rel: &Path) -> Result<(PathBuf, PathBuf)> {
    resolve_oci_dir_confined(dest_rootfs, parent_rel, OciDirResolveMode::ExistingOnly)?
        .ok_or_else(|| {
            SandboxError::new(
                ErrorCode::FileNotFound,
                format!("missing ancestor '{}' in OCI layer", parent_rel.display()),
            )
        })
}

/// Resolves an existing symlink at `dest_rootfs/<rel>` confined inside `dest_rootfs`.
/// Returns `Ok(Some((dir_rel, dir_abs)))` if the symlink resolves to an existing directory or
/// a missing path (creating the target dir inside `dest_rootfs`, e.g. `var/run -> /run`),
/// or `Ok(None)` if it targets a non-directory file or circular symlink (caller replaces with dir).
fn try_resolve_oci_symlink_dir(
    dest_rootfs: &Path,
    rel: &Path,
) -> Result<Option<(PathBuf, PathBuf)>> {
    match resolve_oci_dir_confined(dest_rootfs, rel, OciDirResolveMode::SymlinkDirPreserve) {
        Ok(opt) => Ok(opt),
        Err(e) if e.code == ErrorCode::PathEscapeDenied => Ok(None),
        Err(e) => Err(e),
    }
}

fn resolve_oci_dir_confined(
    dest_rootfs: &Path,
    rel: &Path,
    mode: OciDirResolveMode,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let mut worklist: VecDeque<OsString> = VecDeque::new();
    for c in rel.components() {
        if let Component::Normal(s) = c {
            worklist.push_back(s.to_os_string());
        }
    }
    let mut stack: Vec<OsString> = Vec::new();
    let mut hops = 0usize;

    while let Some(seg) = worklist.pop_front() {
        if seg == ".." {
            stack.pop();
            continue;
        }
        let mut candidate = dest_rootfs.to_path_buf();
        for s in &stack {
            candidate.push(s);
        }
        candidate.push(&seg);

        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_OCI_SYMLINK_HOPS {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!("OCI layer symlink loop while resolving '{}'", rel.display()),
                    ));
                }
                let target = fs::read_link(&candidate)?;
                if target.is_absolute() {
                    stack.clear();
                }
                let mut expanded = Vec::new();
                for c in target.components() {
                    match c {
                        Component::RootDir | Component::CurDir => {}
                        Component::ParentDir => expanded.push(OsString::from("..")),
                        Component::Normal(s) => expanded.push(s.to_os_string()),
                        Component::Prefix(_) => {
                            return Err(SandboxError::new(
                                ErrorCode::PathEscapeDenied,
                                "invalid symlink prefix in OCI layer",
                            ));
                        }
                    }
                }
                for item in expanded.into_iter().rev() {
                    worklist.push_front(item);
                }
            }
            Ok(meta) if meta.file_type().is_dir() => {
                let perms = meta.permissions().mode();
                if mode != OciDirResolveMode::ExistingOnly && (perms & 0o700) != 0o700 {
                    let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(perms | 0o700));
                }
                stack.push(seg);
            }
            Ok(_) => match mode {
                OciDirResolveMode::ExistingOnly | OciDirResolveMode::SymlinkDirPreserve => {
                    return Ok(None);
                }
                OciDirResolveMode::CreateAndReplace => {
                    fs::remove_file(&candidate)?;
                    fs::create_dir(&candidate)?;
                    stack.push(seg);
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match mode {
                OciDirResolveMode::ExistingOnly => return Ok(None),
                OciDirResolveMode::CreateAndReplace | OciDirResolveMode::SymlinkDirPreserve => {
                    fs::create_dir(&candidate)?;
                    stack.push(seg);
                }
            },
            Err(e) => return Err(e.into()),
        }
    }

    let mut out_rel = PathBuf::new();
    let mut out_abs = dest_rootfs.to_path_buf();
    for s in stack {
        out_rel.push(&s);
        out_abs.push(&s);
    }
    Ok(Some((out_rel, out_abs)))
}

pub fn copy_dir_rootless(src: &Path, dst: &Path) -> Result<()> {
    copy_dir_rootless_opts(src, dst, false)
}

pub(crate) fn copy_dir_rootless_with_whiteouts(src: &Path, dst: &Path) -> Result<()> {
    copy_dir_rootless_opts(src, dst, true)
}

fn copy_dir_rootless_opts(src: &Path, dst: &Path, preserve_whiteouts: bool) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            copy_dir_rootless_opts(&src_path, &dst_path, preserve_whiteouts)?;
            let mode = (meta.permissions().mode() & 0o0777) | 0o700;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode));
        } else if ft.is_symlink() {
            let target = fs::read_link(&src_path)?;
            remove_existing_path(&dst_path)?;
            symlink(target, &dst_path)?;
        } else if ft.is_file() {
            remove_existing_path(&dst_path)?;
            fs::copy(&src_path, &dst_path)?;
            let mode = ((meta.permissions().mode() & 0o0777) | 0o600) & 0o0777;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode))?;
        } else if preserve_whiteouts && ft.is_char_device() && meta.rdev() == 0 {
            remove_existing_path(&dst_path)?;
            let _ = try_create_overlay_whiteout(&dst_path)?;
        }
    }
    Ok(())
}

fn write_skeleton_file_if_missing(rootfs: &Path, rel: &str, content: &[u8]) -> Result<()> {
    let rel_p = Path::new(rel);
    ensure_no_symlink_ancestors(rootfs, rel_p)?;
    let dst = rootfs.join(rel_p);
    match fs::symlink_metadata(&dst) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&dst)?;
            f.write_all(content)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

pub fn ensure_fhs_skeleton(rootfs: &Path) -> Result<()> {
    let required_mountpoints = ["proc", "dev", "dev/pts", "sys", "tmp", "workspace", "data"];
    for rel in [
        "bin",
        "sbin",
        "usr/bin",
        "usr/sbin",
        "usr/local/bin",
        "usr/local/sbin",
        "lib",
        "etc",
        "proc",
        "dev",
        "dev/pts",
        "sys",
        "tmp",
        "root",
        "workspace",
        "data",
    ] {
        let rel_p = Path::new(rel);
        // Check ancestor symlinks BEFORE touching `rootfs.join(rel_p)` so multi-segment paths like
        // `usr/local/bin` never traverse an intermediate symlink onto the host filesystem!
        if ensure_no_symlink_ancestors(rootfs, rel_p).is_err() {
            continue;
        }
        let p = rootfs.join(rel_p);
        let is_req_mp = required_mountpoints.contains(&rel);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(m) if m.file_type().is_symlink() => {
                if is_req_mp {
                    let _ = fs::remove_file(&p);
                    fs::create_dir(&p)?;
                }
            }
            Ok(_) => {
                if is_req_mp {
                    remove_existing_path(&p)?;
                    fs::create_dir(&p)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&p)?;
            }
            Err(e) => return Err(e.into()),
        }
    }

    // Only populate `/etc/*` defaults if `/etc` itself is a real directory inside rootfs.
    if fs::symlink_metadata(rootfs.join("etc"))
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
    {
        write_skeleton_file_if_missing(
            rootfs,
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n",
        )?;
        write_skeleton_file_if_missing(rootfs, "etc/group", b"root:x:0:\nnogroup:x:65534:\n")?;
        write_skeleton_file_if_missing(
            rootfs,
            "etc/hosts",
            b"127.0.0.1\tlocalhost\n::1\tlocalhost\n",
        )?;
        write_skeleton_file_if_missing(
            rootfs,
            "etc/nsswitch.conf",
            b"passwd: files\ngroup: files\nhosts: files dns\n",
        )?;
        // Ensure `/etc/resolv.conf` is a real regular file (not missing, symlink, or directory)
        // so read-only OverlayFS mounts always have a valid mountpoint for per-sandbox resolv.conf!
        let resolv = rootfs.join("etc/resolv.conf");
        if let Ok(m) = fs::symlink_metadata(&resolv)
            && !m.file_type().is_file()
        {
            remove_existing_path(&resolv)?;
        }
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
                if seg.as_bytes().contains(&0) {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        "archive entry contains NUL byte",
                    ));
                }
                clean.push(seg);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("archive entry '{}' attempts '..' path traversal", path.display()),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn remove_existing_path(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            force_remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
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
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("keep.txt"), b"ok").unwrap();
        let sock_path = src.join("daemon.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        let mut tar_gz = Vec::new();
        pack_dir_targz_to_writer(&src, &mut tar_gz).unwrap();

        let dst = tmp.path().join("dst");
        fs::create_dir_all(&dst).unwrap();
        unpack_tar_reader(MultiGzDecoder::new(std::io::Cursor::new(tar_gz)), &dst).unwrap();
        assert_eq!(fs::read_to_string(dst.join("keep.txt")).unwrap(), "ok");
        assert!(!dst.join("daemon.sock").exists());
    }
}
