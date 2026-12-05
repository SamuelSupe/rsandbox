use crate::config::AppContext;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::{ImageManifest, ImageManager, count_tree_stats, force_remove_dir_all};
use crate::storage::object_store::ObjectStore;
use chrono::Utc;
use flate2::read::GzDecoder;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use tar::{Archive, EntryType};

const MAX_TAR_ENTRIES: usize = 100_000;
const MAX_TAR_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB decompression bomb guard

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
        Ok(ImageManifest {
            name: name.to_string(),
            created_at: Utc::now(),
            digest: None,
            arch: std::env::consts::ARCH.to_string(),
            source,
            file_count,
            total_bytes,
        })
    })
}

/// Safely unpacks `.tar` or `.tar.gz` into `dest_rootfs` without requiring root privileges:
/// - Rejects `..` path traversal and symlink-ancestor traversal (tar-slip / zip-slip defense)
/// - Enforces entry count & extracted byte limits (decompression bomb defense)
/// - Skips block/char devices & FIFOs (`/dev` is dynamically mounted per sandbox)
/// - Strips `setuid` / `setgid` bits (`0o777` mask)
/// - Ensures host owner read/write bits so rootless management never hits EACCES
pub fn unpack_archive_rootless(archive_path: &Path, dest_rootfs: &Path) -> Result<()> {
    let _ = unpack_archive_with_opts(archive_path, dest_rootfs, false)?;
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
    unpack_archive_with_opts(archive_path, dest_upper, true)
}

fn unpack_archive_with_opts(
    archive_path: &Path,
    dest_rootfs: &Path,
    preserve_overlay_whiteouts: bool,
) -> Result<Vec<String>> {
    fs::create_dir_all(dest_rootfs)?;
    let f = fs::File::open(archive_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    let is_gz = {
        let peek = reader.fill_buf()?;
        peek.len() >= 2 && peek[0] == 0x1f && peek[1] == 0x8b
    };
    if is_gz {
        let mut gz = GzDecoder::new(reader);
        let skipped = unpack_tar_reader_opts(&mut gz, dest_rootfs, preserve_overlay_whiteouts)?;
        std::io::copy(&mut gz, &mut std::io::sink())?;
        Ok(skipped)
    } else {
        unpack_tar_reader_opts(reader, dest_rootfs, preserve_overlay_whiteouts)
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
    let _ = unpack_tar_reader_opts(reader, dest_rootfs, false)?;
    Ok(())
}

fn try_create_overlay_whiteout(target_path: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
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

fn unpack_tar_reader_opts<R: Read>(
    reader: R,
    dest_rootfs: &Path,
    preserve_overlay_whiteouts: bool,
) -> Result<Vec<String>> {
    let mut archive = Archive::new(reader);
    let mut deferred_hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut unmaterializable_whiteouts: Vec<String> = Vec::new();
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;

    for entry_res in archive.entries()? {
        entry_count += 1;
        if entry_count > MAX_TAR_ENTRIES {
            return Err(SandboxError::invalid_arg(format!(
                "archive exceeds maximum entry count ({MAX_TAR_ENTRIES})"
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
            let is_whiteout = preserve_overlay_whiteouts
                && entry.header().device_major().ok().flatten() == Some(0)
                && entry.header().device_minor().ok().flatten() == Some(0);
            if !is_whiteout {
                continue;
            }
            ensure_no_symlink_ancestors(dest_rootfs, &clean_rel)?;
            let target_path = dest_rootfs.join(&clean_rel);
            remove_existing_non_dir(&target_path)?;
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

        ensure_no_symlink_ancestors(dest_rootfs, &clean_rel)?;
        let target_path = dest_rootfs.join(&clean_rel);
        let raw_mode = entry.header().mode().unwrap_or(0o644) & 0o0777;

        match entry_type {
            EntryType::Directory => {
                match fs::symlink_metadata(&target_path) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(SandboxError::new(
                            ErrorCode::PathEscapeDenied,
                            format!(
                                "archive directory entry '{}' conflicts with existing symlink",
                                clean_rel.display()
                            ),
                        ));
                    }
                    Ok(m) if m.file_type().is_dir() => {}
                    Ok(_) => {
                        fs::remove_file(&target_path)?;
                        fs::create_dir(&target_path)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&target_path)?;
                    }
                    Err(e) => return Err(e.into()),
                }
                let _ = fs::set_permissions(
                    &target_path,
                    fs::Permissions::from_mode(raw_mode | 0o700),
                );
            }
            EntryType::Regular | EntryType::Continuous => {
                remove_existing_non_dir(&target_path)?;
                let remaining = MAX_TAR_TOTAL_BYTES.saturating_sub(total_bytes);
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
                        "archive extracted size exceeds maximum limit ({MAX_TAR_TOTAL_BYTES} bytes)"
                    )));
                }
                total_bytes = total_bytes.saturating_add(copied);
                let mode = (raw_mode | 0o600) & 0o0777;
                out_file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            EntryType::Symlink => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                let link_str = link_name.to_string_lossy();
                if link_str.contains('\0') {
                    continue;
                }
                remove_existing_non_dir(&target_path)?;
                symlink(link_name.as_ref(), &target_path)?;
            }
            EntryType::Link => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                if let Some(clean_link_target) = sanitize_rel_tar_path(&link_name)? {
                    deferred_hardlinks.push((clean_link_target, clean_rel));
                }
            }
            _ => {}
        }
    }

    for (src_rel, dst_rel) in deferred_hardlinks {
        ensure_no_symlink_ancestors(dest_rootfs, &src_rel)?;
        ensure_no_symlink_ancestors(dest_rootfs, &dst_rel)?;
        let src = dest_rootfs.join(&src_rel);
        let dst = dest_rootfs.join(&dst_rel);
        let Ok(src_meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if !src_meta.file_type().is_file() {
            continue;
        }
        // Charge hardlink expansion size against MAX_TAR_TOTAL_BYTES even when hard_link succeeds,
        // preventing hardlink bombs from expanding to terabytes during subsequent tar/copy/VFS passes.
        let link_bytes = src_meta.len();
        if total_bytes.saturating_add(link_bytes) > MAX_TAR_TOTAL_BYTES {
            return Err(SandboxError::invalid_arg(format!(
                "archive extracted size exceeds maximum limit ({MAX_TAR_TOTAL_BYTES} bytes)"
            )));
        }
        let _ = remove_existing_non_dir(&dst);
        if fs::hard_link(&src, &dst).is_ok() {
            total_bytes = total_bytes.saturating_add(link_bytes);
        } else {
            let remaining = MAX_TAR_TOTAL_BYTES.saturating_sub(total_bytes);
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
                    "archive extracted size exceeds maximum limit ({MAX_TAR_TOTAL_BYTES} bytes)"
                )));
            }
            total_bytes = total_bytes.saturating_add(copied);
            let mode = (src_meta.permissions().mode() & 0o0777) | 0o600;
            dst_f.set_permissions(fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(unmaterializable_whiteouts)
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
            remove_existing_non_dir(&dst_path)?;
            symlink(target, &dst_path)?;
        } else if ft.is_file() {
            remove_existing_non_dir(&dst_path)?;
            fs::copy(&src_path, &dst_path)?;
            let mode = ((meta.permissions().mode() & 0o0777) | 0o600) & 0o0777;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode))?;
        } else if preserve_whiteouts && ft.is_char_device() && meta.rdev() == 0 {
            remove_existing_non_dir(&dst_path)?;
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
    for rel in [
        "bin",
        "sbin",
        "usr/bin",
        "usr/sbin",
        "usr/local/bin",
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
        let p = rootfs.join(rel_p);
        if fs::symlink_metadata(&p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            continue;
        }
        if ensure_no_symlink_ancestors(rootfs, rel_p).is_err() {
            continue;
        }
        if !p.exists() {
            fs::create_dir(&p)?;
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
        // Ensure `/etc/resolv.conf` is a real regular file (not missing or dangling symlink)
        // so read-only OverlayFS mounts always have a valid mountpoint for per-sandbox resolv.conf!
        let resolv = rootfs.join("etc/resolv.conf");
        if fs::symlink_metadata(&resolv)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&resolv);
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
                if seg.to_string_lossy().contains('\0') {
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

fn remove_existing_non_dir(path: &Path) -> Result<()> {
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
    use flate2::read::GzDecoder;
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
        unpack_tar_reader(GzDecoder::new(std::io::Cursor::new(tar_gz)), &dst).unwrap();
        assert_eq!(fs::read_to_string(dst.join("keep.txt")).unwrap(), "ok");
        assert!(!dst.join("daemon.sock").exists());
    }
}
