use crate::config::normalize_sandbox_abs_path;
use crate::crypto::HashingReader;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::sha256_file;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SealedCliArtifact {
    pub cli_path: String,
    pub host_sealed_file: PathBuf,
    pub sha256: String,
    pub verify_argv0: Option<String>,
}

/// Copies `src` to `dst` via a unique sibling `NamedTempFile` (always distinct inode, never hard-link),
/// sets `mode`, atomically persists, and returns the SHA-256 digest in a single streaming pass.
fn atomic_copy_and_hash(src: &Path, dst: &Path, mode: u32) -> Result<String> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_cli_")
        .tempfile_in(parent)?;
    let mut hr = HashingReader::new(fs::File::open(src)?);
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
        std::io::copy(&mut hr, &mut writer)?;
        writer.flush()?;
    }
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(dst).map_err(|e| e.error)?;
    let (_, sha256) = hr.finalize_hex();
    Ok(sha256)
}

/// Resolves parent directory symlinks confined strictly inside `effective_base_rootfs` (e.g.
/// usrmerge `/bin -> usr/bin`) so writing into `sealed_bins/<rel>` never creates a real directory
/// that masks a base-rootfs directory symlink in OverlayFS.
pub(crate) fn resolve_rootfs_parent_cli_path(
    effective_base_rootfs: &Path,
    cli_path: &str,
) -> Result<String> {
    let normalized = normalize_sandbox_abs_path(cli_path)?;
    validate_system_cli_location(&normalized)?;
    let rel = normalized.trim_start_matches('/');
    let p = Path::new(rel);
    let Some(file_name) = p.file_name().and_then(|s| s.to_str()) else {
        return Ok(normalized);
    };
    let Some(parent_rel) = p.parent().filter(|par| !par.as_os_str().is_empty()) else {
        return Ok(normalized);
    };

    let (stack, _) = resolve_rootfs_components(effective_base_rootfs, parent_rel, 16, true, true)?;
    let mut resolved = String::new();
    for s in stack {
        let seg = s.to_str().ok_or_else(|| {
            SandboxError::invalid_arg("non-UTF-8 directory component in CLI path")
        })?;
        resolved.push('/');
        resolved.push_str(seg);
    }
    resolved.push('/');
    resolved.push_str(file_name);
    let final_path = normalize_sandbox_abs_path(&resolved)?;
    validate_system_cli_location(&final_path)?;
    Ok(final_path)
}

/// Installs a compiled Linux ELF binary from the host into `sealed_bins/<rel_cli_path>`
/// and pins its SHA-256 digest (resolving usrmerge parent symlinks against `effective_base_rootfs`).
pub fn install_host_elf_to_sealed_layer(
    sealed_bins_dir: &Path,
    effective_base_rootfs: &Path,
    host_binary: &Path,
    dest_cli_path: Option<&str>,
) -> Result<SealedCliArtifact> {
    if !host_binary.is_file() {
        return Err(SandboxError::new(
            ErrorCode::CliBinaryNotFound,
            format!("host binary '{}' does not exist", host_binary.display()),
        ));
    }
    ensure_elf_magic(host_binary)?;

    let raw_cli_path = match dest_cli_path {
        Some(p) => normalize_sandbox_abs_path(p)?,
        None => {
            let fname = host_binary
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| SandboxError::invalid_arg("invalid binary filename"))?;
            normalize_sandbox_abs_path(&format!("/usr/local/bin/{fname}"))?
        }
    };
    let cli_path = resolve_rootfs_parent_cli_path(effective_base_rootfs, &raw_cli_path)?;

    let rel = cli_path.trim_start_matches('/');
    let dst = sealed_bins_dir.join(rel);
    let sha256 = atomic_copy_and_hash(host_binary, &dst, 0o755)?;

    Ok(SealedCliArtifact {
        cli_path,
        host_sealed_file: dst,
        sha256,
        verify_argv0: None,
    })
}

/// Resolves an existing CLI inside `sealed_bins` or `effective_base_rootfs`, materializes it
/// as a dedicated standalone ELF inode inside `sealed_bins/<rel_cli_path>` (preventing BusyBox
/// multicall symlink/hardlink inode sharing with `sh` or `nc`, and resolving usrmerge parent
/// directory symlinks so OverlayFS never masks `/bin -> usr/bin`), and returns its pinned SHA-256.
pub fn materialize_and_seal_sandbox_cli(
    sealed_bins_dir: &Path,
    effective_base_rootfs: &Path,
    raw_cli_path: &str,
) -> Result<SealedCliArtifact> {
    let cli_path = resolve_rootfs_parent_cli_path(effective_base_rootfs, raw_cli_path)?;
    let rel = cli_path.trim_start_matches('/');
    let sealed_target = sealed_bins_dir.join(rel);

    // If already materialized in sealed_bins as a regular file, hash and return
    if let Ok(meta) = fs::symlink_metadata(&sealed_target)
        && meta.is_file()
        && !meta.file_type().is_symlink()
    {
        ensure_elf_magic(&sealed_target)?;
        let sha256 = sha256_file(&sealed_target)?;
        let verify_argv0 =
            detect_multicall_applet(effective_base_rootfs, rel, &cli_path, Some(&sha256));
        return Ok(SealedCliArtifact {
            cli_path,
            host_sealed_file: sealed_target,
            sha256,
            verify_argv0,
        });
    }

    let (resolved_src, saw_symlink) = resolve_rootfs_symlink(effective_base_rootfs, rel, 16)?;
    let resolved_meta = fs::symlink_metadata(&resolved_src).map_err(|_| {
        SandboxError::new(
            ErrorCode::CliBinaryNotFound,
            format!("CLI '{cli_path}' does not exist in sandbox command layer"),
        )
    })?;
    if !resolved_meta.file_type().is_file() {
        return Err(SandboxError::new(
            ErrorCode::CliBinaryNotFound,
            format!("resolved target for CLI '{cli_path}' is not a regular file"),
        ));
    }
    let is_multicall = saw_symlink
        || (resolved_meta.nlink() > 1
            && has_other_hardlinked_bin(
                effective_base_rootfs,
                &resolved_src,
                resolved_meta.dev(),
                resolved_meta.ino(),
            ));
    ensure_elf_magic(&resolved_src)?;

    // Always copy (never hard_link) so the sealed binary gets its own unique inode.
    let sha256 = atomic_copy_and_hash(&resolved_src, &sealed_target, 0o755)?;
    let verify_argv0 = if is_multicall {
        Path::new(&cli_path)
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned)
    } else {
        None
    };

    Ok(SealedCliArtifact {
        cli_path,
        host_sealed_file: sealed_target,
        sha256,
        verify_argv0,
    })
}

fn has_other_hardlinked_bin(
    rootfs: &Path,
    resolved_src: &Path,
    target_dev: u64,
    target_ino: u64,
) -> bool {
    for rel_bin in crate::util::STANDARD_SYSTEM_BIN_REL_DIRS {
        let Some(dir) = resolve_existing_confined_dir(rootfs, Path::new(rel_bin)) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p == resolved_src {
                continue;
            }
            if let Ok(m) = fs::symlink_metadata(&p)
                && m.file_type().is_file()
                && m.dev() == target_dev
                && m.ino() == target_ino
            {
                return true;
            }
        }
    }
    false
}

fn detect_multicall_applet(
    base_rootfs: &Path,
    rel: &str,
    cli_path: &str,
    sealed_sha256: Option<&str>,
) -> Option<String> {
    let (resolved_src, saw_leaf_symlink) = resolve_rootfs_symlink(base_rootfs, rel, 16).ok()?;
    let meta = fs::symlink_metadata(&resolved_src).ok()?;
    let is_multicall = saw_leaf_symlink
        || (meta.nlink() > 1
            && has_other_hardlinked_bin(base_rootfs, &resolved_src, meta.dev(), meta.ino()));
    if !is_multicall {
        return None;
    }
    // If a standalone host binary was installed over a BusyBox path via `cli install`, its SHA-256
    // differs from the base multicall binary — do NOT tag it with `verify_argv0`.
    if let Some(expected_sha) = sealed_sha256
        && sha256_file(&resolved_src).ok().as_deref() != Some(expected_sha)
    {
        return None;
    }
    Path::new(cli_path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
}

/// Component-wise symlink resolver strictly confined inside `rootfs` (handles relative `..`
/// symlinks like `/usr/bin/wget -> ../../bin/busybox` and intermediate directory symlinks
/// like `/bin -> usr/bin` without ever escaping `rootfs`).
///
/// When `follow_leaf` is `false`, parent directory symlinks are resolved confined inside `rootfs`
/// while the final path component itself is NOT followed (useful for materializing each symlink
/// hop in a filtered command rootfs).
pub(crate) fn resolve_rootfs_components(
    rootfs: &Path,
    rel_start: &Path,
    max_hops: usize,
    allow_missing_tail: bool,
    follow_leaf: bool,
) -> Result<(Vec<OsString>, bool)> {
    let mut worklist: VecDeque<OsString> = VecDeque::new();
    for c in rel_start.components() {
        if let Component::Normal(s) = c {
            worklist.push_back(s.to_os_string());
        }
    }
    let mut stack: Vec<OsString> = Vec::new();
    let mut hops = 0usize;
    let mut saw_leaf_symlink = false;
    let mut missing_tail = false;

    while let Some(seg) = worklist.pop_front() {
        if seg == ".." {
            stack.pop(); // Clamp at rootfs `/` just like Linux chroot/pivot_root
            continue;
        }
        if missing_tail {
            stack.push(seg);
            continue;
        }
        let mut candidate = rootfs.to_path_buf();
        for s in &stack {
            candidate.push(s);
        }
        candidate.push(&seg);

        let is_leaf = worklist.is_empty();
        if is_leaf && !follow_leaf {
            stack.push(seg);
            break;
        }

        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > max_hops {
                    return Err(SandboxError::invalid_arg(
                        "symlink loop detected while resolving CLI",
                    ));
                }
                if is_leaf {
                    saw_leaf_symlink = true;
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
                                "invalid CLI symlink prefix",
                            ));
                        }
                    }
                }
                for item in expanded.into_iter().rev() {
                    worklist.push_front(item);
                }
            }
            Ok(_) => stack.push(seg),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_missing_tail => {
                missing_tail = true;
                stack.push(seg);
            }
            Err(_) => {
                return Err(SandboxError::new(
                    ErrorCode::CliBinaryNotFound,
                    format!(
                        "CLI path '/{}' does not exist in sandbox command layer",
                        rel_start.display()
                    ),
                ));
            }
        }
    }

    Ok((stack, saw_leaf_symlink))
}

/// Resolves `rel` strictly confined inside `rootfs` and returns `Some(abs_dir)` ONLY when the
/// confined target exists and is a real directory (never escaping `rootfs` through symlinks).
pub(crate) fn resolve_existing_confined_dir(rootfs: &Path, rel: &Path) -> Option<PathBuf> {
    let (stack, _) = resolve_rootfs_components(rootfs, rel, 16, false, true).ok()?;
    let mut out = rootfs.to_path_buf();
    for s in stack {
        out.push(s);
    }
    let meta = fs::symlink_metadata(&out).ok()?;
    if meta.file_type().is_dir() {
        Some(out)
    } else {
        None
    }
}

pub(crate) fn resolve_rootfs_symlink(
    rootfs: &Path,
    rel_start: &str,
    max_hops: usize,
) -> Result<(PathBuf, bool)> {
    let (stack, saw_leaf_symlink) =
        resolve_rootfs_components(rootfs, Path::new(rel_start), max_hops, false, true)?;
    let mut out = rootfs.to_path_buf();
    for s in stack {
        out.push(s);
    }
    Ok((out, saw_leaf_symlink))
}

fn validate_system_cli_location(cli_path: &str) -> Result<()> {
    if crate::util::is_forbidden_system_path(cli_path) {
        return Err(SandboxError::invalid_arg(format!(
            "bound CLI '{cli_path}' must reside in a read-only system directory (e.g. /usr/local/bin, /usr/bin, /bin), never in writable or pseudo-fs directories"
        )));
    }
    Ok(())
}

pub fn ensure_elf_magic(path: &Path) -> Result<()> {
    let mut f = fs::File::open(path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    if n < 4 || magic != [0x7f, b'E', b'L', b'F'] {
        return Err(SandboxError::invalid_arg(format!(
            "'{}' is not a compiled Linux ELF executable (expected \\x7fELF header)",
            path.display()
        )));
    }
    Ok(())
}
