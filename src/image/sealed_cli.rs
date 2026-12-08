use crate::config::normalize_sandbox_abs_path;
use crate::crypto::HashingReader;
use crate::error::{Result, SandboxError};
use crate::image::sha256_file;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SealedCliArtifact { pub cli_path: String, pub host_sealed_file: PathBuf, pub sha256: String, pub verify_argv0: Option<String> }

fn atomic_copy_and_hash(src: &Path, dst: &Path, mode: u32) -> Result<String> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_cli_").tempfile_in(parent)?;
    let mut hr = HashingReader::new(fs::File::open(src)?);
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
        std::io::copy(&mut hr, &mut writer)?;
        writer.flush()?;
    }
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(dst).map_err(|e| e.error)?;
    Ok(hr.finalize_hex().1)
}

pub(crate) fn resolve_rootfs_parent_cli_path(effective_base_rootfs: &Path, cli_path: &str) -> Result<String> {
    let normalized = normalize_sandbox_abs_path(cli_path)?;
    validate_system_cli_location(&normalized)?;
    let p = Path::new(normalized.trim_start_matches('/'));
    let (Some(file_name), Some(parent_rel)) = (p.file_name().and_then(|s| s.to_str()), p.parent().filter(|par| !par.as_os_str().is_empty())) else {
        return Ok(normalized);
    };
    let (stack, _) = resolve_rootfs_components(effective_base_rootfs, parent_rel, 16, true, true)?;
    let mut resolved = String::new();
    for s in stack {
        let seg = s.to_str().ok_or_else(|| SandboxError::invalid_arg("non-UTF-8 directory component in CLI path"))?;
        resolved.push('/');
        resolved.push_str(seg);
    }
    resolved.push('/');
    resolved.push_str(file_name);
    let final_path = normalize_sandbox_abs_path(&resolved)?;
    validate_system_cli_location(&final_path)?;
    Ok(final_path)
}

pub fn install_host_elf_to_sealed_layer(
    sealed_bins_dir: &Path,
    effective_base_rootfs: &Path,
    host_binary: &Path,
    dest_cli_path: Option<&str>,
) -> Result<SealedCliArtifact> {
    if !host_binary.is_file() { return Err(SandboxError::cli_not_found(format!("host binary '{}' does not exist", host_binary.display()))); }
    ensure_elf_magic(host_binary)?;
    let raw_cli_path = match dest_cli_path {
        Some(p) => normalize_sandbox_abs_path(p)?,
        None => {
            let fname = host_binary.file_name().and_then(|s| s.to_str()).ok_or_else(|| SandboxError::invalid_arg("invalid binary filename"))?;
            normalize_sandbox_abs_path(&format!("/usr/local/bin/{fname}"))?
        }
    };
    let cli_path = resolve_rootfs_parent_cli_path(effective_base_rootfs, &raw_cli_path)?;
    let dst = sealed_bins_dir.join(cli_path.trim_start_matches('/'));
    let sha256 = atomic_copy_and_hash(host_binary, &dst, 0o755)?;
    Ok(SealedCliArtifact { cli_path, host_sealed_file: dst, sha256, verify_argv0: None })
}

fn is_multicall_target(base_rootfs: &Path, resolved_src: &Path, meta: &fs::Metadata, saw_symlink: bool) -> bool {
    saw_symlink || (meta.nlink() > 1 && has_other_hardlinked_bin(base_rootfs, resolved_src, meta.dev(), meta.ino()))
}

pub fn materialize_and_seal_sandbox_cli(sealed_bins_dir: &Path, effective_base_rootfs: &Path, raw_cli_path: &str) -> Result<SealedCliArtifact> {
    let cli_path = resolve_rootfs_parent_cli_path(effective_base_rootfs, raw_cli_path)?;
    let rel = cli_path.trim_start_matches('/');
    let sealed_target = sealed_bins_dir.join(rel);

    if let Ok(meta) = fs::symlink_metadata(&sealed_target) && meta.is_file() && !meta.file_type().is_symlink() {
        ensure_elf_magic(&sealed_target)?;
        let sha256 = sha256_file(&sealed_target)?;
        let verify_argv0 = detect_multicall_applet(effective_base_rootfs, rel, &cli_path, Some(&sha256));
        return Ok(SealedCliArtifact { cli_path, host_sealed_file: sealed_target, sha256, verify_argv0 });
    }

    let (resolved_src, saw_symlink) = resolve_rootfs_symlink(effective_base_rootfs, rel, 16)?;
    let resolved_meta = fs::symlink_metadata(&resolved_src)
        .map_err(|_| SandboxError::cli_not_found(format!("CLI '{cli_path}' does not exist in sandbox command layer")))?;
    if !resolved_meta.file_type().is_file() {
        return Err(SandboxError::cli_not_found(format!("resolved target for CLI '{cli_path}' is not a regular file")));
    }
    let is_multicall = is_multicall_target(effective_base_rootfs, &resolved_src, &resolved_meta, saw_symlink);
    ensure_elf_magic(&resolved_src)?;
    let sha256 = atomic_copy_and_hash(&resolved_src, &sealed_target, 0o755)?;
    let verify_argv0 = is_multicall.then(|| Path::new(&cli_path).file_name().and_then(|s| s.to_str()).map(str::to_owned)).flatten();
    Ok(SealedCliArtifact { cli_path, host_sealed_file: sealed_target, sha256, verify_argv0 })
}

fn has_other_hardlinked_bin(rootfs: &Path, resolved_src: &Path, target_dev: u64, target_ino: u64) -> bool {
    for rel_bin in crate::util::STANDARD_SYSTEM_BIN_REL_DIRS {
        let Some(dir) = resolve_existing_confined_dir(rootfs, Path::new(rel_bin)) else { continue };
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let p = entry.path();
            if p != resolved_src && let Ok(m) = fs::symlink_metadata(&p)
                && m.file_type().is_file() && m.dev() == target_dev && m.ino() == target_ino
            {
                return true;
            }
        }
    }
    false
}

fn detect_multicall_applet(base_rootfs: &Path, rel: &str, cli_path: &str, sealed_sha256: Option<&str>) -> Option<String> {
    let (resolved_src, saw_leaf_symlink) = resolve_rootfs_symlink(base_rootfs, rel, 16).ok()?;
    let meta = fs::symlink_metadata(&resolved_src).ok()?;
    if !is_multicall_target(base_rootfs, &resolved_src, &meta, saw_leaf_symlink) { return None; }
    if let Some(expected) = sealed_sha256 && sha256_file(&resolved_src).ok().as_deref() != Some(expected) { return None; }
    Path::new(cli_path).file_name().and_then(|s| s.to_str()).map(str::to_owned)
}

pub(crate) fn expand_symlink_into_worklist(target: &Path, stack: &mut Vec<OsString>, worklist: &mut VecDeque<OsString>, err_msg: &str) -> Result<()> {
    if target.is_absolute() { stack.clear(); }
    let mut expanded = Vec::new();
    for c in target.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => expanded.push(OsString::from("..")),
            Component::Normal(s) => expanded.push(s.to_os_string()),
            Component::Prefix(_) => return Err(SandboxError::path_escape(err_msg)),
        }
    }
    for item in expanded.into_iter().rev() { worklist.push_front(item); }
    Ok(())
}

pub(crate) fn resolve_rootfs_components(rootfs: &Path, rel_start: &Path, max_hops: usize, allow_missing_tail: bool, follow_leaf: bool) -> Result<(Vec<OsString>, bool)> {
    let mut worklist: VecDeque<OsString> = rel_start.components().filter_map(|c| match c { Component::Normal(s) => Some(s.to_os_string()), _ => None }).collect();
    let (mut stack, mut hops, mut saw_leaf_symlink, mut missing_tail) = (Vec::new(), 0usize, false, false);
    while let Some(seg) = worklist.pop_front() {
        if seg == ".." { stack.pop(); continue; }
        if missing_tail { stack.push(seg); continue; }
        let mut candidate = rootfs.to_path_buf();
        candidate.extend(&stack);
        candidate.push(&seg);
        let is_leaf = worklist.is_empty();
        if is_leaf && !follow_leaf { stack.push(seg); break; }
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > max_hops { return Err(SandboxError::invalid_arg("symlink loop detected while resolving CLI")); }
                if is_leaf { saw_leaf_symlink = true; }
                expand_symlink_into_worklist(&fs::read_link(&candidate)?, &mut stack, &mut worklist, "invalid CLI symlink prefix")?;
            }
            Ok(_) => stack.push(seg),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_missing_tail => { missing_tail = true; stack.push(seg); }
            Err(_) => return Err(SandboxError::cli_not_found(format!("CLI path '/{}' does not exist in sandbox command layer", rel_start.display()))),
        }
    }
    Ok((stack, saw_leaf_symlink))
}

pub(crate) fn resolve_existing_confined_dir(rootfs: &Path, rel: &Path) -> Option<PathBuf> {
    let (stack, _) = resolve_rootfs_components(rootfs, rel, 16, false, true).ok()?;
    let mut out = rootfs.to_path_buf();
    out.extend(stack);
    fs::symlink_metadata(&out).ok().filter(|m| m.file_type().is_dir()).map(|_| out)
}

pub(crate) fn resolve_rootfs_symlink(rootfs: &Path, rel_start: &str, max_hops: usize) -> Result<(PathBuf, bool)> {
    let (stack, saw_leaf_symlink) = resolve_rootfs_components(rootfs, Path::new(rel_start), max_hops, false, true)?;
    let mut out = rootfs.to_path_buf();
    out.extend(stack);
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
    let mut magic = [0u8; 4];
    if fs::File::open(path)?.read(&mut magic)? < 4 || magic != [0x7f, b'E', b'L', b'F'] {
        return Err(SandboxError::invalid_arg(format!("'{}' is not a compiled Linux ELF executable (expected \\x7fELF header)", path.display())));
    }
    Ok(())
}
