use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::storage::patch::{
    FsGlobEntry, FsGlobOptions, FsGlobOutput, FsGrepMatch, FsGrepOptions, FsGrepOutput,
    FsPatchOutput, FsPatchSpec, MAX_FS_PATCH_BYTES, MAX_GLOB_RESULTS, MAX_GREP_DURATION,
    MAX_GREP_FILE_BYTES, MAX_GREP_MATCHES, MAX_GREP_TOTAL_SCAN_BYTES, apply_workspace_patch,
    compile_glob_matcher, compile_grep_regex, detect_mime_type, grep_text_bytes, is_likely_binary,
    matches_grep_glob_filter,
};
use crate::storage::{SandboxLayout, rel_to_str, validate_safe_symlink_target};
use base64::Engine;
use serde::Serialize;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

pub const MAX_FS_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_WALK_DEPTH: usize = crate::storage::MAX_WORKSPACE_DEPTH;
const MAX_WALK_VISITED_ENTRIES: usize = 200_000;
const MAX_GLOB_DURATION: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug, Clone, Serialize)]
pub struct FsEntryInfo { pub name: String, pub path: String, pub kind: String, pub size: u64, pub mode: String }

#[derive(Debug, Clone, Serialize)]
pub struct FsStatOutput {
    pub exists: bool,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")] pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")] pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub sha256: Option<String>,
}

impl FsStatOutput {
    pub(crate) fn not_found(path: String) -> Self {
        Self { exists: false, path, kind: None, size: None, mode: None, sha256: None }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FsReadOutput {
    pub path: String,
    pub size: usize,
    pub truncated: bool,
    pub encoding: String,
    #[serde(skip_serializing_if = "Option::is_none")] pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub total_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")] pub start_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")] pub end_line: Option<usize>,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FsWriteOutput { pub path: String, pub bytes_written: usize, pub mode: String }

pub(crate) fn validate_line_range(start_line: Option<usize>, end_line: Option<usize>) -> Result<()> {
    if start_line == Some(0) || end_line == Some(0) {
        return Err(SandboxError::invalid_arg("start_line and end_line must be >= 1"));
    }
    if let (Some(s), Some(e)) = (start_line, end_line) && e < s {
        return Err(SandboxError::invalid_arg("line range must be 1-based with start_line <= end_line"));
    }
    Ok(())
}

pub(crate) fn parse_octal_mode(mode_octal: Option<&str>) -> Result<u32> {
    match mode_octal {
        Some(m) => Ok(u32::from_str_radix(m.trim().trim_start_matches("0o"), 8)
            .map_err(|_| SandboxError::invalid_arg(format!("invalid octal mode '{m}'")))? & 0o0777),
        None => Ok(0o644),
    }
}

pub(crate) fn format_fs_read_output(sbx_path: String, slice: &[u8], truncated: bool, start_line: Option<usize>, end_line: Option<usize>) -> FsReadOutput {
    let mime_type = detect_mime_type(&sbx_path, slice);
    let utf8_slice = if is_likely_binary(slice) {
        None
    } else {
        match std::str::from_utf8(slice) {
            Ok(t) => Some(t),
            Err(e) if truncated && e.error_len().is_none() => std::str::from_utf8(&slice[..e.valid_up_to()]).ok(),
            Err(_) => None,
        }
    };
    if let Some(text) = utf8_slice {
        if start_line.is_some() || end_line.is_some() {
            let lines: Vec<&str> = text.split_inclusive('\n').collect();
            let total = lines.len();
            let (s_idx, e_idx) = (start_line.unwrap_or(1).saturating_sub(1).min(total), end_line.unwrap_or(total).min(total));
            let (selected, out_s, out_e) = if s_idx < e_idx { (lines[s_idx..e_idx].concat(), s_idx + 1, e_idx) } else { (String::new(), e_idx, e_idx) };
            return FsReadOutput {
                path: sbx_path, size: selected.len(), truncated, encoding: "utf-8".into(),
                mime_type, total_lines: Some(total), start_line: Some(out_s), end_line: Some(out_e), content: selected,
            };
        }
        return FsReadOutput {
            path: sbx_path, size: text.len(), truncated, encoding: "utf-8".into(),
            mime_type, total_lines: None, start_line: None, end_line: None, content: text.to_string(),
        };
    }
    FsReadOutput {
        path: sbx_path, size: slice.len(), truncated, encoding: "base64".into(), mime_type,
        total_lines: None, start_line: None, end_line: None,
        content: base64::engine::general_purpose::STANDARD.encode(slice),
    }
}

pub(crate) fn finish_fs_patch(
    sbx_path: String,
    original: &str,
    spec: &FsPatchSpec,
    dry_run: bool,
    write_updated: impl FnOnce(&str) -> Result<()>,
) -> Result<FsPatchOutput> {
    let bytes_before = original.len();
    let res = apply_workspace_patch(original, spec)?;
    let bytes_after = res.updated.len();
    let updated = zeroize::Zeroizing::new(res.updated);
    if !dry_run { write_updated(&updated)?; }
    Ok(FsPatchOutput {
        path: sbx_path, applied: !dry_run, dry_run, hunks_applied: res.hunks_applied, replacements: res.replacements,
        bytes_before, bytes_after, lines_added: res.lines_added, lines_removed: res.lines_removed, diff_preview: res.diff_preview,
    })
}

pub fn workspace_rel_path(user_path: &str) -> Result<(String, PathBuf)> {
    let trimmed = user_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::invalid_arg("path cannot be empty or contain NUL"));
    }
    let stripped = if matches!(trimmed, "/workspace" | "/workspace/" | ".") {
        ""
    } else if let Some(rest) = trimmed.strip_prefix("/workspace/") {
        rest
    } else if trimmed.starts_with('/') {
        return Err(SandboxError::path_escape(format!("external `rsandbox fs` only accesses isolated '/workspace' storage (got '{trimmed}')")));
    } else {
        trimmed
    };
    let mut rel = PathBuf::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => rel.push(seg),
            _ => return Err(SandboxError::path_escape(format!("path traversal '..' denied in '{user_path}'"))),
        }
    }
    let sbx = if rel.as_os_str().is_empty() { "/workspace".into() } else { format!("/workspace/{}", rel.to_string_lossy()) };
    Ok((sbx, rel))
}

enum WorkComp { Normal(OsString), Parent }

pub fn resolve_confined_in_workspace(workspace_root: &Path, rel: &Path, allow_nonexistent_leaf: bool, mkdirs: bool) -> Result<PathBuf> {
    // Only sandbox creation or recovery may initialize the root. Even a read could otherwise
    // make a lost workspace look like an intentional deletion at the next checkpoint.
    let canon_root = fs::canonicalize(workspace_root)?;
    if rel.as_os_str().is_empty() { return Ok(canon_root); }

    let mut worklist = VecDeque::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => worklist.push_back(WorkComp::Normal(s.to_os_string())),
            Component::CurDir => {}
            _ => return Err(SandboxError::path_escape("path traversal denied outside /workspace")),
        }
    }
    let (mut cur, mut hops) = (canon_root.clone(), 0usize);
    while let Some(item) = worklist.pop_front() {
        let is_last = worklist.is_empty();
        match item {
            WorkComp::Parent => {
                if cur == canon_root || !cur.pop() || !cur.starts_with(&canon_root) {
                    return Err(SandboxError::path_escape("symlink '..' escapes /workspace boundary"));
                }
            }
            WorkComp::Normal(seg) => {
                let next = cur.join(&seg);
                match fs::symlink_metadata(&next) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(SandboxError::path_escape("symlink loop or hop limit exceeded inside /workspace"));
                        }
                        let target = fs::read_link(&next)?;
                        if target.is_absolute() {
                            return Err(SandboxError::path_escape(format!("symlink '{}' points to absolute path '{}' outside /workspace", next.display(), target.display())));
                        }
                        let mut expanded = Vec::new();
                        for c in target.components() {
                            match c {
                                Component::CurDir => {}
                                Component::Normal(s) => expanded.push(WorkComp::Normal(s.to_os_string())),
                                Component::ParentDir => expanded.push(WorkComp::Parent),
                                _ => return Err(SandboxError::path_escape(format!("symlink '{}' escapes /workspace boundary", next.display()))),
                            }
                        }
                        for x in expanded.into_iter().rev() { worklist.push_front(x); }
                    }
                    Ok(_) => cur = next,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if is_last && allow_nonexistent_leaf { cur = next; }
                        else if !is_last && mkdirs { fs::create_dir(&next)?; cur = next; }
                        else { return Err(SandboxError::not_found(format!("path '/workspace/{}' not found", rel.display()))); }
                    }
                    Err(e) => return Err(SandboxError::io(next.display(), e)),
                }
            }
        }
    }
    if !cur.starts_with(&canon_root) {
        return Err(SandboxError::path_escape("resolved path escaped /workspace root"));
    }
    Ok(cur)
}

#[cfg(target_os = "linux")]
mod linux_imp {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    #[repr(C)]
    struct OpenHow { flags: u64, mode: u64, resolve: u64 }
    const RESOLVE_BENEATH: u64 = 0x08;

    pub(crate) fn open_file_beneath_linux(workspace_root: &Path, rel: &Path, flags: i32, mode: u32) -> Result<fs::File> {
        let root_dir = fs::File::open(workspace_root)?;
        let c_rel = CString::new(rel.as_os_str().as_bytes()).map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
        let how = OpenHow {
            flags: flags as u32 as u64,
            mode: if (flags & libc::O_CREAT) != 0 { mode as u64 } else { 0 },
            resolve: RESOLVE_BENEATH,
        };
        let fd = unsafe { libc::syscall(libc::SYS_openat2, root_dir.as_raw_fd(), c_rel.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
        if fd >= 0 { return Ok(unsafe { fs::File::from_raw_fd(fd as i32) }); }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOSYS) => {
                let allow_create = (flags & libc::O_CREAT) != 0;
                let excl = (flags & libc::O_EXCL) != 0;
                let target = resolve_confined_in_workspace(workspace_root, rel, allow_create, false)?;
                let acc = flags & libc::O_ACCMODE;
                let mut opts = fs::OpenOptions::new();
                opts.read(acc == libc::O_RDONLY || acc == libc::O_RDWR)
                    .write(acc == libc::O_WRONLY || acc == libc::O_RDWR)
                    .append((flags & libc::O_APPEND) != 0)
                    .truncate((flags & libc::O_TRUNC) != 0)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | (flags & libc::O_DIRECTORY));
                if allow_create && excl { opts.create_new(true); } else { opts.create(allow_create); }
                let f = opts.open(&target)
                    .map_err(|e| match e.raw_os_error() {
                        Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow symlink for '/workspace/{}'", rel.display())),
                        Some(libc::ENOENT) => SandboxError::not_found(format!("file '/workspace/{}' not found", rel.display())),
                        Some(libc::EEXIST) => SandboxError::file_exists(format!("file '/workspace/{}' already exists", rel.display())),
                        _ => SandboxError::io(rel.display(), e),
                    })?;
                if allow_create && mode != 0 { let _ = f.set_permissions(fs::Permissions::from_mode(mode)); }
                Ok(f)
            }
            Some(libc::EXDEV | libc::ELOOP) => Err(SandboxError::path_escape(format!("kernel openat2(RESOLVE_BENEATH) blocked path escape for '/workspace/{}'", rel.display()))),
            Some(libc::ENOENT) => Err(SandboxError::not_found(format!("file '/workspace/{}' not found", rel.display()))),
            Some(libc::EEXIST) => Err(SandboxError::file_exists(format!("file '/workspace/{}' already exists", rel.display()))),
            _ => Err(SandboxError::io(rel.display(), err)),
        }
    }

    pub(crate) fn open_confined_dir(workspace_root: &Path, rel: &Path) -> Result<(fs::File, PathBuf)> {
        let dir_fd = open_file_beneath_linux(
            workspace_root,
            if rel.as_os_str().is_empty() { Path::new(".") } else { rel },
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
        )?;
        let proc_path = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
        Ok((dir_fd, proc_path))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux_imp::{open_confined_dir, open_file_beneath_linux};

fn anchor_confined_dir(ws_root: &Path, rel: &Path, fallback_host: Option<&Path>) -> Result<(Option<fs::File>, PathBuf)> {
    #[cfg(target_os = "linux")]
    { let _ = fallback_host; let (f, p) = open_confined_dir(ws_root, rel)?; Ok((Some(f), p)) }
    #[cfg(not(target_os = "linux"))]
    { Ok((None, match fallback_host { Some(h) => h.to_path_buf(), None => resolve_confined_in_workspace(ws_root, rel, false, false)? })) }
}

fn atomic_write_resolved_confined_with(
    ws_root: &Path,
    resolved_target: &Path,
    mode: u32,
    mut write_fn: impl FnMut(&mut fs::File) -> std::io::Result<()>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        let resolved_rel = resolved_target.strip_prefix(&fs::canonicalize(ws_root)?)
            .map_err(|_| SandboxError::path_escape("resolved target escaped /workspace root"))?;
        let (parent_fd, confined_parent) = open_confined_dir(ws_root, resolved_rel.parent().unwrap_or(Path::new("")))?;
        let leaf = resolved_rel.file_name().ok_or_else(|| SandboxError::invalid_arg("target file path missing filename"))?;
        // Prefer staging temp files in `ws_root.parent()` (outside `/workspace`) when on the same device
        // so internal temp files never appear inside the workspace directory.
        let stage_parent = ws_root.parent().filter(|p| {
            p.is_dir()
                && fs::symlink_metadata(p).ok().map(|m| m.dev())
                    == fs::symlink_metadata(ws_root).ok().map(|m| m.dev())
        });
        if let Some(sp) = stage_parent {
            let mut tmp = tempfile::Builder::new().prefix(".rsbx_ws_tmp_").tempfile_in(sp)?;
            tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
            write_fn(tmp.as_file_mut())?;
            let tmp_name = tmp.path().file_name().ok_or_else(|| SandboxError::io_err("temp file missing name"))?;
            let c_tmp = CString::new(tmp_name.as_bytes()).map_err(|_| SandboxError::invalid_arg("temp name contains NUL"))?;
            let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("target filename contains NUL"))?;
            let stage_dir_f = fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC).open(sp)?;
            if unsafe { libc::renameat(stage_dir_f.as_raw_fd(), c_tmp.as_ptr(), parent_fd.as_raw_fd(), c_leaf.as_ptr()) } == 0 {
                let _ = tmp.into_temp_path().keep();
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EXDEV) {
                return Err(err.into());
            }
        }
        let mut tmp = tempfile::Builder::new().prefix(".rsbx_ws_tmp_").tempfile_in(&confined_parent)?;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
        write_fn(tmp.as_file_mut())?;
        tmp.persist(confined_parent.join(leaf)).map_err(|e| e.error)?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ws_root;
        let parent = resolved_target.parent().unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::Builder::new().prefix(".rsbx_ws_tmp_").tempfile_in(parent)?;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
        write_fn(tmp.as_file_mut())?;
        tmp.persist(resolved_target).map_err(|e| e.error)?;
        Ok(())
    }
}

fn atomic_write_resolved_confined(ws_root: &Path, resolved_target: &Path, data: &[u8], mode: u32) -> Result<()> {
    atomic_write_resolved_confined_with(ws_root, resolved_target, mode, |f| f.write_all(data))
}

pub(crate) fn open_regular_file_nofollow(path: &Path, label: &str) -> Result<fs::File> {
    let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow symlink for '{label}'")),
            Some(libc::ENOENT) => SandboxError::not_found(format!("file '{label}' not found")),
            _ => SandboxError::io(label, e),
        })?;
    if !f.metadata()?.file_type().is_file() {
        return Err(SandboxError::invalid_arg(format!("path '{label}' is not a regular file")));
    }
    Ok(f)
}

pub(crate) fn open_confined_regular_file(workspace_root: &Path, rel: &Path) -> Result<fs::File> {
    #[cfg(target_os = "linux")]
    {
        let f = open_file_beneath_linux(workspace_root, rel, libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK, 0)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(SandboxError::invalid_arg(format!("path '/workspace/{}' is not a regular file", rel.display())));
        }
        Ok(f)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let target = resolve_confined_in_workspace(workspace_root, rel, false, false)?;
        open_regular_file_nofollow(&target, &format!("/workspace/{}", rel.display()))
    }
}

fn kind_of(ft: fs::FileType) -> &'static str {
    if ft.is_dir() { "dir" } else if ft.is_symlink() { "symlink" } else { "file" }
}

fn entry_from_meta(name: String, path: String, meta: &fs::Metadata) -> FsEntryInfo {
    let ft = meta.file_type();
    FsEntryInfo { name, path, kind: kind_of(ft).into(), size: if ft.is_file() { meta.size() } else { 0 }, mode: format!("{:04o}", meta.permissions().mode() & 0o0777) }
}

pub fn fs_ls(layout: &SandboxLayout, path: &str) -> Result<Vec<FsEntryInfo>> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    let ws_root = layout.workspace_dir();
    let host_target = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;
    let meta = fs::symlink_metadata(&host_target)?;
    if !meta.is_dir() {
        let name = host_target.file_name().map_or_else(|| sbx_path.clone(), |s| s.to_string_lossy().into_owned());
        return Ok(vec![entry_from_meta(name, sbx_path, &meta)]);
    }
    let (_guard, dir_read_path) = anchor_confined_dir(&ws_root, &rel, Some(&host_target))?;
    let mut items = Vec::new();
    for entry in fs::read_dir(&dir_read_path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_sbx = if sbx_path == "/workspace" { format!("/workspace/{name}") } else { format!("{sbx_path}/{name}") };
        match fs::symlink_metadata(entry.path()) {
            Ok(m) => items.push(entry_from_meta(name, child_sbx, &m)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(items)
}

pub fn fs_stat(layout: &SandboxLayout, path: &str) -> Result<FsStatOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    let ws_root = layout.workspace_dir();
    let host_target = if rel.as_os_str().is_empty() {
        ws_root.clone()
    } else {
        match resolve_confined_in_workspace(&ws_root, rel.parent().unwrap_or(Path::new("")), false, false) {
            Ok(p) => p.join(rel.file_name().unwrap()),
            Err(e) if e.code == ErrorCode::FileNotFound => return Ok(FsStatOutput::not_found(sbx_path)),
            Err(e) => return Err(e),
        }
    };
    let meta = match fs::symlink_metadata(&host_target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FsStatOutput::not_found(sbx_path)),
        Err(e) => return Err(SandboxError::io(&sbx_path, e)),
    };
    let ft = meta.file_type();
    if ft.is_symlink() && let Err(e) = resolve_confined_in_workspace(&ws_root, &rel, false, false) && e.code != ErrorCode::FileNotFound {
        return Err(e);
    }
    let sha = ft.is_file().then(|| open_confined_regular_file(&ws_root, &rel).and_then(crate::crypto::sha256_reader).ok()).flatten();
    Ok(FsStatOutput {
        exists: true, path: sbx_path, kind: Some(kind_of(ft).into()),
        size: Some(if ft.is_file() { meta.size() } else { 0 }),
        mode: Some(format!("{:04o}", meta.permissions().mode() & 0o0777)),
        sha256: sha,
    })
}

pub fn fs_mkdir(layout: &SandboxLayout, path: &str) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    let target = resolve_confined_in_workspace(&layout.workspace_dir(), &rel, true, true)?;
    match fs::symlink_metadata(&target) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return Err(SandboxError::invalid_arg(format!("path '{sbx_path}' already exists and is not a directory"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&target)?,
        Err(e) => return Err(SandboxError::io(&sbx_path, e)),
    }
    Ok(sbx_path)
}

pub fn fs_read(layout: &SandboxLayout, path: &str, max_bytes: usize, start_line: Option<usize>, end_line: Option<usize>) -> Result<FsReadOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() { return Err(SandboxError::invalid_arg("cannot `fs read` directory '/workspace'")); }
    validate_line_range(start_line, end_line)?;
    let eff_max = max_bytes.min(MAX_FS_READ_BYTES);
    let mut buf = Vec::with_capacity(eff_max.min(64 * 1024));
    open_confined_regular_file(&layout.workspace_dir(), &rel)?.take((eff_max as u64).saturating_add(1)).read_to_end(&mut buf)?;
    let truncated = buf.len() > eff_max;
    Ok(format_fs_read_output(sbx_path, &buf[..buf.len().min(eff_max)], truncated, start_line, end_line))
}

pub fn fs_open_download(layout: &SandboxLayout, path: &str) -> Result<(String, u64, fs::File)> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() { return Err(SandboxError::invalid_arg("cannot download directory '/workspace'")); }
    let file = open_confined_regular_file(&layout.workspace_dir(), &rel)?;
    let size = file.metadata()?.len();
    Ok((sbx_path, size, file))
}

pub fn fs_write(layout: &SandboxLayout, path: &str, data: &[u8], append: bool, mkdirs: bool, mode_octal: Option<&str>, quota_bytes: u64) -> Result<FsWriteOutput> {
    fs_write_with_opts(layout, path, data, append, false, mkdirs, mode_octal, quota_bytes)
}

#[allow(clippy::too_many_arguments)]
pub fn fs_write_with_opts(
    layout: &SandboxLayout, path: &str, data: &[u8], append: bool, create_new: bool, mkdirs: bool, mode_octal: Option<&str>, quota_bytes: u64,
) -> Result<FsWriteOutput> {
    if append && create_new {
        return Err(SandboxError::invalid_arg("cannot combine append and create_new"));
    }
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() { return Err(SandboxError::invalid_arg("target file path cannot be '/workspace'")); }
    let parsed_mode = parse_octal_mode(mode_octal)?;
    let ws_root = layout.workspace_dir();
    if create_new {
        let leaf = rel.file_name().ok_or_else(|| SandboxError::invalid_arg("target file path missing filename"))?;
        let parent_rel = rel.parent().unwrap_or(Path::new(""));
        let parent_host = resolve_confined_in_workspace(&ws_root, parent_rel, false, mkdirs)?;
        if !fs::symlink_metadata(&parent_host)?.file_type().is_dir() {
            return Err(SandboxError::invalid_arg(format!("parent of '{sbx_path}' is not a directory")));
        }
        let target_host = parent_host.join(leaf);
        layout.check_quota_for_write(data.len() as u64, quota_bytes)?;
        let final_mode = parsed_mode | 0o600;
        #[cfg(target_os = "linux")]
        let mut f = {
            let resolved_parent_rel = parent_host.strip_prefix(&fs::canonicalize(&ws_root)?)
                .map_err(|_| SandboxError::path_escape("resolved parent escaped /workspace root"))?;
            let resolved_rel = if resolved_parent_rel.as_os_str().is_empty() { PathBuf::from(leaf) } else { resolved_parent_rel.join(leaf) };
            open_file_beneath_linux(&ws_root, &resolved_rel, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK, final_mode)?
        };
        #[cfg(not(target_os = "linux"))]
        let mut f = fs::OpenOptions::new()
            .write(true).create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&target_host)
            .map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists {
                SandboxError::file_exists(format!("file '{sbx_path}' already exists"))
            } else { SandboxError::io(&sbx_path, e) })?;
        if let Err(e) = f.write_all(data).and_then(|()| f.set_permissions(fs::Permissions::from_mode(final_mode))) {
            drop(f);
            let _ = fs::remove_file(&target_host);
            return Err(SandboxError::io(&sbx_path, e));
        }
        layout.record_usage_delta(0, data.len() as u64);
        return Ok(FsWriteOutput { path: sbx_path, bytes_written: data.len(), mode: format!("{final_mode:04o}") });
    }
    let target = resolve_confined_in_workspace(&ws_root, &rel, true, mkdirs)?;
    let (existing_len, existing_mode) = match fs::symlink_metadata(&target) {
        Ok(m) if !m.file_type().is_file() => return Err(SandboxError::invalid_arg(format!("target '{sbx_path}' is not a regular file"))),
        Ok(m) => (if append { 0 } else { m.len() }, Some(m.permissions().mode() & 0o0777)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, None),
        Err(e) => return Err(SandboxError::io(&sbx_path, e)),
    };
    layout.check_quota_for_write((data.len() as u64).saturating_sub(existing_len), quota_bytes)?;
    let final_mode = match (mode_octal, existing_mode) { (None, Some(prev)) if append => prev, _ => parsed_mode } | 0o600;

    if !append {
        atomic_write_resolved_confined(&ws_root, &target, data, final_mode)?;
    } else {
        // Copy-on-write atomic rename even for `append=true` so concurrent open `FsDownloadHandle`
        // descriptors never observe torn or length-shifted in-place mutations.
        let mut existing_file = match open_confined_regular_file(&ws_root, &rel) {
            Ok(f) => Some(f),
            Err(e) if e.code == ErrorCode::FileNotFound => None,
            Err(e) => return Err(e),
        };
        atomic_write_resolved_confined_with(&ws_root, &target, final_mode, |tmp_f| {
            if let Some(ref mut src) = existing_file {
                std::io::Seek::seek(src, std::io::SeekFrom::Start(0))?;
                std::io::copy(src, tmp_f)?;
            }
            tmp_f.write_all(data)
        })?;
    }
    layout.record_usage_delta(existing_len, data.len() as u64);
    Ok(FsWriteOutput { path: sbx_path, bytes_written: data.len(), mode: format!("{final_mode:04o}") })
}

pub fn fs_rm(layout: &SandboxLayout, path: &str, recursive: bool) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() { return Err(SandboxError::invalid_arg("cannot remove '/workspace' root itself; use `rsandbox reset` to clear workspace")); }
    let leaf_name = rel.file_name().ok_or_else(|| SandboxError::invalid_arg("target path missing filename"))?;
    let (_guard, parent_host) = anchor_confined_dir(&layout.workspace_dir(), rel.parent().unwrap_or(Path::new("")), None)?;
    let leaf = parent_host.join(leaf_name);
    let meta = fs::symlink_metadata(&leaf).map_err(|e| SandboxError::io(&sbx_path, e))?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        if recursive { force_remove_dir_all(&leaf)?; }
        else { fs::remove_dir(&leaf).map_err(|e| SandboxError::invalid_arg(format!("cannot remove directory '{sbx_path}' without --recursive: {e}")))?; }
    } else {
        fs::remove_file(&leaf)?;
    }
    layout.invalidate_usage_cache();
    Ok(sbx_path)
}

fn check_dst_regular_file(dst: &Path) -> Result<u64> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => Err(SandboxError::path_escape(format!("refusing to overwrite destination symlink '{}'", dst.display()))),
        Ok(m) if !m.file_type().is_file() => Err(SandboxError::invalid_arg(format!("destination '{}' is not a regular file", dst.display()))),
        Ok(m) => Ok(m.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(SandboxError::io(dst.display(), e)),
    }
}

fn copy_regular_file_nofollow_dst(src: &Path, dst: &Path, stage_dir: Option<&Path>) -> Result<()> {
    let mut src_f = open_regular_file_nofollow(src, &src.display().to_string())?;
    check_dst_regular_file(dst)?;
    let src_mode = src_f.metadata()?.permissions().mode() & 0o0777;
    let dst_parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let tmp_parent = stage_dir
        .filter(|p| p.is_dir() && fs::symlink_metadata(p).ok().map(|m| m.dev()) == fs::symlink_metadata(dst_parent).ok().map(|m| m.dev()))
        .unwrap_or(dst_parent);
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_cp_").tempfile_in(tmp_parent)?;
    std::io::copy(&mut src_f, tmp.as_file_mut())?;
    tmp.as_file().set_permissions(fs::Permissions::from_mode(src_mode | 0o600))?;
    tmp.persist(dst).map_err(|e| SandboxError::io(dst.display(), e.error))?;
    Ok(())
}

pub(crate) fn validate_host_cp_in_source(host_src: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(host_src).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { SandboxError::not_found(format!("host source '{}' does not exist", host_src.display())) }
        else { SandboxError::io(host_src.display(), e) }
    })?;
    if meta.file_type().is_symlink() {
        return Err(SandboxError::path_escape(format!("refusing to copy host symlink '{}'", host_src.display())));
    }
    if !meta.file_type().is_dir() && !meta.file_type().is_file() {
        return Err(SandboxError::invalid_arg(format!("host source '{}' is not a regular file or directory", host_src.display())));
    }
    Ok(meta)
}

pub fn fs_cp_in(layout: &SandboxLayout, host_src: &Path, sandbox_dst: &str, quota_bytes: u64) -> Result<String> {
    let src_meta = validate_host_cp_in_source(host_src)?;
    let (sbx_path, rel) = workspace_rel_path(sandbox_dst)?;
    let ws_root = layout.workspace_dir();
    let dst_host = resolve_confined_in_workspace(&ws_root, &rel, true, true)?;
    let resolved_rel = dst_host.strip_prefix(&fs::canonicalize(&ws_root)?)
        .map_err(|_| SandboxError::path_escape("resolved cp-in destination escaped /workspace root"))?;
    let rel_prefix = rel_to_str(resolved_rel)?;

    if src_meta.file_type().is_dir() {
        let (added, replaced) = walk_confined_tree_in(host_src, &dst_host, &rel_prefix, false, ws_root.parent())?;
        layout.check_quota_for_write(added.saturating_sub(replaced), quota_bytes)?;
        walk_confined_tree_in(host_src, &dst_host, &rel_prefix, true, ws_root.parent())?;
        layout.invalidate_usage_cache();
    } else {
        let existing_len = check_dst_regular_file(&dst_host)?;
        layout.check_quota_for_write(src_meta.len().saturating_sub(existing_len), quota_bytes)?;
        copy_regular_file_nofollow_dst(host_src, &dst_host, ws_root.parent())?;
        layout.record_usage_delta(existing_len, src_meta.len());
    }
    Ok(sbx_path)
}

pub fn fs_cp_out(layout: &SandboxLayout, sandbox_src: &str, host_dst: &Path) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(sandbox_src)?;
    let ws_root = layout.workspace_dir();
    let src_host = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;
    if fs::symlink_metadata(&src_host)?.file_type().is_dir() {
        copy_confined_tree_out(&ws_root, &rel, &src_host, host_dst)?;
    } else {
        if let Some(parent) = host_dst.parent() { fs::create_dir_all(parent)?; }
        std::io::copy(&mut open_confined_regular_file(&ws_root, &rel)?, &mut fs::File::create(host_dst)?)?;
    }
    Ok(sbx_path)
}

fn check_dst_dir(dst: &Path, create: bool) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => Err(SandboxError::path_escape(format!("refusing to follow destination symlink '{}'", dst.display()))),
        Ok(m) if m.file_type().is_dir() => Ok(()),
        Ok(_) => Err(SandboxError::invalid_arg(format!("destination '{}' exists and is not a directory", dst.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => { if create { fs::create_dir(dst)?; } Ok(()) }
        Err(e) => Err(SandboxError::io(dst.display(), e)),
    }
}

fn walk_confined_tree_in(src: &Path, dst: &Path, rel_prefix: &str, apply: bool, stage_dir: Option<&Path>) -> Result<(u64, u64)> {
    check_dst_dir(dst, apply)?;
    let (mut added, mut replaced) = (0u64, 0u64);
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let (sp, fname) = (entry.path(), entry.file_name());
        let dp = dst.join(&fname);
        let child_rel = if rel_prefix.is_empty() { fname.to_string_lossy().into_owned() } else { format!("{rel_prefix}/{}", fname.to_string_lossy()) };
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            let (sa, sr) = walk_confined_tree_in(&sp, &dp, &child_rel, apply, stage_dir)?;
            added = added.saturating_add(sa);
            replaced = replaced.saturating_add(sr);
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?;
            let ts = target.to_str().ok_or_else(|| SandboxError::path_escape(format!("non-UTF-8 symlink target in '{}'", sp.display())))?;
            validate_safe_symlink_target(&child_rel, ts)?;
            if apply {
                if let Ok(dm) = fs::symlink_metadata(&dp) {
                    if dm.file_type().is_dir() { force_remove_dir_all(&dp)?; } else { fs::remove_file(&dp)?; }
                }
                symlink(target, &dp)?;
            } else if let Ok(dm) = fs::symlink_metadata(&dp) {
                if dm.file_type().is_dir() { return Err(SandboxError::invalid_arg(format!("cannot overwrite existing directory '{}' with a symlink", dp.display()))); }
                if dm.file_type().is_file() { replaced = replaced.saturating_add(dm.len()); }
            }
        } else if meta.file_type().is_file() {
            if apply { copy_regular_file_nofollow_dst(&sp, &dp, stage_dir)?; }
            else { replaced = replaced.saturating_add(check_dst_regular_file(&dp)?); added = added.saturating_add(meta.len()); }
        }
    }
    Ok((added, replaced))
}

fn copy_confined_tree_out(ws_root: &Path, base_rel: &Path, src: &Path, dst: &Path) -> Result<()> {
    // Iterative bounded walk keeping O(1) live directory FDs so deeply nested guest trees cannot
    // cause EMFILE or host stack overflow.
    let mut stack: Vec<(PathBuf, Option<PathBuf>, PathBuf, usize)> = vec![(base_rel.to_path_buf(), Some(src.to_path_buf()), dst.to_path_buf(), 0)];
    while let Some((cur_rel, cur_src_opt, cur_dst, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Err(SandboxError::invalid_arg(format!("workspace directory nesting exceeds maximum supported depth ({MAX_WALK_DEPTH})")));
        }
        fs::create_dir_all(&cur_dst)?;
        let mut child_dirs = Vec::new();
        {
            let (_guard, dir_read_path) = anchor_confined_dir(ws_root, &cur_rel, cur_src_opt.as_deref())?;
            for entry in fs::read_dir(&dir_read_path)? {
                let entry = entry?;
                let (sp, fname) = (entry.path(), entry.file_name());
                let (child_rel, dp) = (cur_rel.join(&fname), cur_dst.join(&fname));
                let ft = fs::symlink_metadata(&sp)?.file_type();
                if ft.is_symlink() {
                    match resolve_confined_in_workspace(ws_root, &child_rel, false, false) {
                        Ok(resolved) if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_file()) => {
                            std::io::copy(&mut open_confined_regular_file(ws_root, &child_rel)?, &mut fs::File::create(&dp)?)?;
                        }
                        Ok(_) => {}
                        Err(e) if e.code == ErrorCode::FileNotFound => {}
                        Err(e) => return Err(e),
                    }
                } else if ft.is_dir() {
                    child_dirs.push((child_rel, None, dp, depth + 1));
                } else if ft.is_file() {
                    std::io::copy(&mut open_confined_regular_file(ws_root, &child_rel)?, &mut fs::File::create(&dp)?)?;
                }
            }
        }
        stack.extend(child_dirs.into_iter().rev());
    }
    Ok(())
}

pub fn fs_patch(layout: &SandboxLayout, path: &str, spec: &FsPatchSpec, dry_run: bool, quota_bytes: u64) -> Result<FsPatchOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() { return Err(SandboxError::invalid_arg("cannot `fs patch` directory '/workspace'")); }
    let ws_root = layout.workspace_dir();
    let file = open_confined_regular_file(&ws_root, &rel)?;
    let meta = file.metadata()?;
    let existing_mode = meta.permissions().mode() & 0o0777;
    if meta.len() > MAX_FS_PATCH_BYTES as u64 {
        return Err(SandboxError::invalid_arg(format!("file '{sbx_path}' ({} bytes) exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)", meta.len())));
    }
    let mut raw = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take((MAX_FS_PATCH_BYTES as u64) + 1).read_to_end(&mut raw)?;
    if raw.len() > MAX_FS_PATCH_BYTES {
        return Err(SandboxError::invalid_arg(format!("file '{sbx_path}' exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)")));
    }
    let original = String::from_utf8(raw).map_err(|_| SandboxError::invalid_arg(format!("cannot patch non-UTF-8 binary file '{sbx_path}'")))?;
    let bytes_before = original.len() as u64;
    finish_fs_patch(sbx_path, &original, spec, dry_run, |updated| {
        layout.check_quota_for_write((updated.len() as u64).saturating_sub(bytes_before), quota_bytes)?;
        let resolved_target = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;
        atomic_write_resolved_confined(&ws_root, &resolved_target, updated.as_bytes(), existing_mode | 0o600)?;
        layout.record_usage_delta(bytes_before, updated.len() as u64);
        Ok(())
    })
}

fn visit_confined_plain_entries<F>(
    ws_root: &Path,
    base_rel: &Path,
    include_dirs: bool,
    deadline: Option<Instant>,
    max_visited: usize,
    mut visitor: F,
) -> Result<bool>
where
    F: FnMut(&str, &Path, &str, u64) -> Result<bool>,
{
    let start_host = resolve_confined_in_workspace(ws_root, base_rel, false, false)?;
    let start_meta = fs::symlink_metadata(&start_host)?;
    if !start_meta.file_type().is_dir() {
        let ft = start_meta.file_type();
        let _ = visitor(&rel_to_str(base_rel)?, base_rel, kind_of(ft), if ft.is_file() { start_meta.len() } else { 0 })?;
        return Ok(false);
    }
    let mut visited = 0usize;
    let mut stack = vec![(base_rel.to_path_buf(), start_host, 0usize)];
    while let Some((cur_rel, cur_host, depth)) = stack.pop() {
        if deadline.is_some_and(|d| Instant::now() >= d) || visited >= max_visited {
            return Ok(true);
        }
        if depth > MAX_WALK_DEPTH { continue; }
        let (_guard, read_path) = match anchor_confined_dir(ws_root, &cur_rel, Some(&cur_host)) {
            Ok(p) => p,
            Err(e) if e.code == ErrorCode::FileNotFound => continue,
            Err(e) => return Err(e),
        };
        let rd = match fs::read_dir(&read_path) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let mut children: Vec<(OsString, PathBuf)> = Vec::new();
        let mut hit_budget = false;
        for entry in rd.flatten() {
            visited += 1;
            if visited > max_visited || (visited & 0xff == 0 && deadline.is_some_and(|d| Instant::now() >= d)) {
                hit_budget = true;
                break;
            }
            children.push((entry.file_name(), entry.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs = Vec::new();
        for (idx, (fname, child_host)) in children.into_iter().enumerate() {
            if idx & 0xff == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(true);
            }
            let child_rel = cur_rel.join(&fname);
            let Ok(meta) = fs::symlink_metadata(&child_host) else { continue };
            let Ok(rel_str) = rel_to_str(&child_rel) else { continue };
            let ft = meta.file_type();
            if ft.is_dir() {
                if include_dirs && !visitor(&rel_str, &child_rel, "dir", 0)? { return Ok(false); }
                subdirs.push((child_rel, child_host, depth + 1));
            } else if ft.is_file() {
                if !visitor(&rel_str, &child_rel, "file", meta.len())? { return Ok(false); }
            } else if ft.is_symlink()
                && fs::read_link(&child_host).ok().and_then(|t| t.to_str().map(|s| validate_safe_symlink_target(&rel_str, s).is_ok())).unwrap_or(false)
                && !visitor(&rel_str, &child_rel, "symlink", 0)?
            {
                return Ok(false);
            }
        }
        if hit_budget {
            return Ok(true);
        }
        stack.extend(subdirs.into_iter().rev());
    }
    Ok(false)
}

pub fn fs_glob(layout: &SandboxLayout, opts: &FsGlobOptions) -> Result<FsGlobOutput> {
    let (base_sbx, base_rel) = workspace_rel_path(opts.base_path.as_deref().unwrap_or("/workspace"))?;
    let matcher = compile_glob_matcher(&opts.pattern)?;
    let max_results = opts.max_results.clamp(1, MAX_GLOB_RESULTS);
    let bp = rel_to_str(&base_rel)?;
    let prefix_slash = if bp.is_empty() { String::new() } else { format!("{bp}/") };
    let (mut entries, mut truncated) = (Vec::new(), false);
    let deadline = Instant::now() + MAX_GLOB_DURATION;

    if visit_confined_plain_entries(&layout.workspace_dir(), &base_rel, opts.include_dirs, Some(deadline), MAX_WALK_VISITED_ENTRIES, |rel_str, _, kind, size| {
        let rel_under = if prefix_slash.is_empty() { rel_str } else { rel_str.strip_prefix(&prefix_slash).unwrap_or(rel_str) };
        if matcher.is_match(rel_under) || matcher.is_match(rel_str) {
            if entries.len() >= max_results { truncated = true; return Ok(false); }
            entries.push(FsGlobEntry { path: format!("/workspace/{rel_str}"), kind: kind.into(), size });
        }
        Ok(true)
    })? {
        truncated = true;
    }
    Ok(FsGlobOutput { base_path: base_sbx, pattern: opts.pattern.clone(), entries, truncated })
}

pub fn fs_grep(layout: &SandboxLayout, opts: &FsGrepOptions) -> Result<FsGrepOutput> {
    let (base_sbx, base_rel) = workspace_rel_path(opts.base_path.as_deref().unwrap_or("/workspace"))?;
    let regex = compile_grep_regex(opts)?;
    let glob_matcher = opts.glob.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(compile_glob_matcher).transpose()?;
    let (max_matches, max_file_bytes) = (opts.max_matches.clamp(1, MAX_GREP_MATCHES), opts.max_file_bytes.clamp(1, MAX_GREP_FILE_BYTES));
    let bp = rel_to_str(&base_rel)?;
    let prefix_slash = if bp.is_empty() { String::new() } else { format!("{bp}/") };
    let (ws_root, deadline) = (layout.workspace_dir(), Instant::now() + MAX_GREP_DURATION);
    let (mut matches, mut files_scanned, mut bytes_scanned, mut truncated) = (Vec::<FsGrepMatch>::new(), 0usize, 0usize, false);

    if visit_confined_plain_entries(&ws_root, &base_rel, false, Some(deadline), MAX_WALK_VISITED_ENTRIES, |rel_str, rel_buf, kind, size| {
        if Instant::now() >= deadline || bytes_scanned >= MAX_GREP_TOTAL_SCAN_BYTES { truncated = true; return Ok(false); }
        if kind != "file" || size > max_file_bytes as u64 { return Ok(true); }
        let rel_under = if prefix_slash.is_empty() { rel_str } else { rel_str.strip_prefix(&prefix_slash).unwrap_or(rel_str) };
        if !matches_grep_glob_filter(glob_matcher.as_ref(), rel_str, rel_under) { return Ok(true); }
        let rem = MAX_GREP_TOTAL_SCAN_BYTES.saturating_sub(bytes_scanned);
        if rem == 0 { truncated = true; return Ok(false); }
        let Ok(file) = open_confined_regular_file(&ws_root, rel_buf) else { return Ok(true) };
        let read_cap = max_file_bytes.min(rem);
        let mut buf = Vec::with_capacity((size as usize).min(read_cap).min(64 * 1024));
        if file.take((read_cap as u64) + 1).read_to_end(&mut buf).is_err() { return Ok(true); }
        if buf.len() > read_cap {
            bytes_scanned = bytes_scanned.saturating_add(read_cap);
            truncated = true;
            return Ok(bytes_scanned < MAX_GREP_TOTAL_SCAN_BYTES);
        }
        files_scanned += 1;
        bytes_scanned = bytes_scanned.saturating_add(buf.len());
        if grep_text_bytes(&format!("/workspace/{rel_str}"), &buf, &regex, opts.context_before, opts.context_after, max_matches, &mut matches) {
            truncated = true;
            return Ok(false);
        }
        Ok(true)
    })? {
        truncated = true;
    }
    Ok(FsGrepOutput { base_path: base_sbx, pattern: opts.pattern.clone(), matches, files_scanned, bytes_scanned, truncated })
}
