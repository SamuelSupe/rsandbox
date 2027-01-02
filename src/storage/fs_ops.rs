use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::storage::patch::{
    FsGlobEntry, FsGlobOptions, FsGlobOutput, FsGrepMatch, FsGrepOptions, FsGrepOutput,
    FsPatchOutput, FsPatchSpec, MAX_FS_PATCH_BYTES, MAX_GLOB_RESULTS, MAX_GREP_DURATION,
    MAX_GREP_FILE_BYTES, MAX_GREP_MATCHES, MAX_GREP_OUTPUT_BYTES, MAX_GREP_TOTAL_SCAN_BYTES,
    apply_workspace_patch, compile_glob_matcher, compile_grep_regex, detect_mime_type,
    grep_text_bytes_with_budget, is_likely_binary, matches_grep_glob_filter,
};
use crate::storage::confined::{WorkComp, expand_relative_symlink_components};
use crate::storage::{SandboxLayout, rel_to_str, validate_safe_symlink_target};
use base64::Engine;
use serde::Serialize;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::symlink;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
                        expand_relative_symlink_components(
                            &target,
                            &mut worklist,
                            &format!("symlink '{}' points to absolute path '{}' outside /workspace", next.display(), target.display()),
                            &format!("symlink '{}' escapes /workspace boundary", next.display()),
                        )?;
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

    fn expand_symlink_at(
        dir_fd: libc::c_int,
        cname: &std::ffi::CStr,
        hops: &mut usize,
        worklist: &mut VecDeque<WorkComp>,
    ) -> Result<()> {
        *hops += 1;
        if *hops > MAX_SYMLINK_HOPS {
            return Err(SandboxError::path_escape("symlink loop or hop limit exceeded inside /workspace"));
        }
        let target = crate::storage::confined::readlinkat_path(dir_fd, cname)?;
        expand_relative_symlink_components(
            &target,
            worklist,
            &format!("symlink points to absolute path '{}' outside /workspace", target.display()),
            "symlink escapes /workspace boundary",
        )
    }

    /// Walks `rel` beneath `workspace_root` using strictly anchored `openat(O_DIRECTORY|O_NOFOLLOW)`
    /// without following any symlinks along `rel`. Used by iterative `fs_cp_in` to keep O(1) FDs.
    pub(crate) fn open_no_symlink_dir_beneath(
        workspace_root: &Path,
        rel: &Path,
        mkdirs: bool,
    ) -> Result<fs::File> {
        let mut cur_fd = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(workspace_root)?;
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        for comp in rel.components() {
            let seg = match comp {
                Component::CurDir => continue,
                Component::Normal(s) => s,
                _ => return Err(SandboxError::path_escape("path traversal denied outside /workspace")),
            };
            let cseg = CString::new(seg.as_bytes()).map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
            let fd = unsafe { libc::openat(cur_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
            if fd >= 0 {
                cur_fd = unsafe { fs::File::from_raw_fd(fd) };
                continue;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOENT) if mkdirs => {
                    if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cseg.as_ptr(), 0o755) } < 0 {
                        let mk_err = std::io::Error::last_os_error();
                        if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(SandboxError::io(rel.display(), mk_err));
                        }
                    }
                    let retry = unsafe { libc::openat(cur_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                    if retry < 0 {
                        let rerr = std::io::Error::last_os_error();
                        return Err(match rerr.raw_os_error() {
                            Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow destination symlink '/workspace/{}'", rel.display())),
                            Some(libc::ENOTDIR) => SandboxError::invalid_arg(format!("destination '/workspace/{}' exists and is not a directory", rel.display())),
                            _ => SandboxError::io(rel.display(), rerr),
                        });
                    }
                    cur_fd = unsafe { fs::File::from_raw_fd(retry) };
                }
                Some(libc::ELOOP) => {
                    return Err(SandboxError::path_escape(format!("refusing to follow destination symlink '/workspace/{}'", rel.display())));
                }
                Some(libc::ENOTDIR) => {
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstatat(cur_fd.as_raw_fd(), cseg.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
                        && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
                    {
                        return Err(SandboxError::path_escape(format!("refusing to follow destination symlink '/workspace/{}'", rel.display())));
                    }
                    return Err(SandboxError::invalid_arg(format!("destination '/workspace/{}' exists and is not a directory", rel.display())));
                }
                Some(libc::ENOENT) => {
                    return Err(SandboxError::not_found(format!("path '/workspace/{}' not found", rel.display())));
                }
                _ => return Err(SandboxError::io(rel.display(), err)),
            }
        }
        Ok(cur_fd)
    }

    /// Walks `rel` beneath `workspace_root` using strictly anchored `openat(O_DIRECTORY|O_NOFOLLOW)`
    /// and `mkdirat`, preventing intermediate-directory symlink swap TOCTOU (ST-02).
    /// Returns `(opened_dir_fd, resolved_rel_from_workspace_root)`.
    pub(crate) fn ensure_confined_dir_beneath(
        workspace_root: &Path,
        rel: &Path,
        mkdirs: bool,
    ) -> Result<(fs::File, PathBuf)> {
        let root_fd = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(workspace_root)?;
        if rel.as_os_str().is_empty() {
            return Ok((root_fd, PathBuf::new()));
        }
        let mut worklist = VecDeque::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(s) => worklist.push_back(WorkComp::Normal(s.to_os_string())),
                Component::CurDir => {}
                _ => return Err(SandboxError::path_escape("path traversal denied outside /workspace")),
            }
        }
        let mut rel_stack: Vec<OsString> = Vec::new();
        let mut cur_fd = root_fd.try_clone()?;
        let mut hops = 0usize;
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        while let Some(item) = worklist.pop_front() {
            match item {
                WorkComp::Parent => {
                    if rel_stack.pop().is_none() {
                        return Err(SandboxError::path_escape("symlink '..' escapes /workspace boundary"));
                    }
                    // Re-anchor cleanly from `root_fd` along the verified `rel_stack`.
                    let mut next_fd = root_fd.try_clone()?;
                    for seg in &rel_stack {
                        let cseg = CString::new(seg.as_bytes())
                            .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
                        let fd = unsafe { libc::openat(next_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                        if fd < 0 {
                            return Err(SandboxError::io(rel.display(), std::io::Error::last_os_error()));
                        }
                        next_fd = unsafe { fs::File::from_raw_fd(fd) };
                    }
                    cur_fd = next_fd;
                }
                WorkComp::Normal(seg) => {
                    if rel_stack.len() >= MAX_WALK_DEPTH {
                        return Err(SandboxError::invalid_arg(format!(
                            "workspace directory nesting exceeds maximum supported depth ({MAX_WALK_DEPTH})"
                        )));
                    }
                    let cseg = CString::new(seg.as_bytes())
                        .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
                    let fd = unsafe { libc::openat(cur_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                    if fd >= 0 {
                        cur_fd = unsafe { fs::File::from_raw_fd(fd) };
                        rel_stack.push(seg);
                        continue;
                    }
                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::ENOENT) => {
                            if !mkdirs {
                                return Err(SandboxError::not_found(format!("path '/workspace/{}' not found", rel.display())));
                            }
                            if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cseg.as_ptr(), 0o755) } < 0 {
                                let mk_err = std::io::Error::last_os_error();
                                if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                                    return Err(SandboxError::io(rel.display(), mk_err));
                                }
                            }
                            let retry = unsafe { libc::openat(cur_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                            if retry < 0 {
                                let rerr = std::io::Error::last_os_error();
                                return Err(match rerr.raw_os_error() {
                                    Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow symlink at '/workspace/{}'", rel.display())),
                                    Some(libc::ENOTDIR) => SandboxError::invalid_arg(format!("path '/workspace/{}' already exists and is not a directory", rel.display())),
                                    _ => SandboxError::io(rel.display(), rerr),
                                });
                            }
                            cur_fd = unsafe { fs::File::from_raw_fd(retry) };
                            rel_stack.push(seg);
                        }
                        Some(libc::ELOOP) => {
                            expand_symlink_at(cur_fd.as_raw_fd(), &cseg, &mut hops, &mut worklist)?;
                        }
                        Some(libc::ENOTDIR) => {
                            // `openat(..., O_DIRECTORY | O_NOFOLLOW)` returns ENOTDIR for symlinks on some kernels
                            // or for regular files; distinguish via `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
                            let mut st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe { libc::fstatat(cur_fd.as_raw_fd(), cseg.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
                                && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
                            {
                                expand_symlink_at(cur_fd.as_raw_fd(), &cseg, &mut hops, &mut worklist)?;
                                continue;
                            }
                            return Err(SandboxError::invalid_arg(format!("path '/workspace/{}' already exists and is not a directory", rel.display())));
                        }
                        _ => return Err(SandboxError::io(rel.display(), err)),
                    }
                }
            }
        }
        let resolved: PathBuf = rel_stack.into_iter().collect();
        Ok((cur_fd, resolved))
    }

    /// Resolves a confined target file path `(parent_dir_fd, leaf_name, resolved_rel)` anchored via
    /// `openat(O_DIRECTORY|O_NOFOLLOW)` and `mkdirat`, following safe in-workspace symlinks up to
    /// `MAX_SYMLINK_HOPS`. When `follow_leaf_symlink` is false, the final component is not followed.
    pub(crate) fn resolve_confined_leaf_beneath(
        workspace_root: &Path,
        rel: &Path,
        mkdirs: bool,
        follow_leaf_symlink: bool,
    ) -> Result<(fs::File, OsString, PathBuf)> {
        let mut worklist = VecDeque::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(s) => worklist.push_back(WorkComp::Normal(s.to_os_string())),
                Component::CurDir => {}
                _ => return Err(SandboxError::path_escape("path traversal denied outside /workspace")),
            }
        }
        let mut rel_stack: Vec<OsString> = Vec::new();
        let mut hops = 0usize;
        let root_fd = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(workspace_root)?;
        let mut cur_fd = root_fd.try_clone()?;
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

        while let Some(item) = worklist.pop_front() {
            let is_last = worklist.is_empty();
            match item {
                WorkComp::Parent => {
                    if rel_stack.pop().is_none() {
                        return Err(SandboxError::path_escape("symlink '..' escapes /workspace boundary"));
                    }
                    let mut next_fd = root_fd.try_clone()?;
                    for seg in &rel_stack {
                        let cseg = CString::new(seg.as_bytes())
                            .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
                        let fd = unsafe { libc::openat(next_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                        if fd < 0 { return Err(SandboxError::io(rel.display(), std::io::Error::last_os_error())); }
                        next_fd = unsafe { fs::File::from_raw_fd(fd) };
                    }
                    cur_fd = next_fd;
                }
                WorkComp::Normal(seg) => {
                    let cseg = CString::new(seg.as_bytes())
                        .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
                    if is_last {
                        if follow_leaf_symlink {
                            let mut st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe { libc::fstatat(cur_fd.as_raw_fd(), cseg.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
                                && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
                            {
                                expand_symlink_at(cur_fd.as_raw_fd(), &cseg, &mut hops, &mut worklist)?;
                                continue;
                            }
                        }
                        let mut full_rel: PathBuf = rel_stack.into_iter().collect();
                        full_rel.push(&seg);
                        return Ok((cur_fd, seg, full_rel));
                    }
                    // Intermediate component: must resolve to a confined directory.
                    if rel_stack.len() >= MAX_WALK_DEPTH {
                        return Err(SandboxError::invalid_arg(format!(
                            "workspace directory nesting exceeds maximum supported depth ({MAX_WALK_DEPTH})"
                        )));
                    }
                    let fd = unsafe { libc::openat(cur_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                    if fd >= 0 {
                        cur_fd = unsafe { fs::File::from_raw_fd(fd) };
                        rel_stack.push(seg);
                        continue;
                    }
                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::ENOENT) => {
                            if !mkdirs {
                                return Err(SandboxError::not_found(format!("path '/workspace/{}' not found", rel.display())));
                            }
                            if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cseg.as_ptr(), 0o755) } < 0 {
                                let mk_err = std::io::Error::last_os_error();
                                if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                                    return Err(SandboxError::io(rel.display(), mk_err));
                                }
                            }
                            let retry = unsafe { libc::openat(cur_fd.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                            if retry < 0 {
                                return Err(SandboxError::io(rel.display(), std::io::Error::last_os_error()));
                            }
                            cur_fd = unsafe { fs::File::from_raw_fd(retry) };
                            rel_stack.push(seg);
                        }
                        Some(libc::ELOOP | libc::ENOTDIR) => {
                            let mut st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe { libc::fstatat(cur_fd.as_raw_fd(), cseg.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
                                && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
                            {
                                expand_symlink_at(cur_fd.as_raw_fd(), &cseg, &mut hops, &mut worklist)?;
                                continue;
                            }
                            return Err(SandboxError::invalid_arg(format!("parent of '/workspace/{}' is not a directory", rel.display())));
                        }
                        _ => return Err(SandboxError::io(rel.display(), err)),
                    }
                }
            }
        }
        Err(SandboxError::invalid_arg("target file path cannot be '/workspace'"))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux_imp::{
    ensure_confined_dir_beneath, open_confined_dir, open_file_beneath_linux,
    open_no_symlink_dir_beneath, resolve_confined_leaf_beneath,
};

fn anchor_confined_dir(ws_root: &Path, rel: &Path, fallback_host: Option<&Path>) -> Result<(Option<fs::File>, PathBuf)> {
    #[cfg(target_os = "linux")]
    { let _ = fallback_host; let (f, p) = open_confined_dir(ws_root, rel)?; Ok((Some(f), p)) }
    #[cfg(not(target_os = "linux"))]
    { Ok((None, match fallback_host { Some(h) => h.to_path_buf(), None => resolve_confined_in_workspace(ws_root, rel, false, false)? })) }
}

#[cfg(target_os = "linux")]
fn atomic_write_in_dir_fd_with(
    ws_root: &Path,
    parent_fd: &fs::File,
    leaf: &std::ffi::OsStr,
    mode: u32,
    mut write_fn: impl FnMut(&mut fs::File) -> std::io::Result<()>,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("target filename contains NUL"))?;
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
    let confined_parent = PathBuf::from(format!("/proc/self/fd/{}", parent_fd.as_raw_fd()));
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_ws_tmp_").tempfile_in(&confined_parent)?;
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
    write_fn(tmp.as_file_mut())?;
    tmp.persist(confined_parent.join(leaf)).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn atomic_write_resolved_confined_with(
    ws_root: &Path,
    resolved_target: &Path,
    mode: u32,
    write_fn: impl FnMut(&mut fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let _ = ws_root;
    let mut write_fn = write_fn;
    let parent = resolved_target.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_ws_tmp_").tempfile_in(parent)?;
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
    write_fn(tmp.as_file_mut())?;
    tmp.persist(resolved_target).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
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

#[cfg(not(target_os = "linux"))]
fn kind_of(ft: fs::FileType) -> &'static str {
    if ft.is_dir() { "dir" } else if ft.is_symlink() { "symlink" } else { "file" }
}

#[cfg(not(target_os = "linux"))]
fn entry_from_meta(name: String, path: String, meta: &fs::Metadata) -> FsEntryInfo {
    let ft = meta.file_type();
    FsEntryInfo { name, path, kind: kind_of(ft).into(), size: if ft.is_file() { meta.size() } else { 0 }, mode: format!("{:04o}", meta.permissions().mode() & 0o0777) }
}

#[cfg(target_os = "linux")]
fn kind_of_stat(st: &libc::stat) -> &'static str {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => "dir",
        libc::S_IFLNK => "symlink",
        _ => "file",
    }
}

#[cfg(target_os = "linux")]
fn entry_from_stat(name: String, path: String, st: &libc::stat) -> FsEntryInfo {
    let ftype = st.st_mode & libc::S_IFMT;
    FsEntryInfo {
        name,
        path,
        kind: kind_of_stat(st).into(),
        size: if ftype == libc::S_IFREG { st.st_size.max(0) as u64 } else { 0 },
        mode: format!("{:04o}", st.st_mode & 0o0777),
    }
}

pub fn fs_ls(layout: &SandboxLayout, path: &str) -> Result<Vec<FsEntryInfo>> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    let ws_root = layout.workspace_dir();
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_fd = if rel.as_os_str().is_empty() {
            open_confined_dir(&ws_root, Path::new(""))?.0
        } else {
            let (parent_fd, leaf, _) = resolve_confined_leaf_beneath(&ws_root, &rel, false, true)?;
            let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                let err = std::io::Error::last_os_error();
                return Err(if err.kind() == std::io::ErrorKind::NotFound {
                    SandboxError::not_found(format!("path '{sbx_path}' not found"))
                } else {
                    SandboxError::io(&sbx_path, err)
                });
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                let name = leaf.to_string_lossy().into_owned();
                return Ok(vec![entry_from_stat(name, sbx_path, &st)]);
            }
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(SandboxError::io(&sbx_path, std::io::Error::last_os_error()));
            }
            unsafe { fs::File::from_raw_fd(fd) }
        };
        let proc_dir = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
        let mut items = Vec::new();
        for entry in fs::read_dir(&proc_dir)? {
            let entry = entry?;
            let os_name = entry.file_name();
            let Ok(cname) = CString::new(os_name.as_bytes()) else { continue };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::NotFound { continue; }
                return Err(err.into());
            }
            let name = os_name.to_string_lossy().into_owned();
            let child_sbx = if sbx_path == "/workspace" { format!("/workspace/{name}") } else { format!("{sbx_path}/{name}") };
            items.push(entry_from_stat(name, child_sbx, &st));
        }
        items.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(items)
    }
    #[cfg(not(target_os = "linux"))]
    {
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
}

pub fn fs_stat(layout: &SandboxLayout, path: &str) -> Result<FsStatOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    let ws_root = layout.workspace_dir();
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        if rel.as_os_str().is_empty() {
            let (root_f, _) = open_confined_dir(&ws_root, Path::new(""))?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(root_f.as_raw_fd(), &mut st) } != 0 {
                return Err(SandboxError::io(&sbx_path, std::io::Error::last_os_error()));
            }
            return Ok(FsStatOutput {
                exists: true,
                path: sbx_path,
                kind: Some(kind_of_stat(&st).into()),
                size: Some(0),
                mode: Some(format!("{:04o}", (st.st_mode as u32) & 0o0777)),
                sha256: None,
            });
        }
        let (parent_fd, leaf, _) = match resolve_confined_leaf_beneath(&ws_root, &rel, false, false) {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::FileNotFound => return Ok(FsStatOutput::not_found(sbx_path)),
            Err(e) => return Err(e),
        };
        let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let err = std::io::Error::last_os_error();
            return if err.kind() == std::io::ErrorKind::NotFound {
                Ok(FsStatOutput::not_found(sbx_path))
            } else {
                Err(SandboxError::io(&sbx_path, err))
            };
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK
            && let Err(e) = resolve_confined_leaf_beneath(&ws_root, &rel, false, true)
            && e.code != ErrorCode::FileNotFound
        {
            return Err(e);
        }
        let sha = if ftype == libc::S_IFREG {
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                let f = unsafe { fs::File::from_raw_fd(fd) };
                if f.metadata().is_ok_and(|m| m.file_type().is_file()) {
                    crate::crypto::sha256_reader(f).ok()
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        Ok(FsStatOutput {
            exists: true,
            path: sbx_path,
            kind: Some(kind_of_stat(&st).into()),
            size: Some(if ftype == libc::S_IFREG { st.st_size.max(0) as u64 } else { 0 }),
            mode: Some(format!("{:04o}", (st.st_mode as u32) & 0o0777)),
            sha256: sha,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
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
}

pub fn fs_mkdir(layout: &SandboxLayout, path: &str) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    #[cfg(target_os = "linux")]
    {
        let _ = ensure_confined_dir_beneath(&layout.workspace_dir(), &rel, true)?;
        Ok(sbx_path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let target = resolve_confined_in_workspace(&layout.workspace_dir(), &rel, true, true)?;
        match fs::symlink_metadata(&target) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => return Err(SandboxError::invalid_arg(format!("path '{sbx_path}' already exists and is not a directory"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&target)?,
            Err(e) => return Err(SandboxError::io(&sbx_path, e)),
        }
        Ok(sbx_path)
    }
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
        layout.check_quota_for_write(data.len() as u64, quota_bytes)?;
        let final_mode = parsed_mode | 0o600;
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::{AsRawFd, FromRawFd};
            let (parent_fd, _) = ensure_confined_dir_beneath(&ws_root, parent_rel, mkdirs)?;
            let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("target filename contains NUL"))?;
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    final_mode as libc::mode_t,
                )
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(match err.raw_os_error() {
                    Some(libc::EEXIST) => SandboxError::file_exists(format!("file '{sbx_path}' already exists")),
                    Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow symlink for '{sbx_path}'")),
                    _ => SandboxError::io(&sbx_path, err),
                });
            }
            let mut f = unsafe { fs::File::from_raw_fd(fd) };
            if let Err(e) = f.write_all(data).and_then(|()| f.set_permissions(fs::Permissions::from_mode(final_mode))) {
                drop(f);
                let _ = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
                return Err(SandboxError::io(&sbx_path, e));
            }
            layout.record_usage_delta(0, data.len() as u64);
            return Ok(FsWriteOutput { path: sbx_path, bytes_written: data.len(), mode: format!("{final_mode:04o}") });
        }
        #[cfg(not(target_os = "linux"))]
        {
            let parent_host = resolve_confined_in_workspace(&ws_root, parent_rel, false, mkdirs)?;
            if !fs::symlink_metadata(&parent_host)?.file_type().is_dir() {
                return Err(SandboxError::invalid_arg(format!("parent of '{sbx_path}' is not a directory")));
            }
            let target_host = parent_host.join(leaf);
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
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let (parent_fd, leaf, _) = resolve_confined_leaf_beneath(&ws_root, &rel, mkdirs, true)?;
        let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("target filename contains NUL"))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let (existing_len, existing_mode, existing_nlink) = if unsafe {
            libc::fstatat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
        } == 0 {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(SandboxError::invalid_arg(format!("target '{sbx_path}' is not a regular file")));
            }
            (if append { 0 } else { st.st_size.max(0) as u64 }, Some((st.st_mode as u32) & 0o0777), st.st_nlink as u64)
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound { (0, None, 0) } else { return Err(SandboxError::io(&sbx_path, err)); }
        };
        let reclaimable_len = if existing_nlink > 1 { 0 } else { existing_len };
        layout.check_quota_for_write((data.len() as u64).saturating_sub(reclaimable_len), quota_bytes)?;
        let final_mode = match (mode_octal, existing_mode) { (None, Some(prev)) if append => prev, _ => parsed_mode } | 0o600;
        if !append {
            atomic_write_in_dir_fd_with(&ws_root, &parent_fd, &leaf, final_mode, |f| f.write_all(data))?;
        } else {
            let fd = unsafe {
                libc::openat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            };
            let mut existing_file = if fd >= 0 {
                let f = unsafe { fs::File::from_raw_fd(fd) };
                if !f.metadata()?.file_type().is_file() {
                    return Err(SandboxError::invalid_arg(format!("target '{sbx_path}' is not a regular file")));
                }
                Some(f)
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::NotFound { None } else { return Err(SandboxError::io(&sbx_path, err)); }
            };
            atomic_write_in_dir_fd_with(&ws_root, &parent_fd, &leaf, final_mode, |tmp_f| {
                if let Some(ref mut src) = existing_file {
                    std::io::Seek::seek(src, std::io::SeekFrom::Start(0))?;
                    std::io::copy(src, tmp_f)?;
                }
                tmp_f.write_all(data)
            })?;
        }
        if existing_nlink > 1 {
            layout.invalidate_usage_cache();
        } else {
            layout.record_usage_delta(existing_len, data.len() as u64);
        }
        Ok(FsWriteOutput { path: sbx_path, bytes_written: data.len(), mode: format!("{final_mode:04o}") })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let target = resolve_confined_in_workspace(&ws_root, &rel, true, mkdirs)?;
        let (existing_len, existing_mode, existing_nlink) = match fs::symlink_metadata(&target) {
            Ok(m) if !m.file_type().is_file() => return Err(SandboxError::invalid_arg(format!("target '{sbx_path}' is not a regular file"))),
            Ok(m) => (if append { 0 } else { m.len() }, Some(m.permissions().mode() & 0o0777), m.nlink()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, None, 0),
            Err(e) => return Err(SandboxError::io(&sbx_path, e)),
        };
        let reclaimable_len = if existing_nlink > 1 { 0 } else { existing_len };
        layout.check_quota_for_write((data.len() as u64).saturating_sub(reclaimable_len), quota_bytes)?;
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
        if existing_nlink > 1 {
            layout.invalidate_usage_cache();
        } else {
            layout.record_usage_delta(existing_len, data.len() as u64);
        }
        Ok(FsWriteOutput { path: sbx_path, bytes_written: data.len(), mode: format!("{final_mode:04o}") })
    }
}

pub fn fs_rm(layout: &SandboxLayout, path: &str, recursive: bool) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() { return Err(SandboxError::invalid_arg("cannot remove '/workspace' root itself; use `rsandbox reset` to clear workspace")); }
    let leaf_name = rel.file_name().ok_or_else(|| SandboxError::invalid_arg("target path missing filename"))?;
    let (_guard, parent_host) = anchor_confined_dir(&layout.workspace_dir(), rel.parent().unwrap_or(Path::new("")), None)?;
    let leaf = parent_host.join(leaf_name);
    let meta = fs::symlink_metadata(&leaf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SandboxError::not_found(format!("path '{sbx_path}' not found"))
        } else {
            SandboxError::io(&sbx_path, e)
        }
    })?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        if recursive { force_remove_dir_all(&leaf)?; }
        else {
            fs::remove_dir(&leaf).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    SandboxError::not_found(format!("path '{sbx_path}' not found"))
                } else {
                    SandboxError::invalid_arg(format!("cannot remove directory '{sbx_path}' without --recursive: {e}"))
                }
            })?;
        }
    } else {
        fs::remove_file(&leaf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SandboxError::not_found(format!("path '{sbx_path}' not found"))
            } else {
                SandboxError::io(&sbx_path, e)
            }
        })?;
    }
    layout.invalidate_usage_cache();
    Ok(sbx_path)
}

#[cfg(not(target_os = "linux"))]
fn check_dst_regular_file(dst: &Path) -> Result<u64> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => Err(SandboxError::path_escape(format!("refusing to overwrite destination symlink '{}'", dst.display()))),
        Ok(m) if !m.file_type().is_file() => Err(SandboxError::invalid_arg(format!("destination '{}' is not a regular file", dst.display()))),
        Ok(m) => Ok(m.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(SandboxError::io(dst.display(), e)),
    }
}

#[cfg(not(target_os = "linux"))]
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

    if src_meta.file_type().is_dir() {
        #[cfg(target_os = "linux")]
        {
            let (_dst_fd, resolved_rel) = ensure_confined_dir_beneath(&ws_root, &rel, true)?;
            let rel_prefix = rel_to_str(&resolved_rel)?;
            let (added, replaced) = walk_confined_tree_in_fd(&ws_root, host_src, &resolved_rel, &rel_prefix, false)?;
            layout.check_quota_for_write(added.saturating_sub(replaced), quota_bytes)?;
            walk_confined_tree_in_fd(&ws_root, host_src, &resolved_rel, &rel_prefix, true)?;
            layout.invalidate_usage_cache();
        }
        #[cfg(not(target_os = "linux"))]
        {
            let dst_host = resolve_confined_in_workspace(&ws_root, &rel, true, true)?;
            let resolved_rel = dst_host.strip_prefix(&fs::canonicalize(&ws_root)?)
                .map_err(|_| SandboxError::path_escape("resolved cp-in destination escaped /workspace root"))?;
            let rel_prefix = rel_to_str(resolved_rel)?;
            let (added, replaced) = walk_confined_tree_in(host_src, &dst_host, &rel_prefix, false, ws_root.parent(), 0)?;
            layout.check_quota_for_write(added.saturating_sub(replaced), quota_bytes)?;
            walk_confined_tree_in(host_src, &dst_host, &rel_prefix, true, ws_root.parent(), 0)?;
            layout.invalidate_usage_cache();
        }
    } else {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::AsRawFd;
            let (parent_fd, leaf, _) = resolve_confined_leaf_beneath(&ws_root, &rel, true, false)?;
            let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("filename contains NUL"))?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let (existing_len, existing_nlink) = if unsafe {
                libc::fstatat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
            } == 0 {
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(SandboxError::path_escape(format!("refusing to overwrite destination symlink '{sbx_path}'")));
                }
                if ftype != libc::S_IFREG {
                    return Err(SandboxError::invalid_arg(format!("destination '{sbx_path}' is not a regular file")));
                }
                (st.st_size.max(0) as u64, st.st_nlink as u64)
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::NotFound { (0, 0) } else { return Err(SandboxError::io(&sbx_path, err)); }
            };
            let reclaimable = if existing_nlink > 1 { 0 } else { existing_len };
            layout.check_quota_for_write(src_meta.len().saturating_sub(reclaimable), quota_bytes)?;
            let mut src_f = open_regular_file_nofollow(host_src, &host_src.display().to_string())?;
            let src_mode = src_f.metadata()?.permissions().mode() & 0o0777;
            atomic_write_in_dir_fd_with(&ws_root, &parent_fd, &leaf, src_mode | 0o600, |dst_f| {
                std::io::Seek::seek(&mut src_f, std::io::SeekFrom::Start(0))?;
                std::io::copy(&mut src_f, dst_f).map(|_| ())
            })?;
            if existing_nlink > 1 {
                layout.invalidate_usage_cache();
            } else {
                layout.record_usage_delta(existing_len, src_meta.len());
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let dst_host = resolve_confined_in_workspace(&ws_root, &rel, true, true)?;
            let existing_len = check_dst_regular_file(&dst_host)?;
            layout.check_quota_for_write(src_meta.len().saturating_sub(existing_len), quota_bytes)?;
            copy_regular_file_nofollow_dst(host_src, &dst_host, ws_root.parent())?;
            layout.record_usage_delta(existing_len, src_meta.len());
        }
    }
    Ok(sbx_path)
}

pub fn fs_cp_out(layout: &SandboxLayout, sandbox_src: &str, host_dst: &Path) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(sandbox_src)?;
    let ws_root = layout.workspace_dir();
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        if rel.as_os_str().is_empty() {
            copy_confined_tree_out(&ws_root, &rel, &ws_root, host_dst)?;
            return Ok(sbx_path);
        }
        let (parent_fd, leaf, resolved_rel) = resolve_confined_leaf_beneath(&ws_root, &rel, false, true)?;
        let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(if err.kind() == std::io::ErrorKind::NotFound {
                SandboxError::not_found(format!("path '{sbx_path}' not found"))
            } else {
                SandboxError::io(&sbx_path, err)
            });
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            copy_confined_tree_out(&ws_root, &resolved_rel, &ws_root, host_dst)?;
        } else {
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(SandboxError::io(&sbx_path, std::io::Error::last_os_error()));
            }
            let mut f = unsafe { fs::File::from_raw_fd(fd) };
            if !f.metadata()?.file_type().is_file() {
                return Err(SandboxError::invalid_arg(format!("path '{sbx_path}' is not a regular file")));
            }
            if let Some(parent) = host_dst.parent() { fs::create_dir_all(parent)?; }
            std::io::copy(&mut f, &mut fs::File::create(host_dst)?)?;
        }
        Ok(sbx_path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let src_host = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;
        if fs::symlink_metadata(&src_host)?.file_type().is_dir() {
            copy_confined_tree_out(&ws_root, &rel, &src_host, host_dst)?;
        } else {
            if let Some(parent) = host_dst.parent() { fs::create_dir_all(parent)?; }
            std::io::copy(&mut open_confined_regular_file(&ws_root, &rel)?, &mut fs::File::create(host_dst)?)?;
        }
        Ok(sbx_path)
    }
}

/// Iterative bounded `fs_cp_in` directory walk keeping O(1) live destination FDs (`ST-07`),
/// preventing `EMFILE` on deeply nested trees up to `MAX_WALK_DEPTH`.
#[cfg(target_os = "linux")]
fn walk_confined_tree_in_fd(
    ws_root: &Path,
    src_root: &Path,
    dst_base_rel: &Path,
    base_rel_prefix: &str,
    apply: bool,
) -> Result<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let (mut added, mut replaced) = (0u64, 0u64);
    let mut stack: Vec<(PathBuf, PathBuf, String, usize)> = vec![(
        src_root.to_path_buf(),
        dst_base_rel.to_path_buf(),
        base_rel_prefix.to_string(),
        0,
    )];

    while let Some((src, dst_rel, rel_prefix, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "host source directory nesting exceeds maximum supported depth ({MAX_WALK_DEPTH})"
            )));
        }
        let dst_fd = open_no_symlink_dir_beneath(ws_root, &dst_rel, apply)?;
        let mut subdirs = Vec::new();
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            let (sp, fname) = (entry.path(), entry.file_name());
            let child_rel = if rel_prefix.is_empty() {
                fname.to_string_lossy().into_owned()
            } else {
                format!("{rel_prefix}/{}", fname.to_string_lossy())
            };
            let c_fname = CString::new(fname.as_bytes()).map_err(|_| SandboxError::invalid_arg("filename contains NUL"))?;
            let meta = fs::symlink_metadata(&sp)?;
            let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
            let dst_exists = unsafe {
                libc::fstatat(dst_fd.as_raw_fd(), c_fname.as_ptr(), &mut dst_st, libc::AT_SYMLINK_NOFOLLOW)
            } == 0;
            let dst_ftype = if dst_exists { dst_st.st_mode & libc::S_IFMT } else { 0 };

            if meta.file_type().is_dir() {
                if dst_exists {
                    if dst_ftype == libc::S_IFLNK {
                        return Err(SandboxError::path_escape(format!("refusing to follow destination symlink '/workspace/{child_rel}'")));
                    }
                    if dst_ftype != libc::S_IFDIR {
                        return Err(SandboxError::invalid_arg(format!("destination '/workspace/{child_rel}' exists and is not a directory")));
                    }
                } else if apply && unsafe { libc::mkdirat(dst_fd.as_raw_fd(), c_fname.as_ptr(), 0o755) } < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(SandboxError::io(&child_rel, err));
                    }
                }
                if dst_exists || apply {
                    subdirs.push((sp, dst_rel.join(&fname), child_rel, depth + 1));
                } else {
                    let (sa, sr) = walk_dry_run_new_subtree(&sp, &child_rel, depth + 1)?;
                    added = added.saturating_add(sa);
                    replaced = replaced.saturating_add(sr);
                }
            } else if meta.file_type().is_symlink() {
                let target = fs::read_link(&sp)?;
                let ts = target.to_str().ok_or_else(|| SandboxError::path_escape(format!("non-UTF-8 symlink target in '{}'", sp.display())))?;
                validate_safe_symlink_target(&child_rel, ts)?;
                if apply {
                    if dst_exists {
                        if dst_ftype == libc::S_IFDIR {
                            let proc_child = PathBuf::from(format!("/proc/self/fd/{}", dst_fd.as_raw_fd())).join(&fname);
                            force_remove_dir_all(&proc_child)?;
                        } else if unsafe { libc::unlinkat(dst_fd.as_raw_fd(), c_fname.as_ptr(), 0) } != 0 {
                            return Err(SandboxError::io(&child_rel, std::io::Error::last_os_error()));
                        }
                    }
                    let c_target = CString::new(target.as_os_str().as_bytes()).map_err(|_| SandboxError::invalid_arg("symlink target contains NUL"))?;
                    if unsafe { libc::symlinkat(c_target.as_ptr(), dst_fd.as_raw_fd(), c_fname.as_ptr()) } != 0 {
                        return Err(SandboxError::io(&child_rel, std::io::Error::last_os_error()));
                    }
                } else if dst_exists {
                    if dst_ftype == libc::S_IFDIR {
                        return Err(SandboxError::invalid_arg(format!("cannot overwrite existing directory '/workspace/{child_rel}' with a symlink")));
                    }
                    if dst_ftype == libc::S_IFREG {
                        replaced = replaced.saturating_add(dst_st.st_size.max(0) as u64);
                    }
                }
            } else if meta.file_type().is_file() {
                if dst_exists {
                    if dst_ftype == libc::S_IFLNK {
                        return Err(SandboxError::path_escape(format!("refusing to overwrite destination symlink '/workspace/{child_rel}'")));
                    }
                    if dst_ftype != libc::S_IFREG {
                        return Err(SandboxError::invalid_arg(format!("destination '/workspace/{child_rel}' is not a regular file")));
                    }
                }
                if apply {
                    let mut src_f = open_regular_file_nofollow(&sp, &sp.display().to_string())?;
                    let src_mode = src_f.metadata()?.permissions().mode() & 0o0777;
                    atomic_write_in_dir_fd_with(ws_root, &dst_fd, &fname, src_mode | 0o600, |df| {
                        std::io::Seek::seek(&mut src_f, std::io::SeekFrom::Start(0))?;
                        std::io::copy(&mut src_f, df).map(|_| ())
                    })?;
                } else {
                    if dst_exists { replaced = replaced.saturating_add(dst_st.st_size.max(0) as u64); }
                    added = added.saturating_add(meta.len());
                }
            }
        }
        drop(dst_fd);
        stack.extend(subdirs.into_iter().rev());
    }
    Ok((added, replaced))
}

#[cfg(target_os = "linux")]
fn walk_dry_run_new_subtree(src_root: &Path, base_rel: &str, start_depth: usize) -> Result<(u64, u64)> {
    let mut added = 0u64;
    let mut stack = vec![(src_root.to_path_buf(), base_rel.to_string(), start_depth)];
    while let Some((src, rel_prefix, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "host source directory nesting exceeds maximum supported depth ({MAX_WALK_DEPTH})"
            )));
        }
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            let (sp, fname) = (entry.path(), entry.file_name());
            let child_rel = format!("{rel_prefix}/{}", fname.to_string_lossy());
            let meta = fs::symlink_metadata(&sp)?;
            if meta.file_type().is_dir() {
                stack.push((sp, child_rel, depth + 1));
            } else if meta.file_type().is_symlink() {
                let target = fs::read_link(&sp)?;
                let ts = target.to_str().ok_or_else(|| SandboxError::path_escape(format!("non-UTF-8 symlink target in '{}'", sp.display())))?;
                validate_safe_symlink_target(&child_rel, ts)?;
            } else if meta.file_type().is_file() {
                added = added.saturating_add(meta.len());
            }
        }
    }
    Ok((added, 0))
}

#[cfg(not(target_os = "linux"))]
fn check_dst_dir(dst: &Path, create: bool) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => Err(SandboxError::path_escape(format!("refusing to follow destination symlink '{}'", dst.display()))),
        Ok(m) if m.file_type().is_dir() => Ok(()),
        Ok(_) => Err(SandboxError::invalid_arg(format!("destination '{}' exists and is not a directory", dst.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => { if create { fs::create_dir(dst)?; } Ok(()) }
        Err(e) => Err(SandboxError::io(dst.display(), e)),
    }
}

#[cfg(not(target_os = "linux"))]
fn walk_confined_tree_in(src: &Path, dst: &Path, rel_prefix: &str, apply: bool, stage_dir: Option<&Path>, depth: usize) -> Result<(u64, u64)> {
    if depth > MAX_WALK_DEPTH {
        return Err(SandboxError::invalid_arg(format!(
            "host source directory nesting exceeds maximum supported depth ({MAX_WALK_DEPTH})"
        )));
    }
    check_dst_dir(dst, apply)?;
    let (mut added, mut replaced) = (0u64, 0u64);
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let (sp, fname) = (entry.path(), entry.file_name());
        let dp = dst.join(&fname);
        let child_rel = if rel_prefix.is_empty() { fname.to_string_lossy().into_owned() } else { format!("{rel_prefix}/{}", fname.to_string_lossy()) };
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            let (sa, sr) = walk_confined_tree_in(&sp, &dp, &child_rel, apply, stage_dir, depth + 1)?;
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
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        // Anchor `(parent_fd, leaf)` ONCE before reading and reuse it for atomic write (ST-03).
        let (parent_fd, leaf, _) = resolve_confined_leaf_beneath(&ws_root, &rel, false, true)?;
        let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::ENOENT) => SandboxError::not_found(format!("file '{sbx_path}' not found")),
                Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow symlink for '{sbx_path}'")),
                _ => SandboxError::io(&sbx_path, err),
            });
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(SandboxError::invalid_arg(format!("path '{sbx_path}' is not a regular file")));
        }
        let existing_mode = meta.permissions().mode() & 0o0777;
        let existing_nlink = meta.nlink();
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
            let reclaimable = if existing_nlink > 1 { 0 } else { bytes_before };
            layout.check_quota_for_write((updated.len() as u64).saturating_sub(reclaimable), quota_bytes)?;
            atomic_write_in_dir_fd_with(&ws_root, &parent_fd, &leaf, existing_mode | 0o600, |f| f.write_all(updated.as_bytes()))?;
            if existing_nlink > 1 {
                layout.invalidate_usage_cache();
            } else {
                layout.record_usage_delta(bytes_before, updated.len() as u64);
            }
            Ok(())
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let file = open_confined_regular_file(&ws_root, &rel)?;
        let meta = file.metadata()?;
        let existing_mode = meta.permissions().mode() & 0o0777;
        let existing_nlink = meta.nlink();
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
            let reclaimable = if existing_nlink > 1 { 0 } else { bytes_before };
            layout.check_quota_for_write((updated.len() as u64).saturating_sub(reclaimable), quota_bytes)?;
            let resolved_target = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;
            atomic_write_resolved_confined(&ws_root, &resolved_target, updated.as_bytes(), existing_mode | 0o600)?;
            if existing_nlink > 1 {
                layout.invalidate_usage_cache();
            } else {
                layout.record_usage_delta(bytes_before, updated.len() as u64);
            }
            Ok(())
        })
    }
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
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;

        if !base_rel.as_os_str().is_empty() {
            let (parent_fd, leaf, _) = resolve_confined_leaf_beneath(ws_root, base_rel, false, true)?;
            let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                let err = std::io::Error::last_os_error();
                return Err(if err.kind() == std::io::ErrorKind::NotFound {
                    SandboxError::not_found(format!("path '/workspace/{}' not found", base_rel.display()))
                } else {
                    SandboxError::io(base_rel.display(), err)
                });
            }
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype != libc::S_IFDIR {
                let size = if ftype == libc::S_IFREG { st.st_size.max(0) as u64 } else { 0 };
                let _ = visitor(&rel_to_str(base_rel)?, base_rel, kind_of_stat(&st), size)?;
                return Ok(false);
            }
        }
        let mut visited = 0usize;
        let mut stack = vec![(base_rel.to_path_buf(), 0usize)];
        while let Some((cur_rel, depth)) = stack.pop() {
            if deadline.is_some_and(|d| Instant::now() >= d) || visited >= max_visited {
                return Ok(true);
            }
            if depth > MAX_WALK_DEPTH { continue; }
            let (dir_fd, read_path) = match open_confined_dir(ws_root, &cur_rel) {
                Ok(p) => p,
                Err(e) if e.code == ErrorCode::FileNotFound => continue,
                Err(e) => return Err(e),
            };
            let rd = match fs::read_dir(&read_path) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let mut children: Vec<OsString> = Vec::new();
            let mut hit_budget = false;
            for entry in rd.flatten() {
                visited += 1;
                if visited > max_visited || (visited & 0xff == 0 && deadline.is_some_and(|d| Instant::now() >= d)) {
                    hit_budget = true;
                    break;
                }
                children.push(entry.file_name());
            }
            children.sort();

            let mut subdirs = Vec::new();
            for (idx, fname) in children.into_iter().enumerate() {
                if idx & 0xff == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                    return Ok(true);
                }
                let Ok(cname) = CString::new(fname.as_bytes()) else { continue };
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(dir_fd.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    continue;
                }
                let child_rel = cur_rel.join(&fname);
                let Ok(rel_str) = rel_to_str(&child_rel) else { continue };
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFDIR {
                    if include_dirs && !visitor(&rel_str, &child_rel, "dir", 0)? { return Ok(false); }
                    subdirs.push((child_rel, depth + 1));
                } else if ftype == libc::S_IFREG {
                    if !visitor(&rel_str, &child_rel, "file", st.st_size.max(0) as u64)? { return Ok(false); }
                } else if ftype == libc::S_IFLNK
                    && crate::storage::confined::readlinkat_path(dir_fd.as_raw_fd(), &cname)
                        .ok()
                        .and_then(|t| t.to_str().map(|s| validate_safe_symlink_target(&rel_str, s).is_ok()))
                        .unwrap_or(false)
                    && !visitor(&rel_str, &child_rel, "symlink", 0)?
                {
                    return Ok(false);
                }
            }
            drop(dir_fd);
            if hit_budget {
                return Ok(true);
            }
            stack.extend(subdirs.into_iter().rev());
        }
        Ok(false)
    }
    #[cfg(not(target_os = "linux"))]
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
    let (mut matches, mut files_scanned, mut bytes_scanned, mut output_bytes, mut truncated) = (Vec::<FsGrepMatch>::new(), 0usize, 0usize, 0usize, false);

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
        if grep_text_bytes_with_budget(&format!("/workspace/{rel_str}"), &buf, &regex, opts.context_before, opts.context_after, max_matches, &mut output_bytes, MAX_GREP_OUTPUT_BYTES, &mut matches) {
            truncated = true;
            return Ok(false);
        }
        Ok(true)
    })? {
        truncated = true;
    }
    Ok(FsGrepOutput { base_path: base_sbx, pattern: opts.pattern.clone(), matches, files_scanned, bytes_scanned, truncated })
}
