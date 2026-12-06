use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::storage::patch::{
    FsGlobEntry, FsGlobOptions, FsGlobOutput, FsGrepMatch, FsGrepOptions, FsGrepOutput,
    FsPatchOutput, FsPatchSpec, MAX_FS_PATCH_BYTES, MAX_GLOB_RESULTS, MAX_GREP_DURATION,
    MAX_GREP_FILE_BYTES, MAX_GREP_MATCHES, MAX_GREP_TOTAL_SCAN_BYTES, apply_workspace_patch,
    compile_glob_matcher, compile_grep_regex, detect_mime_type, grep_text_bytes, is_likely_binary,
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

/// Hard safety cap on a single `fs read` request (prevents OOM DoS from huge `max_bytes`).
pub const MAX_FS_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Debug, Clone, Serialize)]
pub struct FsEntryInfo {
    pub name: String,
    pub path: String,
    pub kind: String, // "file" | "dir" | "symlink"
    pub size: u64,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FsStatOutput {
    pub exists: bool,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FsReadOutput {
    pub path: String,
    pub size: usize,
    pub truncated: bool,
    pub encoding: String, // "utf-8" | "base64"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FsWriteOutput {
    pub path: String,
    pub bytes_written: usize,
    pub mode: String,
}

pub(crate) fn validate_line_range(
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> Result<()> {
    if start_line == Some(0) || end_line == Some(0) {
        return Err(SandboxError::invalid_arg(
            "start_line and end_line must be >= 1",
        ));
    }
    if let (Some(s), Some(e)) = (start_line, end_line)
        && e < s
    {
        return Err(SandboxError::invalid_arg(
            "line range must be 1-based with start_line <= end_line",
        ));
    }
    Ok(())
}

pub(crate) fn parse_octal_mode(mode_octal: Option<&str>) -> Result<u32> {
    match mode_octal {
        Some(m) => {
            let clean = m.trim().trim_start_matches("0o");
            Ok(u32::from_str_radix(clean, 8).map_err(|_| {
                SandboxError::invalid_arg(format!("invalid octal mode '{m}'"))
            })? & 0o0777)
        }
        None => Ok(0o644),
    }
}

pub(crate) fn format_fs_read_output(
    sbx_path: String,
    slice: &[u8],
    truncated: bool,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> FsReadOutput {
    let mime_type = detect_mime_type(&sbx_path, slice);
    let utf8_slice: Option<&str> = if is_likely_binary(slice) {
        None
    } else {
        match std::str::from_utf8(slice) {
            Ok(text) => Some(text),
            // If truncation split a valid multi-byte UTF-8 character at the boundary, trim back
            // to the last complete character instead of misclassifying the text file as base64.
            Err(e) if truncated && e.error_len().is_none() => {
                std::str::from_utf8(&slice[..e.valid_up_to()]).ok()
            }
            Err(_) => None,
        }
    };

    if let Some(text) = utf8_slice {
        if start_line.is_some() || end_line.is_some() {
            let lines: Vec<&str> = text.split_inclusive('\n').collect();
            let total = lines.len();
            let s_idx = start_line.unwrap_or(1).saturating_sub(1).min(total);
            let e_idx = end_line.unwrap_or(total).min(total);
            let (selected, out_start, out_end) = if s_idx < e_idx {
                (lines[s_idx..e_idx].concat(), s_idx + 1, e_idx)
            } else {
                (String::new(), e_idx, e_idx)
            };
            return FsReadOutput {
                path: sbx_path,
                size: selected.len(),
                truncated,
                encoding: "utf-8".to_string(),
                mime_type,
                total_lines: Some(total),
                start_line: Some(out_start),
                end_line: Some(out_end),
                content: selected,
            };
        }
        return FsReadOutput {
            path: sbx_path,
            size: text.len(),
            truncated,
            encoding: "utf-8".to_string(),
            mime_type,
            total_lines: None,
            start_line: None,
            end_line: None,
            content: text.to_string(),
        };
    }

    FsReadOutput {
        path: sbx_path,
        size: slice.len(),
        truncated,
        encoding: "base64".to_string(),
        mime_type,
        total_lines: None,
        start_line: None,
        end_line: None,
        content: base64::engine::general_purpose::STANDARD.encode(slice),
    }
}

/// Maps a sandbox `/workspace/...` (or relative) path to a strictly validated relative path inside `workspace_dir`.
/// Rejects `..`, NUL, and paths outside `/workspace`.
pub fn workspace_rel_path(user_path: &str) -> Result<(String, PathBuf)> {
    let trimmed = user_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::invalid_arg("path cannot be empty or contain NUL"));
    }

    let stripped = if trimmed == "/workspace" || trimmed == "/workspace/" || trimmed == "." {
        ""
    } else if let Some(rest) = trimmed.strip_prefix("/workspace/") {
        rest
    } else if trimmed.starts_with('/') {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!(
                "external `rsandbox fs` only accesses isolated '/workspace' storage (got '{trimmed}')"
            ),
        ));
    } else {
        trimmed
    };

    let mut rel = PathBuf::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => rel.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("path traversal '..' denied in '{user_path}'"),
                ));
            }
        }
    }

    let canonical_sandbox_path = if rel.as_os_str().is_empty() {
        "/workspace".to_string()
    } else {
        format!("/workspace/{}", rel.to_string_lossy())
    };
    Ok((canonical_sandbox_path, rel))
}

#[derive(Debug)]
enum WorkComp {
    Normal(OsString),
    Parent,
}

/// Confines path resolution strictly beneath `workspace_root` using iterative component-wise
/// symlink expansion (with worklist + hop limit) so chained relative symlinks (e.g.
/// `d -> /host` + `link -> d/new_file` or `u -> ../..` + `pwn -> u/..`) always fail immediately
/// with `ErrorCode::PathEscapeDenied` and never act as a host existence oracle.
pub fn resolve_confined_in_workspace(
    workspace_root: &Path,
    rel: &Path,
    allow_nonexistent_leaf: bool,
    mkdirs: bool,
) -> Result<PathBuf> {
    fs::create_dir_all(workspace_root)?;
    let canon_root = fs::canonicalize(workspace_root)?;

    if rel.as_os_str().is_empty() {
        return Ok(canon_root);
    }

    let mut worklist: VecDeque<WorkComp> = VecDeque::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => worklist.push_back(WorkComp::Normal(s.to_os_string())),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    "path traversal denied outside /workspace",
                ));
            }
        }
    }

    let mut cur = canon_root.clone();
    let mut symlink_hops = 0usize;

    while let Some(item) = worklist.pop_front() {
        let is_last = worklist.is_empty();
        match item {
            WorkComp::Parent => {
                if cur == canon_root || !cur.pop() || !cur.starts_with(&canon_root) {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        "symlink '..' escapes /workspace boundary",
                    ));
                }
            }
            WorkComp::Normal(seg) => {
                let next = cur.join(&seg);
                match fs::symlink_metadata(&next) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            symlink_hops += 1;
                            if symlink_hops > MAX_SYMLINK_HOPS {
                                return Err(SandboxError::new(
                                    ErrorCode::PathEscapeDenied,
                                    "symlink loop or hop limit exceeded inside /workspace",
                                ));
                            }
                            let target = fs::read_link(&next)?;
                            if target.is_absolute() {
                                return Err(SandboxError::new(
                                    ErrorCode::PathEscapeDenied,
                                    format!(
                                        "symlink '{}' points to absolute path '{}' outside /workspace",
                                        next.display(),
                                        target.display()
                                    ),
                                ));
                            }
                            let mut expanded = Vec::new();
                            for c in target.components() {
                                match c {
                                    Component::CurDir => {}
                                    Component::Normal(s) => {
                                        expanded.push(WorkComp::Normal(s.to_os_string()))
                                    }
                                    Component::ParentDir => expanded.push(WorkComp::Parent),
                                    Component::RootDir | Component::Prefix(_) => {
                                        return Err(SandboxError::new(
                                            ErrorCode::PathEscapeDenied,
                                            format!(
                                                "symlink '{}' escapes /workspace boundary",
                                                next.display()
                                            ),
                                        ));
                                    }
                                }
                            }
                            for item in expanded.into_iter().rev() {
                                worklist.push_front(item);
                            }
                        } else {
                            cur = next;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if is_last && allow_nonexistent_leaf {
                            cur = next;
                        } else if !is_last && mkdirs {
                            fs::create_dir(&next)?;
                            cur = next;
                        } else {
                            return Err(SandboxError::new(
                                ErrorCode::FileNotFound,
                                format!("path '/workspace/{}' not found", rel.display()),
                            ));
                        }
                    }
                    Err(e) => return Err(SandboxError::io(next.display(), e)),
                }
            }
        }
    }

    if !cur.starts_with(&canon_root) {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            "resolved path escaped /workspace root",
        ));
    }
    Ok(cur)
}

/// Kernel-enforced `openat2(..., RESOLVE_BENEATH)` file open on Linux (Kernel 5.6+),
/// with graceful fallback on `ENOSYS` (Linux < 5.6 or restricted container seccomp profiles).
#[cfg(target_os = "linux")]
pub(crate) fn open_file_beneath_linux(
    workspace_root: &Path,
    rel: &Path,
    flags: i32,
    mode: u32,
) -> Result<fs::File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_BENEATH: u64 = 0x08;

    let root_dir = fs::File::open(workspace_root)?;
    let c_rel = CString::new(rel.as_os_str().as_bytes())
        .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
    let how = OpenHow {
        flags: flags as u32 as u64,
        mode: if (flags & libc::O_CREAT) != 0 {
            mode as u64
        } else {
            0
        },
        resolve: RESOLVE_BENEATH,
    };

    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_dir.as_raw_fd(),
            c_rel.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOSYS) => {
                let allow_create = (flags & libc::O_CREAT) != 0;
                let target = resolve_confined_in_workspace(workspace_root, rel, allow_create, false)?;
                let mut oo = fs::OpenOptions::new();
                let acc = flags & libc::O_ACCMODE;
                if acc == libc::O_RDONLY || acc == libc::O_RDWR {
                    oo.read(true);
                }
                if acc == libc::O_WRONLY || acc == libc::O_RDWR {
                    oo.write(true);
                }
                if allow_create {
                    oo.create(true);
                }
                if (flags & libc::O_APPEND) != 0 {
                    oo.append(true);
                }
                if (flags & libc::O_TRUNC) != 0 {
                    oo.truncate(true);
                }
                let mut custom = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
                if (flags & libc::O_DIRECTORY) != 0 {
                    custom |= libc::O_DIRECTORY;
                }
                oo.custom_flags(custom);
                let f = oo.open(&target).map_err(|e| match e.raw_os_error() {
                    Some(libc::ELOOP) => SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!("refusing to follow symlink for '/workspace/{}'", rel.display()),
                    ),
                    Some(libc::ENOENT) => SandboxError::new(
                        ErrorCode::FileNotFound,
                        format!("file '/workspace/{}' not found", rel.display()),
                    ),
                    _ => SandboxError::io(rel.display(), e),
                })?;
                if allow_create && mode != 0 {
                    let _ = f.set_permissions(fs::Permissions::from_mode(mode));
                }
                Ok(f)
            }
            Some(libc::EXDEV) | Some(libc::ELOOP) => Err(SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!(
                    "kernel openat2(RESOLVE_BENEATH) blocked path escape for '/workspace/{}'",
                    rel.display()
                ),
            )),
            Some(libc::ENOENT) => Err(SandboxError::new(
                ErrorCode::FileNotFound,
                format!("file '/workspace/{}' not found", rel.display()),
            )),
            _ => Err(SandboxError::io(rel.display(), err)),
        };
    }
    Ok(unsafe { fs::File::from_raw_fd(fd as i32) })
}

/// Opens an existing host regular file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
/// refusing symlinks, FIFOs, and directories uniformly across core storage helpers.
pub(crate) fn open_regular_file_nofollow(path: &Path, label: &str) -> Result<fs::File> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!("refusing to follow symlink for '{label}'"),
            ),
            Some(libc::ENOENT) => SandboxError::new(
                ErrorCode::FileNotFound,
                format!("file '{label}' not found"),
            ),
            _ => SandboxError::io(label, e),
        })?;
    if !f.metadata()?.file_type().is_file() {
        return Err(SandboxError::invalid_arg(format!(
            "path '{label}' is not a regular file"
        )));
    }
    Ok(f)
}

/// Opens a regular file inside `workspace_root` confined against symlink-swap TOCTOU races.
pub(crate) fn open_confined_regular_file(workspace_root: &Path, rel: &Path) -> Result<fs::File> {
    #[cfg(target_os = "linux")]
    {
        let f = open_file_beneath_linux(
            workspace_root,
            rel,
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0,
        )?;
        if !f.metadata()?.file_type().is_file() {
            return Err(SandboxError::invalid_arg(format!(
                "path '/workspace/{}' is not a regular file",
                rel.display()
            )));
        }
        Ok(f)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let target = resolve_confined_in_workspace(workspace_root, rel, false, false)?;
        let label = format!("/workspace/{}", rel.display());
        open_regular_file_nofollow(&target, &label)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn open_confined_dir(workspace_root: &Path, rel: &Path) -> Result<(fs::File, PathBuf)> {
    use std::os::unix::io::AsRawFd;
    let rel_arg = if rel.as_os_str().is_empty() {
        Path::new(".")
    } else {
        rel
    };
    let dir_fd = open_file_beneath_linux(
        workspace_root,
        rel_arg,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?;
    let proc_path = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
    Ok((dir_fd, proc_path))
}

pub fn fs_ls(layout: &SandboxLayout, path: &str) -> Result<Vec<FsEntryInfo>> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    let ws_root = layout.workspace_dir();
    let host_target = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;
    let meta = fs::symlink_metadata(&host_target)?;
    if !meta.is_dir() {
        return Ok(vec![entry_from_meta(
            host_target
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| sbx_path.clone()),
            sbx_path,
            &meta,
        )]);
    }

    #[cfg(target_os = "linux")]
    let (_dir_fd, dir_read_path) = open_confined_dir(&ws_root, &rel)?;
    #[cfg(not(target_os = "linux"))]
    let dir_read_path = host_target;

    let mut items = Vec::new();
    for entry in fs::read_dir(&dir_read_path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".rsbx_") {
            continue;
        }
        let child_sbx = if sbx_path == "/workspace" {
            format!("/workspace/{name}")
        } else {
            format!("{sbx_path}/{name}")
        };
        let m = match fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        items.push(entry_from_meta(name, child_sbx, &m));
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(items)
}

fn entry_from_meta(name: String, path: String, meta: &fs::Metadata) -> FsEntryInfo {
    let ft = meta.file_type();
    let kind = if ft.is_dir() {
        "dir"
    } else if ft.is_symlink() {
        "symlink"
    } else {
        "file"
    };
    FsEntryInfo {
        name,
        path,
        kind: kind.to_string(),
        size: if ft.is_file() { meta.size() } else { 0 },
        mode: format!("{:04o}", meta.permissions().mode() & 0o0777),
    }
}

pub fn fs_stat(layout: &SandboxLayout, path: &str) -> Result<FsStatOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    // Resolve parent components while preserving leaf symlinks (matching `enc_fs_stat`), so
    // valid symlinks inside `/workspace` report `kind = "symlink"` and escaping symlinks fail
    // with `PathEscapeDenied`.
    let host_target = if rel.as_os_str().is_empty() {
        layout.workspace_dir()
    } else {
        let parent_rel = rel.parent().unwrap_or(Path::new(""));
        let parent_host = match resolve_confined_in_workspace(
            &layout.workspace_dir(),
            parent_rel,
            false,
            false,
        ) {
            Ok(p) => p,
            Err(e) if e.code == ErrorCode::FileNotFound => {
                return Ok(FsStatOutput {
                    exists: false,
                    path: sbx_path,
                    kind: None,
                    size: None,
                    mode: None,
                    sha256: None,
                });
            }
            Err(e) => return Err(e),
        };
        parent_host.join(rel.file_name().unwrap())
    };

    let meta = match fs::symlink_metadata(&host_target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FsStatOutput {
                exists: false,
                path: sbx_path,
                kind: None,
                size: None,
                mode: None,
                sha256: None,
            });
        }
        Err(e) => return Err(SandboxError::io(&sbx_path, e)),
    };

    let ft = meta.file_type();
    if ft.is_symlink() {
        // Still validate that the symlink does not escape `/workspace`!
        match resolve_confined_in_workspace(&layout.workspace_dir(), &rel, false, false) {
            Ok(_) => {}
            Err(e) if e.code == ErrorCode::FileNotFound => {}
            Err(e) => return Err(e),
        }
    }
    let kind = if ft.is_dir() {
        "dir"
    } else if ft.is_symlink() {
        "symlink"
    } else {
        "file"
    };
    let sha = if ft.is_file() {
        open_confined_regular_file(&layout.workspace_dir(), &rel)
            .and_then(crate::crypto::sha256_reader)
            .ok()
    } else {
        None
    };
    Ok(FsStatOutput {
        exists: true,
        path: sbx_path,
        kind: Some(kind.to_string()),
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
        Ok(_) => {
            return Err(SandboxError::invalid_arg(format!(
                "path '{sbx_path}' already exists and is not a directory"
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&target)?,
        Err(e) => return Err(SandboxError::io(&sbx_path, e)),
    }
    Ok(sbx_path)
}

pub fn fs_read(
    layout: &SandboxLayout,
    path: &str,
    max_bytes: usize,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> Result<FsReadOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() {
        return Err(SandboxError::invalid_arg("cannot `fs read` directory '/workspace'"));
    }
    validate_line_range(start_line, end_line)?;
    let effective_max = max_bytes.min(MAX_FS_READ_BYTES);
    let file = open_confined_regular_file(&layout.workspace_dir(), &rel)?;

    // Grow incrementally rather than preallocating `max_bytes + 1` upfront so a huge `max_bytes`
    // against a tiny file never allocates gigabytes.
    let limit = (effective_max as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(effective_max.min(64 * 1024));
    file.take(limit).read_to_end(&mut buf)?;

    let truncated = buf.len() > effective_max;
    let slice = &buf[..buf.len().min(effective_max)];
    Ok(format_fs_read_output(
        sbx_path, slice, truncated, start_line, end_line,
    ))
}

pub fn fs_write(
    layout: &SandboxLayout,
    path: &str,
    data: &[u8],
    append: bool,
    mkdirs: bool,
    mode_octal: Option<&str>,
    quota_bytes: u64,
) -> Result<FsWriteOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() {
        return Err(SandboxError::invalid_arg("target file path cannot be '/workspace'"));
    }

    let parsed_mode = parse_octal_mode(mode_octal)?;

    // Ensure parent directories inside workspace safely first, then inspect existing file size so
    // non-append overwrites do not double-count replaced bytes against the storage quota.
    let ws_root = layout.workspace_dir();
    let target = resolve_confined_in_workspace(&ws_root, &rel, true, mkdirs)?;
    let (existing_len, existing_mode) = match fs::symlink_metadata(&target) {
        Ok(m) => {
            if !m.file_type().is_file() {
                return Err(SandboxError::invalid_arg(format!(
                    "target '{sbx_path}' is not a regular file"
                )));
            }
            (
                if append { 0 } else { m.len() },
                Some(m.permissions().mode() & 0o0777),
            )
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, None),
        Err(e) => return Err(SandboxError::io(&sbx_path, e)),
    };
    let delta = (data.len() as u64).saturating_sub(existing_len);
    layout.check_quota_for_write(delta, quota_bytes)?;

    let effective_mode = match (mode_octal, existing_mode) {
        (Some(_), _) => parsed_mode,
        (None, Some(prev)) if append => prev,
        (None, _) => parsed_mode,
    };
    let final_mode = effective_mode | 0o600;
    if !append {
        // On Linux, re-open parent via kernel `openat2(RESOLVE_BENEATH)` so a concurrent guest
        // symlink swap of an intermediate directory cannot redirect atomic write onto the host.
        #[cfg(target_os = "linux")]
        let write_target = {
            let parent_rel = rel.parent().unwrap_or(Path::new(""));
            let (_parent_fd, confined_parent) = open_confined_dir(&ws_root, parent_rel)?;
            let leaf = rel
                .file_name()
                .ok_or_else(|| SandboxError::invalid_arg("target file path missing filename"))?;
            let path = confined_parent.join(leaf);
            crate::storage::atomic_write_file(&path, data, Some(final_mode), true)?;
            path
        };
        #[cfg(target_os = "linux")]
        let _ = write_target;
        #[cfg(not(target_os = "linux"))]
        crate::storage::atomic_write_file(&target, data, Some(final_mode), true)?;
    } else {
        #[cfg(target_os = "linux")]
        {
            let flags = libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_APPEND
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK;
            let mut f = open_file_beneath_linux(&ws_root, &rel, flags, final_mode)?;
            if !f.metadata()?.file_type().is_file() {
                return Err(SandboxError::invalid_arg(format!(
                    "target '{sbx_path}' is not a regular file"
                )));
            }
            f.write_all(data)?;
            f.sync_data()?;
            if mode_octal.is_some() || existing_mode.is_none() {
                f.set_permissions(fs::Permissions::from_mode(final_mode))?;
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&target)?;
            if !f.metadata()?.file_type().is_file() {
                return Err(SandboxError::invalid_arg(format!(
                    "target '{sbx_path}' is not a regular file"
                )));
            }
            f.write_all(data)?;
            f.sync_data()?;
            if mode_octal.is_some() || existing_mode.is_none() {
                f.set_permissions(fs::Permissions::from_mode(final_mode))?;
            }
        }
    }

    Ok(FsWriteOutput {
        path: sbx_path,
        bytes_written: data.len(),
        mode: format!("{final_mode:04o}"),
    })
}

pub fn fs_rm(layout: &SandboxLayout, path: &str, recursive: bool) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() {
        return Err(SandboxError::invalid_arg(
            "cannot remove '/workspace' root itself; use `rsandbox reset` to clear workspace",
        ));
    }

    // Check parent confined, then inspect leaf via kernel-confined parent dirfd on Linux.
    let ws_root = layout.workspace_dir();
    let parent_rel = rel.parent().unwrap_or(Path::new(""));
    let leaf_name = rel
        .file_name()
        .ok_or_else(|| SandboxError::invalid_arg("target path missing filename"))?;
    #[cfg(target_os = "linux")]
    let (_parent_fd, parent_host) = open_confined_dir(&ws_root, parent_rel)?;
    #[cfg(not(target_os = "linux"))]
    let parent_host = resolve_confined_in_workspace(&ws_root, parent_rel, false, false)?;
    let leaf = parent_host.join(leaf_name);
    let meta = fs::symlink_metadata(&leaf).map_err(|e| SandboxError::io(&sbx_path, e))?;

    if meta.is_dir() && !meta.file_type().is_symlink() {
        if recursive {
            force_remove_dir_all(&leaf)?;
        } else {
            fs::remove_dir(&leaf).map_err(|e| {
                SandboxError::invalid_arg(format!(
                    "cannot remove directory '{sbx_path}' without --recursive: {e}"
                ))
            })?;
        }
    } else {
        fs::remove_file(&leaf)?;
    }

    Ok(sbx_path)
}

fn copy_regular_file_nofollow_dst(src: &Path, dst: &Path) -> Result<()> {
    let mut src_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(src)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("refusing to follow source symlink '{}'", src.display()),
                )
            } else {
                SandboxError::io(src.display(), e)
            }
        })?;
    let src_meta = src_file.metadata()?;
    if !src_meta.file_type().is_file() {
        return Err(SandboxError::invalid_arg(format!(
            "source '{}' is not a regular file",
            src.display()
        )));
    }
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!(
                    "refusing to overwrite destination symlink '{}'",
                    dst.display()
                ),
            ));
        }
        Ok(m) if !m.file_type().is_file() => {
            return Err(SandboxError::invalid_arg(format!(
                "destination '{}' is not a regular file",
                dst.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(SandboxError::io(dst.display(), e)),
    }
    let src_mode = src_meta.permissions().mode() & 0o0777;
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_cp_")
        .tempfile_in(parent)?;
    std::io::copy(&mut src_file, tmp.as_file_mut())?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(src_mode | 0o600))?;
    tmp.as_file().sync_data()?;
    tmp.persist(dst).map_err(|e| SandboxError::io(dst.display(), e.error))?;
    Ok(())
}

/// Validates a host-side source path for `fs cp-in` / `enc_fs_cp_in`:
/// refuses missing paths, host symlinks (`PathEscapeDenied`), and special files (FIFO/device/socket).
pub(crate) fn validate_host_cp_in_source(host_src: &Path) -> Result<fs::Metadata> {
    let src_meta = fs::symlink_metadata(host_src).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SandboxError::new(
                ErrorCode::FileNotFound,
                format!("host source '{}' does not exist", host_src.display()),
            )
        } else {
            SandboxError::io(host_src.display(), e)
        }
    })?;
    if src_meta.file_type().is_symlink() {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!("refusing to copy host symlink '{}'", host_src.display()),
        ));
    }
    if !src_meta.file_type().is_dir() && !src_meta.file_type().is_file() {
        return Err(SandboxError::invalid_arg(format!(
            "host source '{}' is not a regular file or directory",
            host_src.display()
        )));
    }
    Ok(src_meta)
}

pub fn fs_cp_in(
    layout: &SandboxLayout,
    host_src: &Path,
    sandbox_dst: &str,
    quota_bytes: u64,
) -> Result<String> {
    let src_meta = validate_host_cp_in_source(host_src)?;
    let is_dir = src_meta.file_type().is_dir();

    let (sbx_path, rel) = workspace_rel_path(sandbox_dst)?;
    let dst_host = resolve_confined_in_workspace(&layout.workspace_dir(), &rel, true, true)?;
    let rel_prefix = rel_to_str(&rel)?;

    if is_dir {
        let (added_bytes, replaced_bytes) =
            validate_confined_tree_in(host_src, &dst_host, &rel_prefix)?;
        layout.check_quota_for_write(added_bytes.saturating_sub(replaced_bytes), quota_bytes)?;
        copy_confined_tree_in(host_src, &dst_host, &rel_prefix)?;
    } else {
        let existing_len = match fs::symlink_metadata(&dst_host) {
            Ok(m) if m.file_type().is_file() => m.len(),
            Ok(m) if m.file_type().is_symlink() => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!(
                        "refusing to overwrite destination symlink '{}'",
                        dst_host.display()
                    ),
                ));
            }
            Ok(_) => {
                return Err(SandboxError::invalid_arg(format!(
                    "destination '{}' is not a regular file",
                    dst_host.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(SandboxError::io(dst_host.display(), e)),
        };
        layout.check_quota_for_write(src_meta.len().saturating_sub(existing_len), quota_bytes)?;
        copy_regular_file_nofollow_dst(host_src, &dst_host)?;
    }
    Ok(sbx_path)
}

pub fn fs_cp_out(
    layout: &SandboxLayout,
    sandbox_src: &str,
    host_dst: &Path,
) -> Result<String> {
    let (sbx_path, rel) = workspace_rel_path(sandbox_src)?;
    let ws_root = layout.workspace_dir();
    let src_host = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;

    let meta = fs::symlink_metadata(&src_host)?;
    if meta.file_type().is_dir() {
        copy_confined_tree_out(&ws_root, &rel, &src_host, host_dst)?;
    } else {
        if let Some(parent) = host_dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut src_file = open_confined_regular_file(&ws_root, &rel)?;
        let mut dst_file = fs::File::create(host_dst)?;
        std::io::copy(&mut src_file, &mut dst_file)?;
    }
    Ok(sbx_path)
}

fn ensure_non_symlink_dir(dst: &Path) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!("refusing to follow destination symlink '{}'", dst.display()),
        )),
        Ok(m) if m.file_type().is_dir() => Ok(()),
        Ok(_) => Err(SandboxError::invalid_arg(format!(
            "destination '{}' exists and is not a directory",
            dst.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(dst)?;
            Ok(())
        }
        Err(e) => Err(SandboxError::io(dst.display(), e)),
    }
}

/// Pre-validates all symlinks and destination types before copying any bytes in `fs_cp_in`,
/// returning `(added_bytes, replaced_bytes)` so quota checks never double-count overwrites.
fn validate_confined_tree_in(src: &Path, dst: &Path, rel_prefix: &str) -> Result<(u64, u64)> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!("refusing to follow destination symlink '{}'", dst.display()),
            ));
        }
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(SandboxError::invalid_arg(format!(
                "destination '{}' exists and is not a directory",
                dst.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(SandboxError::io(dst.display(), e)),
    }
    let mut added = 0u64;
    let mut replaced = 0u64;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let sp = entry.path();
        let fname = entry.file_name();
        let dp = dst.join(&fname);
        let child_rel = if rel_prefix.is_empty() {
            fname.to_string_lossy().into_owned()
        } else {
            format!("{rel_prefix}/{}", fname.to_string_lossy())
        };
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            let (sub_add, sub_rep) = validate_confined_tree_in(&sp, &dp, &child_rel)?;
            added = added.saturating_add(sub_add);
            replaced = replaced.saturating_add(sub_rep);
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?;
            let target_str = target.to_str().ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("non-UTF-8 symlink target in '{}'", sp.display()),
                )
            })?;
            validate_safe_symlink_target(&child_rel, target_str)?;
            if let Ok(dm) = fs::symlink_metadata(&dp) {
                if dm.file_type().is_dir() {
                    return Err(SandboxError::invalid_arg(format!(
                        "cannot overwrite existing directory '{}' with a symlink",
                        dp.display()
                    )));
                }
                if dm.file_type().is_file() {
                    replaced = replaced.saturating_add(dm.len());
                }
            }
        } else if meta.file_type().is_file() {
            match fs::symlink_metadata(&dp) {
                Ok(dm) if dm.file_type().is_symlink() => {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!(
                            "refusing to overwrite destination symlink '{}'",
                            dp.display()
                        ),
                    ));
                }
                Ok(dm) if !dm.file_type().is_file() => {
                    return Err(SandboxError::invalid_arg(format!(
                        "destination '{}' is not a regular file",
                        dp.display()
                    )));
                }
                Ok(dm) => {
                    replaced = replaced.saturating_add(dm.len());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(SandboxError::io(dp.display(), e)),
            }
            added = added.saturating_add(meta.len());
        }
    }
    Ok((added, replaced))
}

fn copy_confined_tree_in(src: &Path, dst: &Path, rel_prefix: &str) -> Result<()> {
    ensure_non_symlink_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let sp = entry.path();
        let fname = entry.file_name();
        let dp = dst.join(&fname);
        let child_rel = if rel_prefix.is_empty() {
            fname.to_string_lossy().into_owned()
        } else {
            format!("{rel_prefix}/{}", fname.to_string_lossy())
        };
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            copy_confined_tree_in(&sp, &dp, &child_rel)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?;
            let target_str = target.to_str().ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("non-UTF-8 symlink target in '{}'", sp.display()),
                )
            })?;
            validate_safe_symlink_target(&child_rel, target_str)?;
            if let Ok(dm) = fs::symlink_metadata(&dp) {
                if dm.file_type().is_dir() {
                    force_remove_dir_all(&dp)?;
                } else {
                    fs::remove_file(&dp)?;
                }
            }
            symlink(target, &dp)?;
        } else if meta.file_type().is_file() {
            copy_regular_file_nofollow_dst(&sp, &dp)?;
        }
    }
    Ok(())
}

fn copy_confined_tree_out(ws_root: &Path, base_rel: &Path, src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    #[cfg(target_os = "linux")]
    let (_dir_fd, dir_read_path) = {
        let _ = src;
        open_confined_dir(ws_root, base_rel)?
    };
    #[cfg(not(target_os = "linux"))]
    let dir_read_path = src.to_path_buf();

    for entry in fs::read_dir(&dir_read_path)? {
        let entry = entry?;
        let sp = entry.path();
        let fname = entry.file_name();
        let child_rel = base_rel.join(&fname);
        let dp = dst.join(&fname);
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_symlink() {
            // Use component-wise confined resolution instead of `fs::canonicalize` so escaping
            // symlinks always fail with `PathEscapeDenied` and never act as a host existence oracle.
            // Dangling in-workspace symlinks (`FileNotFound`) are skipped cleanly rather than
            // aborting directory export.
            match resolve_confined_in_workspace(ws_root, &child_rel, false, false) {
                Ok(resolved) => {
                    if fs::symlink_metadata(&resolved)
                        .ok()
                        .is_some_and(|m| m.file_type().is_file())
                    {
                        let mut src_file = open_confined_regular_file(ws_root, &child_rel)?;
                        let mut dst_file = fs::File::create(&dp)?;
                        std::io::copy(&mut src_file, &mut dst_file)?;
                    }
                }
                Err(e) if e.code == ErrorCode::FileNotFound => {}
                Err(e) => return Err(e),
            }
        } else if meta.file_type().is_dir() {
            copy_confined_tree_out(ws_root, &child_rel, &sp, &dp)?;
        } else if meta.file_type().is_file() {
            let mut src_file = open_confined_regular_file(ws_root, &child_rel)?;
            let mut dst_file = fs::File::create(&dp)?;
            std::io::copy(&mut src_file, &mut dst_file)?;
        }
    }
    Ok(())
}

/// Host-confined atomic patch (`search_replace` or strict `unified_diff`) for plain workspaces.
pub fn fs_patch(
    layout: &SandboxLayout,
    path: &str,
    spec: &FsPatchSpec,
    dry_run: bool,
    quota_bytes: u64,
) -> Result<FsPatchOutput> {
    let (sbx_path, rel) = workspace_rel_path(path)?;
    if rel.as_os_str().is_empty() {
        return Err(SandboxError::invalid_arg(
            "cannot `fs patch` directory '/workspace'",
        ));
    }
    let ws_root = layout.workspace_dir();
    let file = open_confined_regular_file(&ws_root, &rel)?;
    let meta = file.metadata()?;
    let existing_mode = meta.permissions().mode() & 0o0777;
    if meta.len() > MAX_FS_PATCH_BYTES as u64 {
        return Err(SandboxError::invalid_arg(format!(
            "file '{sbx_path}' ({} bytes) exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)",
            meta.len()
        )));
    }
    let mut raw = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take((MAX_FS_PATCH_BYTES as u64) + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_FS_PATCH_BYTES {
        return Err(SandboxError::invalid_arg(format!(
            "file '{sbx_path}' exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)"
        )));
    }
    let original = String::from_utf8(raw).map_err(|_| {
        SandboxError::invalid_arg(format!(
            "cannot patch non-UTF-8 binary file '{sbx_path}'"
        ))
    })?;
    let bytes_before = original.len();
    let res = apply_workspace_patch(&original, spec)?;
    let bytes_after = res.updated.len();

    if !dry_run {
        let delta = (bytes_after as u64).saturating_sub(bytes_before as u64);
        layout.check_quota_for_write(delta, quota_bytes)?;
        #[cfg(target_os = "linux")]
        {
            let parent_rel = rel.parent().unwrap_or(Path::new(""));
            let (_parent_fd, confined_parent) = open_confined_dir(&ws_root, parent_rel)?;
            let leaf = rel
                .file_name()
                .ok_or_else(|| SandboxError::invalid_arg("target file path missing filename"))?;
            let target = confined_parent.join(leaf);
            crate::storage::atomic_write_file(
                &target,
                res.updated.as_bytes(),
                Some(existing_mode | 0o600),
                true,
            )?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let target = resolve_confined_in_workspace(&ws_root, &rel, false, false)?;
            crate::storage::atomic_write_file(
                &target,
                res.updated.as_bytes(),
                Some(existing_mode | 0o600),
                true,
            )?;
        }
    }

    Ok(FsPatchOutput {
        path: sbx_path,
        applied: !dry_run,
        dry_run,
        hunks_applied: res.hunks_applied,
        replacements: res.replacements,
        bytes_before,
        bytes_after,
        lines_added: res.lines_added,
        lines_removed: res.lines_removed,
        diff_preview: res.diff_preview,
    })
}

const MAX_WALK_DEPTH: usize = 256;

/// Walks a confined workspace subtree iteratively in deterministic sorted order without following
/// symlinks outside `/workspace`, streaming entries to `visitor` so callers can stop early on
/// result caps, byte budgets, or deadlines without materializing the entire workspace tree in RAM.
/// Returning `Ok(false)` from `visitor` halts traversal immediately.
fn visit_confined_plain_entries<F>(
    ws_root: &Path,
    base_rel: &Path,
    include_dirs: bool,
    mut visitor: F,
) -> Result<()>
where
    F: FnMut(&str, &Path, &str, u64) -> Result<bool>,
{
    let start_host = resolve_confined_in_workspace(ws_root, base_rel, false, false)?;
    let start_meta = fs::symlink_metadata(&start_host)?;
    if !start_meta.file_type().is_dir() {
        let rel_s = rel_to_str(base_rel)?;
        let kind = if start_meta.file_type().is_symlink() {
            "symlink"
        } else {
            "file"
        };
        let size = if start_meta.file_type().is_file() {
            start_meta.len()
        } else {
            0
        };
        let _ = visitor(&rel_s, base_rel, kind, size)?;
        return Ok(());
    }

    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(base_rel.to_path_buf(), start_host, 0)];
    while let Some((cur_rel, cur_host, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        #[cfg(target_os = "linux")]
        let (_dir_fd, read_path) = {
            let _ = &cur_host;
            match open_confined_dir(ws_root, &cur_rel) {
                Ok(pair) => pair,
                Err(e) if e.code == ErrorCode::FileNotFound => continue,
                Err(e) => return Err(e),
            }
        };
        #[cfg(not(target_os = "linux"))]
        let read_path = cur_host;

        let rd = match fs::read_dir(&read_path) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let mut dir_children: Vec<(OsString, PathBuf)> = Vec::new();
        for entry in rd {
            let Ok(entry) = entry else { continue };
            let fname = entry.file_name();
            if fname.to_string_lossy().starts_with(".rsbx_") {
                continue;
            }
            dir_children.push((fname, entry.path()));
        }
        dir_children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs = Vec::new();
        for (fname, child_host) in dir_children {
            let child_rel = cur_rel.join(&fname);
            let meta = match fs::symlink_metadata(&child_host) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let rel_str = match rel_to_str(&child_rel) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                if include_dirs && !visitor(&rel_str, &child_rel, "dir", 0)? {
                    return Ok(());
                }
                subdirs.push((child_rel, child_host, depth + 1));
            } else if ft.is_file() {
                if !visitor(&rel_str, &child_rel, "file", meta.len())? {
                    return Ok(());
                }
            } else if ft.is_symlink() {
                // Never follow symlinks when scanning trees; surface safe in-workspace links only.
                if let Ok(target) = fs::read_link(&child_host)
                    && let Some(t_str) = target.to_str()
                    && validate_safe_symlink_target(&rel_str, t_str).is_ok()
                    && !visitor(&rel_str, &child_rel, "symlink", 0)?
                {
                    return Ok(());
                }
            }
        }
        // Push in reverse so pop yields lexicographical order.
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(())
}

/// Host-confined glob over a plain workspace.
pub fn fs_glob(layout: &SandboxLayout, opts: &FsGlobOptions) -> Result<FsGlobOutput> {
    let base_raw = opts.base_path.as_deref().unwrap_or("/workspace");
    let (base_sbx, base_rel) = workspace_rel_path(base_raw)?;
    let matcher = compile_glob_matcher(&opts.pattern)?;
    let max_results = opts.max_results.clamp(1, MAX_GLOB_RESULTS);
    let base_prefix = rel_to_str(&base_rel)?;
    let prefix_slash = if base_prefix.is_empty() {
        String::new()
    } else {
        format!("{base_prefix}/")
    };

    let mut entries = Vec::new();
    let mut truncated = false;
    visit_confined_plain_entries(
        &layout.workspace_dir(),
        &base_rel,
        opts.include_dirs,
        |rel_str, _rel_buf, kind, size| {
            let match_target = if prefix_slash.is_empty() {
                rel_str
            } else {
                rel_str.strip_prefix(&prefix_slash).unwrap_or(rel_str)
            };
            if matcher.is_match(match_target) || matcher.is_match(rel_str) {
                if entries.len() >= max_results {
                    truncated = true;
                    return Ok(false);
                }
                entries.push(FsGlobEntry {
                    path: format!("/workspace/{rel_str}"),
                    kind: kind.to_string(),
                    size,
                });
            }
            Ok(true)
        },
    )?;
    Ok(FsGlobOutput {
        base_path: base_sbx,
        pattern: opts.pattern.clone(),
        entries,
        truncated,
    })
}

/// Host-confined regex / fixed-string grep over a plain workspace.
pub fn fs_grep(layout: &SandboxLayout, opts: &FsGrepOptions) -> Result<FsGrepOutput> {
    let base_raw = opts.base_path.as_deref().unwrap_or("/workspace");
    let (base_sbx, base_rel) = workspace_rel_path(base_raw)?;
    let regex = compile_grep_regex(opts)?;
    let glob_matcher = match opts.glob.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(g) => Some(compile_glob_matcher(g)?),
        None => None,
    };
    let max_matches = opts.max_matches.clamp(1, MAX_GREP_MATCHES);
    let max_file_bytes = opts.max_file_bytes.clamp(1, MAX_GREP_FILE_BYTES);
    let base_prefix = rel_to_str(&base_rel)?;
    let prefix_slash = if base_prefix.is_empty() {
        String::new()
    } else {
        format!("{base_prefix}/")
    };
    let ws_root = layout.workspace_dir();
    let deadline = Instant::now() + MAX_GREP_DURATION;

    let mut matches: Vec<FsGrepMatch> = Vec::new();
    let mut files_scanned = 0usize;
    let mut bytes_scanned = 0usize;
    let mut truncated = false;

    visit_confined_plain_entries(&ws_root, &base_rel, false, |rel_str, rel_buf, kind, size| {
        if Instant::now() >= deadline || bytes_scanned >= MAX_GREP_TOTAL_SCAN_BYTES {
            truncated = true;
            return Ok(false);
        }
        if kind != "file" || size > max_file_bytes as u64 {
            return Ok(true);
        }
        let rel_under_base = if prefix_slash.is_empty() {
            rel_str
        } else {
            rel_str.strip_prefix(&prefix_slash).unwrap_or(rel_str)
        };
        if !crate::storage::patch::matches_grep_glob_filter(
            glob_matcher.as_ref(),
            rel_str,
            rel_under_base,
        ) {
            return Ok(true);
        }

        let remaining_budget = MAX_GREP_TOTAL_SCAN_BYTES.saturating_sub(bytes_scanned);
        if remaining_budget == 0 {
            truncated = true;
            return Ok(false);
        }
        let Ok(file) = open_confined_regular_file(&ws_root, rel_buf) else {
            return Ok(true);
        };
        let read_cap = max_file_bytes.min(remaining_budget);
        let mut buf = Vec::with_capacity((size as usize).min(read_cap).min(64 * 1024));
        if file.take((read_cap as u64) + 1).read_to_end(&mut buf).is_err() {
            return Ok(true);
        }
        if buf.len() > read_cap {
            // Charge consumed budget so remaining files cannot bypass MAX_GREP_TOTAL_SCAN_BYTES.
            bytes_scanned = bytes_scanned.saturating_add(read_cap);
            truncated = true;
            return Ok(bytes_scanned < MAX_GREP_TOTAL_SCAN_BYTES);
        }
        files_scanned += 1;
        bytes_scanned = bytes_scanned.saturating_add(buf.len());

        let sbx_path = format!("/workspace/{rel_str}");
        if grep_text_bytes(
            &sbx_path,
            &buf,
            &regex,
            opts.context_before,
            opts.context_after,
            max_matches,
            &mut matches,
        ) {
            truncated = true;
            return Ok(false);
        }
        Ok(true)
    })?;

    Ok(FsGrepOutput {
        base_path: base_sbx,
        pattern: opts.pattern.clone(),
        matches,
        files_scanned,
        bytes_scanned,
        truncated,
    })
}
