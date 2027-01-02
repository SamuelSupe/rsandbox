//! Unified confined filesystem I/O helpers shared across storage modules (`ST-03`, `ST-07`, `ST-11`).
//!
//! Consolidates relative symlink component expansion, `O_NOFOLLOW`/`O_NONBLOCK` regular-file opening
//! with `O_PATH`+`fchmod` restricted-mode lifting on Linux, and RAII directory permission restoration.

use crate::error::{Result, SandboxError};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) enum WorkComp {
    Normal(OsString),
    Parent,
}

/// Validates that `target` is a relative path and prepends its normalized components onto `worklist`.
pub(crate) fn expand_relative_symlink_components(
    target: &Path,
    worklist: &mut VecDeque<WorkComp>,
    abs_err_msg: &str,
    escape_err_msg: &str,
) -> Result<()> {
    if target.is_absolute() {
        return Err(SandboxError::path_escape(abs_err_msg));
    }
    let mut expanded = Vec::new();
    for c in target.components() {
        match c {
            Component::CurDir => {}
            Component::Normal(s) => expanded.push(WorkComp::Normal(s.to_os_string())),
            Component::ParentDir => expanded.push(WorkComp::Parent),
            _ => return Err(SandboxError::path_escape(escape_err_msg)),
        }
    }
    for x in expanded.into_iter().rev() {
        worklist.push_front(x);
    }
    Ok(())
}

/// RAII guard restoring temporarily lifted permissions on files or directories in LIFO order.
/// Uses `fchmod(fd)` on Linux when FDs are recorded, preventing path-swap TOCTOU.
pub(crate) struct ModeRestoreGuard {
    #[cfg(target_os = "linux")]
    fds: Vec<(fs::File, u32)>,
    paths: Vec<(PathBuf, u32)>,
}

impl ModeRestoreGuard {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            fds: Vec::new(),
            paths: Vec::new(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn push_fd(&mut self, file: fs::File, orig_mode: u32) {
        self.fds.push((file, orig_mode));
    }

    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(crate) fn push_path(&mut self, path: PathBuf, orig_mode: u32) {
        self.paths.push((path, orig_mode));
    }

    pub(crate) fn temp_chmod_dir_path(&mut self, dir: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(dir) else { return false };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        let orig = meta.permissions().mode() & 0o7777;
        if (orig & 0o700) == 0o700 {
            return false;
        }
        if fs::set_permissions(dir, fs::Permissions::from_mode(orig | 0o700)).is_ok() {
            self.paths.push((dir.to_path_buf(), orig));
            true
        } else {
            false
        }
    }

    pub(crate) fn temp_chmod_file_path(&mut self, file: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(file) else { return false };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
        let orig = meta.permissions().mode() & 0o7777;
        if (orig & 0o400) == 0o400 {
            return false;
        }
        if fs::set_permissions(file, fs::Permissions::from_mode(orig | 0o400)).is_ok() {
            self.paths.push((file.to_path_buf(), orig));
            true
        } else {
            false
        }
    }
}

impl Drop for ModeRestoreGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            for (f, orig) in self.fds.drain(..).rev() {
                let _ = unsafe { libc::fchmod(f.as_raw_fd(), orig as libc::mode_t) };
            }
        }
        for (p, orig) in self.paths.drain(..).rev() {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(orig));
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn readlinkat_path(dir_fd: libc::c_int, cname: &std::ffi::CStr) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = unsafe {
            libc::readlinkat(dir_fd, cname.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len())
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(PathBuf::from(OsString::from_vec(buf)));
        }
        if buf.len() >= 64 * 1024 {
            return Err(SandboxError::invalid_arg("symlink target exceeds 64 KiB"));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn readlinkat_string(dir_fd: libc::c_int, cname: &std::ffi::CStr) -> Result<String> {
    Ok(readlinkat_path(dir_fd, cname)?.to_string_lossy().into_owned())
}

/// Opens a regular file relative to `dir_fd` using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
/// If opening fails with `EACCES` on a mode-`0000` regular file, pins the exact inode via
/// `O_PATH | O_NOFOLLOW`, temporarily lifts `0o400`, opens via `/proc/self/fd/<pfd>`, and
/// restores the original mode via `fchmod(fd)` before returning.
#[cfg(target_os = "linux")]
pub(crate) fn open_regular_file_at_lifting_mode(
    dir_fd: libc::c_int,
    cname: &std::ffi::CStr,
    label: &str,
) -> Result<fs::File> {
    use std::ffi::CString;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let fd = unsafe {
        libc::openat(
            dir_fd,
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        let f = unsafe { fs::File::from_raw_fd(fd) };
        if !f.metadata()?.file_type().is_file() {
            return Err(SandboxError::invalid_arg(format!("path '{label}' is not a regular file")));
        }
        return Ok(f);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ELOOP) => {
            return Err(SandboxError::path_escape(format!("refusing to follow symlink for '{label}'")));
        }
        Some(libc::ENOENT) => {
            return Err(SandboxError::not_found(format!("file '{label}' not found")));
        }
        Some(libc::EACCES) => {}
        _ => return Err(SandboxError::io(label, err)),
    }

    let pfd = unsafe {
        libc::openat(dir_fd, cname.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    };
    if pfd < 0 {
        let e2 = std::io::Error::last_os_error();
        return Err(match e2.raw_os_error() {
            Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow symlink for '{label}'")),
            Some(libc::ENOENT) => SandboxError::not_found(format!("file '{label}' not found")),
            _ => SandboxError::io(label, e2),
        });
    }
    let pfile = unsafe { fs::File::from_raw_fd(pfd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(pfile.as_raw_fd(), &mut st) } != 0 {
        return Err(SandboxError::io(label, std::io::Error::last_os_error()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SandboxError::invalid_arg(format!("path '{label}' is not a regular file")));
    }
    let orig_mode = (st.st_mode as u32) & 0o7777;
    if (orig_mode & 0o400) != 0 {
        return Err(SandboxError::io(label, err));
    }
    crate::image::linux_chmod_opath_fd(pfile.as_raw_fd(), orig_mode | 0o400)?;
    let proc_fd = CString::new(format!("/proc/self/fd/{}", pfile.as_raw_fd()))
        .map_err(|_| SandboxError::invalid_arg("NUL in fd path"))?;
    let rfd = unsafe { libc::open(proc_fd.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if rfd < 0 {
        let e2 = std::io::Error::last_os_error();
        let _ = crate::image::linux_chmod_opath_fd(pfile.as_raw_fd(), orig_mode);
        return Err(SandboxError::io(label, e2));
    }
    let f = unsafe { fs::File::from_raw_fd(rfd) };
    let _ = unsafe { libc::fchmod(f.as_raw_fd(), orig_mode as libc::mode_t) };
    if !f.metadata()?.file_type().is_file() {
        return Err(SandboxError::invalid_arg(format!("path '{label}' is not a regular file")));
    }
    Ok(f)
}

/// Opens a regular file strictly beneath `root` without following any symlink (intermediate or leaf),
/// temporarily lifting `< 0o500` ancestor directories and `< 0o400` leaf files on demand and restoring
/// every lifted mode before returning. When `lift_lock` is provided, concurrent callers serialize
/// only on the rare `EACCES` lift path so parallel threads never race restoring the same directory.
pub(crate) fn open_confined_regular_file_lifting_mode(
    root: &Path,
    rel: &Path,
    lift_lock: Option<&std::sync::Mutex<()>>,
) -> Result<fs::File> {
    let label = format!("/workspace/{}", rel.display());
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        // Fast path: try direct no-lift traversal with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
        let comps: Vec<&std::ffi::OsStr> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                Component::CurDir => None,
                _ => Some(std::ffi::OsStr::new("..")),
            })
            .collect();
        if comps.is_empty() || comps.iter().any(|c| *c == "..") {
            return Err(SandboxError::path_escape(format!("unsafe workspace relative path '{}'", rel.display())));
        }
        let try_open_direct = || -> std::result::Result<fs::File, Option<i32>> {
            let mut dir_f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(root)
                .map_err(|e| e.raw_os_error())?;
            let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            for seg in &comps[..comps.len() - 1] {
                let cseg = CString::new(seg.as_bytes()).map_err(|_| None)?;
                let fd = unsafe { libc::openat(dir_f.as_raw_fd(), cseg.as_ptr(), dir_flags) };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error().raw_os_error());
                }
                dir_f = unsafe { fs::File::from_raw_fd(fd) };
            }
            let c_leaf = CString::new(comps[comps.len() - 1].as_bytes()).map_err(|_| None)?;
            let fd = unsafe {
                libc::openat(
                    dir_f.as_raw_fd(),
                    c_leaf.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().raw_os_error());
            }
            Ok(unsafe { fs::File::from_raw_fd(fd) })
        };

        match try_open_direct() {
            Ok(f) => {
                if !f.metadata()?.file_type().is_file() {
                    return Err(SandboxError::invalid_arg(format!("path '{label}' is not a regular file")));
                }
                return Ok(f);
            }
            Err(Some(libc::ELOOP)) => {
                return Err(SandboxError::path_escape(format!("refusing to follow symlink for '{label}'")));
            }
            Err(Some(libc::ENOENT)) => {
                return Err(SandboxError::not_found(format!("file '{label}' not found")));
            }
            Err(Some(libc::EACCES)) => {}
            Err(Some(code)) => {
                return Err(SandboxError::io(&label, std::io::Error::from_raw_os_error(code)));
            }
            Err(None) => return Err(SandboxError::invalid_arg("path contains interior NUL")),
        }

        // Slow path: restricted (`0000`/`0100`/`0400`) ancestor or leaf. Serialize lifting if shared.
        let _guard_lock = lift_lock.map(crate::util::lock_unpoisoned);
        let mut restore = ModeRestoreGuard::new();
        let croot = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| SandboxError::invalid_arg("NUL byte in root path"))?;
        let (mut dir_f, root_orig) =
            crate::image::linux_open_dir_at_lifting_mode(libc::AT_FDCWD, &croot, 0o500, 0o500)?;
        if let Some(orig) = root_orig && let Ok(dup) = dir_f.try_clone() {
            restore.push_fd(dup, orig);
        }
        for seg in &comps[..comps.len() - 1] {
            let cseg = CString::new(seg.as_bytes())
                .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
            let (next_f, lifted) = crate::image::linux_open_dir_at_lifting_mode(
                dir_f.as_raw_fd(),
                &cseg,
                0o500,
                0o500,
            )
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => SandboxError::path_escape(format!("refusing to follow symlink for '{label}'")),
                Some(libc::ENOENT) => SandboxError::not_found(format!("file '{label}' not found")),
                _ => SandboxError::io(&label, e),
            })?;
            if let Some(orig) = lifted && let Ok(dup) = next_f.try_clone() {
                restore.push_fd(dup, orig);
            }
            dir_f = next_f;
        }
        let c_leaf = CString::new(comps[comps.len() - 1].as_bytes())
            .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
        let file = open_regular_file_at_lifting_mode(dir_f.as_raw_fd(), &c_leaf, &label)?;
        drop(restore);
        Ok(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        match crate::storage::fs_ops::open_confined_regular_file(root, rel) {
            Ok(f) => Ok(f),
            Err(first_err) if first_err.code == ErrorCode::IoError => {
                let _guard_lock = lift_lock.map(crate::util::lock_unpoisoned);
                let mut restore = ModeRestoreGuard::new();
                let mut cur = root.to_path_buf();
                let comps: Vec<_> = rel
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s),
                        _ => None,
                    })
                    .collect();
                if comps.is_empty() {
                    return Err(first_err);
                }
                for seg in &comps[..comps.len() - 1] {
                    cur.push(seg);
                    restore.temp_chmod_dir_path(&cur);
                }
                cur.push(comps[comps.len() - 1]);
                let meta = fs::symlink_metadata(&cur)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(first_err);
                }
                let _ = restore.temp_chmod_file_path(&cur);
                let res = crate::storage::fs_ops::open_regular_file_nofollow(&cur, &label);
                drop(restore);
                res
            }
            Err(e) => Err(e),
        }
    }
}

/// Opens a host regular file (no symlink follow, non-blocking) lifting `0o400` temporarily on `EACCES`.
pub(crate) fn open_host_regular_file_nofollow_lifting_mode(src: &Path) -> Result<fs::File> {
    let label = src.display().to_string();
    #[cfg(target_os = "linux")]
    {
        let csrc = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(src.as_os_str()))
            .map_err(|_| SandboxError::invalid_arg("path contains interior NUL"))?;
        open_regular_file_at_lifting_mode(libc::AT_FDCWD, &csrc, &label)
    }
    #[cfg(not(target_os = "linux"))]
    {
        match crate::storage::fs_ops::open_regular_file_nofollow(src, &label) {
            Ok(f) => Ok(f),
            Err(first_err) if first_err.code == ErrorCode::IoError => {
                let mut restore = ModeRestoreGuard::new();
                if !restore.temp_chmod_file_path(src) {
                    return Err(first_err);
                }
                let res = crate::storage::fs_ops::open_regular_file_nofollow(src, &label);
                drop(restore);
                res
            }
            Err(e) => Err(e),
        }
    }
}
