use crate::config::{DataMountSpec, MountAccessMode};
use crate::error::{ErrorCode, Result, SandboxError};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};

/// Applies Linux Landlock LSM filesystem confinement inside the sandbox (enforced on Linux 5.13+,
/// degrading gracefully on kernels without Landlock via `CompatLevel::BestEffort`).
/// Even when `writable_rootfs` is enabled, Landlock remains active and deliberately excludes
/// `/proc` and `/sys` from write grants so cross-process `/proc/<pid>/mem` writes remain blocked.
///
/// Returns `Ok(true)` if Landlock was enforced, `Ok(false)` if the host kernel lacks Landlock
/// support, and `Err(IsolationFailed)` if a Landlock-capable kernel failed to restrict the process.
pub fn apply_landlock(writable_rootfs: bool, data_mounts: &[DataMountSpec]) -> Result<bool> {
    let abi = ABI::V4;
    let read_exec = AccessFs::Execute | AccessFs::ReadFile | AccessFs::ReadDir;
    let full_rw = AccessFs::from_all(abi);
    // File-compatible rights only (Linux landlock_add_rule returns EINVAL if directory-only
    // rights such as ReadDir/MakeReg/RemoveFile are attached to a non-directory FD).
    let file_rw =
        full_rw & (AccessFs::Execute | AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate);
    let rw_noexec = full_rw & !AccessFs::Execute;
    let file_rw_noexec = file_rw & !AccessFs::Execute;

    let ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(full_rw)
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("landlock ruleset handle_access failed: {e}"),
            )
        })?;
    let mut created = ruleset.create().map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("landlock ruleset create failed: {e}"),
        )
    })?;

    let root_fd = PathFd::new("/").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("landlock PathFd('/') failed: {e}"),
        )
    })?;
    created = created
        .add_rule(PathBeneath::new(root_fd, read_exec))
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("landlock add_rule('/') failed: {e}"),
            )
        })?;

    // Deliberately exclude `/proc` and `/sys` from `full_rw` so cross-process `/proc/<pid>/mem`
    // writes are blocked in BOTH read-only and `--writable-rootfs` modes.
    for rw_path in ["/workspace", "/tmp", "/dev"] {
        if let Ok(meta) = std::fs::metadata(rw_path)
            && meta.is_dir()
            && let Ok(fd) = PathFd::new(rw_path)
        {
            created = created
                .add_rule(PathBeneath::new(fd, full_rw))
                .map_err(|e| {
                    SandboxError::new(
                        ErrorCode::IsolationFailed,
                        format!("landlock add_rule('{rw_path}') failed: {e}"),
                    )
                })?;
        }
    }

    if writable_rootfs && let Ok(entries) = std::fs::read_dir("/") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if matches!(name_str, "proc" | "sys" | "data" | "workspace" | "tmp" | "dev") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            // Skip symlinks (their targets are covered by the target directory's rule in `/`)
            // and apply file-compatible rights to regular files so `landlock_add_rule` never
            // fails with EINVAL and disables Landlock confinement.
            let access = if ft.is_dir() {
                full_rw
            } else if ft.is_file() {
                file_rw
            } else {
                continue;
            };
            if let Ok(fd) = PathFd::new(&path) {
                created = created
                    .add_rule(PathBeneath::new(fd, access))
                    .map_err(|e| {
                        SandboxError::new(
                            ErrorCode::IsolationFailed,
                            format!("landlock add_rule('{}') failed: {e}", path.display()),
                        )
                    })?;
            }
        }
    }

    for dm in data_mounts {
        if dm.mode == MountAccessMode::Rw
            && let Ok(meta) = std::fs::metadata(&dm.target)
            && let Ok(fd) = PathFd::new(&dm.target)
        {
            let access = if meta.is_dir() {
                if dm.allow_exec { full_rw } else { rw_noexec }
            } else if meta.is_file() {
                if dm.allow_exec {
                    file_rw
                } else {
                    file_rw_noexec
                }
            } else {
                continue;
            };
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| {
                    SandboxError::new(
                        ErrorCode::IsolationFailed,
                        format!("landlock add_rule('{}') failed: {e}", dm.target),
                    )
                })?;
        }
    }

    let status = created.restrict_self().map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("landlock restrict_self failed: {e}"),
        )
    })?;
    Ok(status.ruleset != RulesetStatus::NotEnforced)
}
