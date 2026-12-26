use crate::config::{DataMountSpec, MountAccessMode};
use crate::error::{ErrorCode, Result, SandboxError};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};

fn ll_err(ctx: &str, e: impl std::fmt::Display) -> SandboxError {
    SandboxError::new(ErrorCode::IsolationFailed, format!("landlock {ctx} failed: {e}"))
}

/// Applies Linux Landlock LSM filesystem confinement inside the sandbox (excluding `/proc` and `/sys`).
/// When `lock_system_trees` is true (i.e. `writable_rootfs && (cli_bound || allow_cmds)`),
/// `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc` system entries (`/etc/ssl`, dynamic linker
/// files), and any `extra_locked_paths` (top-level custom `PATH` / sealed CLI parent trees)
/// are excluded from `full_rw` so Landlock reinforces the read-only bind locks.
pub fn apply_landlock(
    writable_rootfs: bool,
    lock_system_trees: bool,
    extra_locked_paths: &[String],
    data_mounts: &[DataMountSpec],
) -> Result<bool> {
    let abi = ABI::V4;
    let read_exec = AccessFs::Execute | AccessFs::ReadFile | AccessFs::ReadDir;
    let full_rw = AccessFs::from_all(abi);
    let file_rw = full_rw & (AccessFs::Execute | AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate);
    let rw_noexec = full_rw & !AccessFs::Execute;
    let file_rw_noexec = file_rw & !AccessFs::Execute;

    let mut created = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(full_rw)
        .map_err(|e| ll_err("ruleset handle_access", e))?
        .create()
        .map_err(|e| ll_err("ruleset create", e))?;

    let root_fd = PathFd::new("/").map_err(|e| ll_err("PathFd('/')", e))?;
    created = created.add_rule(PathBeneath::new(root_fd, read_exec)).map_err(|e| ll_err("add_rule('/')", e))?;

    for rw_path in ["/workspace", "/tmp", "/dev"] {
        if std::fs::metadata(rw_path).is_ok_and(|m| m.is_dir())
            && let Ok(fd) = PathFd::new(rw_path)
        {
            created = created
                .add_rule(PathBeneath::new(fd, full_rw))
                .map_err(|e| ll_err(&format!("add_rule('{rw_path}')"), e))?;
        }
    }

    if writable_rootfs && let Ok(entries) = std::fs::read_dir("/") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else { continue };
            if matches!(name_str, "proc" | "sys" | "data" | "workspace" | "tmp" | "dev") {
                continue;
            }
            if lock_system_trees
                && (matches!(name_str, "usr" | "bin" | "sbin" | "lib" | "lib64" | "etc")
                    || extra_locked_paths.iter().any(|p| p == name_str))
            {
                if name_str == "etc" && let Ok(etc_entries) = std::fs::read_dir("/etc") {
                    for etc_ent in etc_entries.flatten() {
                        let ename = etc_ent.file_name();
                        let Some(estr) = ename.to_str() else { continue };
                        if estr == "ssl"
                            || estr == "ld.so.preload"
                            || estr == "ld.so.cache"
                            || estr == "ld.so.conf"
                            || estr == "ld.so.conf.d"
                            || (estr.starts_with("ld-musl-") && estr.ends_with(".path"))
                            || extra_locked_paths.iter().any(|p| p.strip_prefix("etc/") == Some(estr))
                        {
                            continue;
                        }
                        let epath = etc_ent.path();
                        let Ok(emeta) = std::fs::symlink_metadata(&epath) else { continue };
                        let eaccess = if emeta.file_type().is_dir() {
                            full_rw
                        } else if emeta.file_type().is_file() {
                            file_rw
                        } else {
                            continue;
                        };
                        if let Ok(fd) = PathFd::new(&epath) {
                            created = created
                                .add_rule(PathBeneath::new(fd, eaccess))
                                .map_err(|e| ll_err(&format!("add_rule('{}')", epath.display()), e))?;
                        }
                    }
                }
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            let access = if meta.file_type().is_dir() {
                full_rw
            } else if meta.file_type().is_file() {
                file_rw
            } else {
                continue;
            };
            if let Ok(fd) = PathFd::new(&path) {
                created = created
                    .add_rule(PathBeneath::new(fd, access))
                    .map_err(|e| ll_err(&format!("add_rule('{}')", path.display()), e))?;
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
                if dm.allow_exec { file_rw } else { file_rw_noexec }
            } else {
                continue;
            };
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| ll_err(&format!("add_rule('{}')", dm.target), e))?;
        }
    }

    let status = created.restrict_self().map_err(|e| ll_err("restrict_self", e))?;
    Ok(status.ruleset != RulesetStatus::NotEnforced)
}
