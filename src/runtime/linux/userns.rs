use crate::error::{ErrorCode, Result, SandboxError};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{getegid, geteuid};
use std::fs;

pub fn enter_sandbox_namespaces(isolate_network: bool) -> Result<()> {
    let (host_uid, host_gid) = (geteuid().as_raw(), getegid().as_raw());
    let mut flags = CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWIPC;
    if isolate_network {
        flags |= CloneFlags::CLONE_NEWNET;
    }
    unshare(flags).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("unshare({flags:?}) failed (ensure unprivileged user namespaces are enabled): {e}"),
        )
    })?;

    let uid_map = format!("0 {host_uid} 1\n");
    let gid_map = format!("0 {host_gid} 1\n");
    for (path, content) in [
        ("/proc/self/setgroups", "deny"),
        ("/proc/self/uid_map", uid_map.as_str()),
        ("/proc/self/gid_map", gid_map.as_str()),
    ] {
        fs::write(path, content).map_err(|e| {
            SandboxError::new(ErrorCode::IsolationFailed, format!("failed to write {path}: {e}"))
        })?;
    }
    Ok(())
}
