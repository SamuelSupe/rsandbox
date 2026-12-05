use crate::error::{ErrorCode, Result, SandboxError};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{ getegid, geteuid };
use std::fs;

pub fn enter_sandbox_namespaces(isolate_network: bool) -> Result<()> {
    let host_uid = geteuid().as_raw();
    let host_gid = getegid().as_raw();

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

    // Required since Linux 3.19 before writing gid_map in an unprivileged user namespace
    fs::write("/proc/self/setgroups", b"deny").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("failed to write 'deny' to /proc/self/setgroups: {e}"),
        )
    })?;

    fs::write("/proc/self/uid_map", format!("0 {host_uid} 1\n")).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("failed to write /proc/self/uid_map: {e}"),
        )
    })?;

    fs::write("/proc/self/gid_map", format!("0 {host_gid} 1\n")).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("failed to write /proc/self/gid_map: {e}"),
        )
    })?;

    Ok(())
}
