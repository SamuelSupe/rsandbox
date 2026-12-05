use crate::config::ResourceLimits;
use crate::error::{ErrorCode, Result, SandboxError};
use nix::sys::resource::{Resource, getrlimit, setrlimit};

const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_SET_SECUREBITS: libc::c_int = 28;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
const SECBIT_NOROOT: libc::c_ulong = 1 << 0;
const SECBIT_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn setrlimit_clamped(resource: Resource, requested: u64, name: &str, required: bool) -> Result<()> {
    let eff = match getrlimit(resource) {
        Ok((_, hard)) => requested.min(hard),
        Err(_) => requested,
    };
    if let Err(e) = setrlimit(resource, eff, eff)
        && required
    {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("setrlimit({name}) failed: {e}"),
        ));
    }
    Ok(())
}

pub fn apply_rlimits_caps_and_no_new_privs(limits: &ResourceLimits) -> Result<()> {
    // 1) Disable core dumps inside sandbox
    let _ = setrlimit(Resource::RLIMIT_CORE, 0, 0);

    // 2) Cap single file write size (clamped to current hard limit)
    setrlimit_clamped(
        Resource::RLIMIT_FSIZE,
        limits.max_file_size_bytes,
        "RLIMIT_FSIZE",
        true,
    )?;

    // 3) Cap open file descriptors (clamped to current hard limit)
    setrlimit_clamped(
        Resource::RLIMIT_NOFILE,
        limits.max_open_files,
        "RLIMIT_NOFILE",
        false,
    )?;

    // 4) Drop ALL capabilities from Ambient, Bounding, Effective, Permitted, and Inheritable sets
    //    and lock SECBIT_NOROOT so UID 0 inside userns does not regain CAP_NET_BIND_SERVICE etc. across execve.
    drop_all_capabilities()?;

    // 5) Lock `PR_SET_NO_NEW_PRIVS` (required before installing unprivileged Seccomp-BPF filter)
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!(
                "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }

    Ok(())
}

/// Applies `RLIMIT_AS` as the final step right before `execve` (after Landlock, Seccomp, and
/// Rust argv/env allocations finish) so tight memory limits never OOM the sandbox launcher itself.
///
/// When `cgroup_memory_enforced` is `true`, `limits.memory_limit_bytes` is enforced physically via
/// Linux cgroups v2 (`memory.max`), so it is NOT applied as `RLIMIT_AS` (avoiding false OOMs on
/// virtual address space reservations in Go/JVM/Node/Rust). Only an explicit
/// `limits.address_space_limit_bytes` is applied in that case.
pub fn apply_memory_limit(limits: &ResourceLimits, cgroup_memory_enforced: bool) -> Result<()> {
    let as_bytes = if cgroup_memory_enforced {
        limits.address_space_limit_bytes
    } else {
        limits.address_space_limit_bytes.or(limits.memory_limit_bytes)
    };
    if let Some(mem_bytes) = as_bytes {
        setrlimit_clamped(Resource::RLIMIT_AS, mem_bytes, "RLIMIT_AS", true)?;
    }
    Ok(())
}

fn drop_all_capabilities() -> Result<()> {
    let last_cap: u32 = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(63)
        .min(63);

    unsafe {
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        for cap in 0..=last_cap {
            let _ = libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
        }
        let _ = libc::prctl(
            PR_SET_SECUREBITS,
            SECBIT_NOROOT | SECBIT_NOROOT_LOCKED,
            0,
            0,
            0,
        );

        let hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let zero_data = [CapUserData::default(); 2];
        if libc::syscall(
            libc::SYS_capset,
            &hdr as *const CapUserHeader,
            zero_data.as_ptr(),
        ) != 0
        {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("capset(0) failed: {}", std::io::Error::last_os_error()),
            ));
        }
    }
    Ok(())
}
