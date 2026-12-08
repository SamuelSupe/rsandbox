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
    let eff = getrlimit(resource).map_or(requested, |(_, hard)| requested.min(hard));
    if let Err(e) = setrlimit(resource, eff, eff)
        && required
    {
        return Err(SandboxError::new(ErrorCode::IsolationFailed, format!("setrlimit({name}) failed: {e}")));
    }
    Ok(())
}

pub fn apply_rlimits_caps_and_no_new_privs(limits: &ResourceLimits) -> Result<()> {
    let _ = setrlimit(Resource::RLIMIT_CORE, 0, 0);
    setrlimit_clamped(Resource::RLIMIT_FSIZE, limits.max_file_size_bytes, "RLIMIT_FSIZE", true)?;
    setrlimit_clamped(Resource::RLIMIT_NOFILE, limits.max_open_files, "RLIMIT_NOFILE", false)?;
    drop_all_capabilities()?;
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("prctl(PR_SET_NO_NEW_PRIVS) failed: {}", std::io::Error::last_os_error()),
        ));
    }
    Ok(())
}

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
    let last_cap = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(63)
        .min(63);
    unsafe {
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        for cap in 0..=last_cap {
            let _ = libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
        }
        let _ = libc::prctl(PR_SET_SECUREBITS, SECBIT_NOROOT | SECBIT_NOROOT_LOCKED, 0, 0, 0);
        let hdr = CapUserHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
        let zero_data = [CapUserData::default(); 2];
        if libc::syscall(libc::SYS_capset, &hdr as *const CapUserHeader, zero_data.as_ptr()) != 0 {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("capset(0) failed: {}", std::io::Error::last_os_error()),
            ));
        }
    }
    Ok(())
}
