pub const BPF_LD: u16 = 0x00;
pub const BPF_W: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_K: u16 = 0x00;
pub const BPF_RET: u16 = 0x06;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// Pure-Rust BPF snippet blocking `prctl(PR_SET_DUMPABLE, arg1)` whenever `arg1 != 1`,
/// matching the Linux kernel's 32-bit `int option` truncation so high bits in `args[0]` never bypass it.
pub fn seccomp_prctl_dumpable_guard(sys_prctl: u32, pr_set_dumpable: u32, deny_ret: u32) -> [(u16, u8, u8, u32); 9] {
    [
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 8, sys_prctl),
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 16),
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 5, pr_set_dumpable),
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 24),
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 1),
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 28),
        (BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0),
        (BPF_RET | BPF_K, 0, 0, deny_ret),
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ]
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::error::{ErrorCode, Result, SandboxError};

    #[cfg(target_arch = "x86_64")]
    const BPF_JGE: u16 = 0x30;
    const BPF_JSET: u16 = 0x40;
    const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const CLONE_NEWTIME: u32 = 0x0000_0080;
    const FORBIDDEN_CLONE_NS_FLAGS: u32 = (libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP) as u32
        | CLONE_NEWTIME;

    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7;
    #[cfg(target_arch = "x86_64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E;

    const fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt: 0, jf: 0, k }
    }
    const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    pub fn install_seccomp_filter() -> Result<()> {
        let blocked_syscalls: &[libc::c_long] = &[
            libc::SYS_kexec_load, libc::SYS_kexec_file_load, libc::SYS_reboot, libc::SYS_swapon,
            libc::SYS_swapoff, libc::SYS_acct, libc::SYS_init_module, libc::SYS_finit_module,
            libc::SYS_delete_module, libc::SYS_settimeofday, libc::SYS_clock_settime,
            libc::SYS_adjtimex, libc::SYS_clock_adjtime,
            libc::SYS_bpf, libc::SYS_perf_event_open, libc::SYS_userfaultfd,
            libc::SYS_open_by_handle_at, libc::SYS_name_to_handle_at, libc::SYS_keyctl,
            libc::SYS_add_key, libc::SYS_request_key, libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter, libc::SYS_io_uring_register,
            libc::SYS_mount, libc::SYS_umount2, libc::SYS_pivot_root, libc::SYS_chroot,
            libc::SYS_unshare, libc::SYS_setns, libc::SYS_fsopen, libc::SYS_fsconfig,
            libc::SYS_fsmount, libc::SYS_fspick, libc::SYS_open_tree, libc::SYS_move_mount,
            libc::SYS_mount_setattr,
            libc::SYS_ptrace, libc::SYS_pidfd_getfd, libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev, libc::SYS_process_madvise, libc::SYS_process_mrelease,
            libc::SYS_kcmp, libc::SYS_personality, libc::SYS_syslog, libc::SYS_quotactl,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_modify_ldt,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_ioperm,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_iopl,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_uselib,
        ];

        let mut filter = Vec::with_capacity(blocked_syscalls.len() * 2 + 32);
        filter.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4));
        filter.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_AUDIT_ARCH, 1, 0));
        filter.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        filter.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));

        #[cfg(target_arch = "x86_64")]
        {
            filter.push(bpf_jump(BPF_JMP | BPF_JGE | BPF_K, 0x4000_0000, 0, 1));
            filter.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        }

        let deny_ret = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let enosys_ret = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);

        filter.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_clone3 as u32, 0, 1));
        filter.push(bpf_stmt(BPF_RET | BPF_K, enosys_ret));

        filter.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_clone as u32, 0, 4));
        filter.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 16));
        filter.push(bpf_jump(BPF_JMP | BPF_JSET | BPF_K, FORBIDDEN_CLONE_NS_FLAGS, 0, 1));
        filter.push(bpf_stmt(BPF_RET | BPF_K, deny_ret));
        filter.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

        for (code, jt, jf, k) in
            seccomp_prctl_dumpable_guard(libc::SYS_prctl as u32, libc::PR_SET_DUMPABLE as u32, deny_ret)
        {
            filter.push(libc::sock_filter { code, jt, jf, k });
        }
        for &nr in blocked_syscalls {
            filter.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
            filter.push(bpf_stmt(BPF_RET | BPF_K, deny_ret));
        }
        filter.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

        let prog = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
        let rc = unsafe {
            libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0 as libc::c_ulong, &prog as *const libc::sock_fprog)
        };
        if rc != 0 {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("seccomp(SECCOMP_SET_MODE_FILTER) failed: {}", std::io::Error::last_os_error()),
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use imp::install_seccomp_filter;
