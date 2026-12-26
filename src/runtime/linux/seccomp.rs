pub const BPF_LD: u16 = 0x00;
pub const BPF_W: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_K: u16 = 0x00;
pub const BPF_RET: u16 = 0x06;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const TIOCSTI_CMD: u32 = 0x5412;
pub const TIOCLINUX_CMD: u32 = 0x541C;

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

/// Pure-Rust BPF snippet blocking `ioctl(fd, cmd, ...)` for host-TTY injection commands
/// (`TIOCSTI` = 0x5412, `TIOCLINUX` = 0x541C), matching the kernel's 32-bit `unsigned int cmd`
/// truncation so setting upper 32 bits in `args[1]` cannot bypass it.
pub fn seccomp_ioctl_tty_guard(sys_ioctl: u32, deny_ret: u32) -> [(u16, u8, u8, u32); 6] {
    [
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 5, sys_ioctl),
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 24),
        (BPF_JMP | BPF_JEQ | BPF_K, 2, 0, TIOCSTI_CMD),
        (BPF_JMP | BPF_JEQ | BPF_K, 1, 0, TIOCLINUX_CMD),
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        (BPF_RET | BPF_K, 0, 0, deny_ret),
    ]
}

/// Pure-Rust BPF snippet allowlisting socket address families (`AF_UNIX`, `AF_INET`, `AF_INET6`,
/// `AF_NETLINK`) on `socket(2)` / `socketpair(2)`, rejecting non-netns-isolated families such as
/// `AF_VSOCK` (40) and raw/kernel families (`AF_PACKET`, `AF_ALG`, `AF_BLUETOOTH`, `AF_CAN`, etc.).
/// Matches the kernel's 32-bit `int family` truncation on `args[0]`.
pub fn seccomp_socket_domain_guard(sys_nr: u32, deny_ret: u32) -> [(u16, u8, u8, u32); 8] {
    [
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 7, sys_nr),
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 16),
        (BPF_JMP | BPF_JEQ | BPF_K, 4, 0, 1),  // AF_UNIX
        (BPF_JMP | BPF_JEQ | BPF_K, 3, 0, 2),  // AF_INET
        (BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 10), // AF_INET6
        (BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 16), // AF_NETLINK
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
        for (code, jt, jf, k) in seccomp_ioctl_tty_guard(libc::SYS_ioctl as u32, deny_ret) {
            filter.push(libc::sock_filter { code, jt, jf, k });
        }
        for (code, jt, jf, k) in seccomp_socket_domain_guard(libc::SYS_socket as u32, deny_ret) {
            filter.push(libc::sock_filter { code, jt, jf, k });
        }
        for (code, jt, jf, k) in seccomp_socket_domain_guard(libc::SYS_socketpair as u32, deny_ret) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_guard(insns: &[(u16, u8, u8, u32)], nr: u32, args: [u64; 6]) -> Option<u32> {
        let mut a: u32 = nr;
        let mut pc: usize = 0;
        while pc < insns.len() {
            let (code, jt, jf, k) = insns[pc];
            match code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    let word = match k {
                        0 => nr,
                        16 => args[0] as u32,
                        20 => (args[0] >> 32) as u32,
                        24 => args[1] as u32,
                        28 => (args[1] >> 32) as u32,
                        _ => panic!("unexpected seccomp_data offset {k}"),
                    };
                    a = word;
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    pc += 1 + usize::from(if a == k { jt } else { jf });
                }
                c if c == (BPF_RET | BPF_K) => return Some(k),
                _ => panic!("unexpected opcode {code:#x}"),
            }
        }
        // Fell through cleanly to next rule with accumulator preserved as `nr`!
        assert_eq!(a, nr, "fallthrough must preserve syscall nr in accumulator A");
        None
    }

    #[test]
    fn ioctl_tty_guard_blocks_tiocsti_and_tioclinux_including_high_bits() {
        const SYS_IOCTL: u32 = 29;
        const DENY: u32 = SECCOMP_RET_ERRNO | 1;
        let prog = seccomp_ioctl_tty_guard(SYS_IOCTL, DENY);

        assert_eq!(eval_guard(&prog, SYS_IOCTL, [0, u64::from(TIOCSTI_CMD), 0, 0, 0, 0]), Some(DENY));
        assert_eq!(eval_guard(&prog, SYS_IOCTL, [0, (0xdead_beef_u64 << 32) | u64::from(TIOCSTI_CMD), 0, 0, 0, 0]), Some(DENY));
        assert_eq!(eval_guard(&prog, SYS_IOCTL, [0, u64::from(TIOCLINUX_CMD), 0, 0, 0, 0]), Some(DENY));
        assert_eq!(eval_guard(&prog, SYS_IOCTL, [0, (1u64 << 32) | u64::from(TIOCLINUX_CMD), 0, 0, 0, 0]), Some(DENY));
        assert_eq!(eval_guard(&prog, SYS_IOCTL, [0, 0x5413 /* TIOCGWINSZ */, 0, 0, 0, 0]), Some(SECCOMP_RET_ALLOW));
        assert_eq!(eval_guard(&prog, 999, [0, u64::from(TIOCSTI_CMD), 0, 0, 0, 0]), None);
    }

    #[test]
    fn socket_domain_guard_allowlists_safe_families_and_blocks_vsock() {
        const SYS_SOCKET: u32 = 198;
        const DENY: u32 = SECCOMP_RET_ERRNO | 1;
        let prog = seccomp_socket_domain_guard(SYS_SOCKET, DENY);

        for allowed in [1u64, 2, 10, 16] {
            assert_eq!(eval_guard(&prog, SYS_SOCKET, [allowed, 1, 0, 0, 0, 0]), Some(SECCOMP_RET_ALLOW));
        }
        for blocked in [0u64, 17 /* AF_PACKET */, 29 /* AF_CAN */, 31 /* AF_BLUETOOTH */, 38 /* AF_ALG */, 40 /* AF_VSOCK */, (1u64 << 32) | 40] {
            assert_eq!(eval_guard(&prog, SYS_SOCKET, [blocked, 1, 0, 0, 0, 0]), Some(DENY));
        }
        assert_eq!(eval_guard(&prog, 123, [40, 1, 0, 0, 0, 0]), None);
    }
}
