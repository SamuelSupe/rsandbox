#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;

fn run_sbx(
    home: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> (std::process::ExitStatus, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let mut cmd = Command::new(bin);
    cmd.arg("--home").arg(home).arg("--json").args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("execute rsandbox");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status, parsed)
}

/// Copies a host ELF binary and all its `ldd` shared library dependencies into `rootfs`
/// so we can construct a 100% offline, deterministic Linux test rootfs in milliseconds!
fn install_elf_with_libs(host_bin: &Path, dst_in_rootfs: &str, rootfs: &Path) {
    let dst = rootfs.join(dst_in_rootfs.trim_start_matches('/'));
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::copy(host_bin, &dst).unwrap();
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();

    let ldd = Command::new("ldd")
        .arg(host_bin)
        .output()
        .expect("run ldd");
    let text = String::from_utf8_lossy(&ldd.stdout);
    let mut libs = BTreeSet::new();
    for line in text.lines() {
        for tok in line.split_whitespace() {
            if tok.starts_with('/') && Path::new(tok).exists() {
                libs.insert(tok.to_string());
            }
        }
    }
    for lib in libs {
        let dst_lib = rootfs.join(lib.trim_start_matches('/'));
        if !dst_lib.exists() {
            if let Some(p) = dst_lib.parent() {
                fs::create_dir_all(p).unwrap();
            }
            fs::copy(&lib, &dst_lib).unwrap();
            fs::set_permissions(&dst_lib, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}

fn build_offline_linux_rootfs(builder_dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let rootfs = builder_dir.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    for sys_cmd in ["sh", "ls", "cat", "cp", "mv", "ln", "rm", "mkdir", "id", "uname", "env", "sleep", "head", "grep", "chmod", "wc"] {
        let which_out = Command::new("sh")
            .args(["-c", &format!("command -v {sys_cmd}")])
            .output()
            .unwrap();
        let host_p = String::from_utf8_lossy(&which_out.stdout).trim().to_string();
        assert!(!host_p.is_empty(), "missing host utility {sys_cmd}");
        install_elf_with_libs(Path::new(&host_p), &format!("/bin/{sys_cmd}"), &rootfs);
    }

    // Also copy glibc runtime-dlopened DNS resolver NSS libraries (`libnss_dns.so.2`, `libnss_files.so.2`, `libresolv.so.2`)
    for arch_dir in ["/lib/aarch64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib/x86_64-linux-gnu"] {
        let dir_p = Path::new(arch_dir);
        if dir_p.is_dir() {
            for nss_lib in ["libnss_dns.so.2", "libnss_files.so.2", "libresolv.so.2"] {
                let sp = dir_p.join(nss_lib);
                if sp.is_file() {
                    install_elf_with_libs(&sp, &format!("{arch_dir}/{nss_lib}"), &rootfs);
                }
            }
        }
    }

    // Compile a standalone HTTP/TCP test client binary (used to instantiate `cli-alpha`, `cli-beta`, `rogue-cli`)
    let net_client_src = builder_dir.join("net_client.rs");
    fs::write(
        &net_client_src,
        r#"
use std::env;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().collect();
    // Modes:
    //   direct <host> <port>
    //   proxy  <proxy_addr> <host> <port>
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("direct");
    if mode == "direct" {
        let host = &args[2];
        let port: u16 = args[3].parse().unwrap();
        let mut addrs = match (host.as_str(), port).to_socket_addrs() {
            Ok(it) => it,
            Err(e) => {
                eprintln!("DNS_ERR:{e}");
                std::process::exit(10);
            }
        };
        let addr = match addrs.next() {
            Some(a) => a,
            None => {
                eprintln!("DNS_EMPTY");
                std::process::exit(11);
            }
        };
        let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("CONNECT_ERR:{e}");
                std::process::exit(12);
            }
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let req = format!("GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
        if s.write_all(req.as_bytes()).is_err() {
            std::process::exit(13);
        }
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        if resp.is_empty() {
            eprintln!("EMPTY_EOF");
            std::process::exit(14);
        }
        print!("{}", String::from_utf8_lossy(&resp));
    } else if mode == "proxy" {
        let proxy = &args[2];
        let host = &args[3];
        let port: u16 = args[4].parse().unwrap();
        let mut s = TcpStream::connect(proxy).expect("connect proxy");
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let req = format!("GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        print!("{resp}");
        if !resp.starts_with("HTTP/1.1 200") {
            std::process::exit(15);
        }
    }
}
"#,
    )
    .unwrap();

    let net_client_bin = builder_dir.join("net_client");
    let st = Command::new("rustc")
        .arg(&net_client_src)
        .arg("-O")
        .arg("-o")
        .arg(&net_client_bin)
        .status()
        .expect("compile net_client.rs");
    assert!(st.success(), "rustc net_client failed");
    // Ensure its shared libs are in rootfs
    install_elf_with_libs(&net_client_bin, "/usr/bin/rogue-cli", &rootfs);

    // Compile Seccomp probe binary attempting `unshare`, `ptrace`, `prctl(PR_SET_DUMPABLE, 0)`,
    // `ioctl(TIOCSTI)`, `ioctl(TIOCLINUX)`, and `socket(AF_VSOCK)` (RT-08).
    let seccomp_probe_src = builder_dir.join("seccomp_probe.c");
    fs::write(
        &seccomp_probe_src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>

#ifndef TIOCSTI
#define TIOCSTI 0x5412
#endif
#ifndef TIOCLINUX
#define TIOCLINUX 0x541C
#endif
#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif

int main(void) {
    int r1 = unshare(CLONE_NEWUSER);
    int e1 = errno;
    long r2 = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    int e2 = errno;
    int r3 = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    int e3 = errno;
    char ch = 'x';
    int r4 = ioctl(0, TIOCSTI, &ch);
    int e4 = errno;
    char sub = 0;
    int r5 = ioctl(0, TIOCLINUX, &sub);
    int e5 = errno;
    int r6 = socket(AF_VSOCK, SOCK_STREAM, 0);
    int e6 = errno;
    printf("unshare=%d:%d ptrace=%ld:%d dumpable0=%d:%d tiocsti=%d:%d tioclinux=%d:%d vsock=%d:%d\n",
           r1, e1, r2, e2, r3, e3, r4, e4, r5, e5, r6, e6);
    return 0;
}
"#,
    )
    .unwrap();
    let seccomp_probe_bin = builder_dir.join("seccomp_probe");
    let st = Command::new("gcc")
        .arg(&seccomp_probe_src)
        .arg("-o")
        .arg(&seccomp_probe_bin)
        .status()
        .expect("compile seccomp_probe.c");
    assert!(st.success());
    install_elf_with_libs(&seccomp_probe_bin, "/usr/bin/seccomp-probe", &rootfs);

    // Compile `cgroup_probe.c` for testing virtual-memory reservation (RLIMIT_AS decoupling),
    // multi-process RSS OOM kill, fork-bomb pids.max blocking, and CPU quota throttling.
    let cg_probe_src = builder_dir.join("cgroup_probe.c");
    fs::write(
        &cg_probe_src,
        r#"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void touch_pages(unsigned char *p, size_t bytes) {
    for (size_t off = 0; off < bytes; off += 4096) {
        p[off] = (unsigned char)((off >> 12) ^ 0xA5);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "vmem") == 0 && argc >= 4) {
        size_t reserve_mb = (size_t)strtoull(argv[2], NULL, 10);
        size_t touch_mb = (size_t)strtoull(argv[3], NULL, 10);
        size_t reserve_bytes = reserve_mb * 1024ULL * 1024ULL;
        size_t touch_bytes = touch_mb * 1024ULL * 1024ULL;
        unsigned char *p = mmap(NULL, reserve_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            fprintf(stderr, "mmap_failed errno=%d\n", errno);
            return 10;
        }
        touch_pages(p, touch_bytes);
        printf("VMEM_OK\n");
        return 0;
    }
    if (strcmp(argv[1], "rss_fork") == 0 && argc >= 4) {
        int children = atoi(argv[2]);
        size_t each_mb = (size_t)strtoull(argv[3], NULL, 10);
        size_t bytes = each_mb * 1024ULL * 1024ULL;
        int hold_pipe[2];
        if (pipe(hold_pipe) != 0) return 11;
        pid_t pids[16];
        int spawned = 0;
        for (int i = 0; i < children && i < 16; i++) {
            pid_t pid = fork();
            if (pid == 0) {
                close(hold_pipe[1]);
                unsigned char *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p == MAP_FAILED) _exit(12);
                touch_pages(p, bytes);
                char ch;
                (void)read(hold_pipe[0], &ch, 1);
                _exit(0);
            } else if (pid > 0) {
                pids[spawned++] = pid;
            }
        }
        // Hold briefly so all children finish faulting their pages simultaneously.
        usleep(400000);
        close(hold_pipe[1]);
        close(hold_pipe[0]);
        for (int i = 0; i < spawned; i++) {
            int status = 0;
            waitpid(pids[i], &status, 0);
        }
        printf("RSS_SURVIVED\n");
        return 0;
    }
    if (strcmp(argv[1], "forkbomb") == 0 && argc >= 3) {
        int count = atoi(argv[2]);
        int hold_pipe[2];
        if (pipe(hold_pipe) != 0) return 11;
        pid_t pids[128];
        int ok = 0, fail = 0;
        for (int i = 0; i < count && i < 128; i++) {
            pid_t pid = fork();
            if (pid == 0) {
                close(hold_pipe[1]);
                char ch;
                (void)read(hold_pipe[0], &ch, 1);
                _exit(0);
            } else if (pid > 0) {
                pids[ok++] = pid;
            } else {
                fail++;
            }
        }
        close(hold_pipe[1]);
        close(hold_pipe[0]);
        for (int i = 0; i < ok; i++) {
            int status = 0;
            waitpid(pids[i], &status, 0);
        }
        printf("FORK_OK=%d FORK_FAIL=%d\n", ok, fail);
        return 0;
    }
    if (strcmp(argv[1], "cpuburn") == 0 && argc >= 3) {
        long wall_ms = atol(argv[2]);
        struct timespec t0, now;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        volatile uint64_t acc = 0;
        for (;;) {
            for (int i = 0; i < 10000; i++) acc += (uint64_t)(i * 3 + 1);
            clock_gettime(CLOCK_MONOTONIC, &now);
            long elapsed_ms = (now.tv_sec - t0.tv_sec) * 1000L + (now.tv_nsec - t0.tv_nsec) / 1000000L;
            if (elapsed_ms >= wall_ms) break;
        }
        printf("BURN_DONE=%llu\n", (unsigned long long)acc);
        return 0;
    }
    return 3;
}
"#,
    )
    .unwrap();
    let cg_probe_bin = builder_dir.join("cgroup_probe");
    let st = Command::new("gcc")
        .arg(&cg_probe_src)
        .arg("-o")
        .arg(&cg_probe_bin)
        .status()
        .expect("compile cgroup_probe.c");
    assert!(st.success());
    install_elf_with_libs(&cg_probe_bin, "/usr/bin/cgroup-probe", &rootfs);

    // Compile shared library `evil_hook.so` to test LD_PRELOAD tamper detection
    let hook_src = builder_dir.join("evil_hook.c");
    fs::write(
        &hook_src,
        "__attribute__((constructor)) void init(void) {}\n",
    )
    .unwrap();
    let hook_so = builder_dir.join("evil_hook.so");
    let st = Command::new("gcc")
        .args(["-shared", "-fPIC"])
        .arg(&hook_src)
        .arg("-o")
        .arg(&hook_so)
        .status()
        .expect("compile evil_hook.so");
    assert!(st.success());

    let cli_alpha = builder_dir.join("cli-alpha");
    let cli_beta = builder_dir.join("cli-beta");
    fs::copy(&net_client_bin, &cli_alpha).unwrap();
    fs::copy(&net_client_bin, &cli_beta).unwrap();

    (rootfs, cli_alpha, cli_beta, net_client_bin, hook_so)
}

struct LocalHttpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl LocalHttpServer {
    fn start(tag: &'static str, body_repeat: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            let payload = tag.repeat(body_repeat);
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let mut req = [0u8; 512];
                        let _ = s.read(&mut req);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for LocalHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn test_linux_kernel_namespaces_readonly_rootfs_seccomp_timeout_and_allow_cmds() {
    let builder = TempDir::new().unwrap();
    // Place RSANDBOX_HOME on native Linux filesystem (`/var/tmp` -> btrfs/ext4) so Rootless OverlayFS `userxattr` runs natively!
    let home = TempDir::new_in("/var/tmp").unwrap();
    let host_secret = TempDir::new().unwrap();
    let secret_file = host_secret.path().join("host_only.txt");
    fs::write(&secret_file, "TOP_SECRET_HOST_DATA").unwrap();

    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "image",
            "import",
            "linux-test",
            "--from",
            rootfs.to_str().unwrap(),
        ],
    );
    assert!(st.success());

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["create", "--name", "iso-box", "--image", "linux-test"],
    );
    assert!(st.success());

    // 1) Verify UID 0 in userns, isolated hostname, scrubbed host ENV, invisible host files,
    //    read-only `/` protection, and persistent `/workspace` across daemonless `exec` calls!
    let script = format!(
        "id -u && uname -n && echo \"LEAK=$HOST_TOP_SECRET\" && \
         (ls {} 2>/dev/null && echo HOST_VISIBLE || echo HOST_HIDDEN) && \
         (echo pwn > /bin/tamper 2>/dev/null && echo ROOT_WRITABLE || echo ROOT_READONLY) && \
         echo persisted_ok > /workspace/state.txt",
        secret_file.display()
    );
    let (st, res1) = run_sbx(
        home.path(),
        &[("HOST_TOP_SECRET", "should_never_leak")],
        &["exec", "iso-box", "--", "sh", "-c", &script],
    );
    assert!(st.success(), "exec1 failed: {res1}");
    let out1 = res1["data"]["stdout"].as_str().unwrap();
    assert!(out1.contains("0\n"), "expected uid 0 inside userns: {out1}");
    assert!(out1.contains("rsbx-"), "expected isolated UTS hostname: {out1}");
    assert!(out1.contains("LEAK=\n"), "host env leaked: {out1}");
    assert!(out1.contains("HOST_HIDDEN"), "host filesystem leaked: {out1}");
    assert!(out1.contains("ROOT_READONLY"), "system rootfs '/' must be read-only: {out1}");

    // Second `exec` sees persisted `/workspace/state.txt`
    let (st, res2) = run_sbx(
        home.path(),
        &[],
        &["exec", "iso-box", "--", "cat", "/workspace/state.txt"],
    );
    assert!(st.success());
    assert_eq!(res2["data"]["stdout"], "persisted_ok\n");

    // 2) Verify Seccomp-BPF blocks nested `unshare`, `ptrace`, `prctl(PR_SET_DUMPABLE, 0)`,
    //    `ioctl(TIOCSTI/TIOCLINUX)`, and `socket(AF_VSOCK)` with EPERM (errno=1)!
    let (st, sec_res) = run_sbx(
        home.path(),
        &[],
        &["exec", "iso-box", "--", "/usr/bin/seccomp-probe"],
    );
    assert!(st.success());
    assert_eq!(
        sec_res["data"]["stdout"],
        "unshare=-1:1 ptrace=-1:1 dumpable0=-1:1 tiocsti=-1:1 tioclinux=-1:1 vsock=-1:1\n",
        "Seccomp-BPF must return EPERM (1) for unshare, ptrace, dumpable0, TIOCSTI, TIOCLINUX, and AF_VSOCK"
    );

    // 3) Verify timeout kills sleeping process tree cleanly (exit 124, timed_out=true)
    let (st, to_res) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "iso-box",
            "--timeout-ms",
            "200",
            "--",
            "sleep",
            "30",
        ],
    );
    assert_eq!(st.code(), Some(124));
    assert_eq!(to_res["data"]["timed_out"], true);

    // 3b) Streaming stdout flood MUST still obey `--timeout-ms` promptly (no reader deadline bypass)
    let flood_start = std::time::Instant::now();
    let (st_flood, flood_res) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "iso-box",
            "--timeout-ms",
            "250",
            "--max-output-bytes",
            "256",
            "--",
            "sh",
            "-c",
            "while :; do echo noisy_stream_line; done",
        ],
    );
    assert_eq!(st_flood.code(), Some(124), "flood exec must time out: {flood_res}");
    assert_eq!(flood_res["data"]["timed_out"], true);
    assert!(
        flood_start.elapsed() < std::time::Duration::from_secs(5),
        "flood timeout took too long: {:?}",
        flood_start.elapsed()
    );

    // 4) Verify `--max-output-bytes` truncates noisy stdout without hanging
    let (st, trunc_res) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "iso-box",
            "--max-output-bytes",
            "256",
            "--",
            "sh",
            "-c",
            "i=0; while [ $i -lt 200 ]; do echo '0123456789abcdef'; i=$((i+1)); done",
        ],
    );
    assert!(st.success());
    assert_eq!(trunc_res["data"]["stdout_truncated"], true);
    assert_eq!(trunc_res["data"]["stdout"].as_str().unwrap().len(), 256);

    // 5) Verify `--allow-cmds` physically hides unpermitted commands inside sandbox
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "restricted-cmds",
            "--image",
            "linux-test",
            "--allow-cmds",
            "sh,cat",
        ],
    );
    assert!(st.success());

    let (st_ok, _) = run_sbx(
        home.path(),
        &[],
        &["exec", "restricted-cmds", "--", "cat", "/etc/hosts"],
    );
    assert!(st_ok.success());

    let (st_deny, deny_json) = run_sbx(
        home.path(),
        &[],
        &["exec", "restricted-cmds", "--", "ls", "/"],
    );
    assert!(!st_deny.success());
    assert_eq!(deny_json["error"]["code"], "COMMAND_NOT_ALLOWED");

    // 6) Verify 512 KiB `--stdin-file` non-blocking pipe streaming (8x Linux 64KiB pipe buffer!) never deadlocks
    let large_stdin_path = builder.path().join("large_stdin.bin");
    fs::write(&large_stdin_path, vec![b'A'; 512 * 1024]).unwrap();
    let (st_in, in_res) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "iso-box",
            "--stdin-file",
            large_stdin_path.to_str().unwrap(),
            "--",
            "wc",
            "-c",
        ],
    );
    assert!(st_in.success(), "large stdin exec failed: {in_res}");
    assert_eq!(
        in_res["data"]["stdout"].as_str().unwrap().trim(),
        (512 * 1024).to_string()
    );

    // 7) Verify dangerous Linux capabilities (`CAP_SYS_ADMIN`=21, `CAP_NET_ADMIN`=12, `CAP_NET_RAW`=13)
    //    are dropped from `CapEff` and `CapBnd` before `execve`!
    let (st_cap, cap_res) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "iso-box",
            "--",
            "grep",
            "-E",
            "^(CapEff|CapBnd):",
            "/proc/self/status",
        ],
    );
    assert!(st_cap.success());
    for line in cap_res["data"]["stdout"].as_str().unwrap().lines() {
        let hex_str = line.split_whitespace().nth(1).unwrap();
        let mask = u64::from_str_radix(hex_str, 16).unwrap();
        for dropped_bit in [12u64, 13, 19, 21, 38, 39] {
            assert_eq!(
                mask & (1u64 << dropped_bit),
                0,
                "capability bit {dropped_bit} must be dropped in {line}"
            );
        }
    }
}

#[test]
fn test_per_cli_kernel_verified_network_binding_and_anti_tampering() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, cli_alpha, cli_beta, _, hook_so) = build_offline_linux_rootfs(builder.path());

    let srv_alpha = LocalHttpServer::start("ALPHA_SECRET_OK", 1);
    let srv_beta = LocalHttpServer::start("BETA_SECRET_OK", 1);
    let srv_big = LocalHttpServer::start("0123456789ABCDEF", 512); // 8 KiB payload

    let host_map = "alpha.sbx.test=127.0.0.1,beta.sbx.test=127.0.0.1,big.sbx.test=127.0.0.1".to_string();

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "image",
            "import",
            "net-img",
            "--from",
            rootfs.to_str().unwrap(),
        ],
    );
    assert!(st.success());

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["create", "--name", "net-box", "--image", "net-img"],
    );
    assert!(st.success());

    // Install `cli-alpha` WITHOUT `--allow-private-net` first -> SSRF guard must block 127.0.0.1!
    let alpha_rule = format!("alpha.sbx.test:{}", srv_alpha.port);
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli",
            "install",
            "net-box",
            cli_alpha.to_str().unwrap(),
            "--as",
            "/usr/local/bin/cli-alpha",
            "--allow-net",
            &alpha_rule,
        ],
    );
    assert!(st.success());

    let (st_ssrf, ssrf_res) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", &host_map)],
        &[
            "exec",
            "net-box",
            "--",
            "/usr/local/bin/cli-alpha",
            "direct",
            "alpha.sbx.test",
            &srv_alpha.port.to_string(),
        ],
    );
    assert!(!st_ssrf.success(), "SSRF to 127.0.0.1 must be blocked by default");
    let events_ssrf = ssrf_res["data"]["net"]["events"].as_array().unwrap();
    assert!(
        events_ssrf
            .iter()
            .any(|e| e["reason"] == "SSRF_PRIVATE_IP_BLOCKED"),
        "expected SSRF_PRIVATE_IP_BLOCKED in audit events: full_res={ssrf_res}"
    );

    // Now bind `cli-alpha` -> `alpha.sbx.test:<port>` (with `--allow-private-net` for local test server)
    // and bind `cli-beta`  -> `beta.sbx.test:<port>`!
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli",
            "bind-net",
            "net-box",
            "/usr/local/bin/cli-alpha",
            "--allow",
            &alpha_rule,
            "--allow-private-net",
        ],
    );
    assert!(st.success());

    let beta_rule = format!("beta.sbx.test:{}", srv_beta.port);
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli",
            "install",
            "net-box",
            cli_beta.to_str().unwrap(),
            "--as",
            "/usr/local/bin/cli-beta",
            "--allow-net",
            &beta_rule,
            "--allow-private-net",
        ],
    );
    assert!(st.success());

    // Copy `evil_hook.so` into `/workspace/evil_hook.so` to test LD_PRELOAD hijack defense!
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "fs",
            "cp-in",
            "net-box",
            hook_so.to_str().unwrap(),
            "/workspace/evil_hook.so",
        ],
    );
    assert!(st.success());

    // Execute ONE compound `sh -c` pipeline exercising ALL 7 security invariants in the same session!
    let compound = format!(
        r#"
        set -e
        # 1) cli-alpha -> alpha.sbx.test (transparent DNS + synthetic IP, no proxy env) => MUST SUCCEED
        /usr/local/bin/cli-alpha direct alpha.sbx.test {pa} | grep -q ALPHA_SECRET_OK && echo CASE1_ALPHA_OK

        # 2) cli-alpha -> alpha.sbx.test via HTTP_PROXY 127.0.0.1:3128 => MUST SUCCEED
        /usr/local/bin/cli-alpha proxy 127.0.0.1:3128 alpha.sbx.test {pa} | grep -q ALPHA_SECRET_OK && echo CASE2_PROXY_OK

        # 3) cli-alpha -> beta.sbx.test (belongs to cli-beta, NOT cli-alpha!) => MUST BE BLOCKED
        if /usr/local/bin/cli-alpha direct beta.sbx.test {pb} 2>/dev/null; then
            echo CASE3_UNEXPECTED_ALLOW; exit 1
        else
            echo CASE3_CROSS_CLI_BLOCKED
        fi

        # 4) cli-beta -> beta.sbx.test => MUST SUCCEED
        /usr/local/bin/cli-beta direct beta.sbx.test {pb} | grep -q BETA_SECRET_OK && echo CASE4_BETA_OK

        # 5) Unbound rogue-cli -> alpha.sbx.test AND direct hardcoded synthetic IP 127.88.0.1:{pa} AND HTTP_PROXY => ALL MUST BE BLOCKED
        if /usr/bin/rogue-cli direct alpha.sbx.test {pa} 2>/dev/null; then exit 1; fi
        if /usr/bin/rogue-cli direct 127.88.0.1 {pa} 2>/dev/null; then exit 1; fi
        if /usr/bin/rogue-cli proxy 127.0.0.1:3128 alpha.sbx.test {pa} 2>/dev/null; then exit 1; fi
        echo CASE5_UNBOUND_BLOCKED

        # 6) Copying bound binary to /workspace/fake-alpha and invoking it => MUST BE BLOCKED (wrong inode/mount)
        cp /usr/local/bin/cli-alpha /workspace/fake-alpha
        chmod +x /workspace/fake-alpha
        if /workspace/fake-alpha direct alpha.sbx.test {pa} 2>/dev/null; then exit 1; fi
        echo CASE6_COPIED_BIN_BLOCKED

        # 7) LD_PRELOAD=/workspace/evil_hook.so hijack on bound cli-alpha => MUST BE BLOCKED!
        if LD_PRELOAD=/workspace/evil_hook.so /usr/local/bin/cli-alpha direct alpha.sbx.test {pa} 2>/dev/null; then exit 1; fi
        echo CASE7_LD_PRELOAD_BLOCKED
        "#,
        pa = srv_alpha.port,
        pb = srv_beta.port,
    );

    let (st, res) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", &host_map)],
        &["exec", "net-box", "--", "sh", "-c", &compound],
    );
    assert!(st.success(), "compound per-CLI firewall test failed: {res}");
    let stdout = res["data"]["stdout"].as_str().unwrap();
    for expected_marker in [
        "CASE1_ALPHA_OK",
        "CASE2_PROXY_OK",
        "CASE3_CROSS_CLI_BLOCKED",
        "CASE4_BETA_OK",
        "CASE5_UNBOUND_BLOCKED",
        "CASE6_COPIED_BIN_BLOCKED",
        "CASE7_LD_PRELOAD_BLOCKED",
    ] {
        assert!(
            stdout.contains(expected_marker),
            "missing {expected_marker} in stdout:\n{stdout}"
        );
    }

    let net_audit = &res["data"]["net"];
    assert_eq!(net_audit["policy"], "cli_bound");
    assert_eq!(net_audit["allowed_connections"], 3);
    assert!(net_audit["blocked_requests"].as_u64().unwrap() >= 5);

    // 8) Verify per-CLI `--max-net-bytes` traffic quota cuts off large transfers!
    let big_rule = format!("big.sbx.test:{}", srv_big.port);
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli",
            "bind-net",
            "net-box",
            "/usr/local/bin/cli-alpha",
            "--allow",
            &big_rule,
            "--max-net-bytes",
            "512",
            "--allow-private-net",
        ],
    );
    assert!(st.success());

    let (_, quota_res) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", &host_map)],
        &[
            "exec",
            "net-box",
            "--",
            "/usr/local/bin/cli-alpha",
            "direct",
            "big.sbx.test",
            &srv_big.port.to_string(),
        ],
    );
    assert_eq!(quota_res["data"]["net"]["quota_exceeded"], true);
    assert!(quota_res["data"]["stdout"].as_str().unwrap().len() <= 512);
}

#[test]
fn test_encrypted_sandbox_in_memory_tmpfs_and_zero_key_leakage() {
    let builder = TempDir::new().unwrap();
    let bucket = TempDir::new_in("/var/tmp").unwrap();
    let store_url = format!("file://{}", bucket.path().display());
    let node_a = TempDir::new_in("/var/tmp").unwrap();
    let node_b = TempDir::new_in("/var/tmp").unwrap();

    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    let common_env = [
        ("RSANDBOX_STORE_URL", store_url.as_str()),
        ("RSANDBOX_MASTER_KEY", "linux-vault-master-secret-key-2026"),
    ];

    let (st, _) = run_sbx(
        node_a.path(),
        &common_env,
        &[
            "image",
            "import",
            "vault-img",
            "--from",
            rootfs.to_str().unwrap(),
        ],
    );
    assert!(st.success());

    let (st, created) = run_sbx(
        node_a.path(),
        &common_env,
        &[
            "create",
            "--name",
            "ram-vault",
            "--image",
            "vault-img",
            "--encrypted",
        ],
    );
    assert!(st.success(), "create encrypted sandbox failed: {created}");
    let sbx_id = created["sandbox_id"].as_str().unwrap().to_string();

    // 1) Inside the sandbox:
    //    - Verify `/workspace` is backed by a private `tmpfs` mount;
    //    - Verify `RSANDBOX_MASTER_KEY` is scrubbed and invisible inside the sandbox;
    //    - Write confidential plaintext & an executable script into `/workspace`.
    let script = r#"
        set -e
        grep " /workspace tmpfs " /proc/mounts >/dev/null && echo WORKSPACE_IS_TMPFS
        echo "KEY_LEAK=$RSANDBOX_MASTER_KEY"
        echo "CLASSIFIED_PAYLOAD_XYZ_42" > /workspace/classified.txt
        printf '#!/bin/sh\necho EXEC_SCRIPT_OK\n' > /workspace/run.sh
        chmod 755 /workspace/run.sh
        /workspace/run.sh
    "#;
    let (st, res1) = run_sbx(
        node_a.path(),
        &common_env,
        &["exec", "ram-vault", "--", "sh", "-c", script],
    );
    assert!(st.success(), "encrypted exec 1 failed: {res1}");
    let out1 = res1["data"]["stdout"].as_str().unwrap();
    assert!(out1.contains("WORKSPACE_IS_TMPFS"), "expected tmpfs mount: {out1}");
    assert!(out1.contains("KEY_LEAK=\n"), "master key leaked to guest env: {out1}");
    assert!(out1.contains("EXEC_SCRIPT_OK"), "script failed in tmpfs: {out1}");

    // 2) On the host & in Object Storage:
    //    - `.plain_mnt` MUST be empty (zero plaintext on host disk);
    //    - `workspace/classified.txt` MUST be RSBXENC1 ciphertext (no plaintext substring).
    let plain_mnt = node_a.path().join("sandboxes").join(&sbx_id).join(".plain_mnt");
    assert_eq!(
        fs::read_dir(&plain_mnt).unwrap().count(),
        0,
        "host .plain_mnt must remain completely empty"
    );

    let host_ct = fs::read(
        node_a
            .path()
            .join("sandboxes")
            .join(&sbx_id)
            .join("workspace/classified.txt"),
    )
    .unwrap();
    let s3_ct = fs::read(
        bucket
            .path()
            .join("sandboxes")
            .join(&sbx_id)
            .join("workspace/classified.txt"),
    )
    .unwrap();
    assert!(host_ct.starts_with(b"RSBXENC1"));
    assert!(s3_ct.starts_with(b"RSBXENC1"));
    assert!(!String::from_utf8_lossy(&host_ct).contains("CLASSIFIED_PAYLOAD"));
    assert!(!String::from_utf8_lossy(&s3_ct).contains("CLASSIFIED_PAYLOAD"));

    // 3) Evict Node A and run on fresh stateless Node B:
    //    auto-hydrates ciphertext from Object Store -> decrypts into Node B private tmpfs -> reads plaintext & runs 0755 script!
    let (st, _) = run_sbx(node_a.path(), &common_env, &["sync", "evict", "ram-vault"]);
    assert!(st.success());

    let (st, res2) = run_sbx(
        node_b.path(),
        &common_env,
        &[
            "exec",
            "ram-vault",
            "--",
            "sh",
            "-c",
            "cat /workspace/classified.txt && /workspace/run.sh",
        ],
    );
    assert!(st.success(), "Node B encrypted exec failed: {res2}");
    assert_eq!(
        res2["data"]["stdout"],
        "CLASSIFIED_PAYLOAD_XYZ_42\nEXEC_SCRIPT_OK\n"
    );

    // 4) Encrypted + `--writable-rootfs` (single-tmpfs OverlayFS) persists BOTH `/etc` and `/workspace`
    //    across executions with zero plaintext left on host disk!
    let (st, _) = run_sbx(
        node_a.path(),
        &common_env,
        &[
            "create",
            "--name",
            "enc-rw-rootfs",
            "--image",
            "vault-img",
            "--encrypted",
            "--writable-rootfs",
        ],
    );
    assert!(st.success());
    let (st, rw_res1) = run_sbx(
        node_a.path(),
        &common_env,
        &[
            "exec",
            "enc-rw-rootfs",
            "--",
            "sh",
            "-c",
            "echo ROOTFS_MARKER > /etc/rsbx_marker && echo WS_MARKER > /workspace/ws_marker.txt",
        ],
    );
    assert!(st.success(), "encrypted writable-rootfs exec 1 failed: {rw_res1}");

    let (st, rw_res2) = run_sbx(
        node_a.path(),
        &common_env,
        &[
            "exec",
            "enc-rw-rootfs",
            "--",
            "sh",
            "-c",
            "cat /etc/rsbx_marker && cat /workspace/ws_marker.txt",
        ],
    );
    assert!(st.success(), "encrypted writable-rootfs exec 2 failed: {rw_res2}");
    assert_eq!(rw_res2["data"]["stdout"], "ROOTFS_MARKER\nWS_MARKER\n");
}

#[test]
fn test_per_cli_l7_http_and_https_domain_allowlist_and_anti_spoofing() {
    use std::sync::atomic::AtomicUsize;

    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    // Build a dedicated L7 probe CLI capable of sending:
    // - HTTP with arbitrary Host header (transparent & proxy)
    // - TLS ClientHello with arbitrary SNI or no SNI (transparent, HTTP CONNECT & SOCKS5h)
    // - Raw non-HTTP/non-TLS protocol bytes (SSH banner)
    let probe_src = builder.path().join("l7_probe.rs");
    fs::write(
        &probe_src,
        r#"
use std::env;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

fn build_tls_client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(host) = sni {
        let hb = host.as_bytes();
        let list_len = (1 + 2 + hb.len()) as u16;
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        exts.extend_from_slice(hb);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01);
    let hl = body.len();
    hs.push(((hl >> 16) & 0xFF) as u8);
    hs.push(((hl >> 8) & 0xFF) as u8);
    hs.push((hl & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn connect_target(transport: &str, host: &str, port: u16) -> Option<TcpStream> {
    match transport {
        "direct" => {
            let addr = (host, port).to_socket_addrs().ok()?.next()?;
            let s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            Some(s)
        }
        "connect" => {
            let mut s = TcpStream::connect("127.0.0.1:3128").ok()?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
            s.write_all(req.as_bytes()).ok()?;
            let mut resp = [0u8; 256];
            let n = s.read(&mut resp).ok()?;
            let txt = String::from_utf8_lossy(&resp[..n]);
            if !txt.starts_with("HTTP/1.1 200") {
                return None;
            }
            Some(s)
        }
        "socks5" => {
            let mut s = TcpStream::connect("127.0.0.1:1080").ok()?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            s.write_all(&[0x05, 0x01, 0x00]).ok()?;
            let mut r1 = [0u8; 2];
            s.read_exact(&mut r1).ok()?;
            let hb = host.as_bytes();
            let mut req = vec![0x05, 0x01, 0x00, 0x03, hb.len() as u8];
            req.extend_from_slice(hb);
            req.extend_from_slice(&port.to_be_bytes());
            s.write_all(&req).ok()?;
            let mut r2 = [0u8; 10];
            s.read_exact(&mut r2).ok()?;
            if r2[1] != 0x00 {
                return None;
            }
            Some(s)
        }
        _ => None,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    // Usage:
    //   http <direct|connect|socks5|proxy> <dial_host> <port> <host_header>
    //   tls  <direct|connect|socks5> <dial_host> <port> <sni_or_NONE>
    //   ssh  <direct|connect|socks5> <dial_host> <port>
    let kind = args[1].as_str();
    let transport = args[2].as_str();
    let host = args[3].as_str();
    let port: u16 = args[4].parse().unwrap();

    if kind == "http" && transport == "proxy" {
        let host_hdr = args[5].as_str();
        let mut s = TcpStream::connect("127.0.0.1:3128").expect("proxy");
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let req = format!("GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
        let _ = s.write_all(req.as_bytes());
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        print!("{text}");
        if !text.starts_with("HTTP/1.1 200") {
            std::process::exit(21);
        }
        return;
    }

    let Some(mut s) = connect_target(transport, host, port) else {
        std::process::exit(20);
    };

    let payload: Vec<u8> = match kind {
        "http" => {
            let host_hdr = args[5].as_str();
            format!("GET / HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n").into_bytes()
        }
        "tls" => {
            let sni = if args[5] == "NONE" { None } else { Some(args[5].as_str()) };
            build_tls_client_hello(sni)
        }
        "ssh" => b"SSH-2.0-OpenSSH_9.6p1\r\n".to_vec(),
        _ => std::process::exit(2),
    };

    if s.write_all(&payload).is_err() {
        std::process::exit(22);
    }
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    if resp.is_empty() {
        std::process::exit(23);
    }
    let text = String::from_utf8_lossy(&resp);
    print!("{text}");
    if !text.contains("UPSTREAM_OK") {
        std::process::exit(24);
    }
}
"#,
    )
    .unwrap();

    let probe_bin = builder.path().join("l7_probe");
    let st = Command::new("rustc")
        .arg(&probe_src)
        .arg("-O")
        .arg("-o")
        .arg(&probe_bin)
        .status()
        .expect("compile l7_probe");
    assert!(st.success(), "compile l7_probe failed");

    // Local upstream echo server returning `HTTP/1.1 200 OK ... UPSTREAM_OK` and counting hits
    let hit_counter = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let srv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    srv_listener.set_nonblocking(true).unwrap();
    let srv_port = srv_listener.local_addr().unwrap().port();
    let hits_bg = Arc::clone(&hit_counter);
    let stop_bg = Arc::clone(&stop);
    let srv_handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match srv_listener.accept() {
                Ok((mut s, _)) => {
                    hits_bg.fetch_add(1, Ordering::Relaxed);
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nUPSTREAM_OK",
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let host_map = "www.google.com=127.0.0.1,tls-only.sbx.test=127.0.0.1,http-only.sbx.test=127.0.0.1,raw-tcp.sbx.test=127.0.0.1";

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["image", "import", "l7-img", "--from", rootfs.to_str().unwrap()],
    );
    assert!(st.success());
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["create", "--name", "l7-box", "--image", "l7-img"],
    );
    assert!(st.success());

    // Bind `l7-probe` with:
    //  - bare domain `www.google.com:<port>`        -> L7 HTTP + HTTPS ONLY
    //  - strict `https://tls-only.sbx.test:<port>`  -> L7 HTTPS (TLS SNI) ONLY
    //  - strict `http://http-only.sbx.test:<port>`  -> L7 HTTP (Host) ONLY
    //  - explicit `tcp://raw-tcp.sbx.test:<port>`   -> raw L4 TCP allowed
    let r_google = format!("www.google.com:{srv_port}");
    let r_https = format!("https://tls-only.sbx.test:{srv_port}");
    let r_http = format!("http://http-only.sbx.test:{srv_port}");
    let r_tcp = format!("tcp://raw-tcp.sbx.test:{srv_port}");

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli",
            "install",
            "l7-box",
            probe_bin.to_str().unwrap(),
            "--as",
            "/usr/local/bin/l7-probe",
            "--allow-net",
            &r_google,
            "--allow-net",
            &r_https,
            "--allow-net",
            &r_http,
            "--allow-net",
            &r_tcp,
            "--allow-private-net",
        ],
    );
    assert!(st.success());

    let script = format!(
        r#"
        set -e
        P={port}

        # 1) Bare domain `www.google.com`: valid HTTP (direct + proxy) & valid HTTPS SNI (direct + CONNECT + SOCKS5) => ALLOWED (5 hits)
        /usr/local/bin/l7-probe http direct www.google.com $P www.google.com:$P | grep -q UPSTREAM_OK && echo OK_GOOGLE_HTTP_DIRECT
        /usr/local/bin/l7-probe http proxy  www.google.com $P www.google.com:$P | grep -q UPSTREAM_OK && echo OK_GOOGLE_HTTP_PROXY
        /usr/local/bin/l7-probe tls  direct www.google.com $P www.google.com    | grep -q UPSTREAM_OK && echo OK_GOOGLE_TLS_DIRECT
        /usr/local/bin/l7-probe tls  connect www.google.com $P www.google.com   | grep -q UPSTREAM_OK && echo OK_GOOGLE_TLS_CONNECT
        /usr/local/bin/l7-probe tls  socks5 www.google.com $P www.google.com    | grep -q UPSTREAM_OK && echo OK_GOOGLE_TLS_SOCKS5

        # 2) Anti-spoofing on `www.google.com`: spoofed HTTP Host, spoofed TLS SNI, missing SNI, SSH raw TCP => ALL BLOCKED (0 upstream hits!)
        if /usr/local/bin/l7-probe http direct  www.google.com $P evil.com:$P 2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe http proxy   www.google.com $P evil.com:$P 2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe tls  direct  www.google.com $P evil.com    2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe tls  connect www.google.com $P evil.com    2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe tls  direct  www.google.com $P NONE        2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe ssh  direct  www.google.com $P             2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe ssh  connect www.google.com $P             2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe ssh  socks5  www.google.com $P             2>/dev/null; then exit 1; fi
        echo OK_GOOGLE_SPOOF_AND_RAW_BLOCKED

        # 3) Strict `https://tls-only.sbx.test`: TLS SNI allowed (1 hit), plain HTTP blocked!
        /usr/local/bin/l7-probe tls direct tls-only.sbx.test $P tls-only.sbx.test | grep -q UPSTREAM_OK && echo OK_HTTPS_ONLY_ALLOW
        if /usr/local/bin/l7-probe http direct tls-only.sbx.test $P tls-only.sbx.test:$P 2>/dev/null; then exit 1; fi
        if /usr/local/bin/l7-probe http proxy  tls-only.sbx.test $P tls-only.sbx.test:$P 2>/dev/null; then exit 1; fi
        echo OK_HTTPS_ONLY_BLOCKS_HTTP

        # 4) Strict `http://http-only.sbx.test`: HTTP allowed (1 hit), TLS ClientHello blocked!
        /usr/local/bin/l7-probe http direct http-only.sbx.test $P http-only.sbx.test:$P | grep -q UPSTREAM_OK && echo OK_HTTP_ONLY_ALLOW
        if /usr/local/bin/l7-probe tls direct http-only.sbx.test $P http-only.sbx.test 2>/dev/null; then exit 1; fi
        echo OK_HTTP_ONLY_BLOCKS_TLS

        # 5) Explicit `tcp://raw-tcp.sbx.test`: raw SSH TCP allowed (1 hit)!
        /usr/local/bin/l7-probe ssh direct raw-tcp.sbx.test $P | grep -q UPSTREAM_OK && echo OK_EXPLICIT_TCP_ALLOW
        "#,
        port = srv_port
    );

    let (st, res) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", host_map)],
        &["exec", "l7-box", "--", "sh", "-c", &script],
    );
    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    assert!(st.success(), "L7 HTTP/HTTPS E2E test failed: {res}");
    let stdout = res["data"]["stdout"].as_str().unwrap();
    for marker in [
        "OK_GOOGLE_HTTP_DIRECT",
        "OK_GOOGLE_HTTP_PROXY",
        "OK_GOOGLE_TLS_DIRECT",
        "OK_GOOGLE_TLS_CONNECT",
        "OK_GOOGLE_TLS_SOCKS5",
        "OK_GOOGLE_SPOOF_AND_RAW_BLOCKED",
        "OK_HTTPS_ONLY_ALLOW",
        "OK_HTTPS_ONLY_BLOCKS_HTTP",
        "OK_HTTP_ONLY_ALLOW",
        "OK_HTTP_ONLY_BLOCKS_TLS",
        "OK_EXPLICIT_TCP_ALLOW",
    ] {
        assert!(stdout.contains(marker), "missing {marker} in stdout:\n{stdout}");
    }

    // Exact 8 allowed connections reached upstream (5 google + 1 tls-only + 1 http-only + 1 explicit tcp)
    // and ZERO blocked attempts ever dialed the upstream server!
    assert_eq!(
        hit_counter.load(Ordering::Relaxed),
        8,
        "blocked L7 attempts must NEVER connect to the upstream server"
    );
    let events = res["data"]["net"]["events"].as_array().unwrap();
    for expected_reason in [
        "L7_HTTP_HOST_MISMATCH",
        "L7_TLS_SNI_MISMATCH",
        "L7_TLS_SNI_MISSING",
        "L7_NON_HTTP_HTTPS_BLOCKED",
        "L7_HTTP_NOT_ALLOWED",
        "L7_HTTPS_NOT_ALLOWED",
    ] {
        assert!(
            events.iter().any(|e| e["reason"] == expected_reason),
            "expected audit reason {expected_reason} in net.events: {events:?}"
        );
    }
}

#[test]
fn test_pass4_linux_allow_cmds_path_bypass_and_writable_rootfs_landlock() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    // Place a regular file directly at rootfs top-level (`/rootfs_file.txt`) so
    // `--writable-rootfs` Landlock exercises regular-file vs directory PathBeneath rights!
    fs::write(rootfs.join("rootfs_file.txt"), "top-level-file\n").unwrap();

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["image", "import", "p4-img", "--from", rootfs.to_str().unwrap()],
    );
    assert!(st.success());

    // 1) `--allow-cmds cat` MUST allow `/bin/cat` (trusted dir) and REJECT `/workspace/cat`!
    let (st, created) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "allow-box",
            "--image",
            "p4-img",
            "--allow-cmds",
            "cat",
        ],
    );
    assert!(st.success(), "create allow-box failed: {created}");

    // Stage a fake executable named `cat` + a target file inside `/workspace` via host fs_write.
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "fs",
            "write",
            "allow-box",
            "/workspace/cat",
            "--mode",
            "0755",
            "--content",
            "#!/bin/sh\necho PWNED\n",
        ],
    );
    assert!(st.success());
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "fs",
            "write",
            "allow-box",
            "/workspace/msg.txt",
            "--content",
            "SAFE_CAT\n",
        ],
    );
    assert!(st.success());

    let (st_ok, res_ok) = run_sbx(
        home.path(),
        &[],
        &["exec", "allow-box", "--", "cat", "/workspace/msg.txt"],
    );
    assert!(st_ok.success(), "trusted cat must succeed: {res_ok}");
    assert!(res_ok["data"]["stdout"].as_str().unwrap().contains("SAFE_CAT"));

    let (st_bypass, res_bypass) = run_sbx(
        home.path(),
        &[],
        &["exec", "allow-box", "--", "/workspace/cat"],
    );
    assert!(
        !st_bypass.success(),
        "/workspace/cat basename bypass must be denied: {res_bypass}"
    );
    assert_eq!(res_bypass["error"]["code"], "COMMAND_NOT_ALLOWED");

    // 2) `--writable-rootfs` with a regular file in `/` MUST NOT fail Landlock with EINVAL!
    let (st, wr_created) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "wr-box",
            "--image",
            "p4-img",
            "--writable-rootfs",
        ],
    );
    assert!(st.success(), "create wr-box failed: {wr_created}");

    let (st_wr, res_wr) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "wr-box",
            "--",
            "sh",
            "-c",
            "cat /rootfs_file.txt && echo WR_OK > /rootfs_file.txt && cat /rootfs_file.txt",
        ],
    );
    assert!(st_wr.success(), "--writable-rootfs exec failed: {res_wr}");
    let out = res_wr["data"]["stdout"].as_str().unwrap();
    assert!(out.contains("top-level-file") && out.contains("WR_OK"));
}

#[test]
fn test_pass5_linux_seccomp_dumpable_zero_and_cli_bound_ld_preload_lock() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, cli_alpha, _, _, _) = build_offline_linux_rootfs(builder.path());

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["image", "import", "p5-img", "--from", rootfs.to_str().unwrap()],
    );
    assert!(st.success());

    // Create a `--writable-rootfs` sandbox and install a network-bound CLI (`CliBound` mode) to verify BOTH:
    // 1) Seccomp blocks `prctl(PR_SET_DUMPABLE, 0)` with `EPERM` (cannot blind `/proc/<pid>/fd`).
    // 2) System library dirs and `/etc/ld.so.preload` are locked read-only even with `--writable-rootfs`.
    let (st, created) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "p5-box",
            "--image",
            "p5-img",
            "--writable-rootfs",
        ],
    );
    assert!(st.success(), "create p5-box failed: {created}");
    let (st, installed) = run_sbx(
        home.path(),
        &[],
        &[
            "cli",
            "install",
            "p5-box",
            cli_alpha.to_str().unwrap(),
            "--as",
            "/usr/local/bin/cli-alpha",
            "--allow-net",
            "example.com:80",
        ],
    );
    assert!(st.success(), "cli install p5-box failed: {installed}");

    let (st_p, res_p) = run_sbx(home.path(), &[], &["exec", "p5-box", "--", "/usr/bin/seccomp-probe"]);
    assert!(st_p.success(), "seccomp-probe failed: {res_p}");
    let probe_out = res_p["data"]["stdout"].as_str().unwrap();
    assert!(
        probe_out.contains(&format!("dumpable0=-1:{}", libc::EPERM)),
        "Seccomp MUST block prctl(PR_SET_DUMPABLE, 0) with EPERM, got: {probe_out}"
    );

    // Writing to `/etc/ld.so.preload`, unlinking it, or forging `/etc/ld.so.cache` MUST fail
    // with EROFS/EBUSY even though `--writable-rootfs` is enabled!
    for cmd in [
        "echo /workspace/evil.so > /etc/ld.so.preload",
        "rm -f /etc/ld.so.preload",
        "echo forged > /etc/ld.so.cache",
    ] {
        let (st_ld, res_ld) = run_sbx(home.path(), &[], &["exec", "p5-box", "--", "sh", "-c", cmd]);
        assert!(
            !st_ld.success() || res_ld["data"]["exit_code"].as_i64() != Some(0),
            "command '{cmd}' must fail under writable_rootfs + CliBound: {res_ld}"
        );
    }
}

#[test]
fn test_linux_cgroup_mode_required_fail_closed_and_auto_fallback() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["image", "import", "cg-img", "--from", rootfs.to_str().unwrap()],
    );
    assert!(st.success());

    // 1) Invalid limits must be rejected at `create` time with INVALID_ARGUMENT.
    let (st_bad, bad_res) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "cg-bad",
            "--image",
            "cg-img",
            "--memory-mb",
            "16",
            "--memory-high-mb",
            "32",
        ],
    );
    assert!(!st_bad.success());
    assert_eq!(bad_res["error"]["code"], "INVALID_ARGUMENT");

    // 2) Auto mode succeeds regardless of whether host cgroup v2 is delegated.
    let (st_ok, _) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "cg-auto",
            "--image",
            "cg-img",
            "--memory-mb",
            "64",
            "--cpu-cores",
            "0.5",
            "--pids-max",
            "64",
            "--cgroup-mode",
            "auto",
        ],
    );
    assert!(st_ok.success());

    let (st_run, run_res) = run_sbx(
        home.path(),
        &[],
        &["exec", "cg-auto", "--", "sh", "-c", "echo cg_ok"],
    );
    assert!(st_run.success(), "auto cgroup exec failed: {run_res}");
    assert_eq!(run_res["data"]["stdout"], "cg_ok\n");
    assert_eq!(run_res["data"]["oom_killed"], false);

    // 3) Reject --cgroup-root escaping /sys/fs/cgroup under --cgroup-mode required.
    let (st_esc, esc_res) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "cg-auto",
            "--cgroup-root",
            "/tmp",
            "--cgroup-mode",
            "required",
            "--",
            "sh",
            "-c",
            "echo should_not_run",
        ],
    );
    assert!(!st_esc.success(), "escaped --cgroup-root must fail closed: {esc_res}");
    assert!(
        matches!(
            esc_res["error"]["code"].as_str(),
            Some("PATH_ESCAPE_DENIED" | "ISOLATION_FAILED")
        ),
        "unexpected error code: {esc_res}"
    );

    // 4) If host has NO writable cgroup v2 delegation, `--cgroup-mode required` MUST fail closed
    //    and `--cgroup-mode auto` MUST report `cgroup_enforced: false`.
    let explicit_root = std::env::var_os("RSANDBOX_CGROUP_ROOT").map(std::path::PathBuf::from);
    let caps = rsandbox::runtime::linux::cgroup::detect_capabilities(explicit_root.as_deref());
    if !caps.available {
        assert_eq!(run_res["data"]["resource_usage"]["cgroup_enforced"], false);
        let (st_req, req_res) = run_sbx(
            home.path(),
            &[],
            &[
                "exec",
                "cg-auto",
                "--cgroup-mode",
                "required",
                "--",
                "sh",
                "-c",
                "echo must_not_run",
            ],
        );
        assert!(!st_req.success(), "required mode without cgroup delegation must fail closed: {req_res}");
        assert_eq!(req_res["error"]["code"], "ISOLATION_FAILED");
    }
}

#[test]
fn test_linux_cgroups_v2_hard_memory_oom_cpu_quota_pids_max_and_cgroupns() {
    let explicit_root = std::env::var_os("RSANDBOX_CGROUP_ROOT").map(std::path::PathBuf::from);
    let caps = rsandbox::runtime::linux::cgroup::detect_capabilities(explicit_root.as_deref());
    if !caps.available
        || !caps.controllers.iter().any(|c| c == "memory")
        || !caps.controllers.iter().any(|c| c == "cpu")
        || !caps.controllers.iter().any(|c| c == "pids")
    {
        if std::env::var("RSANDBOX_REQUIRE_CGROUP_V2").as_deref() == Ok("1") {
            panic!(
                "RSANDBOX_REQUIRE_CGROUP_V2=1 is set, but delegated writable cpu/memory/pids cgroups v2 subtree is unavailable: {:?}",
                caps.reason
            );
        }
        eprintln!(
            "skipping real kernel cgroups v2 enforcement test (no delegated writable cpu/memory/pids subtree: {:?})",
            caps.reason
        );
        return;
    }

    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["image", "import", "cg-hard", "--from", rootfs.to_str().unwrap()],
    );
    assert!(st.success());

    // 1) Virtual-memory reservation decoupling + multi-process RSS OOM kill + cgroupns hiding.
    let (st, created) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "cg-mem",
            "--image",
            "cg-hard",
            "--memory-mb",
            "32",
            "--pids-max",
            "64",
            "--cgroup-mode",
            "required",
        ],
    );
    assert!(st.success(), "create cg-mem failed: {created}");

    // 1a) Reserve 256 MiB virtual address space but touch only 1 MiB RSS -> MUST SUCCEED
    //     (proves RLIMIT_AS is decoupled from memory_limit_bytes when cgroups v2 memory is active!).
    let (st_vmem, vmem_res) = run_sbx(
        home.path(),
        &[],
        &["exec", "cg-mem", "--", "/usr/bin/cgroup-probe", "vmem", "256", "1"],
    );
    assert!(st_vmem.success(), "256 MiB virtual mmap touching 1 MiB RSS must succeed under 32 MiB memory.max: {vmem_res}");
    assert_eq!(vmem_res["data"]["stdout"], "VMEM_OK\n");
    assert_eq!(vmem_res["data"]["oom_killed"], false);
    assert_eq!(vmem_res["data"]["resource_usage"]["cgroup_enforced"], true);

    // 1b) Cgroup namespace isolates `/proc/self/cgroup` to `0::/`.
    let (st_ns, ns_res) = run_sbx(home.path(), &[], &["exec", "cg-mem", "--", "cat", "/proc/self/cgroup"]);
    assert!(st_ns.success(), "cat /proc/self/cgroup failed: {ns_res}");
    assert_eq!(
        ns_res["data"]["stdout"].as_str().unwrap().trim(),
        "0::/",
        "CLONE_NEWCGROUP must hide host cgroup path"
    );

    // 1c) 2 forked children each dirtying 24 MiB (48 MiB > 32 MiB memory.max) -> MUST be OOM-killed!
    let (st_oom, oom_res) = run_sbx(
        home.path(),
        &[],
        &["exec", "cg-mem", "--", "/usr/bin/cgroup-probe", "rss_fork", "2", "24"],
    );
    assert!(
        !st_oom.success() || oom_res["data"]["oom_killed"] == true,
        "48 MiB multi-process RSS under 32 MiB memory.max must trigger OOM kill: {oom_res}"
    );
    assert_eq!(
        oom_res["data"]["oom_killed"], true,
        "expected oom_killed=true in ExecResultData: {oom_res}"
    );
    assert!(
        oom_res["data"]["resource_usage"]["memory_peak_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 1d) Encrypted sandbox OOM survival: Stage 1 stays outside workload cgroup so encrypted
    //     tmpfs flushes cleanly even when Stage 2 gets OOM-killed!
    let key_file = builder.path().join("master.key");
    fs::write(&key_file, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff").unwrap();
    let (st_ec, ec_res) = run_sbx(
        home.path(),
        &[],
        &[
            "--key-file",
            key_file.to_str().unwrap(),
            "create",
            "--name",
            "cg-enc",
            "--image",
            "cg-hard",
            "--encrypted",
            "--memory-mb",
            "32",
            "--cgroup-mode",
            "required",
        ],
    );
    assert!(st_ec.success(), "create cg-enc failed: {ec_res}");
    let (st_w, w_res) = run_sbx(
        home.path(),
        &[],
        &[
            "--key-file",
            key_file.to_str().unwrap(),
            "exec",
            "cg-enc",
            "--",
            "sh",
            "-c",
            "echo SURVIVED_OOM > /workspace/proof.txt && /usr/bin/cgroup-probe rss_fork 2 24",
        ],
    );
    assert!(!st_w.success() || w_res["data"]["oom_killed"] == true);
    assert_eq!(w_res["data"]["oom_killed"], true, "encrypted workload should be OOM-killed: {w_res}");
    let (st_r, r_res) = run_sbx(
        home.path(),
        &[],
        &[
            "--key-file",
            key_file.to_str().unwrap(),
            "fs",
            "read",
            "cg-enc",
            "/workspace/proof.txt",
        ],
    );
    assert!(st_r.success(), "Stage 1 must flush encrypted tmpfs cleanly after Stage 2 OOM: {r_res}");
    assert_eq!(r_res["data"]["content"], "SURVIVED_OOM\n");

    // 2) Fork-bomb protection via `pids.max = 10`!
    let (st_p, p_res) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "cg-pids",
            "--image",
            "cg-hard",
            "--pids-max",
            "10",
            "--cgroup-mode",
            "required",
        ],
    );
    assert!(st_p.success(), "create cg-pids failed: {p_res}");
    let (st_fb, fb_res) = run_sbx(
        home.path(),
        &[],
        &["exec", "cg-pids", "--", "/usr/bin/cgroup-probe", "forkbomb", "32"],
    );
    assert!(st_fb.success(), "forkbomb probe failed: {fb_res}");
    let fb_out = fb_res["data"]["stdout"].as_str().unwrap();
    assert!(
        !fb_out.contains("FORK_FAIL=0"),
        "pids.max=10 MUST reject excess forks with EAGAIN, got: {fb_out} full={fb_res}"
    );
    assert!(
        fb_res["data"]["resource_usage"]["pids_rejected"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "pids.events max counter must record rejected forks: {fb_res}"
    );

    // 3) CPU quota throttling via `--cpu-cores 0.2` (`20000 100000`)!
    let (st_c, c_res) = run_sbx(
        home.path(),
        &[],
        &[
            "create",
            "--name",
            "cg-cpu",
            "--image",
            "cg-hard",
            "--cpu-cores",
            "0.2",
            "--cgroup-mode",
            "required",
        ],
    );
    assert!(st_c.success(), "create cg-cpu failed: {c_res}");
    let (st_burn, burn_res) = run_sbx(
        home.path(),
        &[],
        &["exec", "cg-cpu", "--", "/usr/bin/cgroup-probe", "cpuburn", "500"],
    );
    assert!(st_burn.success(), "cpuburn probe failed: {burn_res}");
    let cpu_usage = burn_res["data"]["resource_usage"]["cpu_usage_us"]
        .as_u64()
        .unwrap_or(0);
    let nr_throttled = burn_res["data"]["resource_usage"]["cpu_nr_throttled"]
        .as_u64()
        .unwrap_or(0);
    let throttled_us = burn_res["data"]["resource_usage"]["cpu_throttled_us"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        nr_throttled > 0 && throttled_us > 0,
        "cpu.max=0.2 cores over 500ms burn MUST throttle: {burn_res}"
    );
    assert!(
        cpu_usage > 0 && cpu_usage < 260_000,
        "cpu_usage_us ({cpu_usage}) should stay well below 500ms wall time under 0.2 core cap: {burn_res}"
    );
}

#[test]
fn test_rt02_cow_dirty_exec_mapping_blocked_by_caller_verifier() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    // Build a defensive probe binary that can optionally dirty one COW page in its own
    // file-backed `.text` segment (`mprotect(RW)` -> rewrite same byte -> `mprotect(RX)`)
    // before making an outbound HTTP call, verifying RT-02 `/proc/<pid>/smaps` detection.
    let probe_src = builder.path().join("cow_probe.c");
    fs::write(
        &probe_src,
        r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *mode = argv[1];
    const char *host = argv[2];
    const char *port = argv[3];

    if (strcmp(mode, "dirty_cow") == 0) {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps <= 0) ps = 4096;
        int exe_fd = open("/proc/self/exe", O_RDONLY);
        if (exe_fd < 0) { perror("open /proc/self/exe"); return 9; }
        void *pg = mmap(NULL, (size_t)ps, PROT_READ | PROT_EXEC, MAP_PRIVATE, exe_fd, 0);
        close(exe_fd);
        if (pg == MAP_FAILED) { perror("mmap"); return 10; }
        if (mprotect(pg, (size_t)ps, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            return 11;
        }
        volatile unsigned char *p = (volatile unsigned char *)pg;
        *p = *p;
        if (mprotect(pg, (size_t)ps, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            return 12;
        }
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return 20;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) return 21;
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return 22;
    }
    char req[256];
    int n = snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n", host, port);
    if (write(fd, req, (size_t)n) < 0) return 23;
    char buf[512];
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    freeaddrinfo(res);
    if (r <= 0) return 24;
    buf[r] = '\0';
    printf("%s", buf);
    return 0;
}
"#,
    )
    .unwrap();
    let probe_bin = builder.path().join("cow_probe");
    let st = Command::new("gcc")
        .arg(&probe_src)
        .arg("-o")
        .arg(&probe_bin)
        .status()
        .expect("compile cow_probe.c");
    assert!(st.success(), "compile cow_probe.c failed");

    let srv = LocalHttpServer::start("COW_UPSTREAM_OK", 1);
    let host_map = "cow.sbx.test=127.0.0.1";
    let rule = format!("cow.sbx.test:{}", srv.port);

    let (st, _) = run_sbx(home.path(), &[], &["image", "import", "rt02-img", "--from", rootfs.to_str().unwrap()]);
    assert!(st.success());
    let (st, _) = run_sbx(home.path(), &[], &["create", "--name", "rt02-box", "--image", "rt02-img"]);
    assert!(st.success());
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli", "install", "rt02-box", probe_bin.to_str().unwrap(),
            "--as", "/usr/local/bin/cow-probe",
            "--allow-net", &rule,
            "--allow-private-net",
        ],
    );
    assert!(st.success());

    // 1) Clean invocation MUST succeed.
    let (st_ok, res_ok) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", host_map)],
        &["exec", "rt02-box", "--", "/usr/local/bin/cow-probe", "clean", "cow.sbx.test", &srv.port.to_string()],
    );
    assert!(st_ok.success(), "clean cow-probe must succeed: {res_ok}");
    assert!(res_ok["data"]["stdout"].as_str().unwrap().contains("COW_UPSTREAM_OK"));

    // 2) Dirty COW executable page MUST be rejected by smaps Private_Dirty check!
    let (st_bad, res_bad) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", host_map)],
        &["exec", "rt02-box", "--", "/usr/local/bin/cow-probe", "dirty_cow", "cow.sbx.test", &srv.port.to_string()],
    );
    assert!(!st_bad.success(), "dirty COW executable mapping must be blocked: {res_bad}");
    let events = res_bad["data"]["net"]["events"].as_array().unwrap();
    assert!(
        events.iter().any(|e| e["reason"] == "CLI_TAMPERED_DIRTY_EXEC_MAPPING"),
        "expected CLI_TAMPERED_DIRTY_EXEC_MAPPING in net.events: {events:?}"
    );
}

#[test]
fn test_rt03_multi_port_dynamic_bind_conflict_fails_closed() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, cli_alpha, _, _, _) = build_offline_linux_rootfs(builder.path());

    // Tiny port squatter running inside the sandbox netns to provoke an EADDRINUSE conflict
    // on one port of a multi-port domain allowlist rule.
    let squat_src = builder.path().join("port_squat.c");
    fs::write(
        &squat_src,
        r#"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int port = atoi(argv[1]);
    const char *ready_path = argv[2];
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 10;
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 11;
    if (listen(fd, 4) != 0) return 12;
    FILE *f = fopen(ready_path, "w");
    if (f) { fputs("READY\n", f); fclose(f); }
    sleep(15);
    return 0;
}
"#,
    )
    .unwrap();
    let squat_bin = builder.path().join("port_squat");
    let st = Command::new("gcc")
        .arg(&squat_src)
        .arg("-o")
        .arg(&squat_bin)
        .status()
        .expect("compile port_squat.c");
    assert!(st.success());
    install_elf_with_libs(&squat_bin, "/usr/bin/port-squat", &rootfs);

    let srv = LocalHttpServer::start("MULTI_PORT_OK", 1);
    let conflict_port: u16 = if srv.port == 44444 { 44445 } else { 44444 };
    let host_map = "multi.sbx.test=127.0.0.1";
    let rule_a = format!("multi.sbx.test:{}", srv.port);
    let rule_b = format!("multi.sbx.test:{conflict_port}");

    let (st, _) = run_sbx(home.path(), &[], &["image", "import", "rt03-img", "--from", rootfs.to_str().unwrap()]);
    assert!(st.success());
    let (st, _) = run_sbx(home.path(), &[], &["create", "--name", "rt03-box", "--image", "rt03-img"]);
    assert!(st.success());
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli", "install", "rt03-box", cli_alpha.to_str().unwrap(),
            "--as", "/usr/local/bin/cli-alpha",
            "--allow-net", &rule_a,
            "--allow-net", &rule_b,
            "--allow-private-net",
        ],
    );
    assert!(st.success());

    let script = format!(
        r#"
        set -e
        /usr/bin/port-squat {cp} /workspace/squat_ready &
        SPID=$!
        i=0
        while [ ! -f /workspace/squat_ready ] && [ $i -lt 50 ]; do
            sleep 0.05
            i=$((i+1))
        done
        [ -f /workspace/squat_ready ]
        # While port {cp} is squatted, DNS dynamic bind for multi.sbx.test MUST fail closed!
        if /usr/local/bin/cli-alpha direct multi.sbx.test {sp} 2>/dev/null; then
            kill $SPID 2>/dev/null || true
            echo UNEXPECTED_PARTIAL_ALLOW
            exit 1
        fi
        echo CONFLICT_DENIED_OK
        kill $SPID 2>/dev/null || true
        wait $SPID 2>/dev/null || true
        # After conflict clears, atomic rollback must allow clean re-allocation & connection!
        /usr/local/bin/cli-alpha direct multi.sbx.test {sp} | grep -q MULTI_PORT_OK
        echo RECOVERY_OK
        "#,
        cp = conflict_port,
        sp = srv.port,
    );
    let (st, res) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", host_map)],
        &["exec", "rt03-box", "--", "sh", "-c", &script],
    );
    assert!(st.success(), "RT-03 multi-port atomic rollback test failed: {res}");
    let stdout = res["data"]["stdout"].as_str().unwrap();
    assert!(stdout.contains("CONFLICT_DENIED_OK") && stdout.contains("RECOVERY_OK"), "stdout={stdout}");
    let events = res["data"]["net"]["events"].as_array().unwrap();
    assert!(
        events.iter().any(|e| e["reason"] == "DYNAMIC_BIND_FAILED"),
        "expected DYNAMIC_BIND_FAILED in net.events: {events:?}"
    );
}

#[test]
fn test_rt04_writable_rootfs_locks_usr_and_etc_ssl_under_cli_bound_and_allow_cmds() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, cli_alpha, _, _, _) = build_offline_linux_rootfs(builder.path());

    // Populate `/etc/ssl/certs/ca.pem` so both `/etc/ssl` and `/usr` exist in the rootfs.
    fs::create_dir_all(rootfs.join("etc/ssl/certs")).unwrap();
    fs::write(rootfs.join("etc/ssl/certs/ca.pem"), "TEST_CA\n").unwrap();

    let (st, _) = run_sbx(home.path(), &[], &["image", "import", "rt04-img", "--from", rootfs.to_str().unwrap()]);
    assert!(st.success());

    // 1) `--writable-rootfs` + `CliBound`
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &["create", "--name", "rt04-cli", "--image", "rt04-img", "--writable-rootfs"],
    );
    assert!(st.success());
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli", "install", "rt04-cli", cli_alpha.to_str().unwrap(),
            "--as", "/usr/local/bin/cli-alpha",
            "--allow-net", "example.com:80",
        ],
    );
    assert!(st.success());

    // 2) `--writable-rootfs` + `--allow-cmds`
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "create", "--name", "rt04-cmds", "--image", "rt04-img",
            "--writable-rootfs", "--allow-cmds", "sh,mv,ln,cat,rm",
        ],
    );
    assert!(st.success());

    for sbx_name in ["rt04-cli", "rt04-cmds"] {
        for forbidden_cmd in [
            "mv /etc/ssl /etc/ssl.old",
            "echo rogue > /etc/ssl/certs/rogue.pem",
            "mv /usr/local /usr/local.old",
            "ln -s /workspace /usr/evil_link",
            "echo pwn > /usr/pwn",
        ] {
            let (st_f, res_f) = run_sbx(
                home.path(),
                &[],
                &["exec", sbx_name, "--", "sh", "-c", forbidden_cmd],
            );
            let exit_code = res_f["data"]["exit_code"].as_i64().unwrap_or(-1);
            assert!(
                !st_f.success() || exit_code != 0,
                "{sbx_name}: '{forbidden_cmd}' MUST fail under --writable-rootfs system lock: {res_f}"
            );
            assert_ne!(exit_code, 127, "{sbx_name}: command binary missing for '{forbidden_cmd}': {res_f}");
        }
        // Workspace writes & reading intact `/etc/ssl/certs/ca.pem` still work cleanly.
        let (st_ok, res_ok) = run_sbx(
            home.path(),
            &[],
            &["exec", sbx_name, "--", "sh", "-c", "echo WS_OK > /workspace/ok.txt && cat /workspace/ok.txt /etc/ssl/certs/ca.pem"],
        );
        assert!(st_ok.success(), "{sbx_name}: workspace write failed: {res_ok}");
        assert_eq!(res_ok["data"]["stdout"], "WS_OK\nTEST_CA\n");
    }
}

#[test]
fn test_rt06_unencrypted_interactive_sync_ctrl_terminates_child_tree() {
    use std::io::BufRead;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    let (st, _) = run_sbx(home.path(), &[], &["image", "import", "rt06-img", "--from", rootfs.to_str().unwrap()]);
    assert!(st.success());
    let (st, _) = run_sbx(home.path(), &[], &["create", "--name", "rt06-plain", "--image", "rt06-img"]);
    assert!(st.success());

    // Create a Unix socketpair for `--sync-ctrl-fd`; clear FD_CLOEXEC only on the child end inside pre_exec.
    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) }, 0);
    let mut parent_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let child_fd_owned = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let child_fd_raw = fds[1];

    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let mut cmd = Command::new(bin);
    cmd.arg("--home")
        .arg(home.path())
        .args([
            "exec",
            "rt06-plain",
            "--interactive",
            "--sync-ctrl-fd",
            &child_fd_raw.to_string(),
            "--",
            "sh",
            "-c",
            "sleep 30 & SPID=$!; echo READY; wait $SPID",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(child_fd_raw, libc::F_GETFD);
            if flags < 0 || libc::fcntl(child_fd_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn interactive plain sandbox");
    drop(child_fd_owned);

    let mut out_reader = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out_reader.read_line(&mut line).expect("read READY line");
    assert_eq!(line.trim(), "READY");

    // Send `T` (SIGTERM) via sync_ctrl_fd: Stage 1 MUST still have host `/proc` (RT-06)
    // to walk `/proc/<stage2_pid>/task/*/children` and kill `sleep 30` promptly!
    let t0 = Instant::now();
    parent_end.write_all(b"T").expect("write T");
    let mut ack = [0u8; 1];
    parent_end.read_exact(&mut ack).expect("read ack");
    assert_eq!(ack[0], b'O', "expected OK ack from Stage 1 sync_ctrl_fd");

    let mut exited = false;
    while t0.elapsed() < Duration::from_secs(5) {
        if child.try_wait().expect("try_wait").is_some() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !exited {
        let _ = child.kill();
    }
    let _ = child.wait();
    assert!(exited, "RT-06 regression: unencrypted interactive sandbox hung on SIGTERM via sync_ctrl_fd");
}

#[test]
fn test_rt07_readonly_data_mount_enforces_ro_noexec_nodev() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    let host_data = builder.path().join("host_ro_data");
    fs::create_dir_all(&host_data).unwrap();
    fs::write(host_data.join("readme.txt"), "RO_DATA_OK\n").unwrap();
    let script_path = host_data.join("run.sh");
    fs::write(&script_path, "#!/bin/sh\necho SHOULD_NOT_EXEC\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let (st, _) = run_sbx(home.path(), &[], &["image", "import", "rt07-img", "--from", rootfs.to_str().unwrap()]);
    assert!(st.success());
    let (st, _) = run_sbx(home.path(), &[], &["create", "--name", "rt07-box", "--image", "rt07-img"]);
    assert!(st.success());

    let mount_arg = format!("{}:/data/ro_vol:ro", host_data.display());
    let (st, res) = run_sbx(
        home.path(),
        &[],
        &[
            "exec",
            "rt07-box",
            "--mount",
            &mount_arg,
            "--",
            "sh",
            "-c",
            "cat /data/ro_vol/readme.txt && \
             (echo x > /data/ro_vol/new.txt 2>/dev/null && exit 1 || echo RO_ENFORCED) && \
             (/data/ro_vol/run.sh 2>/dev/null && exit 1 || echo NOEXEC_ENFORCED)",
        ],
    );
    assert!(st.success(), "RT-07 readonly data mount test failed: {res}");
    let stdout = res["data"]["stdout"].as_str().unwrap();
    assert!(stdout.contains("RO_DATA_OK") && stdout.contains("RO_ENFORCED") && stdout.contains("NOEXEC_ENFORCED"), "stdout={stdout}");
}

#[test]
fn test_rt01_shut_wr_fd_reclamation_blocked_before_response() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, _, _, _, _) = build_offline_linux_rootfs(builder.path());

    // Build a bound CLI probe that supports:
    //   1) `halfclose_self <direct|proxy> <host> <port>` — legitimate bound CLI calling `shutdown(SHUT_WR)` and reading response itself.
    //   2) `halfclose_xfer <direct|proxy> <host> <port> <unix_sock>` — sends request, calls `shutdown(SHUT_WR)` (causing proxy `dst.eof = true`),
    //      transfers the TCP FD via `SCM_RIGHTS` to an unbound receiver, waits for ACK, closes FD, and exits.
    // And an unbound `fd-receiver <unix_sock>` that receives the TCP FD via `SCM_RIGHTS` and attempts to read upstream response bytes.
    let probe_src = builder.path().join("rt01_probe.c");
    fs::write(
        &probe_src,
        r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int dial_tcp(const char *host, const char *port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd >= 0 && connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int send_fd(const char *sock_path, int fd_to_send) {
    int ufd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ufd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    if (connect(ufd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(ufd); return -1; }
    char dummy = 'X';
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));
    if (sendmsg(ufd, &msg, 0) < 0) { close(ufd); return -1; }
    char ack = 0;
    (void)read(ufd, &ack, 1);
    close(ufd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    const char *mode = argv[1];
    const char *transport = argv[2];
    const char *host = argv[3];
    const char *port = argv[4];
    int fd = (strcmp(transport, "proxy") == 0) ? dial_tcp("127.0.0.1", "3128") : dial_tcp(host, port);
    if (fd < 0) return 10;
    char req[512];
    int n = (strcmp(transport, "proxy") == 0)
        ? snprintf(req, sizeof(req), "GET http://%s:%s/ HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n", host, port, host, port)
        : snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n", host, port);
    if (write(fd, req, (size_t)n) != n) return 11;
    if (shutdown(fd, SHUT_WR) != 0) return 12;

    if (strcmp(mode, "halfclose_xfer") == 0 && argc >= 6) {
        // Wait 40ms after SHUT_WR so the gateway completes auth, upstream connect, request flush,
        // and observes client EOF (`dst.eof = true`) before the FD is transferred via SCM_RIGHTS.
        usleep(40000);
        if (send_fd(argv[5], fd) != 0) return 13;
        close(fd);
        return 0;
    }
    char buf[1024];
    ssize_t r;
    int got = 0;
    while ((r = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[r] = '\0';
        printf("%s", buf);
        got += (int)r;
    }
    close(fd);
    return got > 0 ? 0 : 14;
}
"#,
    )
    .unwrap();
    let probe_bin = builder.path().join("rt01_probe");
    assert!(Command::new("gcc").arg(&probe_src).arg("-o").arg(&probe_bin).status().unwrap().success());

    let recv_src = builder.path().join("fd_receiver.c");
    fs::write(
        &recv_src,
        r#"
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *sock_path = argv[1];
    const char *ready_path = argv[2];
    unlink(sock_path);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return 10;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 11;
    if (listen(srv, 1) != 0) return 12;
    FILE *rf = fopen(ready_path, "w");
    if (rf) { fputs("READY\n", rf); fclose(rf); }
    int cli = accept(srv, NULL, NULL);
    if (cli < 0) return 13;
    char dummy = 0;
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    if (recvmsg(cli, &msg, 0) <= 0) return 14;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) return 15;
    int stolen_fd = -1;
    memcpy(&stolen_fd, CMSG_DATA(cmsg), sizeof(int));
    char ack = 'K';
    (void)write(cli, &ack, 1);
    close(cli);
    close(srv);
    char buf[1024];
    ssize_t total = 0, r;
    while ((r = read(stolen_fd, buf, sizeof(buf) - 1)) > 0) {
        buf[r] = '\0';
        printf("%s", buf);
        total += r;
    }
    close(stolen_fd);
    return total > 0 ? 0 : 20;
}
"#,
    )
    .unwrap();
    let recv_bin = builder.path().join("fd_receiver");
    assert!(Command::new("gcc").arg(&recv_src).arg("-o").arg(&recv_bin).status().unwrap().success());
    install_elf_with_libs(&recv_bin, "/usr/bin/fd-receiver", &rootfs);

    // Delayed HTTP upstream server (150ms response delay gives deterministic time for SHUT_WR + SCM_RIGHTS transfer).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let srv_handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    std::thread::spawn(move || {
                        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut req = [0u8; 1024];
                        let _ = s.read(&mut req);
                        std::thread::sleep(std::time::Duration::from_millis(150));
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nSECRET_RESPONSE_RT01");
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let host_map = "rt01.sbx.test=127.0.0.1";
    let rule = format!("rt01.sbx.test:{srv_port}");
    let (st, _) = run_sbx(home.path(), &[], &["image", "import", "rt01-img", "--from", rootfs.to_str().unwrap()]);
    assert!(st.success());
    let (st, _) = run_sbx(home.path(), &[], &["create", "--name", "rt01-box", "--image", "rt01-img"]);
    assert!(st.success());
    let (st, _) = run_sbx(
        home.path(),
        &[],
        &[
            "cli", "install", "rt01-box", probe_bin.to_str().unwrap(),
            "--as", "/usr/local/bin/rt01-probe",
            "--allow-net", &rule,
            "--allow-private-net",
        ],
    );
    assert!(st.success());

    let script = format!(
        r#"
        set -e
        P={port}
        # 1) Legitimate bound CLI calling SHUT_WR and reading response itself MUST succeed (direct & proxy).
        /usr/local/bin/rt01-probe halfclose_self direct rt01.sbx.test $P | grep -q SECRET_RESPONSE_RT01
        echo SELF_DIRECT_OK
        /usr/local/bin/rt01-probe halfclose_self proxy  rt01.sbx.test $P | grep -q SECRET_RESPONSE_RT01
        echo SELF_PROXY_OK

        # 2) SHUT_WR + SCM_RIGHTS reclamation to unbound fd-receiver MUST be blocked (direct & proxy)!
        for mode in direct proxy; do
            rm -f /workspace/r_ready /workspace/xfer.sock /workspace/stolen.out
            /usr/bin/fd-receiver /workspace/xfer.sock /workspace/r_ready > /workspace/stolen.out &
            RPID=$!
            i=0
            while [ ! -f /workspace/r_ready ] && [ $i -lt 50 ]; do sleep 0.02; i=$((i+1)); done
            [ -f /workspace/r_ready ]
            /usr/local/bin/rt01-probe halfclose_xfer $mode rt01.sbx.test $P /workspace/xfer.sock
            wait $RPID || true
            if grep -q SECRET_RESPONSE_RT01 /workspace/stolen.out; then
                echo "PAYLOAD_LEAKED_ON_$mode:$(cat /workspace/stolen.out)"
                exit 1
            fi
            echo "XFER_BLOCKED_$mode"
        done
        "#,
        port = srv_port,
    );
    let (st, res) = run_sbx(
        home.path(),
        &[("RSANDBOX_HOST_MAP", host_map)],
        &["exec", "rt01-box", "--", "sh", "-c", &script],
    );
    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    assert!(st.success(), "RT-01 SHUT_WR + SCM_RIGHTS reclamation defense test failed: {res}");
    let stdout = res["data"]["stdout"].as_str().unwrap();
    for marker in ["SELF_DIRECT_OK", "SELF_PROXY_OK", "XFER_BLOCKED_direct", "XFER_BLOCKED_proxy"] {
        assert!(stdout.contains(marker), "missing {marker} in stdout:\n{stdout}");
    }
    let events = res["data"]["net"]["events"].as_array().unwrap();
    let blocked_reverify = events
        .iter()
        .filter(|e| e["allowed"] == false && e["reason"] == "CLI_HAS_NO_NET_BINDING")
        .count();
    assert!(
        blocked_reverify >= 2,
        "expected >= 2 blocked CLI_HAS_NO_NET_BINDING events (direct + proxy) in net.events: {events:?}"
    );
}

#[test]
fn test_rt04_custom_path_and_non_usr_cli_ancestor_rename_blocked() {
    let builder = TempDir::new().unwrap();
    let home = TempDir::new_in("/var/tmp").unwrap();
    let (rootfs, cli_alpha, _, _, _) = build_offline_linux_rootfs(builder.path());

    // Populate a custom PATH directory `/opt/tools/bin` outside `/usr` (allowed by `safe_readonly_path_dirs`).
    fs::create_dir_all(rootfs.join("opt/tools/bin")).unwrap();
    fs::copy(rootfs.join("bin/cat"), rootfs.join("opt/tools/bin/cat")).unwrap();
    fs::set_permissions(rootfs.join("opt/tools/bin/cat"), fs::Permissions::from_mode(0o755)).unwrap();

    let (st, _) = run_sbx(home.path(), &[], &["image", "import", "opt-img", "--from", rootfs.to_str().unwrap()]);
    assert!(st.success());

    // 1) `--writable-rootfs --allow-cmds` with custom `PATH=/opt/tools/bin:/usr/bin:/bin`
    let (st, created) = run_sbx(
        home.path(),
        &[],
        &[
            "create", "--name", "opt-cmds", "--image", "opt-img",
            "--writable-rootfs", "--allow-cmds", "sh,mv,mkdir,cp,cat",
            "--env", "PATH=/opt/tools/bin:/usr/bin:/bin",
        ],
    );
    assert!(st.success(), "create opt-cmds failed: {created}");

    // 2) `--writable-rootfs` + `cli_bound` with sealed CLI installed under `/opt/custom/bin/cli-alpha`
    let (st, created2) = run_sbx(
        home.path(),
        &[],
        &["create", "--name", "opt-cli", "--image", "opt-img", "--writable-rootfs"],
    );
    assert!(st.success(), "create opt-cli failed: {created2}");
    let (st, inst) = run_sbx(
        home.path(),
        &[],
        &[
            "cli", "install", "opt-cli", cli_alpha.to_str().unwrap(),
            "--as", "/opt/custom/bin/cli-alpha",
            "--allow-net", "example.com:80",
        ],
    );
    assert!(st.success(), "cli install under /opt/custom/bin failed: {inst}");

    for (sbx_name, forbidden_cmds) in [
        ("opt-cmds", vec!["mv /opt/tools /opt/tools.old", "mv /opt /opt.old", "mkdir -p /opt/evil", "echo pwn > /opt/tools/bin/cat"]),
        ("opt-cli", vec!["mv /opt/custom /opt/custom.old", "mv /opt /opt.old", "mkdir -p /opt/evil", "echo pwn > /opt/custom/bin/cli-alpha"]),
    ] {
        for cmd in forbidden_cmds {
            let (st_f, res_f) = run_sbx(home.path(), &[], &["exec", sbx_name, "--", "sh", "-c", cmd]);
            let code = res_f["data"]["exit_code"].as_i64().unwrap_or(-1);
            assert!(
                !st_f.success() || code != 0,
                "{sbx_name}: ancestor rename/tamper '{cmd}' MUST fail under --writable-rootfs: {res_f}"
            );
            assert_ne!(code, 127, "{sbx_name}: binary missing for '{cmd}': {res_f}");
        }
    }

    // 3) `--env PATH=/workspace/evil:/usr/bin:/bin` at exec time under `--allow-cmds` MUST sanitize `/workspace/evil` out of `PATH`.
    let (st_san, res_san) = run_sbx(
        home.path(),
        &[],
        &[
            "exec", "opt-cmds", "--env", "PATH=/workspace/evil:/opt/tools/bin:/usr/bin:/bin",
            "--", "sh", "-c", "echo \"$PATH\"",
        ],
    );
    assert!(st_san.success(), "sanitized PATH check failed: {res_san}");
    let effective_path = res_san["data"]["stdout"].as_str().unwrap();
    assert!(!effective_path.contains("/workspace"), "writable /workspace must be stripped from PATH under --allow-cmds: {effective_path}");
    assert!(effective_path.contains("/opt/tools/bin"), "locked RO /opt/tools/bin should remain in PATH: {effective_path}");
}
