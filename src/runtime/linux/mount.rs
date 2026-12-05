use crate::config::{DataMountSpec, MountAccessMode, NetworkPolicy, SandboxConfig, StorageDriverKind};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::SandboxLayout;
use crate::storage::overlay::OverlayMountSpec;
use crate::storage::vfs::prepare_vfs_rootfs;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::unistd::{chdir, pivot_root, sethostname};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// Resolved data mount ready to be bind-mounted inside Stage 2 (`effective_host_source`
/// points to Stage 1's private RAM tmpfs when `spec.encrypted == true`).
#[derive(Debug, Clone)]
pub struct ResolvedDataMount {
    pub spec: DataMountSpec,
    pub effective_host_source: PathBuf,
}

pub fn prepare_resolv_conf_on_host(layout: &SandboxLayout, policy: NetworkPolicy) -> Result<()> {
    let content = match policy {
        NetworkPolicy::CliBound => {
            "nameserver 127.0.0.53\noptions ndots:0 timeout:2 attempts:1\n".to_string()
        }
        NetworkPolicy::Isolated => "# isolated network\n".to_string(),
        NetworkPolicy::Host => fs::read_to_string("/etc/resolv.conf")
            .unwrap_or_else(|_| "nameserver 1.1.1.1\n".to_string()),
    };
    let dst = layout.root.join(".resolv.conf");
    // Avoid truncating/rewriting `.resolv.conf` if identical, and write atomically via rename
    // so concurrent unencrypted `exec` calls never observe a 0-byte `/etc/resolv.conf`.
    if fs::read_to_string(&dst).ok().as_deref() != Some(content.as_str()) {
        crate::storage::atomic_write_file(&dst, content.as_bytes(), Some(0o644), false)?;
    }
    Ok(())
}

/// Ensures a mountpoint path `rel` beneath `merged_root` contains NO symlink components
/// (preventing a `--writable-rootfs` guest or crafted image from redirecting pre-`pivot_root`
/// directory/file creation or bind mounts onto the host filesystem).
fn ensure_confined_mount_target(merged_root: &Path, rel: &Path, is_dir: bool) -> Result<PathBuf> {
    let mut cur = merged_root.to_path_buf();
    let comps: Vec<_> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    for (idx, seg) in comps.iter().enumerate() {
        let is_last = idx + 1 == comps.len();
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!(
                            "refusing pre-pivot_root mount across symlink '{}' inside rootfs",
                            rel.display()
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !is_last || is_dir {
                    let _ = fs::create_dir(&cur);
                } else {
                    let _ = fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&cur);
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(cur)
}

#[allow(clippy::too_many_arguments)]
pub fn setup_mounts_and_pivot_root(
    layout: &SandboxLayout,
    cfg: &SandboxConfig,
    effective_base_rootfs: &Path,
    is_rootless: bool,
    workspace_src_override: Option<&Path>,
    upper_work_override: Option<(&Path, &Path)>,
    data_mounts: &[ResolvedDataMount],
) -> Result<()> {
    // 1) Prevent any mount events from propagating back to parent/host mount namespace
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("mount('/', MS_REC|MS_PRIVATE) failed: {e}"),
        )
    })?;

    let merged = layout.merged_dir();
    fs::create_dir_all(&merged)?;

    // 2) Mount rootfs (OverlayFS primary, automatic fallback to VFS when StorageDriverKind::Auto)
    mount_rootfs_layer(
        layout,
        cfg,
        effective_base_rootfs,
        is_rootless,
        &merged,
        upper_work_override,
    )?;

    // 3) Bind-mount dedicated `/workspace` persistent storage (or private RAM tmpfs when encrypted!)
    let ws_target = ensure_confined_mount_target(&merged, Path::new("workspace"), true)?;
    let default_ws = layout.workspace_dir();
    let host_ws_src = workspace_src_override.unwrap_or(&default_ws);
    mount(
        Some(host_ws_src),
        &ws_target,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("bind-mount /workspace failed: {e}"),
        )
    })?;
    remount_bind_flags(&ws_target, false, false)?;

    // 4) Mount fresh `/proc` inside the new PID namespace and mask sensitive kernel interfaces
    let proc_target = ensure_confined_mount_target(&merged, Path::new("proc"), true)?;
    mount(
        Some("proc"),
        &proc_target,
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("mount /proc failed: {e}"),
        )
    })?;

    // 5) Populate minimal `/dev` tmpfs with safe bind-mounted host pseudo-devices
    let dev_target = ensure_confined_mount_target(&merged, Path::new("dev"), true)?;
    setup_minimal_dev(&dev_target)?;

    // Mask sensitive `/proc` files & remount `/proc/sys` etc. read-only
    harden_procfs(&proc_target, &dev_target.join("null"));

    // 6) Mount bounded `/tmp` tmpfs
    let tmp_target = ensure_confined_mount_target(&merged, Path::new("tmp"), true)?;
    mount(
        Some("tmpfs"),
        &tmp_target,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("size=67108864,mode=1777"),
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("mount /tmp tmpfs failed: {e}"),
        )
    })?;

    // 6b) Mount extra on-demand data volumes under `/data/<name>`
    if !data_mounts.is_empty() {
        let data_root = ensure_confined_mount_target(&merged, Path::new("data"), true)?;
        if !data_root.is_dir() {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                "create /data mountpoint failed (ensure base image has /data)",
            ));
        }
        // Skeleton tmpfs on `/data` lets us create arbitrary `/data/<name>` mountpoints even on RO OverlayFS!
        mount(
            Some("tmpfs"),
            &data_root,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("size=1048576,mode=0755"),
        )
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("mount /data skeleton tmpfs failed: {e}"),
            )
        })?;

        for dm in data_mounts {
            let rel = dm.spec.target.trim_start_matches('/');
            let dst = merged.join(rel);
            fs::create_dir_all(&dst).map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("create data mountpoint '{}' failed: {e}", dm.spec.target),
                )
            })?;
            mount(
                Some(&dm.effective_host_source),
                &dst,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!(
                        "bind-mount '{}' -> '{}' failed: {e}",
                        dm.effective_host_source.display(),
                        dm.spec.target
                    ),
                )
            })?;
            let ro = dm.spec.mode == MountAccessMode::Ro;
            let noexec = !dm.spec.allow_exec;
            remount_bind_flags(&dst, ro, noexec)?;
        }

        // Lock `/data` root itself read-only so sandbox code cannot create new mountpoints or files under `/data`
        remount_bind_flags(&data_root, true, true)?;
    }

    // 7) Bind-mount per-sandbox `/etc/resolv.conf` read-only (symlink-confined!)
    let resolv_src = layout.root.join(".resolv.conf");
    if resolv_src.is_file() {
        let resolv_dst = ensure_confined_mount_target(&merged, Path::new("etc/resolv.conf"), false)?;
        mount(
            Some(&resolv_src),
            &resolv_dst,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("bind-mount /etc/resolv.conf failed: {e}"),
            )
        })?;
        remount_rdonly(&resolv_dst)?;
    }

    // 8) Bind-mount every sealed CLI binary directly onto `merged/<rel>` as read-only (`MS_RDONLY`).
    // This guarantees:
    //   a) Sealed CLIs cannot be overwritten even when `--writable-rootfs` is enabled;
    //   b) `/proc/<pid>/exe` and `/proc/<pid>/root/<cli_path>` always report the exact host `(st_dev, st_ino)`
    //      of `sealed_bins/<rel>` regardless of OverlayFS virtual device numbers!
    bind_mount_sealed_clis_readonly(&layout.sealed_bins_dir(), &layout.sealed_bins_dir(), &merged)?;

    // 8b) When `--writable-rootfs` is combined with `CliBound` per-CLI networking, lock system
    // shared library directories and `/etc/ld.so.cache` read-only AND mask `/etc/ld.so.preload`
    // (plus absent `/etc/ld.so.cache`) with a read-only 0-byte regular file (NOT `/dev/null`,
    // because Linux VFS permits `O_WRONLY` on char devices even under `MS_RDONLY`!) so an
    // unprivileged guest cannot hijack a bound CLI by modifying `libc.so` / `libssl.so` or
    // writing `/etc/ld.so.preload` or `/etc/ld.so.cache` in VFS or OverlayFS!
    if cfg.writable_rootfs && matches!(cfg.network_policy, crate::config::NetworkPolicy::CliBound)
    {
        lock_system_libs_readonly_for_cli_bound(&layout.root, &merged)?;
    }

    // 9) Set isolated UTS hostname
    let short_id = cfg.id.trim_start_matches("sbx_");
    let host_label = format!("rsbx-{}", &short_id[..short_id.len().min(8)]);
    let _ = sethostname(&host_label);

    // 10) Zero-temp-dir `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` to detach host `/` completely
    chdir(&merged).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("chdir(merged) before pivot_root failed: {e}"),
        )
    })?;
    pivot_root(".", ".").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("pivot_root('.', '.') failed: {e}"),
        )
    })?;
    umount2(".", MntFlags::MNT_DETACH).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("umount2('.', MNT_DETACH) old root failed: {e}"),
        )
    })?;
    chdir("/").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("chdir('/') after pivot_root failed: {e}"),
        )
    })?;

    // 11) Lock system `/` read-only by default (leaving `/workspace`, `/tmp`, `/dev` writable!)
    if !cfg.writable_rootfs {
        remount_rdonly(Path::new("/"))?;
    }

    Ok(())
}

fn mount_rootfs_layer(
    layout: &SandboxLayout,
    cfg: &SandboxConfig,
    effective_base_rootfs: &Path,
    is_rootless: bool,
    merged: &Path,
    upper_work_override: Option<(&Path, &Path)>,
) -> Result<()> {
    let build_spec = || -> Result<OverlayMountSpec> {
        let mut spec = OverlayMountSpec::build(
            layout,
            effective_base_rootfs,
            cfg.writable_rootfs,
            is_rootless,
        )?;
        if let Some((up, wk)) = upper_work_override
            && cfg.writable_rootfs
        {
            spec.set_upper_work_override(up.to_path_buf(), wk.to_path_buf())?;
        }
        Ok(spec)
    };

    let encrypted_writable = cfg.encryption.is_some() && cfg.writable_rootfs;
    match cfg.storage_driver {
        StorageDriverKind::Overlay => {
            let spec = build_spec()?;
            let opts = spec.mount_options_string();
            mount(
                Some("overlay"),
                merged,
                Some("overlay"),
                MsFlags::empty(),
                Some(opts.as_str()),
            )
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("OverlayFS mount failed (opts='{opts}'): {e}"),
                )
            })
        }
        StorageDriverKind::Vfs => {
            if encrypted_writable {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    "VFS storage driver cannot be used with --encrypted --writable-rootfs (would write plaintext rootfs changes to host disk); use OverlayFS",
                ));
            }
            mount_vfs(layout, effective_base_rootfs, cfg.writable_rootfs, merged)
        }
        StorageDriverKind::Auto => {
            let overlay_err = match build_spec() {
                Ok(spec) => {
                    let opts = spec.mount_options_string();
                    match mount(
                        Some("overlay"),
                        merged,
                        Some("overlay"),
                        MsFlags::empty(),
                        Some(opts.as_str()),
                    ) {
                        Ok(()) => return Ok(()),
                        Err(e) => format!("OverlayFS mount failed (opts='{opts}'): {e}"),
                    }
                }
                Err(e) => e.message,
            };
            if encrypted_writable {
                // Fail closed: NEVER silently fall back to host-disk plaintext VFS for encrypted writable rootfs!
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!(
                        "{overlay_err}; refusing insecure host-disk VFS fallback for --encrypted --writable-rootfs"
                    ),
                ));
            }
            mount_vfs(layout, effective_base_rootfs, cfg.writable_rootfs, merged)
        }
    }
}

fn mount_vfs(
    layout: &SandboxLayout,
    effective_base_rootfs: &Path,
    writable_rootfs: bool,
    merged: &Path,
) -> Result<()> {
    prepare_vfs_rootfs(layout, effective_base_rootfs, writable_rootfs)?;
    mount(
        Some(&layout.vfs_rootfs_dir()),
        merged,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("VFS bind-mount failed: {e}"),
        )
    })
}

fn setup_minimal_dev(dev_dir: &Path) -> Result<()> {
    fs::create_dir_all(dev_dir).ok();
    mount(
        Some("tmpfs"),
        dev_dir,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("size=65536,mode=0755"),
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("mount /dev tmpfs failed: {e}"),
        )
    })?;

    for dev_name in ["null", "zero", "full", "random", "urandom"] {
        let host_dev = Path::new("/dev").join(dev_name);
        let dst_dev = dev_dir.join(dev_name);
        if host_dev.exists() {
            let _ = fs::File::create(&dst_dev);
            mount(
                Some(&host_dev),
                &dst_dev,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("bind-mount /dev/{dev_name} failed: {e}"),
                )
            })?;
        }
    }

    let pts_dir = dev_dir.join("pts");
    let _ = fs::create_dir_all(&pts_dir);
    let _ = mount(
        Some("devpts"),
        &pts_dir,
        Some("devpts"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
    );

    let shm_dir = dev_dir.join("shm");
    let _ = fs::create_dir_all(&shm_dir);
    let _ = mount(
        Some("tmpfs"),
        &shm_dir,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some("size=16777216,mode=1777"),
    );

    let _ = symlink("/proc/self/fd", dev_dir.join("fd"));
    let _ = symlink("/proc/self/fd/0", dev_dir.join("stdin"));
    let _ = symlink("/proc/self/fd/1", dev_dir.join("stdout"));
    let _ = symlink("/proc/self/fd/2", dev_dir.join("stderr"));
    let _ = symlink("pts/ptmx", dev_dir.join("ptmx"));
    Ok(())
}

fn harden_procfs(proc_dir: &Path, dev_null: &Path) {
    for masked in [
        "kcore",
        "keys",
        "kallsyms",
        "kmsg",
        "interrupts",
        "latency_stats",
        "timer_list",
        "sched_debug",
    ] {
        let p = proc_dir.join(masked);
        if p.is_file() {
            let _ = mount(
                Some(dev_null),
                &p,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            );
        }
    }

    for ro_sub in ["sys", "bus", "irq", "sysrq-trigger", "acpi", "scsi", "asound"] {
        let p = proc_dir.join(ro_sub);
        if p.exists()
            && mount(
                Some(&p),
                &p,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .is_ok()
        {
            let _ = remount_rdonly(&p);
        }
    }
}

fn bind_mount_sealed_clis_readonly(
    sealed_root: &Path,
    cur: &Path,
    merged_root: &Path,
) -> Result<()> {
    if !cur.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with('.'))
        {
            continue;
        }
        let sp = entry.path();
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            bind_mount_sealed_clis_readonly(sealed_root, &sp, merged_root)?;
        } else if meta.file_type().is_file() {
            let rel = sp.strip_prefix(sealed_root).unwrap();
            let dst = ensure_confined_mount_target(merged_root, rel, false)?;
            mount(
                Some(&sp),
                &dst,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("bind-mount sealed CLI '{}' failed: {e}", rel.display()),
                )
            })?;
            remount_rdonly(&dst)?;
        }
    }
    Ok(())
}

/// Ensures a 0-byte regular file at `<sandbox_root>/.empty_ro` exists for read-only file masking.
fn ensure_empty_ro_file(sandbox_root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;

    let path = sandbox_root.join(".empty_ro");
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(&path)
    {
        Ok(_) => Ok(path),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("stat .empty_ro mask file failed: {err}"),
                )
            })?;
            if !meta.file_type().is_file() || meta.len() != 0 {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    "sandbox .empty_ro mask file is unexpectedly non-regular or non-empty",
                ));
            }
            Ok(path)
        }
        Err(e) => Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("create .empty_ro mask file failed: {e}"),
        )),
    }
}

/// Locks system dynamic-linker library directories and `/etc/ld.so.cache` read-only, and masks
/// `/etc/ld.so.preload` (and absent `/etc/ld.so.cache`) with a read-only 0-byte regular file so
/// a `--writable-rootfs` guest cannot hijack a `CliBound` binary via shared-library replacement,
/// forged `ld.so.cache`, or `/etc/ld.so.preload`.
fn lock_system_libs_readonly_for_cli_bound(sandbox_root: &Path, merged: &Path) -> Result<()> {
    for rel_dir in [
        "lib",
        "lib64",
        "usr/lib",
        "usr/lib64",
        "usr/local/lib",
        "usr/local/lib64",
    ] {
        let p = merged.join(rel_dir);
        // Skip symlinks (e.g. usrmerge `/lib -> usr/lib`): their real target directory is locked directly.
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            mount(
                Some(&p),
                &p,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("bind-mount '/{rel_dir}' read-only for cli_bound failed: {e}"),
                )
            })?;
            remount_rdonly(&p)?;
        }
    }
    if fs::symlink_metadata(merged.join("etc"))
        .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
    {
        let empty_ro = ensure_empty_ro_file(sandbox_root)?;

        // Lock `/etc/ld.so.cache` read-only if it exists, or mask with read-only 0-byte regular
        // file if absent (preventing a `--writable-rootfs` guest from forging a cache).
        let ld_cache_raw = merged.join("etc/ld.so.cache");
        let ld_cache_exists = match fs::symlink_metadata(&ld_cache_raw) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => true,
            Ok(_) => {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    "refusing to run cli_bound with non-regular or symlink '/etc/ld.so.cache'",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("stat '/etc/ld.so.cache' failed: {e}"),
                ));
            }
        };
        let ld_cache_dst = ensure_confined_mount_target(merged, Path::new("etc/ld.so.cache"), false)?;
        let ld_cache_src = if ld_cache_exists {
            ld_cache_dst.as_path()
        } else {
            empty_ro.as_path()
        };
        mount(
            Some(ld_cache_src),
            &ld_cache_dst,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("bind-mount '/etc/ld.so.cache' read-only failed: {e}"),
            )
        })?;
        remount_bind_flags(&ld_cache_dst, true, true)?;

        // Lock `/etc/ld.so.conf`, `/etc/ld.so.conf.d`, and `/etc/ssl/openssl.cnf` read-only when present
        // so `--writable-rootfs` guests cannot inject dynamic linker search dirs or OpenSSL engine `.so`s.
        for (rel_path, is_dir) in [
            ("etc/ld.so.conf", false),
            ("etc/ld.so.conf.d", true),
            ("etc/ssl/openssl.cnf", false),
        ] {
            let p = merged.join(rel_path);
            if let Ok(meta) = fs::symlink_metadata(&p)
                && !meta.file_type().is_symlink()
                && ((is_dir && meta.file_type().is_dir())
                    || (!is_dir && meta.file_type().is_file()))
            {
                let flags = if is_dir {
                    MsFlags::MS_BIND | MsFlags::MS_REC
                } else {
                    MsFlags::MS_BIND
                };
                if mount(Some(&p), &p, None::<&str>, flags, None::<&str>).is_ok() {
                    let _ = if is_dir {
                        remount_rdonly(&p)
                    } else {
                        remount_bind_flags(&p, true, true)
                    };
                }
            }
        }

        // Always mask `/etc/ld.so.preload` and musl loader search path files (`/etc/ld-musl-*.path`)
        // with a read-only 0-byte regular file so guests cannot redirect dynamic library resolution.
        let mut mask_files: Vec<String> = vec![
            "etc/ld.so.preload".to_string(),
            "etc/ld-musl-x86_64.path".to_string(),
            "etc/ld-musl-aarch64.path".to_string(),
        ];
        if let Ok(entries) = fs::read_dir(merged.join("etc")) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && name.starts_with("ld-musl-")
                    && name.ends_with(".path")
                {
                    let rel = format!("etc/{name}");
                    if !mask_files.contains(&rel) {
                        mask_files.push(rel);
                    }
                }
            }
        }
        for rel_mask in mask_files {
            let dst = ensure_confined_mount_target(merged, Path::new(&rel_mask), false)?;
            mount(
                Some(&empty_ro),
                &dst,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("mask '/{rel_mask}' read-only failed: {e}"),
                )
            })?;
            remount_bind_flags(&dst, true, true)?;
        }
    }
    Ok(())
}

/// Remounts a bind mount as read-only while preserving locked VFS flags (`NOSUID`, `NODEV`, `NOEXEC`, `RELATIME`)
/// required by Linux unprivileged user namespaces.
pub fn remount_rdonly(target: &Path) -> Result<()> {
    remount_bind_flags_inner(target, true, false, false)
}

/// Remounts a bind mount enforcing `MS_NOSUID | MS_NODEV`, plus optional `MS_RDONLY` and `MS_NOEXEC`,
/// while preserving locked VFS flags required by Linux unprivileged user namespaces.
pub fn remount_bind_flags(target: &Path, readonly: bool, enforce_noexec: bool) -> Result<()> {
    remount_bind_flags_inner(target, readonly, enforce_noexec, true)
}

fn remount_bind_flags_inner(
    target: &Path,
    readonly: bool,
    enforce_noexec: bool,
    enforce_nodev: bool,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| SandboxError::invalid_arg("mount target contains NUL"))?;

    let mut preserved = MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_NOSUID;
    if enforce_nodev {
        preserved |= MsFlags::MS_NODEV;
    }
    if readonly {
        preserved |= MsFlags::MS_RDONLY;
    }
    if enforce_noexec {
        preserved |= MsFlags::MS_NOEXEC;
    }
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut st) == 0 {
            let f = st.f_flag;
            if (f & libc::ST_RDONLY) != 0 {
                preserved |= MsFlags::MS_RDONLY;
            }
            if (f & libc::ST_NOSUID) != 0 {
                preserved |= MsFlags::MS_NOSUID;
            }
            if (f & libc::ST_NODEV) != 0 {
                preserved |= MsFlags::MS_NODEV;
            }
            if (f & libc::ST_NOEXEC) != 0 {
                preserved |= MsFlags::MS_NOEXEC;
            }
            if (f & libc::ST_RELATIME) != 0 {
                preserved |= MsFlags::MS_RELATIME;
            }
            if (f & libc::ST_NOATIME) != 0 {
                preserved |= MsFlags::MS_NOATIME;
            }
            if (f & libc::ST_NODIRATIME) != 0 {
                preserved |= MsFlags::MS_NODIRATIME;
            }
        }
    }

    match mount(None::<&str>, target, None::<&str>, preserved, None::<&str>) {
        Ok(()) => Ok(()),
        Err(nix::errno::Errno::EPERM)
            if !preserved.intersects(MsFlags::MS_RELATIME | MsFlags::MS_NOATIME) =>
        {
            // Fallback for hosts where `/` or backing mount has locked `strictatime`.
            mount(
                None::<&str>,
                target,
                None::<&str>,
                preserved | MsFlags::MS_STRICTATIME,
                None::<&str>,
            )
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!(
                        "remount '{}' (ro={readonly}, noexec={enforce_noexec}) failed: {e}",
                        target.display()
                    ),
                )
            })
        }
        Err(e) => Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!(
                "remount '{}' (ro={readonly}, noexec={enforce_noexec}) failed: {e}",
                target.display()
            ),
        )),
    }
}
