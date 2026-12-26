use crate::config::{DataMountSpec, MountAccessMode, NetworkPolicy, SandboxConfig, StorageDriverKind};
use crate::error::{Result, SandboxError};
use crate::storage::SandboxLayout;
use crate::storage::overlay::OverlayMountSpec;
use crate::storage::vfs::prepare_vfs_rootfs;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::unistd::{chdir, pivot_root, sethostname};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ResolvedDataMount {
    pub spec: DataMountSpec,
    pub effective_host_source: PathBuf,
}

fn bind_mount(src: &Path, dst: &Path, recursive: bool, desc: &str) -> Result<()> {
    let flags = if recursive { MsFlags::MS_BIND | MsFlags::MS_REC } else { MsFlags::MS_BIND };
    mount(Some(src), dst, None::<&str>, flags, None::<&str>).map_err(|e| SandboxError::isolation(format!("{desc}: {e}")))
}

fn mount_fs(src: &str, dst: &Path, fstype: &str, flags: MsFlags, opts: Option<&str>, desc: &str) -> Result<()> {
    mount(Some(src), dst, Some(fstype), flags, opts).map_err(|e| SandboxError::isolation(format!("{desc}: {e}")))
}

pub fn prepare_resolv_conf_on_host(layout: &SandboxLayout, policy: NetworkPolicy) -> Result<()> {
    let content = match policy {
        NetworkPolicy::CliBound => "nameserver 127.0.0.53\noptions ndots:0 timeout:2 attempts:1\n".to_string(),
        NetworkPolicy::Isolated => "# isolated network\n".to_string(),
        NetworkPolicy::Host => fs::read_to_string("/etc/resolv.conf").unwrap_or_else(|_| "nameserver 1.1.1.1\n".to_string()),
    };
    let dst = layout.root.join(".resolv.conf");
    if fs::read_to_string(&dst).ok().as_deref() != Some(content.as_str()) {
        crate::storage::atomic_write_file(&dst, content.as_bytes(), Some(0o644), false)?;
    }
    Ok(())
}

/// Ensures a mountpoint path `rel` beneath `merged_root` contains NO symlink components.
fn ensure_confined_mount_target(merged_root: &Path, rel: &Path, is_dir: bool) -> Result<PathBuf> {
    let mut cur = merged_root.to_path_buf();
    let comps: Vec<_> = rel.components().filter_map(|c| match c { std::path::Component::Normal(s) => Some(s), _ => None }).collect();
    for (idx, seg) in comps.iter().enumerate() {
        let is_last = idx + 1 == comps.len();
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SandboxError::path_escape(format!("refusing pre-pivot_root mount across symlink '{}' inside rootfs", rel.display())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !is_last || is_dir { let _ = fs::create_dir(&cur); }
                else { let _ = fs::OpenOptions::new().create_new(true).write(true).open(&cur); }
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
    extra_path_env: Option<&str>,
) -> Result<()> {
    mount(None::<&str>, "/", None::<&str>, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None::<&str>)
        .map_err(|e| SandboxError::isolation(format!("mount('/', MS_REC|MS_PRIVATE) failed: {e}")))?;

    let merged = layout.merged_dir();
    fs::create_dir_all(&merged)?;
    mount_rootfs_layer(layout, cfg, effective_base_rootfs, is_rootless, &merged, upper_work_override)?;

    let ws_target = ensure_confined_mount_target(&merged, Path::new("workspace"), true)?;
    let default_ws = layout.workspace_dir();
    bind_mount(workspace_src_override.unwrap_or(&default_ws), &ws_target, true, "bind-mount /workspace failed")?;
    remount_bind_flags(&ws_target, false, false)?;

    let proc_target = ensure_confined_mount_target(&merged, Path::new("proc"), true)?;
    mount_fs("proc", &proc_target, "proc", MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC, None, "mount /proc failed")?;

    let dev_target = ensure_confined_mount_target(&merged, Path::new("dev"), true)?;
    setup_minimal_dev(&dev_target)?;
    harden_procfs(&proc_target, &dev_target.join("null"));

    let tmp_target = ensure_confined_mount_target(&merged, Path::new("tmp"), true)?;
    mount_fs("tmpfs", &tmp_target, "tmpfs", MsFlags::MS_NOSUID | MsFlags::MS_NODEV, Some("size=67108864,mode=1777"), "mount /tmp tmpfs failed")?;

    if !data_mounts.is_empty() {
        let data_root = ensure_confined_mount_target(&merged, Path::new("data"), true)?;
        if !data_root.is_dir() {
            return Err(SandboxError::isolation("create /data mountpoint failed (ensure base image has /data)"));
        }
        mount_fs("tmpfs", &data_root, "tmpfs", MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC, Some("size=1048576,mode=0755"), "mount /data skeleton tmpfs failed")?;
        for dm in data_mounts {
            let dst = merged.join(dm.spec.target.trim_start_matches('/'));
            fs::create_dir_all(&dst).map_err(|e| SandboxError::isolation(format!("create data mountpoint '{}' failed: {e}", dm.spec.target)))?;
            bind_mount(&dm.effective_host_source, &dst, true, &format!("bind-mount '{}' -> '{}' failed", dm.effective_host_source.display(), dm.spec.target))?;
            remount_bind_tree_flags(&dst, dm.spec.mode == MountAccessMode::Ro, !dm.spec.allow_exec, true)?;
        }
        remount_bind_flags(&data_root, true, true)?;
    }

    let resolv_src = layout.root.join(".resolv.conf");
    if resolv_src.is_file() {
        let resolv_dst = ensure_confined_mount_target(&merged, Path::new("etc/resolv.conf"), false)?;
        bind_mount(&resolv_src, &resolv_dst, false, "bind-mount /etc/resolv.conf failed")?;
        remount_rdonly(&resolv_dst)?;
    }

    bind_mount_sealed_clis_readonly(&layout.sealed_bins_dir(), &layout.sealed_bins_dir(), &merged)?;
    let lock_cli_bound = cfg.writable_rootfs && matches!(cfg.network_policy, NetworkPolicy::CliBound);
    let lock_allow_cmds = cfg.writable_rootfs && cfg.allow_cmds.is_some();
    if lock_cli_bound {
        lock_system_libs_readonly_for_cli_bound(&layout.root, &merged)?;
    }
    if lock_allow_cmds {
        lock_trusted_bins_readonly_for_allow_cmds(&layout.root, &merged, cfg, extra_path_env)?;
    }
    if lock_cli_bound || lock_allow_cmds {
        let extra_locked = extra_locked_system_paths(cfg, extra_path_env);
        lock_system_parent_trees_readonly(&layout.root, &merged, &extra_locked)?;
    }

    let short_id = cfg.id.trim_start_matches("sbx_");
    let _ = sethostname(format!("rsbx-{}", &short_id[..short_id.len().min(8)]));

    chdir(&merged).map_err(|e| SandboxError::isolation(format!("chdir(merged) before pivot_root failed: {e}")))?;
    pivot_root(".", ".").map_err(|e| SandboxError::isolation(format!("pivot_root('.', '.') failed: {e}")))?;
    umount2(".", MntFlags::MNT_DETACH).map_err(|e| SandboxError::isolation(format!("umount2('.', MNT_DETACH) old root failed: {e}")))?;
    chdir("/").map_err(|e| SandboxError::isolation(format!("chdir('/') after pivot_root failed: {e}")))?;

    if !cfg.writable_rootfs { remount_rdonly(Path::new("/"))?; }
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
    let try_overlay = || -> Result<()> {
        let mut spec = OverlayMountSpec::build(layout, effective_base_rootfs, cfg.writable_rootfs, is_rootless)?;
        if let Some((up, wk)) = upper_work_override && cfg.writable_rootfs {
            spec.set_upper_work_override(up.to_path_buf(), wk.to_path_buf())?;
        }
        let opts = spec.mount_options_string();
        mount_fs("overlay", merged, "overlay", MsFlags::empty(), Some(opts.as_str()), &format!("OverlayFS mount failed (opts='{opts}')"))
    };
    let encrypted_writable = cfg.encryption.is_some() && cfg.writable_rootfs;
    match cfg.storage_driver {
        StorageDriverKind::Overlay => try_overlay(),
        StorageDriverKind::Vfs => {
            if encrypted_writable {
                return Err(SandboxError::isolation(
                    "VFS storage driver cannot be used with --encrypted --writable-rootfs (would write plaintext rootfs changes to host disk); use OverlayFS",
                ));
            }
            mount_vfs(layout, effective_base_rootfs, cfg.writable_rootfs, merged)
        }
        StorageDriverKind::Auto => match try_overlay() {
            Ok(()) => Ok(()),
            Err(e) if encrypted_writable => Err(SandboxError::isolation(format!(
                "{}; refusing insecure host-disk VFS fallback for --encrypted --writable-rootfs", e.message
            ))),
            Err(e) if cfg.writable_rootfs && (e.message.contains("EBUSY") || e.message.contains("Device or resource busy")) => Err(e),
            Err(_) => mount_vfs(layout, effective_base_rootfs, cfg.writable_rootfs, merged),
        },
    }
}

fn mount_vfs(layout: &SandboxLayout, effective_base_rootfs: &Path, writable_rootfs: bool, merged: &Path) -> Result<()> {
    prepare_vfs_rootfs(layout, effective_base_rootfs, writable_rootfs)?;
    bind_mount(&layout.vfs_rootfs_dir(), merged, true, "VFS bind-mount failed")
}

fn setup_minimal_dev(dev_dir: &Path) -> Result<()> {
    let _ = fs::create_dir_all(dev_dir);
    mount_fs("tmpfs", dev_dir, "tmpfs", MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC, Some("size=65536,mode=0755"), "mount /dev tmpfs failed")?;
    for dev_name in ["null", "zero", "full", "random", "urandom"] {
        let (host_dev, dst_dev) = (Path::new("/dev").join(dev_name), dev_dir.join(dev_name));
        if host_dev.exists() {
            let _ = fs::File::create(&dst_dev);
            bind_mount(&host_dev, &dst_dev, false, &format!("bind-mount /dev/{dev_name} failed"))?;
        }
    }
    let (pts_dir, shm_dir) = (dev_dir.join("pts"), dev_dir.join("shm"));
    let _ = fs::create_dir_all(&pts_dir);
    let _ = mount(Some("devpts"), &pts_dir, Some("devpts"), MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC, Some("newinstance,ptmxmode=0666,mode=0620"));
    let _ = fs::create_dir_all(&shm_dir);
    let _ = mount(Some("tmpfs"), &shm_dir, Some("tmpfs"), MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC, Some("size=16777216,mode=1777"));
    for (target, link) in [("/proc/self/fd", "fd"), ("/proc/self/fd/0", "stdin"), ("/proc/self/fd/1", "stdout"), ("/proc/self/fd/2", "stderr"), ("pts/ptmx", "ptmx")] {
        let _ = symlink(target, dev_dir.join(link));
    }
    Ok(())
}

fn harden_procfs(proc_dir: &Path, dev_null: &Path) {
    for masked in ["kcore", "keys", "kallsyms", "kmsg", "interrupts", "latency_stats", "timer_list", "sched_debug"] {
        let p = proc_dir.join(masked);
        if p.is_file() { let _ = mount(Some(dev_null), &p, None::<&str>, MsFlags::MS_BIND, None::<&str>); }
    }
    for ro_sub in ["sys", "bus", "irq", "sysrq-trigger", "acpi", "scsi", "asound"] {
        let p = proc_dir.join(ro_sub);
        if p.exists() && mount(Some(&p), &p, None::<&str>, MsFlags::MS_BIND | MsFlags::MS_REC, None::<&str>).is_ok() {
            let _ = remount_rdonly(&p);
        }
    }
}

fn bind_mount_sealed_clis_readonly(sealed_root: &Path, cur: &Path, merged_root: &Path) -> Result<()> {
    if !cur.is_dir() { return Ok(()); }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(|n| n.starts_with('.')) { continue; }
        let sp = entry.path();
        let ft = fs::symlink_metadata(&sp)?.file_type();
        if ft.is_dir() {
            bind_mount_sealed_clis_readonly(sealed_root, &sp, merged_root)?;
        } else if ft.is_file() {
            let rel = sp.strip_prefix(sealed_root).unwrap();
            let dst = ensure_confined_mount_target(merged_root, rel, false)?;
            bind_mount(&sp, &dst, false, &format!("bind-mount sealed CLI '{}' failed", rel.display()))?;
            remount_rdonly(&dst)?;
        }
    }
    Ok(())
}

fn ensure_empty_ro_file(sandbox_root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = sandbox_root.join(".empty_ro");
    match fs::OpenOptions::new().write(true).create_new(true).mode(0o444).open(&path) {
        Ok(_) => Ok(path),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&path).map_err(|err| SandboxError::isolation(format!("stat .empty_ro mask file failed: {err}")))?;
            if !meta.file_type().is_file() || meta.len() != 0 {
                return Err(SandboxError::isolation("sandbox .empty_ro mask file is unexpectedly non-regular or non-empty"));
            }
            Ok(path)
        }
        Err(e) => Err(SandboxError::isolation(format!("create .empty_ro mask file failed: {e}"))),
    }
}

/// Verifies that every strict ancestor component of `rel` beneath `merged` is a real
/// non-symlink directory, preventing pre-`pivot_root` symlink traversal onto the host.
/// Returns `Ok(true)` if all ancestors exist as non-symlink directories, or `Ok(false)`
/// if an ancestor does not exist yet.
fn verify_confined_ancestors(merged: &Path, rel: &str, context: &str) -> Result<bool> {
    let comps: Vec<_> = Path::new(rel)
        .components()
        .filter_map(|c| match c { std::path::Component::Normal(s) => Some(s), _ => None })
        .collect();
    let mut cur = merged.to_path_buf();
    for seg in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SandboxError::path_escape(format!(
                    "refusing to run {context} with symlink ancestor '{}' in '/{rel}'",
                    seg.to_string_lossy()
                )));
            }
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(SandboxError::isolation(format!(
                    "refusing to run {context} with non-directory ancestor '{}' in '/{rel}'",
                    seg.to_string_lossy()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(SandboxError::isolation(format!("stat ancestor for '/{rel}' in {context} failed: {e}"))),
        }
    }
    Ok(true)
}

fn lock_or_mask_ro_file(merged: &Path, empty_ro: &Path, rel_path: &str) -> Result<()> {
    let ancestors_exist = verify_confined_ancestors(merged, rel_path, "cli_bound")?;
    let exists = if !ancestors_exist {
        false
    } else {
        match fs::symlink_metadata(merged.join(rel_path)) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => true,
            Ok(_) => return Err(SandboxError::isolation(format!("refusing to run cli_bound with non-regular or symlink '/{rel_path}'"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(SandboxError::isolation(format!("stat '/{rel_path}' failed: {e}"))),
        }
    };
    let dst = ensure_confined_mount_target(merged, Path::new(rel_path), false)?;
    bind_mount(if exists { dst.as_path() } else { empty_ro }, &dst, false, &format!("bind-mount '/{rel_path}' read-only failed"))?;
    remount_bind_flags(&dst, true, true)
}

fn ensure_empty_ro_dir(sandbox_root: &Path) -> Result<PathBuf> {
    let path = sandbox_root.join(".empty_ro_dir");
    match fs::create_dir(&path) {
        Ok(()) => Ok(path),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&path).map_err(|err| SandboxError::isolation(format!("stat .empty_ro_dir mask dir failed: {err}")))?;
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err(SandboxError::isolation("sandbox .empty_ro_dir mask path is unexpectedly not a directory"));
            }
            if fs::read_dir(&path).map_err(|err| SandboxError::isolation(format!("read .empty_ro_dir failed: {err}")))?.next().is_some() {
                return Err(SandboxError::isolation("sandbox .empty_ro_dir mask directory is unexpectedly non-empty"));
            }
            Ok(path)
        }
        Err(e) => Err(SandboxError::isolation(format!("create .empty_ro_dir mask dir failed: {e}"))),
    }
}

fn resolve_symlink_rel_within_merged(rel_dir: &str, target: &Path) -> Option<String> {
    use std::path::Component;
    let mut stack: Vec<String> = Vec::new();
    let combined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        Path::new(rel_dir).parent().unwrap_or(Path::new("")).join(target)
    };
    for comp in combined.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => { stack.pop()?; }
            Component::Normal(s) => stack.push(s.to_str()?.to_string()),
            Component::Prefix(_) => return None,
        }
    }
    Some(stack.join("/"))
}

fn lock_or_mask_ro_dir(
    merged: &Path,
    empty_ro_dir: &Path,
    rel_dir: &str,
    allowed_symlink_targets: &[String],
    context: &str,
) -> Result<()> {
    if !verify_confined_ancestors(merged, rel_dir, context)? {
        let dst = ensure_confined_mount_target(merged, Path::new(rel_dir), true)?;
        bind_mount(empty_ro_dir, &dst, true, &format!("mask '/{rel_dir}' read-only for {context} failed"))?;
        return remount_rdonly(&dst);
    }
    let p = merged.join(rel_dir);
    match fs::symlink_metadata(&p) {
        Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {
            bind_mount(&p, &p, true, &format!("bind-mount '/{rel_dir}' read-only for {context} failed"))?;
            remount_rdonly(&p)
        }
        Ok(m) if m.file_type().is_symlink() => {
            let link_target = fs::read_link(&p).map_err(|e| SandboxError::isolation(format!("readlink '/{rel_dir}' failed: {e}")))?;
            let resolved = resolve_symlink_rel_within_merged(rel_dir, &link_target)
                .ok_or_else(|| SandboxError::isolation(format!("refusing to run {context} with escaping symlink '/{rel_dir}'")))?;
            if !allowed_symlink_targets.contains(&resolved) {
                return Err(SandboxError::isolation(format!(
                    "refusing to run {context} with symlink '/{rel_dir}' -> '/{resolved}' outside locked read-only directories"
                )));
            }
            Ok(())
        }
        Ok(_) => Err(SandboxError::isolation(format!("refusing to run {context} with non-directory '/{rel_dir}'"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let dst = ensure_confined_mount_target(merged, Path::new(rel_dir), true)?;
            bind_mount(empty_ro_dir, &dst, true, &format!("mask '/{rel_dir}' read-only for {context} failed"))?;
            remount_rdonly(&dst)
        }
        Err(e) => Err(SandboxError::isolation(format!("stat '/{rel_dir}' for {context} failed: {e}"))),
    }
}

/// Collects extra relative rootfs paths (top-level directories like `"opt"` or `/etc/<entry>`)
/// that host custom `PATH` directories (under `--allow-cmds`) or non-`/usr` sealed CLIs
/// (under `cli_bound`). Locking these parent trees RO in both mount namespace and Landlock
/// prevents ancestor-directory renames (e.g. `mv /opt/tools /opt/tools.old && mkdir -p /opt/tools/bin`).
pub fn extra_locked_system_paths(cfg: &SandboxConfig, extra_path_env: Option<&str>) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut record_path = |abs_path: &str| {
        let mut comps = abs_path.trim_start_matches('/').split('/').filter(|s| !s.is_empty());
        let Some(first) = comps.next() else { return };
        if matches!(first, "usr" | "bin" | "sbin" | "lib" | "lib64" | "workspace" | "tmp" | "dev" | "proc" | "sys" | "data") {
            return;
        }
        if first == "etc" {
            if let Some(second) = comps.next() && second != "ssl" {
                out.insert(format!("etc/{second}"));
            }
            return;
        }
        out.insert(first.to_string());
    };
    if cfg.allow_cmds.is_some() {
        for path_str in [cfg.env.get("PATH").map(String::as_str), extra_path_env].into_iter().flatten() {
            for dir in crate::image::oci::safe_readonly_path_dirs(path_str) {
                record_path(&dir);
            }
        }
    }
    if matches!(cfg.network_policy, NetworkPolicy::CliBound) {
        for cli_path in cfg.cli_net_bindings.keys() {
            record_path(cli_path);
        }
    }
    out.into_iter().collect()
}

fn lock_trusted_bins_readonly_for_allow_cmds(
    sandbox_root: &Path,
    merged: &Path,
    cfg: &SandboxConfig,
    extra_path_env: Option<&str>,
) -> Result<()> {
    let empty_ro_dir = ensure_empty_ro_dir(sandbox_root)?;
    let mut dirs: Vec<String> = crate::util::STANDARD_SYSTEM_BIN_REL_DIRS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for path_env in [cfg.env.get("PATH").map(String::as_str), extra_path_env].into_iter().flatten() {
        for extra in crate::image::oci::safe_readonly_path_dirs(path_env) {
            let norm = extra.trim_matches('/').to_string();
            if !norm.is_empty() && !dirs.contains(&norm) { dirs.push(norm); }
        }
    }
    // Lock deeper paths before shallower paths so usrmerge symlinks (e.g. `/bin -> usr/bin`)
    // resolve to already-locked read-only directories and missing parent dirs remain creatable.
    dirs.sort_by(|a, b| b.matches('/').count().cmp(&a.matches('/').count()).then_with(|| a.cmp(b)));
    for rel_dir in &dirs {
        lock_or_mask_ro_dir(merged, &empty_ro_dir, rel_dir, &dirs, "allow_cmds")?;
    }
    Ok(())
}

fn lock_system_libs_readonly_for_cli_bound(sandbox_root: &Path, merged: &Path) -> Result<()> {
    let empty_ro_dir = ensure_empty_ro_dir(sandbox_root)?;
    // Deepest-first order ensures `/usr/lib*` are locked before `/lib*` usrmerge symlinks are checked.
    let lib_dirs: Vec<String> = ["usr/local/lib64", "usr/local/lib", "usr/lib64", "usr/lib", "lib64", "lib"]
        .into_iter().map(String::from).collect();
    for rel_dir in &lib_dirs {
        lock_or_mask_ro_dir(merged, &empty_ro_dir, rel_dir, &lib_dirs, "cli_bound")?;
    }
    let etc_exists = match fs::symlink_metadata(merged.join("etc")) {
        Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => true,
        Ok(_) => return Err(SandboxError::isolation("refusing to run cli_bound with non-directory or symlink '/etc'")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(SandboxError::isolation(format!("stat '/etc' for cli_bound failed: {e}"))),
    };
    let empty_ro = ensure_empty_ro_file(sandbox_root)?;
    lock_or_mask_ro_file(merged, &empty_ro, "etc/ld.so.cache")?;
    if etc_exists {
        for (rel_path, is_dir) in [("etc/ld.so.conf", false), ("etc/ld.so.conf.d", true)] {
            let p = merged.join(rel_path);
            match fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(SandboxError::isolation(format!("refusing to run cli_bound with symlink '/{rel_path}'")));
                }
                Ok(m) if (is_dir && m.file_type().is_dir()) || (!is_dir && m.file_type().is_file()) => {
                    bind_mount(&p, &p, is_dir, &format!("bind-mount '/{rel_path}' read-only failed"))?;
                    if is_dir { remount_rdonly(&p)?; } else { remount_bind_flags(&p, true, true)?; }
                }
                Ok(_) => {
                    return Err(SandboxError::isolation(format!("refusing to run cli_bound with unexpected file type at '/{rel_path}'")));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(SandboxError::isolation(format!("stat '/{rel_path}' for cli_bound failed: {e}"))),
            }
        }
    }
    // Unconditionally lock `/etc/ssl/openssl.cnf` RO if present, or mask with 0-byte RO file if absent.
    lock_or_mask_ro_file(merged, &empty_ro, "etc/ssl/openssl.cnf")?;

    let mut mask_files: Vec<String> = vec!["etc/ld.so.preload".into(), "etc/ld-musl-x86_64.path".into(), "etc/ld-musl-aarch64.path".into()];
    if etc_exists && let Ok(entries) = fs::read_dir(merged.join("etc")) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() && name.starts_with("ld-musl-") && name.ends_with(".path") {
                let rel = format!("etc/{name}");
                if !mask_files.contains(&rel) { mask_files.push(rel); }
            }
        }
    }
    for rel_mask in mask_files {
        let dst = ensure_confined_mount_target(merged, Path::new(&rel_mask), false)?;
        bind_mount(&empty_ro, &dst, false, &format!("mask '/{rel_mask}' read-only failed"))?;
        remount_bind_flags(&dst, true, true)?;
    }
    Ok(())
}

/// Locks `/usr`, `/etc/ssl`, and all extra top-level parent trees hosting custom `PATH` dirs
/// or non-`/usr` sealed CLIs read-only as mountpoints whenever `--writable-rootfs` is combined
/// with `cli_bound` or `--allow-cmds`, blocking ancestor-directory `rename()` (`mv /usr/local ...`,
/// `mv /etc/ssl ...`, `mv /opt/tools ...`) and symlink replacement inside locked trees.
fn lock_system_parent_trees_readonly(sandbox_root: &Path, merged: &Path, extra_locked: &[String]) -> Result<()> {
    let empty_ro_dir = ensure_empty_ro_dir(sandbox_root)?;
    let mut targets: Vec<String> = vec!["usr".into(), "etc/ssl".into()];
    for rel in extra_locked {
        if !targets.contains(rel) {
            targets.push(rel.clone());
        }
    }
    for rel_dir in &targets {
        let p = merged.join(rel_dir);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
            bind_mount(&p, &p, false, &format!("bind-mount '/{rel_dir}' read-only for system_tree_lock failed"))?;
            remount_rdonly(&p)?;
            continue;
        }
        lock_or_mask_ro_dir(merged, &empty_ro_dir, rel_dir, &[], "system_tree_lock")?;
        if p.is_dir() {
            remount_bind_tree_flags(&p, true, false, false)?;
        }
    }
    Ok(())
}

pub(crate) fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            let val = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn parse_descendant_mountpoints(mountinfo: &str, target: &str) -> Vec<String> {
    let norm_target = if target == "/" { "/" } else { target.trim_end_matches('/') };
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        let Some(raw_mp) = fields.nth(4) else { continue };
        let mp = unescape_mountinfo_path(raw_mp);
        let norm_mp = if mp == "/" { "/" } else { mp.trim_end_matches('/') };
        let is_desc = if norm_target == "/" {
            norm_mp != "/" && norm_mp.starts_with('/')
        } else {
            norm_mp.starts_with(norm_target) && norm_mp.as_bytes().get(norm_target.len()) == Some(&b'/')
        };
        if is_desc && seen.insert(norm_mp.to_string()) {
            out.push(norm_mp.to_string());
        }
    }
    out
}

/// Applies bind remount flags to `target` AND every nested descendant mount beneath `target`
/// discovered via `/proc/self/mountinfo` (failing closed if mountinfo or any submount remount fails).
pub fn remount_bind_tree_flags(target: &Path, readonly: bool, enforce_noexec: bool, enforce_nodev: bool) -> Result<()> {
    remount_bind_flags_inner(target, readonly, enforce_noexec, enforce_nodev)?;
    let canonical = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let target_str = canonical.to_str().ok_or_else(|| SandboxError::invalid_arg("non-UTF-8 mount target path"))?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| SandboxError::isolation(format!("read /proc/self/mountinfo for recursive remount of '{target_str}' failed: {e}")))?;
    for mp in parse_descendant_mountpoints(&mountinfo, target_str) {
        remount_bind_flags_inner(Path::new(&mp), readonly, enforce_noexec, enforce_nodev)?;
    }
    Ok(())
}

pub fn remount_rdonly(target: &Path) -> Result<()> { remount_bind_flags_inner(target, true, false, false) }
pub fn remount_bind_flags(target: &Path, readonly: bool, enforce_noexec: bool) -> Result<()> { remount_bind_flags_inner(target, readonly, enforce_noexec, true) }

fn remount_bind_flags_inner(target: &Path, readonly: bool, enforce_noexec: bool, enforce_nodev: bool) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(target.as_os_str().as_bytes()).map_err(|_| SandboxError::invalid_arg("mount target contains NUL"))?;
    let mut preserved = MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_NOSUID;
    if enforce_nodev { preserved |= MsFlags::MS_NODEV; }
    if readonly { preserved |= MsFlags::MS_RDONLY; }
    if enforce_noexec { preserved |= MsFlags::MS_NOEXEC; }
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut st) == 0 {
            for (st_flag, ms_flag) in [
                (libc::ST_RDONLY, MsFlags::MS_RDONLY), (libc::ST_NOSUID, MsFlags::MS_NOSUID),
                (libc::ST_NODEV, MsFlags::MS_NODEV), (libc::ST_NOEXEC, MsFlags::MS_NOEXEC),
                (libc::ST_RELATIME, MsFlags::MS_RELATIME), (libc::ST_NOATIME, MsFlags::MS_NOATIME),
                (libc::ST_NODIRATIME, MsFlags::MS_NODIRATIME),
            ] {
                if (st.f_flag & st_flag) != 0 { preserved |= ms_flag; }
            }
        }
    }
    let map_err = |e| SandboxError::isolation(format!("remount '{}' (ro={readonly}, noexec={enforce_noexec}) failed: {e}", target.display()));
    match mount(None::<&str>, target, None::<&str>, preserved, None::<&str>) {
        Ok(()) => Ok(()),
        Err(nix::errno::Errno::EPERM) if !preserved.intersects(MsFlags::MS_RELATIME | MsFlags::MS_NOATIME) => {
            mount(None::<&str>, target, None::<&str>, preserved | MsFlags::MS_STRICTATIME, None::<&str>).map_err(map_err)
        }
        Err(e) => Err(map_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_descendant_mountpoints, unescape_mountinfo_path};

    #[test]
    fn mountinfo_descendant_parser_handles_nested_siblings_and_octal_escapes() {
        assert_eq!(unescape_mountinfo_path(r"/mnt/my\040data/sub\011dir"), "/mnt/my data/sub\tdir");
        let mi = "\
10 1 0:1 / / rw,relatime - overlay overlay rw
11 10 8:1 / /mnt/data rw,relatime - ext4 /dev/sda1 rw
12 11 8:2 / /mnt/data/sub rw,relatime - ext4 /dev/sda2 rw
13 12 8:3 / /mnt/data/sub/deep\\040nest rw,relatime - ext4 /dev/sda3 rw
14 11 8:2 / /mnt/data/sub rw,relatime - ext4 /dev/sda2 rw
15 10 8:4 / /mnt/data2/other rw,relatime - ext4 /dev/sda4 rw
";
        let desc = parse_descendant_mountpoints(mi, "/mnt/data");
        assert_eq!(desc, vec!["/mnt/data/sub", "/mnt/data/sub/deep nest"]);
    }
}
