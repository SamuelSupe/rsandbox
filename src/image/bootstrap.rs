use crate::config::AppContext;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::import::{
    ensure_fhs_skeleton, ensure_no_symlink_ancestors, unpack_archive_rootless,
};
use crate::image::sealed_cli::{
    resolve_existing_confined_dir, resolve_rootfs_components, resolve_rootfs_symlink,
};
use crate::image::{ImageManifest, ImageManager, count_tree_stats, force_remove_dir_all};
use crate::storage::object_store::ObjectStore;
use crate::storage::swap_dir_atomic;
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::Duration;

const ALPINE_VERSION_SERIES: &str = "v3.21";
const ALPINE_VERSION_FULL: &str = "3.21.3";
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap

const STANDARD_BUSYBOX_APPLETS: &[&str] = &[
    "sh", "ash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "ln", "chmod", "chown",
    "touch", "echo", "printf", "pwd", "env", "id", "uname", "whoami", "hostname", "ps", "kill",
    "sleep", "true", "false", "test", "[", "grep", "egrep", "fgrep", "sed", "awk", "cut", "tr",
    "sort", "uniq", "wc", "head", "tail", "find", "xargs", "tar", "gzip", "gunzip", "sha256sum",
    "md5sum", "base64", "stat", "du", "df", "date", "wget", "nc", "vi", "tee", "expr", "seq",
    "basename", "dirname", "readlink", "realpath", "mktemp", "yes", "dd",
];

pub fn bootstrap_image(
    ctx: &AppContext,
    name: &str,
    busybox_bin: Option<&Path>,
    custom_url: Option<&str>,
    force: bool,
    store: Option<&dyn ObjectStore>,
) -> Result<ImageManifest> {
    ImageManager::stage_and_publish(ctx, name, force, store, |rootfs| {
        let source = if let Some(bb_path) = busybox_bin {
            bootstrap_from_busybox(bb_path, rootfs)?;
            format!("busybox:{}", bb_path.display())
        } else {
            let url = match custom_url {
                Some(u) => u.to_string(),
                None => default_alpine_minirootfs_url()?,
            };
            let parent = rootfs.parent().unwrap_or_else(|| Path::new("."));
            let tmp_archive = tempfile::Builder::new()
                .prefix(".bootstrap_")
                .suffix(".tar.gz")
                .tempfile_in(parent)?;
            download_file(&url, tmp_archive.path())?;
            unpack_archive_rootless(tmp_archive.path(), rootfs)?;
            drop(tmp_archive);
            ensure_fhs_skeleton(rootfs)?;
            url
        };

        let (file_count, total_bytes) = count_tree_stats(rootfs);
        Ok(ImageManifest::new(
            name.to_string(),
            std::env::consts::ARCH.to_string(),
            source,
            file_count,
            total_bytes,
        ))
    })
}

fn bootstrap_from_busybox(busybox_bin: &Path, rootfs: &Path) -> Result<()> {
    if !busybox_bin.is_file() {
        return Err(SandboxError::new(
            ErrorCode::FileNotFound,
            format!("busybox binary '{}' not found", busybox_bin.display()),
        ));
    }
    ensure_fhs_skeleton(rootfs)?;
    let dst_bb = rootfs.join("bin/busybox");
    fs::copy(busybox_bin, &dst_bb)?;
    fs::set_permissions(&dst_bb, fs::Permissions::from_mode(0o755))?;

    for applet in STANDARD_BUSYBOX_APPLETS {
        let link_in_bin = rootfs.join("bin").join(applet);
        if fs::symlink_metadata(&link_in_bin).is_err() {
            symlink("/bin/busybox", &link_in_bin)?;
        }
        let link_in_usr_bin = rootfs.join("usr/bin").join(applet);
        if fs::symlink_metadata(&link_in_usr_bin).is_err() {
            symlink("/bin/busybox", &link_in_usr_bin)?;
        }
    }
    Ok(())
}

fn default_alpine_minirootfs_url() -> Result<String> {
    let alpine_arch = match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        other => {
            return Err(SandboxError::new(
                ErrorCode::UnsupportedPlatform,
                format!("no default Alpine minirootfs URL for architecture '{other}'; pass --url or --busybox"),
            ));
        }
    };
    Ok(format!(
        "https://dl-cdn.alpinelinux.org/alpine/{ALPINE_VERSION_SERIES}/releases/{alpine_arch}/alpine-minirootfs-{ALPINE_VERSION_FULL}-{alpine_arch}.tar.gz"
    ))
}

fn download_file(url: &str, dest: &Path) -> Result<()> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .build();
    let resp = agent.get(url).call().map_err(|e| {
        SandboxError::new(
            ErrorCode::IoError,
            format!("failed to download rootfs from '{url}': {e}"),
        )
    })?;
    let mut reader = resp.into_reader().take(MAX_DOWNLOAD_BYTES + 1);
    let mut out = fs::File::create(dest)?;
    let copied = std::io::copy(&mut reader, &mut out)?;
    if copied > MAX_DOWNLOAD_BYTES {
        let _ = fs::remove_file(dest);
        return Err(SandboxError::invalid_arg(format!(
            "downloaded rootfs exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes)"
        )));
    }
    Ok(())
}

/// Builds a sandbox-private hardlinked base rootfs view atomically in a sibling staging directory
/// whose standard bin dirs (plus any sanitized extra OCI `PATH` dirs and their confined symlink
/// targets) only contain commands in `allow_cmds` (plus their confined symlink target binaries).
pub fn build_filtered_command_rootfs(
    base_rootfs: &Path,
    allow_cmds: &[String],
    dest_dir: &Path,
) -> Result<()> {
    build_filtered_command_rootfs_with_extra_dirs(base_rootfs, allow_cmds, &[], dest_dir)
}

pub fn build_filtered_command_rootfs_with_extra_dirs(
    base_rootfs: &Path,
    allow_cmds: &[String],
    extra_bin_dirs: &[String],
    dest_dir: &Path,
) -> Result<()> {
    let allowed: BTreeSet<String> = allow_cmds
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed.is_empty() {
        return Err(SandboxError::invalid_arg("--allow-cmds cannot be empty"));
    }

    let parent = dest_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".rsbx_cmd_base_")
        .tempdir_in(parent)?;
    let stage_dir = stage.path();

    let mut raw_bin_dirs: BTreeSet<String> = crate::util::STANDARD_SYSTEM_BIN_REL_DIRS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for extra in extra_bin_dirs {
        let abs = if extra.starts_with('/') {
            extra.clone()
        } else {
            format!("/{extra}")
        };
        if crate::util::is_forbidden_system_path(&abs) {
            continue;
        }
        let rel = abs.trim_start_matches('/').trim_end_matches('/');
        if !rel.is_empty() && !rel.contains("..") {
            raw_bin_dirs.insert(rel.to_string());
        }
    }

    // Also include the confined symlink targets of every bin dir (e.g. `/bin -> /opt/bin` or
    // usrmerge `/bin -> usr/bin`) so symlinked bin directories are NEVER copied unfiltered!
    let mut bin_dirs = raw_bin_dirs.clone();
    for rel_str in &raw_bin_dirs {
        if let Ok((stack, _)) =
            resolve_rootfs_components(base_rootfs, Path::new(rel_str), 16, false, true)
        {
            let resolved_rel: String = stack
                .iter()
                .filter_map(|s| s.to_str())
                .collect::<Vec<_>>()
                .join("/");
            if !resolved_rel.is_empty() {
                bin_dirs.insert(resolved_rel);
            }
        }
    }

    hardlink_tree_filtered(base_rootfs, stage_dir, Path::new(""), &bin_dirs, &allowed)?;

    // If any allowed command is a symlink to `/bin/busybox` (or another multicall target, even
    // through multi-hop relative/usrmerge symlinks), ensure the final target binary exists at its
    // confined path inside `stage_dir` without traversing symlink ancestors.
    for bin_rel in &bin_dirs {
        // Resolve strictly confined within `stage_dir` (never follow intermediate symlinks onto host!).
        let Some(dir) = resolve_existing_confined_dir(stage_dir, Path::new(bin_rel)) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.file_type().is_symlink()
                && let Some(fname) = entry.file_name().to_str()
            {
                let rel_link = format!("{bin_rel}/{fname}");
                materialize_symlink_chain_confined(base_rootfs, stage_dir, &rel_link, 16)?;
            }
        }
    }

    let kept = stage.keep();
    if let Err(e) = swap_dir_atomic(&kept, dest_dir) {
        let _ = force_remove_dir_all(&kept);
        return Err(e);
    }

    Ok(())
}

/// Walks a multi-hop symlink chain inside `base_rootfs` (e.g. `usr/bin/python -> python3 -> python3.12`
/// or usrmerge `bin/sh -> usr/bin/busybox`) and materializes every intermediate symlink and the
/// final regular binary inside `stage_dir`, resolving all parent directory symlinks strictly
/// confined within `base_rootfs` (never traversing host absolute symlinks).
fn materialize_symlink_chain_confined(
    base_rootfs: &Path,
    stage_dir: &Path,
    start_rel: &str,
    max_hops: usize,
) -> Result<()> {
    let mut cur_rel = std::path::PathBuf::from(start_rel);
    for _ in 0..max_hops {
        // Resolve intermediate parent directory symlinks confined strictly within `base_rootfs`
        // (e.g. usrmerge `/bin -> /usr/bin`) without following the leaf itself.
        let Ok((resolved_comps, _)) = crate::image::sealed_cli::resolve_rootfs_components(
            base_rootfs,
            &cur_rel,
            max_hops,
            false,
            false,
        ) else {
            return Ok(());
        };
        if resolved_comps.is_empty() {
            return Ok(());
        }
        cur_rel = resolved_comps.into_iter().collect();
        let src_cur = base_rootfs.join(&cur_rel);
        let Ok(meta) = fs::symlink_metadata(&src_cur) else {
            return Ok(());
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src_cur)?;
            let dst_cur = stage_dir.join(&cur_rel);
            if fs::symlink_metadata(&dst_cur).is_err()
                && ensure_no_symlink_ancestors(stage_dir, &cur_rel).is_ok()
            {
                symlink(&target, &dst_cur)?;
            }
            // Advance to next hop relative to rootfs root (absolute) or current parent (relative).
            let mut stack: Vec<std::ffi::OsString> = if target.is_absolute() {
                Vec::new()
            } else {
                cur_rel
                    .parent()
                    .map(|p| {
                        p.components()
                            .filter_map(|c| match c {
                                std::path::Component::Normal(s) => Some(s.to_os_string()),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for comp in target.components() {
                match comp {
                    std::path::Component::RootDir | std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        stack.pop();
                    }
                    std::path::Component::Normal(s) => stack.push(s.to_os_string()),
                    std::path::Component::Prefix(_) => return Ok(()),
                }
            }
            if stack.is_empty() {
                return Ok(());
            }
            cur_rel = stack.into_iter().collect();
        } else if meta.file_type().is_file() {
            let dst_target = stage_dir.join(&cur_rel);
            if fs::symlink_metadata(&dst_target).is_err()
                && ensure_no_symlink_ancestors(stage_dir, &cur_rel).is_ok()
                && fs::hard_link(&src_cur, &dst_target).is_err()
            {
                fs::copy(&src_cur, &dst_target)?;
            }
            return Ok(());
        } else {
            return Ok(());
        }
    }
    // If max_hops was reached, still materialize the final confined regular target if resolvable.
    if let Ok((src_target, _)) = resolve_rootfs_symlink(base_rootfs, start_rel, max_hops)
        && let Ok(resolved_rel) = src_target.strip_prefix(base_rootfs)
        && fs::symlink_metadata(&src_target)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
    {
        let dst_target = stage_dir.join(resolved_rel);
        if fs::symlink_metadata(&dst_target).is_err()
            && ensure_no_symlink_ancestors(stage_dir, resolved_rel).is_ok()
            && fs::hard_link(&src_target, &dst_target).is_err()
        {
            fs::copy(&src_target, &dst_target)?;
        }
    }
    Ok(())
}

fn hardlink_tree_filtered(
    src_root: &Path,
    dst_root: &Path,
    rel: &Path,
    bin_dirs: &BTreeSet<String>,
    allowed: &BTreeSet<String>,
) -> Result<()> {
    let cur_src = src_root.join(rel);
    let cur_dst = dst_root.join(rel);
    fs::create_dir_all(&cur_dst)?;

    let rel_str = rel.to_string_lossy();
    let in_bin_dir = bin_dirs.contains(rel_str.as_ref());

    for entry in fs::read_dir(&cur_src)? {
        let entry = entry?;
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        let child_rel = rel.join(&fname);
        let src_path = entry.path();
        let dst_path = dst_root.join(&child_rel);
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();

        if ft.is_dir() {
            hardlink_tree_filtered(src_root, dst_root, &child_rel, bin_dirs, allowed)?;
            let mode = (meta.permissions().mode() & 0o0777) | 0o700;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode));
        } else {
            if in_bin_dir && !allowed.contains(name_str.as_ref()) {
                continue;
            }
            if ft.is_symlink() {
                let target = fs::read_link(&src_path)?;
                symlink(target, &dst_path)?;
            } else if ft.is_file() && fs::hard_link(&src_path, &dst_path).is_err() {
                fs::copy(&src_path, &dst_path)?;
            }
        }
    }
    Ok(())
}
