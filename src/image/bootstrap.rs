use crate::config::AppContext;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::import::{ensure_fhs_skeleton, ensure_no_symlink_ancestors, import_image, unpack_archive_rootless};
use crate::image::sealed_cli::{resolve_existing_confined_dir, resolve_rootfs_components, resolve_rootfs_symlink};
use crate::image::{ImageManager, ImageManifest, collect_bin_rel_dirs, count_tree_stats};
use crate::storage::{object_store::ObjectStore, swap_tempdir_atomic};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const ALPINE_VERSION_SERIES: &str = "v3.21";
const ALPINE_VERSION_FULL: &str = "3.21.3";
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const BUNDLED_DEFAULT_ARCHIVE: &str = "rsandbox-default-rootfs.tar.gz";

const STANDARD_BUSYBOX_APPLETS: &[&str] = &[
    "sh", "ash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "ln", "chmod", "chown",
    "touch", "echo", "printf", "pwd", "env", "id", "uname", "whoami", "hostname", "ps", "kill",
    "sleep", "true", "false", "test", "[", "grep", "egrep", "fgrep", "sed", "awk", "cut", "tr",
    "sort", "uniq", "wc", "head", "tail", "find", "xargs", "tar", "gzip", "gunzip", "sha256sum",
    "md5sum", "base64", "stat", "du", "df", "date", "wget", "nc", "vi", "tee", "expr", "seq",
    "basename", "dirname", "readlink", "realpath", "mktemp", "yes", "dd",
];

pub fn bootstrap_image(ctx: &AppContext, name: &str, busybox_bin: Option<&Path>, custom_url: Option<&str>, force: bool, store: Option<&dyn ObjectStore>) -> Result<ImageManifest> {
    if name == "default" && busybox_bin.is_none() && custom_url.is_none()
        && let Some(archive) = bundled_default_archive()
    {
        return import_image(ctx, name, &archive, force, store);
    }
    ImageManager::stage_and_publish(ctx, name, force, store, |rootfs| {
        let source = if let Some(bb_path) = busybox_bin {
            bootstrap_from_busybox(bb_path, rootfs)?;
            format!("busybox:{}", bb_path.display())
        } else {
            let url = match custom_url { Some(u) => u.to_string(), None => default_alpine_minirootfs_url()? };
            let parent = rootfs.parent().unwrap_or_else(|| Path::new("."));
            let tmp_archive = tempfile::Builder::new().prefix(".bootstrap_").suffix(".tar.gz").tempfile_in(parent)?;
            download_file(&url, tmp_archive.path())?;
            unpack_archive_rootless(tmp_archive.path(), rootfs)?;
            drop(tmp_archive);
            ensure_fhs_skeleton(rootfs)?;
            url
        };
        let (file_count, total_bytes) = count_tree_stats(rootfs);
        Ok(ImageManifest::new(name.to_string(), std::env::consts::ARCH.to_string(), source, file_count, total_bytes))
    })
}

fn bundled_default_archive() -> Option<PathBuf> {
    let archive = std::env::current_exe().ok()?.with_file_name(BUNDLED_DEFAULT_ARCHIVE);
    archive.is_file().then_some(archive)
}

/// Seed a missing local default from the archive installed beside this executable.
/// A concurrent initializer may win the image lock. Any existing image keeps its alias.
pub fn ensure_bundled_default(ctx: &AppContext) -> Result<bool> {
    let Some(archive) = bundled_default_archive() else { return Ok(false); };
    let rootfs = ImageManager::rootfs_dir(ctx, "default")?;
    let manifest = ImageManager::manifest_path(ctx, "default")?;
    if rootfs.is_dir() && manifest.is_file() { return Ok(true); }
    match import_image(ctx, "default", &archive, false, None) {
        Ok(_) => Ok(true),
        Err(err) if err.code == ErrorCode::ImageAlreadyExists && rootfs.is_dir() && manifest.is_file() => Ok(true),
        Err(err) => Err(err),
    }
}

fn bootstrap_from_busybox(busybox_bin: &Path, rootfs: &Path) -> Result<()> {
    if !busybox_bin.is_file() { return Err(SandboxError::not_found(format!("busybox binary '{}' not found", busybox_bin.display()))); }
    ensure_fhs_skeleton(rootfs)?;
    let dst_bb = rootfs.join("bin/busybox");
    fs::copy(busybox_bin, &dst_bb)?;
    fs::set_permissions(&dst_bb, fs::Permissions::from_mode(0o755))?;
    for applet in STANDARD_BUSYBOX_APPLETS {
        for dir in ["bin", "usr/bin"] {
            let link = rootfs.join(dir).join(applet);
            if fs::symlink_metadata(&link).is_err() { symlink("/bin/busybox", &link)?; }
        }
    }
    Ok(())
}

fn default_alpine_minirootfs_url() -> Result<String> {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        other => return Err(SandboxError::unsupported(format!("no default Alpine minirootfs URL for architecture '{other}'; pass --url or --busybox"))),
    };
    Ok(format!("https://dl-cdn.alpinelinux.org/alpine/{ALPINE_VERSION_SERIES}/releases/{arch}/alpine-minirootfs-{ALPINE_VERSION_FULL}-{arch}.tar.gz"))
}

fn download_file(url: &str, dest: &Path) -> Result<()> {
    const MAX_REDIRECTS: usize = 5;
    let is_https = |u: &str| u.len() >= 8 && u[..8].eq_ignore_ascii_case("https://");
    let is_http = |u: &str| u.len() >= 7 && u[..7].eq_ignore_ascii_case("http://");
    let started_https = is_https(url);
    if !started_https && !is_http(url) {
        return Err(SandboxError::invalid_arg(format!("unsupported URL scheme in '{url}'")));
    }
    if started_https {
        crate::image::oci::validate_public_remote_url(url, false)?;
    } else {
        crate::image::oci::parse_url_origin(url)?;
    }
    let mut ab = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60));
    if started_https {
        ab = ab.resolver(crate::image::oci::PublicOnlyResolver);
    }
    let agent = ab.build();
    let mut current_url = url.to_string();
    let resp = {
        let mut final_resp = None;
        for _ in 0..=MAX_REDIRECTS {
            let r = match agent.get(&current_url).call() {
                Ok(r) | Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(SandboxError::io_err(format!("failed to download rootfs from '{current_url}': {e}"))),
            };
            let status = r.status();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = r.header("location").ok_or_else(|| {
                    SandboxError::io_err(format!("download server returned HTTP {status} without Location header"))
                })?;
                let next_url = crate::image::oci::resolve_redirect_url(&current_url, loc)?;
                if started_https && !is_https(&next_url) {
                    return Err(SandboxError::invalid_arg(format!(
                        "refusing HTTPS-to-HTTP redirect downgrade from '{current_url}' to '{next_url}'"
                    )));
                }
                if !is_https(&next_url) && !is_http(&next_url) {
                    return Err(SandboxError::invalid_arg(format!("unsupported redirect URL scheme in '{next_url}'")));
                }
                if started_https {
                    crate::image::oci::validate_public_remote_url(&next_url, false)?;
                }
                current_url = next_url;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(SandboxError::io_err(format!(
                    "failed to download rootfs from '{current_url}': HTTP {status}"
                )));
            }
            final_resp = Some(r);
            break;
        }
        final_resp.ok_or_else(|| {
            SandboxError::io_err(format!("download from '{url}' exceeded maximum redirects ({MAX_REDIRECTS})"))
        })?
    };
    let copied = std::io::copy(&mut resp.into_reader().take(MAX_DOWNLOAD_BYTES + 1), &mut fs::File::create(dest)?)?;
    if copied > MAX_DOWNLOAD_BYTES {
        let _ = fs::remove_file(dest);
        return Err(SandboxError::invalid_arg(format!("downloaded rootfs exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes)")));
    }
    Ok(())
}

pub fn build_filtered_command_rootfs(base_rootfs: &Path, allow_cmds: &[String], dest_dir: &Path) -> Result<()> {
    build_filtered_command_rootfs_with_extra_dirs(base_rootfs, allow_cmds, &[], dest_dir)
}

pub fn build_filtered_command_rootfs_with_extra_dirs(base_rootfs: &Path, allow_cmds: &[String], extra_bin_dirs: &[String], dest_dir: &Path) -> Result<()> {
    let allowed: BTreeSet<String> = allow_cmds.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if allowed.is_empty() { return Err(SandboxError::invalid_arg("--allow-cmds cannot be empty")); }
    let parent = dest_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new().prefix(".rsbx_cmd_base_").tempdir_in(parent)?;
    let stage_dir = stage.path();

    let raw_bin_dirs = collect_bin_rel_dirs(extra_bin_dirs);
    let mut bin_dirs: BTreeSet<String> = raw_bin_dirs.iter().cloned().collect();
    for rel_str in &raw_bin_dirs {
        if let Ok((stack, _)) = resolve_rootfs_components(base_rootfs, Path::new(rel_str), 16, false, true) {
            let resolved: String = stack.iter().filter_map(|s| s.to_str()).collect::<Vec<_>>().join("/");
            if !resolved.is_empty() { bin_dirs.insert(resolved); }
        }
    }
    hardlink_tree_filtered(base_rootfs, stage_dir, Path::new(""), &bin_dirs, &allowed, 0)?;

    for bin_rel in &bin_dirs {
        let Some(dir) = resolve_existing_confined_dir(stage_dir, Path::new(bin_rel)) else { continue };
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if fs::symlink_metadata(entry.path()).is_ok_and(|m| m.file_type().is_symlink()) && let Some(fname) = entry.file_name().to_str() {
                materialize_symlink_chain_confined(base_rootfs, stage_dir, &format!("{bin_rel}/{fname}"), 16)?;
            }
        }
    }
    swap_tempdir_atomic(stage, dest_dir)
}

fn materialize_file_confined(src: &Path, stage_dir: &Path, rel: &Path) -> Result<()> {
    let dst = stage_dir.join(rel);
    if fs::symlink_metadata(&dst).is_err() && ensure_no_symlink_ancestors(stage_dir, rel).is_ok() && fs::hard_link(src, &dst).is_err() {
        fs::copy(src, &dst)?;
    }
    Ok(())
}

fn materialize_symlink_chain_confined(base_rootfs: &Path, stage_dir: &Path, start_rel: &str, max_hops: usize) -> Result<()> {
    let mut cur_rel = PathBuf::from(start_rel);
    for _ in 0..max_hops {
        let Ok((resolved_comps, _)) = resolve_rootfs_components(base_rootfs, &cur_rel, max_hops, false, false) else { return Ok(()); };
        if resolved_comps.is_empty() { return Ok(()); }
        cur_rel = resolved_comps.into_iter().collect();
        let src_cur = base_rootfs.join(&cur_rel);
        let Ok(meta) = fs::symlink_metadata(&src_cur) else { return Ok(()); };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src_cur)?;
            let dst_cur = stage_dir.join(&cur_rel);
            if fs::symlink_metadata(&dst_cur).is_err() && ensure_no_symlink_ancestors(stage_dir, &cur_rel).is_ok() { symlink(&target, &dst_cur)?; }
            let mut stack: Vec<OsString> = if target.is_absolute() { Vec::new() } else {
                cur_rel.parent().map(|p| p.components().filter_map(|c| match c { Component::Normal(s) => Some(s.to_os_string()), _ => None }).collect()).unwrap_or_default()
            };
            for comp in target.components() {
                match comp {
                    Component::RootDir | Component::CurDir => {}
                    Component::ParentDir => { stack.pop(); }
                    Component::Normal(s) => stack.push(s.to_os_string()),
                    Component::Prefix(_) => return Ok(()),
                }
            }
            if stack.is_empty() { return Ok(()); }
            cur_rel = stack.into_iter().collect();
        } else if meta.file_type().is_file() {
            return materialize_file_confined(&src_cur, stage_dir, &cur_rel);
        } else { return Ok(()); }
    }
    if let Ok((src_target, _)) = resolve_rootfs_symlink(base_rootfs, start_rel, max_hops)
        && let Ok(resolved_rel) = src_target.strip_prefix(base_rootfs)
        && fs::symlink_metadata(&src_target).is_ok_and(|m| m.file_type().is_file())
    {
        materialize_file_confined(&src_target, stage_dir, resolved_rel)?;
    }
    Ok(())
}

fn hardlink_tree_filtered(src_root: &Path, dst_root: &Path, rel: &Path, bin_dirs: &BTreeSet<String>, allowed: &BTreeSet<String>, depth: usize) -> Result<()> {
    if depth > crate::storage::MAX_WORKSPACE_DEPTH {
        return Err(SandboxError::invalid_arg(format!(
            "rootfs directory nesting exceeds maximum supported depth ({})",
            crate::storage::MAX_WORKSPACE_DEPTH
        )));
    }
    let (cur_src, cur_dst) = (src_root.join(rel), dst_root.join(rel));
    fs::create_dir_all(&cur_dst)?;
    let in_bin_dir = bin_dirs.contains(rel.to_string_lossy().as_ref());
    for entry in fs::read_dir(&cur_src)? {
        let entry = entry?;
        let fname = entry.file_name();
        let child_rel = rel.join(&fname);
        let (src_path, dst_path) = (entry.path(), dst_root.join(&child_rel));
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            hardlink_tree_filtered(src_root, dst_root, &child_rel, bin_dirs, allowed, depth + 1)?;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700));
        } else if !in_bin_dir || allowed.contains(fname.to_string_lossy().as_ref()) {
            if ft.is_symlink() { symlink(fs::read_link(&src_path)?, &dst_path)?; }
            else if ft.is_file() && fs::hard_link(&src_path, &dst_path).is_err() { fs::copy(&src_path, &dst_path)?; }
        }
    }
    Ok(())
}
