use crate::crypto::Dek;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::import::{copy_dir_rootless, copy_dir_rootless_with_whiteouts};
use crate::image::{count_tree_stats, force_remove_dir_all, validate_identifier};
use crate::storage::object_store::ObjectStore;
use crate::storage::object_store::sync::SyncEngine;
use crate::storage::{SandboxLayout, atomic_write_file, copy_file_atomic, swap_dir_atomic};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub file_count: usize,
    pub total_bytes: u64,
}

pub fn create_snapshot(
    layout: &SandboxLayout,
    name: &str,
    include_local_upper: bool,
    sync_remote_upper: bool,
    store: Option<&dyn ObjectStore>,
    dek: Option<&Dek>,
) -> Result<SnapshotMeta> {
    validate_identifier(name, "snapshot name")?;
    let snaps_root = layout.snapshots_dir();
    fs::create_dir_all(&snaps_root)?;

    // Ensure any interrupted encrypted flush is recovered before snapshotting.
    crate::storage::encrypted_ws::recover_flush(layout)?;

    let stage = tempfile::Builder::new()
        .prefix(".rsbx_snap_stage_")
        .tempdir_in(&snaps_root)?;
    let stage_path = stage.path();
    let snap_ws = stage_path.join("workspace");
    let snap_up = stage_path.join("upper");
    fs::create_dir_all(&snap_ws)?;
    copy_dir_rootless(&layout.workspace_dir(), &snap_ws)?;

    if layout.encrypted_index_path().is_file() {
        fs::copy(
            layout.encrypted_index_path(),
            stage_path.join(".encrypted_index.json"),
        )?;
    }

    let mut upper_enc_files = 0usize;
    let mut upper_enc_bytes = 0u64;
    if include_local_upper {
        if layout.upper_enc_path().is_file() {
            let dst = stage_path.join("upper.enc");
            fs::copy(layout.upper_enc_path(), &dst)?;
            upper_enc_files = 1;
            upper_enc_bytes = fs::metadata(&dst).map_or(0, |m| m.len());
        } else if layout.upper_dir().exists() {
            fs::create_dir_all(&snap_up)?;
            copy_dir_rootless_with_whiteouts(&layout.upper_dir(), &snap_up)?;
        }
    }

    if let Some(data) = layout.load_config()?.keychain_db {
        atomic_write_file(
            &stage_path.join("keychain.db.b64"),
            data.as_bytes(),
            Some(0o600),
            false,
        )?;
    }
    let (ws_files, ws_bytes) = count_tree_stats(&snap_ws);
    let (up_files, up_bytes) = count_tree_stats(&snap_up);
    let meta = SnapshotMeta {
        name: name.to_string(),
        created_at: Utc::now(),
        file_count: ws_files + up_files + upper_enc_files,
        total_bytes: ws_bytes
            .saturating_add(up_bytes)
            .saturating_add(upper_enc_bytes),
    };
    atomic_write_file(
        &stage_path.join("meta.json"),
        &serde_json::to_vec_pretty(&meta)?,
        None,
        false,
    )?;

    let snap_dir = snaps_root.join(name);
    let kept_stage = stage.keep();
    if let Err(e) = swap_dir_atomic(&kept_stage, &snap_dir) {
        let _ = force_remove_dir_all(&kept_stage);
        return Err(e);
    }

    if let Some(st) = store {
        SyncEngine::push_snapshot(layout, name, sync_remote_upper, st, dek)?;
    }
    Ok(meta)
}

pub fn list_snapshots(
    layout: &SandboxLayout,
    store: Option<&dyn ObjectStore>,
) -> Result<Vec<SnapshotMeta>> {
    let mut by_name = std::collections::BTreeMap::new();
    if layout.snapshots_dir().is_dir() {
        for entry in fs::read_dir(layout.snapshots_dir())? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            let meta_path = entry.path().join("meta.json");
            if meta_path.is_file()
                && let Ok(raw) = fs::read_to_string(&meta_path)
                && let Ok(m) = serde_json::from_str::<SnapshotMeta>(&raw)
            {
                by_name.insert(m.name.clone(), m);
            }
        }
    }

    if let Some(st) = store {
        for m in SyncEngine::list_remote_snapshots(&layout.id, st)? {
            by_name.entry(m.name.clone()).or_insert(m);
        }
    }

    Ok(by_name.into_values().collect())
}

pub fn restore_snapshot(
    layout: &SandboxLayout,
    name: &str,
    writable_rootfs: bool,
    store: Option<&dyn ObjectStore>,
    dek: Option<&Dek>,
) -> Result<SnapshotMeta> {
    validate_identifier(name, "snapshot name")?;
    // Recover/clean any interrupted encrypted flush artifacts BEFORE swapping workspace/index so
    // stale `.previous`/`.pending` markers never roll back our freshly restored snapshot.
    crate::storage::encrypted_ws::recover_flush(layout)?;
    let snap_dir = layout.snapshots_dir().join(name);
    if !snap_dir.join("meta.json").is_file()
        && let Some(st) = store
    {
        SyncEngine::pull_snapshot_to_local(layout, name, st, dek)?;
    }

    let meta_path = snap_dir.join("meta.json");
    if !meta_path.is_file() {
        return Err(SandboxError::new(
            ErrorCode::SnapshotNotFound,
            format!("snapshot '{name}' not found for sandbox '{}'", layout.id),
        ));
    }
    let meta: SnapshotMeta = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;

    // Stage restored workspace and upper layers into sibling tempdirs BEFORE touching live data
    // so an ENOSPC or copy failure never destroys the live sandbox workspace.
    let ws_stage = tempfile::Builder::new()
        .prefix(".rsbx_restore_ws_")
        .tempdir_in(&layout.root)?;
    if snap_dir.join("workspace").is_dir() {
        copy_dir_rootless(&snap_dir.join("workspace"), ws_stage.path())?;
    }

    let up_stage = tempfile::Builder::new()
        .prefix(".rsbx_restore_up_")
        .tempdir_in(&layout.root)?;
    if writable_rootfs && !snap_dir.join("upper.enc").is_file() && snap_dir.join("upper").is_dir() {
        copy_dir_rootless_with_whiteouts(&snap_dir.join("upper"), up_stage.path())?;
    }

    // Enforce sandbox storage_quota_bytes BEFORE swapping staged snapshot data into live dirs.
    let mut cfg = layout.load_config()?;
    let mut restored_bytes = crate::image::count_tree_stats(ws_stage.path()).1;
    if writable_rootfs {
        if snap_dir.join("upper.enc").is_file() {
            restored_bytes = restored_bytes.saturating_add(
                fs::symlink_metadata(snap_dir.join("upper.enc"))
                    .map(|m| m.len())
                    .unwrap_or(0),
            );
        } else {
            restored_bytes =
                restored_bytes.saturating_add(crate::image::count_tree_stats(up_stage.path()).1);
        }
    }
    let restored_kc_bytes = fs::symlink_metadata(snap_dir.join("keychain.db.b64"))
        .map(|m| m.len())
        .unwrap_or(0);
    let total_restored = restored_bytes.saturating_add(restored_kc_bytes);
    if cfg.limits.storage_quota_bytes > 0 && total_restored > cfg.limits.storage_quota_bytes {
        return Err(SandboxError::new(
            ErrorCode::QuotaExceeded,
            format!(
                "snapshot '{name}' size ({total_restored} bytes) exceeds sandbox storage quota ({} bytes)",
                cfg.limits.storage_quota_bytes
            ),
        ));
    }

    let ws_stage_path = ws_stage.keep();
    if let Err(e) = swap_dir_atomic(&ws_stage_path, &layout.workspace_dir()) {
        let _ = force_remove_dir_all(&ws_stage_path);
        return Err(e);
    }

    if snap_dir.join(".encrypted_index.json").is_file() {
        let idx_bytes = fs::read(snap_dir.join(".encrypted_index.json"))?;
        atomic_write_file(&layout.encrypted_index_path(), &idx_bytes, None, true)?;
    } else if layout.encrypted_index_path().exists() {
        let _ = fs::remove_file(layout.encrypted_index_path());
    }

    let up_stage_path = up_stage.keep();
    if let Err(e) = swap_dir_atomic(&up_stage_path, &layout.upper_dir()) {
        let _ = force_remove_dir_all(&up_stage_path);
        return Err(e);
    }
    clear_and_recreate(&layout.work_dir())?;
    if writable_rootfs && snap_dir.join("upper.enc").is_file() {
        copy_file_atomic(&snap_dir.join("upper.enc"), &layout.upper_enc_path(), None, false)?;
    } else if layout.upper_enc_path().exists() {
        let _ = fs::remove_file(layout.upper_enc_path());
    }
    if layout.vfs_rootfs_dir().exists() {
        force_remove_dir_all(&layout.vfs_rootfs_dir())?;
    }

    cfg.keychain_db = match fs::read_to_string(snap_dir.join("keychain.db.b64")) {
        Ok(data) => Some(data),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    layout.save_config(&cfg)?;
    Ok(meta)
}

pub fn remove_snapshot(
    layout: &SandboxLayout,
    name: &str,
    store: Option<&dyn ObjectStore>,
) -> Result<()> {
    validate_identifier(name, "snapshot name")?;
    let snap_dir = layout.snapshots_dir().join(name);
    let existed_local = snap_dir.exists();
    if existed_local {
        force_remove_dir_all(&snap_dir)?;
    }
    let mut existed_remote = false;
    if let Some(st) = store {
        existed_remote = SyncEngine::delete_remote_snapshot(&layout.id, name, st)?;
    }
    if !existed_local && !existed_remote {
        return Err(SandboxError::new(
            ErrorCode::SnapshotNotFound,
            format!("snapshot '{name}' not found"),
        ));
    }
    Ok(())
}

pub fn reset_sandbox_storage(layout: &SandboxLayout) -> Result<()> {
    crate::storage::encrypted_ws::recover_flush(layout)?;
    clear_and_recreate(&layout.workspace_dir())?;
    clear_and_recreate(&layout.upper_dir())?;
    clear_and_recreate(&layout.work_dir())?;
    if layout.encrypted_index_path().exists() {
        let _ = fs::remove_file(layout.encrypted_index_path());
    }
    if layout.upper_enc_path().exists() {
        let _ = fs::remove_file(layout.upper_enc_path());
    }
    if layout.vfs_rootfs_dir().exists() {
        force_remove_dir_all(&layout.vfs_rootfs_dir())?;
    }
    Ok(())
}

fn clear_and_recreate(dir: &Path) -> Result<()> {
    if dir.exists() {
        force_remove_dir_all(dir)?;
    }
    fs::create_dir_all(dir)?;
    Ok(())
}
