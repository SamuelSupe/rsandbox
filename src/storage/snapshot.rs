use crate::crypto::Dek;
use crate::error::{Result, SandboxError};
use crate::image::import::{copy_dir_rootless, copy_dir_rootless_with_whiteouts};
use crate::image::{count_tree_stats, force_remove_dir_all, validate_identifier};
use crate::storage::object_store::{ObjectStore, sync::{SyncEngine, compute_dir_tree_digest}};
use crate::storage::{
    SandboxLayout, SandboxLock, StagedDirCommit, StagedFileCommit, StagedFileContent,
    atomic_write_file, check_workspace, commit_sandbox_state_atomic, copy_file_atomic, swap_tempdir_atomic,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta { pub name: String, pub created_at: DateTime<Utc>, pub file_count: usize, pub total_bytes: u64 }

// The digest describes this local copy. A remote snapshot may omit a local-only writable upper.
#[derive(Serialize, Deserialize)]
struct LocalSnapshotMeta {
    #[serde(flatten)]
    meta: SnapshotMeta,
    payload_sha256: Option<String>,
}

fn payload_sha256(root: &Path) -> Result<String> {
    let file_hash = |name: &str| -> Result<Option<String>> {
        let path = root.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => crate::crypto::sha256_file(&path).map(Some),
            Ok(_) => Err(SandboxError::io_err(format!("invalid snapshot file '{name}'"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    };
    let hashes = [
        compute_dir_tree_digest(&root.join("workspace"))?,
        compute_dir_tree_digest(&root.join("upper"))?,
        file_hash("upper.enc")?,
        file_hash(".encrypted_index.json")?,
        file_hash("keychain.db.b64")?,
    ];
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&hashes)?)))
}

pub(crate) fn write_snapshot_meta(root: &Path, meta: &SnapshotMeta) -> Result<()> {
    let stored = LocalSnapshotMeta { meta: meta.clone(), payload_sha256: Some(payload_sha256(root)?) };
    atomic_write_file(&root.join("meta.json"), &serde_json::to_vec_pretty(&stored)?, None, false)
}

fn verify_ciphertext(id: &str, index: &Path, workspace: &Path, dek: &Dek) -> Result<()> {
    use crate::storage::encrypted_ws::{EncryptedEntryMeta, read_encrypted_index_at};

    for (rel, entry) in read_encrypted_index_at(id, index, dek)?.entries {
        if let EncryptedEntryMeta::File { cipher_sha256, .. } = entry {
            crate::storage::validate_safe_rel(&rel)?;
            let blob = workspace.join(&rel);
            if !fs::symlink_metadata(&blob)?.is_file() || crate::crypto::sha256_file(&blob)? != cipher_sha256 {
                return Err(SandboxError::crypto_auth(format!("snapshot ciphertext mismatch for '{rel}'")));
            }
        }
    }
    Ok(())
}

fn snapshot_stats(root: &Path) -> Result<(usize, u64)> {
    let (files, bytes) = count_tree_stats(&root.join("workspace"));
    let (upper_files, upper_bytes) = match fs::symlink_metadata(root.join("upper.enc")) {
        Ok(meta) if meta.is_file() => (1, meta.len()),
        Ok(_) => return Err(SandboxError::io_err("invalid snapshot upper.enc")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => count_tree_stats(&root.join("upper")),
        Err(e) => return Err(e.into()),
    };
    Ok((files + upper_files, bytes.saturating_add(upper_bytes)))
}

pub(crate) fn read_snapshot_meta(root: &Path, name: &str, encrypted: bool, verified_by_sync: bool) -> Result<SnapshotMeta> {
    let LocalSnapshotMeta { meta, payload_sha256: expected } = serde_json::from_slice(&fs::read(root.join("meta.json"))?)?;
    check_workspace(root, encrypted)?;
    let valid = if verified_by_sync {
        true // The caller still holds the lock used for cache validation or verified download.
    } else if let Some(hash) = expected {
        hash == payload_sha256(root)?
    } else {
        snapshot_stats(root)? == (meta.file_count, meta.total_bytes)
    };
    if meta.name != name || !valid {
        return Err(SandboxError::io_err(format!("incomplete or inconsistent snapshot '{name}'")));
    }
    Ok(meta)
}

pub fn create_snapshot(
    layout: &SandboxLayout, name: &str, include_local_upper: bool, sync_remote_upper: bool, store: Option<&dyn ObjectStore>, dek: Option<&Dek>,
) -> Result<SnapshotMeta> {
    validate_identifier(name, "snapshot name")?;
    let _snap_lock = SandboxLock::exclusive_blocking(&layout.snapshot_lock_path(name))?;
    let snaps_root = layout.snapshots_dir();
    fs::create_dir_all(&snaps_root)?;
    layout.recover_storage()?;
    // ST-15: `recover_storage()` skips `name` because `_snap_lock` is already held exclusively;
    // recover any interrupted swap backup for `name` explicitly while holding `_snap_lock`.
    crate::storage::recover_dir_swap(&snaps_root.join(name))?;

    check_workspace(&layout.root, dek.is_some())?;
    if let Some(d) = dek {
        let mut idx = crate::storage::encrypted_ws::load_encrypted_index(layout, d)?;
        let _ = crate::storage::sqlite::checkpoint_encrypted_sqlite_in_cache(layout, d, &mut idx)?;
    }
    let stage = tempfile::Builder::new().prefix(".rsbx_snap_stage_").tempdir_in(&snaps_root)?;
    let (stage_path, snap_ws, snap_up) = (stage.path(), stage.path().join("workspace"), stage.path().join("upper"));
    fs::create_dir_all(&snap_ws)?;
    copy_dir_rootless(&layout.workspace_dir(), &snap_ws)?;
    if let Some(d) = dek {
        let index = stage_path.join(".encrypted_index.json");
        fs::copy(layout.encrypted_index_path(), &index)?;
        verify_ciphertext(&layout.id, &index, &snap_ws, d)?;
    } else {
        crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(&snap_ws);
    }
    if include_local_upper {
        if layout.upper_enc_path().is_file() {
            fs::copy(layout.upper_enc_path(), stage_path.join("upper.enc"))?;
        } else {
            let _ = crate::storage::vfs::sync_vfs_changes_to_upper_with_store(layout, store)?;
            if layout.upper_dir().exists() {
                fs::create_dir_all(&snap_up)?;
                copy_dir_rootless_with_whiteouts(&layout.upper_dir(), &snap_up)?;
            }
        }
    }
    if let Some(data) = layout.load_config()?.keychain_db {
        atomic_write_file(&stage_path.join("keychain.db.b64"), data.as_bytes(), Some(0o600), false)?;
    }
    let (file_count, total_bytes) = snapshot_stats(stage_path)?;
    let meta = SnapshotMeta { name: name.to_string(), created_at: Utc::now(), file_count, total_bytes };
    write_snapshot_meta(stage_path, &meta)?;
    swap_tempdir_atomic(stage, &snaps_root.join(name))?;
    if let Some(st) = store { SyncEngine::push_snapshot(layout, name, sync_remote_upper, st, dek)?; }
    Ok(meta)
}

pub fn list_snapshots(layout: &SandboxLayout, store: Option<&dyn ObjectStore>) -> Result<Vec<SnapshotMeta>> {
    if let Some(st) = store {
        return SyncEngine::list_remote_snapshots(&layout.id, st);
    }
    let mut by_name = BTreeMap::new();
    if layout.snapshots_dir().is_dir() {
        for entry in fs::read_dir(layout.snapshots_dir())? {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(|n| n.starts_with('.')) { continue; }
            let meta_path = entry.path().join("meta.json");
            if meta_path.is_file() && let Ok(raw) = fs::read_to_string(&meta_path) && let Ok(m) = serde_json::from_str::<SnapshotMeta>(&raw) {
                by_name.insert(m.name.clone(), m);
            }
        }
    }
    Ok(by_name.into_values().collect())
}

pub fn restore_snapshot(
    layout: &SandboxLayout, name: &str, writable_rootfs: bool, store: Option<&dyn ObjectStore>, dek: Option<&Dek>,
) -> Result<SnapshotMeta> {
    validate_identifier(name, "snapshot name")?;
    let _snap_lock = SandboxLock::exclusive_blocking(&layout.snapshot_lock_path(name))?;
    layout.recover_storage()?;
    let snap_dir = layout.snapshots_dir().join(name);
    // ST-15: Explicitly recover interrupted swap backup for `name` while holding `_snap_lock`.
    crate::storage::recover_dir_swap(&snap_dir)?;
    if let Some(st) = store
        && !SyncEngine::sync_snapshot_from_remote(layout, name, st, dek)?
    {
        return Err(SandboxError::snap_not_found(format!("snapshot '{name}' not found for sandbox '{}'", layout.id)));
    }
    let meta_path = snap_dir.join("meta.json");
    if !meta_path.is_file() {
        return Err(SandboxError::snap_not_found(format!("snapshot '{name}' not found for sandbox '{}'", layout.id)));
    }
    let meta = read_snapshot_meta(&snap_dir, name, dek.is_some(), store.is_some())?;

    let ws_stage = tempfile::Builder::new().prefix(".rsbx_restore_ws_").tempdir_in(&layout.root)?;
    copy_dir_rootless(&snap_dir.join("workspace"), ws_stage.path())?;
    if let Some(d) = dek {
        verify_ciphertext(&layout.id, &snap_dir.join(".encrypted_index.json"), ws_stage.path(), d)?;
    }
    let up_stage = tempfile::Builder::new().prefix(".rsbx_restore_up_").tempdir_in(&layout.root)?;
    if writable_rootfs && !snap_dir.join("upper.enc").is_file() && snap_dir.join("upper").is_dir() {
        copy_dir_rootless_with_whiteouts(&snap_dir.join("upper"), up_stage.path())?;
    }

    let mut cfg = layout.load_config()?;
    let mut restored_bytes = count_tree_stats(ws_stage.path()).1;
    if writable_rootfs {
        restored_bytes = restored_bytes.saturating_add(if snap_dir.join("upper.enc").is_file() {
            fs::symlink_metadata(snap_dir.join("upper.enc")).map_or(0, |m| m.len())
        } else { count_tree_stats(up_stage.path()).1 });
    }
    let total_restored = restored_bytes.saturating_add(fs::symlink_metadata(snap_dir.join("keychain.db.b64")).map_or(0, |m| m.len()));
    if cfg.limits.storage_quota_bytes > 0 && total_restored > cfg.limits.storage_quota_bytes {
        return Err(SandboxError::quota(format!("snapshot '{name}' size ({total_restored} bytes) exceeds sandbox storage quota ({} bytes)", cfg.limits.storage_quota_bytes)));
    }

    cfg.keychain_db = match fs::read_to_string(snap_dir.join("keychain.db.b64")) {
        Ok(data) => Some(data),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let cfg_bytes = serde_json::to_vec_pretty(&cfg)?;

    let mut file_commits = Vec::with_capacity(3);
    if dek.is_some() {
        file_commits.push(StagedFileCommit {
            target_name: ".encrypted_index.json",
            content: StagedFileContent::Bytes(fs::read(snap_dir.join(".encrypted_index.json"))?),
            mode: None,
            fsync: true,
        });
    } else if layout.encrypted_index_path().exists() {
        file_commits.push(StagedFileCommit {
            target_name: ".encrypted_index.json",
            content: StagedFileContent::Remove,
            mode: None,
            fsync: true,
        });
    }
    let mut _staged_upper_enc_guard = None;
    if writable_rootfs && snap_dir.join("upper.enc").is_file() {
        // Stream-copy `upper.enc` to a staged file instead of loading multi-GB archives into RAM.
        let staged_up = tempfile::Builder::new().prefix(".rsbx_restore_upenc_").tempfile_in(&layout.root)?;
        let staged_up_path = staged_up.into_temp_path();
        copy_file_atomic(&snap_dir.join("upper.enc"), &staged_up_path, None, true)?;
        let path_buf = staged_up_path.to_path_buf();
        _staged_upper_enc_guard = Some(staged_up_path);
        file_commits.push(StagedFileCommit {
            target_name: "upper.enc",
            content: StagedFileContent::FilePath(path_buf),
            mode: None,
            fsync: true,
        });
    } else if layout.upper_enc_path().exists() {
        file_commits.push(StagedFileCommit {
            target_name: "upper.enc",
            content: StagedFileContent::Remove,
            mode: None,
            fsync: true,
        });
    }
    file_commits.push(StagedFileCommit {
        target_name: "config.json",
        content: StagedFileContent::Bytes(cfg_bytes),
        mode: None,
        fsync: true,
    });

    let work_stage = tempfile::Builder::new().prefix(".rsbx_restore_work_").tempdir_in(&layout.root)?;
    let mut dir_commits = vec![
        StagedDirCommit { target_name: "workspace", stage: Some(ws_stage) },
        StagedDirCommit { target_name: "upper", stage: Some(up_stage) },
        StagedDirCommit { target_name: "work", stage: Some(work_stage) },
    ];
    // Include VFS rootfs & metadata cleanup inside the atomic commit transaction so a crash right
    // after `.rsbx_txn_commit_done` NEVER leaves stale pre-restore `vfs_rootfs/` on disk.
    crate::storage::vfs::push_vfs_removal_commits(layout, &mut dir_commits, &mut file_commits);

    // Commit workspace, writable rootfs upper, work dir, VFS removal, encrypted index, upper.enc,
    // and config.json under ONE journaled atomic transaction so EIO/crash never mixes generations.
    commit_sandbox_state_atomic(layout, dir_commits, file_commits)?;
    layout.invalidate_usage_cache();
    Ok(meta)
}

pub fn remove_snapshot(layout: &SandboxLayout, name: &str, store: Option<&dyn ObjectStore>) -> Result<()> {
    validate_identifier(name, "snapshot name")?;
    let _snap_lock = SandboxLock::exclusive_blocking(&layout.snapshot_lock_path(name))?;
    let snap_dir = layout.snapshots_dir().join(name);
    let existed_local = snap_dir.exists();
    if existed_local { force_remove_dir_all(&snap_dir)?; }
    let existed_remote = store.map_or(Ok(false), |st| SyncEngine::delete_remote_snapshot(&layout.id, name, st))?;
    if !existed_local && !existed_remote { return Err(SandboxError::snap_not_found(format!("snapshot '{name}' not found"))); }
    Ok(())
}

pub fn reset_sandbox_storage(layout: &SandboxLayout) -> Result<()> {
    layout.recover_storage()?;
    for d in [layout.workspace_dir(), layout.upper_dir(), layout.work_dir()] { clear_and_recreate(&d)?; }
    for p in [layout.encrypted_index_path(), layout.upper_enc_path()] { if p.exists() { let _ = fs::remove_file(p); } }
    crate::storage::vfs::remove_vfs_rootfs(layout)?;
    layout.invalidate_usage_cache();
    Ok(())
}

fn clear_and_recreate(dir: &Path) -> Result<()> {
    if dir.exists() { force_remove_dir_all(dir)?; }
    fs::create_dir_all(dir)?;
    Ok(())
}
