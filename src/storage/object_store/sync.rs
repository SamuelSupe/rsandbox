use crate::config::{AppContext, SandboxConfig};
use crate::crypto::{
    Dek, Kek, decrypt_bytes, encrypt_bytes, manifest_domain_aad, snapshot_index_domain_aad,
};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::bootstrap::build_filtered_command_rootfs_with_extra_dirs;
use crate::image::oci::safe_readonly_path_dirs;
use crate::image::{
    ImageManager, force_remove_dir_all, pack_dir_targz_with_sha256, sha256_file,
    unpack_overlay_upper_targz, unpack_targz_to_dir,
};
use crate::storage::encrypted_ws::{
    EncryptedWorkspaceIndex, load_encrypted_index, save_encrypted_index,
};
use crate::storage::object_store::{ObjectStore, copy_file_and_sha256};
use crate::storage::snapshot::SnapshotMeta;
use crate::storage::{
    SandboxLayout, atomic_write_file, rel_to_str, swap_dir_atomic, validate_safe_rel,
    validate_safe_symlink_target,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::ops::Bound;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManifestEntry {
    File {
        size: u64,
        sha256: String,
        mode: u32,
    },
    Dir {
        mode: u32,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedManifestPayload {
    entries: BTreeMap<String, ManifestEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted_index: Option<EncryptedWorkspaceIndex>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxFenceRecord {
    pub lease_epoch: u64,
    pub node_id: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub sandbox_id: String,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_epoch: Option<u64>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub immutable_objects: bool,
    #[serde(default)]
    pub mirror_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_write: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<SandboxFenceRecord>,
    pub config_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_bins_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper_sha256: Option<String>,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_manifest_b64: Option<String>,
    #[serde(default)]
    pub entries: BTreeMap<String, ManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileStat {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub mode: u32,
    #[serde(default)]
    pub ino: u64,
    #[serde(default)]
    pub ctime_sec: i64,
    #[serde(default)]
    pub ctime_nsec: i64,
    #[serde(default)]
    pub cached_at_sec: i64,
    #[serde(default)]
    pub cached_at_nsec: u32,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotIndexV2 {
    format_version: u8,
    entries: BTreeMap<String, ManifestEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted_index_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upper_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keychain_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum StoredSnapshotIndex {
    V2(SnapshotIndexV2),
    Legacy(BTreeMap<String, ManifestEntry>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSyncState {
    pub synced_revision: u64,
    pub manifest: WorkspaceManifest,
    #[serde(default)]
    pub file_cache: BTreeMap<String, CachedFileStat>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncStatusReport {
    pub sandbox_id: String,
    pub store_uri: String,
    pub encrypted: bool,
    pub local_cached: bool,
    pub local_revision: Option<u64>,
    pub remote_revision: Option<u64>,
    pub pending_uploads: Vec<String>,
    pub pending_deletes: Vec<String>,
    pub pending_meta_change: bool,
    pub in_sync: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncTransferSummary {
    pub sandbox_id: String,
    pub revision: u64,
    pub uploaded_files: usize,
    pub deleted_files: usize,
    pub downloaded_files: usize,
}

pub struct SyncEngine;

impl SyncEngine {
    pub(super) fn etag(key: &str, store: &dyn ObjectStore) -> Result<Option<String>> {
        store
            .head(key)?
            .map(|m| {
                m.etag.ok_or_else(|| {
                    SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        "store omitted publication ETag",
                    )
                })
            })
            .transpose()
    }

    fn blob(id: &str, category: &str, digest: &str) -> String {
        format!("sandboxes/{id}/_objects/{category}/{digest}")
    }

    fn config_key(id: &str) -> String {
        format!("sandboxes/{id}/_meta/config.json")
    }

    pub(super) fn manifest_key(id: &str) -> String {
        format!("sandboxes/{id}/_meta/workspace_manifest.json")
    }

    fn fence_key(id: &str) -> String {
        format!("sandboxes/{id}/_meta/fence.json")
    }

    pub fn write_fence(
        sandbox_id: &str,
        node_id: &str,
        lease_epoch: u64,
        store: &dyn ObjectStore,
    ) -> Result<SandboxFenceRecord> {
        let key = Self::manifest_key(sandbox_id);
        for _attempt in 0..8 {
            let rec = SandboxFenceRecord {
                lease_epoch,
                node_id: node_id.to_string(),
                updated_at: Utc::now(),
            };
            let (mut doc, tag): (serde_json::Value, Option<String>) =
                match store.get_with_etag(&key)? {
                    Some((raw, etag)) => (serde_json::from_slice(&raw)?, etag),
                    None => (serde_json::json!({}), None),
                };
            if doc.get("volume_write").and_then(|v| v.as_str()).is_some() {
                match super::volume_write::settle(sandbox_id, store) {
                    Ok(()) => {}
                    Err(e) if e.code == ErrorCode::SyncConflict => {}
                    Err(e) => return Err(e),
                }
                continue;
            }
            if doc
                .get("lease_epoch")
                .and_then(|v| v.as_u64())
                .is_some_and(|ep| ep > lease_epoch)
            {
                return Err(SandboxError::new(
                    ErrorCode::LeaseFenced,
                    "manifest records a newer epoch",
                ));
            }
            let current_owner: Option<SandboxFenceRecord> =
                if let Some(owner_val) = doc.get("owner").filter(|v| !v.is_null()) {
                    Some(serde_json::from_value(owner_val.clone())?)
                } else {
                    match store.get(&Self::fence_key(sandbox_id))? {
                        Some(bytes) => Some(serde_json::from_slice(&bytes)?),
                        None => None,
                    }
                };
            if let Some(current) = current_owner {
                if current.lease_epoch > lease_epoch
                    || (current.lease_epoch == lease_epoch && current.node_id != node_id)
                {
                    return Err(SandboxError::new(
                        ErrorCode::LeaseFenced,
                        "a newer or different owner already holds this lease",
                    ));
                }
                if current.lease_epoch == lease_epoch
                    && doc.get("owner").is_some_and(|v| !v.is_null())
                {
                    return Ok(current);
                }
            }
            doc["owner"] = serde_json::to_value(&rec)?;
            match store.put_conditional(&key, &serde_json::to_vec(&doc)?, tag.as_deref()) {
                Ok(_) => {}
                Err(e) if e.code == ErrorCode::SyncConflict => continue,
                Err(e) => return Err(e),
            }
            store.put(
                &Self::fence_key(sandbox_id),
                &serde_json::to_vec(&rec)?,
                Some("application/json"),
            )?;
            return Ok(rec);
        }
        Err(SandboxError::new(
            ErrorCode::SyncConflict,
            format!("write_fence for sandbox '{sandbox_id}' exceeded settlement retry limit"),
        ))
    }

    pub fn read_fence(
        sandbox_id: &str,
        store: &dyn ObjectStore,
    ) -> Result<Option<SandboxFenceRecord>> {
        if let Some(raw) = store.get(&Self::manifest_key(sandbox_id))? {
            let doc: serde_json::Value = serde_json::from_slice(&raw)?;
            if let Some(owner) = doc.get("owner").filter(|v| !v.is_null()) {
                return Ok(Some(serde_json::from_value(owner.clone())?));
            }
        }
        let Some(bytes) = store.get(&Self::fence_key(sandbox_id))? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    fn resolve_fence_from_manifest(
        sandbox_id: &str,
        remote_manifest: Option<&WorkspaceManifest>,
        store: &dyn ObjectStore,
    ) -> Result<Option<SandboxFenceRecord>> {
        if let Some(owner) = remote_manifest.and_then(|rm| rm.owner.clone()) {
            return Ok(Some(owner));
        }
        // Only fall back to legacy `fence.json` (skipping redundant manifest re-fetch when
        // `remote_manifest` was already loaded by the caller).
        if remote_manifest.is_some() {
            let Some(bytes) = store.get(&Self::fence_key(sandbox_id))? else {
                return Ok(None);
            };
            return Ok(Some(serde_json::from_slice(&bytes)?));
        }
        Self::read_fence(sandbox_id, store)
    }

    fn check_fence(
        sandbox_id: &str,
        expected_epoch: Option<u64>,
        remote_manifest: Option<&WorkspaceManifest>,
        store: &dyn ObjectStore,
    ) -> Result<Option<SandboxFenceRecord>> {
        let fence = Self::resolve_fence_from_manifest(sandbox_id, remote_manifest, store)?;
        let Some(exp) = expected_epoch else {
            if fence.is_some() || remote_manifest.and_then(|rm| rm.lease_epoch).is_some() {
                return Err(SandboxError::new(
                    ErrorCode::LeaseFenced,
                    "managed sandbox requires an owner epoch",
                ));
            }
            return Ok(None);
        };
        if let Some(ref f) = fence
            && f.lease_epoch != exp
        {
            return Err(SandboxError::new(
                ErrorCode::LeaseFenced,
                format!(
                    "sandbox '{sandbox_id}' lease epoch {exp} does not match epoch {} owned by node '{}'",
                    f.lease_epoch, f.node_id
                ),
            ));
        }
        if let Some(rm) = remote_manifest
            && let Some(rm_epoch) = rm.lease_epoch
            && rm_epoch > exp
        {
            return Err(SandboxError::new(
                ErrorCode::LeaseFenced,
                format!(
                    "sandbox '{sandbox_id}' lease epoch {exp} is fenced by remote manifest epoch {rm_epoch}"
                ),
            ));
        }
        Ok(fence)
    }

    fn sealed_bins_key(id: &str) -> String {
        format!("sandboxes/{id}/_meta/sealed_bins.tar.gz")
    }

    fn upper_key(id: &str) -> String {
        format!("sandboxes/{id}/_meta/upper.tar.gz")
    }

    fn upper_enc_key(id: &str) -> String {
        format!("sandboxes/{id}/_meta/upper.enc")
    }

    fn workspace_file_key(id: &str, rel: &str) -> String {
        format!("sandboxes/{id}/workspace/{rel}")
    }

    fn alias_key(alias: &str) -> String {
        format!("sandboxes/_names/{alias}")
    }

    pub fn register_alias(alias: &str, sandbox_id: &str, store: &dyn ObjectStore) -> Result<()> {
        store.put(
            &Self::alias_key(alias),
            sandbox_id.as_bytes(),
            Some("text/plain"),
        )?;
        Ok(())
    }

    pub fn unregister_alias(alias: &str, store: &dyn ObjectStore) -> Result<()> {
        store.delete(&Self::alias_key(alias))
    }

    pub fn resolve_remote_alias(
        alias_or_id: &str,
        store: &dyn ObjectStore,
    ) -> Result<Option<String>> {
        if Self::fetch_remote_manifest(alias_or_id, store)?.is_some() {
            return Ok(Some(alias_or_id.to_string()));
        }
        if let Some(bytes) = store.get(&Self::alias_key(alias_or_id))? {
            let id = String::from_utf8_lossy(&bytes).trim().to_string();
            if !id.is_empty() && Self::fetch_remote_manifest(&id, store)?.is_some() {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    pub fn list_remote_configs(store: &dyn ObjectStore) -> Result<Vec<SandboxConfig>> {
        Ok(Self::list_remote_configs_with_revision(store)?
            .into_iter()
            .map(|(cfg, _)| cfg)
            .collect())
    }

    pub fn list_remote_configs_with_revision(
        store: &dyn ObjectStore,
    ) -> Result<Vec<(SandboxConfig, u64)>> {
        let prefixes = store.list_prefixes("sandboxes/", "/")?;
        let ids: Vec<String> = prefixes
            .into_iter()
            .filter_map(|p| {
                let id = p.strip_prefix("sandboxes/")?.strip_suffix('/')?;
                (!id.is_empty() && id != "_names" && !id.contains('/')).then(|| id.to_string())
            })
            .collect();
        let out = std::sync::Mutex::new(Vec::with_capacity(ids.len()));
        run_parallel_bounded(&ids, 8, |id| {
            let Some(manifest) = Self::fetch_remote_manifest(id, store)? else {
                return Ok(());
            };
            let key = if manifest.immutable_objects {
                Self::blob(id, "config", &manifest.config_sha256)
            } else {
                Self::config_key(id)
            };
            let raw = store.get(&key)?.ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!("missing committed config for {id}"),
                )
            })?;
            let cfg = serde_json::from_slice::<SandboxConfig>(&raw)?;
            out.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((cfg, manifest.revision));
            Ok(())
        })?;
        let mut out = out.into_inner().unwrap_or_else(|e| e.into_inner());
        out.sort_by_key(|(a, _)| a.created_at);
        Ok(out)
    }

    fn fetch_remote_manifest_with_etag(
        sandbox_id: &str,
        store: &dyn ObjectStore,
    ) -> Result<(Option<WorkspaceManifest>, Option<String>)> {
        let Some((bytes, etag)) = store.get_with_etag(&Self::manifest_key(sandbox_id))? else {
            return Ok((None, None));
        };
        let doc: serde_json::Value = serde_json::from_slice(&bytes)?;
        if doc.get("revision").is_none() && doc.get("owner").is_some() {
            return Ok((None, etag));
        }
        Ok((Some(serde_json::from_value(doc)?), etag))
    }

    pub fn fetch_remote_manifest(
        sandbox_id: &str,
        store: &dyn ObjectStore,
    ) -> Result<Option<WorkspaceManifest>> {
        Ok(Self::fetch_remote_manifest_with_etag(sandbox_id, store)?.0)
    }

    pub fn load_local_sync_state(layout: &SandboxLayout) -> Option<LocalSyncState> {
        let raw = fs::read_to_string(layout.sync_state_path()).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn save_local_sync_state(layout: &SandboxLayout, state: &LocalSyncState) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(state)?;
        atomic_write_file(&layout.sync_state_path(), &bytes, None, false)
    }

    pub fn scan_local_workspace(
        layout: &SandboxLayout,
        prev_cache: Option<&BTreeMap<String, CachedFileStat>>,
    ) -> Result<(BTreeMap<String, ManifestEntry>, BTreeMap<String, CachedFileStat>)> {
        let is_encrypted = layout.encrypted_index_path().is_file();
        let scan = Self::scan_local_workspace_with_mode(layout, prev_cache, is_encrypted)?;
        Ok((scan.entries, scan.file_cache))
    }

    fn scan_local_workspace_with_mode(
        layout: &SandboxLayout,
        prev_cache: Option<&BTreeMap<String, CachedFileStat>>,
        is_encrypted: bool,
    ) -> Result<WorkspaceScanResult> {
        let mut entries = BTreeMap::new();
        let mut new_cache = BTreeMap::new();
        let mut rehashed_any = false;
        let ws = layout.workspace_dir();
        if !ws.is_dir() {
            return Ok(WorkspaceScanResult {
                entries,
                file_cache: new_cache,
                rehashed_any: false,
            });
        }
        let now = Utc::now();
        let now_sec = now.timestamp();
        let now_nsec = now.timestamp_subsec_nanos();
        scan_ws_recursive(
            &ws,
            &ws,
            prev_cache,
            is_encrypted,
            now_sec,
            now_nsec,
            &mut entries,
            &mut new_cache,
            &mut rehashed_any,
        )?;
        Ok(WorkspaceScanResult {
            entries,
            file_cache: new_cache,
            rehashed_any,
        })
    }

    /// Pushes incremental 1:1 `/workspace` changes + `_meta/` to Object Storage, committing `workspace_manifest.json` last.
    /// For `--encrypted` sandboxes, `workspace/*` contains `RSBXENC1` ciphertext blobs and `workspace_manifest.json`
    /// encrypts all file entries and metadata inside `ciphertext_manifest_b64` with empty outer `entries`.
    pub fn push(
        layout: &SandboxLayout,
        store: &dyn ObjectStore,
        force: bool,
        dek: Option<&Dek>,
    ) -> Result<SyncTransferSummary> {
        Self::push_with_fence(layout, store, force, dek, None)
    }

    /// Storage-fenced variant of [`Self::push`] that verifies `_meta/fence.json` and manifest
    /// `lease_epoch` both before uploading and right before committing `workspace_manifest.json`.
    pub fn push_with_fence(
        layout: &SandboxLayout,
        store: &dyn ObjectStore,
        force: bool,
        dek: Option<&Dek>,
        expected_epoch: Option<u64>,
    ) -> Result<SyncTransferSummary> {
        let span = tracing::info_span!(
            "rsandbox.sync.push",
            sandbox_id = %layout.id,
            lease_epoch = expected_epoch,
            backend = %store.backend_kind()
        );
        let _enter = span.enter();
        let started = std::time::Instant::now();
        let res = Self::push_with_fence_inner(layout, store, force, dek, expected_epoch);
        let outcome = match &res {
            Ok(_) => "ok",
            Err(e) if e.code == ErrorCode::SyncConflict => {
                metrics::counter!("rsandbox_sync_conflicts_total").increment(1);
                "conflict"
            }
            Err(e) if e.code == ErrorCode::LeaseFenced => "fenced",
            Err(_) => "error",
        };
        metrics::counter!(
            "rsandbox_sync_ops_total",
            "direction" => "push",
            "backend" => store.backend_kind(),
            "outcome" => outcome
        )
        .increment(1);
        metrics::histogram!("rsandbox_sync_duration_seconds", "direction" => "push")
            .record(started.elapsed().as_secs_f64());
        res
    }

    fn push_with_fence_inner(
        layout: &SandboxLayout,
        store: &dyn ObjectStore,
        force: bool,
        dek: Option<&Dek>,
        expected_epoch: Option<u64>,
    ) -> Result<SyncTransferSummary> {
        crate::storage::encrypted_ws::recover_flush(layout)?;
        let cfg = layout.load_config()?;
        let is_encrypted = cfg.encryption.is_some();
        if is_encrypted && dek.is_none() {
            return Err(SandboxError::new(
                ErrorCode::CryptoKeyRequired,
                format!(
                    "sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY to sync",
                    layout.id
                ),
            ));
        }

        let publish_key = Self::manifest_key(&layout.id);
        let local_state = Self::load_local_sync_state(layout);
        let mut settled_state = None;
        for _attempt in 0..8 {
            let (remote_manifest, base_tag) =
                Self::fetch_remote_manifest_with_etag(&layout.id, store)?;
            let current_owner =
                Self::check_fence(&layout.id, expected_epoch, remote_manifest.as_ref(), store)?;

            if remote_manifest
                .as_ref()
                .is_some_and(|m| m.volume_write.is_some())
            {
                match super::volume_write::settle(&layout.id, store) {
                    Ok(()) => {}
                    Err(e) if e.code == ErrorCode::SyncConflict => {}
                    Err(e) => return Err(e),
                }
                continue;
            }
            if let Some(pending) = remote_manifest.as_ref().filter(|m| m.mirror_pending) {
                match Self::finish_mirror(pending, None, None, dek, base_tag.as_deref(), store) {
                    Ok(()) => {}
                    Err(e) if e.code == ErrorCode::SyncConflict => {}
                    Err(e) => return Err(e),
                }
                continue;
            }
            if let Some(previous) = remote_manifest.as_ref().filter(|m| !m.immutable_objects) {
                // Preserve the last readable legacy revision before overwriting its public paths.
                let (entries, _) = extract_manifest_payload(previous, dek)?;
                let cfg_key = Self::config_key(&layout.id);
                let mut objects = vec![(
                    cfg_key,
                    Self::blob(&layout.id, "config", &previous.config_sha256),
                    Some(previous.config_sha256.clone()),
                )];
                for (name, entry) in entries {
                    if let ManifestEntry::File { sha256, .. } = entry {
                        objects.push((
                            Self::workspace_file_key(&layout.id, &name),
                            Self::blob(&layout.id, "files", &sha256),
                            Some(sha256),
                        ));
                    }
                }
                if let Some(sha) = &previous.sealed_bins_sha256 {
                    objects.push((
                        Self::sealed_bins_key(&layout.id),
                        Self::blob(&layout.id, "sealed", sha),
                        None,
                    ));
                }
                if let Some(sha) = &previous.upper_sha256 {
                    let key = if previous.encrypted {
                        Self::upper_enc_key(&layout.id)
                    } else {
                        Self::upper_key(&layout.id)
                    };
                    objects.push((key, Self::blob(&layout.id, "upper", sha), None));
                }
                run_parallel_bounded(&objects, 8, |(old, new, expected)| {
                    let tmp = tempfile::NamedTempFile::new_in(&layout.root)?;
                    if !store.get_to_file(old, tmp.path())?
                        || (expected.is_some() && Some(sha256_file(tmp.path())?) != *expected)
                    {
                        return Err(SandboxError::new(
                            ErrorCode::ObjectStoreError,
                            format!("could not preserve legacy object {old}"),
                        ));
                    }
                    store.put_file_with_sha256(new, tmp.path(), expected.as_deref())?;
                    Ok(())
                })?;
                let mut upgraded = previous.clone();
                upgraded.immutable_objects = true;
                match store.put_conditional(
                    &publish_key,
                    &serde_json::to_vec_pretty(&upgraded)?,
                    base_tag.as_deref(),
                ) {
                    Ok(_) => continue,
                    Err(e) if e.code == ErrorCode::SyncConflict => continue,
                    Err(e) => return Err(e),
                }
            }
            settled_state = Some((base_tag, remote_manifest, current_owner));
            break;
        }
        let (base_tag, remote_manifest, mut current_owner) = settled_state.ok_or_else(|| {
            SandboxError::new(
                ErrorCode::SyncConflict,
                format!(
                    "push for sandbox '{}' exceeded remote state settlement retry limit",
                    layout.id
                ),
            )
        })?;

        let base_revision = match (&local_state, &remote_manifest) {
            (Some(ls), Some(rm)) => {
                if rm.revision > ls.synced_revision && !force {
                    return Err(SandboxError::new(
                        ErrorCode::SyncConflict,
                        format!(
                            "remote sandbox '{}' is at revision {} while local cache is at revision {} (run `rsandbox sync pull` or pass --force)",
                            layout.id, rm.revision, ls.synced_revision
                        ),
                    ));
                }
                rm.revision.max(ls.synced_revision)
            }
            (None, Some(rm)) => {
                if !force {
                    return Err(SandboxError::new(
                        ErrorCode::SyncConflict,
                        format!(
                            "remote sandbox '{}' already exists at revision {} with uninitialized local sync state (pass --force to overwrite)",
                            layout.id, rm.revision
                        ),
                    ));
                }
                rm.revision
            }
            (Some(ls), None) => ls.synced_revision,
            (None, None) => 0,
        };

        let (prev_entries, prev_enc_index) = if let Some(ref rm) = remote_manifest {
            let (e, idx) = extract_manifest_payload(rm, dek)?;
            (Some(e), idx)
        } else if let Some(ref ls) = local_state {
            let (e, idx) = extract_manifest_payload(&ls.manifest, dek)?;
            (Some(e), idx)
        } else {
            (None, None)
        };

        let local_snap = capture_local_snapshot(
            layout,
            local_state.as_ref().map(|s| &s.file_cache),
            dek,
            true,
        )?;
        let LocalSyncSnapshot {
            cfg,
            cfg_bytes,
            config_sha256,
            sealed_bins_sha256,
            upper_sha256,
            entries: cur_entries,
            file_cache: new_file_cache,
            rehashed_any,
            encrypted_index: cur_enc_index,
        } = local_snap;

        let mut to_upload = Vec::new();
        for (rel, entry) in &cur_entries {
            if let ManifestEntry::File { sha256, .. } = entry {
                let unchanged = matches!(
                    prev_entries.as_ref().and_then(|p| p.get(rel)),
                    Some(ManifestEntry::File { sha256: old_sha, .. }) if old_sha == sha256
                );
                if !unchanged {
                    to_upload.push(rel.clone());
                }
            }
        }

        let mut to_delete = Vec::new();
        if let Some(prev) = &prev_entries {
            for (old_rel, old_entry) in prev {
                if matches!(old_entry, ManifestEntry::File { .. }) {
                    let still_file =
                        matches!(cur_entries.get(old_rel), Some(ManifestEntry::File { .. }));
                    if !still_file {
                        to_delete.push(old_rel.clone());
                    }
                }
            }
        }

        let meta_changed = match &remote_manifest {
            None => true,
            Some(rm) => {
                rm.config_sha256 != config_sha256
                    || rm.sealed_bins_sha256 != sealed_bins_sha256
                    || rm.upper_sha256 != upper_sha256
                    || prev_entries.as_ref() != Some(&cur_entries)
                    || prev_enc_index != cur_enc_index
            }
        };

        let upgrading = !remote_manifest
            .as_ref()
            .is_some_and(|m| m.immutable_objects);
        if !upgrading && !meta_changed && to_upload.is_empty() && to_delete.is_empty() {
            // Persist local `.sync_state.json` on a clean `--force` push with missing/stale local
            // state OR when previously racy stat-cache entries were refreshed so future no-op scans
            // hit the stat cache immediately instead of re-hashing on every call.
            if let Some(rm) = remote_manifest.as_ref()
                && (local_state.as_ref().map(|s| s.synced_revision) != Some(base_revision)
                    || rehashed_any)
            {
                let mut local_manifest = rm.clone();
                local_manifest.mirror_pending = false;
                Self::save_local_sync_state(
                    layout,
                    &LocalSyncState {
                        synced_revision: base_revision,
                        manifest: local_manifest,
                        file_cache: new_file_cache,
                    },
                )?;
            }
            return Ok(SyncTransferSummary {
                sandbox_id: layout.id.clone(),
                revision: base_revision,
                uploaded_files: 0,
                deleted_files: 0,
                downloaded_files: 0,
            });
        }

        // Deduplicate uploaded blobs by content digest AND skip blobs whose immutable digest
        // was already uploaded (e.g. chmod-only changes). Keep verified staged temp files alive
        // through `finish_mirror` so we never re-download freshly uploaded objects back from S3.
        let prev_shas: HashSet<&str> = if upgrading {
            HashSet::new()
        } else {
            prev_entries
                .as_ref()
                .map(|m| {
                    m.values()
                        .filter_map(|e| match e {
                            ManifestEntry::File { sha256, .. } => Some(sha256.as_str()),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut seen_upload_shas: HashSet<&str> = HashSet::new();
        let objects: Vec<(&String, &String)> = cur_entries
            .iter()
            .filter_map(|(rel, entry)| match entry {
                ManifestEntry::File { sha256, .. }
                    if !prev_shas.contains(sha256.as_str())
                        && seen_upload_shas.insert(sha256.as_str()) =>
                {
                    Some((rel, sha256))
                }
                _ => None,
            })
            .collect();
        let staged_temps: std::sync::Mutex<Vec<tempfile::NamedTempFile>> =
            std::sync::Mutex::new(Vec::new());
        let staged_blobs: std::sync::Mutex<StagedBlobMap> = std::sync::Mutex::new(HashMap::new());
        run_parallel_bounded(&objects, 8, |(rel, sha)| {
            let mut file = tempfile::NamedTempFile::new_in(&layout.root)?;
            let (_, actual_sha) =
                copy_file_and_sha256(&layout.workspace_dir().join(rel), file.as_file_mut())?;
            file.as_file_mut().flush()?;
            if actual_sha != **sha {
                return Err(SandboxError::new(
                    ErrorCode::SyncConflict,
                    "workspace changed during upload",
                ));
            }
            store.put_file_with_sha256(
                &Self::blob(&layout.id, "files", sha),
                file.path(),
                Some(sha.as_str()),
            )?;
            let path = file.path().to_path_buf();
            staged_temps
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(file);
            staged_blobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    ("files".to_string(), (*sha).clone()),
                    (path, Some((*sha).clone())),
                );
            Ok(())
        })?;
        // For files in `to_upload` whose SHA was already in `prev_shas` (e.g. `cp a b` or `mv a b`),
        // populate `staged_blobs` with the local workspace file so `finish_mirror` uploads directly
        // without downloading `_objects/files/{sha}` back from S3.
        {
            let mut sb = staged_blobs.lock().unwrap_or_else(|e| e.into_inner());
            for rel in &to_upload {
                if let Some(ManifestEntry::File { sha256, .. }) = cur_entries.get(rel) {
                    let key = ("files".to_string(), sha256.clone());
                    if let std::collections::hash_map::Entry::Vacant(e) = sb.entry(key) {
                        let local_p = layout.workspace_dir().join(rel);
                        if local_p.is_file() {
                            e.insert((local_p, Some(sha256.clone())));
                        }
                    }
                }
            }
        }
        let prev_immutable = remote_manifest.as_ref().filter(|rm| rm.immutable_objects);
        let prev_config_same = prev_immutable.is_some_and(|rm| rm.config_sha256 == config_sha256);
        if !prev_config_same {
            store.put(
                &Self::blob(&layout.id, "config", &config_sha256),
                &cfg_bytes,
                Some("application/json"),
            )?;
        }
        for (category, digest, dir) in [
            ("sealed", &sealed_bins_sha256, layout.sealed_bins_dir()),
            ("upper", &upper_sha256, layout.upper_dir()),
        ] {
            if let Some(sha) = digest {
                let key = Self::blob(&layout.id, category, sha);
                if store.head(&key)?.is_none() {
                    if category == "upper" && is_encrypted {
                        store.put_file_with_sha256(
                            &key,
                            &layout.upper_enc_path(),
                            Some(sha.as_str()),
                        )?;
                        staged_blobs
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(
                                (category.to_string(), sha.clone()),
                                (layout.upper_enc_path(), Some(sha.clone())),
                            );
                    } else {
                        let archive = tempfile::NamedTempFile::new_in(&layout.root)?;
                        let tar_sha = pack_dir_targz_with_sha256(&dir, archive.path())?;
                        store.put_file_with_sha256(&key, archive.path(), Some(&tar_sha))?;
                        let path = archive.path().to_path_buf();
                        staged_temps
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(archive);
                        staged_blobs
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert((category.to_string(), sha.clone()), (path, Some(tar_sha)));
                    }
                } else if category == "upper" && is_encrypted && layout.upper_enc_path().is_file() {
                    staged_blobs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(
                            (category.to_string(), sha.clone()),
                            (layout.upper_enc_path(), Some(sha.clone())),
                        );
                }
            }
        }

        // Phase 2: Re-verify storage fence right before committing `workspace_manifest.json`
        if expected_epoch.is_some() {
            let latest_rm = Self::fetch_remote_manifest(&layout.id, store)?;
            current_owner =
                Self::check_fence(&layout.id, expected_epoch, latest_rm.as_ref(), store)?;
            if let Some(rm) = latest_rm
                && rm.revision > base_revision
                && !force
            {
                return Err(SandboxError::new(
                    ErrorCode::SyncConflict,
                    format!(
                        "remote sandbox '{}' advanced to revision {} during push (base={base_revision})",
                        layout.id, rm.revision
                    ),
                ));
            }
        }

        // Commit incremented `workspace_manifest.json` atomically last
        let next_rev = base_revision + 1;
        let (ciphertext_manifest_b64, plain_entries) = if is_encrypted {
            let d = dek.unwrap();
            let sealed = SealedManifestPayload {
                entries: cur_entries,
                encrypted_index: cur_enc_index,
            };
            let mut plain_json = serde_json::to_vec(&sealed)?;
            let ct = encrypt_bytes(d, &manifest_domain_aad(&layout.id, next_rev), &plain_json)?;
            plain_json.zeroize();
            (
                Some(base64::engine::general_purpose::STANDARD.encode(ct)),
                BTreeMap::new(),
            )
        } else {
            (None, cur_entries)
        };
        let new_manifest = WorkspaceManifest {
            sandbox_id: layout.id.clone(),
            revision: next_rev,
            lease_epoch: expected_epoch,
            updated_at: Utc::now(),
            immutable_objects: true,
            mirror_pending: true,
            volume_write: None,
            owner: current_owner,
            config_sha256: config_sha256.clone(),
            sealed_bins_sha256: sealed_bins_sha256.clone(),
            upper_sha256: upper_sha256.clone(),
            encrypted: is_encrypted,
            ciphertext_manifest_b64,
            entries: plain_entries,
        };

        let committed = store.put_conditional(
            &publish_key,
            &serde_json::to_vec_pretty(&new_manifest)?,
            base_tag.as_deref(),
        )?;
        let mut local_manifest = new_manifest.clone();
        local_manifest.mirror_pending = false;
        Self::save_local_sync_state(
            layout,
            &LocalSyncState {
                synced_revision: next_rev,
                manifest: local_manifest,
                file_cache: new_file_cache,
            },
        )?;

        let local_blob_map = staged_blobs.into_inner().unwrap_or_else(|e| e.into_inner());
        let prev_config_sha256 = prev_immutable.map(|rm| rm.config_sha256.as_str());
        let prev_sealed_sha256 =
            prev_immutable.and_then(|rm| rm.sealed_bins_sha256.as_deref());
        let prev_upper_sha256 = prev_immutable.and_then(|rm| rm.upper_sha256.as_deref());
        let prev_has_sealed = remote_manifest
            .as_ref()
            .is_some_and(|rm| rm.sealed_bins_sha256.is_some());
        let prev_has_upper = remote_manifest
            .as_ref()
            .is_some_and(|rm| rm.upper_sha256.is_some());
        let local_ctx = LocalMirrorContext {
            layout,
            cfg_bytes: &cfg_bytes,
            alias: cfg.name.as_deref(),
            staged_blobs: &local_blob_map,
            prev_config_sha256,
            prev_sealed_sha256,
            prev_upper_sha256,
            prev_has_sealed,
            prev_has_upper,
        };
        let mirror_res = Self::finish_mirror(
            &new_manifest,
            Some((&to_upload, &to_delete)),
            Some(&local_ctx),
            dek,
            committed.etag.as_deref(),
            store,
        );
        drop(staged_temps);
        mirror_res?;
        Ok(SyncTransferSummary {
            sandbox_id: layout.id.clone(),
            revision: next_rev,
            uploaded_files: to_upload.len(),
            deleted_files: to_delete.len(),
            downloaded_files: 0,
        })
    }

    fn finish_mirror(
        manifest: &WorkspaceManifest,
        delta: Option<(&[String], &[String])>,
        local_ctx: Option<&LocalMirrorContext<'_>>,
        dek: Option<&Dek>,
        tag: Option<&str>,
        store: &dyn ObjectStore,
    ) -> Result<()> {
        let id = &manifest.sandbox_id;
        let key = Self::manifest_key(id);
        let expected = tag.ok_or_else(|| {
            SandboxError::new(ErrorCode::ObjectStoreError, "missing manifest ETag")
        })?;
        let current = || -> Result<()> {
            if Self::etag(&key, store)?.as_deref() != Some(expected) {
                return Err(SandboxError::new(
                    ErrorCode::SyncConflict,
                    "manifest changed while publishing public paths",
                ));
            }
            Ok(())
        };
        let (entries, _) = extract_manifest_payload(manifest, dek)?;
        let prefix = format!("sandboxes/{id}/workspace/");
        let (uploads, deletes) = if let Some((up, del)) = delta {
            (up.to_vec(), del.to_vec())
        } else {
            let up = entries
                .iter()
                .filter_map(|(rel, e)| {
                    matches!(e, ManifestEntry::File { .. }).then_some(rel.clone())
                })
                .collect();
            let del = store
                .list(&prefix)?
                .into_iter()
                .filter_map(|obj| {
                    let rel = obj.key.strip_prefix(&prefix)?;
                    (!matches!(entries.get(rel), Some(ManifestEntry::File { .. })))
                        .then(|| rel.to_owned())
                })
                .collect();
            (up, del)
        };
        // Public mirror deletes are secondary to the immutable `_objects/*` manifest guarded by
        // `current()`. Lazily probe `supports_conditional_delete` ONLY if a delete is actually
        // executed so pushes with zero deletes incur zero probe round-trips.
        let cond_delete_cache = std::sync::OnceLock::new();
        let remove = |dst: &str| -> Result<()> {
            let existing = Self::etag(dst, store)?;
            current()?;
            if let Some(etag) = existing {
                let use_cond_delete = *cond_delete_cache
                    .get_or_init(|| store.supports_conditional_delete().unwrap_or(false));
                if use_cond_delete {
                    if let Err(e) = store.delete_conditional(dst, &etag) {
                        if e.code == ErrorCode::SyncConflict {
                            current()?;
                            if Self::etag(dst, store)?.is_none() {
                                return Ok(());
                            }
                        }
                        return Err(e);
                    }
                } else {
                    current()?;
                    store.delete(dst)?;
                }
            }
            Ok(())
        };
        let copy = |category: &str, digest: &str, dst: &str| -> Result<()> {
            let exact_file_sha = category == "files"
                || category == "config"
                || (category == "upper" && manifest.encrypted);
            let existing = Self::etag(dst, store)?;
            // Recovery fast path (`delta.is_none()`): skip re-uploading files whose destination
            // ETag already matches the 64-hex SHA-256 digest.
            if delta.is_none()
                && exact_file_sha
                && existing
                    .as_deref()
                    .is_some_and(|e| e.len() == 64 && e.eq_ignore_ascii_case(digest))
            {
                return Ok(());
            }
            // Fast path: reuse already-verified local staged file (zero S3 re-download!).
            let put_res = if let Some(lctx) = local_ctx
                && let Some((local_path, known_sha)) = lctx
                    .staged_blobs
                    .get(&(category.to_string(), digest.to_string()))
                && local_path.is_file()
            {
                current()?;
                store.put_file_conditional_with_sha256(
                    dst,
                    local_path,
                    existing.as_deref(),
                    known_sha.as_deref(),
                )
            } else {
                let file = match local_ctx {
                    Some(lctx) => tempfile::NamedTempFile::new_in(&lctx.layout.root)?,
                    None => tempfile::NamedTempFile::new()?,
                };
                if !store.get_to_file(&Self::blob(id, category, digest), file.path())? {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!("missing {category} object {digest}"),
                    ));
                }
                let verified_sha = if exact_file_sha {
                    let actual = sha256_file(file.path())?;
                    if actual != digest {
                        return Err(SandboxError::new(
                            ErrorCode::ObjectStoreError,
                            format!(
                                "{category} object checksum mismatch for {digest}: got {actual}"
                            ),
                        ));
                    }
                    Some(actual)
                } else {
                    None
                };
                current()?;
                store.put_file_conditional_with_sha256(
                    dst,
                    file.path(),
                    existing.as_deref(),
                    verified_sha.as_deref(),
                )
            };
            if let Err(e) = put_res {
                if e.code == ErrorCode::SyncConflict {
                    current()?;
                    if exact_file_sha {
                        let tmp = tempfile::NamedTempFile::new()?;
                        if store.get_to_file(dst, tmp.path())? && sha256_file(tmp.path())? == digest
                        {
                            return Ok(());
                        }
                    }
                }
                return Err(e);
            }
            Ok(())
        };
        run_parallel_bounded(&deletes, 8, |rel| {
            remove(&Self::workspace_file_key(id, rel))
        })?;
        run_parallel_bounded(&uploads, 8, |rel| {
            if let Some(ManifestEntry::File { sha256, .. }) = entries.get(rel) {
                copy("files", sha256, &Self::workspace_file_key(id, rel))?;
            }
            Ok(())
        })?;
        if let Some(lctx) = local_ctx {
            if lctx.prev_config_sha256 != Some(manifest.config_sha256.as_str()) {
                let cfg_dst = Self::config_key(id);
                let existing = Self::etag(&cfg_dst, store)?;
                current()?;
                if let Err(e) =
                    store.put_conditional(&cfg_dst, lctx.cfg_bytes, existing.as_deref())
                {
                    if e.code == ErrorCode::SyncConflict {
                        current()?;
                        if store.get(&cfg_dst)?.as_deref() != Some(lctx.cfg_bytes) {
                            return Err(e);
                        }
                    } else {
                        return Err(e);
                    }
                }
                if let Some(alias) = lctx.alias {
                    crate::image::validate_identifier(alias, "sandbox name")?;
                    Self::register_alias(alias, id, store)?;
                }
            }
        } else {
            copy("config", &manifest.config_sha256, &Self::config_key(id))?;
            if let Some(raw) = store.get(&Self::blob(id, "config", &manifest.config_sha256))? {
                let cfg: SandboxConfig = serde_json::from_slice(&raw)?;
                validate_remote_config(id, &cfg)?;
                if let Some(alias) = cfg.name {
                    Self::register_alias(&alias, id, store)?;
                }
            }
        }
        for (category, sha, dst, prev_sha, prev_present) in [
            (
                "sealed",
                &manifest.sealed_bins_sha256,
                Self::sealed_bins_key(id),
                local_ctx.and_then(|l| l.prev_sealed_sha256),
                local_ctx.is_none_or(|l| l.prev_has_sealed),
            ),
            (
                "upper",
                &manifest.upper_sha256,
                if manifest.encrypted {
                    Self::upper_enc_key(id)
                } else {
                    Self::upper_key(id)
                },
                local_ctx.and_then(|l| l.prev_upper_sha256),
                local_ctx.is_none_or(|l| l.prev_has_upper),
            ),
        ] {
            if let Some(hash) = sha {
                if prev_sha == Some(hash.as_str()) {
                    continue;
                }
                copy(category, hash, &dst)?;
            } else if prev_present || delta.is_none() {
                remove(&dst)?;
            }
        }
        let mut done = manifest.clone();
        done.mirror_pending = false;
        store.put_conditional(&key, &serde_json::to_vec_pretty(&done)?, Some(expected))?;
        Ok(())
    }

    /// Hydrates / pulls a sandbox from Object Storage onto local disk cache.
    /// For encrypted sandboxes, only ciphertext blobs and `.encrypted_index.json` touch host disk!
    pub fn pull_if_needed(
        ctx: &AppContext,
        sandbox_id: &str,
        store: &dyn ObjectStore,
        force: bool,
        master_kek: Option<&Kek>,
    ) -> Result<Option<SyncTransferSummary>> {
        let span = tracing::info_span!(
            "rsandbox.sync.pull",
            sandbox_id = %sandbox_id,
            backend = %store.backend_kind()
        );
        let _enter = span.enter();
        let started = std::time::Instant::now();
        let res = Self::pull_if_needed_inner(ctx, sandbox_id, store, force, master_kek);
        let outcome = match &res {
            Ok(_) => "ok",
            Err(e) if e.code == ErrorCode::SyncConflict => {
                metrics::counter!("rsandbox_sync_conflicts_total").increment(1);
                "conflict"
            }
            Err(_) => "error",
        };
        metrics::counter!(
            "rsandbox_sync_ops_total",
            "direction" => "pull",
            "backend" => store.backend_kind(),
            "outcome" => outcome
        )
        .increment(1);
        metrics::histogram!("rsandbox_sync_duration_seconds", "direction" => "pull")
            .record(started.elapsed().as_secs_f64());
        res
    }

    fn pull_if_needed_inner(
        ctx: &AppContext,
        sandbox_id: &str,
        store: &dyn ObjectStore,
        force: bool,
        master_kek: Option<&Kek>,
    ) -> Result<Option<SyncTransferSummary>> {
        let Some(remote_manifest) = Self::fetch_remote_manifest(sandbox_id, store)? else {
            return Ok(None);
        };

        let layout = SandboxLayout::new(ctx, sandbox_id);
        crate::storage::encrypted_ws::recover_flush(&layout)?;
        let local_state = Self::load_local_sync_state(&layout);

        if let Some(ls) = &local_state
            && layout.config_path().is_file()
            && ls.synced_revision >= remote_manifest.revision
            && !force
        {
            return Ok(Some(SyncTransferSummary {
                sandbox_id: sandbox_id.to_string(),
                revision: ls.synced_revision,
                uploaded_files: 0,
                deleted_files: 0,
                downloaded_files: 0,
            }));
        }

        // Pull config.json first so we know if the sandbox is encrypted and can unwrap DEK!
        let cfg_bytes = store
            .get(&if remote_manifest.immutable_objects {
                Self::blob(sandbox_id, "config", &remote_manifest.config_sha256)
            } else {
                Self::config_key(sandbox_id)
            })?
            .ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!("remote config.json missing for sandbox '{sandbox_id}'"),
                )
            })?;
        if hex::encode(Sha256::digest(&cfg_bytes)) != remote_manifest.config_sha256 {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                "config checksum mismatch",
            ));
        }
        let cfg: SandboxConfig = serde_json::from_slice(&cfg_bytes)?;
        validate_remote_config(sandbox_id, &cfg)?;

        let dek_opt: Option<Dek> = if let Some(ref enc_cfg) = cfg.encryption {
            let kek = master_kek.ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    format!(
                        "sandbox '{sandbox_id}' is encrypted: provide --key-file or RSANDBOX_MASTER_KEY"
                    ),
                )
            })?;
            Some(Dek::unwrap(enc_cfg, kek, sandbox_id)?)
        } else {
            None
        };

        // Scan existing local workspace at most once; reuse entries AND actual on-disk layer
        // digests for both dirty-check and materialization (so `pull --force` always restores
        // locally modified or extra `upper/` and `sealed_bins/` layers!).
        let (existing_entries, local_sealed_sha, local_upper_sha) = if layout.config_path().is_file() {
            let local_snap = capture_local_snapshot(
                &layout,
                local_state.as_ref().map(|s| &s.file_cache),
                dek_opt.as_ref(),
                false,
            )?;
            if let Some(ls) = &local_state
                && !force
            {
                let (prev_synced_entries, prev_synced_enc_idx) =
                    extract_manifest_payload(&ls.manifest, dek_opt.as_ref())?;
                if !snapshot_matches_manifest(
                    &local_snap,
                    &ls.manifest,
                    &prev_synced_entries,
                    &prev_synced_enc_idx,
                ) {
                    return Err(SandboxError::new(
                        ErrorCode::SyncConflict,
                        format!(
                            "sandbox '{sandbox_id}' has unsynced local modifications while remote is at revision {} (pass --force to discard local edits)",
                            remote_manifest.revision
                        ),
                    ));
                }
            }
            (
                local_snap.entries,
                local_snap.sealed_bins_sha256,
                local_snap.upper_sha256,
            )
        } else {
            (BTreeMap::new(), None, None)
        };

        let (target_entries, target_enc_index) =
            extract_manifest_payload(&remote_manifest, dek_opt.as_ref())?;

        layout.ensure_dirs()?;

        let prev_cfg_opt = layout.load_config().ok();
        let (_, base_rootfs) = ImageManager::resolve_generation(
            ctx,
            &cfg.image,
            cfg.image_digest.as_deref(),
            Some(store),
        )?;
        let cmd_base_stale = match prev_cfg_opt.as_ref() {
            Some(prev) => {
                prev.allow_cmds != cfg.allow_cmds
                    || prev.image != cfg.image
                    || prev.image_digest != cfg.image_digest
                    || prev.env.get("PATH") != cfg.env.get("PATH")
            }
            None => false,
        };
        if let Some(allow_cmds) = &cfg.allow_cmds {
            if !layout.cmd_base_dir().is_dir() || cmd_base_stale {
                let extra_dirs = cfg
                    .env
                    .get("PATH")
                    .map(|p| safe_readonly_path_dirs(p))
                    .unwrap_or_default();
                build_filtered_command_rootfs_with_extra_dirs(
                    &base_rootfs,
                    allow_cmds,
                    &extra_dirs,
                    &layout.cmd_base_dir(),
                )?;
            }
        } else if layout.cmd_base_dir().exists() {
            let _ = force_remove_dir_all(&layout.cmd_base_dir());
        }

        // Phase 1: Stage & integrity-verify `sealed` / `upper` layers BEFORE touching live files.
        struct StagedLayer {
            stage: tempfile::TempDir,
            next: PathBuf,
            local: PathBuf,
            is_file: bool,
            remove_if_none: bool,
        }
        let mut staged_layers = Vec::new();
        for (category, digest, actual_local_digest, local, legacy_key) in [
            (
                "sealed",
                &remote_manifest.sealed_bins_sha256,
                local_sealed_sha.as_ref(),
                layout.sealed_bins_dir(),
                Self::sealed_bins_key(sandbox_id),
            ),
            (
                "upper",
                &remote_manifest.upper_sha256,
                local_upper_sha.as_ref(),
                if remote_manifest.encrypted {
                    layout.upper_enc_path()
                } else {
                    layout.upper_dir()
                },
                if remote_manifest.encrypted {
                    Self::upper_enc_key(sandbox_id)
                } else {
                    Self::upper_key(sandbox_id)
                },
            ),
        ] {
            if digest.as_ref() == actual_local_digest && (digest.is_none() || local.exists()) {
                continue;
            }
            let encrypted_upper = category == "upper" && remote_manifest.encrypted;
            let stage = tempfile::Builder::new()
                .prefix(".rsbx_layer_pull_")
                .tempdir_in(&layout.root)?;
            let next = stage.path().join("next");
            if !encrypted_upper {
                fs::create_dir(&next)?;
            }
            if let Some(hash) = digest {
                let key = if remote_manifest.immutable_objects {
                    Self::blob(sandbox_id, category, hash)
                } else {
                    legacy_key
                };
                let archive = stage.path().join("archive");
                if !store.get_to_file(&key, &archive)? {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!("manifest references missing object {key}"),
                    ));
                }
                if encrypted_upper {
                    if sha256_file(&archive)? != *hash {
                        return Err(SandboxError::new(
                            ErrorCode::ObjectStoreError,
                            "upper layer checksum mismatch",
                        ));
                    }
                    fs::rename(archive, &next)?;
                } else {
                    let skipped_whiteouts = if category == "upper" {
                        unpack_overlay_upper_targz(&archive, &next)?
                    } else {
                        unpack_targz_to_dir(&archive, &next)?;
                        Vec::new()
                    };
                    let unpacked_digest =
                        compute_dir_tree_digest_with_whiteouts(&next, &skipped_whiteouts)?;
                    if unpacked_digest.as_deref() != Some(hash.as_str()) {
                        return Err(SandboxError::new(
                            ErrorCode::ObjectStoreError,
                            format!(
                                "{category} layer tree checksum mismatch: expected {hash}, got {}",
                                unpacked_digest.as_deref().unwrap_or("<empty>")
                            ),
                        ));
                    }
                }
            }
            staged_layers.push(StagedLayer {
                stage,
                next,
                local,
                is_file: encrypted_upper,
                remove_if_none: digest.is_none(),
            });
        }

        // Phase 2: Download & SHA-256-verify all workspace blobs before mutating local workspace.
        let (downloaded, new_cache) = materialize_entries(
            &layout.workspace_dir(),
            &target_entries,
            &existing_entries,
            remote_manifest.encrypted,
            |rel, sha| {
                if remote_manifest.immutable_objects {
                    Self::blob(sandbox_id, "files", sha)
                } else {
                    Self::workspace_file_key(sandbox_id, rel)
                }
            },
            store,
        )?;

        // Phase 3: Commit staged layers, config, encrypted index, and sync state atomically.
        for layer in staged_layers {
            if layer.is_file {
                if layer.remove_if_none {
                    let _ = fs::remove_file(&layer.local);
                } else {
                    fs::rename(&layer.next, &layer.local)?;
                }
            } else {
                swap_dir_atomic(&layer.next, &layer.local)?;
            }
            drop(layer.stage);
        }

        // Write exact verified `cfg_bytes` so local `config.json` SHA-256 matches `remote_manifest.config_sha256`.
        atomic_write_file(&layout.config_path(), &cfg_bytes, None, true)?;
        if let Some(alias) = &cfg.name {
            let _ = fs::create_dir_all(ctx.aliases_dir());
            let _ = atomic_write_file(&ctx.aliases_dir().join(alias), cfg.id.as_bytes(), None, false);
        }

        if let (Some(enc_idx), Some(dek)) = (&target_enc_index, &dek_opt) {
            save_encrypted_index(&layout, dek, enc_idx)?;
        }

        if layout.vfs_rootfs_dir().exists() {
            force_remove_dir_all(&layout.vfs_rootfs_dir())?;
        }

        let rev = remote_manifest.revision;
        Self::save_local_sync_state(
            &layout,
            &LocalSyncState {
                synced_revision: rev,
                manifest: remote_manifest,
                file_cache: new_cache,
            },
        )?;

        Ok(Some(SyncTransferSummary {
            sandbox_id: sandbox_id.to_string(),
            revision: rev,
            uploaded_files: 0,
            deleted_files: 0,
            downloaded_files: downloaded,
        }))
    }

    pub fn status(
        layout: &SandboxLayout,
        store: &dyn ObjectStore,
        dek: Option<&Dek>,
    ) -> Result<SyncStatusReport> {
        let local_cached = layout.config_path().is_file();
        let local_state = Self::load_local_sync_state(layout);
        let remote_manifest = Self::fetch_remote_manifest(&layout.id, store)?;
        let encrypted = remote_manifest
            .as_ref()
            .map(|m| m.encrypted)
            .or_else(|| {
                layout
                    .load_config()
                    .ok()
                    .map(|c| c.encryption.is_some())
            })
            .unwrap_or(false);

        let mut pending_uploads = Vec::new();
        let mut pending_deletes = Vec::new();
        let mut pending_meta_change = remote_manifest.as_ref().is_some_and(|m| m.mirror_pending);

        if local_cached {
            let local_snap = capture_local_snapshot(
                layout,
                local_state.as_ref().map(|s| &s.file_cache),
                dek,
                false,
            )?;
            let baseline_manifest = remote_manifest
                .as_ref()
                .or_else(|| local_state.as_ref().map(|ls| &ls.manifest));
            let baseline_payload = if let Some(bm) = baseline_manifest {
                Some(extract_manifest_payload(bm, dek)?)
            } else {
                None
            };

            for (rel, entry) in &local_snap.entries {
                if let ManifestEntry::File { sha256, .. } = entry {
                    let same = matches!(
                        baseline_payload.as_ref().and_then(|(b, _)| b.get(rel)),
                        Some(ManifestEntry::File { sha256: old, .. }) if old == sha256
                    );
                    if !same {
                        pending_uploads.push(rel.clone());
                    }
                }
            }
            if let (Some(bm), Some((base_entries, base_enc_idx))) =
                (baseline_manifest, baseline_payload)
            {
                for (rel, entry) in &base_entries {
                    if matches!(entry, ManifestEntry::File { .. })
                        && !matches!(
                            local_snap.entries.get(rel),
                            Some(ManifestEntry::File { .. })
                        )
                    {
                        pending_deletes.push(rel.clone());
                    }
                }
                if !snapshot_matches_manifest(&local_snap, bm, &base_entries, &base_enc_idx) {
                    pending_meta_change = true;
                }
            } else {
                pending_meta_change = true;
            }
        }

        let local_rev = local_state.map(|s| s.synced_revision);
        let remote_rev = remote_manifest.map(|m| m.revision);
        let in_sync = local_cached
            && local_rev.is_some()
            && local_rev == remote_rev
            && pending_uploads.is_empty()
            && pending_deletes.is_empty()
            && !pending_meta_change;

        Ok(SyncStatusReport {
            sandbox_id: layout.id.clone(),
            store_uri: format!("{}/sandboxes/{}", store.describe_uri(), layout.id),
            encrypted,
            local_cached,
            local_revision: local_rev,
            remote_revision: remote_rev,
            pending_uploads,
            pending_deletes,
            pending_meta_change,
            in_sync,
        })
    }

    pub fn evict_local_cache(
        layout: &SandboxLayout,
        store: &dyn ObjectStore,
        dek: Option<&Dek>,
    ) -> Result<u64> {
        let st = Self::status(layout, store, dek)?;
        if !st.local_cached {
            return Ok(st.remote_revision.unwrap_or(0));
        }
        if !st.in_sync {
            return Err(SandboxError::new(
                ErrorCode::LocalChangesUnsynced,
                format!(
                    "refusing to evict sandbox '{}': local changes are not synced with remote object storage (run `rsandbox sync push` first)",
                    layout.id
                ),
            ));
        }
        force_remove_dir_all(&layout.root)?;
        Ok(st.remote_revision.unwrap_or(0))
    }

    pub fn delete_remote_sandbox(
        sandbox_id: &str,
        alias: Option<&str>,
        store: &dyn ObjectStore,
    ) -> Result<usize> {
        let prefix = format!("sandboxes/{sandbox_id}/");
        let keys: Vec<String> = store
            .list(&prefix)?
            .into_iter()
            .filter(|obj| obj.key.starts_with(&prefix))
            .map(|obj| obj.key)
            .collect();
        let count = keys.len();
        run_parallel_bounded(&keys, 8, |key| store.delete(key))?;
        if let Some(a) = alias
            && Self::resolve_remote_alias(a, store)?.as_deref() == Some(sandbox_id)
        {
            Self::unregister_alias(a, store)?;
        }
        Ok(count)
    }

    pub fn push_snapshot(
        layout: &SandboxLayout,
        snap_name: &str,
        writable_rootfs: bool,
        store: &dyn ObjectStore,
        dek: Option<&Dek>,
    ) -> Result<()> {
        let snap_dir = layout.snapshots_dir().join(snap_name);
        let snap_ws = snap_dir.join("workspace");
        let base_prefix = format!("sandboxes/{}/_snapshots/{snap_name}", layout.id);
        let existing_keys: HashSet<String> = store
            .list(&format!("{base_prefix}/"))?
            .into_iter()
            .map(|o| o.key)
            .collect();

        let is_encrypted = dek.is_some();
        let mut entries = BTreeMap::new();
        let mut dummy_cache = BTreeMap::new();
        let mut dummy_rehashed = false;
        if snap_ws.is_dir() {
            let now = Utc::now();
            scan_ws_recursive(
                &snap_ws,
                &snap_ws,
                None,
                is_encrypted,
                now.timestamp(),
                now.timestamp_subsec_nanos(),
                &mut entries,
                &mut dummy_cache,
                &mut dummy_rehashed,
            )?;
        }
        let upload_files: Vec<(String, String)> = entries
            .iter()
            .filter_map(|(rel, entry)| match entry {
                ManifestEntry::File { sha256, .. } => Some((rel.clone(), sha256.clone())),
                _ => None,
            })
            .collect();
        let mut written_keys: HashSet<String> = HashSet::new();
        for (rel, _) in &upload_files {
            written_keys.insert(format!("{base_prefix}/workspace/{rel}"));
        }
        run_parallel_bounded(&upload_files, 8, |(rel, sha256)| {
            store.put_file_with_sha256(
                &format!("{base_prefix}/workspace/{rel}"),
                &snap_ws.join(rel),
                Some(sha256.as_str()),
            )?;
            Ok(())
        })?;

        let keychain = snap_dir.join("keychain.db.b64");
        let keychain_sha256 = if keychain.is_file() {
            let sha = sha256_file(&keychain)?;
            let k = format!("{base_prefix}/keychain.db.b64");
            store.put_file_with_sha256(&k, &keychain, Some(&sha))?;
            written_keys.insert(k);
            Some(sha)
        } else {
            None
        };

        if let Some(d) = dek {
            // Encrypted snapshot: encrypt entries + integrity digests & upload encrypted index & upper.enc
            let snap_enc_idx = snap_dir.join(".encrypted_index.json");
            let encrypted_index_sha256 = if snap_enc_idx.is_file() {
                let sha = sha256_file(&snap_enc_idx)?;
                let k = format!("{base_prefix}/encrypted_index.enc");
                store.put_file_with_sha256(&k, &snap_enc_idx, Some(&sha))?;
                written_keys.insert(k);
                Some(sha)
            } else {
                None
            };
            let upper_enc = snap_dir.join("upper.enc");
            let upper_sha256 = if writable_rootfs && upper_enc.is_file() {
                let sha = sha256_file(&upper_enc)?;
                let k = format!("{base_prefix}/upper.enc");
                store.put_file_with_sha256(&k, &upper_enc, Some(&sha))?;
                written_keys.insert(k);
                Some(sha)
            } else {
                None
            };
            let snap_idx = SnapshotIndexV2 {
                format_version: 2,
                entries,
                encrypted_index_sha256,
                upper_sha256,
                keychain_sha256,
            };
            let mut plain_entries = serde_json::to_vec(&snap_idx)?;
            let ct = encrypt_bytes(
                d,
                &snapshot_index_domain_aad(&layout.id, snap_name),
                &plain_entries,
            )?;
            plain_entries.zeroize();
            let k = format!("{base_prefix}/entries.enc");
            store.put(&k, &ct, Some("application/octet-stream"))?;
            written_keys.insert(k);
        } else {
            let upper_sha256 = if writable_rootfs && snap_dir.join("upper").is_dir() {
                let tmp = tempfile::NamedTempFile::new_in(layout.snapshots_dir())?;
                let tar_sha = pack_dir_targz_with_sha256(&snap_dir.join("upper"), tmp.path())?;
                let k = format!("{base_prefix}/upper.tar.gz");
                store.put_file_with_sha256(&k, tmp.path(), Some(&tar_sha))?;
                written_keys.insert(k);
                Some(tar_sha)
            } else {
                None
            };
            let snap_idx = SnapshotIndexV2 {
                format_version: 2,
                entries,
                encrypted_index_sha256: None,
                upper_sha256,
                keychain_sha256,
            };
            let k = format!("{base_prefix}/entries.json");
            store.put(
                &k,
                &serde_json::to_vec_pretty(&snap_idx)?,
                Some("application/json"),
            )?;
            written_keys.insert(k);
        }

        let meta_bytes = fs::read(snap_dir.join("meta.json"))?;
        let meta_key = format!("{base_prefix}/meta.json");
        store.put(&meta_key, &meta_bytes, Some("application/json"))?;
        written_keys.insert(meta_key);

        // Delete obsolete remote snapshot objects only AFTER the new snapshot is fully uploaded.
        let obsolete: Vec<String> = existing_keys
            .into_iter()
            .filter(|k| !written_keys.contains(k))
            .collect();
        if !obsolete.is_empty() {
            let _ = run_parallel_bounded(&obsolete, 8, |k| store.delete(k));
        }
        Ok(())
    }

    pub fn pull_snapshot_to_local(
        layout: &SandboxLayout,
        snap_name: &str,
        store: &dyn ObjectStore,
        dek: Option<&Dek>,
    ) -> Result<bool> {
        let base_prefix = format!("sandboxes/{}/_snapshots/{snap_name}", layout.id);
        let Some(meta_bytes) = store.get(&format!("{base_prefix}/meta.json"))? else {
            return Ok(false);
        };

        let stored_idx: StoredSnapshotIndex = if let Some(d) = dek {
            // Encrypted sandboxes MUST use authenticated `entries.enc` (prevent plaintext downgrade).
            let enc_bytes = store
                .get(&format!("{base_prefix}/entries.enc"))?
                .ok_or_else(|| {
                    SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!("encrypted snapshot '{snap_name}' is missing entries.enc"),
                    )
                })?;
            let mut pt = decrypt_bytes(
                d,
                &snapshot_index_domain_aad(&layout.id, snap_name),
                &enc_bytes,
            )?;
            let parsed = serde_json::from_slice(&pt);
            pt.zeroize();
            parsed?
        } else if store.head(&format!("{base_prefix}/entries.enc"))?.is_some() {
            return Err(SandboxError::new(
                ErrorCode::CryptoKeyRequired,
                "encrypted snapshot requires master key",
            ));
        } else {
            let entries_bytes = store
                .get(&format!("{base_prefix}/entries.json"))?
                .ok_or_else(|| {
                    SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!("snapshot '{snap_name}' is missing entries.json"),
                    )
                })?;
            serde_json::from_slice(&entries_bytes)?
        };
        let (is_v2, entries, exp_enc_idx_sha, exp_upper_sha, exp_keychain_sha) = match stored_idx {
            StoredSnapshotIndex::V2(v2) => (
                true,
                v2.entries,
                v2.encrypted_index_sha256,
                v2.upper_sha256,
                v2.keychain_sha256,
            ),
            StoredSnapshotIndex::Legacy(entries) => (false, entries, None, None, None),
        };

        let snaps_root = layout.snapshots_dir();
        fs::create_dir_all(&snaps_root)?;
        let stage = tempfile::Builder::new()
            .prefix(".rsbx_snap_pull_")
            .tempdir_in(&snaps_root)?;
        let stage_dir = stage.path();
        let snap_ws = stage_dir.join("workspace");
        fs::create_dir_all(&snap_ws)?;

        materialize_entries(
            &snap_ws,
            &entries,
            &BTreeMap::new(),
            dek.is_some(),
            |rel, _sha| format!("{base_prefix}/workspace/{rel}"),
            store,
        )?;

        if dek.is_some() {
            if !is_v2 || exp_enc_idx_sha.is_some() {
                let idx_dst = stage_dir.join(".encrypted_index.json");
                let got_idx =
                    store.get_to_file(&format!("{base_prefix}/encrypted_index.enc"), &idx_dst)?;
                if !got_idx {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!("encrypted snapshot '{snap_name}' is missing encrypted_index.enc"),
                    ));
                }
                if let Some(exp) = &exp_enc_idx_sha
                    && sha256_file(&idx_dst)? != *exp
                {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!("snapshot '{snap_name}' encrypted_index.enc checksum mismatch"),
                    ));
                }
            }
            if !is_v2 || exp_upper_sha.is_some() {
                let up_dst = stage_dir.join("upper.enc");
                let got_up = store.get_to_file(&format!("{base_prefix}/upper.enc"), &up_dst)?;
                if let Some(exp) = &exp_upper_sha
                    && (!got_up || sha256_file(&up_dst)? != *exp)
                {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!("snapshot '{snap_name}' upper.enc missing or checksum mismatch"),
                    ));
                }
            }
        } else if !is_v2 || exp_upper_sha.is_some() {
            let tmp_up = tempfile::NamedTempFile::new_in(&snaps_root)?;
            let got_up =
                store.get_to_file(&format!("{base_prefix}/upper.tar.gz"), tmp_up.path())?;
            if let Some(exp) = &exp_upper_sha
                && (!got_up || sha256_file(tmp_up.path())? != *exp)
            {
                return Err(SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!("snapshot '{snap_name}' upper.tar.gz missing or checksum mismatch"),
                ));
            }
            if got_up {
                let snap_up = stage_dir.join("upper");
                fs::create_dir_all(&snap_up)?;
                let _ = unpack_overlay_upper_targz(tmp_up.path(), &snap_up)?;
            }
        }

        if !is_v2 || exp_keychain_sha.is_some() {
            let kc_dst = stage_dir.join("keychain.db.b64");
            let got_kc = store.get_to_file(&format!("{base_prefix}/keychain.db.b64"), &kc_dst)?;
            if let Some(exp) = &exp_keychain_sha
                && (!got_kc || sha256_file(&kc_dst)? != *exp)
            {
                return Err(SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!("snapshot '{snap_name}' keychain.db.b64 missing or checksum mismatch"),
                ));
            }
            if got_kc {
                let _ = fs::set_permissions(&kc_dst, fs::Permissions::from_mode(0o600));
            }
        }
        atomic_write_file(&stage_dir.join("meta.json"), &meta_bytes, None, false)?;

        let snap_dir = snaps_root.join(snap_name);
        let kept = stage.keep();
        if let Err(e) = swap_dir_atomic(&kept, &snap_dir) {
            let _ = force_remove_dir_all(&kept);
            return Err(e);
        }
        Ok(true)
    }

    pub fn list_remote_snapshots(
        sandbox_id: &str,
        store: &dyn ObjectStore,
    ) -> Result<Vec<SnapshotMeta>> {
        let prefix = format!("sandboxes/{sandbox_id}/_snapshots/");
        let meta_keys: Vec<String> = store
            .list_prefixes(&prefix, "/")?
            .into_iter()
            .filter_map(|p| {
                let name = p.strip_prefix(&prefix)?.strip_suffix('/')?;
                (!name.is_empty() && !name.contains('/'))
                    .then(|| format!("{prefix}{name}/meta.json"))
            })
            .collect();
        let out = std::sync::Mutex::new(Vec::with_capacity(meta_keys.len()));
        run_parallel_bounded(&meta_keys, 8, |key| {
            if let Some(bytes) = store.get(key)?
                && let Ok(m) = serde_json::from_slice::<SnapshotMeta>(&bytes)
            {
                out.lock().unwrap_or_else(|e| e.into_inner()).push(m);
            }
            Ok(())
        })?;
        let mut out = out.into_inner().unwrap_or_else(|e| e.into_inner());
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn delete_remote_snapshot(
        sandbox_id: &str,
        snap_name: &str,
        store: &dyn ObjectStore,
    ) -> Result<bool> {
        let prefix = format!("sandboxes/{sandbox_id}/_snapshots/{snap_name}/");
        let keys: Vec<String> = store
            .list(&prefix)?
            .into_iter()
            .filter(|o| o.key.starts_with(&prefix))
            .map(|o| o.key)
            .collect();
        if keys.is_empty() {
            return Ok(false);
        }
        run_parallel_bounded(&keys, 8, |key| store.delete(key))?;
        Ok(true)
    }
}

fn extract_manifest_payload(
    manifest: &WorkspaceManifest,
    dek: Option<&Dek>,
) -> Result<(BTreeMap<String, ManifestEntry>, Option<EncryptedWorkspaceIndex>)> {
    if !manifest.encrypted {
        return Ok((manifest.entries.clone(), None));
    }
    let d = dek.ok_or_else(|| {
        SandboxError::new(
            ErrorCode::CryptoKeyRequired,
            format!(
                "manifest for encrypted sandbox '{}' requires --key-file or RSANDBOX_MASTER_KEY",
                manifest.sandbox_id
            ),
        )
    })?;
    let b64 = manifest.ciphertext_manifest_b64.as_deref().ok_or_else(|| {
        SandboxError::new(
            ErrorCode::CryptoAuthFailed,
            "encrypted workspace_manifest.json missing ciphertext_manifest_b64",
        )
    })?;
    let ct = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| {
            SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                "invalid base64 in ciphertext_manifest_b64",
            )
        })?;
    let mut pt = decrypt_bytes(
        d,
        &manifest_domain_aad(&manifest.sandbox_id, manifest.revision),
        &ct,
    )?;
    let payload: std::result::Result<SealedManifestPayload, _> = serde_json::from_slice(&pt);
    pt.zeroize();
    let payload = payload?;
    Ok((payload.entries, payload.encrypted_index))
}

fn validate_remote_config(sandbox_id: &str, cfg: &SandboxConfig) -> Result<()> {
    if cfg.id != sandbox_id {
        return Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            format!(
                "remote config sandbox id '{}' does not match expected '{sandbox_id}'",
                cfg.id
            ),
        ));
    }
    if let Some(alias) = &cfg.name {
        crate::image::validate_identifier(alias, "sandbox name")?;
    }
    Ok(())
}

struct WorkspaceScanResult {
    entries: BTreeMap<String, ManifestEntry>,
    file_cache: BTreeMap<String, CachedFileStat>,
    rehashed_any: bool,
}

struct LocalSyncSnapshot {
    cfg: SandboxConfig,
    cfg_bytes: Vec<u8>,
    config_sha256: String,
    sealed_bins_sha256: Option<String>,
    upper_sha256: Option<String>,
    entries: BTreeMap<String, ManifestEntry>,
    file_cache: BTreeMap<String, CachedFileStat>,
    rehashed_any: bool,
    encrypted_index: Option<EncryptedWorkspaceIndex>,
}

fn capture_local_snapshot(
    layout: &SandboxLayout,
    prev_cache: Option<&BTreeMap<String, CachedFileStat>>,
    dek: Option<&Dek>,
    checkpoint_wals: bool,
) -> Result<LocalSyncSnapshot> {
    let cfg_bytes = fs::read(layout.config_path())?;
    let cfg: SandboxConfig = serde_json::from_slice(&cfg_bytes)?;
    let is_encrypted = cfg.encryption.is_some();
    if is_encrypted && dek.is_none() {
        return Err(SandboxError::new(
            ErrorCode::CryptoKeyRequired,
            format!(
                "sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY to sync",
                layout.id
            ),
        ));
    }

    if checkpoint_wals && !is_encrypted {
        crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(&layout.workspace_dir());
    }

    let WorkspaceScanResult {
        entries,
        file_cache,
        rehashed_any,
    } = SyncEngine::scan_local_workspace_with_mode(layout, prev_cache, is_encrypted)?;
    let encrypted_index = if let Some(d) = dek
        && is_encrypted
    {
        Some(load_encrypted_index(layout, d)?)
    } else {
        None
    };

    let config_sha256 = hex::encode(Sha256::digest(&cfg_bytes));
    let sealed_bins_sha256 = if cfg.sync_sealed_bins {
        compute_dir_tree_digest(&layout.sealed_bins_dir())?
    } else {
        None
    };
    let upper_sha256 = if cfg.writable_rootfs && cfg.sync_rootfs_upper {
        if is_encrypted {
            if layout.upper_enc_path().is_file() {
                Some(sha256_file(&layout.upper_enc_path())?)
            } else {
                None
            }
        } else {
            compute_dir_tree_digest(&layout.upper_dir())?
        }
    } else {
        None
    };

    Ok(LocalSyncSnapshot {
        cfg,
        cfg_bytes,
        config_sha256,
        sealed_bins_sha256,
        upper_sha256,
        entries,
        file_cache,
        rehashed_any,
        encrypted_index,
    })
}

fn snapshot_matches_manifest(
    snap: &LocalSyncSnapshot,
    manifest: &WorkspaceManifest,
    manifest_entries: &BTreeMap<String, ManifestEntry>,
    manifest_enc_index: &Option<EncryptedWorkspaceIndex>,
) -> bool {
    manifest.config_sha256 == snap.config_sha256
        && manifest.sealed_bins_sha256 == snap.sealed_bins_sha256
        && manifest.upper_sha256 == snap.upper_sha256
        && manifest_entries == &snap.entries
        && manifest_enc_index == &snap.encrypted_index
}

#[allow(clippy::too_many_arguments)]
fn is_stat_cache_valid(
    cached: &CachedFileStat,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    mode: u32,
    ino: u64,
    ctime_sec: i64,
    ctime_nsec: i64,
) -> bool {
    if cached.size != size
        || cached.mtime_sec != mtime_sec
        || cached.mtime_nsec != mtime_nsec
        || cached.mode != mode
        || cached.ino == 0
        || cached.ino != ino
        || cached.ctime_sec != ctime_sec
        || cached.ctime_nsec != ctime_nsec
        || cached.cached_at_sec <= 0
    {
        return false;
    }
    // Racy-git rule:
    // - On sub-second filesystems (APFS/ext4/xfs/tmpfs), require both mtime and ctime to predate
    //   when the cache entry was computed by >= 20 ms (immune to Linux coarse kernel timer ticks).
    // - On 1-second coarse filesystems (mtime_nsec == 0 && ctime_nsec == 0), require strictly
    //   older whole seconds (`< cached_at_sec - 1`).
    if mtime_nsec != 0 || ctime_nsec != 0 {
        let cached_ns =
            (cached.cached_at_sec as i128) * 1_000_000_000 + (cached.cached_at_nsec as i128);
        let safe_ns = cached_ns - 20_000_000;
        let mtime_ns = (mtime_sec as i128) * 1_000_000_000 + (mtime_nsec as i128);
        let ctime_ns = (ctime_sec as i128) * 1_000_000_000 + (ctime_nsec as i128);
        mtime_ns < safe_ns && ctime_ns < safe_ns
    } else {
        let safe_sec = cached.cached_at_sec.saturating_sub(1);
        mtime_sec < safe_sec && ctime_sec < safe_sec
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_ws_recursive(
    ws_root: &Path,
    cur: &Path,
    prev_cache: Option<&BTreeMap<String, CachedFileStat>>,
    is_encrypted: bool,
    now_sec: i64,
    now_nsec: u32,
    entries: &mut BTreeMap<String, ManifestEntry>,
    new_cache: &mut BTreeMap<String, CachedFileStat>,
    rehashed_any: &mut bool,
) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if is_encrypted {
            if fname_str.starts_with(".rsbx_enc_")
                || fname_str.starts_with(".rsbx_pull_")
                || fname_str.starts_with(".rsbx_tmp_")
            {
                continue;
            }
        } else if fname_str.starts_with(".rsbx_") {
            continue;
        }
        let path = entry.path();
        if !is_encrypted && is_transient_sqlite_sidecar(&fname_str, &path) {
            continue;
        }
        let rel = rel_to_str(path.strip_prefix(ws_root).unwrap())?;
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        let mode = meta.permissions().mode() & 0o0777;

        if ft.is_dir() {
            entries.insert(rel.clone(), ManifestEntry::Dir { mode });
            scan_ws_recursive(
                ws_root,
                &path,
                prev_cache,
                is_encrypted,
                now_sec,
                now_nsec,
                entries,
                new_cache,
                rehashed_any,
            )?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            if validate_safe_symlink_target(&rel, &target).is_ok() {
                entries.insert(rel, ManifestEntry::Symlink { target });
            }
        } else if ft.is_file() {
            let size = meta.len();
            let mtime_sec = meta.mtime();
            let mtime_nsec = meta.mtime_nsec();
            let ino = meta.ino();
            let ctime_sec = meta.ctime();
            let ctime_nsec = meta.ctime_nsec();
            let (sha256, entry_cached_sec, entry_cached_nsec) =
                if let Some(cached) = prev_cache.and_then(|c| c.get(&rel))
                    && is_stat_cache_valid(
                        cached, size, mtime_sec, mtime_nsec, mode, ino, ctime_sec, ctime_nsec,
                    )
                {
                    (
                        cached.sha256.clone(),
                        cached.cached_at_sec,
                        cached.cached_at_nsec,
                    )
                } else {
                    *rehashed_any = true;
                    (sha256_file(&path)?, now_sec, now_nsec)
                };
            new_cache.insert(
                rel.clone(),
                CachedFileStat {
                    size,
                    mtime_sec,
                    mtime_nsec,
                    mode,
                    ino,
                    ctime_sec,
                    ctime_nsec,
                    cached_at_sec: entry_cached_sec,
                    cached_at_nsec: entry_cached_nsec,
                    sha256: sha256.clone(),
                },
            );
            entries.insert(
                rel,
                ManifestEntry::File {
                    size,
                    sha256,
                    mode,
                },
            );
        }
    }
    Ok(())
}

fn is_sqlite_database_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() < 16 {
        return false;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 16];
    f.read_exact(&mut hdr).is_ok() && &hdr == b"SQLite format 3\0"
}

/// Returns true for transient SQLite sidecar files (`*-shm`, `*-journal`, and empty 0-byte `*-wal`)
/// belonging to an actual companion SQLite database so ordinary user files ending in `-journal`
/// are never silently dropped.
fn is_transient_sqlite_sidecar(fname: &str, path: &Path) -> bool {
    let base_name = if let Some(b) = fname
        .strip_suffix("-shm")
        .or_else(|| fname.strip_suffix("-journal"))
    {
        b
    } else if let Some(b) = fname.strip_suffix("-wal") {
        if !fs::symlink_metadata(path)
            .map(|m| m.is_file() && m.len() == 0)
            .unwrap_or(false)
        {
            return false;
        }
        b
    } else {
        return false;
    };
    path.parent()
        .map(|dir| is_sqlite_database_file(&dir.join(base_name)))
        .unwrap_or(false)
}

type StagedBlobMap = HashMap<(String, String), (PathBuf, Option<String>)>;

struct LocalMirrorContext<'a> {
    layout: &'a SandboxLayout,
    cfg_bytes: &'a [u8],
    alias: Option<&'a str>,
    staged_blobs: &'a StagedBlobMap,
    prev_config_sha256: Option<&'a str>,
    prev_sealed_sha256: Option<&'a str>,
    prev_upper_sha256: Option<&'a str>,
    prev_has_sealed: bool,
    prev_has_upper: bool,
}

/// Ensures every ancestor component of `rel` beneath `root` is a real non-symlink directory,
/// replacing non-directory entries (never following symlinks onto the host).
fn ensure_non_symlink_parent_dirs(root: &Path, rel: &str) -> Result<()> {
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!(
                        "refusing to traverse symlink ancestor '{}' while materializing '{rel}'",
                        cur.display()
                    ),
                ));
            }
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                fs::remove_file(&cur)?;
                fs::create_dir(&cur)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Removes stale local SQLite transient sidecars (`*-journal`, `*-shm`, `*-wal`) on plain
/// workspaces that are not explicitly listed in `desired_keys` so pulling a newer database file
/// can never be rolled back by an old local hot-journal.
fn sweep_stale_sqlite_sidecars(
    root: &Path,
    cur: &Path,
    desired_keys: &BTreeSet<&String>,
    removed_keys: &HashSet<String>,
) {
    let Ok(rd) = fs::read_dir(cur) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            sweep_stale_sqlite_sidecars(root, &path, desired_keys, removed_keys);
            continue;
        }
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        let base_opt = fname_str
            .strip_suffix("-journal")
            .or_else(|| fname_str.strip_suffix("-shm"))
            .or_else(|| fname_str.strip_suffix("-wal"));
        if let Some(base_name) = base_opt
            && let Ok(rel) = rel_to_str(path.strip_prefix(root).unwrap_or(&path))
            && !desired_keys.contains(&rel)
        {
            let base_rel = match rel.rsplit_once('/') {
                Some((parent, _)) => format!("{parent}/{base_name}"),
                None => base_name.to_string(),
            };
            let belongs_to_db = removed_keys.contains(&base_rel)
                || path
                    .parent()
                    .map(|dir| is_sqlite_database_file(&dir.join(base_name)))
                    .unwrap_or(false);
            if belongs_to_db {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// Shared two-phase, symlink-safe, SHA-256-verified entry materializer used by both
/// `pull_if_needed` and `pull_snapshot_to_local`.
/// Downloads and verifies ALL required blobs into a staging directory BEFORE deleting stale
/// local files or replacing existing targets so mid-pull failures leave local state intact.
fn materialize_entries<F>(
    target_root: &Path,
    target_entries: &BTreeMap<String, ManifestEntry>,
    existing_entries: &BTreeMap<String, ManifestEntry>,
    is_encrypted: bool,
    remote_key_for: F,
    store: &dyn ObjectStore,
) -> Result<(usize, BTreeMap<String, CachedFileStat>)>
where
    F: Fn(&str, &str) -> String + Sync,
{
    fs::create_dir_all(target_root)?;

    let mut symlink_prefixes: Vec<String> = Vec::new();
    for (rel, entry) in target_entries {
        validate_safe_rel(rel)?;
        if let ManifestEntry::Symlink { target } = entry {
            validate_safe_symlink_target(rel, target)?;
            symlink_prefixes.push(format!("{rel}/"));
        }
    }
    // Reject manifests where a symlink entry is an ancestor prefix of another entry in O(S log N).
    for prefix in &symlink_prefixes {
        if let Some((first_key, _)) = target_entries
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .next()
            && first_key.starts_with(prefix)
        {
            return Err(SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!(
                    "manifest contains path beneath symlink ancestor '{}'",
                    prefix.trim_end_matches('/')
                ),
            ));
        }
    }

    // Phase 1: Download & SHA-256-verify all needed files into a staging tempdir BEFORE mutating
    // any existing local files or directories.
    let mut download_tasks: Vec<(usize, String, String, u32)> = Vec::new();
    let mut reuse_files: Vec<(String, u32)> = Vec::new();
    for (idx, (rel, entry)) in target_entries.iter().enumerate() {
        if let ManifestEntry::File { sha256, mode, .. } = entry {
            let p = target_root.join(rel);
            let already_matches = matches!(
                existing_entries.get(rel),
                Some(ManifestEntry::File { sha256: old_sha, .. })
                    if old_sha == sha256
                        && fs::symlink_metadata(&p)
                            .ok()
                            .is_some_and(|m| m.file_type().is_file())
            );
            if already_matches {
                reuse_files.push((rel.clone(), *mode));
            } else {
                download_tasks.push((idx, rel.clone(), sha256.clone(), *mode));
            }
        }
    }

    let stage_dir = tempfile::Builder::new()
        .prefix(".rsbx_pull_")
        .tempdir_in(target_root)?;
    let downloaded = download_tasks.len();
    run_parallel_bounded(&download_tasks, 8, |(idx, rel, expected_sha, mode)| {
        let staged_p = stage_dir.path().join(format!("blob_{idx}"));
        let remote_key = remote_key_for(rel, expected_sha);
        if !store.get_to_file(&remote_key, &staged_p)? {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("missing workspace object '{rel}' in remote store"),
            ));
        }
        let actual_sha = sha256_file(&staged_p)?;
        if &actual_sha != expected_sha {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!(
                    "SHA-256 integrity verification failed for '{rel}': expected {expected_sha}, got {actual_sha}"
                ),
            ));
        }
        fs::set_permissions(&staged_p, fs::Permissions::from_mode((*mode & 0o777) | 0o600))?;
        Ok(())
    })?;

    // Phase 2: All downloads verified! Now remove stale entries AND any untracked on-disk
    // symlinks/special files not present in `desired_keys` (so guest-planted escaping symlinks
    // or FIFOs never wedge `sync pull --force`).
    let desired_keys: BTreeSet<&String> = target_entries.keys().collect();
    let mut stale_keys: Vec<String> = existing_entries
        .keys()
        .filter(|k| !desired_keys.contains(k))
        .cloned()
        .collect();
    let removed_set: HashSet<String> = stale_keys.iter().cloned().collect();
    stale_keys.sort_by_key(|b| std::cmp::Reverse(b.len()));
    for stale in stale_keys {
        let p = target_root.join(&stale);
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.is_dir() && !m.file_type().is_symlink() {
                let _ = force_remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    // Include all ancestor directories of `desired_keys` so a manifest referencing `sub/file`
    // without an explicit `sub` Dir entry never purges `sub/` (and its reused children!).
    let mut keep_paths: BTreeSet<String> = BTreeSet::new();
    for k in &desired_keys {
        keep_paths.insert((*k).clone());
        let mut cur = k.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if parent.is_empty() || !keep_paths.insert(parent.to_string()) {
                break;
            }
            cur = parent;
        }
    }
    purge_untracked_workspace_entries(
        target_root,
        target_root,
        stage_dir.path(),
        &keep_paths,
        is_encrypted,
    );
    if !is_encrypted {
        sweep_stale_sqlite_sidecars(target_root, target_root, &desired_keys, &removed_set);
    }

    // Create directories (verifying no ancestor is a symlink)
    for (rel, entry) in target_entries {
        if let ManifestEntry::Dir { mode } = entry {
            ensure_non_symlink_parent_dirs(target_root, rel)?;
            let p = target_root.join(rel);
            if let Ok(m) = fs::symlink_metadata(&p)
                && !m.file_type().is_dir()
            {
                let _ = fs::remove_file(&p);
            }
            if !p.exists() {
                fs::create_dir(&p)?;
            }
            fs::set_permissions(&p, fs::Permissions::from_mode((*mode & 0o777) | 0o700))?;
        }
    }

    // Update permissions on reused files and atomically move verified staged downloads into place
    for (rel, mode) in &reuse_files {
        ensure_non_symlink_parent_dirs(target_root, rel)?;
        let p = target_root.join(rel);
        fs::set_permissions(&p, fs::Permissions::from_mode((*mode & 0o777) | 0o600))?;
    }
    for (idx, rel, _, _) in &download_tasks {
        ensure_non_symlink_parent_dirs(target_root, rel)?;
        let p = target_root.join(rel);
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.is_dir() && !m.file_type().is_symlink() {
                force_remove_dir_all(&p)?;
            } else {
                let _ = fs::remove_file(&p);
            }
        }
        let staged_p = stage_dir.path().join(format!("blob_{idx}"));
        fs::rename(&staged_p, &p)?;
    }
    drop(stage_dir);

    // Create symlinks
    for (rel, entry) in target_entries {
        if let ManifestEntry::Symlink { target } = entry {
            ensure_non_symlink_parent_dirs(target_root, rel)?;
            let p = target_root.join(rel);
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.is_dir() && !m.file_type().is_symlink() {
                    force_remove_dir_all(&p)?;
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
            symlink(target, &p)?;
        }
    }

    // Build fresh stat cache directly from verified target_entries without re-hashing any file!
    let now = Utc::now();
    let now_sec = now.timestamp();
    let now_nsec = now.timestamp_subsec_nanos();
    let mut new_cache = BTreeMap::new();
    for (rel, entry) in target_entries {
        if let ManifestEntry::File { sha256, .. } = entry
            && let Ok(m) = fs::symlink_metadata(target_root.join(rel))
            && m.file_type().is_file()
        {
            new_cache.insert(
                rel.clone(),
                CachedFileStat {
                    size: m.len(),
                    mtime_sec: m.mtime(),
                    mtime_nsec: m.mtime_nsec(),
                    mode: m.permissions().mode() & 0o0777,
                    ino: m.ino(),
                    ctime_sec: m.ctime(),
                    ctime_nsec: m.ctime_nsec(),
                    cached_at_sec: now_sec,
                    cached_at_nsec: now_nsec,
                    sha256: sha256.clone(),
                },
            );
        }
    }

    Ok((downloaded, new_cache))
}

fn purge_untracked_workspace_entries(
    root: &Path,
    cur: &Path,
    skip_path: &Path,
    desired_keys: &BTreeSet<String>,
    is_encrypted: bool,
) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p == skip_path {
            continue;
        }
        let Ok(rel_path) = p.strip_prefix(root) else {
            continue;
        };
        let Ok(rel) = crate::storage::rel_to_str(rel_path) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let ft = meta.file_type();
        if desired_keys.contains(&rel) {
            if ft.is_dir() {
                purge_untracked_workspace_entries(root, &p, skip_path, desired_keys, is_encrypted);
            }
            continue;
        }
        // Preserve SQLite sidecars for desired DBs on plaintext workspaces (cleaned by sweep_stale_sqlite_sidecars).
        if !is_encrypted
            && ft.is_file()
            && let Some(base) = rel
                .strip_suffix("-wal")
                .or_else(|| rel.strip_suffix("-shm"))
                .or_else(|| rel.strip_suffix("-journal"))
            && desired_keys.contains(base)
        {
            continue;
        }
        if ft.is_dir() {
            let _ = force_remove_dir_all(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
}

/// Dedicated rootfs/sealed-bin layer digest scanner that hashes regular files, directories,
/// ALL symlinks (including absolute Linux rootfs symlinks like `/usr/bin/python -> /usr/bin/python3`),
/// and OverlayFS `0:0` char-device whiteouts (`rdev`), without skipping `.rsbx_*` or SQLite sidecars.
fn compute_dir_tree_digest(dir: &Path) -> Result<Option<String>> {
    compute_dir_tree_digest_with_whiteouts(dir, &[])
}

fn compute_dir_tree_digest_with_whiteouts(
    dir: &Path,
    extra_whiteouts: &[String],
) -> Result<Option<String>> {
    use std::os::unix::fs::FileTypeExt;
    if !dir.is_dir() && extra_whiteouts.is_empty() {
        return Ok(None);
    }
    let mut records: BTreeMap<String, String> = BTreeMap::new();
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
        for entry in fs::read_dir(cur)? {
            let entry = entry?;
            let p = entry.path();
            let rel = crate::storage::rel_to_str(p.strip_prefix(root).unwrap_or(&p))?;
            let meta = fs::symlink_metadata(&p)?;
            let ft = meta.file_type();
            if ft.is_dir() {
                let mode = (meta.permissions().mode() & 0o777) | 0o700;
                out.insert(rel, format!("D:{mode:o}"));
                walk(root, &p, out)?;
            } else if ft.is_symlink() {
                let target = fs::read_link(&p)?.to_string_lossy().into_owned();
                out.insert(rel, format!("L:{target}"));
            } else if ft.is_file() {
                let mode = (meta.permissions().mode() & 0o777) | 0o600;
                let sha = sha256_file(&p)?;
                out.insert(rel, format!("F:{mode:o}:{}:{sha}", meta.len()));
            } else if ft.is_char_device() {
                // Capture OverlayFS 0:0 char-device whiteouts so lower-layer deletions sync!
                out.insert(rel, format!("C:{}", meta.rdev()));
            }
        }
        Ok(())
    }
    if dir.is_dir() {
        walk(dir, dir, &mut records)?;
    }
    for wh in extra_whiteouts {
        records.entry(wh.clone()).or_insert_with(|| "C:0".to_string());
    }
    if records.is_empty() {
        return Ok(None);
    }
    let serialized = serde_json::to_vec(&records)?;
    Ok(Some(hex::encode(Sha256::digest(&serialized))))
}

pub fn run_parallel_items_bounded<T, E, F>(
    items: &[T],
    max_workers: usize,
    op: F,
) -> std::result::Result<(), E>
where
    T: Sync,
    E: Send,
    F: Fn(&T) -> std::result::Result<(), E> + Sync,
{
    if items.is_empty() {
        return Ok(());
    }
    if items.len() == 1 || max_workers <= 1 {
        for item in items {
            op(item)?;
        }
        return Ok(());
    }

    let workers = items.len().min(max_workers);
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::atomic::AtomicBool::new(false);
    let first_err: std::sync::Mutex<Option<E>> = std::sync::Mutex::new(None);

    let run_worker = || loop {
        if failed.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if idx >= items.len() {
            break;
        }
        if let Err(e) = op(&items[idx]) {
            failed.store(true, std::sync::atomic::Ordering::Relaxed);
            let mut guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                *guard = Some(e);
            }
            break;
        }
    };

    std::thread::scope(|s| {
        for _ in 1..workers {
            // Fall back gracefully when thread creation fails (e.g. Linux `EINVAL` after
            // `unshare(CLONE_NEWPID)` inside Stage 1, or `EAGAIN` under tight `RLIMIT_NPROC`).
            if std::thread::Builder::new()
                .spawn_scoped(s, run_worker)
                .is_err()
            {
                break;
            }
        }
        run_worker();
    });

    if let Some(err) = first_err
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
    {
        return Err(err);
    }
    Ok(())
}

pub(super) fn run_parallel_bounded<T, F>(items: &[T], max_workers: usize, op: F) -> Result<()>
where
    T: Sync,
    F: Fn(&T) -> Result<()> + Sync,
{
    run_parallel_items_bounded(items, max_workers, op)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_checkpoint_strictly_refuses_symlinks_pointing_outside_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let host_dir = tmp.path().join("host_secret");
        let ws_dir = tmp.path().join("workspace");
        fs::create_dir_all(&host_dir).unwrap();
        fs::create_dir_all(&ws_dir).unwrap();

        let host_db = host_dir.join("secret.db");
        {
            let conn = rusqlite::Connection::open(&host_db).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('secret');",
            )
            .unwrap();
        }
        // Guest plants symlink `/workspace/pwn -> /host_secret/secret.db` + dummy `/workspace/pwn-wal`
        symlink(&host_db, ws_dir.join("pwn")).unwrap();
        fs::write(ws_dir.join("pwn-wal"), b"fake-wal").unwrap();

        crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(&ws_dir);

        // Host DB MUST remain untouched in WAL mode (never opened or switched to DELETE!)
        let conn = rusqlite::Connection::open(&host_db).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
    }

    #[test]
    fn pass6_pull_force_restores_locally_modified_upper_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bucket).unwrap();
        let store = crate::storage::object_store::local_bucket::LocalBucketStore::new(
            bucket.clone(),
            String::new(),
        )
        .unwrap();

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        fs::write(rootfs.join("bin/sh"), "#!/bin/sh\n").unwrap();
        let ctx = AppContext {
            home_dir: home,
            sync_mode: crate::config::SyncMode::Manual,
            object_store_cfg: None,
            master_kek: None,
        };
        crate::image::import::import_image(&ctx, "sync-img", &rootfs, false, None).unwrap();

        let mgr = crate::runtime::SandboxManager::with_store(
            ctx.clone(),
            Some(std::sync::Arc::new(store)),
        );
        let create_args = crate::cli::CreateArgs {
            name: None,
            image: "sync-img".into(),
            writable_rootfs: true,
            sync_rootfs_upper: true,
            sync_sealed_bins: false,
            storage_driver: crate::config::StorageDriverKind::Auto,
            allow_cmds: None,
            net: None,
            bind_cli_net: Vec::new(),
            max_net_mb: 64,
            allow_private_net: false,
            limits_json: None,
            quota_mb: 64,
            timeout_ms: 5000,
            memory_mb: None,
            memory_high_mb: None,
            memory_swap_mb: None,
            address_space_mb: None,
            cpu_cores: None,
            cpu_weight: None,
            pids_max: None,
            cgroup_mode: crate::config::CgroupMode::Auto,
            encrypted: false,
            env: Vec::new(),
        };
        let (cfg, _) = mgr.create(&create_args).unwrap();
        let layout = SandboxLayout::new(&ctx, &cfg.id);
        fs::create_dir_all(layout.upper_dir()).unwrap();
        fs::write(layout.upper_dir().join("app.conf"), "v1-remote").unwrap();

        // Push v1 upper layer to object store
        let push_res = mgr.sync_push(&cfg.id, false).unwrap();
        assert_eq!(push_res.revision, 1);

        // Tamper with local upper/ file without bumping remote revision
        fs::write(layout.upper_dir().join("app.conf"), "dirty-local-tamper").unwrap();
        assert_eq!(
            fs::read_to_string(layout.upper_dir().join("app.conf")).unwrap(),
            "dirty-local-tamper"
        );

        // `pull --force` MUST compare actual on-disk upper digest and restore "v1-remote"!
        mgr.sync_pull(&cfg.id, true).unwrap();
        assert_eq!(
            fs::read_to_string(layout.upper_dir().join("app.conf")).unwrap(),
            "v1-remote",
            "pull --force must restore locally modified upper/ files even when synced_revision matches"
        );
    }
}
