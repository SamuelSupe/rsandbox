use crate::config::{AppContext, SandboxConfig};
use crate::crypto::{Dek, Kek, decrypt_bytes, encrypt_bytes, manifest_domain_aad, snapshot_index_domain_aad};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::bootstrap::build_filtered_command_rootfs_with_extra_dirs;
use crate::image::oci::safe_readonly_path_dirs;
use crate::image::{ImageManager, force_remove_dir_all, pack_dir_targz_with_sha256, sha256_file, unpack_overlay_upper_targz, unpack_targz_to_dir};
use crate::storage::encrypted_ws::{EncryptedWorkspaceIndex, load_encrypted_index, load_encrypted_index_at, save_encrypted_index};
use crate::storage::object_store::{ObjectStore, copy_file_and_sha256};
use crate::storage::snapshot::SnapshotMeta;
use crate::storage::{SandboxLayout, atomic_write_file, rel_to_str, swap_dir_atomic, swap_tempdir_atomic, validate_safe_rel, validate_safe_symlink_target};
use crate::util::lock_unpoisoned;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::ops::Bound;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManifestEntry {
    File { size: u64, sha256: String, mode: u32 },
    Dir { mode: u32 },
    Symlink { target: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedManifestPayload {
    entries: BTreeMap<String, ManifestEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")] encrypted_index: Option<EncryptedWorkspaceIndex>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxFenceRecord { pub lease_epoch: u64, pub node_id: String, pub updated_at: DateTime<Utc> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub sandbox_id: String,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub lease_epoch: Option<u64>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)] pub immutable_objects: bool,
    #[serde(default)] pub mirror_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub volume_write: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub owner: Option<SandboxFenceRecord>,
    pub config_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sealed_bins_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub upper_sha256: Option<String>,
    #[serde(default)] pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub ciphertext_manifest_b64: Option<String>,
    #[serde(default)] pub entries: BTreeMap<String, ManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileStat {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub mode: u32,
    #[serde(default)] pub ino: u64,
    #[serde(default)] pub ctime_sec: i64,
    #[serde(default)] pub ctime_nsec: i64,
    #[serde(default)] pub cached_at_sec: i64,
    #[serde(default)] pub cached_at_nsec: u32,
    pub sha256: String,
}

impl CachedFileStat {
    fn from_meta(m: &fs::Metadata, cached_at_sec: i64, cached_at_nsec: u32, sha256: String) -> Self {
        Self {
            size: m.len(), mtime_sec: m.mtime(), mtime_nsec: m.mtime_nsec(), mode: m.permissions().mode() & 0o0777,
            ino: m.ino(), ctime_sec: m.ctime(), ctime_nsec: m.ctime_nsec(), cached_at_sec, cached_at_nsec, sha256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotIndexV2 {
    format_version: u8,
    entries: BTreeMap<String, ManifestEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")] encrypted_index_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] upper_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] keychain_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum StoredSnapshotIndex { V2(SnapshotIndexV2), Legacy(BTreeMap<String, ManifestEntry>) }

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalSyncMeta { synced_revision: u64, state_size: u64, state_mtime_sec: i64, state_mtime_nsec: i64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSyncState {
    pub synced_revision: u64,
    pub manifest: WorkspaceManifest,
    #[serde(default)] pub file_cache: BTreeMap<String, CachedFileStat>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncStatusReport {
    pub sandbox_id: String, pub store_uri: String, pub encrypted: bool, pub local_cached: bool,
    pub local_revision: Option<u64>, pub remote_revision: Option<u64>,
    pub pending_uploads: Vec<String>, pub pending_deletes: Vec<String>,
    pub pending_meta_change: bool, pub in_sync: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncTransferSummary {
    pub sandbox_id: String, pub revision: u64, pub uploaded_files: usize, pub deleted_files: usize, pub downloaded_files: usize,
}
impl SyncTransferSummary {
    fn new(id: &str, revision: u64, uploaded_files: usize, deleted_files: usize, downloaded_files: usize) -> Self {
        Self { sandbox_id: id.to_string(), revision, uploaded_files, deleted_files, downloaded_files }
    }
    fn noop(id: &str, revision: u64) -> Self { Self::new(id, revision, 0, 0, 0) }
}

fn ignore_conflict(res: Result<()>) -> Result<()> {
    match res { Ok(()) => Ok(()), Err(e) if e.code == ErrorCode::SyncConflict => Ok(()), Err(e) => Err(e) }
}

fn seal_json<T: Serialize>(dek: &Dek, aad: &str, value: &T) -> Result<Vec<u8>> {
    let mut pt = serde_json::to_vec(value)?;
    let ct = encrypt_bytes(dek, aad, &pt);
    pt.zeroize();
    ct
}

fn unseal_json<T: serde::de::DeserializeOwned>(dek: &Dek, aad: &str, ct: &[u8]) -> Result<T> {
    let mut pt = decrypt_bytes(dek, aad, ct)?;
    let parsed = serde_json::from_slice(&pt);
    pt.zeroize();
    Ok(parsed?)
}

fn observe_sync_op<T>(direction: &'static str, backend: &'static str, started: std::time::Instant, res: Result<T>) -> Result<T> {
    let outcome = match &res {
        Ok(_) => "ok",
        Err(e) if e.code == ErrorCode::SyncConflict => { metrics::counter!("rsandbox_sync_conflicts_total").increment(1); "conflict" }
        Err(e) if e.code == ErrorCode::LeaseFenced && direction == "push" => "fenced",
        Err(_) => "error",
    };
    metrics::counter!("rsandbox_sync_ops_total", "direction" => direction, "backend" => backend, "outcome" => outcome).increment(1);
    metrics::histogram!("rsandbox_sync_duration_seconds", "direction" => direction).record(started.elapsed().as_secs_f64());
    res
}

fn diff_manifest_entries(cur: &BTreeMap<String, ManifestEntry>, prev: Option<&BTreeMap<String, ManifestEntry>>) -> (Vec<String>, Vec<String>) {
    let uploads = cur.iter().filter_map(|(rel, entry)| match entry {
        ManifestEntry::File { sha256, .. }
            if !matches!(prev.and_then(|p| p.get(rel)), Some(ManifestEntry::File { sha256: old, .. }) if old == sha256) => Some(rel.clone()),
        _ => None,
    }).collect();
    let deletes = prev.map(|p| p.iter().filter_map(|(rel, old)| {
        (matches!(old, ManifestEntry::File { .. }) && !matches!(cur.get(rel), Some(ManifestEntry::File { .. }))).then(|| rel.clone())
    }).collect()).unwrap_or_default();
    (uploads, deletes)
}

fn remove_path_any(p: &Path) -> Result<()> {
    if let Ok(m) = fs::symlink_metadata(p) {
        if m.is_dir() && !m.file_type().is_symlink() { force_remove_dir_all(p)?; } else { let _ = fs::remove_file(p); }
    }
    Ok(())
}

fn upload_optional_file(store: &dyn ObjectStore, key: String, path: &Path, written_keys: &mut HashSet<String>) -> Result<Option<String>> {
    if !path.is_file() { return Ok(None); }
    let sha = sha256_file(path)?;
    store.put_file_with_sha256(&key, path, Some(&sha))?;
    written_keys.insert(key);
    Ok(Some(sha))
}

fn pull_verified_file(store: &dyn ObjectStore, remote_key: &str, dst: &Path, expected_sha: Option<&str>, must_exist: bool, label: &str) -> Result<bool> {
    let got = store.get_to_file(remote_key, dst)?;
    if let Some(exp) = expected_sha {
        if !got || sha256_file(dst)? != exp { return Err(SandboxError::obj_store(format!("{label} missing or checksum mismatch"))); }
    } else if must_exist && !got {
        return Err(SandboxError::obj_store(format!("{label} is missing")));
    }
    Ok(got)
}

pub struct SyncEngine;

impl SyncEngine {
    pub(super) fn etag(key: &str, store: &dyn ObjectStore) -> Result<Option<String>> {
        store.head(key)?.map(|m| m.etag.ok_or_else(|| SandboxError::obj_store("store omitted publication ETag"))).transpose()
    }
    fn blob(id: &str, category: &str, digest: &str) -> String { format!("sandboxes/{id}/_objects/{category}/{digest}") }
    fn config_key(id: &str) -> String { format!("sandboxes/{id}/_meta/config.json") }
    pub(super) fn manifest_key(id: &str) -> String { format!("sandboxes/{id}/_meta/workspace_manifest.json") }
    fn fence_key(id: &str) -> String { format!("sandboxes/{id}/_meta/fence.json") }
    fn sealed_bins_key(id: &str) -> String { format!("sandboxes/{id}/_meta/sealed_bins.tar.gz") }
    fn upper_key(id: &str) -> String { format!("sandboxes/{id}/_meta/upper.tar.gz") }
    fn upper_enc_key(id: &str) -> String { format!("sandboxes/{id}/_meta/upper.enc") }
    fn workspace_file_key(id: &str, rel: &str) -> String { format!("sandboxes/{id}/workspace/{rel}") }
    fn alias_key(alias: &str) -> String { format!("sandboxes/_names/{alias}") }

    pub fn write_fence(sandbox_id: &str, node_id: &str, lease_epoch: u64, store: &dyn ObjectStore) -> Result<SandboxFenceRecord> {
        let key = Self::manifest_key(sandbox_id);
        for _ in 0..8 {
            let rec = SandboxFenceRecord { lease_epoch, node_id: node_id.to_string(), updated_at: Utc::now() };
            let (mut doc, tag): (serde_json::Value, Option<String>) = match store.get_with_etag(&key)? {
                Some((raw, etag)) => (serde_json::from_slice(&raw)?, etag),
                None => (serde_json::json!({}), None),
            };
            if doc.get("volume_write").and_then(|v| v.as_str()).is_some() {
                ignore_conflict(super::volume_write::settle(sandbox_id, store))?;
                continue;
            }
            if doc.get("lease_epoch").and_then(|v| v.as_u64()).is_some_and(|ep| ep > lease_epoch) {
                return Err(SandboxError::fenced("manifest records a newer epoch"));
            }
            let current_owner: Option<SandboxFenceRecord> = match doc.get("owner").filter(|v| !v.is_null()) {
                Some(owner_val) => Some(serde_json::from_value(owner_val.clone())?),
                None => store.get(&Self::fence_key(sandbox_id))?.map(|b| serde_json::from_slice(&b)).transpose()?,
            };
            if let Some(current) = current_owner {
                if current.lease_epoch > lease_epoch || (current.lease_epoch == lease_epoch && current.node_id != node_id) {
                    return Err(SandboxError::fenced("a newer or different owner already holds this lease"));
                }
                if current.lease_epoch == lease_epoch && doc.get("owner").is_some_and(|v| !v.is_null()) { return Ok(current); }
            }
            doc["owner"] = serde_json::to_value(&rec)?;
            match store.put_conditional(&key, &serde_json::to_vec(&doc)?, tag.as_deref()) {
                Ok(_) => {}
                Err(e) if e.code == ErrorCode::SyncConflict => continue,
                Err(e) => return Err(e),
            }
            store.put(&Self::fence_key(sandbox_id), &serde_json::to_vec(&rec)?, Some("application/json"))?;
            return Ok(rec);
        }
        Err(SandboxError::conflict(format!("write_fence for sandbox '{sandbox_id}' exceeded settlement retry limit")))
    }

    pub fn read_fence(sandbox_id: &str, store: &dyn ObjectStore) -> Result<Option<SandboxFenceRecord>> {
        if let Some(raw) = store.get(&Self::manifest_key(sandbox_id))?
            && let Some(owner) = serde_json::from_slice::<serde_json::Value>(&raw)?.get("owner").filter(|v| !v.is_null())
        {
            return Ok(Some(serde_json::from_value(owner.clone())?));
        }
        store.get(&Self::fence_key(sandbox_id))?.map(|b| serde_json::from_slice(&b)).transpose().map_err(Into::into)
    }

    fn check_fence(
        sandbox_id: &str, expected_epoch: Option<u64>, remote_manifest: Option<&WorkspaceManifest>,
        store: &dyn ObjectStore, require_existing_fence: bool,
    ) -> Result<Option<SandboxFenceRecord>> {
        let fence = match remote_manifest {
            Some(rm) if rm.owner.is_some() => rm.owner.clone(),
            Some(_) => store.get(&Self::fence_key(sandbox_id))?.map(|b| serde_json::from_slice(&b)).transpose()?,
            None => Self::read_fence(sandbox_id, store)?,
        };
        let Some(exp) = expected_epoch else {
            if fence.is_some() || remote_manifest.and_then(|rm| rm.lease_epoch).is_some() {
                return Err(SandboxError::fenced("managed sandbox requires an owner epoch"));
            }
            return Ok(None);
        };
        if fence.is_none() && remote_manifest.is_none() && require_existing_fence {
            return Err(SandboxError::fenced(format!(
                "sandbox '{sandbox_id}' remote manifest and lease fence are missing (deleted remotely); refusing to push at epoch {exp}"
            )));
        }
        if let Some(ref f) = fence && f.lease_epoch != exp {
            return Err(SandboxError::fenced(format!(
                "sandbox '{sandbox_id}' lease epoch {exp} does not match epoch {} owned by node '{}'", f.lease_epoch, f.node_id
            )));
        }
        if let Some(rm_epoch) = remote_manifest.and_then(|rm| rm.lease_epoch) && rm_epoch > exp {
            return Err(SandboxError::fenced(format!("sandbox '{sandbox_id}' lease epoch {exp} is fenced by remote manifest epoch {rm_epoch}")));
        }
        Ok(fence)
    }

    pub fn register_alias(alias: &str, sandbox_id: &str, store: &dyn ObjectStore) -> Result<()> {
        store.put(&Self::alias_key(alias), sandbox_id.as_bytes(), Some("text/plain"))?;
        Ok(())
    }
    pub fn unregister_alias(alias: &str, store: &dyn ObjectStore) -> Result<()> { store.delete(&Self::alias_key(alias)) }

    pub fn resolve_remote_alias(alias_or_id: &str, store: &dyn ObjectStore) -> Result<Option<String>> {
        if Self::fetch_remote_manifest(alias_or_id, store)?.is_some() { return Ok(Some(alias_or_id.to_string())); }
        if let Some(bytes) = store.get(&Self::alias_key(alias_or_id))? {
            let id = String::from_utf8_lossy(&bytes).trim().to_string();
            if !id.is_empty() && Self::fetch_remote_manifest(&id, store)?.is_some() { return Ok(Some(id)); }
        }
        Ok(None)
    }

    pub fn list_remote_configs(store: &dyn ObjectStore) -> Result<Vec<SandboxConfig>> {
        Ok(Self::list_remote_configs_with_revision(store)?.into_iter().map(|(c, _)| c).collect())
    }

    pub fn list_remote_configs_with_revision(store: &dyn ObjectStore) -> Result<Vec<(SandboxConfig, u64)>> {
        let ids: Vec<String> = store.list_prefixes("sandboxes/", "/")?.into_iter().filter_map(|p| {
            let id = p.strip_prefix("sandboxes/")?.strip_suffix('/')?;
            (!id.is_empty() && id != "_names" && !id.contains('/')).then(|| id.to_string())
        }).collect();
        let out = Mutex::new(Vec::with_capacity(ids.len()));
        run_parallel_bounded(&ids, 8, |id| {
            let Some(manifest) = Self::fetch_remote_manifest(id, store)? else { return Ok(()) };
            let key = if manifest.immutable_objects { Self::blob(id, "config", &manifest.config_sha256) } else { Self::config_key(id) };
            let raw = store.get(&key)?.ok_or_else(|| SandboxError::obj_store(format!("missing committed config for {id}")))?;
            let cfg = serde_json::from_slice::<SandboxConfig>(&raw)?;
            validate_remote_config(id, &cfg)?;
            lock_unpoisoned(&out).push((cfg, manifest.revision));
            Ok(())
        })?;
        let mut out = out.into_inner().unwrap_or_else(|e| e.into_inner());
        out.sort_by_key(|(a, _)| a.created_at);
        Ok(out)
    }

    fn fetch_remote_manifest_with_etag(sandbox_id: &str, store: &dyn ObjectStore) -> Result<(Option<WorkspaceManifest>, Option<String>)> {
        let Some((bytes, etag)) = store.get_with_etag(&Self::manifest_key(sandbox_id))? else { return Ok((None, None)); };
        let manifest = match serde_json::from_slice::<WorkspaceManifest>(&bytes) {
            Ok(m) => m,
            Err(orig_err) => {
                if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes)
                    && doc.get("revision").is_none() && doc.get("owner").is_some()
                { return Ok((None, etag)); }
                return Err(orig_err.into());
            }
        };
        if manifest.sandbox_id != sandbox_id {
            return Err(SandboxError::obj_store(format!("remote manifest sandbox_id '{}' does not match expected '{sandbox_id}'", manifest.sandbox_id)));
        }
        Ok((Some(manifest), etag))
    }

    pub fn fetch_remote_manifest(sandbox_id: &str, store: &dyn ObjectStore) -> Result<Option<WorkspaceManifest>> {
        Ok(Self::fetch_remote_manifest_with_etag(sandbox_id, store)?.0)
    }
    pub fn load_local_sync_state(layout: &SandboxLayout) -> Option<LocalSyncState> {
        serde_json::from_str(&fs::read_to_string(layout.sync_state_path()).ok()?).ok()
    }

    fn write_sync_meta_sidecar(layout: &SandboxLayout, synced_revision: u64, m: &fs::Metadata) {
        let sidecar = LocalSyncMeta { synced_revision, state_size: m.len(), state_mtime_sec: m.mtime(), state_mtime_nsec: m.mtime_nsec() };
        if let Ok(bytes) = serde_json::to_vec(&sidecar) { let _ = atomic_write_file(&layout.sync_meta_path(), &bytes, None, false); }
    }

    /// O(1) sync revision lookup using `.sync_meta.json` sidecar validated against `.sync_state.json`.
    pub fn load_local_sync_revision(layout: &SandboxLayout) -> Option<u64> {
        let state_path = layout.sync_state_path();
        let m = fs::symlink_metadata(&state_path).ok()?;
        if let Ok(raw) = fs::read_to_string(layout.sync_meta_path())
            && let Ok(meta) = serde_json::from_str::<LocalSyncMeta>(&raw)
            && meta.state_size == m.len() && meta.state_mtime_sec == m.mtime() && meta.state_mtime_nsec == m.mtime_nsec()
        {
            return Some(meta.synced_revision);
        }
        let rev = Self::fast_probe_sync_revision(&state_path).or_else(|| Self::load_local_sync_state(layout).map(|s| s.synced_revision))?;
        Self::write_sync_meta_sidecar(layout, rev, &m);
        Some(rev)
    }

    fn fast_probe_sync_revision(state_path: &Path) -> Option<u64> {
        let mut head = [0u8; 128];
        let n = fs::File::open(state_path).ok()?.read(&mut head).ok()?;
        let after = std::str::from_utf8(&head[..n]).ok()?.trim_start().strip_prefix('{')?.trim_start()
            .strip_prefix("\"synced_revision\"")?.trim_start().strip_prefix(':')?.trim_start();
        let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        (digits > 0 && matches!(after.as_bytes().get(digits), Some(b',' | b'}' | b' ' | b'\n' | b'\r' | b'\t')))
            .then(|| after[..digits].parse::<u64>().ok()).flatten()
    }

    fn save_local_sync_state(layout: &SandboxLayout, state: &LocalSyncState) -> Result<()> {
        let state_path = layout.sync_state_path();
        atomic_write_file(&state_path, &serde_json::to_vec(state)?, None, false)?;
        if let Ok(m) = fs::symlink_metadata(&state_path) { Self::write_sync_meta_sidecar(layout, state.synced_revision, &m); }
        Ok(())
    }

    pub fn scan_local_workspace(layout: &SandboxLayout, prev_cache: Option<&BTreeMap<String, CachedFileStat>>) -> Result<(BTreeMap<String, ManifestEntry>, BTreeMap<String, CachedFileStat>)> {
        let scan = scan_ws_dir(&layout.workspace_dir(), prev_cache, layout.encrypted_index_path().is_file(), None)?;
        Ok((scan.entries, scan.file_cache))
    }

    pub fn push(layout: &SandboxLayout, store: &dyn ObjectStore, force: bool, dek: Option<&Dek>) -> Result<SyncTransferSummary> {
        Self::push_with_fence(layout, store, force, dek, None)
    }

    pub fn push_with_fence(layout: &SandboxLayout, store: &dyn ObjectStore, force: bool, dek: Option<&Dek>, expected_epoch: Option<u64>) -> Result<SyncTransferSummary> {
        let span = tracing::info_span!("rsandbox.sync.push", sandbox_id = %layout.id, lease_epoch = expected_epoch, backend = %store.backend_kind());
        let _enter = span.enter();
        observe_sync_op("push", store.backend_kind(), std::time::Instant::now(), Self::push_with_fence_inner(layout, store, force, dek, expected_epoch))
    }

    fn upgrade_legacy_objects(layout: &SandboxLayout, previous: &WorkspaceManifest, dek: Option<&Dek>, base_tag: Option<&str>, store: &dyn ObjectStore) -> Result<()> {
        let (entries, _) = extract_manifest_payload(previous, dek)?;
        let mut objects = vec![(Self::config_key(&layout.id), Self::blob(&layout.id, "config", &previous.config_sha256), Some(previous.config_sha256.clone()))];
        for (name, entry) in entries {
            if let ManifestEntry::File { sha256, .. } = entry {
                objects.push((Self::workspace_file_key(&layout.id, &name), Self::blob(&layout.id, "files", &sha256), Some(sha256)));
            }
        }
        if let Some(sha) = &previous.sealed_bins_sha256 { objects.push((Self::sealed_bins_key(&layout.id), Self::blob(&layout.id, "sealed", sha), None)); }
        if let Some(sha) = &previous.upper_sha256 {
            let key = if previous.encrypted { Self::upper_enc_key(&layout.id) } else { Self::upper_key(&layout.id) };
            objects.push((key, Self::blob(&layout.id, "upper", sha), None));
        }
        run_parallel_bounded(&objects, 8, |(old, new, expected)| {
            let tmp = tempfile::NamedTempFile::new_in(&layout.root)?;
            if !store.get_to_file(old, tmp.path())? || (expected.is_some() && Some(sha256_file(tmp.path())?) != *expected) {
                return Err(SandboxError::obj_store(format!("could not preserve legacy object {old}")));
            }
            store.put_file_with_sha256(new, tmp.path(), expected.as_deref())?;
            Ok(())
        })?;
        let mut upgraded = previous.clone();
        upgraded.immutable_objects = true;
        ignore_conflict(store.put_conditional(&Self::manifest_key(&layout.id), &serde_json::to_vec_pretty(&upgraded)?, base_tag).map(|_| ()))
    }

    fn push_with_fence_inner(layout: &SandboxLayout, store: &dyn ObjectStore, force: bool, dek: Option<&Dek>, expected_epoch: Option<u64>) -> Result<SyncTransferSummary> {
        crate::storage::encrypted_ws::recover_flush(layout)?;
        let cfg = layout.load_config()?;
        let is_encrypted = cfg.encryption.is_some();
        if is_encrypted && dek.is_none() {
            return Err(SandboxError::crypto_key(format!("sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY to sync", layout.id)));
        }

        let (publish_key, local_state, mut settled_state) = (Self::manifest_key(&layout.id), Self::load_local_sync_state(layout), None);
        for _ in 0..8 {
            let (remote_manifest, base_tag) = Self::fetch_remote_manifest_with_etag(&layout.id, store)?;
            let current_owner = Self::check_fence(&layout.id, expected_epoch, remote_manifest.as_ref(), store, local_state.is_some())?;
            if remote_manifest.as_ref().is_some_and(|m| m.volume_write.is_some()) {
                ignore_conflict(super::volume_write::settle(&layout.id, store))?;
                continue;
            }
            if let Some(pending) = remote_manifest.as_ref().filter(|m| m.mirror_pending) {
                ignore_conflict(Self::finish_mirror(&layout.id, pending, None, None, dek, base_tag.as_deref(), store))?;
                continue;
            }
            if let Some(previous) = remote_manifest.as_ref().filter(|m| !m.immutable_objects) {
                Self::upgrade_legacy_objects(layout, previous, dek, base_tag.as_deref(), store)?;
                continue;
            }
            settled_state = Some((base_tag, remote_manifest, current_owner));
            break;
        }
        let (base_tag, remote_manifest, mut current_owner) = settled_state
            .ok_or_else(|| SandboxError::conflict(format!("push for sandbox '{}' exceeded remote state settlement retry limit", layout.id)))?;
        let had_initial_fence = current_owner.is_some();

        let base_revision = match (&local_state, &remote_manifest) {
            (Some(ls), Some(rm)) => {
                if rm.revision > ls.synced_revision && !force {
                    return Err(SandboxError::conflict(format!(
                        "remote sandbox '{}' is at revision {} while local cache is at revision {} (run `rsandbox sync pull` or pass --force)",
                        layout.id, rm.revision, ls.synced_revision
                    )));
                }
                rm.revision.max(ls.synced_revision)
            }
            (None, Some(rm)) => {
                if !force {
                    return Err(SandboxError::conflict(format!(
                        "remote sandbox '{}' already exists at revision {} with uninitialized local sync state (pass --force to overwrite)",
                        layout.id, rm.revision
                    )));
                }
                rm.revision
            }
            (Some(ls), None) => ls.synced_revision,
            (None, None) => 0,
        };

        let (prev_entries, prev_enc_index) = match (&remote_manifest, &local_state) {
            (Some(rm), _) => { let (e, idx) = extract_manifest_payload(rm, dek)?; (Some(e), idx) }
            (None, Some(ls)) => { let (e, idx) = extract_manifest_payload(&ls.manifest, dek)?; (Some(e), idx) }
            (None, None) => (None, None),
        };
        let snap = capture_local_snapshot(layout, local_state.as_ref().map(|s| &s.file_cache), dek, true)?;
        let (to_upload, to_delete) = diff_manifest_entries(&snap.entries, prev_entries.as_ref());
        let meta_changed = remote_manifest.as_ref().is_none_or(|rm| {
            rm.config_sha256 != snap.config_sha256 || rm.sealed_bins_sha256 != snap.sealed_bins_sha256
                || rm.upper_sha256 != snap.upper_sha256 || prev_entries.as_ref() != Some(&snap.entries)
                || prev_enc_index != snap.encrypted_index
        });
        let upgrading = !remote_manifest.as_ref().is_some_and(|m| m.immutable_objects);

        if !upgrading && !meta_changed && to_upload.is_empty() && to_delete.is_empty() {
            if let Some(rm) = remote_manifest.as_ref() && (local_state.as_ref().map(|s| s.synced_revision) != Some(base_revision) || snap.rehashed_any) {
                let mut lm = rm.clone();
                lm.mirror_pending = false;
                Self::save_local_sync_state(layout, &LocalSyncState { synced_revision: base_revision, manifest: lm, file_cache: snap.file_cache })?;
            }
            return Ok(SyncTransferSummary::noop(&layout.id, base_revision));
        }

        let prev_shas: HashSet<&str> = if upgrading { HashSet::new() } else {
            prev_entries.as_ref().map(|m| m.values().filter_map(|e| match e { ManifestEntry::File { sha256, .. } => Some(sha256.as_str()), _ => None }).collect()).unwrap_or_default()
        };
        let mut seen_shas = HashSet::new();
        let objects: Vec<(&String, &String)> = snap.entries.iter().filter_map(|(rel, e)| match e {
            ManifestEntry::File { sha256, .. } if !prev_shas.contains(sha256.as_str()) && seen_shas.insert(sha256.as_str()) => Some((rel, sha256)),
            _ => None,
        }).collect();

        let (staged_temps, staged_blobs): (Mutex<Vec<tempfile::NamedTempFile>>, Mutex<StagedBlobMap>) = (Mutex::new(Vec::new()), Mutex::new(HashMap::new()));
        run_parallel_bounded(&objects, 8, |(rel, sha)| {
            let mut file = tempfile::NamedTempFile::new_in(&layout.root)?;
            let (_, actual_sha) = copy_file_and_sha256(&layout.workspace_dir().join(rel), file.as_file_mut())?;
            file.as_file_mut().flush()?;
            if actual_sha != **sha { return Err(SandboxError::conflict("workspace changed during upload")); }
            store.put_file_with_sha256(&Self::blob(&layout.id, "files", sha), file.path(), Some(sha.as_str()))?;
            let path = file.path().to_path_buf();
            lock_unpoisoned(&staged_temps).push(file);
            lock_unpoisoned(&staged_blobs).insert(("files".into(), (*sha).clone()), (path, Some((*sha).clone())));
            Ok(())
        })?;
        {
            let mut sb = lock_unpoisoned(&staged_blobs);
            for rel in &to_upload {
                if let Some(ManifestEntry::File { sha256, .. }) = snap.entries.get(rel) {
                    sb.entry(("files".into(), sha256.clone())).or_insert_with(|| (layout.workspace_dir().join(rel), Some(sha256.clone())));
                }
            }
        }
        let prev_immutable = remote_manifest.as_ref().filter(|rm| rm.immutable_objects);
        if !prev_immutable.is_some_and(|rm| rm.config_sha256 == snap.config_sha256) {
            store.put(&Self::blob(&layout.id, "config", &snap.config_sha256), &snap.cfg_bytes, Some("application/json"))?;
        }
        for (category, digest, dir) in [("sealed", &snap.sealed_bins_sha256, layout.sealed_bins_dir()), ("upper", &snap.upper_sha256, layout.upper_dir())] {
            if let Some(sha) = digest {
                let key = Self::blob(&layout.id, category, sha);
                if store.head(&key)?.is_none() {
                    if category == "upper" && is_encrypted {
                        store.put_file_with_sha256(&key, &layout.upper_enc_path(), Some(sha.as_str()))?;
                        lock_unpoisoned(&staged_blobs).insert((category.into(), sha.clone()), (layout.upper_enc_path(), Some(sha.clone())));
                    } else {
                        let archive = tempfile::NamedTempFile::new_in(&layout.root)?;
                        let tar_sha = pack_dir_targz_with_sha256(&dir, archive.path())?;
                        store.put_file_with_sha256(&key, archive.path(), Some(&tar_sha))?;
                        let path = archive.path().to_path_buf();
                        lock_unpoisoned(&staged_temps).push(archive);
                        lock_unpoisoned(&staged_blobs).insert((category.into(), sha.clone()), (path, Some(tar_sha)));
                    }
                } else if category == "upper" && is_encrypted && layout.upper_enc_path().is_file() {
                    lock_unpoisoned(&staged_blobs).insert((category.into(), sha.clone()), (layout.upper_enc_path(), Some(sha.clone())));
                }
            }
        }

        // Phase 2: Re-verify storage fence right before committing `workspace_manifest.json`
        if expected_epoch.is_some() {
            let latest_rm = Self::fetch_remote_manifest(&layout.id, store)?;
            current_owner = Self::check_fence(&layout.id, expected_epoch, latest_rm.as_ref(), store, local_state.is_some() || had_initial_fence)?;
            if let Some(rm) = latest_rm && rm.revision > base_revision && !force {
                return Err(SandboxError::conflict(format!("remote sandbox '{}' advanced to revision {} during push (base={base_revision})", layout.id, rm.revision)));
            }
        }

        let next_rev = base_revision + 1;
        let (ciphertext_manifest_b64, plain_entries) = if is_encrypted {
            let ct = seal_json(dek.unwrap(), &manifest_domain_aad(&layout.id, next_rev), &SealedManifestPayload { entries: snap.entries, encrypted_index: snap.encrypted_index })?;
            (Some(base64::engine::general_purpose::STANDARD.encode(ct)), BTreeMap::new())
        } else { (None, snap.entries) };

        let new_manifest = WorkspaceManifest {
            sandbox_id: layout.id.clone(), revision: next_rev, lease_epoch: expected_epoch, updated_at: Utc::now(),
            immutable_objects: true, mirror_pending: true, volume_write: None, owner: current_owner,
            config_sha256: snap.config_sha256, sealed_bins_sha256: snap.sealed_bins_sha256, upper_sha256: snap.upper_sha256,
            encrypted: is_encrypted, ciphertext_manifest_b64, entries: plain_entries,
        };
        let committed = store.put_conditional(&publish_key, &serde_json::to_vec_pretty(&new_manifest)?, base_tag.as_deref())?;
        let mut local_manifest = new_manifest.clone();
        local_manifest.mirror_pending = false;
        Self::save_local_sync_state(layout, &LocalSyncState { synced_revision: next_rev, manifest: local_manifest, file_cache: snap.file_cache })?;

        let local_blob_map = staged_blobs.into_inner().unwrap_or_else(|e| e.into_inner());
        let local_ctx = LocalMirrorContext {
            layout, cfg_bytes: &snap.cfg_bytes, alias: snap.cfg.name.as_deref(), staged_blobs: &local_blob_map,
            prev_config_sha256: prev_immutable.map(|rm| rm.config_sha256.as_str()),
            prev_sealed_sha256: prev_immutable.and_then(|rm| rm.sealed_bins_sha256.as_deref()),
            prev_upper_sha256: prev_immutable.and_then(|rm| rm.upper_sha256.as_deref()),
            prev_has_sealed: remote_manifest.as_ref().is_some_and(|rm| rm.sealed_bins_sha256.is_some()),
            prev_has_upper: remote_manifest.as_ref().is_some_and(|rm| rm.upper_sha256.is_some()),
        };
        let mirror_res = Self::finish_mirror(&layout.id, &new_manifest, Some((&to_upload, &to_delete)), Some(&local_ctx), dek, committed.etag.as_deref(), store);
        drop(staged_temps);
        mirror_res?;
        Ok(SyncTransferSummary::new(&layout.id, next_rev, to_upload.len(), to_delete.len(), 0))
    }

    fn finish_mirror(
        expected_id: &str, manifest: &WorkspaceManifest, delta: Option<(&[String], &[String])>,
        local_ctx: Option<&LocalMirrorContext<'_>>, dek: Option<&Dek>, tag: Option<&str>, store: &dyn ObjectStore,
    ) -> Result<()> {
        if manifest.sandbox_id != expected_id {
            return Err(SandboxError::obj_store(format!("manifest sandbox_id '{}' does not match expected '{expected_id}'", manifest.sandbox_id)));
        }
        let (id, key, expected) = (expected_id, Self::manifest_key(expected_id), tag.ok_or_else(|| SandboxError::obj_store("missing manifest ETag"))?);
        let current = || -> Result<()> {
            if Self::etag(&key, store)?.as_deref() != Some(expected) { return Err(SandboxError::conflict("manifest changed while publishing public paths")); }
            Ok(())
        };
        let (entries, _) = extract_manifest_payload(manifest, dek)?;
        let prefix = format!("sandboxes/{id}/workspace/");
        let (uploads, deletes) = match delta {
            Some((up, del)) => (up.to_vec(), del.to_vec()),
            None => (
                entries.iter().filter_map(|(r, e)| matches!(e, ManifestEntry::File { .. }).then_some(r.clone())).collect(),
                store.list(&prefix)?.into_iter().filter_map(|o| {
                    let rel = o.key.strip_prefix(&prefix)?;
                    (!matches!(entries.get(rel), Some(ManifestEntry::File { .. }))).then(|| rel.to_owned())
                }).collect(),
            ),
        };
        let cond_delete_cache = OnceLock::new();
        let remove = |dst: &str| -> Result<()> {
            let existing = Self::etag(dst, store)?;
            current()?;
            if let Some(etag) = existing {
                if *cond_delete_cache.get_or_init(|| store.supports_conditional_delete().unwrap_or(false)) {
                    if let Err(e) = store.delete_conditional(dst, &etag) {
                        if e.code == ErrorCode::SyncConflict { current()?; if Self::etag(dst, store)?.is_none() { return Ok(()); } }
                        return Err(e);
                    }
                } else { current()?; store.delete(dst)?; }
            }
            Ok(())
        };
        let copy = |category: &str, digest: &str, dst: &str| -> Result<()> {
            let exact_file_sha = category == "files" || category == "config" || (category == "upper" && manifest.encrypted);
            let existing = Self::etag(dst, store)?;
            if delta.is_none() && exact_file_sha && existing.as_deref().is_some_and(|e| e.len() == 64 && e.eq_ignore_ascii_case(digest)) { return Ok(()); }
            let put_res = if let Some(lctx) = local_ctx
                && let Some((local_path, known_sha)) = lctx.staged_blobs.get(&(category.to_string(), digest.to_string())) && local_path.is_file()
            {
                current()?;
                store.put_file_conditional_with_sha256(dst, local_path, existing.as_deref(), known_sha.as_deref())
            } else {
                let file = match local_ctx { Some(l) => tempfile::NamedTempFile::new_in(&l.layout.root)?, None => tempfile::NamedTempFile::new()? };
                if !store.get_to_file(&Self::blob(id, category, digest), file.path())? {
                    return Err(SandboxError::obj_store(format!("missing {category} object {digest}")));
                }
                let verified_sha = if exact_file_sha {
                    let actual = sha256_file(file.path())?;
                    if actual != digest { return Err(SandboxError::obj_store(format!("{category} object checksum mismatch for {digest}: got {actual}"))); }
                    Some(actual)
                } else { None };
                current()?;
                store.put_file_conditional_with_sha256(dst, file.path(), existing.as_deref(), verified_sha.as_deref())
            };
            if let Err(e) = put_res {
                if e.code == ErrorCode::SyncConflict {
                    current()?;
                    if exact_file_sha {
                        let tmp = tempfile::NamedTempFile::new()?;
                        if store.get_to_file(dst, tmp.path())? && sha256_file(tmp.path())? == digest { return Ok(()); }
                    }
                }
                return Err(e);
            }
            Ok(())
        };
        run_parallel_bounded(&deletes, 8, |rel| remove(&Self::workspace_file_key(id, rel)))?;
        run_parallel_bounded(&uploads, 8, |rel| {
            if let Some(ManifestEntry::File { sha256, .. }) = entries.get(rel) { copy("files", sha256, &Self::workspace_file_key(id, rel))?; }
            Ok(())
        })?;
        if let Some(lctx) = local_ctx {
            if lctx.prev_config_sha256 != Some(manifest.config_sha256.as_str()) {
                let cfg_dst = Self::config_key(id);
                let existing = Self::etag(&cfg_dst, store)?;
                current()?;
                if let Err(e) = store.put_conditional(&cfg_dst, lctx.cfg_bytes, existing.as_deref())
                    && (e.code != ErrorCode::SyncConflict || { current()?; store.get(&cfg_dst)?.as_deref() != Some(lctx.cfg_bytes) })
                { return Err(e); }
                if let Some(alias) = lctx.alias { crate::image::validate_identifier(alias, "sandbox name")?; Self::register_alias(alias, id, store)?; }
            }
        } else {
            copy("config", &manifest.config_sha256, &Self::config_key(id))?;
            if let Some(raw) = store.get(&Self::blob(id, "config", &manifest.config_sha256))? {
                let cfg: SandboxConfig = serde_json::from_slice(&raw)?;
                validate_remote_config(id, &cfg)?;
                if let Some(alias) = cfg.name { Self::register_alias(&alias, id, store)?; }
            }
        }
        for (category, sha, dst, prev_sha, prev_present) in [
            ("sealed", &manifest.sealed_bins_sha256, Self::sealed_bins_key(id), local_ctx.and_then(|l| l.prev_sealed_sha256), local_ctx.is_none_or(|l| l.prev_has_sealed)),
            ("upper", &manifest.upper_sha256, if manifest.encrypted { Self::upper_enc_key(id) } else { Self::upper_key(id) }, local_ctx.and_then(|l| l.prev_upper_sha256), local_ctx.is_none_or(|l| l.prev_has_upper)),
        ] {
            if let Some(hash) = sha { if prev_sha != Some(hash.as_str()) { copy(category, hash, &dst)?; } }
            else if prev_present || delta.is_none() { remove(&dst)?; }
        }
        let mut done = manifest.clone();
        done.mirror_pending = false;
        store.put_conditional(&key, &serde_json::to_vec_pretty(&done)?, Some(expected))?;
        Ok(())
    }

    pub fn pull_if_needed(ctx: &AppContext, sandbox_id: &str, store: &dyn ObjectStore, force: bool, master_kek: Option<&Kek>) -> Result<Option<SyncTransferSummary>> {
        let span = tracing::info_span!("rsandbox.sync.pull", sandbox_id = %sandbox_id, backend = %store.backend_kind());
        let _enter = span.enter();
        observe_sync_op("pull", store.backend_kind(), std::time::Instant::now(), Self::pull_if_needed_inner(ctx, sandbox_id, store, force, master_kek))
    }

    fn pull_if_needed_inner(ctx: &AppContext, sandbox_id: &str, store: &dyn ObjectStore, force: bool, master_kek: Option<&Kek>) -> Result<Option<SyncTransferSummary>> {
        let Some(remote_manifest) = Self::fetch_remote_manifest(sandbox_id, store)? else { return Ok(None) };
        let layout = SandboxLayout::new(ctx, sandbox_id);
        crate::storage::encrypted_ws::recover_flush(&layout)?;
        let local_state = Self::load_local_sync_state(&layout);
        if let Some(ls) = &local_state && layout.config_path().is_file() && ls.synced_revision >= remote_manifest.revision && !force {
            return Ok(Some(SyncTransferSummary::noop(sandbox_id, ls.synced_revision)));
        }

        let cfg_key = if remote_manifest.immutable_objects { Self::blob(sandbox_id, "config", &remote_manifest.config_sha256) } else { Self::config_key(sandbox_id) };
        let cfg_bytes = store.get(&cfg_key)?.ok_or_else(|| SandboxError::obj_store(format!("remote config.json missing for sandbox '{sandbox_id}'")))?;
        if hex::encode(Sha256::digest(&cfg_bytes)) != remote_manifest.config_sha256 { return Err(SandboxError::obj_store("config checksum mismatch")); }
        let cfg: SandboxConfig = serde_json::from_slice(&cfg_bytes)?;
        validate_remote_config(sandbox_id, &cfg)?;
        if remote_manifest.encrypted != cfg.encryption.is_some() {
            return Err(SandboxError::crypto_auth(format!(
                "remote manifest encryption flag ({}) conflicts with sandbox config encryption ({}) for '{sandbox_id}'",
                remote_manifest.encrypted, cfg.encryption.is_some()
            )));
        }
        if layout.config_path().is_file() && layout.load_config().is_ok_and(|lc| lc.encryption.is_some()) && !remote_manifest.encrypted {
            return Err(SandboxError::crypto_auth(format!("refusing to downgrade encrypted local sandbox '{sandbox_id}' to unencrypted remote state")));
        }

        let dek_opt = cfg.encryption.as_ref().map(|enc_cfg| {
            let kek = master_kek.ok_or_else(|| SandboxError::crypto_key(format!("sandbox '{sandbox_id}' is encrypted: provide --key-file or RSANDBOX_MASTER_KEY")))?;
            Dek::unwrap(enc_cfg, kek, sandbox_id)
        }).transpose()?;

        let (existing_entries, local_sealed_sha, local_upper_sha) = if layout.config_path().is_file() {
            let local_snap = capture_local_snapshot(&layout, local_state.as_ref().map(|s| &s.file_cache), dek_opt.as_ref(), false)?;
            if let Some(ls) = &local_state && !force {
                let (prev_entries, prev_enc_idx) = extract_manifest_payload(&ls.manifest, dek_opt.as_ref())?;
                if !snapshot_matches_manifest(&local_snap, &ls.manifest, &prev_entries, &prev_enc_idx) {
                    return Err(SandboxError::conflict(format!(
                        "sandbox '{sandbox_id}' has unsynced local modifications while remote is at revision {} (pass --force to discard local edits)", remote_manifest.revision
                    )));
                }
            }
            (local_snap.entries, local_snap.sealed_bins_sha256, local_snap.upper_sha256)
        } else { (BTreeMap::new(), None, None) };

        let (target_entries, target_enc_index) = extract_manifest_payload(&remote_manifest, dek_opt.as_ref())?;
        layout.ensure_dirs()?;

        let prev_cfg_opt = layout.load_config().ok();
        let (_, base_rootfs) = ImageManager::resolve_generation(ctx, &cfg.image, cfg.image_digest.as_deref(), Some(store))?;
        let cmd_base_stale = prev_cfg_opt.as_ref().is_some_and(|p| {
            p.allow_cmds != cfg.allow_cmds || p.image != cfg.image || p.image_digest != cfg.image_digest || p.env.get("PATH") != cfg.env.get("PATH")
        });
        if let Some(allow_cmds) = &cfg.allow_cmds {
            if !layout.cmd_base_dir().is_dir() || cmd_base_stale {
                let extra_dirs = cfg.env.get("PATH").map(|p| safe_readonly_path_dirs(p)).unwrap_or_default();
                build_filtered_command_rootfs_with_extra_dirs(&base_rootfs, allow_cmds, &extra_dirs, &layout.cmd_base_dir())?;
            }
        } else if layout.cmd_base_dir().exists() { let _ = force_remove_dir_all(&layout.cmd_base_dir()); }

        // Phase 1: Stage & integrity-verify `sealed` / `upper` layers BEFORE touching live files.
        let mut staged_layers = Vec::new();
        for (category, digest, actual_local, local, legacy_key) in [
            ("sealed", &remote_manifest.sealed_bins_sha256, local_sealed_sha.as_ref(), layout.sealed_bins_dir(), Self::sealed_bins_key(sandbox_id)),
            ("upper", &remote_manifest.upper_sha256, local_upper_sha.as_ref(),
                if remote_manifest.encrypted { layout.upper_enc_path() } else { layout.upper_dir() },
                if remote_manifest.encrypted { Self::upper_enc_key(sandbox_id) } else { Self::upper_key(sandbox_id) }),
        ] {
            if digest.as_ref() == actual_local && (digest.is_none() || local.exists()) { continue; }
            staged_layers.push(stage_remote_layer(&layout, sandbox_id, category, digest.as_deref(), local, legacy_key, remote_manifest.immutable_objects, remote_manifest.encrypted, store)?);
        }

        // Enforce `storage_quota_bytes` BEFORE mutating local workspace or swapping staged layers.
        if cfg.limits.storage_quota_bytes > 0 {
            let ws_bytes = target_entries.values().filter_map(|e| match e { ManifestEntry::File { size, .. } => Some(*size), _ => None }).fold(0u64, u64::saturating_add);
            let upper_bytes = if let Some(ul) = staged_layers.iter().find(|l| l.local == layout.upper_dir() || l.local == layout.upper_enc_path()) {
                if ul.remove_if_none { 0 } else if ul.is_file { fs::symlink_metadata(&ul.next).map(|m| m.len()).unwrap_or(0) } else { crate::image::count_tree_stats(&ul.next).1 }
            } else if remote_manifest.encrypted { fs::symlink_metadata(layout.upper_enc_path()).map(|m| m.len()).unwrap_or(0) }
            else { crate::image::count_tree_stats(&layout.upper_dir()).1 };
            let total_pull = ws_bytes.saturating_add(upper_bytes).saturating_add(cfg.keychain_storage_bytes());
            if total_pull > cfg.limits.storage_quota_bytes {
                return Err(SandboxError::quota(format!("remote sandbox '{sandbox_id}' size ({total_pull} bytes) exceeds storage quota ({} bytes)", cfg.limits.storage_quota_bytes)));
            }
        }

        // Phase 2: Download & SHA-256-verify all workspace blobs before mutating local workspace.
        let (downloaded, new_cache) = materialize_entries(
            &layout.workspace_dir(), &target_entries, &existing_entries, remote_manifest.encrypted,
            |rel, sha| if remote_manifest.immutable_objects { Self::blob(sandbox_id, "files", sha) } else { Self::workspace_file_key(sandbox_id, rel) }, store,
        )?;

        // Phase 3: Commit staged layers, config, encrypted index, and sync state atomically.
        let mut upper_or_sealed_changed = !staged_layers.is_empty();
        for layer in staged_layers {
            let is_plain_upper = !layer.is_file && layer.local == layout.upper_dir();
            if layer.is_file {
                if layer.remove_if_none { let _ = fs::remove_file(&layer.local); } else { fs::rename(&layer.next, &layer.local)?; }
            } else { swap_dir_atomic(&layer.next, &layer.local)?; }
            if is_plain_upper {
                if layout.work_dir().exists() { let _ = force_remove_dir_all(&layout.work_dir()); }
                fs::create_dir_all(layout.work_dir())?;
            }
            drop(layer.stage);
        }

        atomic_write_file(&layout.config_path(), &cfg_bytes, None, true)?;
        if let Some(alias) = &cfg.name {
            let _ = fs::create_dir_all(ctx.aliases_dir());
            let _ = atomic_write_file(&ctx.aliases_dir().join(alias), cfg.id.as_bytes(), None, false);
        }
        if let (Some(enc_idx), Some(dek)) = (&target_enc_index, &dek_opt) { save_encrypted_index(&layout, dek, enc_idx)?; }
        if prev_cfg_opt.as_ref().is_none_or(|p| p.image != cfg.image || p.image_digest != cfg.image_digest || p.allow_cmds != cfg.allow_cmds) {
            upper_or_sealed_changed = true;
        }
        if upper_or_sealed_changed && layout.vfs_rootfs_dir().exists() { force_remove_dir_all(&layout.vfs_rootfs_dir())?; }
        layout.invalidate_usage_cache();

        let rev = remote_manifest.revision;
        Self::save_local_sync_state(&layout, &LocalSyncState { synced_revision: rev, manifest: remote_manifest, file_cache: new_cache })?;
        Ok(Some(SyncTransferSummary::new(sandbox_id, rev, 0, 0, downloaded)))
    }

    pub fn status(layout: &SandboxLayout, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<SyncStatusReport> {
        let (local_cached, local_state, remote_manifest) = (layout.config_path().is_file(), Self::load_local_sync_state(layout), Self::fetch_remote_manifest(&layout.id, store)?);
        let encrypted = remote_manifest.as_ref().map(|m| m.encrypted).or_else(|| layout.load_config().ok().map(|c| c.encryption.is_some())).unwrap_or(false);
        let (mut pending_uploads, mut pending_deletes, mut pending_meta_change) = (Vec::new(), Vec::new(), remote_manifest.as_ref().is_some_and(|m| m.mirror_pending));
        if local_cached {
            let local_snap = capture_local_snapshot(layout, local_state.as_ref().map(|s| &s.file_cache), dek, false)?;
            if let Some(bm) = remote_manifest.as_ref().or_else(|| local_state.as_ref().map(|ls| &ls.manifest)) {
                let (base_entries, base_enc_idx) = extract_manifest_payload(bm, dek)?;
                (pending_uploads, pending_deletes) = diff_manifest_entries(&local_snap.entries, Some(&base_entries));
                if !snapshot_matches_manifest(&local_snap, bm, &base_entries, &base_enc_idx) { pending_meta_change = true; }
            } else {
                (pending_uploads, pending_deletes) = diff_manifest_entries(&local_snap.entries, None);
                pending_meta_change = true;
            }
        }
        let (local_revision, remote_revision) = (local_state.map(|s| s.synced_revision), remote_manifest.map(|m| m.revision));
        let in_sync = local_cached && local_revision.is_some() && local_revision == remote_revision
            && pending_uploads.is_empty() && pending_deletes.is_empty() && !pending_meta_change;
        Ok(SyncStatusReport {
            sandbox_id: layout.id.clone(), store_uri: format!("{}/sandboxes/{}", store.describe_uri(), layout.id),
            encrypted, local_cached, local_revision, remote_revision, pending_uploads, pending_deletes, pending_meta_change, in_sync,
        })
    }

    pub fn evict_local_cache(layout: &SandboxLayout, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<u64> {
        let st = Self::status(layout, store, dek)?;
        if !st.local_cached { return Ok(st.remote_revision.unwrap_or(0)); }
        if !st.in_sync {
            return Err(SandboxError::unsynced(format!(
                "refusing to evict sandbox '{}': local changes are not synced with remote object storage (run `rsandbox sync push` first)", layout.id
            )));
        }
        force_remove_dir_all(&layout.root)?;
        Ok(st.remote_revision.unwrap_or(0))
    }

    pub fn delete_remote_sandbox(sandbox_id: &str, alias: Option<&str>, store: &dyn ObjectStore) -> Result<usize> {
        let prefix = format!("sandboxes/{sandbox_id}/");
        let keys: Vec<String> = store.list(&prefix)?.into_iter().filter(|o| o.key.starts_with(&prefix)).map(|o| o.key).collect();
        let count = keys.len();
        run_parallel_bounded(&keys, 8, |key| store.delete(key))?;
        if let Some(a) = alias && Self::resolve_remote_alias(a, store)?.as_deref() == Some(sandbox_id) { Self::unregister_alias(a, store)?; }
        Ok(count)
    }

    pub fn push_snapshot(layout: &SandboxLayout, snap_name: &str, writable_rootfs: bool, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<()> {
        let (snap_dir, base_prefix) = (layout.snapshots_dir().join(snap_name), format!("sandboxes/{}/_snapshots/{snap_name}", layout.id));
        let snap_ws = snap_dir.join("workspace");
        let existing_keys: HashSet<String> = store.list(&format!("{base_prefix}/"))?.into_iter().map(|o| o.key).collect();
        let snap_enc_index = match dek {
            Some(d) if snap_dir.join(".encrypted_index.json").is_file() => Some(load_encrypted_index_at(&layout.id, &snap_dir.join(".encrypted_index.json"), d)?),
            _ => None,
        };
        let scan = scan_ws_dir(&snap_ws, None, dek.is_some(), snap_enc_index.as_ref())?;
        let upload_files: Vec<(String, String)> = scan.entries.iter().filter_map(|(rel, e)| match e {
            ManifestEntry::File { sha256, .. } => Some((rel.clone(), sha256.clone())), _ => None,
        }).collect();
        let mut written_keys: HashSet<String> = upload_files.iter().map(|(r, _)| format!("{base_prefix}/workspace/{r}")).collect();
        run_parallel_bounded(&upload_files, 8, |(rel, sha)| {
            store.put_file_with_sha256(&format!("{base_prefix}/workspace/{rel}"), &snap_ws.join(rel), Some(sha.as_str()))?;
            Ok(())
        })?;

        let keychain_sha256 = upload_optional_file(store, format!("{base_prefix}/keychain.db.b64"), &snap_dir.join("keychain.db.b64"), &mut written_keys)?;
        if let Some(d) = dek {
            let encrypted_index_sha256 = upload_optional_file(store, format!("{base_prefix}/encrypted_index.enc"), &snap_dir.join(".encrypted_index.json"), &mut written_keys)?;
            let upper_sha256 = if writable_rootfs { upload_optional_file(store, format!("{base_prefix}/upper.enc"), &snap_dir.join("upper.enc"), &mut written_keys)? } else { None };
            let snap_idx = SnapshotIndexV2 { format_version: 2, entries: scan.entries, encrypted_index_sha256, upper_sha256, keychain_sha256 };
            let (ct, k) = (seal_json(d, &snapshot_index_domain_aad(&layout.id, snap_name), &snap_idx)?, format!("{base_prefix}/entries.enc"));
            store.put(&k, &ct, Some("application/octet-stream"))?;
            written_keys.insert(k);
        } else {
            let upper_sha256 = if writable_rootfs && snap_dir.join("upper").is_dir() {
                let tmp = tempfile::NamedTempFile::new_in(layout.snapshots_dir())?;
                let (tar_sha, k) = (pack_dir_targz_with_sha256(&snap_dir.join("upper"), tmp.path())?, format!("{base_prefix}/upper.tar.gz"));
                store.put_file_with_sha256(&k, tmp.path(), Some(&tar_sha))?;
                written_keys.insert(k);
                Some(tar_sha)
            } else { None };
            let snap_idx = SnapshotIndexV2 { format_version: 2, entries: scan.entries, encrypted_index_sha256: None, upper_sha256, keychain_sha256 };
            let k = format!("{base_prefix}/entries.json");
            store.put(&k, &serde_json::to_vec_pretty(&snap_idx)?, Some("application/json"))?;
            written_keys.insert(k);
        }
        let meta_key = format!("{base_prefix}/meta.json");
        store.put(&meta_key, &fs::read(snap_dir.join("meta.json"))?, Some("application/json"))?;
        written_keys.insert(meta_key);

        let obsolete: Vec<String> = existing_keys.into_iter().filter(|k| !written_keys.contains(k)).collect();
        if !obsolete.is_empty() { let _ = run_parallel_bounded(&obsolete, 8, |k| store.delete(k)); }
        Ok(())
    }

    pub fn pull_snapshot_to_local(layout: &SandboxLayout, snap_name: &str, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<bool> {
        let base_prefix = format!("sandboxes/{}/_snapshots/{snap_name}", layout.id);
        let Some(meta_bytes) = store.get(&format!("{base_prefix}/meta.json"))? else { return Ok(false) };
        let stored_idx: StoredSnapshotIndex = if let Some(d) = dek {
            let enc = store.get(&format!("{base_prefix}/entries.enc"))?.ok_or_else(|| SandboxError::obj_store(format!("encrypted snapshot '{snap_name}' is missing entries.enc")))?;
            unseal_json(d, &snapshot_index_domain_aad(&layout.id, snap_name), &enc)?
        } else if store.head(&format!("{base_prefix}/entries.enc"))?.is_some() {
            return Err(SandboxError::crypto_key("encrypted snapshot requires master key"));
        } else {
            let raw = store.get(&format!("{base_prefix}/entries.json"))?.ok_or_else(|| SandboxError::obj_store(format!("snapshot '{snap_name}' is missing entries.json")))?;
            serde_json::from_slice(&raw)?
        };
        let (is_v2, entries, exp_enc_idx_sha, exp_upper_sha, exp_keychain_sha) = match stored_idx {
            StoredSnapshotIndex::V2(v2) => (true, v2.entries, v2.encrypted_index_sha256, v2.upper_sha256, v2.keychain_sha256),
            StoredSnapshotIndex::Legacy(entries) => (false, entries, None, None, None),
        };
        let snaps_root = layout.snapshots_dir();
        fs::create_dir_all(&snaps_root)?;
        let stage = tempfile::Builder::new().prefix(".rsbx_snap_pull_").tempdir_in(&snaps_root)?;
        let (stage_dir, snap_ws) = (stage.path(), stage.path().join("workspace"));
        fs::create_dir_all(&snap_ws)?;

        materialize_entries(&snap_ws, &entries, &BTreeMap::new(), dek.is_some(), |rel, _| format!("{base_prefix}/workspace/{rel}"), store)?;
        if dek.is_some() {
            if !is_v2 || exp_enc_idx_sha.is_some() {
                pull_verified_file(store, &format!("{base_prefix}/encrypted_index.enc"), &stage_dir.join(".encrypted_index.json"), exp_enc_idx_sha.as_deref(), true, &format!("encrypted snapshot '{snap_name}' encrypted_index.enc"))?;
            }
            if !is_v2 || exp_upper_sha.is_some() {
                pull_verified_file(store, &format!("{base_prefix}/upper.enc"), &stage_dir.join("upper.enc"), exp_upper_sha.as_deref(), false, &format!("snapshot '{snap_name}' upper.enc"))?;
            }
        } else if !is_v2 || exp_upper_sha.is_some() {
            let tmp_up = tempfile::NamedTempFile::new_in(&snaps_root)?;
            if pull_verified_file(store, &format!("{base_prefix}/upper.tar.gz"), tmp_up.path(), exp_upper_sha.as_deref(), false, &format!("snapshot '{snap_name}' upper.tar.gz"))? {
                let snap_up = stage_dir.join("upper");
                fs::create_dir_all(&snap_up)?;
                let _ = unpack_overlay_upper_targz(tmp_up.path(), &snap_up)?;
            }
        }
        if !is_v2 || exp_keychain_sha.is_some() {
            let kc_dst = stage_dir.join("keychain.db.b64");
            if pull_verified_file(store, &format!("{base_prefix}/keychain.db.b64"), &kc_dst, exp_keychain_sha.as_deref(), false, &format!("snapshot '{snap_name}' keychain.db.b64"))? {
                let _ = fs::set_permissions(&kc_dst, fs::Permissions::from_mode(0o600));
            }
        }
        atomic_write_file(&stage_dir.join("meta.json"), &meta_bytes, None, false)?;
        swap_tempdir_atomic(stage, &snaps_root.join(snap_name))?;
        Ok(true)
    }

    pub fn list_remote_snapshots(sandbox_id: &str, store: &dyn ObjectStore) -> Result<Vec<SnapshotMeta>> {
        let prefix = format!("sandboxes/{sandbox_id}/_snapshots/");
        let meta_keys: Vec<String> = store.list_prefixes(&prefix, "/")?.into_iter().filter_map(|p| {
            let name = p.strip_prefix(&prefix)?.strip_suffix('/')?;
            (!name.is_empty() && !name.contains('/')).then(|| format!("{prefix}{name}/meta.json"))
        }).collect();
        let out = Mutex::new(Vec::with_capacity(meta_keys.len()));
        run_parallel_bounded(&meta_keys, 8, |key| {
            if let Some(bytes) = store.get(key)? && let Ok(m) = serde_json::from_slice::<SnapshotMeta>(&bytes) { lock_unpoisoned(&out).push(m); }
            Ok(())
        })?;
        let mut out = out.into_inner().unwrap_or_else(|e| e.into_inner());
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn delete_remote_snapshot(sandbox_id: &str, snap_name: &str, store: &dyn ObjectStore) -> Result<bool> {
        let prefix = format!("sandboxes/{sandbox_id}/_snapshots/{snap_name}/");
        let keys: Vec<String> = store.list(&prefix)?.into_iter().filter(|o| o.key.starts_with(&prefix)).map(|o| o.key).collect();
        if keys.is_empty() { return Ok(false); }
        run_parallel_bounded(&keys, 8, |key| store.delete(key))?;
        Ok(true)
    }
}

struct StagedLayer { stage: tempfile::TempDir, next: PathBuf, local: PathBuf, is_file: bool, remove_if_none: bool }

#[allow(clippy::too_many_arguments)]
fn stage_remote_layer(
    layout: &SandboxLayout, sandbox_id: &str, category: &str, digest: Option<&str>, local: PathBuf,
    legacy_key: String, immutable_objects: bool, encrypted: bool, store: &dyn ObjectStore,
) -> Result<StagedLayer> {
    let encrypted_upper = category == "upper" && encrypted;
    let stage = tempfile::Builder::new().prefix(".rsbx_layer_pull_").tempdir_in(&layout.root)?;
    let next = stage.path().join("next");
    if !encrypted_upper { fs::create_dir(&next)?; }
    if let Some(hash) = digest {
        let key = if immutable_objects { SyncEngine::blob(sandbox_id, category, hash) } else { legacy_key };
        let archive = stage.path().join("archive");
        if !store.get_to_file(&key, &archive)? { return Err(SandboxError::obj_store(format!("manifest references missing object {key}"))); }
        if encrypted_upper {
            if sha256_file(&archive)? != hash { return Err(SandboxError::obj_store("upper layer checksum mismatch")); }
            fs::rename(archive, &next)?;
        } else {
            let skipped = if category == "upper" { unpack_overlay_upper_targz(&archive, &next)? } else { unpack_targz_to_dir(&archive, &next)?; Vec::new() };
            let unpacked_digest = compute_dir_tree_digest_with_whiteouts(&next, &skipped)?;
            if unpacked_digest.as_deref() != Some(hash) {
                return Err(SandboxError::obj_store(format!("{category} layer tree checksum mismatch: expected {hash}, got {}", unpacked_digest.as_deref().unwrap_or("<empty>"))));
            }
        }
    }
    Ok(StagedLayer { stage, next, local, is_file: encrypted_upper, remove_if_none: digest.is_none() })
}

fn extract_manifest_payload(manifest: &WorkspaceManifest, dek: Option<&Dek>) -> Result<(BTreeMap<String, ManifestEntry>, Option<EncryptedWorkspaceIndex>)> {
    if !manifest.encrypted { return Ok((manifest.entries.clone(), None)); }
    let d = dek.ok_or_else(|| SandboxError::crypto_key(format!("manifest for encrypted sandbox '{}' requires --key-file or RSANDBOX_MASTER_KEY", manifest.sandbox_id)))?;
    let b64 = manifest.ciphertext_manifest_b64.as_deref().ok_or_else(|| SandboxError::crypto_auth("encrypted workspace_manifest.json missing ciphertext_manifest_b64"))?;
    let ct = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| SandboxError::crypto_auth("invalid base64 in ciphertext_manifest_b64"))?;
    let payload: SealedManifestPayload = unseal_json(d, &manifest_domain_aad(&manifest.sandbox_id, manifest.revision), &ct)?;
    Ok((payload.entries, payload.encrypted_index))
}

fn validate_remote_config(sandbox_id: &str, cfg: &SandboxConfig) -> Result<()> {
    if cfg.id != sandbox_id { return Err(SandboxError::obj_store(format!("remote config sandbox id '{}' does not match expected '{sandbox_id}'", cfg.id))); }
    if let Some(alias) = &cfg.name { crate::image::validate_identifier(alias, "sandbox name")?; }
    Ok(())
}

#[derive(Default)]
struct WorkspaceScanResult { entries: BTreeMap<String, ManifestEntry>, file_cache: BTreeMap<String, CachedFileStat>, rehashed_any: bool }

struct WsScanCtx<'a> {
    ws_root: &'a Path, prev_cache: Option<&'a BTreeMap<String, CachedFileStat>>, is_encrypted: bool,
    enc_index: Option<&'a EncryptedWorkspaceIndex>, now_sec: i64, now_nsec: u32, out: &'a mut WorkspaceScanResult,
}

fn scan_ws_dir(ws: &Path, prev_cache: Option<&BTreeMap<String, CachedFileStat>>, is_encrypted: bool, enc_index: Option<&EncryptedWorkspaceIndex>) -> Result<WorkspaceScanResult> {
    let mut out = WorkspaceScanResult::default();
    if ws.is_dir() {
        let now = Utc::now();
        let mut ctx = WsScanCtx { ws_root: ws, prev_cache, is_encrypted, enc_index, now_sec: now.timestamp(), now_nsec: now.timestamp_subsec_nanos(), out: &mut out };
        scan_ws_recursive(ws, &mut ctx)?;
    }
    Ok(out)
}

struct LocalSyncSnapshot {
    cfg: SandboxConfig, cfg_bytes: Vec<u8>, config_sha256: String, sealed_bins_sha256: Option<String>,
    upper_sha256: Option<String>, entries: BTreeMap<String, ManifestEntry>,
    file_cache: BTreeMap<String, CachedFileStat>, rehashed_any: bool, encrypted_index: Option<EncryptedWorkspaceIndex>,
}

fn capture_local_snapshot(layout: &SandboxLayout, prev_cache: Option<&BTreeMap<String, CachedFileStat>>, dek: Option<&Dek>, checkpoint_wals: bool) -> Result<LocalSyncSnapshot> {
    let cfg_bytes = fs::read(layout.config_path())?;
    let cfg: SandboxConfig = serde_json::from_slice(&cfg_bytes)?;
    let is_encrypted = cfg.encryption.is_some();
    if is_encrypted && dek.is_none() {
        return Err(SandboxError::crypto_key(format!("sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY to sync", layout.id)));
    }
    if checkpoint_wals && !is_encrypted { crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(&layout.workspace_dir()); }
    let encrypted_index = match dek { Some(d) if is_encrypted => Some(load_encrypted_index(layout, d)?), _ => None };
    let WorkspaceScanResult { entries, file_cache, rehashed_any } = scan_ws_dir(&layout.workspace_dir(), prev_cache, is_encrypted, encrypted_index.as_ref())?;
    let config_sha256 = hex::encode(Sha256::digest(&cfg_bytes));
    let sealed_bins_sha256 = if cfg.sync_sealed_bins { compute_dir_tree_digest(&layout.sealed_bins_dir())? } else { None };
    let upper_sha256 = if cfg.writable_rootfs && cfg.sync_rootfs_upper {
        if is_encrypted { layout.upper_enc_path().is_file().then(|| sha256_file(&layout.upper_enc_path())).transpose()? }
        else { compute_dir_tree_digest(&layout.upper_dir())? }
    } else { None };
    Ok(LocalSyncSnapshot { cfg, cfg_bytes, config_sha256, sealed_bins_sha256, upper_sha256, entries, file_cache, rehashed_any, encrypted_index })
}

fn snapshot_matches_manifest(snap: &LocalSyncSnapshot, manifest: &WorkspaceManifest, manifest_entries: &BTreeMap<String, ManifestEntry>, manifest_enc_index: &Option<EncryptedWorkspaceIndex>) -> bool {
    manifest.config_sha256 == snap.config_sha256 && manifest.sealed_bins_sha256 == snap.sealed_bins_sha256
        && manifest.upper_sha256 == snap.upper_sha256 && manifest_entries == &snap.entries && manifest_enc_index == &snap.encrypted_index
}

fn is_stat_cache_valid(cached: &CachedFileStat, m: &fs::Metadata, mode: u32) -> bool {
    let (mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) = (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    if cached.size != m.len() || cached.mtime_sec != mtime_sec || cached.mtime_nsec != mtime_nsec || cached.mode != mode
        || cached.ino == 0 || cached.ino != m.ino() || cached.ctime_sec != ctime_sec || cached.ctime_nsec != ctime_nsec || cached.cached_at_sec <= 0
    { return false; }
    if mtime_nsec != 0 || ctime_nsec != 0 {
        let safe_ns = (cached.cached_at_sec as i128) * 1_000_000_000 + (cached.cached_at_nsec as i128) - 20_000_000;
        let mtime_ns = (mtime_sec as i128) * 1_000_000_000 + (mtime_nsec as i128);
        let ctime_ns = (ctime_sec as i128) * 1_000_000_000 + (ctime_nsec as i128);
        mtime_ns < safe_ns && ctime_ns < safe_ns
    } else {
        let safe_sec = cached.cached_at_sec.saturating_sub(1);
        mtime_sec < safe_sec && ctime_sec < safe_sec
    }
}

fn scan_ws_recursive(cur: &Path, ctx: &mut WsScanCtx<'_>) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let (fname, path) = (entry.file_name(), entry.path());
        let fname_str = fname.to_string_lossy();
        if !ctx.is_encrypted && is_transient_sqlite_sidecar(&fname_str, &path) { continue; }
        let rel = rel_to_str(path.strip_prefix(ctx.ws_root).unwrap())?;
        if ctx.is_encrypted {
            let tracked = ctx.enc_index.is_some_and(|idx| idx.entries.contains_key(&rel));
            if !tracked && (fname_str.starts_with(".rsbx_enc_") || fname_str.starts_with(".rsbx_pull_") || fname_str.starts_with(".rsbx_tmp_")) { continue; }
        } else if fname_str.starts_with(".rsbx_") { continue; }
        let meta = fs::symlink_metadata(&path)?;
        let (ft, mode) = (meta.file_type(), meta.permissions().mode() & 0o0777);
        if ft.is_dir() {
            ctx.out.entries.insert(rel, ManifestEntry::Dir { mode });
            scan_ws_recursive(&path, ctx)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            if validate_safe_symlink_target(&rel, &target).is_ok() { ctx.out.entries.insert(rel, ManifestEntry::Symlink { target }); }
        } else if ft.is_file() {
            let (sha256, c_sec, c_nsec) = match ctx.prev_cache.and_then(|c| c.get(&rel)) {
                Some(cached) if is_stat_cache_valid(cached, &meta, mode) => (cached.sha256.clone(), cached.cached_at_sec, cached.cached_at_nsec),
                _ => { ctx.out.rehashed_any = true; (sha256_file(&path)?, ctx.now_sec, ctx.now_nsec) }
            };
            ctx.out.file_cache.insert(rel.clone(), CachedFileStat::from_meta(&meta, c_sec, c_nsec, sha256.clone()));
            ctx.out.entries.insert(rel, ManifestEntry::File { size: meta.len(), sha256, mode });
        }
    }
    Ok(())
}

fn is_sqlite_database_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else { return false };
    let mut hdr = [0u8; 16];
    meta.file_type().is_file() && meta.len() >= 16 && fs::File::open(path).and_then(|mut f| f.read_exact(&mut hdr)).is_ok() && &hdr == b"SQLite format 3\0"
}

fn is_transient_sqlite_sidecar(fname: &str, path: &Path) -> bool {
    let base_name = if let Some(b) = fname.strip_suffix("-shm").or_else(|| fname.strip_suffix("-journal")) { b }
    else if let Some(b) = fname.strip_suffix("-wal") {
        if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() == 0) { return false; }
        b
    } else { return false; };
    path.parent().is_some_and(|dir| is_sqlite_database_file(&dir.join(base_name)))
}

type StagedBlobMap = HashMap<(String, String), (PathBuf, Option<String>)>;

struct LocalMirrorContext<'a> {
    layout: &'a SandboxLayout, cfg_bytes: &'a [u8], alias: Option<&'a str>, staged_blobs: &'a StagedBlobMap,
    prev_config_sha256: Option<&'a str>, prev_sealed_sha256: Option<&'a str>, prev_upper_sha256: Option<&'a str>,
    prev_has_sealed: bool, prev_has_upper: bool,
}

fn ensure_non_symlink_parent_dirs(root: &Path, rel: &str) -> Result<()> {
    let (mut cur, parts): (PathBuf, Vec<&str>) = (root.to_path_buf(), rel.split('/').collect());
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(SandboxError::path_escape(format!("refusing to traverse symlink ancestor '{}' while materializing '{rel}'", cur.display())));
            }
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => { fs::remove_file(&cur)?; fs::create_dir(&cur)?; }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn sweep_stale_sqlite_sidecars(root: &Path, cur: &Path, desired_keys: &BTreeSet<&String>, removed_keys: &HashSet<String>) {
    let Ok(rd) = fs::read_dir(cur) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_dir() { sweep_stale_sqlite_sidecars(root, &path, desired_keys, removed_keys); continue; }
        let fname = entry.file_name();
        let s = fname.to_string_lossy();
        if let Some(base_name) = s.strip_suffix("-journal").or_else(|| s.strip_suffix("-shm")).or_else(|| s.strip_suffix("-wal"))
            && let Ok(rel) = rel_to_str(path.strip_prefix(root).unwrap_or(&path)) && !desired_keys.contains(&rel)
        {
            let base_rel = rel.rsplit_once('/').map_or_else(|| base_name.to_string(), |(p, _)| format!("{p}/{base_name}"));
            if removed_keys.contains(&base_rel) || path.parent().is_some_and(|d| is_sqlite_database_file(&d.join(base_name))) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn materialize_entries<F>(
    target_root: &Path, target_entries: &BTreeMap<String, ManifestEntry>, existing_entries: &BTreeMap<String, ManifestEntry>,
    is_encrypted: bool, remote_key_for: F, store: &dyn ObjectStore,
) -> Result<(usize, BTreeMap<String, CachedFileStat>)>
where F: Fn(&str, &str) -> String + Sync {
    fs::create_dir_all(target_root)?;
    let mut symlink_prefixes = Vec::new();
    for (rel, entry) in target_entries {
        validate_safe_rel(rel)?;
        if let ManifestEntry::Symlink { target } = entry {
            validate_safe_symlink_target(rel, target)?;
            symlink_prefixes.push(format!("{rel}/"));
        }
    }
    for prefix in &symlink_prefixes {
        if target_entries.range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded)).next().is_some_and(|(k, _)| k.starts_with(prefix)) {
            return Err(SandboxError::path_escape(format!("manifest contains path beneath symlink ancestor '{}'", prefix.trim_end_matches('/'))));
        }
    }

    let (mut download_tasks, mut reuse_files) = (Vec::new(), Vec::new());
    for (idx, (rel, entry)) in target_entries.iter().enumerate() {
        if let ManifestEntry::File { sha256, mode, .. } = entry {
            let p = target_root.join(rel);
            let same = matches!(existing_entries.get(rel), Some(ManifestEntry::File { sha256: old, .. }) if old == sha256 && fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()));
            if same { reuse_files.push((rel.clone(), *mode)); } else { download_tasks.push((idx, rel.clone(), sha256.clone(), *mode)); }
        }
    }

    let stage_dir = tempfile::Builder::new().prefix(".rsbx_pull_").tempdir_in(target_root)?;
    let downloaded = download_tasks.len();
    run_parallel_bounded(&download_tasks, 8, |(idx, rel, expected_sha, mode)| {
        let staged_p = stage_dir.path().join(format!("blob_{idx}"));
        if !store.get_to_file(&remote_key_for(rel, expected_sha), &staged_p)? {
            return Err(SandboxError::obj_store(format!("missing workspace object '{rel}' in remote store")));
        }
        let actual_sha = sha256_file(&staged_p)?;
        if &actual_sha != expected_sha {
            return Err(SandboxError::obj_store(format!("SHA-256 integrity verification failed for '{rel}': expected {expected_sha}, got {actual_sha}")));
        }
        fs::set_permissions(&staged_p, fs::Permissions::from_mode((*mode & 0o777) | 0o600))?;
        Ok(())
    })?;

    let desired_keys: BTreeSet<&String> = target_entries.keys().collect();
    let mut stale_keys: Vec<String> = existing_entries.keys().filter(|k| !desired_keys.contains(k)).cloned().collect();
    let removed_set: HashSet<String> = stale_keys.iter().cloned().collect();
    stale_keys.sort_by_key(|b| std::cmp::Reverse(b.len()));
    for stale in stale_keys { let _ = remove_path_any(&target_root.join(&stale)); }

    let mut keep_paths = BTreeSet::new();
    for k in &desired_keys {
        keep_paths.insert((*k).clone());
        let mut cur = k.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if parent.is_empty() || !keep_paths.insert(parent.to_string()) { break; }
            cur = parent;
        }
    }
    purge_untracked_workspace_entries(target_root, target_root, stage_dir.path(), &keep_paths, is_encrypted);
    if !is_encrypted { sweep_stale_sqlite_sidecars(target_root, target_root, &desired_keys, &removed_set); }

    for (rel, entry) in target_entries {
        if let ManifestEntry::Dir { mode } = entry {
            ensure_non_symlink_parent_dirs(target_root, rel)?;
            let p = target_root.join(rel);
            if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_dir()) { let _ = fs::remove_file(&p); }
            if !p.exists() { fs::create_dir(&p)?; }
            fs::set_permissions(&p, fs::Permissions::from_mode((*mode & 0o777) | 0o700))?;
        }
    }
    for (rel, mode) in &reuse_files {
        ensure_non_symlink_parent_dirs(target_root, rel)?;
        fs::set_permissions(target_root.join(rel), fs::Permissions::from_mode((*mode & 0o777) | 0o600))?;
    }
    for (idx, rel, _, _) in &download_tasks {
        ensure_non_symlink_parent_dirs(target_root, rel)?;
        let p = target_root.join(rel);
        remove_path_any(&p)?;
        fs::rename(stage_dir.path().join(format!("blob_{idx}")), &p)?;
    }
    drop(stage_dir);

    for (rel, entry) in target_entries {
        if let ManifestEntry::Symlink { target } = entry {
            ensure_non_symlink_parent_dirs(target_root, rel)?;
            let p = target_root.join(rel);
            remove_path_any(&p)?;
            symlink(target, &p)?;
        }
    }

    let now = Utc::now();
    let ((now_sec, now_nsec), mut new_cache) = ((now.timestamp(), now.timestamp_subsec_nanos()), BTreeMap::new());
    for (rel, entry) in target_entries {
        if let ManifestEntry::File { sha256, .. } = entry && let Ok(m) = fs::symlink_metadata(target_root.join(rel)) && m.file_type().is_file() {
            new_cache.insert(rel.clone(), CachedFileStat::from_meta(&m, now_sec, now_nsec, sha256.clone()));
        }
    }
    Ok((downloaded, new_cache))
}

fn purge_untracked_workspace_entries(root: &Path, cur: &Path, skip_path: &Path, desired_keys: &BTreeSet<String>, is_encrypted: bool) {
    let Ok(rd) = fs::read_dir(cur) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p == skip_path { continue; }
        let Some(rel) = p.strip_prefix(root).ok().and_then(|rp| rel_to_str(rp).ok()) else { continue };
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        let ft = meta.file_type();
        if desired_keys.contains(&rel) {
            if ft.is_dir() { purge_untracked_workspace_entries(root, &p, skip_path, desired_keys, is_encrypted); }
            continue;
        }
        if !is_encrypted && ft.is_file()
            && rel.strip_suffix("-wal").or_else(|| rel.strip_suffix("-shm")).or_else(|| rel.strip_suffix("-journal")).is_some_and(|b| desired_keys.contains(b))
        { continue; }
        let _ = remove_path_any(&p);
    }
}

fn compute_dir_tree_digest(dir: &Path) -> Result<Option<String>> { compute_dir_tree_digest_with_whiteouts(dir, &[]) }

fn compute_dir_tree_digest_with_whiteouts(dir: &Path, extra_whiteouts: &[String]) -> Result<Option<String>> {
    if !dir.is_dir() && extra_whiteouts.is_empty() { return Ok(None); }
    let mut records: BTreeMap<String, String> = BTreeMap::new();
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
        for entry in fs::read_dir(cur)? {
            let p = entry?.path();
            let rel = rel_to_str(p.strip_prefix(root).unwrap_or(&p))?;
            let meta = fs::symlink_metadata(&p)?;
            let ft = meta.file_type();
            if ft.is_dir() { out.insert(rel, format!("D:{:o}", (meta.permissions().mode() & 0o777) | 0o700)); walk(root, &p, out)?; }
            else if ft.is_symlink() { out.insert(rel, format!("L:{}", fs::read_link(&p)?.to_string_lossy())); }
            else if ft.is_file() { out.insert(rel, format!("F:{:o}:{}:{}", (meta.permissions().mode() & 0o777) | 0o600, meta.len(), sha256_file(&p)?)); }
            else if ft.is_char_device() { out.insert(rel, format!("C:{}", meta.rdev())); }
        }
        Ok(())
    }
    if dir.is_dir() { walk(dir, dir, &mut records)?; }
    for wh in extra_whiteouts { records.entry(wh.clone()).or_insert_with(|| "C:0".to_string()); }
    if records.is_empty() { return Ok(None); }
    Ok(Some(hex::encode(Sha256::digest(serde_json::to_vec(&records)?))))
}

pub fn run_parallel_items_bounded<T, E, F>(items: &[T], max_workers: usize, op: F) -> std::result::Result<(), E>
where T: Sync, E: Send, F: Fn(&T) -> std::result::Result<(), E> + Sync {
    if items.len() <= 1 || max_workers <= 1 { return items.iter().try_for_each(op); }
    let (workers, next_idx, failed, first_err) = (items.len().min(max_workers), AtomicUsize::new(0), AtomicBool::new(false), Mutex::new(None::<E>));
    let run_worker = || loop {
        if failed.load(Ordering::Relaxed) { break; }
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= items.len() { break; }
        if let Err(e) = op(&items[idx]) { failed.store(true, Ordering::Relaxed); lock_unpoisoned(&first_err).get_or_insert(e); break; }
    };
    std::thread::scope(|s| {
        for _ in 1..workers { if std::thread::Builder::new().spawn_scoped(s, run_worker).is_err() { break; } }
        run_worker();
    });
    match first_err.into_inner().unwrap_or_else(|e| e.into_inner()) { Some(err) => Err(err), None => Ok(()) }
}

pub(super) fn run_parallel_bounded<T: Sync, F: Fn(&T) -> Result<()> + Sync>(items: &[T], max_workers: usize, op: F) -> Result<()> {
    run_parallel_items_bounded(items, max_workers, op)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_checkpoint_strictly_refuses_symlinks_pointing_outside_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let (host_dir, ws_dir) = (tmp.path().join("host_secret"), tmp.path().join("workspace"));
        fs::create_dir_all(&host_dir).unwrap();
        fs::create_dir_all(&ws_dir).unwrap();
        let host_db = host_dir.join("secret.db");
        {
            let conn = rusqlite::Connection::open(&host_db).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('secret');").unwrap();
        }
        symlink(&host_db, ws_dir.join("pwn")).unwrap();
        fs::write(ws_dir.join("pwn-wal"), b"fake-wal").unwrap();
        crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(&ws_dir);
        let conn = rusqlite::Connection::open(&host_db).unwrap();
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
    }

    #[test]
    fn pass6_pull_force_restores_locally_modified_upper_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, bucket, rootfs) = (tmp.path().join("home"), tmp.path().join("bucket"), tmp.path().join("rootfs"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bucket).unwrap();
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        fs::write(rootfs.join("bin/sh"), "#!/bin/sh\n").unwrap();
        let store = crate::storage::object_store::local_bucket::LocalBucketStore::new(bucket, String::new()).unwrap();
        let ctx = AppContext { home_dir: home, sync_mode: crate::config::SyncMode::Manual, object_store_cfg: None, master_kek: None };
        crate::image::import::import_image(&ctx, "sync-img", &rootfs, false, None).unwrap();

        let mgr = crate::runtime::SandboxManager::with_store(ctx.clone(), Some(std::sync::Arc::new(store)));
        let create_args = crate::cli::CreateArgs {
            name: None, image: "sync-img".into(), writable_rootfs: true, sync_rootfs_upper: true,
            sync_sealed_bins: false, storage_driver: crate::config::StorageDriverKind::Auto, allow_cmds: None,
            net: None, bind_cli_net: Vec::new(), max_net_mb: 64, allow_private_net: false, limits_json: None,
            quota_mb: 64, timeout_ms: 5000, memory_mb: None, memory_high_mb: None, memory_swap_mb: None,
            address_space_mb: None, cpu_cores: None, cpu_weight: None, pids_max: None,
            cgroup_mode: crate::config::CgroupMode::Auto, encrypted: false, env: Vec::new(),
        };
        let (cfg, _) = mgr.create(&create_args).unwrap();
        let layout = SandboxLayout::new(&ctx, &cfg.id);
        fs::create_dir_all(layout.upper_dir()).unwrap();
        fs::write(layout.upper_dir().join("app.conf"), "v1-remote").unwrap();

        assert_eq!(mgr.sync_push(&cfg.id, false).unwrap().revision, 1);
        fs::write(layout.upper_dir().join("app.conf"), "dirty-local-tamper").unwrap();
        assert_eq!(fs::read_to_string(layout.upper_dir().join("app.conf")).unwrap(), "dirty-local-tamper");
        mgr.sync_pull(&cfg.id, true).unwrap();
        assert_eq!(fs::read_to_string(layout.upper_dir().join("app.conf")).unwrap(), "v1-remote");
    }
}
