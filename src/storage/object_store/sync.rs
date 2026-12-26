use crate::config::{AppContext, SandboxConfig};
use crate::crypto::{Dek, Kek, decrypt_bytes, encrypt_bytes, manifest_domain_aad, snapshot_index_domain_aad};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::bootstrap::build_filtered_command_rootfs_with_extra_dirs;
use crate::image::oci::safe_readonly_path_dirs;
use crate::image::{ImageManager, force_remove_dir_all, pack_dir_targz_with_sha256, sha256_file, unpack_overlay_upper_targz, unpack_targz_to_dir};
use crate::storage::encrypted_ws::{EncryptedWorkspaceIndex, load_encrypted_index, read_encrypted_index_at};
use crate::storage::object_store::{ObjectStore, copy_file_and_sha256};
use crate::storage::snapshot::{SnapshotMeta, read_snapshot_meta, write_snapshot_meta};
use crate::storage::{SandboxLayout, atomic_write_file, check_workspace, rel_to_str, swap_tempdir_atomic, validate_safe_rel, validate_safe_symlink_target};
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] file_blob_gens: BTreeMap<String, String>,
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub blob_gens: BTreeMap<String, String>,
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
struct RemoteSnapshotMeta {
    #[serde(flatten)]
    meta: SnapshotMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entries_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    has_remote_upper: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalRemoteSnapshotMarker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entries_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    meta_etag: Option<String>,
    created_at: DateTime<Utc>,
    file_count: usize,
    total_bytes: u64,
    // Earlier releases did not record whether the local upper can be downloaded again.
    local_only_upper: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasClaimState {
    Pending,
    #[default]
    Committed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteAliasRecord {
    pub sandbox_id: String,
    #[serde(default)]
    pub state: AliasClaimState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_at: Option<DateTime<Utc>>,
}

const PENDING_ALIAS_TTL_SECS: i64 = 60;

fn parse_remote_alias_record(raw: &[u8]) -> Option<RemoteAliasRecord> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    if text.is_empty() { return None; }
    if text.starts_with('{')
        && let Ok(rec) = serde_json::from_str::<RemoteAliasRecord>(text)
        && !rec.sandbox_id.trim().is_empty()
    {
        return Some(rec);
    }
    Some(RemoteAliasRecord { sandbox_id: text.to_string(), state: AliasClaimState::Committed, claimed_at: None })
}

fn parse_blob_gen_rev(key: &str) -> Option<u64> {
    let leaf = key.rsplit('/').next()?;
    let (_, suffix) = leaf.split_once(".r")?;
    let (rev_str, _) = suffix.split_once('_')?;
    rev_str.parse::<u64>().ok()
}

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
    let deletes = prev.map(|p| {
        p.iter()
            .filter(|(rel, old)| matches!(old, ManifestEntry::File { .. }) && !matches!(cur.get(*rel), Some(ManifestEntry::File { .. })))
            .map(|(rel, _)| rel.clone())
            .collect()
    }).unwrap_or_default();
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
    fn blob_key(id: &str, category: &str, digest: &str, gen_opt: Option<&str>) -> String {
        match gen_opt {
            Some(g) if !g.is_empty() => format!("sandboxes/{id}/_objects/{category}/{digest}.{g}"),
            _ => Self::blob(id, category, digest),
        }
    }
    fn blob_gen_map_key(category: &str, digest: &str) -> String { format!("{category}/{digest}") }
    fn lookup_blob_gen<'a>(
        manifest: &'a WorkspaceManifest,
        file_blob_gens: &'a BTreeMap<String, String>,
        category: &str,
        digest: &str,
    ) -> Option<&'a str> {
        if category == "files" && let Some(g) = file_blob_gens.get(digest) {
            return Some(g.as_str());
        }
        manifest.blob_gens.get(&Self::blob_gen_map_key(category, digest)).map(String::as_str)
    }
    fn blob_for_manifest(
        id: &str,
        manifest: &WorkspaceManifest,
        file_blob_gens: &BTreeMap<String, String>,
        category: &str,
        digest: &str,
    ) -> String {
        Self::blob_key(id, category, digest, Self::lookup_blob_gen(manifest, file_blob_gens, category, digest))
    }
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

    fn alias_record_is_stale_pending(rec: &RemoteAliasRecord, store: &dyn ObjectStore) -> Result<bool> {
        if rec.state != AliasClaimState::Pending { return Ok(false); }
        let expired = rec.claimed_at.is_some_and(|t| Utc::now().signed_duration_since(t).num_seconds() >= PENDING_ALIAS_TTL_SECS);
        if !expired { return Ok(false); }
        Ok(Self::fetch_remote_manifest(&rec.sandbox_id, store)?.is_none())
    }

    pub fn read_remote_alias_raw_owner(alias: &str, store: &dyn ObjectStore) -> Result<Option<String>> {
        let Some(bytes) = store.get(&Self::alias_key(alias))? else { return Ok(None) };
        Ok(parse_remote_alias_record(&bytes).map(|r| r.sandbox_id))
    }

    pub fn read_remote_alias_owner(alias: &str, store: &dyn ObjectStore) -> Result<Option<String>> {
        let Some(bytes) = store.get(&Self::alias_key(alias))? else { return Ok(None) };
        let Some(rec) = parse_remote_alias_record(&bytes) else { return Ok(None) };
        if Self::alias_record_is_stale_pending(&rec, store)? { return Ok(None); }
        Ok(Some(rec.sandbox_id))
    }

    pub fn reserve_pending_alias(alias: &str, sandbox_id: &str, store: &dyn ObjectStore) -> Result<()> {
        Self::claim_alias_with_state(alias, sandbox_id, AliasClaimState::Pending, store)
    }

    pub fn register_alias(alias: &str, sandbox_id: &str, store: &dyn ObjectStore) -> Result<()> {
        Self::claim_alias_with_state(alias, sandbox_id, AliasClaimState::Committed, store)
    }

    fn claim_alias_with_state(alias: &str, sandbox_id: &str, desired_state: AliasClaimState, store: &dyn ObjectStore) -> Result<()> {
        let key = Self::alias_key(alias);
        let payload = serde_json::to_vec(&RemoteAliasRecord {
            sandbox_id: sandbox_id.to_string(),
            state: desired_state,
            claimed_at: Some(Utc::now()),
        })?;
        for _ in 0..8 {
            match store.get_with_etag(&key)? {
                None => match store.put_conditional(&key, &payload, None) {
                    Ok(_) => return Ok(()),
                    Err(e) if e.code == ErrorCode::SyncConflict => continue,
                    Err(e) => return Err(e),
                },
                Some((raw, etag)) => {
                    let Some(existing) = parse_remote_alias_record(&raw) else {
                        match store.put_conditional(&key, &payload, etag.as_deref()) {
                            Ok(_) => return Ok(()),
                            Err(e) if e.code == ErrorCode::SyncConflict => continue,
                            Err(e) => return Err(e),
                        }
                    };
                    if existing.sandbox_id == sandbox_id {
                        if existing.state == desired_state || existing.state == AliasClaimState::Committed {
                            return Ok(());
                        }
                        match store.put_conditional(&key, &payload, etag.as_deref()) {
                            Ok(_) => return Ok(()),
                            Err(e) if e.code == ErrorCode::SyncConflict => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    if Self::alias_record_is_stale_pending(&existing, store)? {
                        match store.put_conditional(&key, &payload, etag.as_deref()) {
                            Ok(_) => return Ok(()),
                            Err(e) if e.code == ErrorCode::SyncConflict => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    return Err(SandboxError::sbx_exists(format!(
                        "sandbox with alias '{alias}' already exists in remote object store (owned by '{}')", existing.sandbox_id
                    )));
                }
            }
        }
        Err(SandboxError::conflict(format!("failed to claim remote alias '{alias}' due to concurrent updates")))
    }

    pub fn unregister_alias(alias: &str, store: &dyn ObjectStore) -> Result<()> { store.delete(&Self::alias_key(alias)) }

    pub fn unregister_alias_if_owned(alias: &str, sandbox_id: &str, store: &dyn ObjectStore) -> Result<()> {
        let key = Self::alias_key(alias);
        let Some((raw, etag)) = store.get_with_etag(&key)? else { return Ok(()) };
        if parse_remote_alias_record(&raw).as_ref().map(|r| r.sandbox_id.as_str()) != Some(sandbox_id) { return Ok(()); }
        if let Some(tag) = etag && store.supports_conditional_delete().unwrap_or(false) {
            return ignore_conflict(store.delete_conditional(&key, &tag));
        }
        store.delete(&key)
    }

    pub fn resolve_remote_alias(alias_or_id: &str, store: &dyn ObjectStore) -> Result<Option<String>> {
        if Self::fetch_remote_manifest(alias_or_id, store)?.is_some() { return Ok(Some(alias_or_id.to_string())); }
        if let Some(id) = Self::read_remote_alias_owner(alias_or_id, store)?
            && Self::fetch_remote_manifest(&id, store)?.is_some()
        {
            return Ok(Some(id));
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
            for attempt in 0..2 {
                let Some(manifest) = Self::fetch_remote_manifest(id, store)? else { return Ok(()) };
                let key = if manifest.immutable_objects {
                    Self::blob_key(id, "config", &manifest.config_sha256, manifest.blob_gens.get(&Self::blob_gen_map_key("config", &manifest.config_sha256)).map(String::as_str))
                } else { Self::config_key(id) };
                match store.get(&key)? {
                    Some(raw) => {
                        let cfg = serde_json::from_slice::<SandboxConfig>(&raw)?;
                        validate_remote_config(id, &cfg)?;
                        lock_unpoisoned(&out).push((cfg, manifest.revision));
                        return Ok(());
                    }
                    None if attempt == 0 => continue,
                    None => {
                        tracing::warn!(sandbox_id = %id, config_key = %key, "skipping remote sandbox with missing config blob during listing");
                        return Ok(());
                    }
                }
            }
            Ok(())
        })?;
        let mut out = out.into_inner().unwrap_or_else(|e| e.into_inner());
        out.sort_by_key(|(a, _)| a.created_at);
        Ok(out)
    }

    fn fetch_remote_manifest_with_etag(sandbox_id: &str, store: &dyn ObjectStore) -> Result<(Option<WorkspaceManifest>, Option<String>, bool)> {
        let Some((bytes, etag)) = store.get_with_etag(&Self::manifest_key(sandbox_id))? else { return Ok((None, None, false)); };
        let manifest = match serde_json::from_slice::<WorkspaceManifest>(&bytes) {
            Ok(m) => m,
            Err(orig_err) => {
                if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes)
                    && doc.get("revision").is_none()
                    && (doc.get("owner").is_some() || doc.get("volume_write").is_some())
                {
                    let has_volume_write = doc.get("volume_write").and_then(|v| v.as_str()).is_some();
                    return Ok((None, etag, has_volume_write));
                }
                return Err(orig_err.into());
            }
        };
        if manifest.sandbox_id != sandbox_id {
            return Err(SandboxError::obj_store(format!("remote manifest sandbox_id '{}' does not match expected '{sandbox_id}'", manifest.sandbox_id)));
        }
        let has_volume_write = manifest.volume_write.is_some();
        Ok((Some(manifest), etag, has_volume_write))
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
        let (entries, _, _) = extract_manifest_payload(previous, dek)?;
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

    fn collect_manifest_blob_keys(
        id: &str,
        manifest: &WorkspaceManifest,
        entries: &BTreeMap<String, ManifestEntry>,
        file_blob_gens: &BTreeMap<String, String>,
    ) -> HashSet<String> {
        let mut keys = HashSet::with_capacity(entries.len() + 3);
        keys.insert(Self::blob_for_manifest(id, manifest, file_blob_gens, "config", &manifest.config_sha256));
        if let Some(ref s) = manifest.sealed_bins_sha256 {
            keys.insert(Self::blob_for_manifest(id, manifest, file_blob_gens, "sealed", s));
        }
        if let Some(ref u) = manifest.upper_sha256 {
            keys.insert(Self::blob_for_manifest(id, manifest, file_blob_gens, "upper", u));
        }
        for e in entries.values() {
            if let ManifestEntry::File { sha256, .. } = e {
                keys.insert(Self::blob_for_manifest(id, manifest, file_blob_gens, "files", sha256));
            }
        }
        keys
    }

    fn list_sandbox_content_objects(id: &str, store: &dyn ObjectStore) -> Vec<String> {
        let mut keys = Vec::new();
        for category in ["files", "config", "sealed", "upper"] {
            let prefix = format!("sandboxes/{id}/_objects/{category}/");
            if let Ok(objs) = store.list(&prefix) {
                for o in objs {
                    if o.key.starts_with(&prefix) { keys.push(o.key); }
                }
            }
        }
        keys
    }

    fn push_with_fence_inner(layout: &SandboxLayout, store: &dyn ObjectStore, force: bool, dek: Option<&Dek>, expected_epoch: Option<u64>) -> Result<SyncTransferSummary> {
        layout.recover_storage()?;
        let cfg = layout.load_config()?;
        let is_encrypted = cfg.encryption.is_some();
        if is_encrypted && dek.is_none() {
            return Err(SandboxError::crypto_key(format!("sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY to sync", layout.id)));
        }

        let (publish_key, local_state, mut settled_state, mut had_pending_mirror) =
            (Self::manifest_key(&layout.id), Self::load_local_sync_state(layout), None, false);
        for _ in 0..8 {
            let (remote_manifest, base_tag, has_volume_write) = Self::fetch_remote_manifest_with_etag(&layout.id, store)?;
            // ST-05 / FM-03: Whenever a lease epoch is supplied, unconditionally require an
            // existing remote fence/manifest so a sandbox deleted before its first push cannot resurrect.
            let current_owner = Self::check_fence(&layout.id, expected_epoch, remote_manifest.as_ref(), store, expected_epoch.is_some())?;
            if has_volume_write {
                ignore_conflict(super::volume_write::settle(&layout.id, store))?;
                continue;
            }
            if let Some(pending) = remote_manifest.as_ref().filter(|m| m.mirror_pending) {
                had_pending_mirror = true;
                ignore_conflict(Self::finish_mirror(&layout.id, pending, None, None, dek, base_tag.as_deref(), store).map(|_| ()))?;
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

        let base_revision = match (&local_state, &remote_manifest) {
            (Some(ls), Some(rm)) => {
                if rm.revision > ls.synced_revision && !force {
                    let (rm_entries, rm_enc_idx, _) = extract_manifest_payload(rm, dek)?;
                    let probe = capture_local_snapshot(layout, Some(&ls.file_cache), dek, Some(store), false, false)?;
                    if snapshot_matches_manifest(&probe, rm, &rm_entries, &rm_enc_idx) {
                        Self::save_local_sync_state(layout, &LocalSyncState {
                            synced_revision: rm.revision,
                            manifest: rm.clone(),
                            file_cache: probe.file_cache,
                        })?;
                        return Ok(SyncTransferSummary::noop(&layout.id, rm.revision));
                    }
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
            (Some(ls), None) => {
                if ls.synced_revision > 0 && !force {
                    return Err(SandboxError::conflict(format!(
                        "remote sandbox '{}' no longer exists (previously synced at revision {}; destroyed remotely). Pass --force to recreate it remotely",
                        layout.id, ls.synced_revision
                    )));
                }
                ls.synced_revision
            }
            (None, None) => 0,
        };

        // Never diff against stale `local_state` when `remote_manifest` is absent (e.g. `push --force`
        // rebuilding a remotely deleted sandbox): all workspace files must be mirrored to public paths.
        let (prev_entries, prev_enc_index, prev_file_blob_gens) = match &remote_manifest {
            Some(rm) => { let (e, idx, gens) = extract_manifest_payload(rm, dek)?; (Some(e), idx, gens) }
            None => (None, None, BTreeMap::new()),
        };
        let mut snap = capture_local_snapshot(layout, local_state.as_ref().map(|s| &s.file_cache), dek, Some(store), true, true)?;
        // If this sandbox was pinned to an offline-created `RSBX_TREE_V1` image generation that
        // has no `.tar.gz` archive in the remote store, pack and publish its archive now and
        // migrate `cfg.image_digest` to the archive SHA-256 so remote nodes can pull it.
        if let Some(ref pinned_digest) = snap.cfg.image_digest.clone()
            && crate::image::validate_image_digest(pinned_digest).is_ok()
            && store.head(&format!("images/_versions/{pinned_digest}.tar.gz"))?.is_none()
            && let Some(home_dir) = layout.root.parent().and_then(|p| p.parent())
        {
            let ver_dir = home_dir.join("images").join(".versions").join(pinned_digest);
            let ver_rootfs = ver_dir.join("rootfs");
            if ver_rootfs.is_dir() && !ver_dir.join("rootfs.tar.gz").is_file() {
                let manifest = fs::read(ver_dir.join("manifest.json"))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<crate::image::ImageManifest>(&b).ok())
                    .or_else(|| {
                        fs::read(home_dir.join("images").join(&snap.cfg.image).join("manifest.json"))
                            .ok()
                            .and_then(|b| serde_json::from_slice::<crate::image::ImageManifest>(&b).ok())
                    })
                    .unwrap_or_else(|| {
                        let (files, bytes) = crate::image::count_tree_stats(&ver_rootfs);
                        crate::image::ImageManifest::new(
                            snap.cfg.image.clone(),
                            std::env::consts::ARCH.to_string(),
                            "local".to_string(),
                            files,
                            bytes,
                        )
                    });
                let img_ctx = AppContext {
                    home_dir: home_dir.to_path_buf(),
                    sync_mode: crate::config::SyncMode::Off,
                    object_store_cfg: None,
                    master_kek: None,
                };
                let tar_digest = ImageManager::publish_generation_archive_only(&img_ctx, &ver_rootfs, manifest, store)?;
                if snap.cfg.image_digest.as_deref() != Some(tar_digest.as_str()) {
                    snap.cfg.image_digest = Some(tar_digest);
                    snap.cfg_bytes = serde_json::to_vec_pretty(&snap.cfg)?;
                    snap.config_sha256 = hex::encode(Sha256::digest(&snap.cfg_bytes));
                    atomic_write_file(&layout.config_path(), &snap.cfg_bytes, None, true)?;
                }
            }
        }
        if let Some(ref alias) = snap.cfg.name {
            crate::image::validate_identifier(alias, "sandbox name")?;
            // Reserve as Pending before CAS publish (does not downgrade an already-Committed alias);
            // promoted to Committed only after the manifest CAS succeeds.
            Self::reserve_pending_alias(alias, &layout.id, store)?;
        }
        let (to_upload, to_delete) = diff_manifest_entries(&snap.entries, prev_entries.as_ref());
        let meta_changed = remote_manifest.as_ref().is_none_or(|rm| {
            rm.config_sha256 != snap.config_sha256 || rm.sealed_bins_sha256 != snap.sealed_bins_sha256
                || rm.upper_sha256 != snap.upper_sha256 || prev_entries.as_ref() != Some(&snap.entries)
                || prev_enc_index != snap.encrypted_index
        });
        let upgrading = !remote_manifest.as_ref().is_some_and(|m| m.immutable_objects);

        if !upgrading && !meta_changed && to_upload.is_empty() && to_delete.is_empty() {
            if let Some(ref alias) = snap.cfg.name && remote_manifest.is_some() {
                Self::register_alias(alias, &layout.id, store)?;
            }
            if had_pending_mirror && let Some(rm) = remote_manifest.as_ref() {
                let live = Self::collect_manifest_blob_keys(&layout.id, rm, prev_entries.as_ref().unwrap_or(&snap.entries), &prev_file_blob_gens);
                let candidates = Self::list_sandbox_content_objects(&layout.id, store);
                let orphans: Vec<String> = candidates.into_iter()
                    .filter(|k| !live.contains(k) && parse_blob_gen_rev(k).is_some_and(|r| r <= rm.revision))
                    .collect();
                if !orphans.is_empty() {
                    let _ = run_parallel_bounded(&orphans, 8, |k| store.delete(k));
                }
            }
            if let Some(rm) = remote_manifest.as_ref() && (local_state.as_ref().map(|s| s.synced_revision) != Some(base_revision) || snap.rehashed_any) {
                let mut lm = rm.clone();
                lm.mirror_pending = false;
                Self::save_local_sync_state(layout, &LocalSyncState { synced_revision: base_revision, manifest: lm, file_cache: snap.file_cache })?;
            }
            return Ok(SyncTransferSummary::noop(&layout.id, base_revision));
        }

        let prev_immutable = remote_manifest.as_ref().filter(|rm| rm.immutable_objects);
        let prev_blob_keys: HashSet<String> = match (prev_immutable, &prev_entries) {
            (Some(rm), Some(pe)) => Self::collect_manifest_blob_keys(&layout.id, rm, pe, &prev_file_blob_gens),
            _ => HashSet::new(),
        };
        let next_rev = base_revision + 1;
        // Snapshot pre-existing orphan candidates BEFORE uploading new blobs; only blobs with
        // generation revision `<= next_rev` can ever be swept, so concurrent `> next_rev` uploads are immune.
        let pre_existing_orphans: Vec<String> = if had_pending_mirror || next_rev % 16 == 0 {
            Self::list_sandbox_content_objects(&layout.id, store)
        } else {
            Vec::new()
        };

        // Reuse ONLY blobs currently referenced by our direct CAS predecessor (`prev_immutable`).
        // Any content not live in `prev_immutable` gets a fresh `.r{next_rev}_{rand}` key so a
        // paused GC from an earlier revision can NEVER delete a concurrently re-referenced object.
        let mut base_live_file_gens: HashMap<String, Option<String>> = HashMap::new();
        if let (Some(rm), Some(pe)) = (prev_immutable, &prev_entries) {
            for e in pe.values() {
                if let ManifestEntry::File { sha256, .. } = e {
                    let g = Self::lookup_blob_gen(rm, &prev_file_blob_gens, "files", sha256).map(str::to_string);
                    base_live_file_gens.insert(sha256.clone(), g);
                }
            }
        }
        let mut new_blob_gens: BTreeMap<String, String> = BTreeMap::new();
        let mut new_file_blob_gens: BTreeMap<String, String> = BTreeMap::new();
        let mut seen_shas = HashSet::new();
        let mut objects: Vec<(&String, &String, String)> = Vec::new();
        for (rel, e) in &snap.entries {
            if let ManifestEntry::File { sha256, .. } = e && seen_shas.insert(sha256.as_str()) {
                if let Some(existing_gen) = base_live_file_gens.get(sha256) {
                    if let Some(g) = existing_gen {
                        if is_encrypted { new_file_blob_gens.insert(sha256.clone(), g.clone()); }
                        else { new_blob_gens.insert(Self::blob_gen_map_key("files", sha256), g.clone()); }
                    }
                } else {
                    let gen_id = format!("r{next_rev}_{}", crate::crypto::random_token_hex(8)?);
                    if is_encrypted { new_file_blob_gens.insert(sha256.clone(), gen_id.clone()); }
                    else { new_blob_gens.insert(Self::blob_gen_map_key("files", sha256), gen_id.clone()); }
                    objects.push((rel, sha256, gen_id));
                }
            }
        }

        let (staged_temps, staged_blobs, newly_uploaded_blobs): (Mutex<Vec<tempfile::TempPath>>, Mutex<StagedBlobMap>, Mutex<Vec<String>>) =
            (Mutex::new(Vec::new()), Mutex::new(HashMap::new()), Mutex::new(Vec::new()));
        let cleanup_uncommitted_blobs = |uploaded: &Mutex<Vec<String>>| {
            let keys: Vec<String> = lock_unpoisoned(uploaded).iter().filter(|k| !prev_blob_keys.contains(*k)).cloned().collect();
            if !keys.is_empty() { let _ = run_parallel_bounded(&keys, 8, |k| store.delete(k)); }
        };
        // Temporarily ensure restricted workspace directories (e.g. `chmod 000`) are traversable
        // across parallel blob staging & mirroring, then restore original modes bottom-up via `fchmod(fd)` (ST-02).
        struct WsReadableDirGuard {
            #[cfg(target_os = "linux")]
            dirs: Vec<(fs::File, u32)>,
            #[cfg(not(target_os = "linux"))]
            dirs: Vec<(PathBuf, u32)>,
        }
        impl Drop for WsReadableDirGuard {
            fn drop(&mut self) {
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::io::AsRawFd;
                    for (f, m) in self.dirs.drain(..).rev() {
                        let _ = unsafe { libc::fchmod(f.as_raw_fd(), m as libc::mode_t) };
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    for (p, m) in self.dirs.drain(..).rev() {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(m));
                    }
                }
            }
        }
        let mut ws_dir_guard = WsReadableDirGuard { dirs: Vec::new() };
        {
            let mut restricted_dirs: Vec<(&String, u32)> = snap.entries.iter().filter_map(|(rel, e)| match e {
                ManifestEntry::Dir { mode } if (*mode & 0o700) != 0o700 => Some((rel, *mode & 0o777)),
                _ => None,
            }).collect();
            restricted_dirs.sort_by_key(|(rel, _)| rel.len());
            let ws_root = layout.workspace_dir();
            #[cfg(target_os = "linux")]
            {
                use std::ffi::CString;
                use std::os::unix::fs::OpenOptionsExt;
                use std::os::unix::io::AsRawFd;
                if let Ok(root_f) = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&ws_root)
                {
                    for (rel, _) in restricted_dirs {
                        if let Ok(mut cur) = root_f.try_clone() {
                            let mut ok = true;
                            for seg in rel.split('/') {
                                let Ok(cseg) = CString::new(seg.as_bytes()) else { ok = false; break; };
                                match crate::image::linux_open_dir_at_lifting_mode(cur.as_raw_fd(), &cseg, 0o700, 0o700) {
                                    Ok((next_f, lifted)) => {
                                        if let Some(orig) = lifted && let Ok(dup) = next_f.try_clone() {
                                            ws_dir_guard.dirs.push((dup, orig));
                                        }
                                        cur = next_f;
                                    }
                                    Err(_) => { ok = false; break; }
                                }
                            }
                            let _ = ok;
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                for (rel, _) in restricted_dirs {
                    let p = ws_root.join(rel);
                    if let Ok(sm) = fs::symlink_metadata(&p) && !sm.file_type().is_symlink() && sm.is_dir() {
                        let orig = sm.permissions().mode() & 0o7777;
                        if (orig & 0o700) != 0o700 && fs::set_permissions(&p, fs::Permissions::from_mode(orig | 0o700)).is_ok() {
                            ws_dir_guard.dirs.push((p, orig));
                        }
                    }
                }
            }
        }
        if let Err(e) = run_parallel_bounded(&objects, 8, |(rel, sha, gen_id)| {
            let mut file = tempfile::NamedTempFile::new_in(&layout.root)?;
            let (_, actual_sha) = copy_file_and_sha256(&layout.workspace_dir().join(rel), file.as_file_mut())?;
            file.as_file_mut().flush()?;
            if actual_sha != **sha { return Err(SandboxError::conflict("workspace changed during upload")); }
            let temp_path = file.into_temp_path();
            let blob_key = Self::blob_key(&layout.id, "files", sha, Some(gen_id.as_str()));
            store.put_file_with_sha256(&blob_key, temp_path.as_ref(), Some(sha.as_str()))?;
            lock_unpoisoned(&newly_uploaded_blobs).push(blob_key);
            let path = temp_path.to_path_buf();
            lock_unpoisoned(&staged_temps).push(temp_path);
            lock_unpoisoned(&staged_blobs).insert(("files".into(), (*sha).clone()), (path, Some((*sha).clone())));
            Ok(())
        }) {
            cleanup_uncommitted_blobs(&newly_uploaded_blobs);
            return Err(e);
        }
        {
            let mut sb = lock_unpoisoned(&staged_blobs);
            for rel in &to_upload {
                if let Some(ManifestEntry::File { sha256, mode, .. }) = snap.entries.get(rel)
                    && (*mode & 0o400) != 0
                {
                    sb.entry(("files".into(), sha256.clone())).or_insert_with(|| (layout.workspace_dir().join(rel), Some(sha256.clone())));
                }
            }
        }
        if let Some(rm) = prev_immutable.filter(|rm| rm.config_sha256 == snap.config_sha256) {
            if let Some(g) = Self::lookup_blob_gen(rm, &prev_file_blob_gens, "config", &snap.config_sha256) {
                new_blob_gens.insert(Self::blob_gen_map_key("config", &snap.config_sha256), g.to_string());
            }
        } else {
            let gen_id = format!("r{next_rev}_{}", crate::crypto::random_token_hex(8)?);
            let cfg_blob = Self::blob_key(&layout.id, "config", &snap.config_sha256, Some(&gen_id));
            if let Err(e) = store.put(&cfg_blob, &snap.cfg_bytes, Some("application/json")) {
                cleanup_uncommitted_blobs(&newly_uploaded_blobs);
                return Err(e);
            }
            new_blob_gens.insert(Self::blob_gen_map_key("config", &snap.config_sha256), gen_id);
            lock_unpoisoned(&newly_uploaded_blobs).push(cfg_blob);
        }
        for (category, digest, prev_digest, dir) in [
            ("sealed", &snap.sealed_bins_sha256, prev_immutable.and_then(|rm| rm.sealed_bins_sha256.as_ref()), layout.sealed_bins_dir()),
            ("upper", &snap.upper_sha256, prev_immutable.and_then(|rm| rm.upper_sha256.as_ref()), layout.upper_dir()),
        ] {
            if let Some(sha) = digest {
                if let Some(rm) = prev_immutable && prev_digest == Some(sha) {
                    if let Some(g) = Self::lookup_blob_gen(rm, &prev_file_blob_gens, category, sha) {
                        new_blob_gens.insert(Self::blob_gen_map_key(category, sha), g.to_string());
                    }
                    if category == "upper" && is_encrypted && layout.upper_enc_path().is_file() {
                        lock_unpoisoned(&staged_blobs).insert((category.into(), sha.clone()), (layout.upper_enc_path(), Some(sha.clone())));
                    }
                } else {
                    let gen_id = format!("r{next_rev}_{}", crate::crypto::random_token_hex(8)?);
                    let key = Self::blob_key(&layout.id, category, sha, Some(&gen_id));
                    let put_res: Result<()> = if category == "upper" && is_encrypted {
                        store.put_file_with_sha256(&key, &layout.upper_enc_path(), Some(sha.as_str()))?;
                        lock_unpoisoned(&staged_blobs).insert((category.into(), sha.clone()), (layout.upper_enc_path(), Some(sha.clone())));
                        Ok(())
                    } else {
                        let archive = tempfile::NamedTempFile::new_in(&layout.root)?;
                        let tar_sha = pack_dir_targz_with_sha256(&dir, archive.path())?;
                        let temp_path = archive.into_temp_path();
                        store.put_file_with_sha256(&key, temp_path.as_ref(), Some(&tar_sha))?;
                        let path = temp_path.to_path_buf();
                        lock_unpoisoned(&staged_temps).push(temp_path);
                        lock_unpoisoned(&staged_blobs).insert((category.into(), sha.clone()), (path, Some(tar_sha)));
                        Ok(())
                    };
                    if let Err(e) = put_res { cleanup_uncommitted_blobs(&newly_uploaded_blobs); return Err(e); }
                    new_blob_gens.insert(Self::blob_gen_map_key(category, sha), gen_id);
                    lock_unpoisoned(&newly_uploaded_blobs).push(key);
                }
            }
        }

        // Phase 2: Re-verify storage fence right before committing `workspace_manifest.json`
        if expected_epoch.is_some() {
            let latest_rm = Self::fetch_remote_manifest(&layout.id, store)?;
            current_owner = Self::check_fence(&layout.id, expected_epoch, latest_rm.as_ref(), store, true)?;
            if let Some(rm) = latest_rm && rm.revision > base_revision && !force {
                cleanup_uncommitted_blobs(&newly_uploaded_blobs);
                return Err(SandboxError::conflict(format!("remote sandbox '{}' advanced to revision {} during push (base={base_revision})", layout.id, rm.revision)));
            }
        }

        let live_entries = snap.entries.clone();
        let live_file_blob_gens = new_file_blob_gens.clone();
        let (ciphertext_manifest_b64, plain_entries) = if is_encrypted {
            let ct = seal_json(dek.unwrap(), &manifest_domain_aad(&layout.id, next_rev), &SealedManifestPayload {
                entries: snap.entries, encrypted_index: snap.encrypted_index, file_blob_gens: new_file_blob_gens,
            })?;
            (Some(base64::engine::general_purpose::STANDARD.encode(ct)), BTreeMap::new())
        } else { (None, snap.entries) };

        let new_manifest = WorkspaceManifest {
            sandbox_id: layout.id.clone(), revision: next_rev, lease_epoch: expected_epoch, updated_at: Utc::now(),
            immutable_objects: true, mirror_pending: true, volume_write: None, owner: current_owner,
            config_sha256: snap.config_sha256, sealed_bins_sha256: snap.sealed_bins_sha256, upper_sha256: snap.upper_sha256,
            encrypted: is_encrypted, ciphertext_manifest_b64, entries: plain_entries, blob_gens: new_blob_gens,
        };
        let committed = match store.put_conditional(&publish_key, &serde_json::to_vec_pretty(&new_manifest)?, base_tag.as_deref()) {
            Ok(meta) => meta,
            Err(e) => {
                // Only clean up newly uploaded blobs if manifest readback succeeds AND proves none of
                // our newly uploaded blobs was committed (preserving them if readback transiently fails).
                if let Ok((cur_rm, _, _)) = Self::fetch_remote_manifest_with_etag(&layout.id, store) {
                    let cur_live: HashSet<String> = match cur_rm.as_ref() {
                        Some(rm) => match extract_manifest_payload(rm, dek) {
                            Ok((e_map, _, fg)) => Self::collect_manifest_blob_keys(&layout.id, rm, &e_map, &fg),
                            Err(_) => return Err(e),
                        },
                        None => HashSet::new(),
                    };
                    let safe_to_del: Vec<String> = lock_unpoisoned(&newly_uploaded_blobs)
                        .iter()
                        .filter(|k| !prev_blob_keys.contains(*k) && !cur_live.contains(*k))
                        .cloned()
                        .collect();
                    if !safe_to_del.is_empty() { let _ = run_parallel_bounded(&safe_to_del, 8, |k| store.delete(k)); }
                }
                return Err(e);
            }
        };
        if let Some(ref alias) = snap.cfg.name {
            Self::register_alias(alias, &layout.id, store)?;
        }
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
        let mirror_delta = remote_manifest.as_ref().map(|_| (to_upload.as_slice(), to_delete.as_slice()));
        let mirror_res = Self::finish_mirror(&layout.id, &new_manifest, mirror_delta, Some(&local_ctx), dek, committed.etag.as_deref(), store);
        drop(staged_temps);
        drop(ws_dir_guard);
        let _done_etag = mirror_res?;

        // Phase 3: Safely reclaim strictly superseded blobs (`prev_blob_keys` not in `live_blob_keys`)
        // and any prior uncommitted orphan blobs whose generation revision is `<= next_rev`.
        // Because every future revision allocates fresh `.r{rev}_{rand}` keys for any non-live content,
        // deleting these keys cannot affect any concurrently advancing revision even if GC is paused.
        let live_blob_keys = Self::collect_manifest_blob_keys(&layout.id, &new_manifest, &live_entries, &live_file_blob_gens);
        let obsolete_blobs: Vec<String> = prev_blob_keys
            .into_iter()
            .filter(|k| !live_blob_keys.contains(k))
            .chain(
                pre_existing_orphans
                    .into_iter()
                    .filter(|k| !live_blob_keys.contains(k) && parse_blob_gen_rev(k).is_some_and(|r| r <= next_rev)),
            )
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !obsolete_blobs.is_empty() {
            let _ = run_parallel_bounded(&obsolete_blobs, 8, |k| store.delete(k));
        }

        Ok(SyncTransferSummary::new(&layout.id, next_rev, to_upload.len(), to_delete.len(), 0))
    }

    fn finish_mirror(
        expected_id: &str, manifest: &WorkspaceManifest, delta: Option<(&[String], &[String])>,
        local_ctx: Option<&LocalMirrorContext<'_>>, dek: Option<&Dek>, tag: Option<&str>, store: &dyn ObjectStore,
    ) -> Result<Option<String>> {
        if manifest.sandbox_id != expected_id {
            return Err(SandboxError::obj_store(format!("manifest sandbox_id '{}' does not match expected '{expected_id}'", manifest.sandbox_id)));
        }
        let (id, key, expected) = (expected_id, Self::manifest_key(expected_id), tag.ok_or_else(|| SandboxError::obj_store("missing manifest ETag"))?);
        let current = || -> Result<()> {
            if Self::etag(&key, store)?.as_deref() != Some(expected) { return Err(SandboxError::conflict("manifest changed while publishing public paths")); }
            Ok(())
        };
        let (entries, _, file_blob_gens) = extract_manifest_payload(manifest, dek)?;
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
                let src_blob_key = Self::blob_for_manifest(id, manifest, &file_blob_gens, category, digest);
                if !store.get_to_file(&src_blob_key, file.path())? {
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
            let cfg_blob = Self::blob_for_manifest(id, manifest, &file_blob_gens, "config", &manifest.config_sha256);
            if let Some(raw) = store.get(&cfg_blob)? {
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
        let done_meta = store.put_conditional(&key, &serde_json::to_vec_pretty(&done)?, Some(expected))?;
        Ok(done_meta.etag)
    }

    pub fn pull_if_needed(ctx: &AppContext, sandbox_id: &str, store: &dyn ObjectStore, force: bool, master_kek: Option<&Kek>) -> Result<Option<SyncTransferSummary>> {
        let span = tracing::info_span!("rsandbox.sync.pull", sandbox_id = %sandbox_id, backend = %store.backend_kind());
        let _enter = span.enter();
        observe_sync_op("pull", store.backend_kind(), std::time::Instant::now(), Self::pull_if_needed_inner(ctx, sandbox_id, store, force, master_kek))
    }

    fn pull_if_needed_inner(ctx: &AppContext, sandbox_id: &str, store: &dyn ObjectStore, force: bool, master_kek: Option<&Kek>) -> Result<Option<SyncTransferSummary>> {
        let Some(remote_manifest) = Self::fetch_remote_manifest(sandbox_id, store)? else { return Ok(None) };
        let layout = SandboxLayout::new(ctx, sandbox_id);
        layout.recover_storage()?;
        let local_state = Self::load_local_sync_state(&layout);
        if let Some(ls) = &local_state && layout.config_path().is_file() && ls.synced_revision >= remote_manifest.revision && !force {
            check_workspace(&layout.root, remote_manifest.encrypted)?;
            return Ok(Some(SyncTransferSummary::noop(sandbox_id, ls.synced_revision)));
        }

        let cfg_key = if remote_manifest.immutable_objects {
            Self::blob_key(sandbox_id, "config", &remote_manifest.config_sha256, remote_manifest.blob_gens.get(&Self::blob_gen_map_key("config", &remote_manifest.config_sha256)).map(String::as_str))
        } else { Self::config_key(sandbox_id) };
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

        let (target_entries, target_enc_index, target_file_blob_gens) = extract_manifest_payload(&remote_manifest, dek_opt.as_ref())?;
        let (existing_entries, local_sealed_sha, local_upper_sha) = if layout.config_path().is_file() {
            match capture_local_snapshot(&layout, local_state.as_ref().map(|s| &s.file_cache), dek_opt.as_ref(), Some(store), false, !force) {
                Ok(local_snap) => {
                    if !force {
                        if snapshot_matches_manifest(&local_snap, &remote_manifest, &target_entries, &target_enc_index) {
                            let rev = remote_manifest.revision;
                            Self::save_local_sync_state(&layout, &LocalSyncState { synced_revision: rev, manifest: remote_manifest, file_cache: local_snap.file_cache })?;
                            return Ok(Some(SyncTransferSummary::noop(sandbox_id, rev)));
                        }
                        match &local_state {
                            Some(ls) => {
                                let (prev_entries, prev_enc_idx, _) = extract_manifest_payload(&ls.manifest, dek_opt.as_ref())?;
                                if !snapshot_matches_manifest(&local_snap, &ls.manifest, &prev_entries, &prev_enc_idx) {
                                    return Err(SandboxError::conflict(format!(
                                        "sandbox '{sandbox_id}' has unsynced local modifications while remote is at revision {} (pass --force to discard local edits)", remote_manifest.revision
                                    )));
                                }
                            }
                            None => {
                                return Err(SandboxError::conflict(format!(
                                    "sandbox '{sandbox_id}' has missing or uninitialized local sync state while remote is at revision {} (pass --force to overwrite local cache)",
                                    remote_manifest.revision
                                )));
                            }
                        }
                    }
                    (local_snap.entries, local_snap.sealed_bins_sha256, local_snap.upper_sha256)
                }
                Err(_) if force => (BTreeMap::new(), None, None),
                Err(e) => return Err(e),
            }
        } else { (BTreeMap::new(), None, None) };

        // Only the atomic commit may install workspace/. A failed repair must leave a missing
        // workspace missing, otherwise the next checkpoint could publish an empty revision.
        layout.ensure_auxiliary_dirs()?;

        let prev_cfg_opt = layout.load_config().ok();
        let (_, base_rootfs) = ImageManager::resolve_generation(ctx, &cfg.image, cfg.image_digest.as_deref(), Some(store))?;
        let cmd_base_stale = prev_cfg_opt.as_ref().is_some_and(|p| {
            p.allow_cmds != cfg.allow_cmds || p.image != cfg.image || p.image_digest != cfg.image_digest || p.env.get("PATH") != cfg.env.get("PATH")
        });
        let mut staged_cmd_base: Option<Option<tempfile::TempDir>> = None;
        if let Some(allow_cmds) = &cfg.allow_cmds {
            if !layout.cmd_base_dir().is_dir() || cmd_base_stale {
                let extra_dirs = cfg.env.get("PATH").map(|p| safe_readonly_path_dirs(p)).unwrap_or_default();
                let cb_stage = tempfile::Builder::new().prefix(".rsbx_cmd_base_pull_").tempdir_in(&layout.root)?;
                build_filtered_command_rootfs_with_extra_dirs(&base_rootfs, allow_cmds, &extra_dirs, cb_stage.path())?;
                staged_cmd_base = Some(Some(cb_stage));
            }
        } else if layout.cmd_base_dir().exists() {
            staged_cmd_base = Some(None);
        }

        // Phase 1: Stage & integrity-verify `sealed` / `upper` layers BEFORE touching live files.
        let mut staged_layers = Vec::new();
        for (category, digest, actual_local, local, legacy_key) in [
            ("sealed", &remote_manifest.sealed_bins_sha256, local_sealed_sha.as_ref(), layout.sealed_bins_dir(), Self::sealed_bins_key(sandbox_id)),
            ("upper", &remote_manifest.upper_sha256, local_upper_sha.as_ref(),
                if remote_manifest.encrypted { layout.upper_enc_path() } else { layout.upper_dir() },
                if remote_manifest.encrypted { Self::upper_enc_key(sandbox_id) } else { Self::upper_key(sandbox_id) }),
        ] {
            if digest.as_ref() == actual_local && (digest.is_none() || local.exists()) { continue; }
            let blob_gen = digest.as_deref().and_then(|h| Self::lookup_blob_gen(&remote_manifest, &target_file_blob_gens, category, h));
            staged_layers.push(stage_remote_layer(&layout, sandbox_id, category, digest.as_deref(), blob_gen, local, legacy_key, remote_manifest.immutable_objects, remote_manifest.encrypted, store)?);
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

        // Phase 2: Build target workspace in an isolated staging directory (reusing unchanged
        // local blobs via hardlink/copy) so live `workspace/` is NEVER mutated before commit.
        let ws_stage = tempfile::Builder::new().prefix(".rsbx_ws_pull_").tempdir_in(&layout.root)?;
        let (downloaded, new_cache) = materialize_entries(
            ws_stage.path(), Some(&layout.workspace_dir()), &target_entries, &existing_entries, remote_manifest.encrypted,
            |rel, sha| if remote_manifest.immutable_objects {
                Self::blob_for_manifest(sandbox_id, &remote_manifest, &target_file_blob_gens, "files", sha)
            } else { Self::workspace_file_key(sandbox_id, rel) }, store,
        )?;

        // Phase 3: Commit workspace, staged layers, work/VFS cleanup, config, encrypted index,
        // and `.sync_state.json` under ONE journaled atomic transaction so EIO/crash rolls back
        // or rolls forward ALL artifacts together without revision or VFS skew.
        let mut upper_or_sealed_changed = !staged_layers.is_empty() || staged_cmd_base.is_some() || force;
        if prev_cfg_opt.as_ref().is_none_or(|p| {
            p.image != cfg.image
                || p.image_digest != cfg.image_digest
                || p.allow_cmds != cfg.allow_cmds
                || p.writable_rootfs != cfg.writable_rootfs
                || p.env.get("PATH") != cfg.env.get("PATH")
        }) {
            upper_or_sealed_changed = true;
        }
        let mut plain_upper_changed = false;
        let mut dir_commits = vec![crate::storage::StagedDirCommit { target_name: "workspace", stage: Some(ws_stage) }];
        if let Some(cb) = staged_cmd_base {
            dir_commits.push(crate::storage::StagedDirCommit { target_name: "cmd_base", stage: cb });
        }
        let mut file_commits = Vec::with_capacity(8);
        let mut keep_layer_stages = Vec::new();
        for layer in staged_layers {
            let is_plain_upper = !layer.is_file && layer.local == layout.upper_dir();
            if is_plain_upper { plain_upper_changed = true; }
            if layer.is_file {
                let target_name = if layer.local == layout.upper_enc_path() { "upper.enc" } else { continue };
                let content = if layer.remove_if_none {
                    crate::storage::StagedFileContent::Remove
                } else {
                    crate::storage::StagedFileContent::FilePath(layer.next)
                };
                file_commits.push(crate::storage::StagedFileCommit { target_name, content, mode: None, fsync: true });
                keep_layer_stages.push(layer.stage);
            } else {
                let target_name = if layer.local == layout.upper_dir() { "upper" } else { "sealed_bins" };
                dir_commits.push(crate::storage::StagedDirCommit { target_name, stage: layer.next_dir });
                drop(layer.stage);
            }
        }
        if plain_upper_changed {
            let work_stage = tempfile::Builder::new().prefix(".rsbx_work_pull_").tempdir_in(&layout.root)?;
            dir_commits.push(crate::storage::StagedDirCommit { target_name: "work", stage: Some(work_stage) });
        }
        if upper_or_sealed_changed {
            crate::storage::vfs::push_vfs_removal_commits(&layout, &mut dir_commits, &mut file_commits);
        }
        file_commits.push(crate::storage::StagedFileCommit {
            target_name: "config.json",
            content: crate::storage::StagedFileContent::Bytes(cfg_bytes),
            mode: None,
            fsync: true,
        });
        if let (Some(enc_idx), Some(dek)) = (&target_enc_index, &dek_opt) {
            let idx_bytes = crate::storage::encrypted_ws::encode_encrypted_index_bytes(&layout.id, dek, enc_idx)?;
            file_commits.push(crate::storage::StagedFileCommit {
                target_name: ".encrypted_index.json",
                content: crate::storage::StagedFileContent::Bytes(idx_bytes),
                mode: None,
                fsync: true,
            });
        }
        let rev = remote_manifest.revision;
        let sync_state_bytes = serde_json::to_vec(&LocalSyncState { synced_revision: rev, manifest: remote_manifest, file_cache: new_cache })?;
        file_commits.push(crate::storage::StagedFileCommit {
            target_name: ".sync_state.json",
            content: crate::storage::StagedFileContent::Bytes(sync_state_bytes),
            mode: None,
            fsync: true,
        });
        if fs::symlink_metadata(layout.sync_meta_path()).is_ok() {
            file_commits.push(crate::storage::StagedFileCommit {
                target_name: ".sync_meta.json",
                content: crate::storage::StagedFileContent::Remove,
                mode: None,
                fsync: false,
            });
        }
        crate::storage::commit_sandbox_state_atomic(&layout, dir_commits, file_commits)?;
        drop(keep_layer_stages);

        if let Ok(m) = fs::symlink_metadata(layout.sync_state_path()) {
            Self::write_sync_meta_sidecar(&layout, rev, &m);
        }
        if let Some(alias) = &cfg.name {
            let _ = fs::create_dir_all(ctx.aliases_dir());
            let _ = atomic_write_file(&ctx.aliases_dir().join(alias), cfg.id.as_bytes(), None, false);
        }
        layout.invalidate_usage_cache();
        Ok(Some(SyncTransferSummary::new(sandbox_id, rev, 0, 0, downloaded)))
    }

    pub fn status(layout: &SandboxLayout, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<SyncStatusReport> {
        if layout.needs_storage_recovery() { layout.recover_storage()?; }
        let (local_cached, local_state, remote_manifest) = (layout.config_path().is_file(), Self::load_local_sync_state(layout), Self::fetch_remote_manifest(&layout.id, store)?);
        let encrypted = remote_manifest.as_ref().map(|m| m.encrypted).or_else(|| layout.load_config().ok().map(|c| c.encryption.is_some())).unwrap_or(false);
        let (mut pending_uploads, mut pending_deletes, mut pending_meta_change) = (Vec::new(), Vec::new(), remote_manifest.as_ref().is_some_and(|m| m.mirror_pending));
        if local_cached {
            let local_snap = capture_local_snapshot(layout, local_state.as_ref().map(|s| &s.file_cache), dek, Some(store), false, false)?;
            if let Some(bm) = remote_manifest.as_ref().or_else(|| local_state.as_ref().map(|ls| &ls.manifest)) {
                let (base_entries, base_enc_idx, _) = extract_manifest_payload(bm, dek)?;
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
        let manifest_key = Self::manifest_key(sandbox_id);
        let mut deleted_manifest = false;
        if store.head(&manifest_key)?.is_some() {
            store.delete(&manifest_key)?;
            deleted_manifest = true;
        }
        let keys: Vec<String> = store.list(&prefix)?.into_iter()
            .filter(|o| o.key.starts_with(&prefix) && o.key != manifest_key)
            .map(|o| o.key)
            .collect();
        let count = keys.len() + usize::from(deleted_manifest);
        run_parallel_bounded(&keys, 8, |key| store.delete(key))?;
        if let Some(a) = alias { Self::unregister_alias_if_owned(a, sandbox_id, store)?; }
        Ok(count)
    }

    pub fn push_snapshot(layout: &SandboxLayout, snap_name: &str, sync_upper: bool, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<()> {
        let (snap_dir, base_prefix) = (layout.snapshots_dir().join(snap_name), format!("sandboxes/{}/_snapshots/{snap_name}", layout.id));
        check_workspace(&snap_dir, dek.is_some())?;
        let snap_ws = snap_dir.join("workspace");
        let meta_key = format!("{base_prefix}/meta.json");
        let read_remote_meta = || -> Result<(Option<RemoteSnapshotMeta>, Option<String>)> {
            match store.get_with_etag(&meta_key)? {
                Some((bytes, etag)) => Ok((serde_json::from_slice::<RemoteSnapshotMeta>(&bytes).ok(), etag)),
                None => Ok((None, None)),
            }
        };
        let (mut prev_meta_opt, mut prev_etag) = read_remote_meta()?;
        let snap_enc_index = dek.map(|d| read_encrypted_index_at(&layout.id, &snap_dir.join(".encrypted_index.json"), d)).transpose()?;
        let scan = scan_ws_dir(&snap_ws, None, dek.is_some(), snap_enc_index.as_ref())?;
        let upload_files: Vec<(String, String)> = scan.entries.iter().filter_map(|(rel, e)| match e {
            ManifestEntry::File { sha256, .. } => Some((rel.clone(), sha256.clone())), _ => None,
        }).collect();

        // Write all payload objects into an isolated per-generation prefix so overwriting an
        // existing snapshot never mutates or corrupts the previous committed recovery point.
        let generation = format!("g_{}", crate::crypto::random_token_hex(12)?);
        let gen_prefix = format!("{base_prefix}/_gens/{generation}");
        let written_gen_keys: Mutex<Vec<String>> = Mutex::new(Vec::with_capacity(upload_files.len() + 4));
        let cleanup_failed_gen = |keys: &Mutex<Vec<String>>| {
            let list: Vec<String> = lock_unpoisoned(keys).clone();
            if !list.is_empty() { let _ = run_parallel_bounded(&list, 8, |k| store.delete(k)); }
        };

        let stage_res: Result<(String, bool)> = (|| {
            run_parallel_bounded(&upload_files, 8, |(rel, sha)| {
                let key = format!("{gen_prefix}/workspace/{rel}");
                store.put_file_with_sha256(&key, &snap_ws.join(rel), Some(sha.as_str()))?;
                lock_unpoisoned(&written_gen_keys).push(key);
                Ok(())
            })?;

            let mut written_set: HashSet<String> = lock_unpoisoned(&written_gen_keys).iter().cloned().collect();
            let keychain_sha256 = upload_optional_file(store, format!("{gen_prefix}/keychain.db.b64"), &snap_dir.join("keychain.db.b64"), &mut written_set)?;
            if keychain_sha256.is_some() { lock_unpoisoned(&written_gen_keys).push(format!("{gen_prefix}/keychain.db.b64")); }
            let (entries_sha256, uploaded_upper) = if let Some(d) = dek {
                let encrypted_index_sha256 = upload_optional_file(store, format!("{gen_prefix}/encrypted_index.enc"), &snap_dir.join(".encrypted_index.json"), &mut written_set)?;
                if encrypted_index_sha256.is_some() { lock_unpoisoned(&written_gen_keys).push(format!("{gen_prefix}/encrypted_index.enc")); }
                let upper_sha256 = if sync_upper { upload_optional_file(store, format!("{gen_prefix}/upper.enc"), &snap_dir.join("upper.enc"), &mut written_set)? } else { None };
                let has_up = upper_sha256.is_some();
                if has_up { lock_unpoisoned(&written_gen_keys).push(format!("{gen_prefix}/upper.enc")); }
                let snap_idx = SnapshotIndexV2 { format_version: 2, entries: scan.entries, encrypted_index_sha256, upper_sha256, keychain_sha256 };
                let (ct, k) = (seal_json(d, &snapshot_index_domain_aad(&layout.id, snap_name), &snap_idx)?, format!("{gen_prefix}/entries.enc"));
                let sha = hex::encode(Sha256::digest(&ct));
                store.put(&k, &ct, Some("application/octet-stream"))?;
                lock_unpoisoned(&written_gen_keys).push(k);
                (sha, has_up)
            } else {
                let upper_sha256 = if sync_upper && snap_dir.join("upper").is_dir() {
                    let tmp = tempfile::NamedTempFile::new_in(layout.snapshots_dir())?;
                    let (tar_sha, k) = (pack_dir_targz_with_sha256(&snap_dir.join("upper"), tmp.path())?, format!("{gen_prefix}/upper.tar.gz"));
                    store.put_file_with_sha256(&k, tmp.path(), Some(&tar_sha))?;
                    lock_unpoisoned(&written_gen_keys).push(k);
                    Some(tar_sha)
                } else { None };
                let has_up = upper_sha256.is_some();
                let snap_idx = SnapshotIndexV2 { format_version: 2, entries: scan.entries, encrypted_index_sha256: None, upper_sha256, keychain_sha256 };
                let raw = serde_json::to_vec_pretty(&snap_idx)?;
                let sha = hex::encode(Sha256::digest(&raw));
                let k = format!("{gen_prefix}/entries.json");
                store.put(&k, &raw, Some("application/json"))?;
                lock_unpoisoned(&written_gen_keys).push(k);
                (sha, has_up)
            };
            Ok((entries_sha256, uploaded_upper))
        })();

        let (entries_sha256, uploaded_upper) = match stage_res {
            Ok(v) => v,
            Err(e) => {
                cleanup_failed_gen(&written_gen_keys);
                return Err(e);
            }
        };

        let local_meta: SnapshotMeta = serde_json::from_slice(&fs::read(snap_dir.join("meta.json"))?)?;
        let remote_meta = RemoteSnapshotMeta {
            meta: local_meta.clone(),
            generation: Some(generation.clone()),
            entries_sha256: Some(entries_sha256.clone()),
            has_remote_upper: Some(uploaded_upper),
        };
        let meta_bytes = serde_json::to_vec_pretty(&remote_meta)?;

        // Commit `meta.json` via CAS so we know the exact prior generation we strictly superseded.
        // Never touch concurrent publishers' uncommitted `_gens/*` prefixes, and never delete our
        // own staged generation if readback after a transport error fails.
        let mut committed = false;
        let mut committed_etag = None;
        let mut superseded_meta = None;
        for attempt in 0..8 {
            match store.put_conditional(&meta_key, &meta_bytes, prev_etag.as_deref()) {
                Ok(meta) => {
                    committed = true;
                    committed_etag = meta.etag;
                    superseded_meta = prev_meta_opt.take();
                    break;
                }
                Err(e) if e.code == ErrorCode::SyncConflict && attempt + 1 < 8 => {
                    let (cur_meta, cur_etag) = read_remote_meta()?;
                    if cur_meta.as_ref().and_then(|m| m.generation.as_deref()) == Some(generation.as_str()) {
                        committed = true;
                        committed_etag = cur_etag;
                        superseded_meta = prev_meta_opt.take();
                        break;
                    }
                    prev_meta_opt = cur_meta;
                    prev_etag = cur_etag;
                }
                Err(e) => {
                    match store.get_with_etag(&meta_key) {
                        Ok(Some((bytes, cur_etag))) => match serde_json::from_slice::<RemoteSnapshotMeta>(&bytes) {
                            Ok(rm) if rm.generation.as_deref() == Some(generation.as_str()) => {
                                committed = true;
                                committed_etag = cur_etag;
                                superseded_meta = prev_meta_opt.take();
                                break;
                            }
                            Ok(_) => {
                                cleanup_failed_gen(&written_gen_keys);
                                return Err(e);
                            }
                            Err(_) => return Err(e),
                        },
                        Ok(None) => {
                            cleanup_failed_gen(&written_gen_keys);
                            return Err(e);
                        }
                        // Readback failed: commit outcome is uncertain, so preserve our staged generation!
                        Err(_) => return Err(e),
                    }
                }
            }
        }
        if !committed {
            cleanup_failed_gen(&written_gen_keys);
            return Err(SandboxError::conflict(format!("failed to publish snapshot '{snap_name}' after concurrent updates")));
        }

        let marker = LocalRemoteSnapshotMarker {
            generation: Some(generation.clone()),
            entries_sha256: Some(entries_sha256),
            meta_etag: committed_etag,
            created_at: local_meta.created_at,
            file_count: local_meta.file_count,
            total_bytes: local_meta.total_bytes,
            local_only_upper: Some(!sync_upper && (snap_dir.join("upper.enc").is_file() || snap_dir.join("upper").is_dir())),
        };
        atomic_write_file(&snap_dir.join(".remote_meta.json"), &serde_json::to_vec(&marker)?, None, true)?;

        // Reclaim ONLY the single generation strictly superseded by our winning CAS.
        if let Some(old_meta) = superseded_meta {
            let obsolete: Vec<String> = match old_meta.generation.as_deref() {
                Some(old_gen) if old_gen != generation && crate::image::validate_identifier(old_gen, "snapshot generation").is_ok() => {
                    let old_prefix = format!("{base_prefix}/_gens/{old_gen}/");
                    store.list(&old_prefix).unwrap_or_default().into_iter().filter(|o| o.key.starts_with(&old_prefix)).map(|o| o.key).collect()
                }
                None => {
                    let gens_prefix = format!("{base_prefix}/_gens/");
                    store.list(&format!("{base_prefix}/")).unwrap_or_default().into_iter()
                        .filter(|o| o.key != meta_key && !o.key.starts_with(&gens_prefix))
                        .map(|o| o.key).collect()
                }
                _ => Vec::new(),
            };
            if !obsolete.is_empty() { let _ = run_parallel_bounded(&obsolete, 8, |k| store.delete(k)); }
        }
        Ok(())
    }

    fn local_snapshot_matches_remote(snap_dir: &Path, remote_meta: &RemoteSnapshotMeta, meta_etag: Option<&str>, encrypted: bool) -> Result<bool> {
        let marker_path = snap_dir.join(".remote_meta.json");
        let marker = match fs::read(&marker_path) {
            Ok(raw) => serde_json::from_slice::<LocalRemoteSnapshotMarker>(&raw).ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let has_upper = || -> Result<bool> {
            Ok(snap_dir.join("upper.enc").try_exists()? || snap_dir.join("upper").try_exists()?)
        };
        let Some(local_marker) = marker else {
            // ST-09: If the remote snapshot authoritatively carries `upper`, allow safe re-pull
            // self-healing instead of permanently wedging when `.remote_meta.json` was not written.
            if has_upper()? && remote_meta.has_remote_upper != Some(true) {
                return Err(SandboxError::io_err("cannot verify snapshot upper without a valid cache marker"));
            }
            return Ok(false);
        };
        let same_generation = if remote_meta.generation.is_some() {
            local_marker.generation == remote_meta.generation && local_marker.entries_sha256 == remote_meta.entries_sha256
        } else {
            local_marker.generation.is_none()
                && (meta_etag.is_none() || local_marker.meta_etag.as_deref() == meta_etag)
                && local_marker.created_at == remote_meta.meta.created_at
                && local_marker.file_count == remote_meta.meta.file_count
                && local_marker.total_bytes == remote_meta.meta.total_bytes
        };
        if !same_generation { return Ok(false); }
        // Refresh legacy caches once to obtain a digest, unless a refresh could discard a local upper.
        let local_only = match local_marker.local_only_upper {
            Some(value) => value,
            None if has_upper()? => true,
            None => return Ok(false),
        };
        match read_snapshot_meta(snap_dir, &remote_meta.meta.name, encrypted, false) {
            Ok(_) => Ok(true),
            Err(e) if local_only => Err(e),
            Err(_) => Ok(false),
        }
    }

    /// Synchronizes local snapshot cache with the remote authoritative snapshot `meta.json`.
    /// Caller must hold the per-snapshot exclusive lock (`layout.snapshot_lock_path(snap_name)`).
    pub fn sync_snapshot_from_remote(layout: &SandboxLayout, snap_name: &str, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<bool> {
        let base_prefix = format!("sandboxes/{}/_snapshots/{snap_name}", layout.id);
        let snap_dir = layout.snapshots_dir().join(snap_name);
        let Some((meta_bytes, meta_etag)) = store.get_with_etag(&format!("{base_prefix}/meta.json"))? else {
            if snap_dir.exists() { let _ = force_remove_dir_all(&snap_dir); }
            return Ok(false);
        };
        let remote_meta: RemoteSnapshotMeta = serde_json::from_slice(&meta_bytes)?;
        if Self::local_snapshot_matches_remote(&snap_dir, &remote_meta, meta_etag.as_deref(), dek.is_some())? {
            return Ok(true);
        }
        Self::pull_snapshot_with_remote_meta(layout, snap_name, &base_prefix, &remote_meta, meta_etag, store, dek)?;
        Ok(true)
    }

    /// Lock-safe snapshot sync for concurrent readers (such as `fork --from-snapshot`).
    /// Acquires a shared per-snapshot lock on cache hits so concurrent forks run in parallel, and
    /// upgrades cleanly (drop-shared then exclusive) before mutating or evicting the shared local cache,
    /// returning the held lock so callers keep the snapshot stable while reading it.
    pub fn sync_snapshot_from_remote_locked(
        layout: &SandboxLayout, snap_name: &str, store: &dyn ObjectStore, dek: Option<&Dek>,
    ) -> Result<(bool, crate::storage::SandboxLock)> {
        let lock_path = layout.snapshot_lock_path(snap_name);
        let base_prefix = format!("sandboxes/{}/_snapshots/{snap_name}", layout.id);
        let snap_dir = layout.snapshots_dir().join(snap_name);

        let shared = crate::storage::SandboxLock::shared(&lock_path)?;
        match store.get_with_etag(&format!("{base_prefix}/meta.json"))? {
            None => {
                if !snap_dir.exists() { return Ok((false, shared)); }
            }
            Some((meta_bytes, meta_etag)) => {
                let remote_meta: RemoteSnapshotMeta = serde_json::from_slice(&meta_bytes)?;
                if Self::local_snapshot_matches_remote(&snap_dir, &remote_meta, meta_etag.as_deref(), dek.is_some())? {
                    return Ok((true, shared));
                }
            }
        }
        // Cache needs eviction or refresh: release shared lock before taking exclusive lock so
        // any concurrent fork currently copying `snap_dir` finishes cleanly first.
        drop(shared);
        let excl = crate::storage::SandboxLock::exclusive_blocking(&lock_path)?;
        let present = Self::sync_snapshot_from_remote(layout, snap_name, store, dek)?;
        Ok((present, excl))
    }

    pub fn pull_snapshot_to_local(layout: &SandboxLayout, snap_name: &str, store: &dyn ObjectStore, dek: Option<&Dek>) -> Result<bool> {
        let base_prefix = format!("sandboxes/{}/_snapshots/{snap_name}", layout.id);
        let Some((meta_bytes, meta_etag)) = store.get_with_etag(&format!("{base_prefix}/meta.json"))? else { return Ok(false) };
        let remote_meta: RemoteSnapshotMeta = serde_json::from_slice(&meta_bytes)?;
        Self::pull_snapshot_with_remote_meta(layout, snap_name, &base_prefix, &remote_meta, meta_etag, store, dek)?;
        Ok(true)
    }

    fn pull_snapshot_with_remote_meta(
        layout: &SandboxLayout, snap_name: &str, base_prefix: &str, remote_meta: &RemoteSnapshotMeta,
        meta_etag: Option<String>, store: &dyn ObjectStore, dek: Option<&Dek>,
    ) -> Result<()> {
        let data_prefix = match remote_meta.generation.as_deref() {
            Some(gen_id) => {
                crate::image::validate_identifier(gen_id, "snapshot generation")?;
                format!("{base_prefix}/_gens/{gen_id}")
            }
            None => base_prefix.to_string(),
        };
        let stored_idx: StoredSnapshotIndex = if let Some(d) = dek {
            let enc = store.get(&format!("{data_prefix}/entries.enc"))?.ok_or_else(|| SandboxError::obj_store(format!("encrypted snapshot '{snap_name}' is missing entries.enc")))?;
            if let Some(ref exp_sha) = remote_meta.entries_sha256 && hex::encode(Sha256::digest(&enc)) != *exp_sha {
                return Err(SandboxError::obj_store(format!("encrypted snapshot '{snap_name}' entries.enc checksum mismatch")));
            }
            unseal_json(d, &snapshot_index_domain_aad(&layout.id, snap_name), &enc)?
        } else if store.head(&format!("{data_prefix}/entries.enc"))?.is_some() {
            return Err(SandboxError::crypto_key("encrypted snapshot requires master key"));
        } else {
            let raw = store.get(&format!("{data_prefix}/entries.json"))?.ok_or_else(|| SandboxError::obj_store(format!("snapshot '{snap_name}' is missing entries.json")))?;
            if let Some(ref exp_sha) = remote_meta.entries_sha256 && hex::encode(Sha256::digest(&raw)) != *exp_sha {
                return Err(SandboxError::obj_store(format!("snapshot '{snap_name}' entries.json checksum mismatch")));
            }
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

        materialize_entries(&snap_ws, None, &entries, &BTreeMap::new(), dek.is_some(), |rel, _| format!("{data_prefix}/workspace/{rel}"), store)?;
        if dek.is_some() {
            if !is_v2 || exp_enc_idx_sha.is_some() {
                pull_verified_file(store, &format!("{data_prefix}/encrypted_index.enc"), &stage_dir.join(".encrypted_index.json"), exp_enc_idx_sha.as_deref(), true, &format!("encrypted snapshot '{snap_name}' encrypted_index.enc"))?;
            }
            if !is_v2 || exp_upper_sha.is_some() {
                pull_verified_file(store, &format!("{data_prefix}/upper.enc"), &stage_dir.join("upper.enc"), exp_upper_sha.as_deref(), false, &format!("snapshot '{snap_name}' upper.enc"))?;
            }
        } else if !is_v2 || exp_upper_sha.is_some() {
            let tmp_up = tempfile::NamedTempFile::new_in(&snaps_root)?;
            if pull_verified_file(store, &format!("{data_prefix}/upper.tar.gz"), tmp_up.path(), exp_upper_sha.as_deref(), false, &format!("snapshot '{snap_name}' upper.tar.gz"))? {
                let snap_up = stage_dir.join("upper");
                fs::create_dir_all(&snap_up)?;
                let _ = unpack_overlay_upper_targz(tmp_up.path(), &snap_up)?;
            }
        }
        if !is_v2 || exp_keychain_sha.is_some() {
            let kc_dst = stage_dir.join("keychain.db.b64");
            if pull_verified_file(store, &format!("{data_prefix}/keychain.db.b64"), &kc_dst, exp_keychain_sha.as_deref(), false, &format!("snapshot '{snap_name}' keychain.db.b64"))? {
                let _ = fs::set_permissions(&kc_dst, fs::Permissions::from_mode(0o600));
            }
        }
        check_workspace(stage_dir, dek.is_some())?;
        let marker = LocalRemoteSnapshotMarker {
            generation: remote_meta.generation.clone(),
            entries_sha256: remote_meta.entries_sha256.clone(),
            meta_etag,
            created_at: remote_meta.meta.created_at,
            file_count: remote_meta.meta.file_count,
            total_bytes: remote_meta.meta.total_bytes,
            local_only_upper: Some(false),
        };
        atomic_write_file(&stage_dir.join(".remote_meta.json"), &serde_json::to_vec(&marker)?, None, false)?;
        write_snapshot_meta(stage_dir, &remote_meta.meta)?;
        swap_tempdir_atomic(stage, &snaps_root.join(snap_name))?;
        Ok(())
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
        let base_prefix = format!("sandboxes/{sandbox_id}/_snapshots/{snap_name}");
        let meta_key = format!("{base_prefix}/meta.json");
        let supports_cond_del = store.supports_conditional_delete().unwrap_or(false);

        // Delete ONLY the committed `meta.json` (conditionally via ETag when supported) and the
        // single generation it pointed to. Never sweep `{base_prefix}/_gens/*` by prefix so a
        // concurrent publisher staging a new generation cannot have its unpublished payload wiped.
        let mut removed_meta: Option<Option<RemoteSnapshotMeta>> = None;
        for attempt in 0..8 {
            let Some((bytes, etag)) = store.get_with_etag(&meta_key)? else {
                return Ok(false);
            };
            let parsed = serde_json::from_slice::<RemoteSnapshotMeta>(&bytes).ok();
            let del_res = if supports_cond_del && let Some(ref tag) = etag {
                store.delete_conditional(&meta_key, tag)
            } else {
                store.delete(&meta_key)
            };
            match del_res {
                Ok(()) => {
                    removed_meta = Some(parsed);
                    break;
                }
                Err(e) if e.code == ErrorCode::SyncConflict && attempt + 1 < 8 => continue,
                Err(e) => return Err(e),
            }
        }
        let Some(meta_opt) = removed_meta else {
            return Err(SandboxError::conflict(format!("failed to delete snapshot '{snap_name}' after concurrent updates")));
        };

        let gens_prefix = format!("{base_prefix}/_gens/");
        let obsolete: Vec<String> = match meta_opt.as_ref().and_then(|m| m.generation.as_deref()) {
            Some(old_gen) if crate::image::validate_identifier(old_gen, "snapshot generation").is_ok() => {
                let old_prefix = format!("{gens_prefix}{old_gen}/");
                store.list(&old_prefix).unwrap_or_default().into_iter().filter(|o| o.key.starts_with(&old_prefix)).map(|o| o.key).collect()
            }
            _ => {
                // Legacy flat snapshot (no generation field): delete only non-`_gens/` objects.
                store.list(&format!("{base_prefix}/")).unwrap_or_default().into_iter()
                    .filter(|o| o.key != meta_key && !o.key.starts_with(&gens_prefix))
                    .map(|o| o.key).collect()
            }
        };
        if !obsolete.is_empty() {
            let _ = run_parallel_bounded(&obsolete, 8, |key| store.delete(key));
        }
        Ok(true)
    }
}

struct StagedLayer {
    stage: tempfile::TempDir,
    next_dir: Option<tempfile::TempDir>,
    next: PathBuf,
    local: PathBuf,
    is_file: bool,
    remove_if_none: bool,
}

#[allow(clippy::too_many_arguments)]
fn stage_remote_layer(
    layout: &SandboxLayout, sandbox_id: &str, category: &str, digest: Option<&str>, blob_gen: Option<&str>,
    local: PathBuf, legacy_key: String, immutable_objects: bool, encrypted: bool, store: &dyn ObjectStore,
) -> Result<StagedLayer> {
    let encrypted_upper = category == "upper" && encrypted;
    let stage = tempfile::Builder::new().prefix(".rsbx_layer_pull_").tempdir_in(&layout.root)?;
    let (next_dir, next) = if encrypted_upper {
        (None, stage.path().join("next"))
    } else {
        let nd = tempfile::Builder::new().prefix(".rsbx_layer_next_").tempdir_in(&layout.root)?;
        let p = nd.path().to_path_buf();
        (Some(nd), p)
    };
    if let Some(hash) = digest {
        let key = if immutable_objects { SyncEngine::blob_key(sandbox_id, category, hash, blob_gen) } else { legacy_key };
        let archive = stage.path().join("archive");
        if !store.get_to_file(&key, &archive)? { return Err(SandboxError::obj_store(format!("manifest references missing object {key}"))); }
        if encrypted_upper {
            if sha256_file(&archive)? != hash { return Err(SandboxError::obj_store("upper layer checksum mismatch")); }
            fs::rename(archive, &next)?;
        } else {
            let skipped = if category == "upper" { unpack_overlay_upper_targz(&archive, &next)? } else { unpack_targz_to_dir(&archive, &next)?; Default::default() };
            // Never count unpersisted whiteouts or opaque attributes in digest verification on Linux:
            // only actual on-disk deletion markers may satisfy the expected upper tree digest.
            #[cfg(target_os = "linux")]
            let unpacked_digest = {
                let _ = &skipped;
                compute_dir_tree_digest_with_overlay(&next, &[], &[])?
            };
            #[cfg(not(target_os = "linux"))]
            let unpacked_digest = compute_dir_tree_digest_with_overlay(&next, &skipped.whiteouts, &skipped.opaque_dirs)?;
            if unpacked_digest.as_deref() != Some(hash) {
                return Err(SandboxError::obj_store(format!("{category} layer tree checksum mismatch: expected {hash}, got {}", unpacked_digest.as_deref().unwrap_or("<empty>"))));
            }
        }
    }
    Ok(StagedLayer { stage, next_dir, next, local, is_file: encrypted_upper, remove_if_none: digest.is_none() })
}

type ExtractedManifestPayload = (
    BTreeMap<String, ManifestEntry>,
    Option<EncryptedWorkspaceIndex>,
    BTreeMap<String, String>,
);

fn extract_manifest_payload(
    manifest: &WorkspaceManifest,
    dek: Option<&Dek>,
) -> Result<ExtractedManifestPayload> {
    if !manifest.encrypted {
        let mut fg = BTreeMap::new();
        for (k, v) in &manifest.blob_gens {
            if let Some(sha) = k.strip_prefix("files/") { fg.insert(sha.to_string(), v.clone()); }
        }
        return Ok((manifest.entries.clone(), None, fg));
    }
    let d = dek.ok_or_else(|| SandboxError::crypto_key(format!("manifest for encrypted sandbox '{}' requires --key-file or RSANDBOX_MASTER_KEY", manifest.sandbox_id)))?;
    let b64 = manifest.ciphertext_manifest_b64.as_deref().ok_or_else(|| SandboxError::crypto_auth("encrypted workspace_manifest.json missing ciphertext_manifest_b64"))?;
    let ct = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| SandboxError::crypto_auth("invalid base64 in ciphertext_manifest_b64"))?;
    let payload: SealedManifestPayload = unseal_json(d, &manifest_domain_aad(&manifest.sandbox_id, manifest.revision), &ct)?;
    Ok((payload.entries, payload.encrypted_index, payload.file_blob_gens))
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
    let now = Utc::now();
    let mut ctx = WsScanCtx { ws_root: ws, prev_cache, is_encrypted, enc_index, now_sec: now.timestamp(), now_nsec: now.timestamp_subsec_nanos(), out: &mut out };
    scan_ws_iterative(ws, &mut ctx)?;
    Ok(out)
}

struct LocalSyncSnapshot {
    cfg: SandboxConfig, cfg_bytes: Vec<u8>, config_sha256: String, sealed_bins_sha256: Option<String>,
    upper_sha256: Option<String>, entries: BTreeMap<String, ManifestEntry>,
    file_cache: BTreeMap<String, CachedFileStat>, rehashed_any: bool, encrypted_index: Option<EncryptedWorkspaceIndex>,
}

fn capture_local_snapshot(
    layout: &SandboxLayout,
    prev_cache: Option<&BTreeMap<String, CachedFileStat>>,
    dek: Option<&Dek>,
    store: Option<&dyn ObjectStore>,
    checkpoint_wals: bool,
    verify_encrypted_hashes: bool,
) -> Result<LocalSyncSnapshot> {
    let cfg_bytes = fs::read(layout.config_path())?;
    let cfg: SandboxConfig = serde_json::from_slice(&cfg_bytes)?;
    let is_encrypted = cfg.encryption.is_some();
    if is_encrypted && dek.is_none() {
        return Err(SandboxError::crypto_key(format!("sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY to sync", layout.id)));
    }
    // An unavailable workspace must never become a valid deletion of every remote file.
    check_workspace(&layout.root, is_encrypted)?;
    if checkpoint_wals && !is_encrypted { crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(&layout.workspace_dir()); }
    let encrypted_index = match dek {
        Some(d) if is_encrypted => {
            let mut idx = load_encrypted_index(layout, d)?;
            if checkpoint_wals {
                let _ = crate::storage::sqlite::checkpoint_encrypted_sqlite_in_cache(layout, d, &mut idx)?;
            }
            Some(idx)
        }
        _ => None,
    };
    let WorkspaceScanResult { entries, file_cache, rehashed_any } = scan_ws_dir(&layout.workspace_dir(), prev_cache, is_encrypted, encrypted_index.as_ref())?;
    if verify_encrypted_hashes && let Some(ref idx) = encrypted_index {
        for (rel, meta) in &idx.entries {
            if let crate::storage::encrypted_ws::EncryptedEntryMeta::File { cipher_sha256, .. } = meta {
                match entries.get(rel) {
                    Some(ManifestEntry::File { sha256, .. }) if sha256 == cipher_sha256 => {}
                    Some(ManifestEntry::File { sha256, .. }) => {
                        return Err(SandboxError::crypto_auth(format!(
                            "encrypted workspace ciphertext/index mismatch for '{rel}': on-disk sha256={sha256}, index cipher_sha256={cipher_sha256}"
                        )));
                    }
                    _ => {
                        return Err(SandboxError::crypto_auth(format!(
                            "missing encrypted ciphertext blob for indexed file '{rel}'"
                        )));
                    }
                }
            }
        }
    }
    let config_sha256 = hex::encode(Sha256::digest(&cfg_bytes));
    let sealed_bins_sha256 = if cfg.sync_sealed_bins { compute_dir_tree_digest(&layout.sealed_bins_dir())? } else { None };
    let upper_sha256 = if cfg.writable_rootfs && cfg.sync_rootfs_upper {
        if is_encrypted { layout.upper_enc_path().is_file().then(|| sha256_file(&layout.upper_enc_path())).transpose()? }
        else {
            let _ = crate::storage::vfs::sync_vfs_changes_to_upper_with_store(layout, store)?;
            compute_dir_tree_digest(&layout.upper_dir())?
        }
    } else { None };
    Ok(LocalSyncSnapshot { cfg, cfg_bytes, config_sha256, sealed_bins_sha256, upper_sha256, entries, file_cache, rehashed_any, encrypted_index })
}

fn snapshot_matches_manifest(snap: &LocalSyncSnapshot, manifest: &WorkspaceManifest, manifest_entries: &BTreeMap<String, ManifestEntry>, manifest_enc_index: &Option<EncryptedWorkspaceIndex>) -> bool {
    manifest.config_sha256 == snap.config_sha256 && manifest.sealed_bins_sha256 == snap.sealed_bins_sha256
        && manifest.upper_sha256 == snap.upper_sha256 && manifest_entries == &snap.entries && manifest_enc_index == &snap.encrypted_index
}

#[cfg(not(target_os = "linux"))]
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

fn scan_ws_iterative(start: &Path, ctx: &mut WsScanCtx<'_>) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::io::{AsRawFd, FromRawFd};

        struct DirRestoreHandle {
            file: fs::File,
            orig_mode: Option<u32>,
        }
        impl Drop for DirRestoreHandle {
            fn drop(&mut self) {
                if let Some(orig) = self.orig_mode {
                    let _ = unsafe { libc::fchmod(self.file.as_raw_fd(), orig as libc::mode_t) };
                }
            }
        }
        fn readlinkat_os(dir_fd: libc::c_int, cname: &std::ffi::CStr) -> Result<String> {
            let mut buf = vec![0u8; 4096];
            loop {
                let n = unsafe { libc::readlinkat(dir_fd, cname.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
                if n < 0 { return Err(std::io::Error::last_os_error().into()); }
                let n = n as usize;
                if n < buf.len() {
                    buf.truncate(n);
                    return Ok(std::ffi::OsString::from_vec(buf).to_string_lossy().into_owned());
                }
                if buf.len() >= 64 * 1024 {
                    return Err(SandboxError::invalid_arg("symlink target exceeds 64 KiB"));
                }
                buf.resize(buf.len() * 2, 0);
            }
        }
        fn read_names(dir_fd: libc::c_int) -> Result<Vec<(String, CString)>> {
            let mut out = Vec::new();
            for entry in fs::read_dir(format!("/proc/self/fd/{dir_fd}"))? {
                let entry = entry?;
                let os_name = entry.file_name();
                let s = os_name.to_string_lossy().into_owned();
                let c = CString::new(os_name.as_bytes())
                    .map_err(|_| SandboxError::invalid_arg("NUL byte in workspace filename"))?;
                out.push((s, c));
            }
            Ok(out)
        }
        fn sha256_fd_file(dir_fd: libc::c_int, cname: &std::ffi::CStr, mode: u32) -> Result<String> {
            let fd = unsafe { libc::openat(dir_fd, cname.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if fd >= 0 {
                let f = unsafe { fs::File::from_raw_fd(fd) };
                return crate::crypto::sha256_reader(f);
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EACCES) && (mode & 0o400) == 0 {
                let pfd = unsafe { libc::openat(dir_fd, cname.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
                if pfd < 0 { return Err(std::io::Error::last_os_error().into()); }
                let pfile = unsafe { fs::File::from_raw_fd(pfd) };
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(pfile.as_raw_fd(), &mut st) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(SandboxError::invalid_arg("expected regular file during sync scan"));
                }
                let orig = (st.st_mode as u32) & 0o7777;
                crate::image::linux_chmod_opath_fd(pfile.as_raw_fd(), orig | 0o400)?;
                let proc_fd = CString::new(format!("/proc/self/fd/{}", pfile.as_raw_fd()))
                    .map_err(|_| SandboxError::invalid_arg("NUL in fd path"))?;
                let rfd = unsafe { libc::open(proc_fd.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
                if rfd < 0 {
                    let e2 = std::io::Error::last_os_error();
                    let _ = crate::image::linux_chmod_opath_fd(pfile.as_raw_fd(), orig);
                    return Err(e2.into());
                }
                let f = unsafe { fs::File::from_raw_fd(rfd) };
                let _ = unsafe { libc::fchmod(f.as_raw_fd(), orig as libc::mode_t) };
                return crate::crypto::sha256_reader(f);
            }
            Err(err.into())
        }

        struct ScanFrame {
            dir_h: DirRestoreHandle,
            prefix: String,
            names: Vec<(String, CString)>,
            depth: usize,
        }
        let cstart = CString::new(start.as_os_str().as_bytes())
            .map_err(|_| SandboxError::invalid_arg("NUL byte in workspace root"))?;
        let (root_f, root_orig) = crate::image::linux_open_dir_at_lifting_mode(libc::AT_FDCWD, &cstart, 0o500, 0o700)?;
        let root_h = DirRestoreHandle { file: root_f, orig_mode: root_orig };
        let root_names = read_names(root_h.file.as_raw_fd())?;
        let start_prefix = rel_to_str(start.strip_prefix(ctx.ws_root).unwrap_or(Path::new("")))?;
        let mut stack: Vec<ScanFrame> = vec![ScanFrame {
            dir_h: root_h,
            prefix: start_prefix,
            names: root_names,
            depth: 0,
        }];

        while let Some(ScanFrame { dir_h, prefix, mut names, depth }) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH {
                return Err(SandboxError::invalid_arg(format!(
                    "workspace directory nesting exceeds maximum supported depth ({})",
                    crate::storage::MAX_WORKSPACE_DEPTH
                )));
            }
            while let Some((fname_str, cname)) = names.pop() {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(dir_h.file.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::NotFound { continue; }
                    return Err(err.into());
                }
                let ftype = st.st_mode & libc::S_IFMT;
                let mode = (st.st_mode as u32) & 0o0777;
                let rel = if prefix.is_empty() { fname_str.clone() } else { format!("{prefix}/{fname_str}") };
                if !ctx.is_encrypted {
                    let is_transient = if let Some(base) = fname_str.strip_suffix("-shm") {
                        is_sqlite_database_file_at(dir_h.file.as_raw_fd(), base)
                    } else if let Some(base) = fname_str.strip_suffix("-wal").or_else(|| fname_str.strip_suffix("-journal")) {
                        ftype == libc::S_IFREG && st.st_size == 0 && is_sqlite_database_file_at(dir_h.file.as_raw_fd(), base)
                    } else {
                        false
                    };
                    if is_transient { continue; }
                } else {
                    let tracked = ctx.enc_index.is_some_and(|idx| idx.entries.contains_key(&rel));
                    if !tracked {
                        if fname_str.starts_with(".rsbx_enc_") || fname_str.starts_with(".rsbx_pull_") || fname_str.starts_with(".rsbx_tmp_") {
                            continue;
                        }
                        if ctx.enc_index.is_some() && ftype != libc::S_IFDIR {
                            continue;
                        }
                    }
                }
                if ftype == libc::S_IFDIR {
                    ctx.out.entries.insert(rel.clone(), ManifestEntry::Dir { mode });
                    let (child_f, child_orig) = crate::image::linux_open_dir_at_lifting_mode(dir_h.file.as_raw_fd(), &cname, 0o500, 0o700)?;
                    let child_h = DirRestoreHandle { file: child_f, orig_mode: child_orig };
                    let child_names = read_names(child_h.file.as_raw_fd())?;
                    stack.push(ScanFrame { dir_h, prefix, names, depth });
                    stack.push(ScanFrame { dir_h: child_h, prefix: rel, names: child_names, depth: depth + 1 });
                    break;
                } else if ftype == libc::S_IFLNK {
                    let target = readlinkat_os(dir_h.file.as_raw_fd(), &cname)?;
                    if validate_safe_symlink_target(&rel, &target).is_ok() {
                        ctx.out.entries.insert(rel, ManifestEntry::Symlink { target });
                    }
                } else if ftype == libc::S_IFREG {
                    let size = st.st_size.max(0) as u64;
                    let stat_matches = |cached: &CachedFileStat| -> bool {
                        if cached.size != size || cached.mtime_sec != st.st_mtime || cached.mtime_nsec != st.st_mtime_nsec
                            || cached.mode != mode || cached.ino != st.st_ino || cached.ctime_sec != st.st_ctime
                            || cached.ctime_nsec != st.st_ctime_nsec
                        {
                            return false;
                        }
                        if cached.cached_at_sec == 0 { return false; }
                        if st.st_mtime_nsec != 0 || st.st_ctime_nsec != 0 {
                            let cached_ns = (cached.cached_at_sec as i128) * 1_000_000_000 + (cached.cached_at_nsec as i128);
                            let safe_ns = cached_ns - 20_000_000;
                            let mtime_ns = (st.st_mtime as i128) * 1_000_000_000 + (st.st_mtime_nsec as i128);
                            let ctime_ns = (st.st_ctime as i128) * 1_000_000_000 + (st.st_ctime_nsec as i128);
                            mtime_ns < safe_ns && ctime_ns < safe_ns
                        } else {
                            let safe_sec = cached.cached_at_sec.saturating_sub(1);
                            st.st_mtime < safe_sec && st.st_ctime < safe_sec
                        }
                    };
                    let (sha256, c_sec, c_nsec) = match ctx.prev_cache.and_then(|c| c.get(&rel)) {
                        Some(cached) if stat_matches(cached) => (cached.sha256.clone(), cached.cached_at_sec, cached.cached_at_nsec),
                        _ => {
                            ctx.out.rehashed_any = true;
                            let hash = sha256_fd_file(dir_h.file.as_raw_fd(), &cname, mode)?;
                            (hash, ctx.now_sec, ctx.now_nsec)
                        }
                    };
                    ctx.out.file_cache.insert(rel.clone(), CachedFileStat {
                        size, mtime_sec: st.st_mtime, mtime_nsec: st.st_mtime_nsec, mode,
                        ino: st.st_ino, ctime_sec: st.st_ctime, ctime_nsec: st.st_ctime_nsec,
                        cached_at_sec: c_sec, cached_at_nsec: c_nsec, sha256: sha256.clone(),
                    });
                    ctx.out.entries.insert(rel, ManifestEntry::File { size, sha256, mode });
                }
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        struct ScanModeRestore(Vec<(PathBuf, u32)>);
        impl Drop for ScanModeRestore {
            fn drop(&mut self) {
                for (p, m) in self.0.drain(..).rev() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(m));
                }
            }
        }
        let mut restore = ScanModeRestore(Vec::new());
        let mut stack: Vec<(PathBuf, usize)> = vec![(start.to_path_buf(), 0)];
        while let Some((cur, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH {
                return Err(SandboxError::invalid_arg(format!(
                    "workspace directory nesting exceeds maximum supported depth ({})",
                    crate::storage::MAX_WORKSPACE_DEPTH
                )));
            }
            if let Ok(sm) = fs::symlink_metadata(&cur)
                && !sm.file_type().is_symlink()
                && sm.is_dir()
                && (sm.permissions().mode() & 0o500) != 0o500
            {
                let orig = sm.permissions().mode() & 0o7777;
                fs::set_permissions(&cur, fs::Permissions::from_mode(orig | 0o700))?;
                restore.0.push((cur.clone(), orig));
            }
            let entries: Vec<_> = match fs::read_dir(&cur) {
                Ok(rd) => rd.collect::<std::io::Result<Vec<_>>>()?,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    let sm = fs::symlink_metadata(&cur)?;
                    if !sm.file_type().is_symlink() && sm.is_dir() {
                        let orig = sm.permissions().mode() & 0o7777;
                        fs::set_permissions(&cur, fs::Permissions::from_mode(orig | 0o700))?;
                        restore.0.push((cur.clone(), orig));
                        fs::read_dir(&cur)?.collect::<std::io::Result<Vec<_>>>()?
                    } else {
                        return Err(e.into());
                    }
                }
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let (fname, path) = (entry.file_name(), entry.path());
                let fname_str = fname.to_string_lossy();
                if !ctx.is_encrypted && is_transient_sqlite_sidecar(&fname_str, &path) { continue; }
                let rel = rel_to_str(path.strip_prefix(ctx.ws_root).unwrap())?;
                if ctx.is_encrypted {
                    let tracked = ctx.enc_index.is_some_and(|idx| idx.entries.contains_key(&rel));
                    if !tracked {
                        if fname_str.starts_with(".rsbx_enc_") || fname_str.starts_with(".rsbx_pull_") || fname_str.starts_with(".rsbx_tmp_") {
                            continue;
                        }
                        if ctx.enc_index.is_some() && fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_dir()) {
                            continue;
                        }
                    }
                }
                let meta = fs::symlink_metadata(&path)?;
                let (ft, mode) = (meta.file_type(), meta.permissions().mode() & 0o0777);
                if ft.is_dir() {
                    ctx.out.entries.insert(rel, ManifestEntry::Dir { mode });
                    stack.push((path, depth + 1));
                } else if ft.is_symlink() {
                    let target = fs::read_link(&path)?.to_string_lossy().into_owned();
                    if validate_safe_symlink_target(&rel, &target).is_ok() { ctx.out.entries.insert(rel, ManifestEntry::Symlink { target }); }
                } else if ft.is_file() {
                    let (sha256, c_sec, c_nsec) = match ctx.prev_cache.and_then(|c| c.get(&rel)) {
                        Some(cached) if is_stat_cache_valid(cached, &meta, mode) => (cached.sha256.clone(), cached.cached_at_sec, cached.cached_at_nsec),
                        _ => {
                            ctx.out.rehashed_any = true;
                            let hash = match sha256_file(&path) {
                                Ok(h) => h,
                                Err(e) if e.code == ErrorCode::IoError && (mode & 0o400) == 0 => {
                                    let orig = meta.permissions().mode() & 0o7777;
                                    fs::set_permissions(&path, fs::Permissions::from_mode(orig | 0o400))?;
                                    let res = sha256_file(&path);
                                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(orig));
                                    res?
                                }
                                Err(e) => return Err(e),
                            };
                            (hash, ctx.now_sec, ctx.now_nsec)
                        }
                    };
                    ctx.out.file_cache.insert(rel.clone(), CachedFileStat::from_meta(&meta, c_sec, c_nsec, sha256.clone()));
                    ctx.out.entries.insert(rel, ManifestEntry::File { size: meta.len(), sha256, mode });
                }
            }
        }
        drop(restore);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn is_sqlite_database_file_at(dir_fd: libc::c_int, base_name: &str) -> bool {
    use std::ffi::CString;
    use std::os::unix::io::FromRawFd;
    let Ok(cbase) = CString::new(base_name.as_bytes()) else { return false };
    let fd = unsafe { libc::openat(dir_fd, cbase.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if fd < 0 { return false; }
    let mut f = unsafe { fs::File::from_raw_fd(fd) };
    let mut hdr = [0u8; 16];
    f.metadata().is_ok_and(|m| m.file_type().is_file() && m.len() >= 16)
        && f.read_exact(&mut hdr).is_ok()
        && &hdr == b"SQLite format 3\0"
}

fn is_sqlite_database_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else { return false };
    let mut hdr = [0u8; 16];
    meta.file_type().is_file() && meta.len() >= 16 && fs::File::open(path).and_then(|mut f| f.read_exact(&mut hdr)).is_ok() && &hdr == b"SQLite format 3\0"
}

#[cfg(not(target_os = "linux"))]
fn is_transient_sqlite_sidecar(fname: &str, path: &Path) -> bool {
    let base_name = if let Some(b) = fname.strip_suffix("-shm") { b }
    else if let Some(b) = fname.strip_suffix("-wal").or_else(|| fname.strip_suffix("-journal")) {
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

#[allow(clippy::too_many_arguments)]
fn materialize_entries<F>(
    target_root: &Path, reuse_source_root: Option<&Path>, target_entries: &BTreeMap<String, ManifestEntry>, existing_entries: &BTreeMap<String, ManifestEntry>,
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

    let reuse_root = reuse_source_root.unwrap_or(target_root);
    let (mut download_tasks, mut reuse_files) = (Vec::new(), Vec::new());
    for (idx, (rel, entry)) in target_entries.iter().enumerate() {
        if let ManifestEntry::File { sha256, mode, .. } = entry {
            let p = reuse_root.join(rel);
            let same = matches!(existing_entries.get(rel), Some(ManifestEntry::File { sha256: old, .. }) if old == sha256 && fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()));
            if same { reuse_files.push((rel.clone(), *mode)); } else { download_tasks.push((idx, rel.clone(), sha256.clone(), *mode)); }
        }
    }

    let stage_parent = target_root
        .parent()
        .filter(|p| {
            p.is_dir()
                && fs::symlink_metadata(p).ok().map(|m| m.dev())
                    == fs::symlink_metadata(target_root).ok().map(|m| m.dev())
        })
        .unwrap_or(target_root);
    let stage_dir = tempfile::Builder::new().prefix(".rsbx_pull_").tempdir_in(stage_parent)?;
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
        let desired_mode = if is_encrypted { (*mode & 0o777) | 0o600 } else { *mode & 0o777 };
        fs::set_permissions(&staged_p, fs::Permissions::from_mode(desired_mode))?;
        Ok(())
    })?;

    if reuse_source_root.is_none() {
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
    }

    for (rel, entry) in target_entries {
        if let ManifestEntry::Dir { mode } = entry {
            ensure_non_symlink_parent_dirs(target_root, rel)?;
            let p = target_root.join(rel);
            if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_dir()) { let _ = fs::remove_file(&p); }
            if !p.exists() { fs::create_dir(&p)?; }
            fs::set_permissions(&p, fs::Permissions::from_mode((*mode & 0o777) | 0o700))?;
        }
    }
    let copy_src_handling_eacces = |src: &Path, dst: &Path| -> std::io::Result<u64> {
        match fs::copy(src, dst) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let sm = fs::symlink_metadata(src)?;
                if !sm.file_type().is_symlink() && sm.file_type().is_file() {
                    let orig = sm.permissions().mode() & 0o7777;
                    fs::set_permissions(src, fs::Permissions::from_mode(orig | 0o400))?;
                    let res = fs::copy(src, dst);
                    let _ = fs::set_permissions(src, fs::Permissions::from_mode(orig));
                    res
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        }
    };
    for (rel, mode) in &reuse_files {
        ensure_non_symlink_parent_dirs(target_root, rel)?;
        let dst = target_root.join(rel);
        let desired_mode = if is_encrypted { (*mode & 0o777) | 0o600 } else { *mode & 0o777 };
        if let Some(src_root) = reuse_source_root {
            let src = src_root.join(rel);
            let src_mode = fs::symlink_metadata(&src)?.permissions().mode() & 0o777;
            if src_mode == desired_mode {
                if fs::hard_link(&src, &dst).is_err() {
                    copy_src_handling_eacces(&src, &dst)?;
                    fs::set_permissions(&dst, fs::Permissions::from_mode(desired_mode))?;
                }
            } else {
                // Mode changed: copy into a private inode so chmod NEVER mutates the live
                // pre-commit file in `src_root` if commit subsequently fails and rolls back.
                copy_src_handling_eacces(&src, &dst)?;
                fs::set_permissions(&dst, fs::Permissions::from_mode(desired_mode))?;
            }
        } else {
            fs::set_permissions(&dst, fs::Permissions::from_mode(desired_mode))?;
        }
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
    if !is_encrypted {
        // Restore exact directory modes (e.g. read-only 0555 caches) bottom-up AFTER
        // populating children and reading metadata so `sync status` matches the manifest.
        let mut dir_modes: Vec<(&String, u32)> = target_entries.iter().filter_map(|(rel, e)| match e {
            ManifestEntry::Dir { mode } if (*mode & 0o777) != ((*mode & 0o777) | 0o700) => Some((rel, *mode & 0o777)),
            _ => None,
        }).collect();
        dir_modes.sort_by_key(|(rel, _)| std::cmp::Reverse(rel.len()));
        for (rel, exact_mode) in dir_modes {
            fs::set_permissions(target_root.join(rel), fs::Permissions::from_mode(exact_mode))?;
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

pub(in crate::storage) fn compute_dir_tree_digest(dir: &Path) -> Result<Option<String>> { compute_dir_tree_digest_with_overlay(dir, &[], &[]) }

fn compute_dir_tree_digest_with_overlay(dir: &Path, extra_whiteouts: &[String], extra_opaque: &[String]) -> Result<Option<String>> {
    if !dir.is_dir() && extra_whiteouts.is_empty() && extra_opaque.is_empty() { return Ok(None); }
    struct DigestModeRestore(Vec<(PathBuf, u32)>);
    impl Drop for DigestModeRestore {
        fn drop(&mut self) {
            for (p, m) in self.0.drain(..).rev() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(m));
            }
        }
    }
    let mut records: BTreeMap<String, String> = BTreeMap::new();
    if dir.is_dir() {
        let mut restore = DigestModeRestore(Vec::new());
        let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
        while let Some((cur, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH {
                return Err(SandboxError::invalid_arg(format!(
                    "directory nesting exceeds maximum supported depth ({})",
                    crate::storage::MAX_WORKSPACE_DEPTH
                )));
            }
            if let Ok(sm) = fs::symlink_metadata(&cur)
                && !sm.file_type().is_symlink()
                && sm.is_dir()
                && (sm.permissions().mode() & 0o500) != 0o500
            {
                let orig = sm.permissions().mode() & 0o7777;
                fs::set_permissions(&cur, fs::Permissions::from_mode(orig | 0o700))?;
                restore.0.push((cur.clone(), orig));
            }
            for entry in fs::read_dir(&cur)? {
                let p = entry?.path();
                let rel = rel_to_str(p.strip_prefix(dir).unwrap_or(&p))?;
                let meta = fs::symlink_metadata(&p)?;
                let ft = meta.file_type();
                let mode = meta.permissions().mode() & 0o777;
                if ft.is_dir() {
                    let opq = if crate::image::import::is_overlay_opaque_dir(&p) { ":opq" } else { "" };
                    records.insert(rel, format!("D:{:o}{opq}", mode | 0o700));
                    stack.push((p, depth + 1));
                } else if ft.is_symlink() {
                    records.insert(rel, format!("L:{}", fs::read_link(&p)?.to_string_lossy()));
                } else if ft.is_file() {
                    let hash = match sha256_file(&p) {
                        Ok(h) => h,
                        Err(e) if e.code == ErrorCode::IoError && (mode & 0o400) == 0 => {
                            let orig = meta.permissions().mode() & 0o7777;
                            fs::set_permissions(&p, fs::Permissions::from_mode(orig | 0o400))?;
                            let h = sha256_file(&p);
                            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(orig));
                            h?
                        }
                        Err(e) => return Err(e),
                    };
                    records.insert(rel, format!("F:{:o}:{}:{}", mode | 0o600, meta.len(), hash));
                } else if ft.is_char_device() {
                    records.insert(rel, format!("C:{}", meta.rdev()));
                }
            }
        }
    }
    for wh in extra_whiteouts { records.entry(wh.clone()).or_insert_with(|| "C:0".to_string()); }
    for opq in extra_opaque {
        if let Some(rec) = records.get_mut(opq) && rec.starts_with("D:") && !rec.ends_with(":opq") {
            rec.push_str(":opq");
        }
    }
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
