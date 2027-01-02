//! A worker reserves its volume write on the same conditional object used for lease handoff.
//! The next owner can finish a published batch even if the original worker lost its response.
use super::{ObjectStore, copy_file_and_sha256, normalize_object_key, sync::{SyncEngine, run_parallel_bounded}};
use crate::crypto::random_token_hex;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::sha256_file;
use crate::util::lock_unpoisoned;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Serialize, Deserialize)]
struct Change { key: String, previous: Option<String>, content: Option<String> }
#[derive(Serialize, Deserialize)]
struct VolumePlan { batch_id: String, changes: Vec<Change> }
#[derive(Deserialize)]
#[serde(untagged)]
enum StoredVolumePlan { V2(VolumePlan), Legacy(Vec<Change>) }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeFenceRecord {
    pub prefix: String,
    pub owner_sandbox_id: String,
    pub owner_lease_epoch: u64,
    pub updated_at: DateTime<Utc>,
}

fn normalize_volume_prefix(prefix: &str) -> String {
    prefix
        .trim()
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_and_validate_key(prefix: &str) -> Result<String> {
    let raw_norm = normalize_object_key("", prefix.trim())?;
    let norm = normalize_volume_prefix(&raw_norm);
    if norm.is_empty()
        || matches!(
            norm.split('/').next(),
            Some("sandboxes" | "images" | ".rsandbox-cas.lock" | "_rsandbox_checks" | "_volumes")
        )
    {
        return Err(SandboxError::invalid_arg("RW volume requires its own object prefix outside sandbox and image metadata"));
    }
    Ok(norm)
}

pub fn validate_prefix(prefix: &str) -> Result<()> {
    normalize_and_validate_key(prefix).map(|_| ())
}

pub fn volume_fence_key(prefix: &str) -> String {
    let norm = normalize_volume_prefix(prefix);
    let hash = hex::encode(Sha256::digest(norm.as_bytes()));
    format!("_volumes/{hash}/fence.json")
}

pub fn read_volume_fence(store: &dyn ObjectStore, prefix: &str) -> Result<Option<VolumeFenceRecord>> {
    let norm = normalize_and_validate_key(prefix)?;
    let key = volume_fence_key(&norm);
    let Some(raw) = store.get(&key)? else {
        return Ok(None);
    };
    let rec: VolumeFenceRecord = serde_json::from_slice(&raw)
        .map_err(|e| SandboxError::obj_store(format!("corrupt volume fence record at '{key}': {e}")))?;
    Ok(Some(rec))
}

fn strict_ancestor_prefixes(norm: &str) -> Vec<String> {
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(segs.len() - 1);
    let mut cur = String::new();
    for seg in &segs[..segs.len() - 1] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        out.push(cur.clone());
    }
    out
}

fn is_strict_descendant(candidate: &str, parent: &str) -> bool {
    let cand_norm = normalize_volume_prefix(candidate);
    let parent_norm = normalize_volume_prefix(parent);
    if parent_norm.is_empty() {
        return !cand_norm.is_empty();
    }
    cand_norm.len() > parent_norm.len()
        && cand_norm.starts_with(&parent_norm)
        && cand_norm.as_bytes()[parent_norm.len()] == b'/'
}

struct OverlappingFence {
    key: String,
    record: VolumeFenceRecord,
    etag: Option<String>,
}

fn find_overlapping_volume_fences(store: &dyn ObjectStore, norm: &str) -> Result<Vec<OverlappingFence>> {
    let self_key = volume_fence_key(norm);
    let mut checked_keys: HashSet<String> = HashSet::new();
    checked_keys.insert(self_key);

    let found = Mutex::new(Vec::new());
    let ancestors = strict_ancestor_prefixes(norm);
    let mut anc_keys = Vec::with_capacity(ancestors.len());
    for anc in ancestors {
        let k = volume_fence_key(&anc);
        if checked_keys.insert(k.clone()) {
            anc_keys.push(k);
        }
    }
    if !anc_keys.is_empty() {
        run_parallel_bounded(&anc_keys, 8, |k| {
            let Some((raw, etag)) = store.get_with_etag(k)? else {
                return Ok(());
            };
            let record: VolumeFenceRecord = serde_json::from_slice(&raw)
                .map_err(|e| SandboxError::obj_store(format!("corrupt volume fence record at '{k}': {e}")))?;
            lock_unpoisoned(&found).push(OverlappingFence { key: k.clone(), record, etag });
            Ok(())
        })?;
    }

    let desc_candidates: Vec<String> = store
        .list("_volumes/")?
        .into_iter()
        .map(|o| o.key)
        .filter(|k| k.ends_with("/fence.json") && !checked_keys.contains(k))
        .collect();
    if !desc_candidates.is_empty() {
        run_parallel_bounded(&desc_candidates, 8, |k| {
            let Some((raw, etag)) = store.get_with_etag(k)? else {
                return Ok(());
            };
            let Ok(record) = serde_json::from_slice::<VolumeFenceRecord>(&raw) else {
                return Ok(());
            };
            if is_strict_descendant(&record.prefix, norm) {
                lock_unpoisoned(&found).push(OverlappingFence { key: k.clone(), record, etag });
            }
            Ok(())
        })?;
    }
    Ok(found.into_inner().unwrap_or_else(|e| e.into_inner()))
}

fn fence_superseded_volume_owner(store: &dyn ObjectStore, old_rec: &VolumeFenceRecord) -> Result<()> {
    let has_manifest = store.head(&SyncEngine::manifest_key(&old_rec.owner_sandbox_id))?.is_some();
    let existing_fence = SyncEngine::read_fence(&old_rec.owner_sandbox_id, store)?;
    if !has_manifest && existing_fence.is_none() {
        // Prior owner has no remote manifest or fence (already deleted or transient pre-fence ID),
        // so it can never pass `publish()`'s manifest check; avoid creating orphan metadata.
        return Ok(());
    }
    let target_epoch = old_rec.owner_lease_epoch.saturating_add(1);
    match SyncEngine::write_fence(&old_rec.owner_sandbox_id, "volume-fence-handoff", target_epoch, store) {
        Ok(_) => Ok(()),
        // Already fenced at an equal or newer epoch by another actor.
        Err(e) if e.code == ErrorCode::LeaseFenced => Ok(()),
        Err(e) => Err(e),
    }
}

fn delete_volume_fence_if_unchanged(
    store: &dyn ObjectStore,
    key: &str,
    expected: &VolumeFenceRecord,
    etag: Option<&str>,
) -> Result<()> {
    if let Some(tag) = etag
        && store.supports_conditional_delete().unwrap_or(false)
    {
        return match store.delete_conditional(key, tag) {
            Ok(()) => Ok(()),
            Err(e) if e.code == ErrorCode::SyncConflict => Ok(()),
            Err(e) => Err(e),
        };
    }
    let Some(raw) = store.get(key)? else {
        return Ok(());
    };
    if let Ok(cur) = serde_json::from_slice::<VolumeFenceRecord>(&raw)
        && cur.owner_sandbox_id == expected.owner_sandbox_id
        && cur.owner_lease_epoch == expected.owner_lease_epoch
    {
        let _ = store.delete(key);
    }
    Ok(())
}

pub fn write_volume_fence(
    store: &dyn ObjectStore,
    prefix: &str,
    owner_sandbox_id: &str,
    owner_lease_epoch: u64,
) -> Result<()> {
    let norm = normalize_and_validate_key(prefix)?;
    if owner_sandbox_id.trim().is_empty() {
        return Err(SandboxError::invalid_arg("volume fence owner_sandbox_id must not be empty"));
    }

    // Pre-check: reject same-sandbox epoch regressions across overlapping strict ancestor/descendant fences
    // before mutating any state.
    for ov in find_overlapping_volume_fences(store, &norm)? {
        if ov.record.owner_sandbox_id == owner_sandbox_id && ov.record.owner_lease_epoch > owner_lease_epoch {
            return Err(SandboxError::fenced(format!(
                "RW volume prefix '{norm}' overlaps '{}' already fenced by sandbox '{owner_sandbox_id}' at newer epoch {} (attempted {owner_lease_epoch})",
                ov.record.prefix, ov.record.owner_lease_epoch
            )));
        }
    }

    // Step 1: Publish the new owner's fence at `norm` FIRST via CAS so any concurrent `settle()` on
    // a superseded owner immediately sees the new owner and aborts stale pending writes to `norm`.
    let key = volume_fence_key(&norm);
    let mut committed = false;
    for _ in 0..8 {
        let (existing, tag) = match store.get_with_etag(&key)? {
            Some((raw, etag)) => {
                let cur: VolumeFenceRecord = serde_json::from_slice(&raw)
                    .map_err(|e| SandboxError::obj_store(format!("corrupt volume fence record at '{key}': {e}")))?;
                (Some(cur), etag)
            }
            None => (None, None),
        };
        if let Some(cur) = existing
            && cur.owner_sandbox_id == owner_sandbox_id
        {
            if cur.owner_lease_epoch > owner_lease_epoch {
                return Err(SandboxError::fenced(format!(
                    "RW volume prefix '{norm}' already fenced by sandbox '{owner_sandbox_id}' at newer epoch {} (attempted {owner_lease_epoch})",
                    cur.owner_lease_epoch
                )));
            }
            if cur.owner_lease_epoch == owner_lease_epoch {
                // Still proceed to Step 2/3 so retries heal any crash between Step 1 and Step 3.
                committed = true;
                break;
            }
        }
        let rec = VolumeFenceRecord {
            prefix: norm.clone(),
            owner_sandbox_id: owner_sandbox_id.to_string(),
            owner_lease_epoch,
            updated_at: Utc::now(),
        };
        match store.put_conditional(&key, &serde_json::to_vec(&rec)?, tag.as_deref()) {
            Ok(_) => {
                committed = true;
                break;
            }
            Err(e) if e.code == ErrorCode::SyncConflict => continue,
            Err(e) => return Err(e),
        }
    }
    if !committed {
        return Err(SandboxError::conflict(format!(
            "write_volume_fence for prefix '{norm}' exceeded CAS retry limit"
        )));
    }

    // Step 2 & 3: Fence superseded owners of strict ancestor/descendant prefixes at their sandbox
    // manifest (`old_epoch + 1`) BEFORE conditionally removing the stale overlapping `_volumes/*/fence.json`,
    // preventing both split-brain writes from partitioned prior owners and permanent false fencing of
    // parent->child, concurrent sibling, or child->parent volume handoffs.
    for ov in find_overlapping_volume_fences(store, &norm)? {
        if ov.record.owner_sandbox_id != owner_sandbox_id {
            fence_superseded_volume_owner(store, &ov.record)?;
            delete_volume_fence_if_unchanged(store, &ov.key, &ov.record, ov.etag.as_deref())?;
        } else if ov.record.owner_lease_epoch < owner_lease_epoch {
            delete_volume_fence_if_unchanged(store, &ov.key, &ov.record, ov.etag.as_deref())?;
        } else if ov.record.owner_lease_epoch > owner_lease_epoch {
            return Err(SandboxError::fenced(format!(
                "RW volume prefix '{norm}' overlaps '{}' fenced by sandbox '{owner_sandbox_id}' at newer epoch {} (attempted {owner_lease_epoch})",
                ov.record.prefix, ov.record.owner_lease_epoch
            )));
        }
    }
    Ok(())
}

fn collect_candidate_volume_prefixes<'a>(keys: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut prefixes = BTreeSet::new();
    for key in keys {
        let segs: Vec<&str> = key.split('/').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            continue;
        }
        let mut cur = String::new();
        for seg in &segs {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            prefixes.insert(cur.clone());
        }
    }
    prefixes.into_iter().collect()
}

fn check_volume_fences(
    sandbox_id: &str,
    expected_epoch: u64,
    prefixes: &[String],
    store: &dyn ObjectStore,
) -> Result<()> {
    if prefixes.is_empty() {
        return Ok(());
    }
    run_parallel_bounded(prefixes, 8, |prefix| {
        let key = volume_fence_key(prefix);
        let Some(raw) = store.get(&key)? else {
            return Ok(());
        };
        let fence: VolumeFenceRecord = serde_json::from_slice(&raw)
            .map_err(|e| SandboxError::obj_store(format!("corrupt volume fence record at '{key}': {e}")))?;
        if fence.owner_sandbox_id != sandbox_id || fence.owner_lease_epoch > expected_epoch {
            return Err(SandboxError::fenced(format!(
                "RW volume prefix '{}' is fenced by sandbox '{}' at epoch {} (caller '{}' epoch {})",
                fence.prefix, fence.owner_sandbox_id, fence.owner_lease_epoch, sandbox_id, expected_epoch
            )));
        }
        Ok(())
    })
}

fn object(id: &str, kind: &str, hash: &str) -> String { format!("sandboxes/{id}/_objects/{kind}/{hash}") }
fn staged_blob_key(id: &str, batch_id: Option<&str>, digest: &str) -> String {
    match batch_id {
        Some(bid) => format!("sandboxes/{id}/_objects/volume-files/{bid}/{digest}"),
        None => object(id, "volume-files", digest),
    }
}

fn cleanup_staged_blobs(id: &str, batch_id: &str, plan: &[Change], store: &dyn ObjectStore) {
    let list: Vec<String> = plan.iter().filter_map(|c| c.content.as_deref().map(|d| staged_blob_key(id, Some(batch_id), d)))
        .collect::<HashSet<_>>().into_iter().collect();
    if !list.is_empty() { let _ = run_parallel_bounded(&list, 8, |k| store.delete(k)); }
}

fn delete_keys_best_effort(keys: Mutex<Vec<String>>, store: &dyn ObjectStore) {
    for key in keys.into_inner().unwrap_or_else(|e| e.into_inner()) { let _ = store.delete(&key); }
}

pub fn publish(id: &str, epoch: u64, uploads: &[(String, PathBuf)], deletes: &[String], store: &dyn ObjectStore) -> Result<()> {
    settle(id, store)?;
    let key = SyncEngine::manifest_key(id);
    let Some((raw, tag)) = store.get_with_etag(&key)? else {
        return Err(SandboxError::fenced("RW volume lease manifest does not exist"));
    };
    let mut doc: serde_json::Value = serde_json::from_slice(&raw)?;
    if !doc.is_object() { return Err(SandboxError::obj_store("RW volume lease manifest root must be a JSON object")); }
    if doc["owner"]["lease_epoch"].as_u64() != Some(epoch) { return Err(SandboxError::fenced("RW volume lease has moved")); }
    if !doc["volume_write"].is_null() { return Err(SandboxError::conflict("another RW volume write is in progress")); }

    let mut seen_keys: HashSet<String> = HashSet::with_capacity(uploads.len() + deletes.len());
    let mut norm_uploads: Vec<(String, PathBuf)> = Vec::with_capacity(uploads.len());
    for (dst, src) in uploads {
        let norm = normalize_and_validate_key(dst)?;
        if !seen_keys.insert(norm.clone()) {
            return Err(SandboxError::invalid_arg(format!("duplicate RW volume key '{dst}' (normalized '{norm}') in upload batch")));
        }
        norm_uploads.push((norm, src.clone()));
    }
    let mut norm_deletes: Vec<String> = Vec::with_capacity(deletes.len());
    for dst in deletes {
        let norm = normalize_and_validate_key(dst)?;
        if !seen_keys.insert(norm.clone()) {
            return Err(SandboxError::invalid_arg(format!("duplicate or overlapping RW volume key '{dst}' (normalized '{norm}') in delete batch")));
        }
        norm_deletes.push(norm);
    }

    let vol_prefixes = collect_candidate_volume_prefixes(
        norm_uploads.iter().map(|(k, _)| k.as_str()).chain(norm_deletes.iter().map(String::as_str)),
    );
    check_volume_fences(id, epoch, &vol_prefixes, store)?;

    let (batch_id, staged_files, uploaded_staging_keys, local_by_digest, changes) = (
        random_token_hex(8)?, Mutex::new(Vec::new()), Mutex::new(Vec::new()), Mutex::new(HashMap::new()),
        Mutex::new(Vec::with_capacity(norm_uploads.len() + norm_deletes.len())),
    );
    let stage_res = run_parallel_bounded(&norm_uploads, 8, |(dst, src)| {
        let mut staged = tempfile::NamedTempFile::new()?;
        let (_, digest) = copy_file_and_sha256(src, staged.as_file_mut())?;
        staged.as_file_mut().flush()?;
        let blob = staged_blob_key(id, Some(&batch_id), &digest);
        store.put_file_with_sha256(&blob, staged.path(), Some(&digest))?;
        lock_unpoisoned(&uploaded_staging_keys).push(blob);
        // Convert to TempPath immediately to release OS FD (prevents EMFILE on >=1024-file batches).
        let temp_path = staged.into_temp_path();
        let (previous, staged_path) = (SyncEngine::etag(dst, store)?, temp_path.to_path_buf());
        lock_unpoisoned(&staged_files).push(temp_path);
        lock_unpoisoned(&local_by_digest).insert(digest.clone(), staged_path);
        lock_unpoisoned(&changes).push(Change { key: dst.clone(), previous, content: Some(digest) });
        Ok(())
    });
    if let Err(e) = stage_res { delete_keys_best_effort(uploaded_staging_keys, store); return Err(e); }
    if let Err(e) = run_parallel_bounded(&norm_deletes, 8, |dst| {
        if let Some(previous) = SyncEngine::etag(dst, store)? {
            lock_unpoisoned(&changes).push(Change { key: dst.clone(), previous: Some(previous), content: None });
        }
        Ok(())
    }) {
        delete_keys_best_effort(uploaded_staging_keys, store);
        return Err(e);
    }

    let mut plan = changes.into_inner().unwrap_or_else(|e| e.into_inner());
    if plan.is_empty() { return Ok(()); }
    if let Err(e) = check_volume_fences(id, epoch, &vol_prefixes, store) {
        delete_keys_best_effort(uploaded_staging_keys, store);
        return Err(e);
    }
    plan.sort_by(|a, b| a.key.cmp(&b.key));
    let stored_plan = VolumePlan { batch_id: batch_id.clone(), changes: plan };
    let bytes = serde_json::to_vec(&stored_plan)?;
    let hash = hex::encode(Sha256::digest(&bytes));
    let plan_key = object(id, "volume-plans", &hash);
    store.put(&plan_key, &bytes, Some("application/json"))?;
    let plan_hash = hash.clone();
    doc["volume_write"] = serde_json::Value::String(hash);
    let (committed_doc, committed_etag) = match store.put_conditional(&key, &serde_json::to_vec(&doc)?, tag.as_deref()) {
        Ok(meta) => (doc, meta.etag),
        Err(e) => {
            // Read back the manifest before cleaning up: if our conditional put actually committed
            // despite a lost response, deleting the plan would wedge recovery and lease handoff.
            match store.get_with_etag(&key) {
                Ok(Some((cur_bytes, cur_etag))) => match serde_json::from_slice::<serde_json::Value>(&cur_bytes) {
                    Ok(cur_doc) if cur_doc["volume_write"].as_str() == Some(plan_hash.as_str()) => {
                        (cur_doc, cur_etag)
                    }
                    Ok(_) => {
                        let _ = store.delete(&plan_key);
                        cleanup_staged_blobs(id, &batch_id, &stored_plan.changes, store);
                        return Err(e);
                    }
                    Err(_) => return Err(e),
                },
                Ok(None) => {
                    let _ = store.delete(&plan_key);
                    cleanup_staged_blobs(id, &batch_id, &stored_plan.changes, store);
                    return Err(e);
                }
                Err(_) => return Err(e),
            }
        }
    };
    let local_map = local_by_digest.into_inner().unwrap_or_else(|e| e.into_inner());
    let res = apply(id, committed_doc, committed_etag, Some(&local_map), store, false);
    drop(staged_files);
    res
}

pub(super) fn settle(id: &str, store: &dyn ObjectStore) -> Result<()> {
    let Some((bytes, tag)) = store.get_with_etag(&SyncEngine::manifest_key(id))? else { return Ok(()) };
    let doc: serde_json::Value = serde_json::from_slice(&bytes)?;
    if doc["volume_write"].is_null() { return Ok(()); }
    apply(id, doc, tag, None, store, true)
}

fn verify_target_matches_intended(change: &Change, store: &dyn ObjectStore) -> Result<bool> {
    Ok(match (&change.content, SyncEngine::etag(&change.key, store)?) {
        (None, None) => true,
        (Some(digest), Some(cur_etag)) => {
            if cur_etag.len() == 64 && cur_etag.eq_ignore_ascii_case(digest) { return Ok(true); }
            let tmp = tempfile::NamedTempFile::new()?;
            store.get_to_file(&change.key, tmp.path())? && sha256_file(tmp.path())? == *digest
        }
        _ => false,
    })
}

struct ReservationCleanup<'a> {
    id: &'a str,
    manifest_key: &'a str,
    hash: &'a str,
    plan_key: &'a str,
    batch_id: Option<&'a str>,
    plan: &'a [Change],
}

fn clear_volume_write_reservation(
    mut doc: serde_json::Value,
    tag: Option<&str>,
    cleanup: &ReservationCleanup<'_>,
    store: &dyn ObjectStore,
) -> Result<()> {
    doc.as_object_mut()
        .ok_or_else(|| SandboxError::obj_store("RW volume lease manifest root must be a JSON object"))?
        .remove("volume_write");
    let nonce = random_token_hex(8).unwrap_or_else(|_| "0".to_string());
    let marker = format!("{}:{nonce}", cleanup.hash);
    doc["last_volume_write"] = serde_json::json!(&marker);
    if let Err(e) = store.put_conditional(cleanup.manifest_key, &serde_json::to_vec(&doc)?, tag) {
        // Check if our finalization commit actually succeeded despite a lost response.
        let committed = store.get(cleanup.manifest_key).ok().flatten()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|cur| cur["last_volume_write"].as_str() == Some(marker.as_str()));
        if !committed { return Err(e); }
    }
    let _ = store.delete(cleanup.plan_key);
    if let Some(bid) = cleanup.batch_id { cleanup_staged_blobs(cleanup.id, bid, cleanup.plan, store); }
    Ok(())
}

fn apply(
    id: &str,
    doc: serde_json::Value,
    tag: Option<String>,
    local_by_digest: Option<&HashMap<String, PathBuf>>,
    store: &dyn ObjectStore,
    abort_if_fenced: bool,
) -> Result<()> {
    let key = SyncEngine::manifest_key(id);
    let hash = doc["volume_write"].as_str().ok_or_else(|| SandboxError::invalid_arg("invalid RW volume intent"))?.to_owned();
    let plan_key = object(id, "volume-plans", &hash);
    let Some(bytes) = store.get(&plan_key)? else {
        return Err(if SyncEngine::etag(&key, store)? != tag {
            SandboxError::conflict("RW volume reservation already settled concurrently")
        } else { SandboxError::obj_store("missing RW volume plan") });
    };
    if hex::encode(Sha256::digest(&bytes)) != hash { return Err(SandboxError::obj_store("RW volume plan checksum mismatch")); }
    let (batch_id, plan) = match serde_json::from_slice::<StoredVolumePlan>(&bytes)? {
        StoredVolumePlan::V2(vp) => (Some(vp.batch_id), vp.changes),
        StoredVolumePlan::Legacy(changes) => (None, changes),
    };
    let cleanup = ReservationCleanup {
        id,
        manifest_key: &key,
        hash: &hash,
        plan_key: &plan_key,
        batch_id: batch_id.as_deref(),
        plan: &plan,
    };
    if let Some(owner_epoch) = doc["owner"]["lease_epoch"].as_u64() {
        let plan_prefixes = collect_candidate_volume_prefixes(plan.iter().map(|c| c.key.as_str()));
        if let Err(e) = check_volume_fences(id, owner_epoch, &plan_prefixes, store) {
            if e.code == ErrorCode::LeaseFenced {
                let _ = clear_volume_write_reservation(doc, tag.as_deref(), &cleanup, store);
                return if abort_if_fenced { Ok(()) } else { Err(e) };
            }
            return Err(e);
        }
    }
    let has_deletes = plan.iter().any(|c| c.content.is_none() && c.previous.is_some());
    let (use_cond_delete, externally_modified) = (!has_deletes || store.supports_conditional_delete().unwrap_or(false), AtomicBool::new(false));

    run_parallel_bounded(&plan, 8, |change| {
        validate_prefix(&change.key)?;
        let current = SyncEngine::etag(&change.key, store)?;
        if SyncEngine::etag(&key, store)? != tag { return Err(SandboxError::conflict("RW volume reservation changed")); }
        if change.previous != current {
            if !verify_target_matches_intended(change, store)? { externally_modified.store(true, Ordering::Relaxed); }
            return Ok(());
        }
        let op_res = if let Some(digest) = &change.content {
            if let Some(local_p) = local_by_digest.and_then(|m| m.get(digest)).filter(|p| p.is_file()) {
                store.put_file_conditional_with_sha256(&change.key, local_p, change.previous.as_deref(), Some(digest)).map(|_| ())
            } else {
                let tmp = tempfile::NamedTempFile::new()?;
                if !store.get_to_file(&staged_blob_key(id, batch_id.as_deref(), digest), tmp.path())? {
                    return Err(if SyncEngine::etag(&key, store)? != tag {
                        SandboxError::conflict("RW volume reservation already settled concurrently")
                    } else { SandboxError::obj_store("missing staged RW volume content") });
                }
                if sha256_file(tmp.path())? != *digest { return Err(SandboxError::obj_store("invalid staged RW volume content")); }
                store.put_file_conditional_with_sha256(&change.key, tmp.path(), change.previous.as_deref(), Some(digest)).map(|_| ())
            }
        } else if let Some(previous) = &change.previous {
            if use_cond_delete { store.delete_conditional(&change.key, previous) }
            else if SyncEngine::etag(&key, store)? != tag { Err(SandboxError::conflict("RW volume reservation changed before delete")) }
            else if SyncEngine::etag(&change.key, store)?.as_deref() != Some(previous.as_str()) { Err(SandboxError::conflict("RW volume target changed before delete")) }
            else { store.delete(&change.key) }
        } else { Ok(()) };
        match op_res {
            Ok(()) => Ok(()),
            Err(e) if e.code == ErrorCode::SyncConflict => {
                if !verify_target_matches_intended(change, store)? { externally_modified.store(true, Ordering::Relaxed); }
                Ok(())
            }
            Err(e) => Err(e),
        }
    })?;

    clear_volume_write_reservation(doc, tag.as_deref(), &cleanup, store)?;
    if externally_modified.load(Ordering::Relaxed) {
        return Err(SandboxError::conflict("RW volume changed outside the recorded operation"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::object_store::local_bucket::LocalBucketStore;

    #[test]
    fn st10_candidate_prefixes_include_exact_key_and_publish_blocks_exact_prefix_write() {
        let prefixes = collect_candidate_volume_prefixes(["team/proj", "solo"]);
        assert!(prefixes.contains(&"team".to_string()));
        assert!(prefixes.contains(&"team/proj".to_string()), "exact full key must be included: {prefixes:?}");
        assert!(prefixes.contains(&"solo".to_string()));

        // End-to-end check: sandbox B fences "team/proj"; sandbox A tries to publish a file
        // whose exact key is "team/proj" -> MUST be rejected with LeaseFenced.
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalBucketStore::new(tmp.path().to_path_buf(), String::new()).unwrap();
        let manifest_key = SyncEngine::manifest_key("sbx_a");
        let manifest = serde_json::json!({
            "schema_version": 1,
            "sandbox_id": "sbx_a",
            "revision": 1,
            "owner": { "node_id": "n1", "lease_epoch": 1 }
        });
        store.put(&manifest_key, &serde_json::to_vec(&manifest).unwrap(), None).unwrap();
        write_volume_fence(&store, "team/proj", "sbx_b", 2).unwrap();

        let payload = tmp.path().join("payload.bin");
        std::fs::write(&payload, b"hijack").unwrap();
        let err = publish(
            "sbx_a",
            1,
            &[("team/proj".to_string(), payload)],
            &[],
            &store,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::LeaseFenced);
        assert!(store.get("team/proj").unwrap().is_none());
    }
}
