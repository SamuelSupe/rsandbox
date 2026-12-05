//! A worker reserves its volume write on the same conditional object used for lease handoff.
//! The next owner can finish a published batch even if the original worker lost its response.
use super::{
    ObjectStore, copy_file_and_sha256, normalize_object_key,
    sync::{SyncEngine, run_parallel_bounded},
};
use crate::crypto::random_token_hex;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::sha256_file;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Serialize, Deserialize)]
struct Change {
    key: String,
    previous: Option<String>,
    content: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct VolumePlan {
    batch_id: String,
    changes: Vec<Change>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredVolumePlan {
    V2(VolumePlan),
    Legacy(Vec<Change>),
}

pub fn validate_prefix(prefix: &str) -> Result<()> {
    let norm = normalize_object_key("", prefix)?;
    if norm.is_empty()
        || matches!(
            norm.split('/').next(),
            Some("sandboxes" | "images" | ".rsandbox-cas.lock" | "_rsandbox_checks")
        )
    {
        return Err(SandboxError::invalid_arg(
            "RW volume requires its own object prefix outside sandbox and image metadata",
        ));
    }
    Ok(())
}

fn object(id: &str, kind: &str, hash: &str) -> String {
    format!("sandboxes/{id}/_objects/{kind}/{hash}")
}

fn staged_blob_key(id: &str, batch_id: Option<&str>, digest: &str) -> String {
    match batch_id {
        Some(bid) => format!("sandboxes/{id}/_objects/volume-files/{bid}/{digest}"),
        None => object(id, "volume-files", digest),
    }
}

fn cleanup_staged_blobs(
    id: &str,
    batch_id: &str,
    plan: &[Change],
    store: &dyn ObjectStore,
) {
    let mut keys: HashSet<String> = HashSet::new();
    for ch in plan {
        if let Some(digest) = &ch.content {
            keys.insert(staged_blob_key(id, Some(batch_id), digest));
        }
    }
    let list: Vec<String> = keys.into_iter().collect();
    if !list.is_empty() {
        let _ = run_parallel_bounded(&list, 8, |k| store.delete(k));
    }
}

pub fn publish(
    id: &str,
    epoch: u64,
    uploads: &[(String, PathBuf)],
    deletes: &[String],
    store: &dyn ObjectStore,
) -> Result<()> {
    settle(id, store)?;
    let key = SyncEngine::manifest_key(id);
    let Some((raw, tag)) = store.get_with_etag(&key)? else {
        return Err(SandboxError::new(
            ErrorCode::LeaseFenced,
            "RW volume lease manifest does not exist",
        ));
    };
    let mut doc: serde_json::Value = serde_json::from_slice(&raw)?;
    if doc["owner"]["lease_epoch"].as_u64() != Some(epoch) {
        return Err(SandboxError::new(
            ErrorCode::LeaseFenced,
            "RW volume lease has moved",
        ));
    }
    if !doc["volume_write"].is_null() {
        return Err(SandboxError::new(
            ErrorCode::SyncConflict,
            "another RW volume write is in progress",
        ));
    }

    // Reject duplicate keys and upload/delete overlap so parallel apply() never self-conflicts.
    let mut seen_keys: HashSet<&str> = HashSet::with_capacity(uploads.len() + deletes.len());
    for (dst, _) in uploads {
        validate_prefix(dst)?;
        if !seen_keys.insert(dst.as_str()) {
            return Err(SandboxError::invalid_arg(format!(
                "duplicate RW volume key '{dst}' in upload batch"
            )));
        }
    }
    for dst in deletes {
        validate_prefix(dst)?;
        if !seen_keys.insert(dst.as_str()) {
            return Err(SandboxError::invalid_arg(format!(
                "duplicate or overlapping RW volume key '{dst}' in delete batch"
            )));
        }
    }

    let batch_id = random_token_hex(8)?;

    // Hold local staged tempfiles across `apply()` so the publishing worker avoids re-downloading
    // its own staged blobs back from S3; also track uploaded staging keys to clean up on error.
    let staged_files: Mutex<Vec<tempfile::NamedTempFile>> = Mutex::new(Vec::new());
    let uploaded_staging_keys: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let local_by_digest: Mutex<HashMap<String, PathBuf>> = Mutex::new(HashMap::new());
    let changes = Mutex::new(Vec::with_capacity(uploads.len() + deletes.len()));
    let stage_res = run_parallel_bounded(uploads, 8, |(dst, src)| {
        let mut staged = tempfile::NamedTempFile::new()?;
        let (_, digest) = copy_file_and_sha256(src, staged.as_file_mut())?;
        staged.as_file_mut().flush()?;
        let blob = staged_blob_key(id, Some(&batch_id), &digest);
        store.put_file_with_sha256(&blob, staged.path(), Some(&digest))?;
        uploaded_staging_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(blob);
        let previous = SyncEngine::etag(dst, store)?;
        let staged_path = staged.path().to_path_buf();
        staged_files.lock().unwrap_or_else(|e| e.into_inner()).push(staged);
        local_by_digest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(digest.clone(), staged_path);
        changes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Change {
                key: dst.clone(),
                previous,
                content: Some(digest),
            });
        Ok(())
    });
    if let Err(e) = stage_res {
        for key in uploaded_staging_keys
            .into_inner()
            .unwrap_or_else(|err| err.into_inner())
        {
            let _ = store.delete(&key);
        }
        return Err(e);
    }
    if let Err(e) = run_parallel_bounded(deletes, 8, |dst| {
        if let Some(previous) = SyncEngine::etag(dst, store)? {
            changes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Change {
                    key: dst.clone(),
                    previous: Some(previous),
                    content: None,
                });
        }
        Ok(())
    }) {
        for key in uploaded_staging_keys
            .into_inner()
            .unwrap_or_else(|err| err.into_inner())
        {
            let _ = store.delete(&key);
        }
        return Err(e);
    }
    let mut plan = changes.into_inner().unwrap_or_else(|e| e.into_inner());
    if plan.is_empty() {
        return Ok(());
    }
    plan.sort_by(|a, b| a.key.cmp(&b.key));
    let stored_plan = VolumePlan {
        batch_id: batch_id.clone(),
        changes: plan,
    };
    let bytes = serde_json::to_vec(&stored_plan)?;
    let hash = hex::encode(Sha256::digest(&bytes));
    let plan_key = object(id, "volume-plans", &hash);
    store.put(&plan_key, &bytes, Some("application/json"))?;
    doc["volume_write"] = serde_json::Value::String(hash);
    let reserved = match store.put_conditional(&key, &serde_json::to_vec(&doc)?, tag.as_deref()) {
        Ok(meta) => meta,
        Err(e) => {
            let _ = store.delete(&plan_key);
            cleanup_staged_blobs(id, &batch_id, &stored_plan.changes, store);
            return Err(e);
        }
    };
    let local_map = local_by_digest.into_inner().unwrap_or_else(|e| e.into_inner());
    let res = apply(id, doc, reserved.etag, Some(&local_map), store);
    drop(staged_files);
    res
}

pub(super) fn settle(id: &str, store: &dyn ObjectStore) -> Result<()> {
    let key = SyncEngine::manifest_key(id);
    let Some((bytes, tag)) = store.get_with_etag(&key)? else {
        return Ok(());
    };
    let doc: serde_json::Value = serde_json::from_slice(&bytes)?;
    if doc["volume_write"].is_null() {
        return Ok(());
    }
    apply(id, doc, tag, None, store)
}

fn verify_target_matches_intended(change: &Change, store: &dyn ObjectStore) -> Result<bool> {
    let current = SyncEngine::etag(&change.key, store)?;
    Ok(match (&change.content, current) {
        (None, None) => true,
        (Some(digest), Some(cur_etag)) => {
            // Fast path: backends whose ETag IS the 64-hex SHA-256 (e.g. LocalBucketStore)
            // avoid a redundant temp-file download + re-hash.
            if cur_etag.len() == 64 && cur_etag.eq_ignore_ascii_case(digest) {
                return Ok(true);
            }
            let tmp = tempfile::NamedTempFile::new()?;
            store.get_to_file(&change.key, tmp.path())? && sha256_file(tmp.path())? == *digest
        }
        _ => false,
    })
}

fn apply(
    id: &str,
    mut doc: serde_json::Value,
    tag: Option<String>,
    local_by_digest: Option<&HashMap<String, PathBuf>>,
    store: &dyn ObjectStore,
) -> Result<()> {
    let key = SyncEngine::manifest_key(id);
    let hash = doc["volume_write"]
        .as_str()
        .ok_or_else(|| SandboxError::invalid_arg("invalid RW volume intent"))?
        .to_owned();
    let plan_key = object(id, "volume-plans", &hash);
    let Some(bytes) = store.get(&plan_key)? else {
        if SyncEngine::etag(&key, store)? != tag {
            return Err(SandboxError::new(
                ErrorCode::SyncConflict,
                "RW volume reservation already settled concurrently",
            ));
        }
        return Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            "missing RW volume plan",
        ));
    };
    if hex::encode(Sha256::digest(&bytes)) != hash {
        return Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            "RW volume plan checksum mismatch",
        ));
    }
    let (batch_id, plan): (Option<String>, Vec<Change>) =
        match serde_json::from_slice::<StoredVolumePlan>(&bytes)? {
            StoredVolumePlan::V2(vp) => (Some(vp.batch_id), vp.changes),
            StoredVolumePlan::Legacy(changes) => (None, changes),
        };
    let has_deletes = plan
        .iter()
        .any(|c| c.content.is_none() && c.previous.is_some());
    let use_cond_delete = if has_deletes {
        store.supports_conditional_delete().unwrap_or(false)
    } else {
        true
    };
    let externally_modified = std::sync::atomic::AtomicBool::new(false);
    run_parallel_bounded(&plan, 8, |change| {
        validate_prefix(&change.key)?;
        let current = SyncEngine::etag(&change.key, store)?;
        if SyncEngine::etag(&key, store)? != tag {
            return Err(SandboxError::new(
                ErrorCode::SyncConflict,
                "RW volume reservation changed",
            ));
        }
        if change.previous != current {
            // A helper may already have performed this operation. Accept only the intended bytes.
            if !verify_target_matches_intended(change, store)? {
                externally_modified.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            return Ok(());
        }
        let op_res = if let Some(digest) = &change.content {
            if let Some(local_p) = local_by_digest.and_then(|m| m.get(digest))
                && local_p.is_file()
            {
                store
                    .put_file_conditional_with_sha256(
                        &change.key,
                        local_p,
                        change.previous.as_deref(),
                        Some(digest),
                    )
                    .map(|_| ())
            } else {
                let tmp = tempfile::NamedTempFile::new()?;
                let staged_key = staged_blob_key(id, batch_id.as_deref(), digest);
                if !store.get_to_file(&staged_key, tmp.path())? {
                    if SyncEngine::etag(&key, store)? != tag {
                        return Err(SandboxError::new(
                            ErrorCode::SyncConflict,
                            "RW volume reservation already settled concurrently",
                        ));
                    }
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        "missing staged RW volume content",
                    ));
                }
                if sha256_file(tmp.path())? != *digest {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        "invalid staged RW volume content",
                    ));
                }
                store
                    .put_file_conditional_with_sha256(
                        &change.key,
                        tmp.path(),
                        change.previous.as_deref(),
                        Some(digest),
                    )
                    .map(|_| ())
            }
        } else if let Some(previous) = &change.previous {
            if use_cond_delete {
                store.delete_conditional(&change.key, previous)
            } else {
                // Manifest-fenced delete fallback for S3-compatible backends without DELETE If-Match
                // so deletes never permanently wedge `doc["volume_write"]`.
                if SyncEngine::etag(&key, store)? != tag {
                    Err(SandboxError::new(
                        ErrorCode::SyncConflict,
                        "RW volume reservation changed before delete",
                    ))
                } else if SyncEngine::etag(&change.key, store)?.as_deref()
                    != Some(previous.as_str())
                {
                    Err(SandboxError::new(
                        ErrorCode::SyncConflict,
                        "RW volume target changed before delete",
                    ))
                } else {
                    store.delete(&change.key)
                }
            }
        } else {
            Ok(())
        };
        if let Err(e) = op_res {
            if e.code == ErrorCode::SyncConflict {
                // Tolerate a concurrent helper finishing the exact same change right before us;
                // if an external actor modified the target concurrently, mark conflict so we still
                // clear `doc["volume_write"]` instead of wedging future pushes.
                if !verify_target_matches_intended(change, store)? {
                    externally_modified.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    })?;
    doc.as_object_mut().unwrap().remove("volume_write");
    // Use a fresh unique nonce alongside the plan hash so repeating an identical write batch
    // can never collide with a pre-reservation ETag (prevents ETag ABA on LocalBucketStore).
    let nonce = random_token_hex(8).unwrap_or_else(|_| "0".to_string());
    doc["last_volume_write"] = serde_json::json!(format!("{hash}:{nonce}"));
    store.put_conditional(&key, &serde_json::to_vec(&doc)?, tag.as_deref())?;
    let _ = store.delete(&plan_key);
    if let Some(bid) = batch_id.as_deref() {
        cleanup_staged_blobs(id, bid, &plan, store);
    }
    if externally_modified.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(SandboxError::new(
            ErrorCode::SyncConflict,
            "RW volume changed outside the recorded operation",
        ));
    }
    Ok(())
}
