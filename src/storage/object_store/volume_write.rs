//! A worker reserves its volume write on the same conditional object used for lease handoff.
//! The next owner can finish a published batch even if the original worker lost its response.
use super::{ObjectStore, copy_file_and_sha256, normalize_object_key, sync::{SyncEngine, run_parallel_bounded}};
use crate::crypto::random_token_hex;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::sha256_file;
use crate::util::lock_unpoisoned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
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

fn normalize_and_validate_key(prefix: &str) -> Result<String> {
    let norm = normalize_object_key("", prefix)?;
    if norm.is_empty() || matches!(norm.split('/').next(), Some("sandboxes" | "images" | ".rsandbox-cas.lock" | "_rsandbox_checks")) {
        return Err(SandboxError::invalid_arg("RW volume requires its own object prefix outside sandbox and image metadata"));
    }
    Ok(norm)
}

pub fn validate_prefix(prefix: &str) -> Result<()> {
    normalize_and_validate_key(prefix).map(|_| ())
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
    let res = apply(id, committed_doc, committed_etag, Some(&local_map), store);
    drop(staged_files);
    res
}

pub(super) fn settle(id: &str, store: &dyn ObjectStore) -> Result<()> {
    let Some((bytes, tag)) = store.get_with_etag(&SyncEngine::manifest_key(id))? else { return Ok(()) };
    let doc: serde_json::Value = serde_json::from_slice(&bytes)?;
    if doc["volume_write"].is_null() { return Ok(()); }
    apply(id, doc, tag, None, store)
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

fn apply(id: &str, mut doc: serde_json::Value, tag: Option<String>, local_by_digest: Option<&HashMap<String, PathBuf>>, store: &dyn ObjectStore) -> Result<()> {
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

    doc.as_object_mut().ok_or_else(|| SandboxError::obj_store("RW volume lease manifest root must be a JSON object"))?.remove("volume_write");
    let nonce = random_token_hex(8).unwrap_or_else(|_| "0".to_string());
    let marker = format!("{hash}:{nonce}");
    doc["last_volume_write"] = serde_json::json!(&marker);
    if let Err(e) = store.put_conditional(&key, &serde_json::to_vec(&doc)?, tag.as_deref()) {
        // Check if our finalization commit actually succeeded despite a lost response.
        let committed = store.get(&key).ok().flatten()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|cur| cur["last_volume_write"].as_str() == Some(marker.as_str()));
        if !committed { return Err(e); }
    }
    let _ = store.delete(&plan_key);
    if let Some(bid) = batch_id.as_deref() { cleanup_staged_blobs(id, bid, &plan, store); }
    if externally_modified.load(Ordering::Relaxed) {
        return Err(SandboxError::conflict("RW volume changed outside the recorded operation"));
    }
    Ok(())
}
