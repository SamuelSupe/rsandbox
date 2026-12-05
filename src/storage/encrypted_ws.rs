use crate::crypto::{
    Dek, decrypt_bytes, decrypt_stream, encrypt_bytes, encrypt_stream_with_hashes,
    encrypted_framed_size, file_domain_aad, local_index_domain_aad,
};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::{force_remove_dir_all, sha256_file};
use crate::storage::fs_ops::{
    FsEntryInfo, FsReadOutput, FsStatOutput, FsWriteOutput, MAX_FS_READ_BYTES,
    format_fs_read_output, parse_octal_mode, validate_host_cp_in_source, validate_line_range,
    workspace_rel_path,
};
use crate::storage::object_store::sync::run_parallel_items_bounded;
use crate::storage::{
    SandboxLayout, atomic_write_file, prune_empty_dirs, rel_to_str, validate_safe_rel,
    validate_safe_symlink_target,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{self, BufWriter, Cursor, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EncryptedEntryMeta {
    File {
        plain_size: u64,
        plain_sha256: String,
        cipher_sha256: String,
        mode: u32,
    },
    Dir {
        mode: u32,
    },
    Symlink {
        target: String,
    },
}

/// Snapshot of file metadata `(ino, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, mode)`
/// captured at tmpfs hydration time (after backdating mtime by 2s to eliminate coarse-tick
/// "racy clean" misses on same-size in-place overwrites such as 4 KiB SQLite page updates).
type TmpfsFileSig = (u64, u64, i64, i64, i64, i64, u32);
type TmpfsStatMap = HashMap<String, TmpfsFileSig>;

fn file_sig_from_meta(m: &fs::Metadata, mode: u32) -> TmpfsFileSig {
    (
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        mode,
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EncryptedWorkspaceIndex {
    pub entries: BTreeMap<String, EncryptedEntryMeta>,
    #[serde(skip)]
    tmpfs_stats: TmpfsStatMap,
}

impl PartialEq for EncryptedWorkspaceIndex {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for EncryptedWorkspaceIndex {}

impl EncryptedWorkspaceIndex {
    /// Computes estimated encrypted workspace bytes directly from the in-memory index.
    pub fn estimated_ciphertext_bytes(&self) -> u64 {
        self.entries
            .values()
            .map(|m| match m {
                EncryptedEntryMeta::File { plain_size, .. } => encrypted_framed_size(*plain_size),
                _ => 0,
            })
            .fold(0u64, u64::saturating_add)
    }
}

pub fn recover_flush(layout: &SandboxLayout) -> Result<()> {
    recover_flush_paths(&layout.workspace_dir(), &layout.encrypted_index_path())
}

pub fn load_encrypted_index(layout: &SandboxLayout, dek: &Dek) -> Result<EncryptedWorkspaceIndex> {
    recover_flush_paths(&layout.workspace_dir(), &layout.encrypted_index_path())?;
    load_encrypted_index_at(&layout.id, &layout.encrypted_index_path(), dek)
}

pub fn load_encrypted_index_at(
    scope_id: &str,
    idx_path: &Path,
    dek: &Dek,
) -> Result<EncryptedWorkspaceIndex> {
    if !idx_path.is_file() {
        return Ok(EncryptedWorkspaceIndex::default());
    }
    let ct = fs::read(idx_path)?;
    let pt = Zeroizing::new(decrypt_bytes(dek, &local_index_domain_aad(scope_id), &ct)?);
    let parsed: EncryptedWorkspaceIndex = serde_json::from_slice(&pt)?;
    Ok(parsed)
}

pub fn save_encrypted_index(
    layout: &SandboxLayout,
    dek: &Dek,
    index: &EncryptedWorkspaceIndex,
) -> Result<()> {
    save_encrypted_index_at(&layout.id, &layout.encrypted_index_path(), dek, index)
}

pub fn save_encrypted_index_at(
    scope_id: &str,
    idx_path: &Path,
    dek: &Dek,
    index: &EncryptedWorkspaceIndex,
) -> Result<()> {
    let pt = Zeroizing::new(serde_json::to_vec(index)?);
    let ct = encrypt_bytes(dek, &local_index_domain_aad(scope_id), &pt)?;
    atomic_write_file(idx_path, &ct, None, true)
}

fn decrypt_file_atomic(
    dek: &Dek,
    aad: &str,
    src_ct: &Path,
    dst_plain: &Path,
    mode: u32,
) -> Result<()> {
    let parent = dst_plain.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_dec_")
        .tempfile_in(parent)?;
    let reader = fs::File::open(src_ct)?;
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
        decrypt_stream(dek, aad, reader, &mut writer)?;
        writer.flush()?;
    }
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(dst_plain).map_err(|e| e.error)?;
    Ok(())
}

/// Decrypts the host encrypted workspace cache (`layout.workspace_dir()`) into an isolated
/// private `tmpfs` directory (`tmpfs_dir`) inside Stage 1's `CLONE_NEWNS` mount namespace.
pub fn populate_tmpfs_from_encrypted_cache(
    layout: &SandboxLayout,
    dek: &Dek,
    tmpfs_dir: &Path,
) -> Result<EncryptedWorkspaceIndex> {
    populate_tmpfs_from_encrypted_dir(
        &layout.id,
        &layout.workspace_dir(),
        &layout.encrypted_index_path(),
        dek,
        tmpfs_dir,
    )
}

/// Generalized directory decryptor for both `/workspace` and encrypted `/data/<name>` volumes.
pub fn populate_tmpfs_from_encrypted_dir(
    scope_id: &str,
    ct_root: &Path,
    index_path: &Path,
    dek: &Dek,
    tmpfs_dir: &Path,
) -> Result<EncryptedWorkspaceIndex> {
    recover_flush_paths(ct_root, index_path)?;
    let mut index = load_encrypted_index_at(scope_id, index_path, dek)?;
    fs::create_dir_all(tmpfs_dir)?;

    // 1) Create directories first
    for (rel, meta) in &index.entries {
        validate_safe_rel(rel)?;
        if let EncryptedEntryMeta::Dir { mode } = meta {
            let dst = tmpfs_dir.join(rel);
            fs::create_dir_all(&dst)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode((*mode & 0o777) | 0o700))?;
        }
    }

    // 2) Stream-decrypt files into RAM tmpfs verifying path-bound GCM AAD (parallelized)
    let file_items: Vec<(String, u32)> = index
        .entries
        .iter()
        .filter_map(|(rel, meta)| match meta {
            EncryptedEntryMeta::File { mode, .. } => Some((rel.clone(), *mode)),
            _ => None,
        })
        .collect();
    let stats_map: Mutex<TmpfsStatMap> = Mutex::new(HashMap::with_capacity(file_items.len()));
    let backdate_time = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(2));
    run_parallel_items_bounded(&file_items, 8, |(rel, mode)| {
        let src_ct = ct_root.join(rel);
        if !src_ct.is_file() {
            return Err(SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                format!("missing encrypted cache file for '{scope_id}/{rel}'"),
            ));
        }
        let dst = tmpfs_dir.join(rel);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        // Single-FD direct write into the brand-new private tmpfs avoids NamedTempFile+rename,
        // re-open for backdate, and extra lstat (eliminates 4 syscalls per file on cold start).
        let mut dst_f = fs::File::create(&dst)?;
        let effective_mode = (*mode & 0o777) | 0o600;
        dst_f.set_permissions(fs::Permissions::from_mode(effective_mode))?;
        let src_f = fs::File::open(&src_ct)?;
        {
            let mut bw = std::io::BufWriter::with_capacity(64 * 1024, &mut dst_f);
            crate::crypto::decrypt_stream(dek, &file_domain_aad(scope_id, rel), src_f, &mut bw)?;
            std::io::Write::flush(&mut bw)?;
        }
        if let Some(past) = backdate_time {
            let _ = dst_f.set_modified(past);
        }
        if let Ok(m) = dst_f.metadata() {
            let sig = file_sig_from_meta(&m, effective_mode & 0o0777);
            if let Ok(mut g) = stats_map.lock() {
                g.insert(rel.clone(), sig);
            }
        }
        Ok(())
    })?;
    index.tmpfs_stats = stats_map.into_inner().unwrap_or_default();

    // 3) Create confined relative symlinks
    for (rel, meta) in &index.entries {
        if let EncryptedEntryMeta::Symlink { target } = meta {
            validate_safe_symlink_target(rel, target)?;
            let dst = tmpfs_dir.join(rel);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            symlink(target, &dst)?;
        }
    }

    Ok(index)
}

/// Scans `tmpfs_dir` after Stage 2 exits and incrementally re-encrypts ONLY new or changed
/// files back to `layout.workspace_dir()`, deleting removed ciphertext files and updating
/// `.encrypted_index.json` atomically. Zero plaintext is ever written to host disk.
pub fn flush_tmpfs_to_encrypted_cache(
    layout: &SandboxLayout,
    dek: &Dek,
    tmpfs_dir: &Path,
    prev_index: &EncryptedWorkspaceIndex,
) -> Result<()> {
    flush_tmpfs_to_encrypted_dir(
        &layout.id,
        &layout.workspace_dir(),
        &layout.encrypted_index_path(),
        dek,
        tmpfs_dir,
        prev_index,
    )
}

enum FlushPlanItem {
    Reuse {
        rel: String,
        meta: EncryptedEntryMeta,
    },
    Encrypt {
        rel: String,
        src_path: std::path::PathBuf,
        mode: u32,
    },
}

/// Generalized directory re-encryptor for both `/workspace` and encrypted `/data/<name>` volumes.
///
/// Performance optimization: first performs a RAM-only metadata scan against `prev_index.tmpfs_stats`
/// without creating a staging directory or hashing untouched files. On read-only commands this
/// short-circuits in O(stat). When changes exist, only modified/new files are encrypted in parallel
/// in a single-pass hash+AEAD stream.
pub fn flush_tmpfs_to_encrypted_dir(
    scope_id: &str,
    ct_root: &Path,
    index_path: &Path,
    dek: &Dek,
    tmpfs_dir: &Path,
    prev_index: &EncryptedWorkspaceIndex,
) -> Result<()> {
    recover_flush_paths(ct_root, index_path)?;

    let mut entries = BTreeMap::new();
    let mut plan: Vec<FlushPlanItem> = Vec::new();
    let mut any_reencrypt = false;

    scan_tmpfs_plan_recursive(
        tmpfs_dir,
        tmpfs_dir,
        ct_root,
        prev_index,
        &mut entries,
        &mut plan,
        &mut any_reencrypt,
    )?;

    // Only run SQLite WAL checkpointing when a guest-created `*-wal` sidecar was actually
    // observed during the initial scan — avoids a redundant full recursive tree walk on 99% of execs!
    let saw_wal = plan.iter().any(|item| match item {
        FlushPlanItem::Reuse { rel, .. } | FlushPlanItem::Encrypt { rel, .. } => {
            rel.ends_with("-wal")
        }
    });
    if saw_wal {
        crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(tmpfs_dir);
        entries.clear();
        plan.clear();
        any_reencrypt = false;
        scan_tmpfs_plan_recursive(
            tmpfs_dir,
            tmpfs_dir,
            ct_root,
            prev_index,
            &mut entries,
            &mut plan,
            &mut any_reencrypt,
        )?;
    }

    // Fast path: nothing needs re-encryption and structural entries match prev_index in place
    // (zero BTreeMap or String cloning).
    if !any_reencrypt
        && index_path.is_file()
        && entries.len() + plan.len() == prev_index.entries.len()
        && entries
            .iter()
            .all(|(k, v)| prev_index.entries.get(k) == Some(v))
        && plan.iter().all(|item| match item {
            FlushPlanItem::Reuse { rel, meta } => prev_index.entries.get(rel) == Some(meta),
            FlushPlanItem::Encrypt { .. } => false,
        })
    {
        return Ok(());
    }

    let stage_path = staging_dir_for(ct_root);
    if stage_path.exists() {
        force_remove_dir_all(&stage_path)?;
    }
    fs::create_dir_all(&stage_path)?;

    let mut to_encrypt = Vec::new();
    for item in plan {
        match item {
            FlushPlanItem::Reuse { rel, meta } => {
                let src_ct = ct_root.join(&rel);
                let dst_ct = stage_path.join(&rel);
                if let Some(p) = dst_ct.parent() {
                    fs::create_dir_all(p)?;
                }
                if fs::hard_link(&src_ct, &dst_ct).is_err() {
                    fs::copy(&src_ct, &dst_ct)?;
                }
                entries.insert(rel, meta);
            }
            FlushPlanItem::Encrypt {
                rel,
                src_path,
                mode,
            } => to_encrypt.push((rel, src_path, mode)),
        }
    }

    let encrypted_results: Mutex<Vec<(String, EncryptedEntryMeta)>> =
        Mutex::new(Vec::with_capacity(to_encrypt.len()));
    let enc_res = run_parallel_items_bounded(&to_encrypt, 8, |(rel, src_path, mode)| {
        let f = fs::File::open(src_path)?;
        let (plain_size, plain_sha256, cipher_sha256) =
            encrypt_reader_to_dir(scope_id, &stage_path, dek, rel, f)?;
        if let Ok(mut g) = encrypted_results.lock() {
            g.push((
                rel.clone(),
                EncryptedEntryMeta::File {
                    plain_size,
                    plain_sha256,
                    cipher_sha256,
                    mode: *mode,
                },
            ));
        }
        Ok(())
    });
    if let Err(e) = enc_res {
        let _ = force_remove_dir_all(&stage_path);
        return Err(e);
    }
    for (rel, meta) in encrypted_results.into_inner().unwrap_or_default() {
        entries.insert(rel, meta);
    }

    let next = EncryptedWorkspaceIndex {
        entries,
        tmpfs_stats: HashMap::new(),
    };
    if next == *prev_index && index_path.is_file() {
        let _ = force_remove_dir_all(&stage_path);
        return Ok(());
    }

    let pending = append_path_suffix(index_path, ".pending");
    let backup = append_path_suffix(ct_root, ".previous");
    if let Err(e) = save_encrypted_index_at(scope_id, &pending, dek, &next) {
        let _ = force_remove_dir_all(&stage_path);
        return Err(e);
    }
    fs::create_dir_all(ct_root)?;
    fs::rename(ct_root, &backup)?;
    let install = fs::rename(&stage_path, ct_root).and_then(|()| fs::rename(&pending, index_path));
    if let Err(err) = install {
        recover_flush_paths(ct_root, index_path)?;
        return Err(err.into());
    }
    let _ = force_remove_dir_all(&backup);
    Ok(())
}

fn append_path_suffix(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

fn staging_dir_for(ct_root: &Path) -> std::path::PathBuf {
    append_path_suffix(ct_root, ".staging")
}

fn recover_flush_paths(ct_root: &Path, index_path: &Path) -> Result<()> {
    let pending = append_path_suffix(index_path, ".pending");
    let legacy_pending = index_path.with_extension("pending");
    let backup = append_path_suffix(ct_root, ".previous");
    let stage = staging_dir_for(ct_root);
    if backup.exists() {
        if pending.exists() || legacy_pending.exists() {
            if ct_root.exists() {
                force_remove_dir_all(ct_root)?;
            }
            fs::rename(&backup, ct_root)?;
        } else {
            force_remove_dir_all(&backup)?;
        }
    }
    if pending.exists() {
        let _ = fs::remove_file(&pending);
    }
    if legacy_pending != pending && legacy_pending.exists() {
        let _ = fs::remove_file(&legacy_pending);
    }
    if stage.exists() {
        let _ = force_remove_dir_all(&stage);
    }
    Ok(())
}

fn scan_tmpfs_plan_recursive(
    tmpfs_root: &Path,
    cur: &Path,
    previous_root: &Path,
    prev_index: &EncryptedWorkspaceIndex,
    entries: &mut BTreeMap<String, EncryptedEntryMeta>,
    plan: &mut Vec<FlushPlanItem>,
    any_reencrypt: &mut bool,
) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let rel = rel_to_str(path.strip_prefix(tmpfs_root).unwrap())?;
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        let mode = meta.permissions().mode() & 0o0777;

        if ft.is_dir() {
            // Preserve original read-only dir permissions (e.g. `0555`) when `populate_tmpfs`
            // temporarily added `| 0o700` and the guest did not alter the directory mode.
            let final_mode = match prev_index.entries.get(&rel) {
                Some(EncryptedEntryMeta::Dir { mode: old_mode })
                    if mode == ((*old_mode & 0o777) | 0o700) =>
                {
                    *old_mode
                }
                _ => mode,
            };
            entries.insert(rel, EncryptedEntryMeta::Dir { mode: final_mode });
            scan_tmpfs_plan_recursive(
                tmpfs_root,
                &path,
                previous_root,
                prev_index,
                entries,
                plan,
                any_reencrypt,
            )?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            if validate_safe_symlink_target(&rel, &target).is_ok() {
                entries.insert(rel, EncryptedEntryMeta::Symlink { target });
            }
        } else if ft.is_file() {
            let plain_size = meta.len();
            let sig = file_sig_from_meta(&meta, mode);
            let ct_path = previous_root.join(&rel);

            // Fast-path: identical tmpfs stat signature + intact ciphertext -> reuse without hashing!
            // Preserve the original `old_mode` (e.g. `0444` in `.git/objects/*`) so `populate_tmpfs`'s
            // temporary `| 0o600` never clobbers permissions or defeats the O(stat) fast path.
            if prev_index.tmpfs_stats.get(&rel) == Some(&sig)
                && let Some(EncryptedEntryMeta::File {
                    plain_size: old_size,
                    plain_sha256,
                    cipher_sha256,
                    mode: old_mode,
                }) = prev_index.entries.get(&rel)
                && *old_size == plain_size
                && ct_path.is_file()
            {
                plan.push(FlushPlanItem::Reuse {
                    rel,
                    meta: EncryptedEntryMeta::File {
                        plain_size,
                        plain_sha256: plain_sha256.clone(),
                        cipher_sha256: cipher_sha256.clone(),
                        mode: *old_mode,
                    },
                });
                continue;
            }

            // Slow-path: check if content hash still matches previous ciphertext when size matches
            if let Some(EncryptedEntryMeta::File {
                plain_size: old_size,
                plain_sha256: old_p,
                cipher_sha256: old_c,
                mode: old_mode,
            }) = prev_index.entries.get(&rel)
                && *old_size == plain_size
                && ct_path.is_file()
                && sha256_file(&path)? == *old_p
            {
                let preserved_mode = if mode == ((*old_mode & 0o777) | 0o600) {
                    *old_mode
                } else {
                    mode
                };
                plan.push(FlushPlanItem::Reuse {
                    rel,
                    meta: EncryptedEntryMeta::File {
                        plain_size,
                        plain_sha256: old_p.clone(),
                        cipher_sha256: old_c.clone(),
                        mode: preserved_mode,
                    },
                });
                continue;
            }

            *any_reencrypt = true;
            plan.push(FlushPlanItem::Encrypt {
                rel,
                src_path: path,
                mode,
            });
        }
    }
    Ok(())
}

/// Single-pass encrypt + plaintext SHA-256 + ciphertext SHA-256 into `ct_root/<rel>` via `NamedTempFile`.
fn encrypt_reader_to_dir<R: Read>(
    scope_id: &str,
    ct_root: &Path,
    dek: &Dek,
    rel: &str,
    reader: R,
) -> Result<(u64, String, String)> {
    let ct_dst = ct_root.join(rel);
    let parent = ct_dst.parent().unwrap_or(ct_root);
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_enc_")
        .tempfile_in(parent)?;
    let hashes = {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
        let res = encrypt_stream_with_hashes(dek, &file_domain_aad(scope_id, rel), reader, &mut writer)?;
        writer.flush()?;
        res
    };
    tmp.as_file().sync_data()?;
    tmp.persist(&ct_dst).map_err(|e| e.error)?;
    Ok(hashes)
}

// =========================================================================
// Host-side In-Memory Encrypted FS Operations (Zero Plaintext on Host Disk!)
// =========================================================================

pub fn enc_fs_ls(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<Vec<FsEntryInfo>> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let index = load_encrypted_index(layout, dek)?;
    let rel = rel_to_str(&rel_buf)?;
    let resolved = if rel.is_empty() {
        String::new()
    } else {
        resolve_index_symlinks(&index, &rel, 40)?
    };

    if !resolved.is_empty() {
        let Some(meta) = index.entries.get(&resolved) else {
            return Err(SandboxError::new(
                ErrorCode::FileNotFound,
                format!("path '{sbx_path}' not found"),
            ));
        };
        if !matches!(meta, EncryptedEntryMeta::Dir { .. }) {
            let name = resolved.rsplit('/').next().unwrap_or(&resolved).to_string();
            return Ok(vec![meta_to_entry_info(name, sbx_path, meta)]);
        }
    }

    let prefix = if resolved.is_empty() {
        String::new()
    } else {
        format!("{resolved}/")
    };

    let mut out = Vec::new();
    for (k, meta) in index
        .entries
        .range::<str, _>((std::ops::Bound::Included(prefix.as_str()), std::ops::Bound::Unbounded))
    {
        let Some(rest) = k.strip_prefix(&prefix) else {
            break;
        };
        if !rest.is_empty() && !rest.contains('/') {
            out.push(meta_to_entry_info(
                rest.to_string(),
                format!("/workspace/{k}"),
                meta,
            ));
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Resolves symlink components in the parent directory of `rel` while preserving the leaf entry
/// (so `enc_fs_stat` and `enc_fs_rm` work through directory symlinks while inspecting/removing
/// a leaf symlink itself rather than its target).
fn resolve_parent_symlinks_in_index(
    index: &EncryptedWorkspaceIndex,
    rel: &str,
) -> Result<String> {
    let Some((parent, leaf)) = rel.rsplit_once('/') else {
        return Ok(rel.to_string());
    };
    let resolved_parent = resolve_index_symlinks(index, parent, 40)?;
    if resolved_parent.is_empty() {
        Ok(leaf.to_string())
    } else {
        Ok(format!("{resolved_parent}/{leaf}"))
    }
}

pub fn enc_fs_stat(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<FsStatOutput> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let index = load_encrypted_index(layout, dek)?;
    let rel = rel_to_str(&rel_buf)?;

    if rel.is_empty() {
        return Ok(FsStatOutput {
            exists: true,
            path: "/workspace".to_string(),
            kind: Some("dir".to_string()),
            size: Some(0),
            mode: Some("0755".to_string()),
            sha256: None,
        });
    }

    let resolved_key = resolve_parent_symlinks_in_index(&index, &rel)?;
    let Some(meta) = index.entries.get(&resolved_key) else {
        return Ok(FsStatOutput {
            exists: false,
            path: sbx_path,
            kind: None,
            size: None,
            mode: None,
            sha256: None,
        });
    };

    match meta {
        EncryptedEntryMeta::File {
            plain_size,
            plain_sha256,
            mode,
            ..
        } => Ok(FsStatOutput {
            exists: true,
            path: sbx_path,
            kind: Some("file".to_string()),
            size: Some(*plain_size),
            mode: Some(format!("{:04o}", mode & 0o0777)),
            sha256: Some(plain_sha256.clone()),
        }),
        EncryptedEntryMeta::Dir { mode } => Ok(FsStatOutput {
            exists: true,
            path: sbx_path,
            kind: Some("dir".to_string()),
            size: Some(0),
            mode: Some(format!("{:04o}", mode & 0o0777)),
            sha256: None,
        }),
        EncryptedEntryMeta::Symlink { .. } => Ok(FsStatOutput {
            exists: true,
            path: sbx_path,
            kind: Some("symlink".to_string()),
            size: Some(0),
            mode: Some("0777".to_string()),
            sha256: None,
        }),
    }
}

pub fn enc_fs_mkdir(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<String> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let mut index = load_encrypted_index(layout, dek)?;
    let rel = rel_to_str(&rel_buf)?;
    if !rel.is_empty() {
        let resolved = resolve_index_symlinks(&index, &rel, 40)?;
        if resolved.is_empty() {
            return Ok(sbx_path);
        }
        ensure_parent_dirs_in_index(&mut index, &resolved)?;
        match index.entries.get(&resolved) {
            Some(EncryptedEntryMeta::Dir { .. }) => {}
            Some(_) => {
                return Err(SandboxError::invalid_arg(format!(
                    "path '{sbx_path}' already exists and is not a directory"
                )));
            }
            None => {
                index
                    .entries
                    .insert(resolved, EncryptedEntryMeta::Dir { mode: 0o755 });
                save_encrypted_index(layout, dek, &index)?;
            }
        }
    }
    Ok(sbx_path)
}

fn open_resolved_encrypted_file(
    layout: &SandboxLayout,
    dek: &Dek,
    path: &str,
    root_err: &str,
) -> Result<(String, Option<(String, fs::File)>)> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() {
        return Err(SandboxError::invalid_arg(root_err));
    }

    let index = load_encrypted_index(layout, dek)?;
    let resolved_rel = resolve_index_symlinks(&index, &rel, 40)?;
    match index.entries.get(&resolved_rel) {
        Some(EncryptedEntryMeta::File { .. }) => {}
        Some(EncryptedEntryMeta::Dir { .. }) => {
            return Err(SandboxError::invalid_arg(format!(
                "'{sbx_path}' is a directory"
            )));
        }
        _ => return Ok((sbx_path, None)),
    }

    let ct_file = layout.workspace_dir().join(&resolved_rel);
    if !ct_file.is_file() {
        return Err(SandboxError::new(
            ErrorCode::CryptoAuthFailed,
            format!("missing encrypted blob for '{sbx_path}'"),
        ));
    }
    Ok((sbx_path, Some((resolved_rel, fs::File::open(&ct_file)?))))
}

/// Reads and decrypts a full file from the encrypted workspace cache into RAM (`None` if absent).
/// Caller MUST zeroize the returned buffer after use.
pub fn enc_read_file_bytes(
    layout: &SandboxLayout,
    dek: &Dek,
    path: &str,
) -> Result<Option<(String, Vec<u8>)>> {
    let (sbx_path, opened) =
        open_resolved_encrypted_file(layout, dek, path, "database path cannot be '/workspace' root")?;
    let Some((resolved_rel, reader)) = opened else {
        return Ok(None);
    };
    let mut plain = Vec::new();
    decrypt_stream(
        dek,
        &file_domain_aad(&layout.id, &resolved_rel),
        reader,
        &mut plain,
    )?;
    Ok(Some((sbx_path, plain)))
}

/// Bounded writer sink that captures at most `cap` bytes in RAM while allowing `decrypt_stream`
/// to continue verifying every remaining AEAD chunk to EOF (O(`max_bytes`) RAM).
struct BoundedPlainSink {
    buf: Zeroizing<Vec<u8>>,
    cap: usize,
    total_seen: u64,
}

impl BoundedPlainSink {
    fn new(cap: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(cap.min(64 * 1024))),
            cap,
            total_seen: 0,
        }
    }
}

impl Write for BoundedPlainSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.total_seen = self.total_seen.saturating_add(data.len() as u64);
        if self.buf.len() < self.cap {
            let take = (self.cap - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn enc_fs_read(
    layout: &SandboxLayout,
    dek: &Dek,
    path: &str,
    max_bytes: usize,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> Result<FsReadOutput> {
    validate_line_range(start_line, end_line)?;
    let effective_max = max_bytes.min(MAX_FS_READ_BYTES);
    let (sbx_path, opened) =
        open_resolved_encrypted_file(layout, dek, path, "cannot `fs read` directory '/workspace'")?;
    let Some((resolved_rel, reader)) = opened else {
        return Err(SandboxError::new(
            ErrorCode::FileNotFound,
            format!("file '{sbx_path}' not found"),
        ));
    };

    let mut sink = BoundedPlainSink::new(effective_max.saturating_add(1));
    decrypt_stream(
        dek,
        &file_domain_aad(&layout.id, &resolved_rel),
        reader,
        &mut sink,
    )?;

    let truncated = sink.total_seen > effective_max as u64;
    let slice = &sink.buf[..sink.buf.len().min(effective_max)];
    Ok(format_fs_read_output(
        sbx_path, slice, truncated, start_line, end_line,
    ))
}

fn check_encrypted_quota(
    layout: &SandboxLayout,
    index: &EncryptedWorkspaceIndex,
    additional_bytes: u64,
    quota_bytes: u64,
) -> Result<()> {
    let ws_est = index.estimated_ciphertext_bytes();
    let up_enc = fs::symlink_metadata(layout.upper_enc_path())
        .ok()
        .filter(|m| m.file_type().is_file())
        .map_or(0, |m| m.len());
    let kc = layout
        .load_config()
        .ok()
        .map_or(0, |c| c.keychain_storage_bytes());
    let current = ws_est.saturating_add(up_enc).saturating_add(kc);
    layout.check_quota_with_current(current, additional_bytes, quota_bytes)
}

#[allow(clippy::too_many_arguments)]
pub fn enc_fs_write(
    layout: &SandboxLayout,
    dek: &Dek,
    path: &str,
    data: &[u8],
    append: bool,
    mkdirs: bool,
    mode_octal: Option<&str>,
    quota_bytes: u64,
) -> Result<FsWriteOutput> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() {
        return Err(SandboxError::invalid_arg(
            "target file path cannot be '/workspace'",
        ));
    }

    let parsed_mode = parse_octal_mode(mode_octal)?;
    let mut index = load_encrypted_index(layout, dek)?;
    let resolved_rel = resolve_index_symlinks(&index, &rel, 40)?;
    if resolved_rel.is_empty() {
        return Err(SandboxError::invalid_arg(
            "target file path cannot be '/workspace'",
        ));
    }

    if let Some((parent, _)) = resolved_rel.rsplit_once('/') {
        match index.entries.get(parent) {
            Some(EncryptedEntryMeta::Dir { .. }) => {}
            Some(_) => {
                return Err(SandboxError::invalid_arg(format!(
                    "parent path '/workspace/{parent}' is not a directory"
                )));
            }
            None => {
                if mkdirs {
                    ensure_parent_dirs_in_index(&mut index, &resolved_rel)?;
                } else {
                    return Err(SandboxError::new(
                        ErrorCode::FileNotFound,
                        format!("parent directory '/workspace/{parent}' does not exist"),
                    ));
                }
            }
        }
    }

    let existing_size = match index.entries.get(&resolved_rel) {
        Some(EncryptedEntryMeta::Dir { .. }) => {
            return Err(SandboxError::invalid_arg(format!(
                "cannot overwrite directory '{sbx_path}' with a file"
            )));
        }
        Some(EncryptedEntryMeta::File { plain_size, .. }) => Some(*plain_size),
        _ => None,
    };

    let new_plain_len = if append {
        existing_size.unwrap_or(0).saturating_add(data.len() as u64)
    } else {
        data.len() as u64
    };
    let old_framed = existing_size.map_or(0, encrypted_framed_size);
    let delta = encrypted_framed_size(new_plain_len).saturating_sub(old_framed);
    check_encrypted_quota(layout, &index, delta, quota_bytes)?;

    let (plain_size, plain_sha256, cipher_sha256) = if append && existing_size.is_some() {
        // Streaming O(64 KiB) RAM append: decrypt existing ciphertext via `DecryptReader`,
        // chain new bytes, and re-encrypt directly into a new atomic ciphertext blob.
        let ct_file = layout.workspace_dir().join(&resolved_rel);
        let dec = crate::crypto::DecryptReader::new(
            dek,
            &file_domain_aad(&layout.id, &resolved_rel),
            fs::File::open(&ct_file)?,
        )?;
        let chained = std::io::Read::chain(dec, Cursor::new(data));
        encrypt_reader_to_dir(
            &layout.id,
            &layout.workspace_dir(),
            dek,
            &resolved_rel,
            chained,
        )?
    } else {
        // Zero-copy overwrite: read directly from `data` without cloning multi-MB payloads.
        encrypt_reader_to_dir(
            &layout.id,
            &layout.workspace_dir(),
            dek,
            &resolved_rel,
            Cursor::new(data),
        )?
    };

    let final_mode = parsed_mode & 0o0777;
    index.entries.insert(
        resolved_rel,
        EncryptedEntryMeta::File {
            plain_size,
            plain_sha256,
            cipher_sha256,
            mode: final_mode,
        },
    );
    save_encrypted_index(layout, dek, &index)?;

    Ok(FsWriteOutput {
        path: sbx_path,
        bytes_written: data.len(),
        mode: format!("{final_mode:04o}"),
    })
}

/// Fast index-reusing write helper for `sqlite.rs` (avoids reloading `.encrypted_index.json`
/// and avoids walking host disk when the caller already loaded the index).
pub(crate) fn enc_write_bytes_with_index(
    layout: &SandboxLayout,
    dek: &Dek,
    index: &mut EncryptedWorkspaceIndex,
    sbx_path: &str,
    data: &[u8],
    quota_bytes: u64,
) -> Result<()> {
    let (_, rel_buf) = workspace_rel_path(sbx_path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() {
        return Err(SandboxError::invalid_arg(
            "target file path cannot be '/workspace'",
        ));
    }
    let resolved_rel = resolve_index_symlinks(index, &rel, 40)?;
    if resolved_rel.is_empty() {
        return Err(SandboxError::invalid_arg(
            "target file path cannot be '/workspace'",
        ));
    }
    ensure_parent_dirs_in_index(index, &resolved_rel)?;
    let existing_size = match index.entries.get(&resolved_rel) {
        Some(EncryptedEntryMeta::Dir { .. }) => {
            return Err(SandboxError::invalid_arg(format!(
                "cannot overwrite directory '{sbx_path}' with a file"
            )));
        }
        Some(EncryptedEntryMeta::File { plain_size, .. }) => Some(*plain_size),
        _ => None,
    };
    let old_framed = existing_size.map_or(0, encrypted_framed_size);
    let delta = encrypted_framed_size(data.len() as u64).saturating_sub(old_framed);
    check_encrypted_quota(layout, index, delta, quota_bytes)?;
    let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir(
        &layout.id,
        &layout.workspace_dir(),
        dek,
        &resolved_rel,
        Cursor::new(data),
    )?;
    index.entries.insert(
        resolved_rel,
        EncryptedEntryMeta::File {
            plain_size,
            plain_sha256,
            cipher_sha256,
            mode: 0o600,
        },
    );
    save_encrypted_index(layout, dek, index)
}

/// Reads an encrypted workspace file and returns `(index, Option<plain_bytes>)` in a single index load.
pub(crate) fn enc_read_bytes_with_index(
    layout: &SandboxLayout,
    dek: &Dek,
    sbx_path: &str,
) -> Result<(EncryptedWorkspaceIndex, Option<Zeroizing<Vec<u8>>>)> {
    let (_, rel_buf) = workspace_rel_path(sbx_path)?;
    let rel = rel_to_str(&rel_buf)?;
    let index = load_encrypted_index(layout, dek)?;
    if rel.is_empty() {
        return Ok((index, None));
    }
    let resolved = resolve_index_symlinks(&index, &rel, 40)?;
    match index.entries.get(&resolved) {
        None => return Ok((index, None)),
        Some(EncryptedEntryMeta::Dir { .. }) => {
            return Err(SandboxError::invalid_arg(format!(
                "path '{sbx_path}' is a directory, not a regular file"
            )));
        }
        Some(EncryptedEntryMeta::Symlink { .. }) => return Ok((index, None)),
        Some(EncryptedEntryMeta::File { .. }) => {}
    }
    let ct_path = layout.workspace_dir().join(&resolved);
    if !ct_path.is_file() {
        return Err(SandboxError::new(
            ErrorCode::CryptoAuthFailed,
            format!("missing encrypted ciphertext blob for '{sbx_path}'"),
        ));
    }
    let mut out = Zeroizing::new(Vec::new());
    decrypt_stream(
        dek,
        &file_domain_aad(&layout.id, &resolved),
        fs::File::open(&ct_path)?,
        &mut *out,
    )?;
    Ok((index, Some(out)))
}

pub(crate) fn enc_remaining_quota_bytes(
    layout: &SandboxLayout,
    index: &EncryptedWorkspaceIndex,
    existing_plain_len: u64,
    quota_bytes: u64,
) -> u64 {
    let ws_ct = index.estimated_ciphertext_bytes();
    let cfg = layout.load_config().ok();
    let kc = cfg.as_ref().map_or(0, |c| c.keychain_storage_bytes());
    let up_enc = fs::symlink_metadata(layout.upper_enc_path())
        .ok()
        .filter(|m| m.file_type().is_file())
        .map_or(0, |m| m.len());
    let cur = ws_ct.saturating_add(kc).saturating_add(up_enc);
    let old_framed = if existing_plain_len > 0 {
        encrypted_framed_size(existing_plain_len)
    } else {
        0
    };
    quota_bytes.saturating_sub(cur.saturating_sub(old_framed))
}

pub fn enc_fs_rm(
    layout: &SandboxLayout,
    dek: &Dek,
    path: &str,
    recursive: bool,
) -> Result<String> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() {
        return Err(SandboxError::invalid_arg(
            "cannot remove '/workspace' root itself; use `rsandbox reset`",
        ));
    }

    let mut index = load_encrypted_index(layout, dek)?;
    let target_rel = resolve_parent_symlinks_in_index(&index, &rel)?;
    let Some(meta) = index.entries.get(&target_rel).cloned() else {
        return Err(SandboxError::new(
            ErrorCode::FileNotFound,
            format!("path '{sbx_path}' not found"),
        ));
    };

    let mut files_to_delete = Vec::new();
    let mut dir_to_delete = None;
    if matches!(meta, EncryptedEntryMeta::Dir { .. }) {
        let prefix = format!("{target_rel}/");
        let children: Vec<String> = index
            .entries
            .range::<str, _>((
                std::ops::Bound::Included(prefix.as_str()),
                std::ops::Bound::Unbounded,
            ))
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        if !children.is_empty() && !recursive {
            return Err(SandboxError::invalid_arg(format!(
                "cannot remove non-empty directory '{sbx_path}' without --recursive"
            )));
        }
        for c in children {
            index.entries.remove(&c);
            files_to_delete.push(layout.workspace_dir().join(&c));
        }
        index.entries.remove(&target_rel);
        dir_to_delete = Some(layout.workspace_dir().join(&target_rel));
    } else {
        index.entries.remove(&target_rel);
        files_to_delete.push(layout.workspace_dir().join(&target_rel));
    }

    // Commit updated index BEFORE removing ciphertext blobs so a crash never leaves dangling index entries.
    save_encrypted_index(layout, dek, &index)?;

    for p in files_to_delete {
        if p.is_file() {
            let _ = fs::remove_file(&p);
            if let Some(parent) = p.parent() {
                prune_empty_dirs(&layout.workspace_dir(), parent);
            }
        }
    }
    if let Some(dir_host) = dir_to_delete
        && dir_host.is_dir()
    {
        let _ = force_remove_dir_all(&dir_host);
    }

    Ok(sbx_path)
}

pub fn enc_fs_cp_in(
    layout: &SandboxLayout,
    dek: &Dek,
    host_src: &Path,
    sandbox_dst: &str,
    quota_bytes: u64,
) -> Result<String> {
    let src_meta = validate_host_cp_in_source(host_src)?;
    let is_dir = src_meta.file_type().is_dir();
    let (sbx_path, rel_buf) = workspace_rel_path(sandbox_dst)?;
    let rel = rel_to_str(&rel_buf)?;
    let mut index = load_encrypted_index(layout, dek)?;

    let mut stale_blobs = Vec::new();
    if is_dir {
        let resolved = if rel.is_empty() {
            String::new()
        } else {
            resolve_index_symlinks(&index, &rel, 40)?
        };
        let (added_framed, replaced_framed) =
            validate_host_dir_in_plan(host_src, &resolved, &index)?;
        check_encrypted_quota(
            layout,
            &index,
            added_framed.saturating_sub(replaced_framed),
            quota_bytes,
        )?;
        enc_copy_host_dir_in(layout, dek, host_src, &resolved, &mut index, &mut stale_blobs)?;
    } else {
        if rel.is_empty() {
            return Err(SandboxError::invalid_arg(
                "target file path cannot be '/workspace'",
            ));
        }
        let resolved = resolve_index_symlinks(&index, &rel, 40)?;
        if resolved.is_empty() {
            return Err(SandboxError::invalid_arg(
                "target file path cannot be '/workspace'",
            ));
        }
        let old_framed = match index.entries.get(&resolved) {
            Some(EncryptedEntryMeta::Dir { .. }) => {
                return Err(SandboxError::invalid_arg(format!(
                    "cannot overwrite directory '{sbx_path}' with a file"
                )));
            }
            Some(EncryptedEntryMeta::File { plain_size, .. }) => encrypted_framed_size(*plain_size),
            _ => 0,
        };
        check_encrypted_quota(
            layout,
            &index,
            encrypted_framed_size(src_meta.len()).saturating_sub(old_framed),
            quota_bytes,
        )?;
        ensure_parent_dirs_in_index(&mut index, &resolved)?;
        let f = open_host_regular_file_nofollow(host_src)?;
        let meta = f.metadata()?;
        let mode = meta.permissions().mode() & 0o0777;
        let (plain_size, plain_sha256, cipher_sha256) =
            encrypt_reader_to_dir(&layout.id, &layout.workspace_dir(), dek, &resolved, f)?;
        index.entries.insert(
            resolved,
            EncryptedEntryMeta::File {
                plain_size,
                plain_sha256,
                cipher_sha256,
                mode,
            },
        );
    }

    save_encrypted_index(layout, dek, &index)?;
    for stale in stale_blobs {
        if stale.is_file() {
            let _ = fs::remove_file(&stale);
        }
    }
    Ok(sbx_path)
}

fn export_encrypted_subtree(
    layout: &SandboxLayout,
    dek: &Dek,
    index: &EncryptedWorkspaceIndex,
    prefix: &str,
    host_dst: &Path,
) -> Result<()> {
    fs::create_dir_all(host_dst)?;
    for (k, meta) in index
        .entries
        .range::<str, _>((std::ops::Bound::Included(prefix), std::ops::Bound::Unbounded))
    {
        let Some(sub) = k.strip_prefix(prefix) else {
            break;
        };
        validate_safe_rel(k)?;
        if sub.is_empty() {
            continue;
        }
        let dst = host_dst.join(sub);
        match meta {
            EncryptedEntryMeta::Dir { mode } => {
                fs::create_dir_all(&dst)?;
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode((*mode & 0o777) | 0o700));
            }
            EncryptedEntryMeta::File { mode, .. } => {
                decrypt_file_atomic(
                    dek,
                    &file_domain_aad(&layout.id, k),
                    &layout.workspace_dir().join(k),
                    &dst,
                    *mode,
                )?;
            }
            EncryptedEntryMeta::Symlink { target } => {
                // Validate symlink target strictly relative to `sub` (inside `host_dst`), NEVER
                // against full workspace key `k`, so subtree exports cannot create symlinks that
                // escape `host_dst` onto the host filesystem!
                validate_safe_symlink_target(sub, target)?;
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)?;
                }
                if let Ok(dm) = fs::symlink_metadata(&dst) {
                    if dm.file_type().is_dir() {
                        force_remove_dir_all(&dst)?;
                    } else {
                        fs::remove_file(&dst)?;
                    }
                }
                symlink(target, &dst)?;
            }
        }
    }
    Ok(())
}

pub fn enc_fs_cp_out(
    layout: &SandboxLayout,
    dek: &Dek,
    sandbox_src: &str,
    host_dst: &Path,
) -> Result<String> {
    let (sbx_path, rel_buf) = workspace_rel_path(sandbox_src)?;
    let rel = rel_to_str(&rel_buf)?;
    let index = load_encrypted_index(layout, dek)?;

    if rel.is_empty() {
        export_encrypted_subtree(layout, dek, &index, "", host_dst)?;
        return Ok(sbx_path);
    }

    let resolved_rel = resolve_index_symlinks(&index, &rel, 40)?;
    match index.entries.get(&resolved_rel) {
        Some(EncryptedEntryMeta::File { mode, .. }) => {
            validate_safe_rel(&resolved_rel)?;
            decrypt_file_atomic(
                dek,
                &file_domain_aad(&layout.id, &resolved_rel),
                &layout.workspace_dir().join(&resolved_rel),
                host_dst,
                *mode,
            )?;
            Ok(sbx_path)
        }
        Some(EncryptedEntryMeta::Dir { .. }) => {
            let prefix = format!("{resolved_rel}/");
            export_encrypted_subtree(layout, dek, &index, &prefix, host_dst)?;
            Ok(sbx_path)
        }
        _ => Err(SandboxError::new(
            ErrorCode::FileNotFound,
            format!("path '{sbx_path}' not found"),
        )),
    }
}

fn open_host_regular_file_nofollow(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("refusing to follow host symlink '{}'", path.display()),
                )
            } else {
                SandboxError::io(path.display(), e)
            }
        })?;
    if !f.metadata()?.file_type().is_file() {
        return Err(SandboxError::invalid_arg(format!(
            "host source '{}' is not a regular file",
            path.display()
        )));
    }
    Ok(f)
}

/// Pre-validates an entire host directory tree and computes `(added_framed, replaced_framed)`
/// ciphertext bytes before writing any ciphertext blobs into the live encrypted workspace.
fn validate_host_dir_in_plan(
    host_dir: &Path,
    base_rel: &str,
    index: &EncryptedWorkspaceIndex,
) -> Result<(u64, u64)> {
    if !base_rel.is_empty()
        && let Some(existing) = index.entries.get(base_rel)
        && !matches!(existing, EncryptedEntryMeta::Dir { .. })
    {
        return Err(SandboxError::invalid_arg(format!(
            "destination '/workspace/{base_rel}' exists and is not a directory"
        )));
    }
    let mut added_framed = 0u64;
    let mut replaced_framed = 0u64;
    for entry in fs::read_dir(host_dir)? {
        let entry = entry?;
        let sp = entry.path();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| SandboxError::invalid_arg("non-UTF-8 filename in host source directory"))?;
        let child_rel = if base_rel.is_empty() {
            name
        } else {
            format!("{base_rel}/{name}")
        };
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            let (sub_add, sub_rep) = validate_host_dir_in_plan(&sp, &child_rel, index)?;
            added_framed = added_framed.saturating_add(sub_add);
            replaced_framed = replaced_framed.saturating_add(sub_rep);
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?.to_string_lossy().into_owned();
            validate_safe_symlink_target(&child_rel, &target)?;
            match index.entries.get(&child_rel) {
                Some(EncryptedEntryMeta::Dir { .. }) => {
                    return Err(SandboxError::invalid_arg(format!(
                        "cannot overwrite existing directory '/workspace/{child_rel}' with a symlink"
                    )));
                }
                Some(EncryptedEntryMeta::File { plain_size, .. }) => {
                    replaced_framed =
                        replaced_framed.saturating_add(encrypted_framed_size(*plain_size));
                }
                _ => {}
            }
        } else if meta.file_type().is_file() {
            match index.entries.get(&child_rel) {
                Some(EncryptedEntryMeta::Dir { .. }) => {
                    return Err(SandboxError::invalid_arg(format!(
                        "cannot overwrite existing directory '/workspace/{child_rel}' with a file"
                    )));
                }
                Some(EncryptedEntryMeta::File { plain_size, .. }) => {
                    replaced_framed =
                        replaced_framed.saturating_add(encrypted_framed_size(*plain_size));
                }
                _ => {}
            }
            added_framed = added_framed.saturating_add(encrypted_framed_size(meta.len()));
        }
    }
    Ok((added_framed, replaced_framed))
}

fn enc_copy_host_dir_in(
    layout: &SandboxLayout,
    dek: &Dek,
    host_dir: &Path,
    base_rel: &str,
    index: &mut EncryptedWorkspaceIndex,
    stale_blobs: &mut Vec<std::path::PathBuf>,
) -> Result<()> {
    let dir_mode = fs::symlink_metadata(host_dir)
        .map(|m| m.permissions().mode() & 0o0777)
        .unwrap_or(0o755);
    if !base_rel.is_empty() {
        ensure_parent_dirs_in_index(index, base_rel)?;
        match index.entries.get(base_rel) {
            Some(EncryptedEntryMeta::Dir { .. }) | None => {
                index
                    .entries
                    .entry(base_rel.to_string())
                    .or_insert(EncryptedEntryMeta::Dir { mode: dir_mode });
            }
            Some(_) => {
                return Err(SandboxError::invalid_arg(format!(
                    "destination '/workspace/{base_rel}' exists and is not a directory"
                )));
            }
        }
    }
    for entry in fs::read_dir(host_dir)? {
        let entry = entry?;
        let sp = entry.path();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| SandboxError::invalid_arg("non-UTF-8 filename in host source directory"))?;
        let child_rel = if base_rel.is_empty() {
            name
        } else {
            format!("{base_rel}/{name}")
        };
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            enc_copy_host_dir_in(layout, dek, &sp, &child_rel, index, stale_blobs)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?.to_string_lossy().into_owned();
            validate_safe_symlink_target(&child_rel, &target)?;
            if matches!(index.entries.get(&child_rel), Some(EncryptedEntryMeta::File { .. })) {
                stale_blobs.push(layout.workspace_dir().join(&child_rel));
            }
            index
                .entries
                .insert(child_rel, EncryptedEntryMeta::Symlink { target });
        } else if meta.file_type().is_file() {
            let f = open_host_regular_file_nofollow(&sp)?;
            let fmeta = f.metadata()?;
            let mode = fmeta.permissions().mode() & 0o0777;
            let (plain_size, plain_sha256, cipher_sha256) =
                encrypt_reader_to_dir(&layout.id, &layout.workspace_dir(), dek, &child_rel, f)?;
            index.entries.insert(
                child_rel,
                EncryptedEntryMeta::File {
                    plain_size,
                    plain_sha256,
                    cipher_sha256,
                    mode,
                },
            );
        }
    }
    Ok(())
}

fn ensure_parent_dirs_in_index(index: &mut EncryptedWorkspaceIndex, rel: &str) -> Result<()> {
    let mut cur = String::new();
    let parts: Vec<&str> = rel.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        match index.entries.get(&cur) {
            Some(EncryptedEntryMeta::Dir { .. }) => {}
            Some(_) => {
                return Err(SandboxError::invalid_arg(format!(
                    "parent path '/workspace/{cur}' is not a directory"
                )));
            }
            None => {
                index
                    .entries
                    .insert(cur.clone(), EncryptedEntryMeta::Dir { mode: 0o755 });
            }
        }
    }
    Ok(())
}

/// Component-wise symlink resolution inside `EncryptedWorkspaceIndex` (handles both intermediate
/// directory symlinks and leaf symlinks safely without allowing escapes above `/workspace`).
fn resolve_index_symlinks(
    index: &EncryptedWorkspaceIndex,
    start: &str,
    max_hops: usize,
) -> Result<String> {
    if start.is_empty() {
        return Ok(String::new());
    }
    let mut worklist: VecDeque<String> = start
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(String::from)
        .collect();
    let mut stack: Vec<String> = Vec::new();
    let mut hops = 0usize;

    while let Some(seg) = worklist.pop_front() {
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("symlink in '{start}' escapes /workspace"),
                ));
            }
            continue;
        }
        let candidate = if stack.is_empty() {
            seg.clone()
        } else {
            format!("{}/{seg}", stack.join("/"))
        };
        if let Some(EncryptedEntryMeta::Symlink { target }) = index.entries.get(&candidate) {
            hops += 1;
            if hops > max_hops {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    "symlink loop detected in encrypted workspace",
                ));
            }
            validate_safe_symlink_target(&candidate, target)?;
            let mut expanded = Vec::new();
            for c in Path::new(target).components() {
                match c {
                    Component::CurDir => {}
                    Component::Normal(s) => expanded.push(s.to_string_lossy().into_owned()),
                    Component::ParentDir => expanded.push("..".to_string()),
                    _ => {
                        return Err(SandboxError::new(
                            ErrorCode::PathEscapeDenied,
                            format!("invalid symlink target '{target}'"),
                        ));
                    }
                }
            }
            for item in expanded.into_iter().rev() {
                worklist.push_front(item);
            }
        } else {
            stack.push(seg);
        }
    }
    Ok(stack.join("/"))
}

fn meta_to_entry_info(name: String, path: String, meta: &EncryptedEntryMeta) -> FsEntryInfo {
    match meta {
        EncryptedEntryMeta::File {
            plain_size, mode, ..
        } => FsEntryInfo {
            name,
            path,
            kind: "file".to_string(),
            size: *plain_size,
            mode: format!("{:04o}", mode & 0o0777),
        },
        EncryptedEntryMeta::Dir { mode } => FsEntryInfo {
            name,
            path,
            kind: "dir".to_string(),
            size: 0,
            mode: format!("{:04o}", mode & 0o0777),
        },
        EncryptedEntryMeta::Symlink { .. } => FsEntryInfo {
            name,
            path,
            kind: "symlink".to_string(),
            size: 0,
            mode: "0777".to_string(),
        },
    }
}

#[cfg(test)]
mod pass4_tests {
    use super::*;
    use crate::config::{AppContext, SyncMode};
    use crate::crypto::Dek;
    use tempfile::TempDir;

    #[test]
    fn test_pass4_enc_ws_missing_blob_fails_closed_and_preserves_readonly_mode() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let layout = SandboxLayout::new(&ctx, "sbx_enc_p4");
        layout.ensure_dirs().unwrap();
        let dek = Dek::generate().unwrap();
        save_encrypted_index(&layout, &dek, &EncryptedWorkspaceIndex::default()).unwrap();

        // 1) Missing ciphertext blob must fail closed with CryptoAuthFailed (never silently return empty).
        enc_fs_write(
            &layout,
            &dek,
            "/workspace/secret.txt",
            b"sensitive",
            false,
            true,
            None,
            1024 * 1024,
        )
        .unwrap();
        let blob_path = layout.workspace_dir().join("secret.txt");
        fs::remove_file(&blob_path).unwrap();
        let err =
            enc_fs_read(&layout, &dek, "/workspace/secret.txt", 4096, None, None).unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::CryptoAuthFailed,
            "missing ciphertext blob must return CryptoAuthFailed, got {err:?}"
        );
        enc_fs_rm(&layout, &dek, "/workspace/secret.txt", false).unwrap();

        // 2) Streaming append works cleanly without loading full file into RAM.
        enc_fs_write(
            &layout,
            &dek,
            "/workspace/log.txt",
            b"line1\n",
            false,
            true,
            None,
            1024 * 1024,
        )
        .unwrap();
        enc_fs_write(
            &layout,
            &dek,
            "/workspace/log.txt",
            b"line2\n",
            true,
            true,
            None,
            1024 * 1024,
        )
        .unwrap();
        let out = enc_fs_read(&layout, &dek, "/workspace/log.txt", 4096, None, None).unwrap();
        assert_eq!(out.content, "line1\nline2\n");

        // 3) Read-only 0444 mode is preserved across decrypt/persist cycles.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let host_src = tmp.path().join("ro.txt");
            fs::write(&host_src, b"immutable").unwrap();
            fs::set_permissions(&host_src, fs::Permissions::from_mode(0o444)).unwrap();
            enc_fs_cp_in(&layout, &dek, &host_src, "/workspace/ro.txt", 1024 * 1024).unwrap();
            let ram = TempDir::new().unwrap();
            let baseline = populate_tmpfs_from_encrypted_cache(&layout, &dek, ram.path()).unwrap();
            flush_tmpfs_to_encrypted_cache(&layout, &dek, ram.path(), &baseline).unwrap();
            let st = enc_fs_stat(&layout, &dek, "/workspace/ro.txt").unwrap();
            assert_eq!(
                st.mode.as_deref(),
                Some("0444"),
                "read-only mode 0444 must survive populate + flush"
            );
        }
    }
}
