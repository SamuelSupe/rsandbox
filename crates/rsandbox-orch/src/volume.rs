use crate::error::{OrchError, Result};
use crate::model::{VolumeKind, VolumeMountRequest};
use chrono::{DateTime, Utc};
use rsandbox::config::{DataMountSpec, MountAccessMode, validate_data_mount_target};
use rsandbox::image::{count_tree_stats, force_remove_dir_all, sha256_file};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::sync::run_parallel_items_bounded;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::Mutex;

const TRANSFER_CONCURRENCY: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DatasetCacheMeta { source: String, cached_at: DateTime<Utc> }

#[derive(Debug, Clone)]
struct RoDatasetEntry {
    source: String,
    local_dir: PathBuf,
    meta_file: PathBuf,
    size_bytes: u64,
    generation: u64,
    holders: HashSet<String>,
    last_used_at: DateTime<Utc>,
}

fn release_ro_holders_locked(ro: &mut BTreeMap<String, RoDatasetEntry>, holder_key: &str, keys: impl IntoIterator<Item = String>) {
    let now = Utc::now();
    for key in keys {
        if let Some(entry) = ro.get_mut(&key) && entry.holders.remove(holder_key) { entry.last_used_at = now; }
    }
}

/// Manages Worker-local RO shared dataset caches (with restart reload + holder-set LRU eviction),
/// per-sandbox RW object-store staging (8-way parallel SHA-256 diff), and allowlisted host mounts.
pub struct VolumeManager {
    datasets_dir: PathBuf,
    volumes_dir: PathBuf,
    allowed_host_roots: Vec<PathBuf>,
    cache_budget_bytes: u64,
    ro_entries: Arc<Mutex<BTreeMap<String, RoDatasetEntry>>>,
    download_locks: Mutex<BTreeMap<String, Weak<Mutex<()>>>>,
    evict_seq: AtomicU64,
    ro_gen: AtomicU64,
}

impl VolumeManager {
    pub fn new(worker_home: &Path, allowed_host_roots: Vec<PathBuf>, cache_budget_bytes: u64) -> Result<Self> {
        let (datasets_dir, volumes_dir) = (worker_home.join("datasets"), worker_home.join("volumes"));
        let locks_dir = volumes_dir.join(".locks");
        fs::create_dir_all(&datasets_dir)?;
        fs::create_dir_all(&locks_dir)?;

        let canonical_roots: Vec<PathBuf> = allowed_host_roots.into_iter().filter_map(|r| fs::canonicalize(&r).ok()).collect();
        if let Ok(rd) = fs::read_dir(&locks_dir) {
            for p in rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "lock")) { let _ = fs::remove_file(&p); }
        }

        let (mut initial_ro, mut init_gen, mut valid_stems, mut orphan_dirs) = (BTreeMap::new(), 1u64, HashSet::new(), Vec::new());
        if let Ok(rd) = fs::read_dir(&datasets_dir) {
            for ent in rd.flatten() {
                let (p, name) = (ent.path(), ent.file_name().to_string_lossy().into_owned());
                if name.starts_with(".dl_") || name.starts_with(".evict_") { let _ = force_remove_dir_all(&p); continue; }
                if let Some(stem) = name.strip_suffix(".meta.json") {
                    let data_dir = datasets_dir.join(stem);
                    if data_dir.is_dir() && let Ok(raw) = fs::read_to_string(&p) && let Ok(meta) = serde_json::from_str::<DatasetCacheMeta>(&raw) {
                        let (_, size_bytes) = count_tree_stats(&data_dir);
                        let norm = normalize_ro_key(&meta.source);
                        valid_stems.insert(stem.to_string());
                        initial_ro.insert(norm.clone(), RoDatasetEntry {
                            source: norm, local_dir: data_dir, meta_file: p, size_bytes,
                            generation: init_gen, holders: HashSet::new(), last_used_at: meta.cached_at,
                        });
                        init_gen += 1;
                    } else { let _ = fs::remove_file(&p); }
                } else if p.is_dir() { orphan_dirs.push((name, p)); }
            }
        }
        for (name, p) in orphan_dirs { if !valid_stems.contains(&name) { let _ = force_remove_dir_all(&p); } }

        Ok(Self {
            datasets_dir, volumes_dir, allowed_host_roots: canonical_roots, cache_budget_bytes,
            ro_entries: Arc::new(Mutex::new(initial_ro)), download_locks: Mutex::new(BTreeMap::new()),
            evict_seq: AtomicU64::new(1), ro_gen: AtomicU64::new(init_gen),
        })
    }

    pub async fn prepare_mounts(&self, sandbox_id: &str, encrypted: bool, requests: &[VolumeMountRequest], store: Option<Arc<dyn ObjectStore>>) -> Result<Vec<DataMountSpec>> {
        self.prepare_mounts_for_lease(sandbox_id, sandbox_id, encrypted, requests, store, false).await
    }

    pub async fn prepare_mounts_for_holder(&self, sandbox_id: &str, holder_key: &str, encrypted: bool, requests: &[VolumeMountRequest], store: Option<Arc<dyn ObjectStore>>) -> Result<Vec<DataMountSpec>> {
        self.prepare_mounts_for_lease(sandbox_id, holder_key, encrypted, requests, store, false).await
    }

    pub async fn prepare_mounts_for_lease(
        &self, sandbox_id: &str, holder_key: &str, sandbox_encrypted: bool,
        requests: &[VolumeMountRequest], store: Option<Arc<dyn ObjectStore>>, restore_existing_lease: bool,
    ) -> Result<Vec<DataMountSpec>> {
        crate::controller::validate_mount_security(requests, sandbox_encrypted)?;

        struct PrepareRollbackGuard {
            ro_entries: Arc<Mutex<BTreeMap<String, RoDatasetEntry>>>, volumes_dir: PathBuf,
            sandbox_id: String, holder_key: String, ro_keys: Vec<String>, rw_mounts: Vec<(VolumeMountRequest, String)>, armed: bool,
        }
        impl Drop for PrepareRollbackGuard {
            fn drop(&mut self) {
                if !self.armed || (self.ro_keys.is_empty() && self.rw_mounts.is_empty()) { return; }
                let (ro, vd, sid, hk, rk, rwm) = (
                    Arc::clone(&self.ro_entries), self.volumes_dir.clone(), self.sandbox_id.clone(),
                    self.holder_key.clone(), std::mem::take(&mut self.ro_keys), std::mem::take(&mut self.rw_mounts),
                );
                if let Ok(h) = tokio::runtime::Handle::try_current() {
                    h.spawn(async move {
                        if !rk.is_empty() { release_ro_holders_locked(&mut *ro.lock().await, &hk, rk); }
                        if !rwm.is_empty() { evict_rw_volume_dirs_if_matching_in(&vd, &sid, &rwm).await; }
                    });
                } else if let Ok(mut g) = ro.try_lock() { release_ro_holders_locked(&mut g, &hk, rk); }
            }
        }

        let mut resolved = Vec::with_capacity(requests.len());
        let mut rollback = PrepareRollbackGuard {
            ro_entries: Arc::clone(&self.ro_entries), volumes_dir: self.volumes_dir.clone(),
            sandbox_id: sandbox_id.to_string(), holder_key: holder_key.to_string(),
            ro_keys: Vec::new(), rw_mounts: Vec::new(), armed: true,
        };
        let need_store = |name: &str| store.as_ref().cloned().ok_or_else(|| OrchError::bad_request(format!("volume '{name}' requires a configured object store (--store-url)")));

        let res: Result<Vec<DataMountSpec>> = async {
            for req in requests {
                let (target, mode) = (validate_data_mount_target(&req.resolved_target())?, req.resolved_mode());
                let spec = match req.kind {
                    VolumeKind::ObjectStoreRo => {
                        let norm_key = normalize_ro_key(&req.source);
                        let (host_source, inserted) = self.acquire_ro_dataset(&norm_key, holder_key, need_store(&req.name)?).await?;
                        if inserted { rollback.ro_keys.push(norm_key); }
                        DataMountSpec { host_source, target, mode: MountAccessMode::Ro, allow_exec: req.allow_exec, encrypted: false, volume_id: None }
                    }
                    VolumeKind::ObjectStoreRw => {
                        let (norm_src, use_enc) = (normalize_ro_key(&req.source), sandbox_encrypted && !req.plaintext);
                        let (host_source, created_token) = self.hydrate_rw_volume(sandbox_id, &req.name, &norm_src, need_store(&req.name)?, restore_existing_lease).await?;
                        if let Some(tok) = created_token { rollback.rw_mounts.push((req.clone(), tok)); }
                        DataMountSpec { host_source, target, mode, allow_exec: req.allow_exec, encrypted: use_enc, volume_id: use_enc.then(|| req.name.clone()) }
                    }
                    VolumeKind::HostPath => DataMountSpec {
                        host_source: self.validate_host_path(&req.source).await?, target, mode, allow_exec: req.allow_exec, encrypted: false, volume_id: None,
                    },
                };
                resolved.push(spec);
            }
            Ok(resolved)
        }.await;

        rollback.armed = false;
        if res.is_err() {
            if !rollback.ro_keys.is_empty() { release_ro_holders_locked(&mut *self.ro_entries.lock().await, holder_key, std::mem::take(&mut rollback.ro_keys)); }
            if !rollback.rw_mounts.is_empty() {
                evict_rw_volume_dirs_if_matching_in(&self.volumes_dir, sandbox_id, &std::mem::take(&mut rollback.rw_mounts)).await;
            }
        }
        self.evict_lru_if_needed().await;
        res
    }

    pub async fn sync_rw_volumes(&self, sandbox_id: &str, requests: &[VolumeMountRequest], store: Option<Arc<dyn ObjectStore>>) -> Result<usize> {
        self.sync_rw_volumes_inner(sandbox_id, requests, store, None).await
    }

    pub(crate) async fn sync_rw_volumes_inner(
        &self, sandbox_id: &str, requests: &[VolumeMountRequest], store: Option<Arc<dyn ObjectStore>>, owner: Option<(&str, u64)>,
    ) -> Result<usize> {
        let Some(st) = store else { return Ok(0) };
        let mut by_name: BTreeMap<String, (PathBuf, PathBuf, PathBuf, String)> = BTreeMap::new();
        for req in requests.iter().filter(|r| r.kind == VolumeKind::ObjectStoreRw) {
            by_name.entry(req.name.clone()).or_insert_with(|| {
                let (d, s, l) = rw_volume_paths(&self.volumes_dir, sandbox_id, &req.name);
                (d, s, l, normalize_prefix(&req.source))
            });
        }
        if by_name.is_empty() { return Ok(0); }
        let rw_items: Vec<_> = by_name.into_iter().map(|(n, (d, s, l, p))| (n, d, s, l, p)).collect();
        let owner_owned = owner.map(|(id, ep)| (id.to_string(), ep));
        tokio::task::spawn_blocking(move || sync_rw_volumes_batch(&rw_items, st.as_ref(), owner_owned.as_ref()))
            .await.map_err(|e| OrchError::internal(format!("volume sync join error: {e}")))?
    }

    pub async fn release_mounts(&self, sandbox_id: &str, requests: &[VolumeMountRequest], evict_rw_local: bool) {
        self.release_mounts_for_holder(sandbox_id, sandbox_id, requests, evict_rw_local).await;
    }

    pub async fn release_mounts_for_holder(&self, sandbox_id: &str, holder_key: &str, requests: &[VolumeMountRequest], evict_rw_local: bool) {
        let ro_keys: Vec<String> = requests.iter().filter(|r| r.kind == VolumeKind::ObjectStoreRo).map(|r| normalize_ro_key(&r.source)).collect();
        if !ro_keys.is_empty() { release_ro_holders_locked(&mut *self.ro_entries.lock().await, holder_key, ro_keys); }
        if evict_rw_local {
            let sbx_vol_root = self.volumes_dir.join(sandbox_id);
            let lock_paths: Vec<PathBuf> = requests.iter().filter(|r| r.kind == VolumeKind::ObjectStoreRw)
                .map(|r| r.name.as_str()).collect::<BTreeSet<_>>().into_iter()
                .map(|name| rw_lock_path(&self.volumes_dir, sandbox_id, name)).collect();
            let _ = tokio::task::spawn_blocking(move || {
                let guards: Vec<_> = lock_paths.iter().filter_map(|lp| rsandbox::storage::SandboxLock::exclusive_blocking(lp).ok()).collect();
                if sbx_vol_root.exists() { let _ = force_remove_dir_all(&sbx_vol_root); }
                drop(guards);
            }).await;
        }
        self.evict_lru_if_needed().await;
    }

    pub async fn evict_rw_volume_dirs(&self, sandbox_id: &str, requests: &[VolumeMountRequest]) {
        evict_rw_volume_dirs_in(&self.volumes_dir, sandbox_id, requests).await;
    }

    pub async fn evict_rw_volume_dirs_if_matching(&self, sandbox_id: &str, items: &[(VolumeMountRequest, String)]) {
        evict_rw_volume_dirs_if_matching_in(&self.volumes_dir, sandbox_id, items).await;
    }

    pub(crate) async fn snapshot_rw_incarnations(&self, sandbox_id: &str, requests: &[VolumeMountRequest]) -> Vec<(VolumeMountRequest, String)> {
        let rw: Vec<(VolumeMountRequest, PathBuf, PathBuf)> = requests.iter()
            .filter(|r| r.kind == VolumeKind::ObjectStoreRw)
            .map(|r| {
                let (_, _, lock_path) = rw_volume_paths(&self.volumes_dir, sandbox_id, &r.name);
                let inc_path = rw_incarnation_path(&self.volumes_dir, sandbox_id, &r.name);
                (r.clone(), inc_path, lock_path)
            })
            .collect();
        if rw.is_empty() { return Vec::new(); }
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(rw.len());
            for (req, inc_path, lock_path) in rw {
                let _guard = rsandbox::storage::SandboxLock::exclusive_blocking(&lock_path).ok();
                if let Ok(tok) = fs::read_to_string(&inc_path) {
                    let t = tok.trim().to_string();
                    if !t.is_empty() { out.push((req, t)); }
                }
            }
            out
        }).await.unwrap_or_default()
    }

    async fn download_lock_for(&self, source: &str) -> Arc<Mutex<()>> {
        let mut locks = self.download_locks.lock().await;
        locks.retain(|_, w| w.strong_count() > 0);
        if let Some(existing) = locks.get(source).and_then(Weak::upgrade) { return existing; }
        let fresh = Arc::new(Mutex::new(()));
        locks.insert(source.to_string(), Arc::downgrade(&fresh));
        fresh
    }

    pub async fn evict_lru_if_needed(&self) -> usize { self.evict_lru_if_needed_skip(None).await }

    async fn evict_lru_if_needed_skip(&self, skip_source: Option<&str>) -> usize {
        if self.cache_budget_bytes == 0 { return 0; }
        let candidates: Vec<String> = {
            let ro = self.ro_entries.lock().await;
            if ro.values().map(|e| e.size_bytes).sum::<u64>() <= self.cache_budget_bytes { return 0; }
            let mut list: Vec<_> = ro.values().filter(|e| e.holders.is_empty() && skip_source != Some(e.source.as_str()))
                .map(|e| (e.last_used_at, e.source.clone())).collect();
            list.sort_by_key(|(ts, _)| *ts);
            list.into_iter().map(|(_, s)| s).collect()
        };

        let mut evicted_dirs = Vec::new();
        for src in candidates {
            let dl_lock = self.download_lock_for(&src).await;
            let _dl_guard = dl_lock.lock().await;
            let doomed = {
                let mut ro = self.ro_entries.lock().await;
                if ro.values().map(|e| e.size_bytes).sum::<u64>() <= self.cache_budget_bytes { break; }
                ro.get(&src).is_some_and(|e| e.holders.is_empty()).then(|| ro.remove(&src)).flatten()
            };
            if let Some(entry) = doomed {
                let evict_path = self.datasets_dir.join(format!(".evict_{}_{}", std::process::id(), self.evict_seq.fetch_add(1, Ordering::Relaxed)));
                let (local_dir, meta_file) = (entry.local_dir, entry.meta_file);
                let moved = tokio::task::spawn_blocking(move || {
                    let _ = fs::remove_file(&meta_file);
                    if fs::rename(&local_dir, &evict_path).is_ok() { Some(evict_path) } else { let _ = force_remove_dir_all(&local_dir); None }
                }).await.ok().flatten();
                evicted_dirs.push(moved.unwrap_or_default());
            }
        }
        let evicted = evicted_dirs.len();
        let to_purge: Vec<PathBuf> = evicted_dirs.into_iter().filter(|p| !p.as_os_str().is_empty()).collect();
        if !to_purge.is_empty() { tokio::task::spawn_blocking(move || for d in to_purge { let _ = force_remove_dir_all(&d); }); }
        evicted
    }

    pub async fn cached_datasets_and_bytes(&self) -> (Vec<String>, u64) {
        let ro = self.ro_entries.lock().await;
        (ro.keys().cloned().collect(), ro.values().map(|e| e.size_bytes).sum())
    }
    pub async fn cached_datasets(&self) -> Vec<String> { self.cached_datasets_and_bytes().await.0 }
    pub async fn cache_used_bytes(&self) -> u64 { self.ro_entries.lock().await.values().map(|e| e.size_bytes).sum() }

    async fn try_hit_ro_cache(&self, source: &str, holder_key: &str) -> Option<(PathBuf, bool)> {
        let (dir, inserted, seen_gen) = {
            let mut ro = self.ro_entries.lock().await;
            ro.get_mut(source).map(|e| { let ins = e.holders.insert(holder_key.to_string()); e.last_used_at = Utc::now(); (e.local_dir.clone(), ins, e.generation) })?
        };
        struct RoPinGuard { ro_entries: Arc<Mutex<BTreeMap<String, RoDatasetEntry>>>, source: String, holder_key: String, seen_gen: u64, armed: bool }
        impl Drop for RoPinGuard {
            fn drop(&mut self) {
                if !self.armed { return; }
                let (ro, src, hk, g) = (Arc::clone(&self.ro_entries), std::mem::take(&mut self.source), std::mem::take(&mut self.holder_key), self.seen_gen);
                if let Ok(h) = tokio::runtime::Handle::try_current() {
                    h.spawn(async move { if let Some(e) = ro.lock().await.get_mut(&src) && e.generation == g { e.holders.remove(&hk); } });
                }
            }
        }
        let mut pin = RoPinGuard { ro_entries: Arc::clone(&self.ro_entries), source: source.to_string(), holder_key: holder_key.to_string(), seen_gen, armed: inserted };
        let dir_check = dir.clone();
        let exists = tokio::task::spawn_blocking(move || dir_check.is_dir()).await.unwrap_or(false);
        pin.armed = false;
        if exists { return Some((dir, inserted)); }
        let mut ro = self.ro_entries.lock().await;
        if let Some(e) = ro.get_mut(source) && e.generation == seen_gen {
            if inserted { e.holders.remove(holder_key); }
            if e.holders.is_empty() { ro.remove(source); }
        }
        None
    }

    async fn acquire_ro_dataset(&self, source: &str, holder_key: &str, store: Arc<dyn ObjectStore>) -> Result<(PathBuf, bool)> {
        if let Some(hit) = self.try_hit_ro_cache(source, holder_key).await { return Ok(hit); }
        self.evict_lru_if_needed_skip(Some(source)).await;

        let dl_guard = self.download_lock_for(source).await.lock_owned().await;
        if let Some(hit) = self.try_hit_ro_cache(source, holder_key).await { return Ok(hit); }

        let stem = &hex::encode(Sha256::digest(source.as_bytes()))[..24];
        let (target_dir, meta_file) = (self.datasets_dir.join(stem), self.datasets_dir.join(format!("{stem}.meta.json")));
        let (datasets_dir, prefix, target_c, meta_c, src_owned, now) = (
            self.datasets_dir.clone(), normalize_prefix(source), target_dir.clone(), meta_file.clone(), source.to_string(), Utc::now(),
        );
        let (size_bytes, _dl_guard) = tokio::task::spawn_blocking(move || -> Result<(u64, tokio::sync::OwnedMutexGuard<()>)> {
            struct StagingDirGuard(Option<PathBuf>);
            impl Drop for StagingDirGuard { fn drop(&mut self) { if let Some(p) = self.0.take() { let _ = force_remove_dir_all(&p); } } }
            let st_dir = tempfile::Builder::new().prefix(".dl_").tempdir_in(&datasets_dir)?.keep();
            let mut staging_guard = StagingDirGuard(Some(st_dir.clone()));
            download_prefix_parallel(&prefix, &st_dir, store.as_ref())?;
            if target_c.exists() { let _ = force_remove_dir_all(&target_c); }
            fs::rename(&st_dir, &target_c)?;
            staging_guard.0 = None;
            rsandbox::storage::atomic_write_file(&meta_c, &serde_json::to_vec(&DatasetCacheMeta { source: src_owned, cached_at: now })?, None, false)?;
            Ok((count_tree_stats(&target_c).1, dl_guard))
        }).await.map_err(|e| OrchError::internal(format!("dataset download join error: {e}")))??;

        let mut ro = self.ro_entries.lock().await;
        let mut holders = ro.remove(source).map(|e| e.holders).unwrap_or_default();
        let inserted = holders.insert(holder_key.to_string());
        let generation = self.ro_gen.fetch_add(1, Ordering::Relaxed);
        ro.insert(source.to_string(), RoDatasetEntry {
            source: source.to_string(), local_dir: target_dir.clone(), meta_file, size_bytes, generation, holders, last_used_at: now,
        });
        Ok((target_dir, inserted))
    }

    async fn hydrate_rw_volume(&self, sandbox_id: &str, vol_name: &str, source: &str, store: Arc<dyn ObjectStore>, restore_existing: bool) -> Result<(PathBuf, Option<String>)> {
        let (stage_dir, state_path, lock_path) = rw_volume_paths(&self.volumes_dir, sandbox_id, vol_name);
        let inc_path = rw_incarnation_path(&self.volumes_dir, sandbox_id, vol_name);
        let (prefix, dir_c, vname_owned) = (normalize_prefix(source), stage_dir.clone(), vol_name.to_string());
        let created_token = tokio::task::spawn_blocking(move || -> Result<Option<String>> {
            let _guard = rsandbox::storage::SandboxLock::exclusive_blocking(&lock_path)?;
            let parent = dir_c.parent().unwrap();
            let backup = parent.join(format!(".previous-{}", dir_c.file_name().unwrap().to_string_lossy()));
            let prev_state = parent.join(format!(".previous_sync_{vname_owned}.json"));
            // Only reuse existing hydrated state when no interrupted swap backup/state markers exist.
            if restore_existing && dir_c.is_dir() && state_path.is_file() && !backup.exists() && !prev_state.exists() {
                return Ok(None);
            }
            fs::create_dir_all(parent)?;
            let tmp = tempfile::Builder::new().prefix(".hydrate-").tempdir_in(parent)?;
            let fresh = tmp.path().join("new");
            fs::create_dir(&fresh)?;
            download_prefix_parallel(&prefix, &fresh, store.as_ref())?;
            let digests = compute_dir_digests_cached(&fresh, &BTreeMap::new())?;
            if backup.exists() {
                if dir_c.exists() { force_remove_dir_all(&backup)?; } else { fs::rename(&backup, &dir_c)?; }
            }
            if prev_state.exists() {
                if !state_path.exists() && dir_c.exists() { let _ = fs::rename(&prev_state, &state_path); }
                else { let _ = fs::remove_file(&prev_state); }
            }
            let replacing = dir_c.exists();
            let had_state = state_path.exists();
            if replacing { fs::rename(&dir_c, &backup)?; }
            // Move stale `.sync_<vol>.json` aside BEFORE publishing `fresh -> dir_c` so a crash
            // mid-swap never leaves the new directory paired with stale pre-swap digest state.
            if had_state && let Err(e) = fs::rename(&state_path, &prev_state) {
                if replacing { let _ = fs::rename(&backup, &dir_c); }
                return Err(e.into());
            }
            let token = rsandbox::crypto::random_token_hex(16)
                .map_err(|e| OrchError::internal(format!("failed generating volume incarnation token: {e}")))?;
            let swap_res = fs::rename(&fresh, &dir_c)
                .map_err(OrchError::from)
                .and_then(|()| {
                    rsandbox::storage::atomic_write_file(&inc_path, token.as_bytes(), None, false)
                        .map_err(|e| OrchError::internal(format!("failed writing volume incarnation token: {e}")))
                })
                .and_then(|()| save_vol_digests(&state_path, &digests));
            if let Err(e) = swap_res {
                if dir_c.exists() { let _ = fs::rename(&dir_c, &fresh); }
                if replacing { let _ = fs::rename(&backup, &dir_c); }
                if had_state && prev_state.exists() { let _ = fs::rename(&prev_state, &state_path); }
                return Err(e);
            }
            if prev_state.exists() { let _ = fs::remove_file(&prev_state); }
            if replacing { force_remove_dir_all(&backup)?; }
            Ok(Some(token))
        }).await.map_err(|e| OrchError::internal(format!("rw volume hydrate join error: {e}")))??;
        Ok((stage_dir, created_token))
    }

    pub(crate) async fn validate_host_path(&self, raw: &str) -> Result<PathBuf> {
        if self.allowed_host_roots.is_empty() {
            return Err(OrchError::forbidden("host_path volume mounts are disabled on this worker (configure --allow-host-mount-root)"));
        }
        if !Path::new(raw).is_absolute() {
            return Err(OrchError::bad_request(format!("host_path source '{raw}' must be an absolute path")));
        }
        let (raw_owned, allowed) = (raw.to_string(), self.allowed_host_roots.clone());
        tokio::task::spawn_blocking(move || {
            let canon = fs::canonicalize(&raw_owned).map_err(|e| OrchError::not_found(format!("host_path source '{raw_owned}' not found: {e}")))?;
            if !canon.is_dir() { return Err(OrchError::bad_request(format!("host_path source '{raw_owned}' must be a directory"))); }
            if !allowed.iter().any(|root| canon.starts_with(root)) {
                return Err(OrchError::forbidden(format!("host_path '{}' escapes worker allowed host mount roots", canon.display())));
            }
            Ok(canon)
        }).await.map_err(|e| OrchError::internal(format!("host path validation join error: {e}")))?
    }
}

fn rw_lock_path(volumes_dir: &Path, sandbox_id: &str, vol_name: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(sandbox_id.as_bytes());
    h.update([0u8]);
    h.update(vol_name.as_bytes());
    volumes_dir.join(".locks").join(format!("{}.lock", &hex::encode(h.finalize())[..24]))
}

fn rw_volume_paths(volumes_dir: &Path, sandbox_id: &str, vol_name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = volumes_dir.join(sandbox_id);
    (root.join(vol_name), root.join(format!(".sync_{vol_name}.json")), rw_lock_path(volumes_dir, sandbox_id, vol_name))
}

fn rw_incarnation_path(volumes_dir: &Path, sandbox_id: &str, vol_name: &str) -> PathBuf {
    volumes_dir.join(sandbox_id).join(format!(".incarnation_{vol_name}"))
}

async fn evict_rw_volume_dirs_in(volumes_dir: &Path, sandbox_id: &str, requests: &[VolumeMountRequest]) {
    let mut by_name: BTreeMap<&str, (PathBuf, PathBuf, PathBuf, PathBuf)> = BTreeMap::new();
    for req in requests.iter().filter(|r| r.kind == VolumeKind::ObjectStoreRw) {
        by_name.entry(req.name.as_str()).or_insert_with(|| {
            let (d, s, l) = rw_volume_paths(volumes_dir, sandbox_id, &req.name);
            (d, s, l, rw_incarnation_path(volumes_dir, sandbox_id, &req.name))
        });
    }
    if by_name.is_empty() { return; }
    let paths: Vec<_> = by_name.into_values().collect();
    let _ = tokio::task::spawn_blocking(move || {
        for (dir, state_file, lock_file, inc_file) in paths {
            let _lock = rsandbox::storage::SandboxLock::exclusive_blocking(&lock_file).ok();
            if dir.exists() { let _ = force_remove_dir_all(&dir); }
            if state_file.exists() { let _ = fs::remove_file(&state_file); }
            if inc_file.exists() { let _ = fs::remove_file(&inc_file); }
        }
    }).await;
}

async fn evict_rw_volume_dirs_if_matching_in(volumes_dir: &Path, sandbox_id: &str, items: &[(VolumeMountRequest, String)]) {
    let mut by_name: BTreeMap<&str, (PathBuf, PathBuf, PathBuf, PathBuf, String)> = BTreeMap::new();
    for (req, tok) in items.iter().filter(|(r, _)| r.kind == VolumeKind::ObjectStoreRw) {
        by_name.entry(req.name.as_str()).or_insert_with(|| {
            let (d, s, l) = rw_volume_paths(volumes_dir, sandbox_id, &req.name);
            (d, s, l, rw_incarnation_path(volumes_dir, sandbox_id, &req.name), tok.clone())
        });
    }
    if by_name.is_empty() { return; }
    let paths: Vec<_> = by_name.into_values().collect();
    let _ = tokio::task::spawn_blocking(move || {
        for (dir, state_file, lock_file, inc_file, expected_tok) in paths {
            let _lock = rsandbox::storage::SandboxLock::exclusive_blocking(&lock_file).ok();
            let cur_tok = fs::read_to_string(&inc_file).ok().map(|s| s.trim().to_string());
            if cur_tok.as_deref() != Some(expected_tok.as_str()) {
                continue;
            }
            if dir.exists() { let _ = force_remove_dir_all(&dir); }
            if state_file.exists() { let _ = fs::remove_file(&state_file); }
            if inc_file.exists() { let _ = fs::remove_file(&inc_file); }
        }
    }).await;
}

pub(crate) fn is_nested_mount_target(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim_end_matches('/'), b.trim_end_matches('/'));
    (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/')) || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
}

fn normalize_ro_key(raw: &str) -> String { raw.trim().trim_matches('/').to_string() }
fn normalize_prefix(raw: &str) -> String {
    let t = normalize_ro_key(raw);
    if t.is_empty() { String::new() } else { format!("{t}/") }
}

fn download_prefix_parallel(prefix: &str, dest_dir: &Path, store: &dyn ObjectStore) -> Result<()> {
    let mut plan = Vec::new();
    for obj in store.list(prefix)? {
        let Some(rel) = obj.key.strip_prefix(prefix) else { continue };
        if rel.is_empty() || rel.ends_with('/') { continue; }
        let dst = dest_dir.join(sanitize_rel_path(rel)?);
        if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
        plan.push((obj.key, dst));
    }
    run_parallel_items_bounded(&plan, TRANSFER_CONCURRENCY, |(key, dst)| -> Result<()> {
        if !store.get_to_file(key, dst)? { return Err(OrchError::conflict(format!("volume object '{key}' disappeared during hydration"))); }
        Ok(())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
struct FileStat {
    size: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    #[serde(default)] ctime_secs: i64,
    #[serde(default)] ctime_nanos: u32,
    #[serde(default)] ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedFileDigest { sha256: String, #[serde(flatten)] stat: FileStat }
type VolDigestMap = BTreeMap<String, CachedFileDigest>;

fn sync_rw_volumes_batch(rw_items: &[(String, PathBuf, PathBuf, PathBuf, String)], store: &dyn ObjectStore, owner: Option<&(String, u64)>) -> Result<usize> {
    let check_owner = || -> Result<()> {
        if let Some((id, epoch)) = owner
            && rsandbox::storage::object_store::sync::SyncEngine::read_fence(id, store)?.is_none_or(|f| f.lease_epoch != *epoch)
        {
            return Err(OrchError::lease_fenced(format!("RW volume lease {epoch} is no longer active")));
        }
        Ok(())
    };
    check_owner()?;

    let mut locks = Vec::with_capacity(rw_items.len());
    for (vol_name, stage_dir, _, lock_path, _) in rw_items {
        locks.push(rsandbox::storage::SandboxLock::exclusive_blocking(lock_path)?);
        if !stage_dir.is_dir() { return Err(OrchError::conflict(format!("RW volume {vol_name} is missing from local storage"))); }
    }

    let (mut to_upload, mut to_delete, mut states_to_save) = (Vec::new(), Vec::new(), Vec::new());
    for (_, stage_dir, state_path, _, prefix) in rw_items {
        let prev = load_vol_digests(state_path)?;
        let cur = compute_dir_digests_cached(stage_dir, &prev)?;
        let mut changed = false;
        for (rel, d) in &cur {
            if prev.get(rel).map(|p| p.sha256.as_str()) != Some(d.sha256.as_str()) {
                to_upload.push((format!("{prefix}{rel}"), stage_dir.join(rel)));
                changed = true;
            }
        }
        for old_rel in prev.keys() {
            if !cur.contains_key(old_rel) { to_delete.push(format!("{prefix}{old_rel}")); changed = true; }
        }
        if changed { states_to_save.push((state_path, cur)); }
    }
    if to_upload.is_empty() && to_delete.is_empty() { return Ok(0); }

    if let Some((id, epoch)) = owner {
        rsandbox::storage::object_store::volume_write::publish(id, *epoch, &to_upload, &to_delete, store)?;
        check_owner()?;
    } else {
        run_parallel_items_bounded(&to_upload, TRANSFER_CONCURRENCY, |(key, src)| -> Result<()> {
            let tag = store.head(key)?.and_then(|o| o.etag);
            store.put_file_conditional(key, src, tag.as_deref())?;
            Ok(())
        })?;
        run_parallel_items_bounded(&to_delete, TRANSFER_CONCURRENCY, |key| -> Result<()> {
            if let Some(tag) = store.head(key)?.and_then(|o| o.etag) { store.delete_conditional(key, &tag)?; }
            Ok(())
        })?;
    }
    for (state_path, cur) in states_to_save { save_vol_digests(state_path, &cur)?; }
    drop(locks);
    Ok(to_upload.len() + to_delete.len())
}

fn compute_dir_digests_cached(root: &Path, prev: &VolDigestMap) -> Result<VolDigestMap> {
    let mut entries = Vec::new();
    collect_files_recursive(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let safe_cutoff = Utc::now().timestamp().saturating_sub(2);
    let (mut map, mut misses) = (BTreeMap::new(), Vec::new());
    for (rel, stat) in entries {
        if let Some(c) = prev.get(&rel) && stat.mtime_secs <= safe_cutoff && stat.ctime_secs <= safe_cutoff && c.stat == stat {
            map.insert(rel, c.clone());
        } else {
            misses.push((rel, stat));
        }
    }
    if !misses.is_empty() {
        let computed = std::sync::Mutex::new(Vec::with_capacity(misses.len()));
        run_parallel_items_bounded(&misses, TRANSFER_CONCURRENCY, |(rel, stat)| -> Result<()> {
            let sha256 = sha256_file(&root.join(rel))?;
            computed.lock().unwrap_or_else(|x| x.into_inner()).push((rel.clone(), CachedFileDigest { sha256, stat: *stat }));
            Ok(())
        })?;
        map.extend(computed.into_inner().unwrap_or_else(|x| x.into_inner()));
    }
    Ok(map)
}

fn load_vol_digests(path: &Path) -> Result<VolDigestMap> {
    match fs::read(path) {
        Ok(raw) if raw.is_empty() => Ok(BTreeMap::new()),
        Ok(raw) => {
            if let Ok(v2) = serde_json::from_slice::<VolDigestMap>(&raw) { return Ok(v2); }
            if let Ok(v1) = serde_json::from_slice::<BTreeMap<String, String>>(&raw) {
                return Ok(v1.into_iter().map(|(k, sha256)| (k, CachedFileDigest {
                    sha256, stat: FileStat { size: u64::MAX, mtime_secs: i64::MAX, ..FileStat::default() },
                })).collect());
            }
            tracing::warn!(path = %path.display(), "corrupt volume digest cache; recomputing digests");
            Ok(BTreeMap::new())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.into()),
    }
}

fn save_vol_digests(path: &Path, map: &VolDigestMap) -> Result<()> {
    if let Some(p) = path.parent() { fs::create_dir_all(p)?; }
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(tmp.as_file_mut(), map)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn collect_files_recursive(root: &Path, cur: &Path, out: &mut Vec<(String, FileStat)>) -> Result<()> {
    if !cur.is_dir() { return Ok(()); }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let (p, name) = (entry.path(), entry.file_name());
        let ns = name.to_str().unwrap_or("");
        if ns.starts_with(".tmp.") || ns.starts_with(".rsbx_enc_") || ns.starts_with(".rsbx_tmp_") { continue; }
        let meta = fs::symlink_metadata(&p)?;
        if meta.is_dir() {
            collect_files_recursive(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p.strip_prefix(root).unwrap().components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
            #[cfg(unix)]
            let stat = {
                use std::os::unix::fs::MetadataExt;
                FileStat {
                    size: meta.len(), mtime_secs: meta.mtime(), mtime_nanos: meta.mtime_nsec().clamp(0, 999_999_999) as u32,
                    ctime_secs: meta.ctime(), ctime_nanos: meta.ctime_nsec().clamp(0, 999_999_999) as u32, ino: meta.ino(),
                }
            };
            #[cfg(not(unix))]
            let stat = {
                let d = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).unwrap_or_default();
                FileStat { size: meta.len(), mtime_secs: d.as_secs() as i64, mtime_nanos: d.subsec_nanos(), ..FileStat::default() }
            };
            out.push((rel, stat));
        }
    }
    Ok(())
}

fn sanitize_rel_path(rel: &str) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return Err(OrchError::forbidden(format!("unsafe object key path traversal '{rel}'"))),
        }
    }
    if clean.as_os_str().is_empty() { return Err(OrchError::bad_request("empty relative object key")); }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsandbox::storage::object_store::local_bucket::LocalBucketStore;

    fn vol_req(name: &str, kind: VolumeKind, source: &str, target: Option<&str>, mode: Option<MountAccessMode>) -> VolumeMountRequest {
        VolumeMountRequest { name: name.into(), kind, source: source.into(), target: target.map(str::to_string), mode, allow_exec: false, plaintext: false }
    }

    #[tokio::test]
    async fn volume_manager_lru_eviction_restart_reload_incremental_sync_and_host_path_confinement() {
        let tmp = tempfile::tempdir().unwrap();
        let (bucket_dir, worker_home, allowed_dir, forbidden_dir) = (
            tmp.path().join("bucket"), tmp.path().join("worker"), tmp.path().join("allowed"), tmp.path().join("forbidden"),
        );
        fs::create_dir_all(&allowed_dir).unwrap();
        fs::create_dir_all(&forbidden_dir).unwrap();

        let store: Arc<dyn ObjectStore> = Arc::new(LocalBucketStore::new(bucket_dir, String::new()).unwrap());
        store.put("datasets/ds1/a.bin", &vec![b'A'; 1024], None).unwrap();
        store.put("datasets/ds2/b.bin", &vec![b'B'; 1024], None).unwrap();

        let vm = VolumeManager::new(&worker_home, vec![allowed_dir.clone()], 1500).unwrap();
        let req1 = vec![vol_req("ds1", VolumeKind::ObjectStoreRo, "datasets/ds1", None, None)];
        let m1 = vm.prepare_mounts("sbx_1", false, &req1, Some(Arc::clone(&store))).await.unwrap();
        assert_eq!(m1[0].target, "/data/ds1");
        assert!(m1[0].host_source.join("a.bin").is_file());
        vm.release_mounts("sbx_1", &req1, false).await;

        let req2 = vec![vol_req("ds2", VolumeKind::ObjectStoreRo, "datasets/ds2", None, None)];
        let _m2 = vm.prepare_mounts("sbx_2", false, &req2, Some(Arc::clone(&store))).await.unwrap();
        vm.release_mounts("sbx_2", &req2, false).await;
        assert_eq!(vm.cached_datasets().await, vec!["datasets/ds2".to_string()]);

        let vm_restarted = VolumeManager::new(&worker_home, vec![allowed_dir.clone()], 1500).unwrap();
        assert_eq!(vm_restarted.cached_datasets().await, vec!["datasets/ds2".to_string()]);
        assert_eq!(vm_restarted.cache_used_bytes().await, 1024);

        let rw_req = vec![vol_req("out", VolumeKind::ObjectStoreRw, "vols/v1", None, None)];
        let m_rw = vm_restarted.prepare_mounts("sbx_rw", false, &rw_req, Some(Arc::clone(&store))).await.unwrap();
        fs::write(m_rw[0].host_source.join("f1.txt"), "hello").unwrap();
        assert_eq!(vm_restarted.sync_rw_volumes("sbx_rw", &rw_req, Some(Arc::clone(&store))).await.unwrap(), 1);
        assert_eq!(vm_restarted.sync_rw_volumes("sbx_rw", &rw_req, Some(Arc::clone(&store))).await.unwrap(), 0, "unchanged RW volume must skip redundant uploads");

        store.delete("vols/v1/f1.txt").unwrap();
        vm_restarted.prepare_mounts("sbx_rw", false, &rw_req, Some(Arc::clone(&store))).await.unwrap();
        assert!(!m_rw[0].host_source.join("f1.txt").exists());

        let bad_host = vec![vol_req("escape", VolumeKind::HostPath, &forbidden_dir.to_string_lossy(), None, Some(MountAccessMode::Ro))];
        assert!(vm_restarted.prepare_mounts("sbx_3", false, &bad_host, None).await.is_err());

        let ok_host = vec![vol_req("ok", VolumeKind::HostPath, &allowed_dir.to_string_lossy(), None, Some(MountAccessMode::Ro))];
        assert!(vm_restarted.prepare_mounts("sbx_3", false, &ok_host, None).await.is_ok());

        let partial_fail = vec![
            vol_req("ds2_slash", VolumeKind::ObjectStoreRo, "datasets/ds2/", None, None),
            vol_req("escape2", VolumeKind::HostPath, &forbidden_dir.to_string_lossy(), None, Some(MountAccessMode::Ro)),
        ];
        assert!(vm_restarted.prepare_mounts("sbx_fail", false, &partial_fail, Some(Arc::clone(&store))).await.is_err());
        let _m_after = vm_restarted.prepare_mounts("sbx_after", false, &req1, Some(Arc::clone(&store))).await.unwrap();
        assert_eq!(vm_restarted.cached_datasets().await, vec!["datasets/ds1".to_string()]);
    }

    #[tokio::test]
    async fn test_pass3_volume_ro_prefix_validation_and_duplicate_names() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap());
        let vm = VolumeManager::new(&tmp.path().join("cache"), Vec::new(), 64 * 1024 * 1024).unwrap();

        for bad_prefix in ["", "/", "sandboxes/other", "datasets/../secrets", "sandboxes"] {
            let req = vec![vol_req("ro_bad", VolumeKind::ObjectStoreRo, bad_prefix, None, None)];
            let err = vm.prepare_mounts("sbx_p3", false, &req, Some(Arc::clone(&store))).await.unwrap_err();
            assert!(matches!(err.code, crate::error::OrchErrorCode::BadRequest | crate::error::OrchErrorCode::Forbidden), "ObjectStoreRo prefix '{bad_prefix}' must be rejected, got {err:?}");
        }
        let dup_req = vec![
            vol_req("dup", VolumeKind::ObjectStoreRo, "datasets/a", Some("/data/a"), None),
            vol_req("dup", VolumeKind::ObjectStoreRo, "datasets/b", Some("/data/b"), None),
        ];
        assert_eq!(vm.prepare_mounts("sbx_p3_dup", false, &dup_req, Some(Arc::clone(&store))).await.unwrap_err().code, crate::error::OrchErrorCode::BadRequest);
    }

    #[tokio::test]
    async fn test_pass4_multi_rw_volume_atomic_sync_no_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap());
        let vm = VolumeManager::new(&tmp.path().join("worker"), Vec::new(), 64 * 1024 * 1024).unwrap();

        let rsbx_id = "rsbx_multi_rw_p4";
        rsandbox::storage::object_store::sync::SyncEngine::write_fence(rsbx_id, "node-1", 1, store.as_ref()).unwrap();
        let reqs = vec![
            vol_req("vol_a", VolumeKind::ObjectStoreRw, "vols/a", Some("/data/a"), None),
            vol_req("vol_b", VolumeKind::ObjectStoreRw, "vols/b", Some("/data/b"), None),
            vol_req("vol_c", VolumeKind::ObjectStoreRw, "vols/c", Some("/data/c"), None),
        ];
        let prepared = vm.prepare_mounts("sbx_multi", false, &reqs, Some(Arc::clone(&store))).await.unwrap();
        fs::write(prepared[0].host_source.join("a.txt"), "AAA").unwrap();
        fs::write(prepared[1].host_source.join("b.txt"), "BBB").unwrap();
        fs::write(prepared[2].host_source.join("c.txt"), "CCC").unwrap();

        assert_eq!(vm.sync_rw_volumes_inner("sbx_multi", &reqs, Some(Arc::clone(&store)), Some((rsbx_id, 1))).await.unwrap(), 3);
        assert_eq!(store.get("vols/a/a.txt").unwrap().unwrap(), b"AAA");
        assert_eq!(store.get("vols/b/b.txt").unwrap().unwrap(), b"BBB");
        assert_eq!(store.get("vols/c/c.txt").unwrap().unwrap(), b"CCC");
        assert_eq!(vm.sync_rw_volumes_inner("sbx_multi", &reqs, Some(Arc::clone(&store)), Some((rsbx_id, 1))).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_pass5_ro_acquire_evict_no_deadlock_and_overlapping_rw_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap());
        for i in 0..4 { store.put(&format!("datasets/d{i}/blob.bin"), &vec![b'X'; 1024], None).unwrap(); }
        let vm = Arc::new(VolumeManager::new(&tmp.path().join("worker"), Vec::new(), 1500).unwrap());

        let seed_req = vec![vol_req("d0", VolumeKind::ObjectStoreRo, "datasets/d0", None, None)];
        vm.prepare_mounts("seed", false, &seed_req, Some(Arc::clone(&store))).await.unwrap();
        vm.release_mounts("seed", &seed_req, false).await;

        let tasks = (1..=3).map(|i| {
            let (vm_c, st_c) = (Arc::clone(&vm), Arc::clone(&store));
            tokio::spawn(async move {
                let req = vec![vol_req(&format!("d{i}"), VolumeKind::ObjectStoreRo, &format!("datasets/d{i}"), None, None)];
                let res = vm_c.prepare_mounts(&format!("sbx_{i}"), false, &req, Some(st_c)).await.unwrap();
                assert!(res[0].host_source.join("blob.bin").is_file());
                vm_c.release_mounts(&format!("sbx_{i}"), &req, false).await;
            })
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), futures_util::future::try_join_all(tasks))
            .await.expect("concurrent RO acquire + LRU evict must never deadlock").unwrap();

        for (src_a, src_b) in [("vols/shared", "vols/shared/sub"), ("vols/dup", "vols/dup/")] {
            let bad_rw = vec![
                vol_req("va", VolumeKind::ObjectStoreRw, src_a, Some("/data/va"), None),
                vol_req("vb", VolumeKind::ObjectStoreRw, src_b, Some("/data/vb"), None),
            ];
            let err = vm.prepare_mounts("sbx_overlap", false, &bad_rw, Some(Arc::clone(&store))).await.unwrap_err();
            assert_eq!(err.code, crate::error::OrchErrorCode::BadRequest, "overlapping RW sources ({src_a}, {src_b}) must return BadRequest, got {err:?}");
        }
    }
}
