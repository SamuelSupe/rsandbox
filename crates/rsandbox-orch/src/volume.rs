use crate::error::{OrchError, Result};
use crate::model::{VolumeKind, VolumeMountRequest};
use chrono::{DateTime, Utc};
use rsandbox::config::{DataMountSpec, MountAccessMode, validate_data_mount_target};
use rsandbox::image::{count_tree_stats, force_remove_dir_all, sha256_file};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::sync::run_parallel_items_bounded;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::Mutex;

const TRANSFER_CONCURRENCY: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DatasetCacheMeta {
    source: String,
    cached_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct RoDatasetEntry {
    source: String,
    local_dir: PathBuf,
    meta_file: PathBuf,
    size_bytes: u64,
    /// Monotonic generation bumped on every cache install so a stale `!exists` check from an
    /// older generation can never evict a freshly refreshed entry.
    generation: u64,
    /// Set of active holder keys (e.g. `sandbox_id` or `sandbox_id:ep:<epoch>` / `sandbox_id:exec:<exec_id>`).
    /// Replacing integer refcounts with a holder set makes acquire/release strictly idempotent and
    /// structurally prevents double-release use-after-delete underflow.
    holders: HashSet<String>,
    last_used_at: DateTime<Utc>,
}

/// Manages Worker-local read-only shared dataset caches (with restart reload + ref-counted LRU eviction),
/// per-sandbox read-write object-store volume staging (with 8-way parallel incremental SHA-256 diffing),
/// and allowlisted host-path bind mounts.
pub struct VolumeManager {
    datasets_dir: PathBuf,
    volumes_dir: PathBuf,
    allowed_host_roots: Vec<PathBuf>,
    cache_budget_bytes: u64,
    ro_entries: Arc<Mutex<BTreeMap<String, RoDatasetEntry>>>,
    /// Per-dataset download/eviction singleflight locks (auto-pruned Weak entries).
    download_locks: Mutex<BTreeMap<String, Weak<Mutex<()>>>>,
    evict_seq: AtomicU64,
    ro_gen: AtomicU64,
}

impl VolumeManager {
    pub fn new(
        worker_home: &Path,
        allowed_host_roots: Vec<PathBuf>,
        cache_budget_bytes: u64,
    ) -> Result<Self> {
        let datasets_dir = worker_home.join("datasets");
        let volumes_dir = worker_home.join("volumes");
        fs::create_dir_all(&datasets_dir)?;
        fs::create_dir_all(&volumes_dir)?;
        fs::create_dir_all(volumes_dir.join(".locks"))?;

        let mut canonical_roots = Vec::new();
        for r in allowed_host_roots {
            if let Ok(canon) = fs::canonicalize(&r) {
                canonical_roots.push(canon);
            }
        }

        // Sweep stale lockfiles left by earlier worker runs so `volumes/.locks/` never grows unbounded.
        let locks_dir = volumes_dir.join(".locks");
        if let Ok(rd) = fs::read_dir(&locks_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().is_some_and(|e| e == "lock") {
                    let _ = fs::remove_file(&p);
                }
            }
        }

        // Startup hygiene: prune partial crash `.dl_*` / `.evict_*` dirs, reload valid warm RO datasets,
        // and sweep any unreferenced orphan dataset directories lacking a valid `.meta.json`.
        let mut initial_ro = BTreeMap::new();
        let mut init_gen = 1u64;
        let mut valid_stems: HashSet<String> = HashSet::new();
        let mut orphan_dirs: Vec<(String, PathBuf)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&datasets_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with(".dl_") || name.starts_with(".evict_") {
                    let _ = force_remove_dir_all(&p);
                    continue;
                }
                if let Some(stem) = name.strip_suffix(".meta.json") {
                    let data_dir = datasets_dir.join(stem);
                    if data_dir.is_dir()
                        && let Ok(raw) = fs::read_to_string(&p)
                        && let Ok(meta) = serde_json::from_str::<DatasetCacheMeta>(&raw)
                    {
                        let (_, bytes) = count_tree_stats(&data_dir);
                        let norm_key = normalize_ro_key(&meta.source);
                        valid_stems.insert(stem.to_string());
                        let generation = init_gen;
                        init_gen += 1;
                        initial_ro.insert(
                            norm_key.clone(),
                            RoDatasetEntry {
                                source: norm_key,
                                local_dir: data_dir,
                                meta_file: p,
                                size_bytes: bytes,
                                generation,
                                holders: HashSet::new(),
                                last_used_at: meta.cached_at,
                            },
                        );
                    } else {
                        let _ = fs::remove_file(&p);
                    }
                } else if p.is_dir() {
                    orphan_dirs.push((name, p));
                }
            }
        }
        for (name, p) in orphan_dirs {
            if !valid_stems.contains(&name) {
                let _ = force_remove_dir_all(&p);
            }
        }

        Ok(Self {
            datasets_dir,
            volumes_dir,
            allowed_host_roots: canonical_roots,
            cache_budget_bytes,
            ro_entries: Arc::new(Mutex::new(initial_ro)),
            download_locks: Mutex::new(BTreeMap::new()),
            evict_seq: AtomicU64::new(1),
            ro_gen: AtomicU64::new(init_gen),
        })
    }

    /// Prepares all requested mounts for a sandbox, returning resolved `DataMountSpec`s
    /// ready to pass to `rsandbox exec --mount ...`.
    /// Automatically rolls back any newly acquired RO dataset holders if a later mount fails.
    pub async fn prepare_mounts(
        &self,
        sandbox_id: &str,
        sandbox_encrypted: bool,
        requests: &[VolumeMountRequest],
        store: Option<Arc<dyn ObjectStore>>,
    ) -> Result<Vec<DataMountSpec>> {
        self.prepare_mounts_for_holder(sandbox_id, sandbox_id, sandbox_encrypted, requests, store)
            .await
    }

    pub async fn prepare_mounts_for_holder(
        &self,
        sandbox_id: &str,
        holder_key: &str,
        sandbox_encrypted: bool,
        requests: &[VolumeMountRequest],
        store: Option<Arc<dyn ObjectStore>>,
    ) -> Result<Vec<DataMountSpec>> {
        self.prepare_mounts_for_lease(
            sandbox_id, holder_key, sandbox_encrypted, requests, store, false,
        )
        .await
    }

    pub(crate) async fn prepare_mounts_for_lease(
        &self,
        sandbox_id: &str,
        holder_key: &str,
        sandbox_encrypted: bool,
        requests: &[VolumeMountRequest],
        store: Option<Arc<dyn ObjectStore>>,
        restore_existing_lease: bool,
    ) -> Result<Vec<DataMountSpec>> {
        crate::controller::validate_mount_security(requests, sandbox_encrypted)?;

        struct PrepareRollbackGuard {
            ro_entries: Arc<Mutex<BTreeMap<String, RoDatasetEntry>>>,
            volumes_dir: PathBuf,
            sandbox_id: String,
            holder_key: String,
            ro_keys: Vec<String>,
            rw_mounts: Vec<VolumeMountRequest>,
            armed: bool,
        }
        impl Drop for PrepareRollbackGuard {
            fn drop(&mut self) {
                if !self.armed || (self.ro_keys.is_empty() && self.rw_mounts.is_empty()) {
                    return;
                }
                let ro_entries = Arc::clone(&self.ro_entries);
                let volumes_dir = self.volumes_dir.clone();
                let sandbox_id = self.sandbox_id.clone();
                let holder_key = self.holder_key.clone();
                let ro_keys = std::mem::take(&mut self.ro_keys);
                let rw_mounts = std::mem::take(&mut self.rw_mounts);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        if !ro_keys.is_empty() {
                            let mut ro = ro_entries.lock().await;
                            let now = Utc::now();
                            for key in ro_keys {
                                if let Some(entry) = ro.get_mut(&key) {
                                    entry.holders.remove(&holder_key);
                                    entry.last_used_at = now;
                                }
                            }
                        }
                        if !rw_mounts.is_empty() {
                            evict_rw_volume_dirs_in(&volumes_dir, &sandbox_id, &rw_mounts).await;
                        }
                    });
                } else if let Ok(mut ro) = ro_entries.try_lock() {
                    let now = Utc::now();
                    for key in ro_keys {
                        if let Some(entry) = ro.get_mut(&key) {
                            entry.holders.remove(&holder_key);
                            entry.last_used_at = now;
                        }
                    }
                }
            }
        }

        let mut resolved = Vec::with_capacity(requests.len());
        let mut rollback = PrepareRollbackGuard {
            ro_entries: Arc::clone(&self.ro_entries),
            volumes_dir: self.volumes_dir.clone(),
            sandbox_id: sandbox_id.to_string(),
            holder_key: holder_key.to_string(),
            ro_keys: Vec::new(),
            rw_mounts: Vec::new(),
            armed: true,
        };

        let res: Result<Vec<DataMountSpec>> = async {
            for req in requests {
                let target = validate_data_mount_target(&req.resolved_target())?;
                let mode = req.resolved_mode();
                match req.kind {
                    VolumeKind::ObjectStoreRo => {
                        let norm_key = normalize_ro_key(&req.source);
                        let st = store.as_ref().ok_or_else(|| {
                            OrchError::bad_request(format!(
                                "volume '{}' requires a configured object store (--store-url)",
                                req.name
                            ))
                        })?;
                        let (local_dir, inserted) = self
                            .acquire_ro_dataset(&norm_key, holder_key, Arc::clone(st))
                            .await?;
                        if inserted {
                            rollback.ro_keys.push(norm_key);
                        }
                        resolved.push(DataMountSpec {
                            host_source: local_dir,
                            target,
                            mode: MountAccessMode::Ro,
                            allow_exec: req.allow_exec,
                            encrypted: false,
                            volume_id: None,
                        });
                    }
                    VolumeKind::ObjectStoreRw => {
                        let norm_src = normalize_ro_key(&req.source);
                        let st = store.as_ref().ok_or_else(|| {
                            OrchError::bad_request(format!(
                                "volume '{}' requires a configured object store (--store-url)",
                                req.name
                            ))
                        })?;
                        let use_encrypted = sandbox_encrypted && !req.plaintext;
                        let (stage_dir, created) = self
                            .hydrate_rw_volume(
                                sandbox_id,
                                &req.name,
                                &norm_src,
                                Arc::clone(st),
                                restore_existing_lease,
                            )
                            .await?;
                        if created {
                            rollback.rw_mounts.push(req.clone());
                        }
                        resolved.push(DataMountSpec {
                            host_source: stage_dir,
                            target,
                            mode,
                            allow_exec: req.allow_exec,
                            encrypted: use_encrypted,
                            volume_id: if use_encrypted {
                                Some(req.name.clone())
                            } else {
                                None
                            },
                        });
                    }
                    VolumeKind::HostPath => {
                        let host_path = self.validate_host_path(&req.source).await?;
                        resolved.push(DataMountSpec {
                            host_source: host_path,
                            target,
                            mode,
                            allow_exec: req.allow_exec,
                            encrypted: false,
                            volume_id: None,
                        });
                    }
                }
            }
            Ok(resolved)
        }
        .await;

        rollback.armed = false;
        if res.is_err() {
            if !rollback.ro_keys.is_empty() {
                let mut ro = self.ro_entries.lock().await;
                let now = Utc::now();
                for key in std::mem::take(&mut rollback.ro_keys) {
                    if let Some(entry) = ro.get_mut(&key) {
                        entry.holders.remove(holder_key);
                        entry.last_used_at = now;
                    }
                }
            }
            if !rollback.rw_mounts.is_empty() {
                let rw = std::mem::take(&mut rollback.rw_mounts);
                self.evict_rw_volume_dirs(sandbox_id, &rw).await;
            }
        }

        self.evict_lru_if_needed().await;
        res
    }

    /// Incrementally synchronizes all `ObjectStoreRw` volumes for a sandbox back to Object Storage
    /// (8-way parallel upload skipping files whose SHA-256 is unchanged since the previous sync).
    /// Returns the total number of uploaded + deleted objects across all RW volumes.
    pub async fn sync_rw_volumes(
        &self,
        sandbox_id: &str,
        requests: &[VolumeMountRequest],
        store: Option<Arc<dyn ObjectStore>>,
    ) -> Result<usize> {
        self.sync_rw_volumes_inner(sandbox_id, requests, store, None)
            .await
    }

    pub(crate) async fn sync_rw_volumes_inner(
        &self,
        sandbox_id: &str,
        requests: &[VolumeMountRequest],
        store: Option<Arc<dyn ObjectStore>>,
        owner: Option<(&str, u64)>,
    ) -> Result<usize> {
        let Some(st) = store else {
            return Ok(0);
        };
        // Deduplicate by volume name and sort deterministically so multi-volume lock acquisition
        // is strictly ordered and cannot deadlock.
        let mut by_name: BTreeMap<String, (PathBuf, PathBuf, PathBuf, String)> = BTreeMap::new();
        for req in requests {
            if req.kind == VolumeKind::ObjectStoreRw {
                by_name.entry(req.name.clone()).or_insert_with(|| {
                    (
                        self.rw_volume_dir(sandbox_id, &req.name),
                        self.rw_sync_state_path(sandbox_id, &req.name),
                        rw_lock_path(&self.volumes_dir, sandbox_id, &req.name),
                        normalize_prefix(&req.source),
                    )
                });
            }
        }
        if by_name.is_empty() {
            return Ok(0);
        }
        let rw_items: Vec<(String, PathBuf, PathBuf, PathBuf, String)> = by_name
            .into_iter()
            .map(|(name, (dir, state, lock, prefix))| (name, dir, state, lock, prefix))
            .collect();
        let owner_owned = owner.map(|(id, epoch)| (id.to_string(), epoch));

        tokio::task::spawn_blocking(move || {
            sync_rw_volumes_batch(&rw_items, st.as_ref(), owner_owned.as_ref())
        })
        .await
        .map_err(|e| OrchError::internal(format!("volume sync join error: {e}")))?
    }

    /// Releases RO dataset holders and optionally deletes local RW volume staging dirs on hibernate/destroy.
    pub async fn release_mounts(
        &self,
        sandbox_id: &str,
        requests: &[VolumeMountRequest],
        evict_rw_local: bool,
    ) {
        self.release_mounts_for_holder(sandbox_id, sandbox_id, requests, evict_rw_local)
            .await;
    }

    pub async fn release_mounts_for_holder(
        &self,
        sandbox_id: &str,
        holder_key: &str,
        requests: &[VolumeMountRequest],
        evict_rw_local: bool,
    ) {
        {
            let mut ro = self.ro_entries.lock().await;
            let now = Utc::now();
            for req in requests {
                if req.kind == VolumeKind::ObjectStoreRo {
                    let norm_key = normalize_ro_key(&req.source);
                    if let Some(entry) = ro.get_mut(&norm_key)
                        && entry.holders.remove(holder_key)
                    {
                        entry.last_used_at = now;
                    }
                }
            }
        }
        if evict_rw_local {
            let sbx_vol_root = self.volumes_dir.join(sandbox_id);
            let mut lock_paths: Vec<PathBuf> = requests
                .iter()
                .filter(|r| r.kind == VolumeKind::ObjectStoreRw)
                .map(|r| r.name.as_str())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(|name| rw_lock_path(&self.volumes_dir, sandbox_id, name))
                .collect();
            let _ = tokio::task::spawn_blocking(move || {
                // Acquire per-volume external locks (under `volumes/.locks/`) in sorted order so
                // removing `volumes/<sandbox_id>` never unlinks live lockfiles or races with sync.
                let mut guards = Vec::with_capacity(lock_paths.len());
                for lp in lock_paths.drain(..) {
                    if let Ok(g) = rsandbox::storage::SandboxLock::exclusive_blocking(&lp) {
                        guards.push(g);
                    }
                }
                if sbx_vol_root.exists() {
                    let _ = force_remove_dir_all(&sbx_vol_root);
                }
                drop(guards);
            })
            .await;
        }
        self.evict_lru_if_needed().await;
    }

    /// Removes local staging dirs and sync state for specific ephemeral RW volumes after they have been synced.
    pub async fn evict_rw_volume_dirs(&self, sandbox_id: &str, requests: &[VolumeMountRequest]) {
        evict_rw_volume_dirs_in(&self.volumes_dir, sandbox_id, requests).await;
    }

    async fn download_lock_for(&self, source: &str) -> Arc<Mutex<()>> {
        let mut locks = self.download_locks.lock().await;
        locks.retain(|_, w| w.strong_count() > 0);
        if let Some(existing) = locks.get(source).and_then(Weak::upgrade) {
            return existing;
        }
        let fresh = Arc::new(Mutex::new(()));
        locks.insert(source.to_string(), Arc::downgrade(&fresh));
        fresh
    }

    /// Evicts unreferenced RO dataset caches in LRU order whenever total dataset cache exceeds budget.
    /// Synchronizes per-source via `download_locks` (never nested) and atomically renames evicted dirs
    /// to `.evict_*` before detached background deletion, preventing eviction-vs-acquire races and
    /// avoiding blocking callers on recursive directory purges.
    pub async fn evict_lru_if_needed(&self) -> usize {
        self.evict_lru_if_needed_skip(None).await
    }

    async fn evict_lru_if_needed_skip(&self, skip_source: Option<&str>) -> usize {
        if self.cache_budget_bytes == 0 {
            return 0;
        }
        let candidates: Vec<String> = {
            let ro = self.ro_entries.lock().await;
            let total: u64 = ro.values().map(|e| e.size_bytes).sum();
            if total <= self.cache_budget_bytes {
                return 0;
            }
            let mut list: Vec<(DateTime<Utc>, String)> = ro
                .values()
                .filter(|e| e.holders.is_empty() && skip_source != Some(e.source.as_str()))
                .map(|e| (e.last_used_at, e.source.clone()))
                .collect();
            list.sort_by_key(|(ts, _)| *ts);
            list.into_iter().map(|(_, src)| src).collect()
        };

        let mut evicted_dirs: Vec<PathBuf> = Vec::new();
        for src in candidates {
            let dl_lock = self.download_lock_for(&src).await;
            let _dl_guard = dl_lock.lock().await;

            let doomed = {
                let mut ro = self.ro_entries.lock().await;
                let total: u64 = ro.values().map(|e| e.size_bytes).sum();
                if total <= self.cache_budget_bytes {
                    break;
                }
                if ro.get(&src).is_some_and(|e| e.holders.is_empty()) {
                    ro.remove(&src)
                } else {
                    None
                }
            };

            if let Some(entry) = doomed {
                let seq = self.evict_seq.fetch_add(1, Ordering::Relaxed);
                let evict_path = self
                    .datasets_dir
                    .join(format!(".evict_{}_{seq}", std::process::id()));
                let local_dir = entry.local_dir;
                let meta_file = entry.meta_file;
                let moved = tokio::task::spawn_blocking(move || {
                    let _ = fs::remove_file(&meta_file);
                    if fs::rename(&local_dir, &evict_path).is_ok() {
                        Some(evict_path)
                    } else {
                        let _ = force_remove_dir_all(&local_dir);
                        None
                    }
                })
                .await
                .ok()
                .flatten();
                if let Some(p) = moved {
                    evicted_dirs.push(p);
                } else {
                    // Already removed synchronously on fallback; still count eviction
                    evicted_dirs.push(PathBuf::new());
                }
            }
        }

        let evicted = evicted_dirs.len();
        let to_purge: Vec<PathBuf> = evicted_dirs
            .into_iter()
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        if !to_purge.is_empty() {
            // Directories are already atomically detached to `.evict_*` and removed from
            // `ro_entries`; purge them in the background without stalling callers.
            tokio::task::spawn_blocking(move || {
                for dir in to_purge {
                    let _ = force_remove_dir_all(&dir);
                }
            });
        }
        evicted
    }

    pub async fn cached_datasets_and_bytes(&self) -> (Vec<String>, u64) {
        let ro = self.ro_entries.lock().await;
        let datasets = ro.keys().cloned().collect();
        let bytes = ro.values().map(|e| e.size_bytes).sum();
        (datasets, bytes)
    }

    pub async fn cached_datasets(&self) -> Vec<String> {
        self.cached_datasets_and_bytes().await.0
    }

    pub async fn cache_used_bytes(&self) -> u64 {
        let ro = self.ro_entries.lock().await;
        ro.values().map(|e| e.size_bytes).sum()
    }

    async fn try_hit_ro_cache(&self, source: &str, holder_key: &str) -> Option<(PathBuf, bool)> {
        let hit = {
            let mut ro = self.ro_entries.lock().await;
            ro.get_mut(source).map(|entry| {
                let inserted = entry.holders.insert(holder_key.to_string());
                entry.last_used_at = Utc::now();
                (entry.local_dir.clone(), inserted, entry.generation)
            })
        };
        let (dir, inserted, seen_gen) = hit?;

        // Cancellation guard: if this task is cancelled during `dir_check.is_dir()`, remove our
        // newly inserted RO holder pin so the cache entry is never permanently pinned.
        struct RoPinGuard {
            ro_entries: Arc<Mutex<BTreeMap<String, RoDatasetEntry>>>,
            source: String,
            holder_key: String,
            seen_gen: u64,
            armed: bool,
        }
        impl Drop for RoPinGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let ro_entries = Arc::clone(&self.ro_entries);
                let source = std::mem::take(&mut self.source);
                let holder_key = std::mem::take(&mut self.holder_key);
                let seen_gen = self.seen_gen;
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let mut ro = ro_entries.lock().await;
                        if let Some(entry) = ro.get_mut(&source)
                            && entry.generation == seen_gen
                        {
                            entry.holders.remove(&holder_key);
                        }
                    });
                }
            }
        }
        let mut pin_guard = RoPinGuard {
            ro_entries: Arc::clone(&self.ro_entries),
            source: source.to_string(),
            holder_key: holder_key.to_string(),
            seen_gen,
            armed: inserted,
        };

        let dir_check = dir.clone();
        let exists = tokio::task::spawn_blocking(move || dir_check.is_dir())
            .await
            .unwrap_or(false);
        if exists {
            pin_guard.armed = false;
            return Some((dir, inserted));
        }
        // Directory vanished externally: drop stale cache entry ONLY if its generation still
        // matches `seen_gen` so a concurrent re-download is never clobbered.
        pin_guard.armed = false;
        let mut ro = self.ro_entries.lock().await;
        if let Some(entry) = ro.get_mut(source)
            && entry.generation == seen_gen
        {
            if inserted {
                entry.holders.remove(holder_key);
            }
            if entry.holders.is_empty() {
                ro.remove(source);
            }
        }
        None
    }

    async fn acquire_ro_dataset(
        &self,
        source: &str,
        holder_key: &str,
        store: Arc<dyn ObjectStore>,
    ) -> Result<(PathBuf, bool)> {
        if let Some(hit) = self.try_hit_ro_cache(source, holder_key).await {
            return Ok(hit);
        }

        // Reclaim unreferenced LRU entries BEFORE acquiring `download_lock_for(source)` so we
        // never nest two `download_locks` (prevents both self-deadlock on `source` and AB-BA
        // deadlocks between concurrent downloads of different datasets).
        self.evict_lru_if_needed_skip(Some(source)).await;

        let dl_lock = self.download_lock_for(source).await;
        let dl_guard = dl_lock.lock_owned().await;

        if let Some(hit) = self.try_hit_ro_cache(source, holder_key).await {
            return Ok(hit);
        }

        let key_hash = hex::encode(Sha256::digest(source.as_bytes()));
        let stem = &key_hash[..24];
        let target_dir = self.datasets_dir.join(stem);
        let meta_file = self.datasets_dir.join(format!("{stem}.meta.json"));
        let datasets_dir = self.datasets_dir.clone();
        let prefix = normalize_prefix(source);

        let target_clone = target_dir.clone();
        let meta_clone = meta_file.clone();
        let source_owned = source.to_string();
        let now = Utc::now();
        // Move `dl_guard` INTO `spawn_blocking` and return it on completion so cancelling this
        // async future NEVER releases the singleflight lock while the blocking download thread is
        // still writing/renaming into `target_dir`!
        let (size_bytes, _dl_guard) = tokio::task::spawn_blocking(move || -> Result<(u64, tokio::sync::OwnedMutexGuard<()>)> {
            let _hold_guard = dl_guard;
            struct StagingDirGuard(Option<PathBuf>);
            impl Drop for StagingDirGuard {
                fn drop(&mut self) {
                    if let Some(p) = self.0.take() {
                        let _ = force_remove_dir_all(&p);
                    }
                }
            }

            let tmp_dir = tempfile::Builder::new()
                .prefix(".dl_")
                .tempdir_in(&datasets_dir)?;
            let st_dir = tmp_dir.keep();
            let mut staging_guard = StagingDirGuard(Some(st_dir.clone()));
            download_prefix_parallel(&prefix, &st_dir, store.as_ref())?;
            if target_clone.exists() {
                let _ = force_remove_dir_all(&target_clone);
            }
            fs::rename(&st_dir, &target_clone)?;
            staging_guard.0 = None;
            let meta = DatasetCacheMeta {
                source: source_owned,
                cached_at: now,
            };
            rsandbox::storage::atomic_write_file(
                &meta_clone,
                &serde_json::to_vec(&meta)?,
                None,
                false,
            )?;
            let (_, bytes) = count_tree_stats(&target_clone);
            Ok((bytes, _hold_guard))
        })
        .await
        .map_err(|e| OrchError::internal(format!("dataset download join error: {e}")))??;

        let mut ro = self.ro_entries.lock().await;
        // Preserve any concurrent holders if the cache entry was refreshed after an external vanish.
        let mut holders = ro.remove(source).map(|e| e.holders).unwrap_or_default();
        let inserted = holders.insert(holder_key.to_string());
        let generation = self.ro_gen.fetch_add(1, Ordering::Relaxed);
        ro.insert(
            source.to_string(),
            RoDatasetEntry {
                source: source.to_string(),
                local_dir: target_dir.clone(),
                meta_file,
                size_bytes,
                generation,
                holders,
                last_used_at: now,
            },
        );
        Ok((target_dir, inserted))
    }

    async fn hydrate_rw_volume(
        &self,
        sandbox_id: &str,
        vol_name: &str,
        source: &str,
        store: Arc<dyn ObjectStore>,
        restore_existing_lease: bool,
    ) -> Result<(PathBuf, bool)> {
        let stage_dir = self.rw_volume_dir(sandbox_id, vol_name);
        let state_path = self.rw_sync_state_path(sandbox_id, vol_name);
        let lock_path = rw_lock_path(&self.volumes_dir, sandbox_id, vol_name);
        let prefix = normalize_prefix(source);
        let dir_clone = stage_dir.clone();
        let newly_created = tokio::task::spawn_blocking(move || -> Result<bool> {
            let _guard = rsandbox::storage::SandboxLock::exclusive_blocking(&lock_path)?;
            if restore_existing_lease && dir_clone.is_dir() && state_path.is_file() {
                return Ok(false);
            }
            let parent = dir_clone.parent().unwrap();
            fs::create_dir_all(parent)?;
            let tmp = tempfile::Builder::new()
                .prefix(".hydrate-")
                .tempdir_in(parent)?;
            let fresh = tmp.path().join("new");
            fs::create_dir(&fresh)?;
            download_prefix_parallel(&prefix, &fresh, store.as_ref())?;
            let digests = compute_dir_digests_cached(&fresh, &BTreeMap::new())?;
            let backup = parent.join(format!(
                ".previous-{}",
                dir_clone.file_name().unwrap().to_string_lossy()
            ));
            // Recover an interrupted rename before starting the next installation.
            if backup.exists() {
                if dir_clone.exists() {
                    force_remove_dir_all(&backup)?;
                } else {
                    fs::rename(&backup, &dir_clone)?;
                }
            }
            let replacing = dir_clone.exists();
            if replacing {
                fs::rename(&dir_clone, &backup)?;
            }
            let installed = fs::rename(&fresh, &dir_clone)
                .map_err(OrchError::from)
                .and_then(|()| save_vol_digests(&state_path, &digests));
            if let Err(e) = installed {
                if dir_clone.exists() {
                    fs::rename(&dir_clone, &fresh)?;
                }
                if replacing {
                    fs::rename(&backup, &dir_clone)?;
                }
                return Err(e);
            }
            if replacing {
                force_remove_dir_all(&backup)?;
            }
            Ok(!replacing)
        })
        .await
        .map_err(|e| OrchError::internal(format!("rw volume hydrate join error: {e}")))??;
        Ok((stage_dir, newly_created))
    }

    fn rw_volume_dir(&self, sandbox_id: &str, vol_name: &str) -> PathBuf {
        self.volumes_dir.join(sandbox_id).join(vol_name)
    }

    fn rw_sync_state_path(&self, sandbox_id: &str, vol_name: &str) -> PathBuf {
        self.volumes_dir
            .join(sandbox_id)
            .join(format!(".sync_{vol_name}.json"))
    }

    pub(crate) async fn validate_host_path(&self, raw: &str) -> Result<PathBuf> {
        if self.allowed_host_roots.is_empty() {
            return Err(OrchError::forbidden(
                "host_path volume mounts are disabled on this worker (configure --allow-host-mount-root)",
            ));
        }
        if !Path::new(raw).is_absolute() {
            return Err(OrchError::bad_request(format!(
                "host_path source '{raw}' must be an absolute path"
            )));
        }
        let raw_owned = raw.to_string();
        let allowed = self.allowed_host_roots.clone();
        tokio::task::spawn_blocking(move || {
            let canon = fs::canonicalize(&raw_owned).map_err(|e| {
                OrchError::not_found(format!("host_path source '{raw_owned}' not found: {e}"))
            })?;
            if !canon.is_dir() {
                return Err(OrchError::bad_request(format!(
                    "host_path source '{raw_owned}' must be a directory"
                )));
            }
            if !allowed.iter().any(|root| canon.starts_with(root)) {
                return Err(OrchError::forbidden(format!(
                    "host_path '{}' escapes worker allowed host mount roots",
                    canon.display()
                )));
            }
            Ok(canon)
        })
        .await
        .map_err(|e| OrchError::internal(format!("host path validation join error: {e}")))?
    }
}

fn rw_lock_path(volumes_dir: &Path, sandbox_id: &str, vol_name: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(sandbox_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(vol_name.as_bytes());
    let digest = hex::encode(hasher.finalize());
    volumes_dir.join(".locks").join(format!("{}.lock", &digest[..24]))
}

async fn evict_rw_volume_dirs_in(
    volumes_dir: &Path,
    sandbox_id: &str,
    requests: &[VolumeMountRequest],
) {
    let mut by_name: BTreeMap<&str, (PathBuf, PathBuf, PathBuf)> = BTreeMap::new();
    for req in requests {
        if req.kind == VolumeKind::ObjectStoreRw {
            by_name.entry(req.name.as_str()).or_insert_with(|| {
                (
                    volumes_dir.join(sandbox_id).join(&req.name),
                    volumes_dir
                        .join(sandbox_id)
                        .join(format!(".sync_{}.json", req.name)),
                    rw_lock_path(volumes_dir, sandbox_id, &req.name),
                )
            });
        }
    }
    if by_name.is_empty() {
        return;
    }
    let paths: Vec<(PathBuf, PathBuf, PathBuf)> = by_name.into_values().collect();
    let _ = tokio::task::spawn_blocking(move || {
        for (dir, state_file, lock_file) in paths {
            let _lock = rsandbox::storage::SandboxLock::exclusive_blocking(&lock_file).ok();
            if !dir.exists() && !state_file.exists() {
                continue;
            }
            if dir.exists() {
                let _ = force_remove_dir_all(&dir);
            }
            let _ = fs::remove_file(&state_file);
        }
    })
    .await;
}

pub(crate) fn is_nested_mount_target(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/');
    let b = b.trim_end_matches('/');
    (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/'))
        || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
}

fn normalize_ro_key(raw: &str) -> String {
    raw.trim().trim_matches('/').to_string()
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = normalize_ro_key(raw);
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

fn download_prefix_parallel(
    prefix: &str,
    dest_dir: &Path,
    store: &dyn ObjectStore,
) -> Result<()> {
    let objects = store.list(prefix)?;
    let mut plan: Vec<(String, PathBuf)> = Vec::new();
    for obj in objects {
        let Some(rel) = obj.key.strip_prefix(prefix) else {
            continue;
        };
        if rel.is_empty() || rel.ends_with('/') {
            continue;
        }
        let safe_rel = sanitize_rel_path(rel)?;
        let dst = dest_dir.join(safe_rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        plan.push((obj.key, dst));
    }

    run_parallel_items_bounded(&plan, TRANSFER_CONCURRENCY, |(key, dst)| -> Result<()> {
        if !store.get_to_file(key, dst)? {
            return Err(OrchError::conflict(format!(
                "volume object '{key}' disappeared during hydration"
            )));
        }
        Ok(())
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedFileDigest {
    sha256: String,
    size: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    #[serde(default)]
    ctime_secs: i64,
    #[serde(default)]
    ctime_nanos: u32,
    #[serde(default)]
    ino: u64,
}

type VolDigestMap = BTreeMap<String, CachedFileDigest>;

/// Atomically diffs and publishes all `ObjectStoreRw` volumes belonging to a sandbox in ONE
/// `volume_write::publish` transaction (eliminating concurrent manifest `409 SyncConflict` when
/// >=2 RW volumes are modified and cutting manifest S3 round-trips from `2N` to `2`).
fn sync_rw_volumes_batch(
    rw_items: &[(String, PathBuf, PathBuf, PathBuf, String)],
    store: &dyn ObjectStore,
    owner: Option<&(String, u64)>,
) -> Result<usize> {
    let check_owner = || -> Result<()> {
        if let Some((id, epoch)) = owner {
            let active = rsandbox::storage::object_store::sync::SyncEngine::read_fence(id, store)?;
            if active.is_none_or(|f| f.lease_epoch != *epoch) {
                return Err(OrchError::lease_fenced(format!(
                    "RW volume lease {epoch} is no longer active"
                )));
            }
        }
        Ok(())
    };
    check_owner()?;

    // Acquire all external volume locks in deterministic name order BEFORE inspecting directories.
    let mut locks = Vec::with_capacity(rw_items.len());
    for (vol_name, stage_dir, _, lock_path, _) in rw_items {
        locks.push(rsandbox::storage::SandboxLock::exclusive_blocking(lock_path)?);
        if !stage_dir.is_dir() {
            return Err(OrchError::conflict(format!(
                "RW volume {vol_name} is missing from local storage"
            )));
        }
    }

    let mut to_upload: Vec<(String, PathBuf)> = Vec::new();
    let mut to_delete: Vec<String> = Vec::new();
    let mut states_to_save: Vec<(&PathBuf, VolDigestMap)> = Vec::new();

    for (_, stage_dir, state_path, _, prefix) in rw_items {
        let prev_digests = load_vol_digests(state_path)?;
        let cur_digests = compute_dir_digests_cached(stage_dir, &prev_digests)?;

        let mut vol_changed = false;
        for (rel, cur) in &cur_digests {
            if prev_digests.get(rel).map(|d| d.sha256.as_str()) != Some(cur.sha256.as_str()) {
                to_upload.push((format!("{prefix}{rel}"), stage_dir.join(rel)));
                vol_changed = true;
            }
        }
        for old_rel in prev_digests.keys() {
            if !cur_digests.contains_key(old_rel) {
                to_delete.push(format!("{prefix}{old_rel}"));
                vol_changed = true;
            }
        }
        if vol_changed {
            states_to_save.push((state_path, cur_digests));
        }
    }

    if to_upload.is_empty() && to_delete.is_empty() {
        return Ok(0);
    }

    if let Some((id, epoch)) = owner {
        rsandbox::storage::object_store::volume_write::publish(
            id, *epoch, &to_upload, &to_delete, store,
        )?;
        check_owner()?;
    } else {
        run_parallel_items_bounded(&to_upload, TRANSFER_CONCURRENCY, |(key, src)| -> Result<()> {
            let tag = store.head(key)?.and_then(|o| o.etag);
            store.put_file_conditional(key, src, tag.as_deref())?;
            Ok(())
        })?;
        run_parallel_items_bounded(&to_delete, TRANSFER_CONCURRENCY, |key| -> Result<()> {
            if let Some(tag) = store.head(key)?.and_then(|o| o.etag) {
                store.delete_conditional(key, &tag)?;
            }
            Ok(())
        })?;
    }

    for (state_path, cur_digests) in states_to_save {
        save_vol_digests(state_path, &cur_digests)?;
    }
    drop(locks);
    Ok(to_upload.len() + to_delete.len())
}

#[derive(Debug)]
struct FileStatEntry {
    rel: String,
    size: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    ctime_secs: i64,
    ctime_nanos: u32,
    ino: u64,
}

fn compute_dir_digests_cached(root: &Path, prev: &VolDigestMap) -> Result<VolDigestMap> {
    let mut entries = Vec::new();
    collect_files_recursive(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.rel.cmp(&b.rel));
    // Racy-clean guard (2s): files modified within the last 2 seconds are always re-hashed to
    // prevent coarse filesystem timestamp ticks from hiding rapid same-length in-place edits.
    let safe_cache_cutoff_secs = Utc::now().timestamp().saturating_sub(2);
    let mut map = BTreeMap::new();
    let mut misses: Vec<FileStatEntry> = Vec::new();
    for ent in entries {
        if let Some(cached) = prev.get(&ent.rel)
            && ent.mtime_secs <= safe_cache_cutoff_secs
            && ent.ctime_secs <= safe_cache_cutoff_secs
            && cached.size == ent.size
            && cached.mtime_secs == ent.mtime_secs
            && cached.mtime_nanos == ent.mtime_nanos
            && cached.ctime_secs == ent.ctime_secs
            && cached.ctime_nanos == ent.ctime_nanos
            && cached.ino == ent.ino
        {
            map.insert(ent.rel, cached.clone());
        } else {
            misses.push(ent);
        }
    }
    if !misses.is_empty() {
        let computed = std::sync::Mutex::new(Vec::with_capacity(misses.len()));
        run_parallel_items_bounded(&misses, TRANSFER_CONCURRENCY, |ent| -> Result<()> {
            let sha = sha256_file(&root.join(&ent.rel))?;
            computed.lock().unwrap_or_else(|e| e.into_inner()).push((
                ent.rel.clone(),
                CachedFileDigest {
                    sha256: sha,
                    size: ent.size,
                    mtime_secs: ent.mtime_secs,
                    mtime_nanos: ent.mtime_nanos,
                    ctime_secs: ent.ctime_secs,
                    ctime_nanos: ent.ctime_nanos,
                    ino: ent.ino,
                },
            ));
            Ok(())
        })?;
        for (rel, digest) in computed.into_inner().unwrap_or_else(|e| e.into_inner()) {
            map.insert(rel, digest);
        }
    }
    Ok(map)
}

fn load_vol_digests(path: &Path) -> Result<VolDigestMap> {
    match fs::read(path) {
        Ok(raw) => {
            if raw.is_empty() {
                return Ok(BTreeMap::new());
            }
            if let Ok(v2) = serde_json::from_slice::<VolDigestMap>(&raw) {
                return Ok(v2);
            }
            // Backwards compatibility with legacy `BTreeMap<String, String>` digest caches.
            if let Ok(v1) = serde_json::from_slice::<BTreeMap<String, String>>(&raw) {
                return Ok(v1
                    .into_iter()
                    .map(|(k, sha256)| {
                        (
                            k,
                            CachedFileDigest {
                                sha256,
                                size: u64::MAX,
                                mtime_secs: i64::MAX,
                                mtime_nanos: 0,
                                ctime_secs: 0,
                                ctime_nanos: 0,
                                ino: 0,
                            },
                        )
                    })
                    .collect());
            }
            // Corrupt/truncated digest cache after host power loss: fall back to full safe diff.
            tracing::warn!(
                path = %path.display(),
                "corrupt volume digest cache; recomputing digests"
            );
            Ok(BTreeMap::new())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.into()),
    }
}

fn save_vol_digests(path: &Path, map: &VolDigestMap) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(tmp.as_file_mut(), map)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn collect_files_recursive(root: &Path, cur: &Path, out: &mut Vec<FileStatEntry>) -> Result<()> {
    if !cur.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let p = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_str().unwrap_or("");
        if name_str.starts_with(".tmp.")
            || name_str.starts_with(".rsbx_enc_")
            || name_str.starts_with(".rsbx_tmp_")
        {
            continue;
        }
        let meta = fs::symlink_metadata(&p)?;
        if meta.is_dir() {
            collect_files_recursive(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            #[cfg(unix)]
            let (mtime_secs, mtime_nanos, ctime_secs, ctime_nanos, ino) = {
                use std::os::unix::fs::MetadataExt;
                (
                    meta.mtime(),
                    meta.mtime_nsec().clamp(0, 999_999_999) as u32,
                    meta.ctime(),
                    meta.ctime_nsec().clamp(0, 999_999_999) as u32,
                    meta.ino(),
                )
            };
            #[cfg(not(unix))]
            let (mtime_secs, mtime_nanos, ctime_secs, ctime_nanos, ino) = {
                let d = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .unwrap_or_default();
                (d.as_secs() as i64, d.subsec_nanos(), 0, 0, 0)
            };
            out.push(FileStatEntry {
                rel,
                size: meta.len(),
                mtime_secs,
                mtime_nanos,
                ctime_secs,
                ctime_nanos,
                ino,
            });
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
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(OrchError::forbidden(format!(
                    "unsafe object key path traversal '{rel}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(OrchError::bad_request("empty relative object key"));
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsandbox::storage::object_store::local_bucket::LocalBucketStore;

    #[tokio::test]
    async fn volume_manager_lru_eviction_restart_reload_incremental_sync_and_host_path_confinement() {
        let tmp = tempfile::tempdir().unwrap();
        let bucket_dir = tmp.path().join("bucket");
        let worker_home = tmp.path().join("worker");
        let allowed_dir = tmp.path().join("allowed");
        let forbidden_dir = tmp.path().join("forbidden");
        fs::create_dir_all(&allowed_dir).unwrap();
        fs::create_dir_all(&forbidden_dir).unwrap();

        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalBucketStore::new(bucket_dir, String::new()).unwrap());
        store
            .put("datasets/ds1/a.bin", &vec![b'A'; 1024], None)
            .unwrap();
        store
            .put("datasets/ds2/b.bin", &vec![b'B'; 1024], None)
            .unwrap();

        let vm = VolumeManager::new(&worker_home, vec![allowed_dir.clone()], 1500).unwrap();

        let req1 = vec![VolumeMountRequest {
            name: "ds1".to_string(),
            kind: VolumeKind::ObjectStoreRo,
            source: "datasets/ds1".to_string(),
            target: None,
            mode: None,
            allow_exec: false,
            plaintext: false,
        }];
        let m1 = vm
            .prepare_mounts("sbx_1", false, &req1, Some(Arc::clone(&store)))
            .await
            .unwrap();
        assert_eq!(m1[0].target, "/data/ds1");
        assert!(m1[0].host_source.join("a.bin").is_file());
        vm.release_mounts("sbx_1", &req1, false).await;

        let req2 = vec![VolumeMountRequest {
            name: "ds2".to_string(),
            kind: VolumeKind::ObjectStoreRo,
            source: "datasets/ds2".to_string(),
            target: None,
            mode: None,
            allow_exec: false,
            plaintext: false,
        }];
        let _m2 = vm
            .prepare_mounts("sbx_2", false, &req2, Some(Arc::clone(&store)))
            .await
            .unwrap();
        vm.release_mounts("sbx_2", &req2, false).await;

        // ds1 should have been LRU evicted to stay under 1500 byte budget
        assert_eq!(vm.cached_datasets().await, vec!["datasets/ds2".to_string()]);

        // Simulate Worker restart: new VolumeManager must reload ds2 from disk meta!
        let vm_restarted =
            VolumeManager::new(&worker_home, vec![allowed_dir.clone()], 1500).unwrap();
        assert_eq!(
            vm_restarted.cached_datasets().await,
            vec!["datasets/ds2".to_string()]
        );
        assert_eq!(vm_restarted.cache_used_bytes().await, 1024);

        // Incremental RW volume sync test: second sync without modifications transfers 0 files!
        let rw_req = vec![VolumeMountRequest {
            name: "out".to_string(),
            kind: VolumeKind::ObjectStoreRw,
            source: "vols/v1".to_string(),
            target: None,
            mode: None,
            allow_exec: false,
            plaintext: false,
        }];
        let m_rw = vm_restarted
            .prepare_mounts("sbx_rw", false, &rw_req, Some(Arc::clone(&store)))
            .await
            .unwrap();
        fs::write(m_rw[0].host_source.join("f1.txt"), "hello").unwrap();
        let n1 = vm_restarted
            .sync_rw_volumes("sbx_rw", &rw_req, Some(Arc::clone(&store)))
            .await
            .unwrap();
        assert_eq!(n1, 1);
        let n2 = vm_restarted
            .sync_rw_volumes("sbx_rw", &rw_req, Some(Arc::clone(&store)))
            .await
            .unwrap();
        assert_eq!(n2, 0, "unchanged RW volume must skip redundant uploads");

        store.delete("vols/v1/f1.txt").unwrap();
        vm_restarted
            .prepare_mounts("sbx_rw", false, &rw_req, Some(Arc::clone(&store)))
            .await
            .unwrap();
        assert!(!m_rw[0].host_source.join("f1.txt").exists());

        // Host path confinement check
        let bad_host = vec![VolumeMountRequest {
            name: "escape".to_string(),
            kind: VolumeKind::HostPath,
            source: forbidden_dir.to_string_lossy().into_owned(),
            target: None,
            mode: Some(MountAccessMode::Ro),
            allow_exec: false,
            plaintext: false,
        }];
        assert!(
            vm_restarted
                .prepare_mounts("sbx_3", false, &bad_host, None)
                .await
                .is_err()
        );

        let ok_host = vec![VolumeMountRequest {
            name: "ok".to_string(),
            kind: VolumeKind::HostPath,
            source: allowed_dir.to_string_lossy().into_owned(),
            target: None,
            mode: Some(MountAccessMode::Ro),
            allow_exec: false,
            plaintext: false,
        }];
        assert!(
            vm_restarted
                .prepare_mounts("sbx_3", false, &ok_host, None)
                .await
                .is_ok()
        );

        // Partial prepare_mounts failure must rollback RO dataset ref_count so LRU eviction still works!
        // Also verifies trailing-slash normalization (`datasets/ds2/` == `datasets/ds2`).
        let partial_fail = vec![
            VolumeMountRequest {
                name: "ds2_slash".to_string(),
                kind: VolumeKind::ObjectStoreRo,
                source: "datasets/ds2/".to_string(),
                target: None,
                mode: None,
                allow_exec: false,
                plaintext: false,
            },
            VolumeMountRequest {
                name: "escape2".to_string(),
                kind: VolumeKind::HostPath,
                source: forbidden_dir.to_string_lossy().into_owned(),
                target: None,
                mode: Some(MountAccessMode::Ro),
                allow_exec: false,
                plaintext: false,
            },
        ];
        assert!(
            vm_restarted
                .prepare_mounts("sbx_fail", false, &partial_fail, Some(Arc::clone(&store)))
                .await
                .is_err()
        );
        // Acquiring ds1 now MUST be able to LRU-evict ds2 (proving ref_count rolled back to 0!)
        let _m_after = vm_restarted
            .prepare_mounts("sbx_after", false, &req1, Some(Arc::clone(&store)))
            .await
            .unwrap();
        assert_eq!(
            vm_restarted.cached_datasets().await,
            vec!["datasets/ds1".to_string()]
        );
    }

    #[tokio::test]
    async fn test_pass3_volume_ro_prefix_validation_and_duplicate_names() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap(),
        );
        let vm = VolumeManager::new(
            &tmp.path().join("cache"),
            Vec::new(),
            64 * 1024 * 1024,
        )
        .unwrap();

        // ObjectStoreRo must enforce volume_write::validate_prefix (blocks root, sandboxes/, ..)
        for bad_prefix in ["", "/", "sandboxes/other", "datasets/../secrets", "sandboxes"] {
            let req = vec![VolumeMountRequest {
                name: "ro_bad".to_string(),
                kind: VolumeKind::ObjectStoreRo,
                source: bad_prefix.to_string(),
                target: None,
                mode: None,
                allow_exec: false,
                plaintext: false,
            }];
            let err = vm
                .prepare_mounts("sbx_p3", false, &req, Some(Arc::clone(&store)))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err.code,
                    crate::error::OrchErrorCode::BadRequest
                        | crate::error::OrchErrorCode::Forbidden
                ),
                "ObjectStoreRo prefix '{bad_prefix}' must be rejected, got {err:?}"
            );
        }

        // Duplicate volume names must be rejected
        let dup_req = vec![
            VolumeMountRequest {
                name: "dup".to_string(),
                kind: VolumeKind::ObjectStoreRo,
                source: "datasets/a".to_string(),
                target: Some("/data/a".to_string()),
                mode: None,
                allow_exec: false,
                plaintext: false,
            },
            VolumeMountRequest {
                name: "dup".to_string(),
                kind: VolumeKind::ObjectStoreRo,
                source: "datasets/b".to_string(),
                target: Some("/data/b".to_string()),
                mode: None,
                allow_exec: false,
                plaintext: false,
            },
        ];
        let err_dup = vm
            .prepare_mounts("sbx_p3_dup", false, &dup_req, Some(Arc::clone(&store)))
            .await
            .unwrap_err();
        assert_eq!(err_dup.code, crate::error::OrchErrorCode::BadRequest);
    }

    #[tokio::test]
    async fn test_pass4_multi_rw_volume_atomic_sync_no_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap(),
        );
        let vm = VolumeManager::new(
            &tmp.path().join("worker"),
            Vec::new(),
            64 * 1024 * 1024,
        )
        .unwrap();

        let rsbx_id = "rsbx_multi_rw_p4";
        rsandbox::storage::object_store::sync::SyncEngine::write_fence(
            rsbx_id,
            "node-1",
            1,
            store.as_ref(),
        )
        .unwrap();

        let reqs = vec![
            VolumeMountRequest {
                name: "vol_a".to_string(),
                kind: VolumeKind::ObjectStoreRw,
                source: "vols/a".to_string(),
                target: Some("/data/a".to_string()),
                mode: None,
                allow_exec: false,
                plaintext: false,
            },
            VolumeMountRequest {
                name: "vol_b".to_string(),
                kind: VolumeKind::ObjectStoreRw,
                source: "vols/b".to_string(),
                target: Some("/data/b".to_string()),
                mode: None,
                allow_exec: false,
                plaintext: false,
            },
            VolumeMountRequest {
                name: "vol_c".to_string(),
                kind: VolumeKind::ObjectStoreRw,
                source: "vols/c".to_string(),
                target: Some("/data/c".to_string()),
                mode: None,
                allow_exec: false,
                plaintext: false,
            },
        ];

        let prepared = vm
            .prepare_mounts("sbx_multi", false, &reqs, Some(Arc::clone(&store)))
            .await
            .unwrap();
        fs::write(prepared[0].host_source.join("a.txt"), "AAA").unwrap();
        fs::write(prepared[1].host_source.join("b.txt"), "BBB").unwrap();
        fs::write(prepared[2].host_source.join("c.txt"), "CCC").unwrap();

        // All 3 dirty RW volumes must publish atomically in ONE manifest commit (zero 409 conflict!).
        let n1 = vm
            .sync_rw_volumes_inner("sbx_multi", &reqs, Some(Arc::clone(&store)), Some((rsbx_id, 1)))
            .await
            .unwrap();
        assert_eq!(n1, 3);
        assert_eq!(store.get("vols/a/a.txt").unwrap().unwrap(), b"AAA");
        assert_eq!(store.get("vols/b/b.txt").unwrap().unwrap(), b"BBB");
        assert_eq!(store.get("vols/c/c.txt").unwrap().unwrap(), b"CCC");

        // Second sync with no changes must transfer 0 objects.
        let n2 = vm
            .sync_rw_volumes_inner("sbx_multi", &reqs, Some(Arc::clone(&store)), Some((rsbx_id, 1)))
            .await
            .unwrap();
        assert_eq!(n2, 0);
    }

    #[tokio::test]
    async fn test_pass5_ro_acquire_evict_no_deadlock_and_overlapping_rw_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap(),
        );
        for i in 0..4 {
            store
                .put(&format!("datasets/d{i}/blob.bin"), &vec![b'X'; 1024], None)
                .unwrap();
        }
        // Tight 1500-byte budget forces LRU eviction during concurrent RO acquisitions.
        let vm = Arc::new(
            VolumeManager::new(&tmp.path().join("worker"), Vec::new(), 1500).unwrap(),
        );

        // Pre-seed d0 and release it so it is an unreferenced eviction candidate.
        let seed_req = vec![VolumeMountRequest {
            name: "d0".to_string(),
            kind: VolumeKind::ObjectStoreRo,
            source: "datasets/d0".to_string(),
            target: None,
            mode: None,
            allow_exec: false,
            plaintext: false,
        }];
        vm.prepare_mounts("seed", false, &seed_req, Some(Arc::clone(&store)))
            .await
            .unwrap();
        vm.release_mounts("seed", &seed_req, false).await;

        // Concurrently acquire d1, d2, d3 while evicting under budget: MUST NOT deadlock!
        let tasks = (1..=3).map(|i| {
            let vm_c = Arc::clone(&vm);
            let st_c = Arc::clone(&store);
            tokio::spawn(async move {
                let req = vec![VolumeMountRequest {
                    name: format!("d{i}"),
                    kind: VolumeKind::ObjectStoreRo,
                    source: format!("datasets/d{i}"),
                    target: None,
                    mode: None,
                    allow_exec: false,
                    plaintext: false,
                }];
                let res = vm_c
                    .prepare_mounts(&format!("sbx_{i}"), false, &req, Some(st_c))
                    .await
                    .unwrap();
                assert!(res[0].host_source.join("blob.bin").is_file());
                vm_c.release_mounts(&format!("sbx_{i}"), &req, false).await;
            })
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            futures_util::future::try_join_all(tasks),
        )
        .await
        .expect("concurrent RO acquire + LRU evict must never deadlock")
        .unwrap();

        // Overlapping / duplicate `ObjectStoreRw` source prefixes must be rejected upfront.
        for (src_a, src_b) in [
            ("vols/shared", "vols/shared/sub"),
            ("vols/dup", "vols/dup/"),
        ] {
            let bad_rw = vec![
                VolumeMountRequest {
                    name: "va".to_string(),
                    kind: VolumeKind::ObjectStoreRw,
                    source: src_a.to_string(),
                    target: Some("/data/va".to_string()),
                    mode: None,
                    allow_exec: false,
                    plaintext: false,
                },
                VolumeMountRequest {
                    name: "vb".to_string(),
                    kind: VolumeKind::ObjectStoreRw,
                    source: src_b.to_string(),
                    target: Some("/data/vb".to_string()),
                    mode: None,
                    allow_exec: false,
                    plaintext: false,
                },
            ];
            let err = vm
                .prepare_mounts("sbx_overlap", false, &bad_rw, Some(Arc::clone(&store)))
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                crate::error::OrchErrorCode::BadRequest,
                "overlapping RW sources ({src_a}, {src_b}) must return BadRequest, got {err:?}"
            );
        }
    }
}
