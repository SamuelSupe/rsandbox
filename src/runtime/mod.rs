pub mod keychain_srv;
pub mod linux;
pub mod net_gateway;
pub mod supervisor;

use crate::cli::{CreateArgs, ExecArgs};
use crate::config::{
    AppContext, CliNetBinding, DataMountSpec, EncryptionConfig, ExecResourceUsage, NetRule,
    NetworkLimits, NetworkPolicy, ResourceLimits, SandboxConfig, SyncMode, cpu_cores_to_quota_us,
    normalize_sandbox_abs_path, parse_inline_cli_net_spec,
};
use crate::crypto::{Dek, Kek, KeychainCipher};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::bootstrap::build_filtered_command_rootfs_with_extra_dirs;
use crate::image::oci::{merge_safe_oci_env, safe_readonly_path_dirs};
use crate::image::sealed_cli::{
    install_host_elf_to_sealed_layer, materialize_and_seal_sandbox_cli,
    resolve_rootfs_parent_cli_path,
};
use crate::image::{ImageManager, force_remove_dir_all, validate_identifier};
use crate::runtime::net_gateway::{NetExecSummary, SandboxNetEventRecord};
use crate::storage::encrypted_ws::{
    EncryptedWorkspaceIndex, enc_fs_cp_in, enc_fs_cp_out, enc_fs_glob, enc_fs_grep, enc_fs_ls,
    enc_fs_mkdir, enc_fs_patch, enc_fs_read, enc_fs_rm, enc_fs_stat, enc_fs_write,
    save_encrypted_index,
};
use crate::storage::fork::{ForkOptions, populate_fork_storage, resolve_fork_source};
use crate::storage::object_store::sync::{SyncEngine, SyncStatusReport, SyncTransferSummary};
use crate::storage::object_store::{ObjectStore, build_object_store};
use crate::storage::patch::{
    FsGlobOptions, FsGlobOutput, FsGrepOptions, FsGrepOutput, FsPatchOutput, FsPatchSpec,
};
use crate::storage::snapshot::{
    SnapshotMeta, create_snapshot, list_snapshots, remove_snapshot, reset_sandbox_storage,
    restore_snapshot,
};
use crate::storage::{SandboxLayout, SandboxLock, atomic_write_file, fs_ops};
use chrono::Utc;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(target_os = "linux")]
const MAX_EXEC_STDIN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    ExclusiveNonblock,
}

struct CreateRollbackGuard {
    root: Option<PathBuf>,
    alias_path: Option<PathBuf>,
    lock_path: Option<PathBuf>,
}

impl CreateRollbackGuard {
    fn new(root: PathBuf) -> Self {
        Self {
            root: Some(root),
            alias_path: None,
            lock_path: None,
        }
    }

    fn set_alias(&mut self, alias_path: PathBuf) {
        self.alias_path = Some(alias_path);
    }

    fn set_lock_path(&mut self, lock_path: PathBuf) {
        self.lock_path = Some(lock_path);
    }

    fn disarm(&mut self) {
        self.root = None;
        self.alias_path = None;
        self.lock_path = None;
    }
}

impl Drop for CreateRollbackGuard {
    fn drop(&mut self) {
        if let Some(alias) = self.alias_path.take() {
            let _ = fs::remove_file(alias);
        }
        if let Some(root) = self.root.take() {
            let _ = force_remove_dir_all(&root);
        }
        if let Some(lock_path) = self.lock_path.take() {
            let _ = fs::remove_file(lock_path);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxSummary {
    pub id: String,
    pub name: Option<String>,
    pub image: String,
    pub encrypted: bool,
    pub network_policy: NetworkPolicy,
    pub bound_cli_count: usize,
    pub local_cached: bool,
    pub sync_revision: Option<u64>,
    pub created_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxInspection {
    pub config: SandboxConfig,
    pub writable_usage_bytes: u64,
    pub quota_bytes: u64,
    pub local_cached: bool,
    pub sync_revision: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxCliInfo {
    pub name: String,
    pub path: String,
    pub net_bound: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_targets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_net_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecResultData {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    #[serde(default)]
    pub oom_killed: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<NetExecSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_usage: Option<ExecResourceUsage>,
}

pub struct SandboxManager {
    pub ctx: AppContext,
    pub store: Option<Arc<dyn ObjectStore>>,
    pub owner_epoch: Option<u64>,
}

impl SandboxManager {
    pub fn new(ctx: AppContext) -> Result<Self> {
        let store = match &ctx.object_store_cfg {
            Some(cfg) => Some(Arc::from(build_object_store(cfg)?)),
            None => None,
        };
        Ok(Self {
            ctx,
            store,
            owner_epoch: None,
        })
    }

    pub fn with_store(ctx: AppContext, store: Option<Arc<dyn ObjectStore>>) -> Self {
        Self {
            ctx,
            store,
            owner_epoch: None,
        }
    }

    pub fn with_owner_epoch(mut self, epoch: Option<u64>) -> Self {
        self.owner_epoch = epoch;
        self
    }

    pub fn store_ref(&self) -> Option<&dyn ObjectStore> {
        self.store.as_deref()
    }

    pub fn create(&self, args: &CreateArgs) -> Result<(SandboxConfig, Option<u64>)> {
        let mut limits = if let Some(json) = &args.limits_json {
            serde_json::from_str::<ResourceLimits>(json)
                .map_err(|e| SandboxError::invalid_arg(format!("invalid --limits-json: {e}")))?
        } else {
            ResourceLimits {
                storage_quota_bytes: args.quota_mb.saturating_mul(1024 * 1024),
                timeout_ms: args.timeout_ms,
                cgroup_mode: args.cgroup_mode,
                ..Default::default()
            }
        };
        if args.limits_json.is_none() {
            if let Some(mb) = args.memory_mb {
                limits.memory_limit_bytes = Some(mb.saturating_mul(1024 * 1024));
            }
            if let Some(mb) = args.memory_high_mb {
                limits.memory_high_bytes = Some(mb.saturating_mul(1024 * 1024));
            }
            if let Some(mb) = args.memory_swap_mb {
                limits.memory_swap_max_bytes = Some(mb.saturating_mul(1024 * 1024));
            }
            if let Some(mb) = args.address_space_mb {
                limits.address_space_limit_bytes = Some(mb.saturating_mul(1024 * 1024));
            }
            if let Some(cores) = args.cpu_cores {
                limits.cpu_quota_us = Some(cpu_cores_to_quota_us(cores, limits.cpu_period_us)?);
            }
            if let Some(weight) = args.cpu_weight {
                limits.cpu_weight = Some(weight);
            }
            if let Some(pids) = args.pids_max {
                limits.pids_max = if pids == 0 { None } else { Some(pids) };
            }
        }
        limits.validate()?;

        // Validate all CLI arguments upfront before creating any sandbox directories on disk.
        let env_map = parse_env_pairs(&args.env)?;
        let mut parsed_cli_net_specs = Vec::with_capacity(args.bind_cli_net.len());
        for spec in &args.bind_cli_net {
            parsed_cli_net_specs.push(parse_inline_cli_net_spec(spec)?);
        }

        if let Some(alias) = &args.name {
            validate_identifier(alias, "sandbox alias")?;
            if self.find_local_id_by_name_or_id(alias).is_some() {
                return Err(SandboxError::new(
                    ErrorCode::SandboxAlreadyExists,
                    format!("sandbox with alias '{alias}' already exists locally"),
                ));
            }
            if let Some(st) = self.store_ref()
                && SyncEngine::resolve_remote_alias(alias, st)?.is_some()
            {
                return Err(SandboxError::new(
                    ErrorCode::SandboxAlreadyExists,
                    format!("sandbox with alias '{alias}' already exists in remote object store"),
                ));
            }
        }

        let id = generate_sandbox_id()?;
        let (encryption_cfg, created_dek) = if args.encrypted {
            let kek = self.ctx.master_kek.as_ref().ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    "creating an --encrypted sandbox requires --key-file or RSANDBOX_MASTER_KEY",
                )
            })?;
            let dek = Dek::generate()?;
            let enc_cfg = dek.wrap(kek, &id)?;
            (Some(enc_cfg), Some(dek))
        } else {
            (None, None)
        };

        let (image_digest, base_rootfs) =
            ImageManager::resolve_generation(&self.ctx, &args.image, None, self.store_ref())?;
        let env_map = match ImageManager::load_manifest(
            &self.ctx,
            &args.image,
            Some(&image_digest),
            self.store_ref(),
        )? {
            Some(manifest) if !manifest.default_env.is_empty() => {
                merge_safe_oci_env(&manifest.default_env, env_map)
            }
            _ => env_map,
        };
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_blocking(&layout.lock_path())?;
        let mut rollback = CreateRollbackGuard::new(layout.root.clone());

        // Atomically reserve local alias via O_CREAT|O_EXCL before writing sandbox state.
        if let Some(alias) = &args.name {
            fs::create_dir_all(self.ctx.aliases_dir())?;
            let alias_path = self.ctx.aliases_dir().join(alias);
            match fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&alias_path)
            {
                Ok(mut f) => {
                    f.write_all(id.as_bytes())?;
                    rollback.set_alias(alias_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(SandboxError::new(
                        ErrorCode::SandboxAlreadyExists,
                        format!("sandbox with alias '{alias}' already exists locally"),
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }

        layout.ensure_dirs()?;

        if let Some(ref dek) = created_dek {
            save_encrypted_index(&layout, dek, &EncryptedWorkspaceIndex::default())?;
        }

        let effective_base = if let Some(allow_cmds) = &args.allow_cmds {
            let extra_dirs = env_map
                .get("PATH")
                .map(|p| safe_readonly_path_dirs(p))
                .unwrap_or_default();
            build_filtered_command_rootfs_with_extra_dirs(
                &base_rootfs,
                allow_cmds,
                &extra_dirs,
                &layout.cmd_base_dir(),
            )?;
            layout.cmd_base_dir()
        } else {
            base_rootfs
        };

        let mut cli_bindings = BTreeMap::new();
        for (cli_path, rules) in parsed_cli_net_specs {
            let sealed = materialize_and_seal_sandbox_cli(
                &layout.sealed_bins_dir(),
                &effective_base,
                &cli_path,
            )?;
            cli_bindings.insert(
                sealed.cli_path.clone(),
                CliNetBinding {
                    cli_path: sealed.cli_path,
                    sha256: sealed.sha256,
                    verify_argv0: sealed.verify_argv0,
                    rules,
                    limits: NetworkLimits {
                        max_connections: 16,
                        max_bytes: args.max_net_mb.saturating_mul(1024 * 1024),
                        connect_timeout_ms: 5_000,
                        allow_private_ips: args.allow_private_net,
                    },
                },
            );
        }

        let network_policy = if !cli_bindings.is_empty() {
            NetworkPolicy::CliBound
        } else {
            args.net.unwrap_or(NetworkPolicy::Isolated)
        };

        let cfg = SandboxConfig {
            id: id.clone(),
            name: args.name.clone(),
            image: args.image.clone(),
            image_digest: Some(image_digest),
            created_at: Utc::now(),
            writable_rootfs: args.writable_rootfs,
            sync_rootfs_upper: args.sync_rootfs_upper,
            sync_sealed_bins: args.sync_sealed_bins,
            storage_driver: args.storage_driver,
            allow_cmds: args.allow_cmds.clone(),
            env: env_map,
            limits,
            network_policy,
            cli_net_bindings: cli_bindings,
            encryption: encryption_cfg,
            keychain_encryption: None,
            keychain_db: Some(String::new()),
        };
        layout.save_config(&cfg)?;
        crate::storage::sqlite::init_sqlite_db_if_missing(
            &layout,
            created_dek.as_ref(),
            crate::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
            cfg.limits.storage_quota_bytes,
        )?;
        rollback.disarm();

        let rev = self.auto_flush_if_enabled(&layout, created_dek.as_ref())?;
        Ok((cfg, rev))
    }

    /// Clones an existing sandbox (or a named snapshot via `opts.from_snapshot`) into a new
    /// independent sandbox. Uses CoW reflinks for plaintext sandboxes and generates a fresh
    /// independent DEK + stream re-encryption for encrypted sandboxes (zero host plaintext).
    pub fn fork(
        &self,
        source_name_or_id: &str,
        opts: &ForkOptions,
    ) -> Result<(SandboxConfig, Option<u64>)> {
        // Acquire ExclusiveNonblock on live forks so concurrent plaintext execs cannot produce
        // torn files/SQLite databases or race on `.staging`/`.previous` flush recovery.
        let parent_lock_mode = if opts.from_snapshot.is_none() {
            LockMode::ExclusiveNonblock
        } else {
            LockMode::Shared
        };
        let (parent_layout, parent_cfg, _parent_lock) =
            self.resolve_and_hydrate_locked(source_name_or_id, parent_lock_mode)?;

        // Validate target resource limits upfront BEFORE copying/re-encrypting workspace storage.
        let mut limits = parent_cfg.limits.clone();
        if let Some(q) = opts.quota_bytes_override {
            limits.storage_quota_bytes = q;
        }
        limits.validate()?;

        if let Some(alias) = &opts.name {
            validate_identifier(alias, "sandbox alias")?;
            if self.find_local_id_by_name_or_id(alias).is_some() {
                return Err(SandboxError::new(
                    ErrorCode::SandboxAlreadyExists,
                    format!("sandbox with alias '{alias}' already exists locally"),
                ));
            }
            if let Some(st) = self.store_ref()
                && SyncEngine::resolve_remote_alias(alias, st)?.is_some()
            {
                return Err(SandboxError::new(
                    ErrorCode::SandboxAlreadyExists,
                    format!("sandbox with alias '{alias}' already exists in remote object store"),
                ));
            }
        }

        let parent_dek = self.unwrap_sandbox_dek(&parent_cfg)?;
        let child_id = generate_sandbox_id()?;
        let (child_enc_cfg, child_dek) = if parent_cfg.encryption.is_some() {
            let kek = self.ctx.master_kek.as_ref().ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    "forking an --encrypted sandbox requires --key-file or RSANDBOX_MASTER_KEY",
                )
            })?;
            let dek = Dek::generate()?;
            let wrapped = dek.wrap(kek, &child_id)?;
            (Some(wrapped), Some(dek))
        } else {
            (None, None)
        };

        let source = resolve_fork_source(
            &parent_layout,
            opts.from_snapshot.as_deref(),
            self.store_ref(),
            parent_dek.as_ref(),
        )?;

        // Pre-check estimated source usage against target quota BEFORE allocating child storage.
        if limits.storage_quota_bytes > 0 && opts.from_snapshot.is_none() {
            let src_usage = parent_layout.writable_usage_bytes_with_cfg(Some(&parent_cfg));
            if src_usage > limits.storage_quota_bytes {
                return Err(SandboxError::new(
                    ErrorCode::QuotaExceeded,
                    format!(
                        "source sandbox usage ({src_usage} bytes) exceeds target fork storage quota ({} bytes)",
                        limits.storage_quota_bytes
                    ),
                ));
            }
        }

        // Checkpoint plaintext SQLite WAL sidecars before cloning live plaintext workspace.
        if opts.from_snapshot.is_none()
            && parent_dek.is_none()
            && source.workspace_dir.is_dir()
        {
            crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(&source.workspace_dir);
        }

        let child_layout = SandboxLayout::new(&self.ctx, &child_id);
        // Declare rollback guard BEFORE `_child_lock` so Rust drops `_child_lock` first,
        // allowing `CreateRollbackGuard::drop` to remove `.locks/<child_id>.lock` cleanly.
        let mut rollback = CreateRollbackGuard::new(child_layout.root.clone());
        rollback.set_lock_path(child_layout.lock_path());
        let _child_lock = SandboxLock::exclusive_blocking(&child_layout.lock_path())?;

        if let Some(alias) = &opts.name {
            fs::create_dir_all(self.ctx.aliases_dir())?;
            let alias_path = self.ctx.aliases_dir().join(alias);
            match fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&alias_path)
            {
                Ok(mut f) => {
                    f.write_all(child_id.as_bytes())?;
                    rollback.set_alias(alias_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(SandboxError::new(
                        ErrorCode::SandboxAlreadyExists,
                        format!("sandbox with alias '{alias}' already exists locally"),
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }

        child_layout.ensure_dirs()?;
        populate_fork_storage(
            &parent_layout,
            &source,
            parent_cfg.writable_rootfs,
            parent_dek.as_ref(),
            &child_layout,
            child_dek.as_ref(),
        )?;

        let mut child_cfg = SandboxConfig {
            id: child_id.clone(),
            name: opts.name.clone(),
            image: parent_cfg.image.clone(),
            image_digest: parent_cfg.image_digest.clone(),
            created_at: Utc::now(),
            writable_rootfs: parent_cfg.writable_rootfs,
            sync_rootfs_upper: parent_cfg.sync_rootfs_upper,
            sync_sealed_bins: parent_cfg.sync_sealed_bins,
            storage_driver: parent_cfg.storage_driver,
            allow_cmds: parent_cfg.allow_cmds.clone(),
            env: parent_cfg.env.clone(),
            limits,
            network_policy: parent_cfg.network_policy,
            cli_net_bindings: parent_cfg.cli_net_bindings.clone(),
            encryption: child_enc_cfg,
            keychain_encryption: None,
            keychain_db: Some(String::new()),
        };

        let child_usage = child_layout.writable_usage_bytes_with_cfg(Some(&child_cfg));
        if child_cfg.limits.storage_quota_bytes > 0
            && child_usage > child_cfg.limits.storage_quota_bytes
        {
            return Err(SandboxError::new(
                ErrorCode::QuotaExceeded,
                format!(
                    "forked sandbox usage ({child_usage} bytes) exceeds storage quota ({} bytes)",
                    child_cfg.limits.storage_quota_bytes
                ),
            ));
        }

        child_layout.save_config(&child_cfg)?;

        if opts.copy_keychain
            && let Some(parent_cipher) =
                self.resolve_keychain_cipher_ro(&parent_cfg, parent_dek.as_ref())?
        {
            let entries = if opts.from_snapshot.is_some() {
                match source.snapshot_keychain_b64.as_deref() {
                    Some(b64) if !b64.is_empty() => {
                        crate::storage::sqlite::keychain_load_all_decrypted_from_metadata_b64(
                            &parent_layout,
                            parent_dek.as_ref(),
                            &parent_cipher,
                            b64,
                        )?
                    }
                    _ => BTreeMap::new(),
                }
            } else {
                crate::storage::sqlite::keychain_load_all_decrypted(
                    &parent_layout,
                    parent_dek.as_ref(),
                    &parent_cipher,
                    crate::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
                )?
            };
            if !entries.is_empty() {
                let child_cipher = self.resolve_keychain_cipher_rw(
                    &child_layout,
                    &mut child_cfg,
                    child_dek.as_ref(),
                )?;
                let batch: Vec<(&str, &str)> = entries
                    .iter()
                    .map(|(k, e)| (k.as_str(), e.value.as_str()))
                    .collect();
                crate::storage::sqlite::keychain_set_many(
                    &child_layout,
                    child_dek.as_ref(),
                    &child_cipher,
                    crate::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
                    &batch,
                    child_cfg.limits.storage_quota_bytes,
                )?;
                child_cfg = child_layout.load_config()?;
            }
        }

        // Guarantee forked sandbox has /workspace/data.db ready if space permits.
        match crate::storage::sqlite::init_sqlite_db_if_missing(
            &child_layout,
            child_dek.as_ref(),
            crate::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
            child_cfg.limits.storage_quota_bytes,
        ) {
            Err(err) if err.code == ErrorCode::QuotaExceeded => {}
            other => {
                other?;
            }
        }

        let rev = self.auto_flush_if_enabled(&child_layout, child_dek.as_ref())?;
        rollback.disarm();
        Ok((child_cfg, rev))
    }

    pub fn key_rotate(
        &self,
        name_or_id: &str,
        new_key_file: &Path,
    ) -> Result<(String, EncryptionConfig, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            if cfg.encryption.is_none() && cfg.keychain_encryption.is_none() {
                return Err(SandboxError::invalid_arg(format!(
                    "sandbox '{}' has neither --encrypted storage nor keychain encryption to rotate",
                    cfg.id
                )));
            }

            let new_kek = Kek::load_from_sources(Some(new_key_file), None)?.ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    "new master key file is empty",
                )
            })?;

            let mut rotated_cfg: Option<EncryptionConfig> = None;
            if let Some(d) = dek {
                let new_enc_cfg = d.wrap(&new_kek, &cfg.id)?;
                cfg.encryption = Some(new_enc_cfg.clone());
                rotated_cfg = Some(new_enc_cfg);
            }
            if let Some(ref kc_enc) = cfg.keychain_encryption {
                let old_kc_kek = self.resolve_keychain_kek()?;
                let kc_dek = Dek::unwrap(kc_enc, &old_kc_kek, &cfg.id)?;
                let new_kc_cfg = kc_dek.wrap(&new_kek, &cfg.id)?;
                cfg.keychain_encryption = Some(new_kc_cfg.clone());
                if rotated_cfg.is_none() {
                    rotated_cfg = Some(new_kc_cfg);
                }
            }
            layout.save_config(cfg)?;
            Ok(rotated_cfg.unwrap())
        })
    }

    pub fn list(&self, include_remote: bool) -> Result<Vec<SandboxSummary>> {
        let mut by_id = BTreeMap::new();
        let sb_dir = self.ctx.sandboxes_dir();
        if sb_dir.is_dir() {
            for entry in fs::read_dir(&sb_dir)? {
                let entry = entry?;
                let cfg_path = entry.path().join("config.json");
                if cfg_path.is_file()
                    && let Ok(raw) = fs::read_to_string(&cfg_path)
                    && let Ok(cfg) = serde_json::from_str::<SandboxConfig>(&raw)
                {
                    let layout = SandboxLayout::new(&self.ctx, &cfg.id);
                    let rev = SyncEngine::load_local_sync_state(&layout).map(|s| s.synced_revision);
                    by_id.insert(
                        cfg.id.clone(),
                        SandboxSummary {
                            id: cfg.id.clone(),
                            name: cfg.name.clone(),
                            image: cfg.image.clone(),
                            encrypted: cfg.encryption.is_some(),
                            network_policy: cfg.network_policy,
                            bound_cli_count: cfg.cli_net_bindings.len(),
                            local_cached: true,
                            sync_revision: rev,
                            created_at: cfg.created_at,
                        },
                    );
                }
            }
        }

        if include_remote
            && let Some(st) = self.store_ref()
        {
            for (cfg, rev) in SyncEngine::list_remote_configs_with_revision(st)? {
                by_id.entry(cfg.id.clone()).or_insert_with(|| SandboxSummary {
                    id: cfg.id.clone(),
                    name: cfg.name.clone(),
                    image: cfg.image.clone(),
                    encrypted: cfg.encryption.is_some(),
                    network_policy: cfg.network_policy,
                    bound_cli_count: cfg.cli_net_bindings.len(),
                    local_cached: false,
                    sync_revision: Some(rev),
                    created_at: cfg.created_at,
                });
            }
        }

        let mut list: Vec<_> = by_id.into_values().collect();
        list.sort_by_key(|a| a.created_at);
        Ok(list)
    }

    pub fn inspect(&self, name_or_id: &str) -> Result<SandboxInspection> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(name_or_id, LockMode::Shared)?;
        let usage = layout.writable_usage_bytes_with_cfg(Some(&cfg));
        let rev = SyncEngine::load_local_sync_state(&layout).map(|s| s.synced_revision);
        Ok(SandboxInspection {
            quota_bytes: cfg.limits.storage_quota_bytes,
            config: cfg,
            writable_usage_bytes: usage,
            local_cached: true,
            sync_revision: rev,
        })
    }

    pub fn destroy(&self, name_or_id: &str, keep_remote: bool) -> Result<String> {
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let mut alias = None;

        if layout.root.exists() {
            let _lock = SandboxLock::exclusive_nonblock(&layout.lock_path(), &id)?;
            if let Ok(cfg) = layout.load_config() {
                alias = cfg.name;
            }
            // Remove local alias INSIDE the sandbox lock and ONLY if it still points to `id`,
            // preventing a delayed destroy from deleting a recycled alias owned by a new sandbox.
            if let Some(ref a) = alias
                && validate_identifier(a, "sandbox alias").is_ok()
            {
                let alias_path = self.ctx.aliases_dir().join(a);
                if fs::read_to_string(&alias_path)
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    == Some(id.as_str())
                {
                    let _ = fs::remove_file(&alias_path);
                }
            }
            force_remove_dir_all(&layout.root)?;
            let _ = fs::remove_file(layout.lock_path());
        }

        if !keep_remote
            && let Some(st) = self.store_ref()
        {
            if alias.is_none()
                && let Ok(Some(bytes)) = st.get(&format!("sandboxes/{id}/_meta/config.json"))
                && let Ok(cfg) = serde_json::from_slice::<SandboxConfig>(&bytes)
            {
                alias = cfg.name;
            }
            SyncEngine::delete_remote_sandbox(&id, alias.as_deref(), st)?;
        }

        Ok(id)
    }

    pub fn cli_list(&self, name_or_id: &str) -> Result<(String, Vec<SandboxCliInfo>)> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(name_or_id, LockMode::Shared)?;
        let effective_base = self.effective_base_rootfs(&layout, &cfg)?;

        let layers = vec![layout.sealed_bins_dir(), effective_base];
        let extra_dirs = cfg
            .env
            .get("PATH")
            .map(|p| safe_readonly_path_dirs(p))
            .unwrap_or_default();
        let scanned = ImageManager::scan_commands_with_extra_dirs(&layers, &extra_dirs);

        let mut infos = Vec::with_capacity(scanned.len() + cfg.cli_net_bindings.len());
        let mut seen_paths = std::collections::BTreeSet::new();
        for (name, path) in scanned {
            seen_paths.insert(path.clone());
            if let Some(binding) = cfg.cli_net_bindings.get(&path) {
                infos.push(SandboxCliInfo {
                    name,
                    path,
                    net_bound: true,
                    sha256: Some(binding.sha256.clone()),
                    allowed_targets: binding.rules.iter().map(|r| r.raw.clone()).collect(),
                    max_net_bytes: Some(binding.limits.max_bytes),
                });
            } else {
                infos.push(SandboxCliInfo {
                    name,
                    path,
                    net_bound: false,
                    sha256: None,
                    allowed_targets: Vec::new(),
                    max_net_bytes: None,
                });
            }
        }
        // Also surface any network-bound CLIs installed at custom paths outside `PATH`.
        for (path, binding) in &cfg.cli_net_bindings {
            if seen_paths.insert(path.clone()) {
                let name = Path::new(path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(path.as_str())
                    .to_string();
                infos.push(SandboxCliInfo {
                    name,
                    path: path.clone(),
                    net_bound: true,
                    sha256: Some(binding.sha256.clone()),
                    allowed_targets: binding.rules.iter().map(|r| r.raw.clone()).collect(),
                    max_net_bytes: Some(binding.limits.max_bytes),
                });
            }
        }
        infos.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));

        Ok((cfg.id, infos))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cli_install(
        &self,
        name_or_id: &str,
        host_binary: &Path,
        dest_path: Option<&str>,
        allow_net: &[String],
        max_net_mb: u64,
        max_conns: usize,
        allow_private_net: bool,
    ) -> Result<(String, SandboxCliInfo, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, _dek| {
            let effective_base = self.effective_base_rootfs(layout, cfg)?;
            let mut rules = Vec::new();
            for raw in allow_net {
                rules.push(NetRule::parse(raw)?);
            }

            let sealed = install_host_elf_to_sealed_layer(
                &layout.sealed_bins_dir(),
                &effective_base,
                host_binary,
                dest_path,
            )?;

            let cmd_name = Path::new(&sealed.cli_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if let Some(ref mut allow_list) = cfg.allow_cmds
                && !cmd_name.is_empty()
                && !allow_list.contains(&cmd_name)
            {
                allow_list.push(cmd_name.clone());
            }

            let net_bound = !rules.is_empty();
            let max_bytes = max_net_mb.saturating_mul(1024 * 1024);
            if net_bound {
                cfg.cli_net_bindings.insert(
                    sealed.cli_path.clone(),
                    CliNetBinding {
                        cli_path: sealed.cli_path.clone(),
                        sha256: sealed.sha256.clone(),
                        verify_argv0: None,
                        rules: rules.clone(),
                        limits: NetworkLimits {
                            max_connections: max_conns,
                            max_bytes,
                            connect_timeout_ms: 5_000,
                            allow_private_ips: allow_private_net,
                        },
                    },
                );
                cfg.network_policy = NetworkPolicy::CliBound;
            } else {
                // Re-installing a binary without `--allow-net` clears any stale network binding for that path.
                cfg.cli_net_bindings.remove(&sealed.cli_path);
                if cfg.cli_net_bindings.is_empty()
                    && matches!(cfg.network_policy, NetworkPolicy::CliBound)
                {
                    cfg.network_policy = NetworkPolicy::Isolated;
                }
            }

            layout.save_config(cfg)?;
            Ok(SandboxCliInfo {
                name: cmd_name,
                path: sealed.cli_path,
                net_bound,
                sha256: Some(sealed.sha256),
                allowed_targets: rules.iter().map(|r| r.raw.clone()).collect(),
                max_net_bytes: if net_bound { Some(max_bytes) } else { None },
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cli_bind_net(
        &self,
        name_or_id: &str,
        raw_cli_path: &str,
        allow_rules: &[String],
        max_net_mb: Option<u64>,
        max_net_bytes: Option<u64>,
        max_conns: usize,
        allow_private_net: bool,
    ) -> Result<(String, CliNetBinding, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, _dek| {
            let mut parsed_rules = Vec::new();
            for r in allow_rules {
                for sub in r.split(';') {
                    if !sub.trim().is_empty() {
                        parsed_rules.push(NetRule::parse(sub)?);
                    }
                }
            }
            if parsed_rules.is_empty() {
                return Err(SandboxError::invalid_arg(
                    "at least one --allow rule is required",
                ));
            }

            let effective_base = self.effective_base_rootfs(layout, cfg)?;
            let sealed = materialize_and_seal_sandbox_cli(
                &layout.sealed_bins_dir(),
                &effective_base,
                raw_cli_path,
            )?;

            let byte_cap = max_net_bytes
                .or_else(|| max_net_mb.map(|mb| mb.saturating_mul(1024 * 1024)))
                .unwrap_or(64 * 1024 * 1024);

            let binding = CliNetBinding {
                cli_path: sealed.cli_path.clone(),
                sha256: sealed.sha256,
                verify_argv0: sealed.verify_argv0,
                rules: parsed_rules,
                limits: NetworkLimits {
                    max_connections: max_conns,
                    max_bytes: byte_cap,
                    connect_timeout_ms: 5_000,
                    allow_private_ips: allow_private_net,
                },
            };

            cfg.cli_net_bindings
                .insert(sealed.cli_path.clone(), binding.clone());
            cfg.network_policy = NetworkPolicy::CliBound;
            layout.save_config(cfg)?;
            Ok(binding)
        })
    }

    pub fn cli_revoke_net(
        &self,
        name_or_id: &str,
        raw_cli_path: &str,
        specific_rules: &[String],
    ) -> Result<(String, Option<u64>)> {
        let (id, (), rev) = self.with_sandbox_write(name_or_id, |layout, cfg, _dek| {
            let mut cli_path = normalize_sandbox_abs_path(raw_cli_path)?;
            if !cfg.cli_net_bindings.contains_key(&cli_path)
                && let Ok(effective_base) = self.effective_base_rootfs(layout, cfg)
                && let Ok(resolved) = resolve_rootfs_parent_cli_path(&effective_base, &cli_path)
                && cfg.cli_net_bindings.contains_key(&resolved)
            {
                cli_path = resolved;
            }

            if specific_rules.is_empty() {
                cfg.cli_net_bindings.remove(&cli_path);
            } else if let Some(binding) = cfg.cli_net_bindings.get_mut(&cli_path) {
                let mut revoke_set = std::collections::BTreeSet::new();
                for raw in specific_rules {
                    let trimmed = raw.trim();
                    revoke_set.insert(trimmed.to_string());
                    if let Ok(parsed) = NetRule::parse(trimmed) {
                        revoke_set.insert(parsed.raw);
                    }
                }
                binding.rules.retain(|r| !revoke_set.contains(&r.raw));
                if binding.rules.is_empty() {
                    cfg.cli_net_bindings.remove(&cli_path);
                }
            }

            if cfg.cli_net_bindings.is_empty()
                && matches!(cfg.network_policy, NetworkPolicy::CliBound)
            {
                cfg.network_policy = NetworkPolicy::Isolated;
            }
            layout.save_config(cfg)?;
            Ok(())
        })?;
        Ok((id, rev))
    }

    pub fn exec(&self, args: &ExecArgs) -> Result<(String, ExecResultData, Option<u64>)> {
        let stdin_sources = usize::from(args.stdin.is_some())
            + usize::from(args.stdin_file.is_some())
            + usize::from(args.pass_stdin);
        if stdin_sources > 1 {
            return Err(SandboxError::invalid_arg(
                "exec accepts at most one of --stdin, --stdin-file, or --pass-stdin",
            ));
        }
        if (args.tty || args.interactive) && (stdin_sources > 0 || args.stream_stdio) {
            return Err(SandboxError::invalid_arg(
                "--tty/--interactive cannot be combined with --stdin, --stdin-file, --pass-stdin, or --stream-stdio",
            ));
        }

        let (layout, mut cfg, shared_lock) =
            self.resolve_and_hydrate_locked(&args.sandbox, LockMode::Shared)?;
        // Upgrade to exclusive lock for encrypted OR `--writable-rootfs` sandboxes so Stage 1
        // encrypted tmpfs flushes and OverlayFS `upperdir`/`workdir` mounts never collide/corrupt.
        // For internal worker-managed long-lived sessions (`--sync-ctrl-fd`), `WorkerEngine`
        // serializes sandbox operations via its slot `op_lock` and Stage 1 acquires `SandboxLock`
        // around each live flush/sync/final-flush so host FS/SQLite calls never hit `SandboxBusy`.
        let worker_managed_session = match args.sync_ctrl_fd {
            Some(fd) => {
                if fd <= 2 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                    return Err(SandboxError::invalid_arg(format!(
                        "invalid --sync-ctrl-fd {fd}: must be an open file descriptor > 2"
                    )));
                }
                true
            }
            None => false,
        };
        let (exec_lock, is_exclusive) = if worker_managed_session {
            drop(shared_lock);
            (None, false)
        } else if cfg.encryption.is_some() || cfg.writable_rootfs {
            drop(shared_lock);
            let excl = SandboxLock::exclusive_nonblock(&layout.lock_path(), &layout.id)?;
            cfg = layout.load_config()?;
            (Some(excl), true)
        } else {
            (Some(shared_lock), false)
        };
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let effective_base = self.effective_base_rootfs(&layout, &cfg)?;
        let extra_env = parse_env_pairs(&args.env)?;
        let mut data_mounts: Vec<DataMountSpec> = Vec::with_capacity(args.mounts.len());
        let mut seen_targets = std::collections::BTreeSet::new();
        for raw_m in &args.mounts {
            let parsed = DataMountSpec::parse(raw_m)?;
            if !parsed.host_source.is_dir() {
                return Err(SandboxError::new(
                    ErrorCode::FileNotFound,
                    format!(
                        "data mount host source '{}' does not exist or is not a directory",
                        parsed.host_source.display()
                    ),
                ));
            }
            if parsed.encrypted && dek.is_none() {
                return Err(SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    format!(
                        "encrypted mount '{}' requires an --encrypted sandbox with master KEK",
                        parsed.target
                    ),
                ));
            }
            if !seen_targets.insert(parsed.target.clone()) {
                return Err(SandboxError::invalid_arg(format!(
                    "duplicate data mount target '{}'",
                    parsed.target
                )));
            }
            for existing in &data_mounts {
                if is_nested_mount_path(&existing.target, &parsed.target) {
                    return Err(SandboxError::invalid_arg(format!(
                        "overlapping data mount targets '{}' and '{}'",
                        existing.target, parsed.target
                    )));
                }
            }
            data_mounts.push(parsed);
        }

        if !cfg.cli_net_bindings.is_empty() {
            for k in cfg.env.keys().chain(extra_env.keys()) {
                if is_forbidden_cli_bound_env_key(k) {
                    return Err(SandboxError::new(
                        ErrorCode::CliTampered,
                        format!(
                            "setting '{k}' via env is forbidden when per-CLI network bindings are active"
                        ),
                    ));
                }
            }
        }

        let raw_timeout = args.timeout_ms.unwrap_or(cfg.limits.timeout_ms);
        let timeout_ms = if raw_timeout == 0 && (args.interactive || args.sync_ctrl_fd.is_some()) {
            365 * 86_400 * 1000
        } else {
            raw_timeout
        };
        let max_out = args
            .max_output_bytes
            .unwrap_or(cfg.limits.max_output_bytes);

        #[cfg(target_os = "linux")]
        {
            let owned_stdin: Option<Vec<u8>> = if let Some(ref p) = args.stdin_file {
                use std::io::Read;
                let f = fs::File::open(p)?;
                let mut buf = Vec::new();
                f.take((MAX_EXEC_STDIN_BYTES as u64).saturating_add(1))
                    .read_to_end(&mut buf)?;
                if buf.len() > MAX_EXEC_STDIN_BYTES {
                    return Err(SandboxError::invalid_arg(format!(
                        "--stdin-file exceeds maximum allowed size ({MAX_EXEC_STDIN_BYTES} bytes)"
                    )));
                }
                Some(buf)
            } else if args.pass_stdin {
                use std::io::Read;
                let mut buf = Vec::new();
                std::io::stdin()
                    .take((MAX_EXEC_STDIN_BYTES as u64).saturating_add(1))
                    .read_to_end(&mut buf)?;
                if buf.len() > MAX_EXEC_STDIN_BYTES {
                    return Err(SandboxError::invalid_arg(format!(
                        "--pass-stdin exceeds maximum allowed size ({MAX_EXEC_STDIN_BYTES} bytes)"
                    )));
                }
                Some(buf)
            } else {
                args.stdin.as_ref().map(|s| s.as_bytes().to_vec())
            };

            let allowed_kc_keys: Option<std::collections::BTreeSet<String>> =
                if let Some(raw) = &args.keychain_keys_json {
                    let parsed: std::collections::BTreeSet<String> = serde_json::from_str(raw)
                        .map_err(|e| {
                            SandboxError::invalid_arg(format!("invalid keychain keys: {e}"))
                        })?;
                    Some(parsed)
                } else {
                    None
                };

            // Only snapshot/decrypt keychain rows when keys are permitted (skipping `[]` completely).
            let keychain_entries = if allowed_kc_keys.as_ref().is_none_or(|s| !s.is_empty()) {
                let mut raw_kc_rows = crate::storage::sqlite::snapshot_raw_keychain_rows(
                    &layout,
                    dek.as_ref(),
                    crate::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
                )?;
                if let Some(ref allowed) = allowed_kc_keys {
                    raw_kc_rows.retain(|row| allowed.contains(&row.key));
                }
                if !raw_kc_rows.is_empty() {
                    if let Some(cipher) = self.resolve_keychain_cipher_ro(&cfg, dek.as_ref())? {
                        crate::storage::sqlite::decrypt_raw_keychain_rows(
                            &layout.id,
                            &cipher,
                            &raw_kc_rows,
                        )?
                    } else {
                        BTreeMap::new()
                    }
                } else {
                    BTreeMap::new()
                }
            } else {
                BTreeMap::new()
            };
            let keychain_enabled = !keychain_entries.is_empty();
            let keychain_token = if keychain_enabled {
                crate::crypto::random_token_hex(32)?
            } else {
                String::new()
            };

            let result = linux::run_linux_sandbox_exec(linux::LinuxExecParams {
                layout: &layout,
                cfg: &cfg,
                effective_base_rootfs: &effective_base,
                workdir: &args.workdir,
                extra_env: &extra_env,
                timeout_ms,
                max_output_bytes: max_out,
                stdin_data: owned_stdin.as_deref(),
                command: &args.command,
                data_mounts: &data_mounts,
                stream_stdio: args.stream_stdio,
                tty: args.tty,
                interactive: args.interactive,
                sync_ctrl_fd: args.sync_ctrl_fd,
                encryption_dek: dek.clone(),
                keychain_enabled,
                keychain_entries,
                keychain_token,
                cgroup_root: args.cgroup_root.as_deref(),
                cgroup_leaf: args.cgroup_leaf.as_deref(),
                cgroup_mode_override: args.cgroup_mode,
            })?;

            if let Some(ref net_summary) = result.net
                && !net_summary.events.is_empty()
            {
                append_sandbox_net_events(&layout, net_summary);
            }

            // Serialize auto-flush against concurrent shared execs on unencrypted sandboxes.
            let rev = if !is_exclusive
                && matches!(self.ctx.sync_mode, SyncMode::Auto)
                && self.store_ref().is_some()
            {
                drop(exec_lock);
                let _flush_lock = SandboxLock::exclusive_blocking(&layout.lock_path())?;
                self.auto_flush_if_enabled(&layout, dek.as_ref())?
            } else {
                let rev = self.auto_flush_if_enabled(&layout, dek.as_ref())?;
                drop(exec_lock);
                rev
            };
            Ok((cfg.id, result, rev))
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                &effective_base,
                timeout_ms,
                max_out,
                &dek,
                &data_mounts,
                exec_lock,
                is_exclusive,
            );
            Err(SandboxError::new(
                ErrorCode::UnsupportedPlatform,
                "`rsandbox exec` requires a Linux kernel (User/Mount/PID/Net Namespaces + Seccomp + Landlock)",
            ))
        }
    }

    pub fn fs_ls(
        &self,
        name_or_id: &str,
        path: &str,
    ) -> Result<(String, Vec<fs_ops::FsEntryInfo>, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_ls(layout, d, path),
            None => fs_ops::fs_ls(layout, path),
        })
    }

    pub fn fs_stat(
        &self,
        name_or_id: &str,
        path: &str,
    ) -> Result<(String, fs_ops::FsStatOutput, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_stat(layout, d, path),
            None => fs_ops::fs_stat(layout, path),
        })
    }

    pub fn fs_mkdir(&self, name_or_id: &str, path: &str) -> Result<(String, String, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_mkdir(layout, d, path),
            None => fs_ops::fs_mkdir(layout, path),
        })
    }

    pub fn fs_read(
        &self,
        name_or_id: &str,
        path: &str,
        max_bytes: usize,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<(String, fs_ops::FsReadOutput, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_read(layout, d, path, max_bytes, start_line, end_line),
            None => fs_ops::fs_read(layout, path, max_bytes, start_line, end_line),
        })
    }

    pub fn fs_write(
        &self,
        name_or_id: &str,
        path: &str,
        data: &[u8],
        append: bool,
        mkdirs: bool,
        mode: Option<&str>,
    ) -> Result<(String, fs_ops::FsWriteOutput, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, dek| match dek {
            Some(d) => enc_fs_write(
                layout,
                d,
                path,
                data,
                append,
                mkdirs,
                mode,
                cfg.limits.storage_quota_bytes,
            ),
            None => fs_ops::fs_write(
                layout,
                path,
                data,
                append,
                mkdirs,
                mode,
                cfg.limits.storage_quota_bytes,
            ),
        })
    }

    pub fn fs_rm(
        &self,
        name_or_id: &str,
        path: &str,
        recursive: bool,
    ) -> Result<(String, String, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_rm(layout, d, path, recursive),
            None => fs_ops::fs_rm(layout, path, recursive),
        })
    }

    pub fn fs_patch(
        &self,
        name_or_id: &str,
        path: &str,
        spec: &FsPatchSpec,
        dry_run: bool,
    ) -> Result<(String, FsPatchOutput, Option<u64>)> {
        if dry_run {
            self.with_sandbox_read(name_or_id, |layout, cfg, dek| match dek {
                Some(d) => {
                    enc_fs_patch(layout, d, path, spec, true, cfg.limits.storage_quota_bytes)
                }
                None => fs_ops::fs_patch(layout, path, spec, true, cfg.limits.storage_quota_bytes),
            })
        } else {
            self.with_sandbox_write(name_or_id, |layout, cfg, dek| match dek {
                Some(d) => {
                    enc_fs_patch(layout, d, path, spec, false, cfg.limits.storage_quota_bytes)
                }
                None => {
                    fs_ops::fs_patch(layout, path, spec, false, cfg.limits.storage_quota_bytes)
                }
            })
        }
    }

    pub fn fs_glob(
        &self,
        name_or_id: &str,
        opts: &FsGlobOptions,
    ) -> Result<(String, FsGlobOutput, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_glob(layout, d, opts),
            None => fs_ops::fs_glob(layout, opts),
        })
    }

    pub fn fs_grep(
        &self,
        name_or_id: &str,
        opts: &FsGrepOptions,
    ) -> Result<(String, FsGrepOutput, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_grep(layout, d, opts),
            None => fs_ops::fs_grep(layout, opts),
        })
    }

    pub fn fs_cp_in(
        &self,
        name_or_id: &str,
        host_src: &Path,
        sandbox_dst: &str,
    ) -> Result<(String, String, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, dek| match dek {
            Some(d) => enc_fs_cp_in(
                layout,
                d,
                host_src,
                sandbox_dst,
                cfg.limits.storage_quota_bytes,
            ),
            None => fs_ops::fs_cp_in(
                layout,
                host_src,
                sandbox_dst,
                cfg.limits.storage_quota_bytes,
            ),
        })
    }

    pub fn fs_cp_out(
        &self,
        name_or_id: &str,
        sandbox_src: &str,
        host_dst: &Path,
    ) -> Result<(String, String, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, _cfg, dek| match dek {
            Some(d) => enc_fs_cp_out(layout, d, sandbox_src, host_dst),
            None => fs_ops::fs_cp_out(layout, sandbox_src, host_dst),
        })
    }

    /// Backfill the default database on wake when the workspace has room for it.
    pub fn init_default_db_on_wake(&self, name_or_id: &str) -> Result<bool> {
        let (_, created, _) = self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            match crate::storage::sqlite::init_sqlite_db_if_missing(
                layout,
                dek,
                crate::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
                cfg.limits.storage_quota_bytes,
            ) {
                Err(error) if error.code == ErrorCode::QuotaExceeded => {
                    tracing::warn!(sandbox_id = %layout.id, "workspace quota prevents default SQLite initialization");
                    Ok(false)
                }
                result => result,
            }
        })?;
        Ok(created)
    }

    pub fn db_query(
        &self,
        name_or_id: &str,
        db_path: &str,
        sql: &str,
        params: &serde_json::Value,
        max_rows: usize,
        timeout_ms: Option<u64>,
    ) -> Result<(String, crate::storage::sqlite::DbQueryOutput, Option<u64>)> {
        let span = tracing::debug_span!(
            "rsandbox.sqlite.query",
            sandbox_id = %name_or_id,
            db_path = %db_path,
            lease_epoch = self.owner_epoch
        );
        let _enter = span.enter();
        let res = self.with_sandbox_read(name_or_id, |layout, _cfg, dek| {
            crate::storage::sqlite::db_query(layout, dek, db_path, sql, params, max_rows, timeout_ms)
        });
        let outcome = if res.is_ok() { "ok" } else { "error" };
        metrics::counter!("rsandbox_sqlite_ops_total", "op" => "query", "outcome" => outcome)
            .increment(1);
        res
    }

    pub fn db_exec(
        &self,
        name_or_id: &str,
        db_path: &str,
        sql: Option<&str>,
        params: &serde_json::Value,
        statements: &[crate::storage::sqlite::SqliteStatementInput],
        timeout_ms: Option<u64>,
    ) -> Result<(String, crate::storage::sqlite::DbExecOutput, Option<u64>)> {
        let span = tracing::debug_span!(
            "rsandbox.sqlite.exec",
            sandbox_id = %name_or_id,
            db_path = %db_path,
            lease_epoch = self.owner_epoch
        );
        let _enter = span.enter();
        let res = self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            crate::storage::sqlite::db_exec(
                layout,
                dek,
                db_path,
                sql,
                params,
                statements,
                timeout_ms,
                cfg.limits.storage_quota_bytes,
            )
        });
        let outcome = if res.is_ok() { "ok" } else { "error" };
        metrics::counter!("rsandbox_sqlite_ops_total", "op" => "exec", "outcome" => outcome)
            .increment(1);
        res
    }

    pub fn db_schema(
        &self,
        name_or_id: &str,
        db_path: &str,
    ) -> Result<(String, crate::storage::sqlite::DbSchemaOutput, Option<u64>)> {
        let span = tracing::debug_span!(
            "rsandbox.sqlite.schema",
            sandbox_id = %name_or_id,
            db_path = %db_path,
            lease_epoch = self.owner_epoch
        );
        let _enter = span.enter();
        let res = self.with_sandbox_read(name_or_id, |layout, _cfg, dek| {
            crate::storage::sqlite::db_schema(layout, dek, db_path)
        });
        let outcome = if res.is_ok() { "ok" } else { "error" };
        metrics::counter!("rsandbox_sqlite_ops_total", "op" => "schema", "outcome" => outcome)
            .increment(1);
        res
    }

    pub fn keychain_set(
        &self,
        name_or_id: &str,
        db_path: &str,
        key: &str,
        value: &str,
    ) -> Result<(String, crate::storage::sqlite::KeychainMeta, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            let cipher = self.resolve_keychain_cipher_rw(layout, cfg, dek)?;
            crate::storage::sqlite::keychain_set(
                layout,
                dek,
                &cipher,
                db_path,
                key,
                value,
                cfg.limits.storage_quota_bytes,
            )
        })
    }

    pub fn keychain_get(
        &self,
        name_or_id: &str,
        db_path: &str,
        key: &str,
    ) -> Result<(String, Option<crate::storage::sqlite::KeychainEntry>, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, cfg, dek| {
            let Some(cipher) = self.resolve_keychain_cipher_ro(cfg, dek)? else {
                crate::config::validate_keychain_key(key)?;
                return Ok(None);
            };
            crate::storage::sqlite::keychain_get(layout, dek, &cipher, db_path, key)
        })
    }

    pub fn keychain_get_many(
        &self,
        name_or_id: &str,
        db_path: &str,
        keys: &[String],
    ) -> Result<(
        String,
        BTreeMap<String, crate::storage::sqlite::KeychainEntry>,
        Option<u64>,
    )> {
        self.with_sandbox_read(name_or_id, |layout, cfg, dek| {
            for k in keys {
                crate::config::validate_keychain_key(k)?;
            }
            let Some(cipher) = self.resolve_keychain_cipher_ro(cfg, dek)? else {
                return Ok(BTreeMap::new());
            };
            crate::storage::sqlite::keychain_get_many(layout, dek, &cipher, db_path, keys)
        })
    }

    pub fn keychain_list(
        &self,
        name_or_id: &str,
        db_path: &str,
    ) -> Result<(String, Vec<crate::storage::sqlite::KeychainMeta>, Option<u64>)> {
        self.with_sandbox_read(name_or_id, |layout, _cfg, dek| {
            crate::storage::sqlite::keychain_list(layout, dek, db_path)
        })
    }

    pub fn keychain_delete(
        &self,
        name_or_id: &str,
        db_path: &str,
        key: &str,
    ) -> Result<(String, bool, Option<u64>)> {
        let (layout, cfg, _lock) =
            self.resolve_and_hydrate_locked(name_or_id, LockMode::ExclusiveNonblock)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let deleted = crate::storage::sqlite::keychain_delete(
            &layout,
            dek.as_ref(),
            db_path,
            key,
            cfg.limits.storage_quota_bytes,
        )?;
        let rev = if deleted {
            self.auto_flush_if_enabled(&layout, dek.as_ref())?
        } else {
            SyncEngine::load_local_sync_state(&layout).map(|s| s.synced_revision)
        };
        Ok((layout.id, deleted, rev))
    }

    pub fn snapshot_create(
        &self,
        name_or_id: &str,
        snap_name: &str,
    ) -> Result<(String, SnapshotMeta, Option<u64>)> {
        let (layout, cfg, _lock) =
            self.resolve_and_hydrate_locked(name_or_id, LockMode::ExclusiveNonblock)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let meta = create_snapshot(
            &layout,
            snap_name,
            cfg.writable_rootfs,
            cfg.writable_rootfs && cfg.sync_rootfs_upper,
            self.store_ref(),
            dek.as_ref(),
        )?;
        let rev = SyncEngine::load_local_sync_state(&layout).map(|s| s.synced_revision);
        Ok((layout.id, meta, rev))
    }

    pub fn snapshot_list(&self, name_or_id: &str) -> Result<(String, Vec<SnapshotMeta>)> {
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = if layout.root.exists() {
            Some(SandboxLock::shared(&layout.lock_path())?)
        } else {
            None
        };
        let list = list_snapshots(&layout, self.store_ref())?;
        Ok((id, list))
    }

    pub fn snapshot_restore(
        &self,
        name_or_id: &str,
        snap_name: &str,
    ) -> Result<(String, SnapshotMeta, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            restore_snapshot(
                layout,
                snap_name,
                cfg.writable_rootfs,
                self.store_ref(),
                dek,
            )
        })
    }

    pub fn snapshot_rm(&self, name_or_id: &str, snap_name: &str) -> Result<String> {
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = if layout.root.exists() {
            Some(SandboxLock::exclusive_nonblock(&layout.lock_path(), &id)?)
        } else {
            None
        };
        remove_snapshot(&layout, snap_name, self.store_ref())?;
        Ok(id)
    }

    /// Reads persisted host-protected Per-CLI NetGateway allow/block events for a sandbox,
    /// returning up to `limit` newest events first.
    pub fn net_events_list(
        &self,
        name_or_id: &str,
        limit: usize,
        action_filter: Option<&str>,
    ) -> Result<(String, Vec<SandboxNetEventRecord>)> {
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = if layout.root.exists() {
            Some(SandboxLock::shared(&layout.lock_path())?)
        } else {
            None
        };
        let eff_limit = limit.clamp(1, 1000);
        let want_allowed = match action_filter.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("all") => None,
            Some("allow") | Some("allowed") => Some(true),
            Some("block") | Some("blocked") => Some(false),
            Some(other) => {
                return Err(SandboxError::invalid_arg(format!(
                    "invalid net-events action filter '{other}' (expected allow|block|all)"
                )));
            }
        };

        let mut all = Vec::new();
        let active_path = layout.net_events_path();
        let rotated_path = layout.root.join("net_events.jsonl.1");
        for path in [rotated_path, active_path] {
            if let Ok(raw) = fs::read_to_string(&path) {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(rec) = serde_json::from_str::<SandboxNetEventRecord>(trimmed) {
                        if let Some(flag) = want_allowed
                            && rec.allowed != flag
                        {
                            continue;
                        }
                        all.push(rec);
                    }
                }
            }
        }
        all.reverse();
        all.truncate(eff_limit);
        Ok((id, all))
    }

    pub fn reset(&self, name_or_id: &str) -> Result<(String, Option<u64>)> {
        let (id, (), rev) = self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            reset_sandbox_storage(layout)?;
            cfg.keychain_db = Some(String::new());
            layout.save_config(cfg)?;
            if let Some(d) = dek {
                save_encrypted_index(layout, d, &EncryptedWorkspaceIndex::default())?;
            }
            crate::storage::sqlite::init_sqlite_db_if_missing(
                layout,
                dek,
                crate::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
                cfg.limits.storage_quota_bytes,
            )?;
            Ok(())
        })?;
        Ok((id, rev))
    }

    pub fn sync_status(&self, name_or_id: &str) -> Result<SyncStatusReport> {
        let st = self.require_store()?;
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::shared(&layout.lock_path())?;
        let dek = self.try_unwrap_local_or_remote_dek(&layout, st)?;
        SyncEngine::status(&layout, st, dek.as_ref())
    }

    pub fn sync_push(&self, name_or_id: &str, force: bool) -> Result<SyncTransferSummary> {
        self.sync_push_with_fence(name_or_id, force, None)
    }

    pub fn sync_push_with_fence(
        &self,
        name_or_id: &str,
        force: bool,
        lease_epoch: Option<u64>,
    ) -> Result<SyncTransferSummary> {
        let st = self.require_store()?;
        let id = self
            .find_local_id_by_name_or_id(name_or_id)
            .ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::SandboxNotFound,
                    format!("sandbox '{name_or_id}' not found in local cache"),
                )
            })?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_nonblock(&layout.lock_path(), &id)?;
        let cfg = layout.load_config()?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let effective_epoch = lease_epoch.or(self.owner_epoch);
        SyncEngine::push_with_fence(&layout, st, force, dek.as_ref(), effective_epoch)
    }

    pub fn sync_pull(&self, name_or_id: &str, force: bool) -> Result<SyncTransferSummary> {
        let st = self.require_store()?;
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_blocking(&layout.lock_path())?;
        let res =
            SyncEngine::pull_if_needed(&self.ctx, &id, st, force, self.ctx.master_kek.as_ref())?;
        match res {
            Some(sum) => Ok(sum),
            None => Err(SandboxError::new(
                ErrorCode::SandboxNotFound,
                format!("sandbox '{name_or_id}' not found in remote object store"),
            )),
        }
    }

    pub fn sync_evict(&self, name_or_id: &str) -> Result<(String, u64)> {
        let st = self.require_store()?;
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_nonblock(&layout.lock_path(), &id)?;
        let alias = layout.load_config().ok().and_then(|c| c.name);
        let dek = self.try_unwrap_local_or_remote_dek(&layout, st)?;
        let rev = SyncEngine::evict_local_cache(&layout, st, dek.as_ref())?;
        if let Some(a) = alias
            && validate_identifier(&a, "sandbox alias").is_ok()
        {
            let alias_path = self.ctx.aliases_dir().join(a);
            if fs::read_to_string(&alias_path)
                .ok()
                .as_deref()
                .map(str::trim)
                == Some(id.as_str())
            {
                let _ = fs::remove_file(&alias_path);
            }
        }
        Ok((id, rev))
    }

    // ---------------- Internal Helpers ----------------

    fn with_sandbox_read<T, F>(
        &self,
        name_or_id: &str,
        op: F,
    ) -> Result<(String, T, Option<u64>)>
    where
        F: FnOnce(&SandboxLayout, &SandboxConfig, Option<&Dek>) -> Result<T>,
    {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(name_or_id, LockMode::Shared)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let res = op(&layout, &cfg, dek.as_ref())?;
        let rev = SyncEngine::load_local_sync_state(&layout).map(|s| s.synced_revision);
        Ok((layout.id, res, rev))
    }

    fn with_sandbox_write<T, F>(
        &self,
        name_or_id: &str,
        op: F,
    ) -> Result<(String, T, Option<u64>)>
    where
        F: FnOnce(&SandboxLayout, &mut SandboxConfig, Option<&Dek>) -> Result<T>,
    {
        let (layout, mut cfg, _lock) =
            self.resolve_and_hydrate_locked(name_or_id, LockMode::ExclusiveNonblock)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let res = op(&layout, &mut cfg, dek.as_ref())?;
        let rev = self.auto_flush_if_enabled(&layout, dek.as_ref())?;
        Ok((layout.id, res, rev))
    }

    fn unwrap_sandbox_dek(&self, cfg: &SandboxConfig) -> Result<Option<Dek>> {
        let Some(ref enc_cfg) = cfg.encryption else {
            return Ok(None);
        };
        let kek = self.ctx.master_kek.as_ref().ok_or_else(|| {
            SandboxError::new(
                ErrorCode::CryptoKeyRequired,
                format!(
                    "sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY",
                    cfg.id
                ),
            )
        })?;
        Ok(Some(Dek::unwrap(enc_cfg, kek, &cfg.id)?))
    }

    fn resolve_keychain_kek(&self) -> Result<Kek> {
        if let Some(ref kek) = self.ctx.master_kek {
            return Ok(kek.clone());
        }
        Kek::load_or_init_default(&self.ctx.home_dir.join(".keychain_master.key"))
    }

    fn resolve_keychain_cipher_ro(
        &self,
        cfg: &SandboxConfig,
        ws_dek: Option<&Dek>,
    ) -> Result<Option<KeychainCipher>> {
        if let Some(dek) = ws_dek {
            return Ok(Some(dek.derive_keychain_cipher(&cfg.id)?));
        }
        if let Some(ref kc_enc) = cfg.keychain_encryption {
            let kek = self.resolve_keychain_kek()?;
            let kc_dek = Dek::unwrap(kc_enc, &kek, &cfg.id)?;
            return Ok(Some(kc_dek.derive_keychain_cipher(&cfg.id)?));
        }
        Ok(None)
    }

    fn resolve_keychain_cipher_rw(
        &self,
        layout: &SandboxLayout,
        cfg: &mut SandboxConfig,
        ws_dek: Option<&Dek>,
    ) -> Result<KeychainCipher> {
        if let Some(cipher) = self.resolve_keychain_cipher_ro(cfg, ws_dek)? {
            return Ok(cipher);
        }
        let kek = self.resolve_keychain_kek()?;
        let kc_dek = Dek::generate()?;
        let wrapped = kc_dek.wrap(&kek, &cfg.id)?;
        cfg.keychain_encryption = Some(wrapped);
        layout.save_config(cfg)?;
        kc_dek.derive_keychain_cipher(&cfg.id)
    }

    fn try_unwrap_local_or_remote_dek(
        &self,
        layout: &SandboxLayout,
        store: &dyn ObjectStore,
    ) -> Result<Option<Dek>> {
        if let Ok(cfg) = layout.load_config() {
            return self.unwrap_sandbox_dek(&cfg);
        }
        if let Some(bytes) = store.get(&format!("sandboxes/{}/_meta/config.json", layout.id))? {
            let cfg: SandboxConfig = serde_json::from_slice(&bytes)?;
            return self.unwrap_sandbox_dek(&cfg);
        }
        Ok(None)
    }

    fn require_store(&self) -> Result<&dyn ObjectStore> {
        self.store_ref().ok_or_else(|| {
            SandboxError::invalid_arg(
                "no object storage configured: pass --store-url (or set RSANDBOX_STORE_URL)",
            )
        })
    }

    /// Resolves `name_or_id`, hydrates from remote object storage (if `SyncMode::Auto`) and runs
    /// any one-time schema migrations, returning `(SandboxLayout, SandboxLock)` with ZERO lock gap.
    /// Acquires `Shared` first when `mode == LockMode::Shared` so parallel reads/unencrypted execs
    /// never serialize on an exclusive lock when the local cache is already up-to-date.
    fn resolve_and_hydrate_locked(
        &self,
        name_or_id: &str,
        mode: LockMode,
    ) -> Result<(SandboxLayout, SandboxConfig, SandboxLock)> {
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let lock_path = layout.lock_path();

        let acquire_target = |m: LockMode| -> Result<SandboxLock> {
            match m {
                LockMode::Shared => SandboxLock::shared(&lock_path),
                LockMode::ExclusiveNonblock => SandboxLock::exclusive_nonblock(&lock_path, &id),
            }
        };

        let mut lock = acquire_target(mode)?;
        let mut holding_exclusive = matches!(mode, LockMode::ExclusiveNonblock);

        let needs_pull = if matches!(self.ctx.sync_mode, SyncMode::Auto)
            && let Some(st) = self.store_ref()
        {
            if !layout.config_path().is_file() {
                true
            } else if let Some(remote_manifest) = SyncEngine::fetch_remote_manifest(&id, st)? {
                SyncEngine::load_local_sync_state(&layout)
                    .is_none_or(|ls| ls.synced_revision < remote_manifest.revision)
            } else {
                false
            }
        } else {
            false
        };

        if needs_pull && let Some(st) = self.store_ref() {
            if !holding_exclusive {
                drop(lock);
                lock = SandboxLock::exclusive_blocking(&lock_path)?;
                holding_exclusive = true;
            }
            let _ = SyncEngine::pull_if_needed(
                &self.ctx,
                &id,
                st,
                false,
                self.ctx.master_kek.as_ref(),
            )?;
        }

        if !layout.config_path().is_file() {
            return Err(SandboxError::new(
                ErrorCode::SandboxNotFound,
                format!("sandbox '{name_or_id}' not found"),
            ));
        }

        let mut cfg = layout.load_config()?;
        if cfg.keychain_db.is_none() || cfg.image_digest.is_none() {
            if !holding_exclusive {
                drop(lock);
                lock = SandboxLock::exclusive_blocking(&lock_path)?;
                holding_exclusive = true;
                cfg = layout.load_config()?;
            }
            if cfg.image_digest.is_none() {
                let (digest, _) = ImageManager::resolve_generation(
                    &self.ctx,
                    &cfg.image,
                    None,
                    self.store_ref(),
                )?;
                cfg.image_digest = Some(digest);
                layout.save_config(&cfg)?;
            }
            if cfg.keychain_db.is_none() {
                let dek = self.unwrap_sandbox_dek(&cfg)?;
                crate::storage::sqlite::migrate_default_keychain(&layout, dek.as_ref(), &mut cfg)?;
            }
        }

        if matches!(mode, LockMode::Shared) && holding_exclusive {
            drop(lock);
            lock = SandboxLock::shared(&lock_path)?;
            if !layout.config_path().is_file() {
                return Err(SandboxError::new(
                    ErrorCode::SandboxNotFound,
                    format!("sandbox '{name_or_id}' not found"),
                ));
            }
            cfg = layout.load_config()?;
        }
        Ok((layout, cfg, lock))
    }

    fn auto_flush_if_enabled(
        &self,
        layout: &SandboxLayout,
        dek: Option<&Dek>,
    ) -> Result<Option<u64>> {
        if matches!(self.ctx.sync_mode, SyncMode::Auto)
            && let Some(st) = self.store_ref()
        {
            let epoch = match self.owner_epoch {
                Some(ep) => Some(ep),
                None => crate::telemetry::parse_owner_epoch_env()?,
            };
            let summary = SyncEngine::push_with_fence(layout, st, false, dek, epoch)?;
            return Ok(Some(summary.revision));
        }
        Ok(SyncEngine::load_local_sync_state(layout).map(|s| s.synced_revision))
    }

    fn effective_base_rootfs(
        &self,
        layout: &SandboxLayout,
        cfg: &SandboxConfig,
    ) -> Result<PathBuf> {
        let (_, base_rootfs) = ImageManager::resolve_generation(
            &self.ctx,
            &cfg.image,
            cfg.image_digest.as_deref(),
            self.store_ref(),
        )?;
        if let Some(allow_cmds) = &cfg.allow_cmds {
            if !layout.cmd_base_dir().is_dir() {
                // Serialize cold `cmd_base` materialization across concurrent `SandboxLock::shared`
                // execs so two callers never race swapping `cmd_base/`.
                let _cmd_lock = SandboxLock::exclusive_blocking(
                    &layout.root.join(".rsbx_cmd_base.lock"),
                )?;
                if !layout.cmd_base_dir().is_dir() {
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
            }
            Ok(layout.cmd_base_dir())
        } else {
            Ok(base_rootfs)
        }
    }

    fn find_local_id_by_name_or_id(&self, query: &str) -> Option<String> {
        validate_identifier(query, "sandbox identifier").ok()?;
        let sb_dir = self.ctx.sandboxes_dir();
        if !sb_dir.is_dir() {
            return None;
        }
        if sb_dir.join(query).join("config.json").is_file() {
            return Some(query.to_string());
        }
        let alias_file = self.ctx.aliases_dir().join(query);
        if let Ok(mapped_id) = fs::read_to_string(&alias_file) {
            let id = mapped_id.trim();
            if validate_identifier(id, "sandbox id").is_ok() {
                if sb_dir.join(id).join("config.json").is_file() {
                    return Some(id.to_string());
                }
                // Only prune an orphaned alias if we can acquire its sandbox lock non-blockingly
                // (never delete an alias belonging to a concurrent `create()` still in progress!).
                let cand_layout = SandboxLayout::new(&self.ctx, id);
                if let Ok(_guard) = SandboxLock::exclusive_nonblock(&cand_layout.lock_path(), id)
                    && !sb_dir.join(id).join("config.json").is_file()
                    && fs::read_to_string(&alias_file)
                        .ok()
                        .as_deref()
                        .map(str::trim)
                        == Some(id)
                {
                    let _ = fs::remove_file(&alias_file);
                }
            } else {
                let _ = fs::remove_file(&alias_file);
            }
        }
        for entry in fs::read_dir(&sb_dir).ok()?.flatten() {
            let cfg_path = entry.path().join("config.json");
            if let Ok(raw) = fs::read_to_string(&cfg_path)
                && let Ok(cfg) = serde_json::from_str::<SandboxConfig>(&raw)
                && cfg.name.as_deref() == Some(query)
                && validate_identifier(&cfg.id, "sandbox id").is_ok()
            {
                let _ = atomic_write_file(&alias_file, cfg.id.as_bytes(), None, false);
                return Some(cfg.id);
            }
        }
        None
    }

    fn resolve_id_any(&self, name_or_id: &str) -> Result<String> {
        validate_identifier(name_or_id, "sandbox identifier")?;
        if let Some(id) = self.find_local_id_by_name_or_id(name_or_id) {
            return Ok(id);
        }
        if let Some(st) = self.store_ref()
            && let Some(remote_id) = SyncEngine::resolve_remote_alias(name_or_id, st)?
        {
            validate_identifier(&remote_id, "remote sandbox id")?;
            return Ok(remote_id);
        }
        Err(SandboxError::new(
            ErrorCode::SandboxNotFound,
            format!("sandbox '{name_or_id}' not found"),
        ))
    }
}

fn is_nested_mount_path(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/');
    let b = b.trim_end_matches('/');
    (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/'))
        || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
}

pub(crate) fn is_forbidden_cli_bound_env_key(k: &str) -> bool {
    matches!(
        k,
        "LD_PRELOAD"
            | "LD_AUDIT"
            | "LD_LIBRARY_PATH"
            | "OPENSSL_CONF"
            | "OPENSSL_ENGINES"
            | "OPENSSL_MODULES"
            | "GCONV_PATH"
            | "LOCPATH"
            | "HOSTALIASES"
            | "BASH_ENV"
            | "ENV"
    ) || k.starts_with("LD_")
        || k.starts_with("DYLD_")
}

fn generate_sandbox_id() -> Result<String> {
    Ok(format!("sbx_{}", crate::crypto::random_token_hex(6)?))
}

fn parse_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in pairs {
        let (k, v) = item.split_once('=').ok_or_else(|| {
            SandboxError::invalid_arg(format!(
                "invalid --env '{item}': expected KEY=VALUE"
            ))
        })?;
        let key = k.trim();
        if key.is_empty() || key.contains('\0') || v.contains('\0') {
            return Err(SandboxError::invalid_arg(format!("invalid --env key in '{item}'")));
        }
        map.insert(key.to_string(), v.to_string());
    }
    Ok(map)
}

#[cfg(target_os = "linux")]
const MAX_NET_EVENTS_FILE_BYTES: u64 = 1024 * 1024;

#[cfg(target_os = "linux")]
fn append_sandbox_net_events(layout: &SandboxLayout, summary: &NetExecSummary) {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    if summary.events.is_empty() {
        return;
    }
    let path = layout.net_events_path();
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() >= MAX_NET_EVENTS_FILE_BYTES
    {
        let rotated = layout.root.join("net_events.jsonl.1");
        let _ = fs::rename(&path, &rotated);
    }
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
    else {
        return;
    };
    let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut buf = String::new();
    for ev in &summary.events {
        let rec = SandboxNetEventRecord {
            timestamp: ts.clone(),
            policy: summary.policy.clone(),
            caller_cli: ev.caller_cli.clone(),
            target: ev.target.clone(),
            allowed: ev.allowed,
            reason: ev.reason.clone(),
        };
        if let Ok(line) = serde_json::to_string(&rec) {
            buf.push_str(&line);
            buf.push('\n');
        }
    }
    let _ = file.write_all(buf.as_bytes());
}
