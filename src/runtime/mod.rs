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
use crate::crypto::{Dek, Kek, KeychainCipher, KeychainStoredValue, KeychainValueSource};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::bootstrap::build_filtered_command_rootfs_with_extra_dirs;
use crate::image::oci::{merge_safe_oci_env, safe_readonly_path_dirs};
use crate::image::sealed_cli::{install_host_elf_to_sealed_layer, materialize_and_seal_sandbox_cli, resolve_rootfs_parent_cli_path};
use crate::image::{ImageManager, force_remove_dir_all, validate_identifier};
use crate::runtime::net_gateway::{NetExecSummary, SandboxNetEventRecord};
use crate::storage::encrypted_ws::{
    EncryptedWorkspaceIndex, enc_fs_cp_in, enc_fs_cp_out, enc_fs_glob, enc_fs_grep, enc_fs_ls,
    enc_fs_mkdir, enc_fs_open_download, enc_fs_patch, enc_fs_read, enc_fs_rm, enc_fs_stat,
    enc_fs_write_with_opts, save_encrypted_index,
};
use crate::storage::fork::{ForkOptions, populate_fork_storage, resolve_fork_source};
use crate::storage::object_store::sync::{SyncEngine, SyncStatusReport, SyncTransferSummary};
use crate::storage::object_store::{ObjectStore, build_object_store};
use crate::storage::patch::{FsGlobOptions, FsGlobOutput, FsGrepOptions, FsGrepOutput, FsPatchOutput, FsPatchSpec};
use crate::storage::snapshot::{SnapshotMeta, create_snapshot, list_snapshots, remove_snapshot, reset_sandbox_storage, restore_snapshot};
use crate::storage::sqlite::{self, DEFAULT_SQLITE_DB_PATH, DbExecOutput, DbQueryOutput, DbSchemaOutput, KeychainEntry, KeychainMeta, SqliteStatementInput};
use crate::storage::{SandboxLayout, SandboxLock, atomic_write_file, fs_ops};
use chrono::Utc;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(target_os = "linux")]
const MAX_EXEC_STDIN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
enum LockMode { Shared, ExclusiveNonblock }

struct CreateRollbackGuard {
    root: Option<PathBuf>,
    alias_path: Option<PathBuf>,
    lock_path: Option<PathBuf>,
    remote_alias: Option<(String, String, Arc<dyn ObjectStore>)>,
}
impl CreateRollbackGuard {
    fn new(root: PathBuf) -> Self { Self { root: Some(root), alias_path: None, lock_path: None, remote_alias: None } }
    fn disarm(&mut self) { self.root = None; self.alias_path = None; self.lock_path = None; self.remote_alias = None; }
}
impl Drop for CreateRollbackGuard {
    fn drop(&mut self) {
        if let Some((alias, id, store)) = self.remote_alias.take() {
            let _ = SyncEngine::unregister_alias_if_owned(&alias, &id, store.as_ref());
        }
        if let Some(a) = self.alias_path.take() { let _ = fs::remove_file(a); }
        if let Some(r) = self.root.take() { let _ = force_remove_dir_all(&r); }
        if let Some(l) = self.lock_path.take() { let _ = fs::remove_file(l); }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxSummary {
    pub id: String, pub name: Option<String>, pub image: String, pub encrypted: bool,
    pub network_policy: NetworkPolicy, pub bound_cli_count: usize, pub local_cached: bool,
    pub sync_revision: Option<u64>, pub created_at: chrono::DateTime<Utc>,
}
impl SandboxSummary {
    fn from_cfg(cfg: &SandboxConfig, local_cached: bool, sync_revision: Option<u64>) -> Self {
        Self {
            id: cfg.id.clone(), name: cfg.name.clone(), image: cfg.image.clone(), encrypted: cfg.encryption.is_some(),
            network_policy: cfg.network_policy, bound_cli_count: cfg.cli_net_bindings.len(), local_cached, sync_revision, created_at: cfg.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxInspection {
    pub config: SandboxConfig, pub writable_usage_bytes: u64, pub quota_bytes: u64,
    pub local_cached: bool, pub sync_revision: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxCliInfo {
    pub name: String, pub path: String, pub net_bound: bool,
    #[serde(skip_serializing_if = "Option::is_none")] pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")] pub allowed_targets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub max_net_bytes: Option<u64>,
}
impl SandboxCliInfo {
    fn from_binding(name: String, path: String, binding: Option<&CliNetBinding>) -> Self {
        match binding {
            Some(b) => Self {
                name, path, net_bound: true, sha256: Some(b.sha256.clone()),
                allowed_targets: b.rules.iter().map(|r| r.raw.clone()).collect(), max_net_bytes: Some(b.limits.max_bytes),
            },
            None => Self { name, path, net_bound: false, sha256: None, allowed_targets: Vec::new(), max_net_bytes: None },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecResultData {
    pub exit_code: Option<i32>, pub signal: Option<i32>, pub timed_out: bool,
    #[serde(default)] pub oom_killed: bool, pub duration_ms: u64,
    pub stdout: String, pub stderr: String, pub stdout_truncated: bool, pub stderr_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")] pub net: Option<NetExecSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub resource_usage: Option<ExecResourceUsage>,
}

pub struct FsDownloadHandle {
    pub path: String,
    pub size: u64,
    reader: Box<dyn std::io::Read + Send>,
}

impl std::io::Read for FsDownloadHandle {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader.read(buf)
    }
}

pub struct SandboxManager {
    pub ctx: AppContext,
    pub store: Option<Arc<dyn ObjectStore>>,
    pub owner_epoch: Option<u64>,
    pub secret_resolver: Option<Arc<crate::secret::SecretResolver>>,
}

macro_rules! dispatch_fs_read {
    ($self:expr, $id:expr, $enc:expr, $plain:expr $(, $arg:expr)*) => {
        $self.with_sandbox_read($id, |layout, _cfg, dek| match dek { Some(d) => $enc(layout, d $(, $arg)*), None => $plain(layout $(, $arg)*) })
    };
}
macro_rules! dispatch_fs_write {
    ($self:expr, $id:expr, $enc:expr, $plain:expr $(, $arg:expr)*) => {
        $self.with_sandbox_write($id, |layout, _cfg, dek| match dek { Some(d) => $enc(layout, d $(, $arg)*), None => $plain(layout $(, $arg)*) })
    };
}

fn make_cli_binding(
    cli_path: String, sha256: String, verify_argv0: Option<String>, rules: Vec<NetRule>,
    max_connections: usize, max_bytes: u64, allow_private_ips: bool,
) -> CliNetBinding {
    CliNetBinding { cli_path, sha256, verify_argv0, rules, limits: NetworkLimits { max_connections, max_bytes, connect_timeout_ms: 5_000, allow_private_ips } }
}

fn build_create_limits(args: &CreateArgs) -> Result<ResourceLimits> {
    let limits = if let Some(json) = &args.limits_json {
        serde_json::from_str::<ResourceLimits>(json).map_err(|e| SandboxError::invalid_arg(format!("invalid --limits-json: {e}")))?
    } else {
        let mut l = ResourceLimits { storage_quota_bytes: args.quota_mb.saturating_mul(1024 * 1024), timeout_ms: args.timeout_ms, cgroup_mode: args.cgroup_mode, ..Default::default() };
        if let Some(mb) = args.memory_mb { l.memory_limit_bytes = Some(mb.saturating_mul(1024 * 1024)); }
        if let Some(mb) = args.memory_high_mb { l.memory_high_bytes = Some(mb.saturating_mul(1024 * 1024)); }
        if let Some(mb) = args.memory_swap_mb { l.memory_swap_max_bytes = Some(mb.saturating_mul(1024 * 1024)); }
        if let Some(mb) = args.address_space_mb { l.address_space_limit_bytes = Some(mb.saturating_mul(1024 * 1024)); }
        if let Some(cores) = args.cpu_cores { l.cpu_quota_us = Some(cpu_cores_to_quota_us(cores, l.cpu_period_us)?); }
        if let Some(weight) = args.cpu_weight { l.cpu_weight = Some(weight); }
        if let Some(pids) = args.pids_max { l.pids_max = (pids != 0).then_some(pids); }
        l
    };
    limits.validate()?;
    Ok(limits)
}

fn parse_data_mounts(raw_mounts: &[String], has_dek: bool) -> Result<Vec<DataMountSpec>> {
    let (mut mounts, mut seen) = (Vec::with_capacity(raw_mounts.len()), BTreeSet::new());
    for raw in raw_mounts {
        let parsed = DataMountSpec::parse(raw)?;
        if !parsed.host_source.is_dir() { return Err(SandboxError::not_found(format!("data mount host source '{}' does not exist or is not a directory", parsed.host_source.display()))); }
        if parsed.encrypted && !has_dek { return Err(SandboxError::crypto_key(format!("encrypted mount '{}' requires an --encrypted sandbox with master KEK", parsed.target))); }
        if !seen.insert(parsed.target.clone()) { return Err(SandboxError::invalid_arg(format!("duplicate data mount target '{}'", parsed.target))); }
        if let Some(ex) = mounts.iter().find(|e: &&DataMountSpec| is_nested_mount_path(&e.target, &parsed.target)) {
            return Err(SandboxError::invalid_arg(format!("overlapping data mount targets '{}' and '{}'", ex.target, parsed.target)));
        }
        mounts.push(parsed);
    }
    Ok(mounts)
}

impl SandboxManager {
    pub fn new(ctx: AppContext) -> Result<Self> {
        let store = ctx.object_store_cfg.as_ref().map(build_object_store).transpose()?.map(Arc::from);
        Ok(Self { ctx, store, owner_epoch: None, secret_resolver: None })
    }
    pub fn with_store(ctx: AppContext, store: Option<Arc<dyn ObjectStore>>) -> Self {
        Self { ctx, store, owner_epoch: None, secret_resolver: None }
    }
    pub fn with_owner_epoch(mut self, epoch: Option<u64>) -> Self { self.owner_epoch = epoch; self }
    pub fn with_secret_resolver(mut self, resolver: Option<Arc<crate::secret::SecretResolver>>) -> Self {
        self.secret_resolver = resolver;
        self
    }
    pub fn store_ref(&self) -> Option<&dyn ObjectStore> { self.store.as_deref() }

    fn check_alias_available(&self, alias: &str) -> Result<()> {
        validate_identifier(alias, "sandbox alias")?;
        if self.find_local_id_by_name_or_id(alias).is_some() { return Err(SandboxError::sbx_exists(format!("sandbox with alias '{alias}' already exists locally"))); }
        if let Some(st) = self.store_ref() && (SyncEngine::read_remote_alias_owner(alias, st)?.is_some() || SyncEngine::resolve_remote_alias(alias, st)?.is_some()) {
            return Err(SandboxError::sbx_exists(format!("sandbox with alias '{alias}' already exists in remote object store")));
        }
        Ok(())
    }

    fn reserve_remote_alias(&self, alias: &str, id: &str, rollback: &mut CreateRollbackGuard) -> Result<()> {
        if let Some(ref st) = self.store {
            SyncEngine::reserve_pending_alias(alias, id, st.as_ref())?;
            rollback.remote_alias = Some((alias.to_string(), id.to_string(), Arc::clone(st)));
        }
        Ok(())
    }

    fn commit_remote_alias(&self, alias: &str, id: &str) -> Result<()> {
        if let Some(ref st) = self.store {
            SyncEngine::register_alias(alias, id, st.as_ref())?;
        }
        Ok(())
    }

    fn reserve_local_alias(&self, alias: &str, id: &str, rollback: &mut CreateRollbackGuard) -> Result<()> {
        fs::create_dir_all(self.ctx.aliases_dir())?;
        let alias_path = self.ctx.aliases_dir().join(alias);
        match fs::OpenOptions::new().create_new(true).write(true).open(&alias_path) {
            Ok(mut f) => { f.write_all(id.as_bytes())?; rollback.alias_path = Some(alias_path); Ok(()) }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(SandboxError::sbx_exists(format!("sandbox with alias '{alias}' already exists locally"))),
            Err(e) => Err(e.into()),
        }
    }

    fn remove_local_alias_if_owned(&self, alias: Option<&str>, id: &str) {
        if let Some(a) = alias && validate_identifier(a, "sandbox alias").is_ok() {
            let p = self.ctx.aliases_dir().join(a);
            if fs::read_to_string(&p).ok().as_deref().map(str::trim) == Some(id) { let _ = fs::remove_file(&p); }
        }
    }

    fn generate_encrypted_dek(&self, id: &str, action: &str) -> Result<(EncryptionConfig, Dek)> {
        let kek = self.ctx.master_kek.as_ref().ok_or_else(|| SandboxError::crypto_key(format!("{action} an --encrypted sandbox requires --key-file or RSANDBOX_MASTER_KEY")))?;
        let dek = Dek::generate()?;
        Ok((dek.wrap(kek, id)?, dek))
    }

    pub fn create(&self, args: &CreateArgs) -> Result<(SandboxConfig, Option<u64>)> {
        let (limits, env_map) = (build_create_limits(args)?, parse_env_pairs(&args.env)?);
        let parsed_cli_net_specs: Vec<_> = args.bind_cli_net.iter().map(|s| parse_inline_cli_net_spec(s)).collect::<Result<_>>()?;
        if let Some(alias) = &args.name { self.check_alias_available(alias)?; }

        let id = generate_sandbox_id()?;
        let (encryption_cfg, created_dek) = if args.encrypted { let (ec, d) = self.generate_encrypted_dek(&id, "creating")?; (Some(ec), Some(d)) } else { (None, None) };
        let (image_digest, base_rootfs) = ImageManager::resolve_generation(&self.ctx, &args.image, None, self.store_ref())?;
        let env_map = match ImageManager::load_manifest(&self.ctx, &args.image, Some(&image_digest), self.store_ref())? {
            Some(m) if !m.default_env.is_empty() => merge_safe_oci_env(&m.default_env, env_map),
            _ => env_map,
        };
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_blocking(&layout.lock_path())?;
        let mut rollback = CreateRollbackGuard::new(layout.root.clone());

        if let Some(alias) = &args.name {
            self.reserve_local_alias(alias, &id, &mut rollback)?;
        }
        layout.ensure_dirs()?;
        if let Some(ref dek) = created_dek { save_encrypted_index(&layout, dek, &EncryptedWorkspaceIndex::default())?; }

        let effective_base = if let Some(allow_cmds) = &args.allow_cmds {
            let extra_dirs = env_map.get("PATH").map(|p| safe_readonly_path_dirs(p)).unwrap_or_default();
            build_filtered_command_rootfs_with_extra_dirs(&base_rootfs, allow_cmds, &extra_dirs, &layout.cmd_base_dir())?;
            layout.cmd_base_dir()
        } else { base_rootfs };

        let mut cli_bindings = BTreeMap::new();
        for (cli_path, rules) in parsed_cli_net_specs {
            let sealed = materialize_and_seal_sandbox_cli(&layout.sealed_bins_dir(), &effective_base, &cli_path)?;
            cli_bindings.insert(sealed.cli_path.clone(), make_cli_binding(sealed.cli_path, sealed.sha256, sealed.verify_argv0, rules, 16, args.max_net_mb.saturating_mul(1024 * 1024), args.allow_private_net));
        }

        let network_policy = if !cli_bindings.is_empty() { NetworkPolicy::CliBound } else { args.net.unwrap_or(NetworkPolicy::Isolated) };
        let cfg = SandboxConfig {
            id: id.clone(), name: args.name.clone(), image: args.image.clone(), image_digest: Some(image_digest), created_at: Utc::now(),
            writable_rootfs: args.writable_rootfs, sync_rootfs_upper: args.sync_rootfs_upper, sync_sealed_bins: args.sync_sealed_bins,
            storage_driver: args.storage_driver, allow_cmds: args.allow_cmds.clone(), env: env_map, limits, network_policy,
            cli_net_bindings: cli_bindings, encryption: encryption_cfg, keychain_encryption: None, keychain_db: Some(String::new()),
        };
        layout.save_config(&cfg)?;
        sqlite::init_sqlite_db_if_missing(&layout, created_dek.as_ref(), DEFAULT_SQLITE_DB_PATH, cfg.limits.storage_quota_bytes)?;
        if let Some(alias) = &args.name {
            self.reserve_remote_alias(alias, &id, &mut rollback)?;
        }
        let rev = self.auto_flush_if_enabled(&layout, created_dek.as_ref())?;
        if let Some(alias) = &args.name && rev.is_none() {
            // In manual sync mode, commit the remote alias once local sandbox creation succeeds
            // so it is never reclaimed as an abandoned mid-creation pending claim after 60s.
            self.commit_remote_alias(alias, &id)?;
        }
        rollback.disarm();
        Ok((cfg, rev))
    }

    pub fn fork(&self, source_name_or_id: &str, opts: &ForkOptions) -> Result<(SandboxConfig, Option<u64>)> {
        let lock_mode = if opts.from_snapshot.is_none() { LockMode::ExclusiveNonblock } else { LockMode::Shared };
        let (parent_layout, parent_cfg, _parent_lock) = self.resolve_and_hydrate_locked(source_name_or_id, lock_mode)?;
        let mut limits = parent_cfg.limits.clone();
        if let Some(q) = opts.quota_bytes_override { limits.storage_quota_bytes = q; }
        limits.validate()?;
        if let Some(alias) = &opts.name { self.check_alias_available(alias)?; }

        let (parent_dek, child_id) = (self.unwrap_sandbox_dek(&parent_cfg)?, generate_sandbox_id()?);
        let (child_enc_cfg, child_dek) = if parent_cfg.encryption.is_some() { let (ec, d) = self.generate_encrypted_dek(&child_id, "forking")?; (Some(ec), Some(d)) } else { (None, None) };
        let source = resolve_fork_source(&parent_layout, opts.from_snapshot.as_deref(), self.store_ref(), parent_dek.as_ref())?;
        if limits.storage_quota_bytes > 0 && opts.from_snapshot.is_none() {
            let src_usage = parent_layout.writable_usage_bytes_with_cfg(Some(&parent_cfg));
            if src_usage > limits.storage_quota_bytes {
                return Err(SandboxError::quota(format!("source sandbox usage ({src_usage} bytes) exceeds target fork storage quota ({} bytes)", limits.storage_quota_bytes)));
            }
        }
        if opts.from_snapshot.is_none() && parent_dek.is_none() && source.workspace_dir.is_dir() {
            sqlite::checkpoint_sqlite_wals_in_dir(&source.workspace_dir);
        }

        let child_layout = SandboxLayout::new(&self.ctx, &child_id);
        // Declare rollback guard BEFORE `_child_lock` so lock drops before `.locks/<id>.lock` cleanup.
        let mut rollback = CreateRollbackGuard::new(child_layout.root.clone());
        rollback.lock_path = Some(child_layout.lock_path());
        let _child_lock = SandboxLock::exclusive_blocking(&child_layout.lock_path())?;

        if let Some(alias) = &opts.name {
            self.reserve_local_alias(alias, &child_id, &mut rollback)?;
        }
        child_layout.ensure_dirs()?;
        populate_fork_storage(&parent_layout, &source, parent_cfg.writable_rootfs, parent_dek.as_ref(), &child_layout, child_dek.as_ref())?;

        let mut child_cfg = SandboxConfig {
            id: child_id.clone(), name: opts.name.clone(), image: parent_cfg.image.clone(), image_digest: parent_cfg.image_digest.clone(),
            created_at: Utc::now(), writable_rootfs: parent_cfg.writable_rootfs, sync_rootfs_upper: parent_cfg.sync_rootfs_upper,
            sync_sealed_bins: parent_cfg.sync_sealed_bins, storage_driver: parent_cfg.storage_driver, allow_cmds: parent_cfg.allow_cmds.clone(),
            env: parent_cfg.env.clone(), limits, network_policy: parent_cfg.network_policy, cli_net_bindings: parent_cfg.cli_net_bindings.clone(),
            encryption: child_enc_cfg, keychain_encryption: None, keychain_db: Some(String::new()),
        };
        let child_usage = child_layout.writable_usage_bytes_with_cfg(Some(&child_cfg));
        if child_cfg.limits.storage_quota_bytes > 0 && child_usage > child_cfg.limits.storage_quota_bytes {
            return Err(SandboxError::quota(format!("forked sandbox usage ({child_usage} bytes) exceeds storage quota ({} bytes)", child_cfg.limits.storage_quota_bytes)));
        }
        child_layout.save_config(&child_cfg)?;

        if opts.copy_keychain && let Some(parent_cipher) = self.resolve_keychain_cipher_ro(&parent_cfg, parent_dek.as_ref())? {
            let entries = if opts.from_snapshot.is_some() {
                match source.snapshot_keychain_b64.as_deref() {
                    Some(b64) if !b64.is_empty() => sqlite::keychain_load_all_decrypted_from_metadata_b64(&parent_layout, parent_dek.as_ref(), &parent_cipher, b64)?,
                    _ => BTreeMap::new(),
                }
            } else { sqlite::keychain_load_all_decrypted(&parent_layout, parent_dek.as_ref(), &parent_cipher, DEFAULT_SQLITE_DB_PATH)? };
            if !entries.is_empty() {
                let child_cipher = self.resolve_keychain_cipher_rw(&child_layout, &mut child_cfg, child_dek.as_ref())?;
                let batch: Vec<(&str, KeychainStoredValue)> = entries
                    .iter()
                    .map(|(k, e)| {
                        let stored = match (e.source, e.vault_ref.as_ref()) {
                            (Some(KeychainValueSource::Vault), Some(uri)) => KeychainStoredValue::VaultRef(uri.clone()),
                            _ => KeychainStoredValue::Literal(zeroize::Zeroizing::new(e.value.clone())),
                        };
                        (k.as_str(), stored)
                    })
                    .collect();
                sqlite::keychain_set_stored_many(&child_layout, child_dek.as_ref(), &child_cipher, DEFAULT_SQLITE_DB_PATH, &batch, child_cfg.limits.storage_quota_bytes)?;
                child_cfg = child_layout.load_config()?;
            }
        }
        match sqlite::init_sqlite_db_if_missing(&child_layout, child_dek.as_ref(), DEFAULT_SQLITE_DB_PATH, child_cfg.limits.storage_quota_bytes) {
            Err(e) if e.code == ErrorCode::QuotaExceeded => {}
            other => { other?; }
        }
        if let Some(alias) = &opts.name {
            self.reserve_remote_alias(alias, &child_id, &mut rollback)?;
        }
        let rev = self.auto_flush_if_enabled(&child_layout, child_dek.as_ref())?;
        if let Some(alias) = &opts.name && rev.is_none() {
            self.commit_remote_alias(alias, &child_id)?;
        }
        rollback.disarm();
        Ok((child_cfg, rev))
    }

    pub fn key_rotate(&self, name_or_id: &str, new_key_file: &Path) -> Result<(String, EncryptionConfig, Option<u64>)> {
        let new_kek = Kek::load_from_sources(Some(new_key_file), None)?
            .ok_or_else(|| SandboxError::crypto_key("new master key file is empty"))?;
        self.key_rotate_with_kek(name_or_id, &new_kek)
    }

    pub fn key_rotate_with_kek(&self, name_or_id: &str, new_kek: &Kek) -> Result<(String, EncryptionConfig, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            if cfg.encryption.is_none() && cfg.keychain_encryption.is_none() {
                return Err(SandboxError::invalid_arg(format!("sandbox '{}' has neither --encrypted storage nor keychain encryption to rotate", cfg.id)));
            }
            let mut rotated_cfg = None;
            if let Some(d) = dek {
                let new_enc = d.wrap(new_kek, &cfg.id)?;
                cfg.encryption = Some(new_enc.clone());
                rotated_cfg = Some(new_enc);
            }
            if let Some(ref kc_enc) = cfg.keychain_encryption {
                let new_kc = Dek::unwrap(kc_enc, &self.resolve_keychain_kek()?, &cfg.id)?.wrap(new_kek, &cfg.id)?;
                cfg.keychain_encryption = Some(new_kc.clone());
                rotated_cfg.get_or_insert(new_kc);
            }
            layout.save_config(cfg)?;
            Ok(rotated_cfg.unwrap())
        })
    }

    pub fn list(&self, include_remote: bool) -> Result<Vec<SandboxSummary>> {
        let (mut by_id, sb_dir) = (BTreeMap::new(), self.ctx.sandboxes_dir());
        if sb_dir.is_dir() {
            for entry in fs::read_dir(&sb_dir)? {
                let cfg_path = entry?.path().join("config.json");
                if cfg_path.is_file() && let Ok(raw) = fs::read_to_string(&cfg_path) && let Ok(cfg) = serde_json::from_str::<SandboxConfig>(&raw) {
                    let rev = SyncEngine::load_local_sync_revision(&SandboxLayout::new(&self.ctx, &cfg.id));
                    by_id.insert(cfg.id.clone(), SandboxSummary::from_cfg(&cfg, true, rev));
                }
            }
        }
        if include_remote && let Some(st) = self.store_ref() {
            for (cfg, rev) in SyncEngine::list_remote_configs_with_revision(st)? {
                by_id.entry(cfg.id.clone()).or_insert_with(|| SandboxSummary::from_cfg(&cfg, false, Some(rev)));
            }
        }
        let mut list: Vec<_> = by_id.into_values().collect();
        list.sort_by_key(|a| a.created_at);
        Ok(list)
    }

    pub fn inspect(&self, name_or_id: &str) -> Result<SandboxInspection> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(name_or_id, LockMode::Shared)?;
        let writable_usage_bytes = layout.writable_usage_bytes_with_cfg(Some(&cfg));
        Ok(SandboxInspection { quota_bytes: cfg.limits.storage_quota_bytes, config: cfg, writable_usage_bytes, local_cached: true, sync_revision: SyncEngine::load_local_sync_revision(&layout) })
    }

    pub fn destroy(&self, name_or_id: &str, keep_remote: bool) -> Result<String> {
        let id = match self.resolve_id_any(name_or_id) {
            Ok(id) => id,
            Err(e) if e.code == ErrorCode::SandboxNotFound && !keep_remote => {
                if let Some(st) = self.store_ref()
                    && let Some(orphan_id) = SyncEngine::read_remote_alias_raw_owner(name_or_id, st)?
                {
                    SyncEngine::delete_remote_sandbox(&orphan_id, Some(name_or_id), st)?;
                    self.remove_local_alias_if_owned(Some(name_or_id), &orphan_id);
                    return Ok(orphan_id);
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let (layout, mut alias) = (SandboxLayout::new(&self.ctx, &id), None);
        if layout.root.exists() {
            let _lock = SandboxLock::exclusive_nonblock(&layout.lock_path(), &id)?;
            alias = layout.load_config().ok().and_then(|c| c.name);
            if alias.is_none() && id != name_or_id { alias = Some(name_or_id.to_string()); }
            self.remove_local_alias_if_owned(alias.as_deref(), &id);
            force_remove_dir_all(&layout.root)?;
            let _ = fs::remove_file(layout.lock_path());
        }
        if !keep_remote && let Some(st) = self.store_ref() {
            if alias.is_none() && let Ok(Some(bytes)) = st.get(&format!("sandboxes/{id}/_meta/config.json")) && let Ok(cfg) = serde_json::from_slice::<SandboxConfig>(&bytes) {
                alias = cfg.name;
            }
            if alias.is_none() && id != name_or_id { alias = Some(name_or_id.to_string()); }
            SyncEngine::delete_remote_sandbox(&id, alias.as_deref(), st)?;
        }
        Ok(id)
    }

    pub fn cli_list(&self, name_or_id: &str) -> Result<(String, Vec<SandboxCliInfo>)> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(name_or_id, LockMode::Shared)?;
        let effective_base = self.effective_base_rootfs(&layout, &cfg)?;
        let extra_dirs = cfg.env.get("PATH").map(|p| safe_readonly_path_dirs(p)).unwrap_or_default();
        let scanned = ImageManager::scan_commands_with_extra_dirs(&[layout.sealed_bins_dir(), effective_base], &extra_dirs);
        let (mut infos, mut seen) = (Vec::with_capacity(scanned.len() + cfg.cli_net_bindings.len()), BTreeSet::new());
        for (name, path) in scanned {
            seen.insert(path.clone());
            infos.push(SandboxCliInfo::from_binding(name, path.clone(), cfg.cli_net_bindings.get(&path)));
        }
        for (path, binding) in &cfg.cli_net_bindings {
            if seen.insert(path.clone()) {
                let name = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or(path).to_string();
                infos.push(SandboxCliInfo::from_binding(name, path.clone(), Some(binding)));
            }
        }
        infos.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
        Ok((cfg.id, infos))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cli_install(
        &self, name_or_id: &str, host_binary: &Path, dest_path: Option<&str>, allow_net: &[String],
        max_net_mb: u64, max_conns: usize, allow_private_net: bool,
    ) -> Result<(String, SandboxCliInfo, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, _dek| {
            let effective_base = self.effective_base_rootfs(layout, cfg)?;
            let rules: Vec<NetRule> = allow_net.iter().map(|r| NetRule::parse(r)).collect::<Result<_>>()?;
            let sealed = install_host_elf_to_sealed_layer(&layout.sealed_bins_dir(), &effective_base, host_binary, dest_path)?;
            let cmd_name = Path::new(&sealed.cli_path).file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
            if let Some(ref mut allow_list) = cfg.allow_cmds && !cmd_name.is_empty() && !allow_list.contains(&cmd_name) { allow_list.push(cmd_name.clone()); }
            let (net_bound, max_bytes) = (!rules.is_empty(), max_net_mb.saturating_mul(1024 * 1024));
            if net_bound {
                cfg.cli_net_bindings.insert(sealed.cli_path.clone(), make_cli_binding(sealed.cli_path.clone(), sealed.sha256.clone(), None, rules.clone(), max_conns, max_bytes, allow_private_net));
                cfg.network_policy = NetworkPolicy::CliBound;
            } else {
                cfg.cli_net_bindings.remove(&sealed.cli_path);
                if cfg.cli_net_bindings.is_empty() && matches!(cfg.network_policy, NetworkPolicy::CliBound) { cfg.network_policy = NetworkPolicy::Isolated; }
            }
            layout.save_config(cfg)?;
            Ok(SandboxCliInfo {
                name: cmd_name, path: sealed.cli_path, net_bound, sha256: Some(sealed.sha256),
                allowed_targets: rules.iter().map(|r| r.raw.clone()).collect(), max_net_bytes: net_bound.then_some(max_bytes),
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cli_bind_net(
        &self, name_or_id: &str, raw_cli_path: &str, allow_rules: &[String], max_net_mb: Option<u64>,
        max_net_bytes: Option<u64>, max_conns: usize, allow_private_net: bool,
    ) -> Result<(String, CliNetBinding, Option<u64>)> {
        self.with_sandbox_write(name_or_id, |layout, cfg, _dek| {
            let parsed_rules: Vec<NetRule> = allow_rules.iter().flat_map(|r| r.split(';')).filter(|s| !s.trim().is_empty()).map(NetRule::parse).collect::<Result<_>>()?;
            if parsed_rules.is_empty() { return Err(SandboxError::invalid_arg("at least one --allow rule is required")); }
            let effective_base = self.effective_base_rootfs(layout, cfg)?;
            let sealed = materialize_and_seal_sandbox_cli(&layout.sealed_bins_dir(), &effective_base, raw_cli_path)?;
            let byte_cap = max_net_bytes.or_else(|| max_net_mb.map(|mb| mb.saturating_mul(1024 * 1024))).unwrap_or(64 * 1024 * 1024);
            let binding = make_cli_binding(sealed.cli_path.clone(), sealed.sha256, sealed.verify_argv0, parsed_rules, max_conns, byte_cap, allow_private_net);
            cfg.cli_net_bindings.insert(sealed.cli_path, binding.clone());
            cfg.network_policy = NetworkPolicy::CliBound;
            layout.save_config(cfg)?;
            Ok(binding)
        })
    }

    pub fn cli_revoke_net(&self, name_or_id: &str, raw_cli_path: &str, specific_rules: &[String]) -> Result<(String, Option<u64>)> {
        let (id, (), rev) = self.with_sandbox_write(name_or_id, |layout, cfg, _dek| {
            let mut cli_path = normalize_sandbox_abs_path(raw_cli_path)?;
            if !cfg.cli_net_bindings.contains_key(&cli_path)
                && let Ok(base) = self.effective_base_rootfs(layout, cfg)
                && let Ok(resolved) = resolve_rootfs_parent_cli_path(&base, &cli_path)
                && cfg.cli_net_bindings.contains_key(&resolved)
            { cli_path = resolved; }
            if specific_rules.is_empty() {
                cfg.cli_net_bindings.remove(&cli_path);
            } else if let Some(binding) = cfg.cli_net_bindings.get_mut(&cli_path) {
                let mut revoke_set = BTreeSet::new();
                for raw in specific_rules {
                    let trimmed = raw.trim();
                    revoke_set.insert(trimmed.to_string());
                    if let Ok(parsed) = NetRule::parse(trimmed) { revoke_set.insert(parsed.raw); }
                }
                binding.rules.retain(|r| !revoke_set.contains(&r.raw));
                if binding.rules.is_empty() { cfg.cli_net_bindings.remove(&cli_path); }
            }
            if cfg.cli_net_bindings.is_empty() && matches!(cfg.network_policy, NetworkPolicy::CliBound) { cfg.network_policy = NetworkPolicy::Isolated; }
            layout.save_config(cfg)?;
            Ok(())
        })?;
        Ok((id, rev))
    }

    pub fn exec(&self, args: &ExecArgs) -> Result<(String, ExecResultData, Option<u64>)> {
        let stdin_sources = usize::from(args.stdin.is_some()) + usize::from(args.stdin_file.is_some()) + usize::from(args.pass_stdin);
        if stdin_sources > 1 { return Err(SandboxError::invalid_arg("exec accepts at most one of --stdin, --stdin-file, or --pass-stdin")); }
        if (args.tty || args.interactive) && (stdin_sources > 0 || args.stream_stdio) {
            return Err(SandboxError::invalid_arg("--tty/--interactive cannot be combined with --stdin, --stdin-file, --pass-stdin, or --stream-stdio"));
        }

        let (layout, mut cfg, shared_lock) = self.resolve_and_hydrate_locked(&args.sandbox, LockMode::Shared)?;
        if let (Some(ctrl_fd), Some(kc_fd)) = (args.sync_ctrl_fd, args.keychain_fd) && ctrl_fd == kc_fd {
            return Err(SandboxError::invalid_arg(format!(
                "--sync-ctrl-fd and --keychain-fd cannot reference the same file descriptor ({ctrl_fd})"
            )));
        }
        let worker_managed = match args.sync_ctrl_fd {
            Some(fd) if fd > 2 && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 => true,
            Some(fd) => return Err(SandboxError::invalid_arg(format!("invalid --sync-ctrl-fd {fd}: must be an open file descriptor > 2"))),
            None => false,
        };
        let (exec_lock, is_exclusive) = if worker_managed {
            drop(shared_lock); (None, false)
        } else if cfg.encryption.is_some() || cfg.writable_rootfs {
            drop(shared_lock);
            let excl = SandboxLock::exclusive_nonblock(&layout.lock_path(), &layout.id)?;
            cfg = layout.load_config()?;
            (Some(excl), true)
        } else { (Some(shared_lock), false) };

        let (dek, effective_base, extra_env) = (self.unwrap_sandbox_dek(&cfg)?, self.effective_base_rootfs(&layout, &cfg)?, parse_env_pairs(&args.env)?);
        let data_mounts = parse_data_mounts(&args.mounts, dek.is_some())?;
        if !cfg.cli_net_bindings.is_empty()
            && let Some(k) = cfg.env.keys().chain(extra_env.keys()).find(|k| is_forbidden_cli_bound_env_key(k))
        {
            return Err(SandboxError::cli_tampered(format!("setting '{k}' via env is forbidden when per-CLI network bindings are active")));
        }

        let raw_timeout = args.timeout_ms.unwrap_or(cfg.limits.timeout_ms);
        let timeout_ms = if raw_timeout == 0 && (args.interactive || args.sync_ctrl_fd.is_some()) { 365 * 86_400 * 1000 } else { raw_timeout };
        let max_out = args.max_output_bytes.unwrap_or(cfg.limits.max_output_bytes);

        #[cfg(target_os = "linux")]
        {
            let owned_stdin = if let Some(ref p) = args.stdin_file { Some(read_bounded_stdin(fs::File::open(p)?, "--stdin-file")?) }
            else if args.pass_stdin { Some(read_bounded_stdin(std::io::stdin(), "--pass-stdin")?) }
            else { args.stdin.as_ref().map(|s| s.as_bytes().to_vec()) };
            let allowed_kc_keys: Option<BTreeSet<String>> = args.keychain_keys_json.as_deref()
                .map(|raw| serde_json::from_str(raw).map_err(|e| SandboxError::invalid_arg(format!("invalid keychain keys: {e}")))).transpose()?;
            let mut kc_overrides: BTreeMap<String, zeroize::Zeroizing<String>> = match args.keychain_fd {
                Some(fd) => read_keychain_overrides_from_fd(fd)?,
                None => BTreeMap::new(),
            };
            let mut keychain_entries = if cfg.keychain_db.as_deref() != Some("") && allowed_kc_keys.as_ref().is_none_or(|s| !s.is_empty()) {
                let mut rows = sqlite::snapshot_raw_keychain_rows(&layout, dek.as_ref(), DEFAULT_SQLITE_DB_PATH)?;
                if let Some(ref allowed) = allowed_kc_keys { rows.retain(|r| allowed.contains(&r.key)); }
                if !rows.is_empty() && let Some(cipher) = self.resolve_keychain_cipher_ro(&cfg, dek.as_ref())? {
                    sqlite::decrypt_raw_keychain_rows(&layout.id, &cipher, &rows)?
                } else { BTreeMap::new() }
            } else { BTreeMap::new() };
            for entry in keychain_entries.values_mut() {
                if entry.source == Some(KeychainValueSource::Vault) {
                    if let Some(val) = kc_overrides.remove(&entry.key) {
                        entry.value = val.to_string();
                    } else if let Some(ref uri) = entry.vault_ref {
                        let resolver = self.secret_resolver.as_ref().ok_or_else(|| {
                            SandboxError::vault(format!(
                                "keychain key '{}' references Vault ('{uri}'), but no Vault resolver or --keychain-fd override was supplied",
                                entry.key
                            ))
                        })?;
                        entry.value = resolver.resolve_keychain_vault_ref(uri)?.to_string();
                    } else {
                        return Err(SandboxError::crypto_auth(format!(
                            "keychain key '{}' is marked as Vault reference without a vault_ref URI",
                            entry.key
                        )));
                    }
                }
            }
            drop(kc_overrides);
            let keychain_enabled = !keychain_entries.is_empty();
            let keychain_token = if keychain_enabled { crate::crypto::random_token_hex(32)? } else { String::new() };

            // Invalidate usage cache BEFORE spawning guest so aborted/SIGKILLed execs that write
            // into subdirectories cannot leave a stale `.usage_cache.json` bypassing storage quota.
            layout.invalidate_usage_cache();
            let result = linux::run_linux_sandbox_exec(linux::LinuxExecParams {
                layout: &layout, cfg: &cfg, effective_base_rootfs: &effective_base, workdir: &args.workdir,
                extra_env: &extra_env, timeout_ms, max_output_bytes: max_out, stdin_data: owned_stdin.as_deref(),
                command: &args.command, data_mounts: &data_mounts, stream_stdio: args.stream_stdio, tty: args.tty,
                interactive: args.interactive, sync_ctrl_fd: args.sync_ctrl_fd, encryption_dek: dek.clone(),
                keychain_enabled, keychain_entries, keychain_token,
                cgroup_root: args.cgroup_root.as_deref(), cgroup_leaf: args.cgroup_leaf.as_deref(), cgroup_mode_override: args.cgroup_mode,
            })?;
            if cfg.writable_rootfs && dek.is_none() && layout.vfs_rootfs_dir().is_dir() {
                let _ = crate::storage::vfs::sync_vfs_changes_to_upper_with_store(&layout, self.store_ref())?;
            }
            layout.invalidate_usage_cache();
            if let Some(ref net_summary) = result.net && !net_summary.events.is_empty() { append_sandbox_net_events(&layout, net_summary); }
            let rev = if !is_exclusive && matches!(self.ctx.sync_mode, SyncMode::Auto) && self.store_ref().is_some() {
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
            let _ = (&effective_base, timeout_ms, max_out, &dek, &data_mounts, exec_lock, is_exclusive);
            Err(SandboxError::unsupported("`rsandbox exec` requires a Linux kernel (User/Mount/PID/Net Namespaces + Seccomp + Landlock)"))
        }
    }

    pub fn fs_ls(&self, id: &str, path: &str) -> Result<(String, Vec<fs_ops::FsEntryInfo>, Option<u64>)> { dispatch_fs_read!(self, id, enc_fs_ls, fs_ops::fs_ls, path) }
    pub fn fs_stat(&self, id: &str, path: &str) -> Result<(String, fs_ops::FsStatOutput, Option<u64>)> { dispatch_fs_read!(self, id, enc_fs_stat, fs_ops::fs_stat, path) }
    pub fn fs_mkdir(&self, id: &str, path: &str) -> Result<(String, String, Option<u64>)> { dispatch_fs_write!(self, id, enc_fs_mkdir, fs_ops::fs_mkdir, path) }
    pub fn fs_read(&self, id: &str, path: &str, max_bytes: usize, start_line: Option<usize>, end_line: Option<usize>) -> Result<(String, fs_ops::FsReadOutput, Option<u64>)> {
        dispatch_fs_read!(self, id, enc_fs_read, fs_ops::fs_read, path, max_bytes, start_line, end_line)
    }
    pub fn fs_open_download(&self, id: &str, path: &str) -> Result<FsDownloadHandle> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(id, LockMode::Shared)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let (sbx_path, size, reader): (String, u64, Box<dyn std::io::Read + Send>) = match dek.as_ref() {
            Some(d) => {
                let (p, sz, r) = enc_fs_open_download(&layout, d, path)?;
                (p, sz, Box::new(r))
            }
            None => {
                let (p, sz, f) = fs_ops::fs_open_download(&layout, path)?;
                // Cap stream to `sz` bytes so concurrent appends can never exceed `Content-Length`.
                (p, sz, Box::new(std::io::Read::take(f, sz)))
            }
        };
        // Release `SandboxLock::shared` once the file descriptor / DecryptReader is open so a
        // stalled HTTP download stream never holds `flock(LOCK_SH)` and blocks writes/shutdown.
        Ok(FsDownloadHandle { path: sbx_path, size, reader })
    }
    pub fn fs_write(&self, id: &str, path: &str, data: &[u8], append: bool, mkdirs: bool, mode: Option<&str>) -> Result<(String, fs_ops::FsWriteOutput, Option<u64>)> {
        self.fs_write_with_opts(id, path, data, append, false, mkdirs, mode)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn fs_write_with_opts(
        &self, id: &str, path: &str, data: &[u8], append: bool, create_new: bool, mkdirs: bool, mode: Option<&str>,
    ) -> Result<(String, fs_ops::FsWriteOutput, Option<u64>)> {
        self.with_sandbox_write(id, |l, cfg, dek| match dek {
            Some(d) => enc_fs_write_with_opts(l, d, path, data, append, create_new, mkdirs, mode, cfg.limits.storage_quota_bytes),
            None => fs_ops::fs_write_with_opts(l, path, data, append, create_new, mkdirs, mode, cfg.limits.storage_quota_bytes),
        })
    }
    pub fn fs_rm(&self, id: &str, path: &str, recursive: bool) -> Result<(String, String, Option<u64>)> { dispatch_fs_write!(self, id, enc_fs_rm, fs_ops::fs_rm, path, recursive) }
    pub fn fs_patch(&self, id: &str, path: &str, spec: &FsPatchSpec, dry_run: bool) -> Result<(String, FsPatchOutput, Option<u64>)> {
        let run = |l: &SandboxLayout, cfg: &SandboxConfig, dek: Option<&Dek>| match dek {
            Some(d) => enc_fs_patch(l, d, path, spec, dry_run, cfg.limits.storage_quota_bytes),
            None => fs_ops::fs_patch(l, path, spec, dry_run, cfg.limits.storage_quota_bytes),
        };
        if dry_run { self.with_sandbox_read(id, run) } else { self.with_sandbox_write(id, |l, c, d| run(l, c, d)) }
    }
    pub fn fs_glob(&self, id: &str, opts: &FsGlobOptions) -> Result<(String, FsGlobOutput, Option<u64>)> { dispatch_fs_read!(self, id, enc_fs_glob, fs_ops::fs_glob, opts) }
    pub fn fs_grep(&self, id: &str, opts: &FsGrepOptions) -> Result<(String, FsGrepOutput, Option<u64>)> { dispatch_fs_read!(self, id, enc_fs_grep, fs_ops::fs_grep, opts) }
    pub fn fs_cp_in(&self, id: &str, host_src: &Path, sandbox_dst: &str) -> Result<(String, String, Option<u64>)> {
        self.with_sandbox_write(id, |l, cfg, dek| match dek {
            Some(d) => enc_fs_cp_in(l, d, host_src, sandbox_dst, cfg.limits.storage_quota_bytes),
            None => fs_ops::fs_cp_in(l, host_src, sandbox_dst, cfg.limits.storage_quota_bytes),
        })
    }
    pub fn fs_cp_out(&self, id: &str, sandbox_src: &str, host_dst: &Path) -> Result<(String, String, Option<u64>)> { dispatch_fs_read!(self, id, enc_fs_cp_out, fs_ops::fs_cp_out, sandbox_src, host_dst) }

    pub fn init_default_db_on_wake(&self, name_or_id: &str) -> Result<bool> {
        Ok(self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            match sqlite::init_sqlite_db_if_missing(layout, dek, DEFAULT_SQLITE_DB_PATH, cfg.limits.storage_quota_bytes) {
                Err(error) if error.code == ErrorCode::QuotaExceeded => {
                    tracing::warn!(sandbox_id = %layout.id, "workspace quota prevents default SQLite initialization");
                    Ok(false)
                }
                result => result,
            }
        })?.1)
    }

    fn observe_sqlite<T>(&self, op: &'static str, name_or_id: &str, db_path: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let span = tracing::debug_span!("rsandbox.sqlite", op = op, sandbox_id = %name_or_id, db_path = %db_path, lease_epoch = self.owner_epoch);
        let _enter = span.enter();
        let res = f();
        metrics::counter!("rsandbox_sqlite_ops_total", "op" => op, "outcome" => if res.is_ok() { "ok" } else { "error" }).increment(1);
        res
    }

    pub fn db_query(&self, id: &str, db_path: &str, sql: &str, params: &serde_json::Value, max_rows: usize, timeout_ms: Option<u64>) -> Result<(String, DbQueryOutput, Option<u64>)> {
        self.observe_sqlite("query", id, db_path, || self.with_sandbox_read(id, |l, _, d| sqlite::db_query(l, d, db_path, sql, params, max_rows, timeout_ms)))
    }
    pub fn db_exec(&self, id: &str, db_path: &str, sql: Option<&str>, params: &serde_json::Value, statements: &[SqliteStatementInput], timeout_ms: Option<u64>) -> Result<(String, DbExecOutput, Option<u64>)> {
        self.observe_sqlite("exec", id, db_path, || self.with_sandbox_write(id, |l, cfg, d| sqlite::db_exec(l, d, db_path, sql, params, statements, timeout_ms, cfg.limits.storage_quota_bytes)))
    }
    pub fn db_schema(&self, id: &str, db_path: &str) -> Result<(String, DbSchemaOutput, Option<u64>)> {
        self.observe_sqlite("schema", id, db_path, || self.with_sandbox_read(id, |l, _, d| sqlite::db_schema(l, d, db_path)))
    }

    pub fn keychain_set(&self, id: &str, db_path: &str, key: &str, value: &str) -> Result<(String, KeychainMeta, Option<u64>)> {
        self.with_sandbox_write(id, |l, cfg, dek| {
            let cipher = self.resolve_keychain_cipher_rw(l, cfg, dek)?;
            sqlite::keychain_set(l, dek, &cipher, db_path, key, value, cfg.limits.storage_quota_bytes)
        })
    }
    pub fn keychain_set_vault_ref(&self, id: &str, db_path: &str, key: &str, vault_ref: &str) -> Result<(String, KeychainMeta, Option<u64>)> {
        let canonical = if let Some(ref resolver) = self.secret_resolver {
            resolver.validate_keychain_vault_ref(vault_ref)?.canonical_uri()
        } else {
            crate::secret::VaultSecretRef::parse(vault_ref)?.canonical_uri()
        };
        self.with_sandbox_write(id, |l, cfg, dek| {
            let cipher = self.resolve_keychain_cipher_rw(l, cfg, dek)?;
            sqlite::keychain_set_vault_ref(l, dek, &cipher, db_path, key, &canonical, cfg.limits.storage_quota_bytes)
        })
    }
    pub fn keychain_get(&self, id: &str, db_path: &str, key: &str) -> Result<(String, Option<KeychainEntry>, Option<u64>)> {
        self.keychain_get_with_options(id, db_path, key, false)
    }
    pub fn keychain_get_with_options(&self, id: &str, db_path: &str, key: &str, raw_ref: bool) -> Result<(String, Option<KeychainEntry>, Option<u64>)> {
        let (sid, mut maybe_entry, rev) = self.with_sandbox_read(id, |l, cfg, dek| match self.resolve_keychain_cipher_ro(cfg, dek)? {
            Some(cipher) => sqlite::keychain_get(l, dek, &cipher, db_path, key),
            None => { crate::config::validate_keychain_key(key)?; Ok(None) }
        })?;
        if !raw_ref
            && let Some(ref mut entry) = maybe_entry
            && entry.source == Some(KeychainValueSource::Vault)
            && let Some(ref resolver) = self.secret_resolver
            && let Some(ref uri) = entry.vault_ref
        {
            entry.value = resolver.resolve_keychain_vault_ref(uri)?.to_string();
        }
        Ok((sid, maybe_entry, rev))
    }
    pub fn keychain_get_many(&self, id: &str, db_path: &str, keys: &[String]) -> Result<(String, BTreeMap<String, KeychainEntry>, Option<u64>)> {
        self.keychain_get_many_with_options(id, db_path, keys, false)
    }
    pub fn keychain_get_many_with_options(&self, id: &str, db_path: &str, keys: &[String], raw_ref: bool) -> Result<(String, BTreeMap<String, KeychainEntry>, Option<u64>)> {
        let (sid, mut entries, rev) = self.with_sandbox_read(id, |l, cfg, dek| {
            for k in keys { crate::config::validate_keychain_key(k)?; }
            match self.resolve_keychain_cipher_ro(cfg, dek)? { Some(c) => sqlite::keychain_get_many(l, dek, &c, db_path, keys), None => Ok(BTreeMap::new()) }
        })?;
        if !raw_ref
            && let Some(ref resolver) = self.secret_resolver
        {
            for entry in entries.values_mut() {
                if entry.source == Some(KeychainValueSource::Vault)
                    && let Some(ref uri) = entry.vault_ref
                {
                    entry.value = resolver.resolve_keychain_vault_ref(uri)?.to_string();
                }
            }
        }
        Ok((sid, entries, rev))
    }
    pub fn keychain_list(&self, id: &str, db_path: &str) -> Result<(String, Vec<KeychainMeta>, Option<u64>)> {
        self.with_sandbox_read(id, |l, _, dek| sqlite::keychain_list(l, dek, db_path))
    }
    pub fn keychain_has_vault_refs(&self, id: &str, db_path: &str) -> Result<bool> {
        Ok(self.with_sandbox_read(id, |l, _, dek| sqlite::keychain_has_vault_refs(l, dek, db_path))?.1)
    }
    pub fn keychain_delete(&self, id: &str, db_path: &str, key: &str) -> Result<(String, bool, Option<u64>)> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(id, LockMode::ExclusiveNonblock)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let deleted = sqlite::keychain_delete(&layout, dek.as_ref(), db_path, key, cfg.limits.storage_quota_bytes)?;
        let rev = if deleted { self.auto_flush_if_enabled(&layout, dek.as_ref())? } else { SyncEngine::load_local_sync_revision(&layout) };
        Ok((layout.id, deleted, rev))
    }

    pub fn snapshot_create(&self, id: &str, snap_name: &str) -> Result<(String, SnapshotMeta, Option<u64>)> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(id, LockMode::ExclusiveNonblock)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let meta = create_snapshot(&layout, snap_name, cfg.writable_rootfs, cfg.writable_rootfs && cfg.sync_rootfs_upper, self.store_ref(), dek.as_ref())?;
        Ok((layout.id.clone(), meta, SyncEngine::load_local_sync_revision(&layout)))
    }
    pub fn snapshot_list(&self, name_or_id: &str) -> Result<(String, Vec<SnapshotMeta>)> {
        let (id, layout, _lock) = self.resolve_optional_lock(name_or_id, false)?;
        Ok((id, list_snapshots(&layout, self.store_ref())?))
    }
    pub fn snapshot_restore(&self, id: &str, snap_name: &str) -> Result<(String, SnapshotMeta, Option<u64>)> {
        self.with_sandbox_write(id, |l, cfg, d| restore_snapshot(l, snap_name, cfg.writable_rootfs, self.store_ref(), d))
    }
    pub fn snapshot_rm(&self, name_or_id: &str, snap_name: &str) -> Result<String> {
        let (id, layout, _lock) = self.resolve_optional_lock(name_or_id, true)?;
        remove_snapshot(&layout, snap_name, self.store_ref())?;
        Ok(id)
    }

    pub fn net_events_list(&self, name_or_id: &str, limit: usize, action_filter: Option<&str>) -> Result<(String, Vec<SandboxNetEventRecord>)> {
        let (id, layout, _lock) = self.resolve_optional_lock(name_or_id, false)?;
        let eff_limit = limit.clamp(1, 1000);
        let want_allowed = match action_filter.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("all") => None,
            Some("allow" | "allowed") => Some(true),
            Some("block" | "blocked") => Some(false),
            Some(other) => return Err(SandboxError::invalid_arg(format!("invalid net-events action filter '{other}' (expected allow|block|all)"))),
        };
        let mut all = Vec::with_capacity(eff_limit.min(256));
        'files: for path in [layout.net_events_path(), layout.root.join("net_events.jsonl.1")] {
            if let Ok(raw) = fs::read_to_string(&path) {
                for line in raw.lines().rev().map(str::trim).filter(|l| !l.is_empty()) {
                    if let Ok(rec) = serde_json::from_str::<SandboxNetEventRecord>(line) && want_allowed.is_none_or(|flag| rec.allowed == flag) {
                        all.push(rec);
                        if all.len() >= eff_limit { break 'files; }
                    }
                }
            }
        }
        Ok((id, all))
    }

    pub fn reset(&self, name_or_id: &str) -> Result<(String, Option<u64>)> {
        let (id, (), rev) = self.with_sandbox_write(name_or_id, |layout, cfg, dek| {
            reset_sandbox_storage(layout)?;
            cfg.keychain_db = Some(String::new());
            layout.save_config(cfg)?;
            if let Some(d) = dek { save_encrypted_index(layout, d, &EncryptedWorkspaceIndex::default())?; }
            sqlite::init_sqlite_db_if_missing(layout, dek, DEFAULT_SQLITE_DB_PATH, cfg.limits.storage_quota_bytes)?;
            Ok(())
        })?;
        Ok((id, rev))
    }

    pub fn sync_status(&self, name_or_id: &str) -> Result<SyncStatusReport> {
        let st = self.require_store()?;
        let layout = SandboxLayout::new(&self.ctx, &self.resolve_id_any(name_or_id)?);
        let needs_excl = layout.needs_storage_recovery() || layout.vfs_rootfs_dir().is_dir();
        let _lock = if needs_excl {
            SandboxLock::exclusive_blocking(&layout.lock_path())?
        } else {
            SandboxLock::shared(&layout.lock_path())?
        };
        SyncEngine::status(&layout, st, self.try_unwrap_local_or_remote_dek(&layout, st)?.as_ref())
    }
    pub fn sync_push(&self, name_or_id: &str, force: bool) -> Result<SyncTransferSummary> { self.sync_push_with_fence(name_or_id, force, None) }
    pub fn sync_push_with_fence(&self, name_or_id: &str, force: bool, lease_epoch: Option<u64>) -> Result<SyncTransferSummary> {
        let st = self.require_store()?;
        let id = self.find_local_id_by_name_or_id(name_or_id).ok_or_else(|| SandboxError::sbx_not_found(format!("sandbox '{name_or_id}' not found in local cache")))?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_nonblock(&layout.lock_path(), &id)?;
        let dek = self.unwrap_sandbox_dek(&layout.load_config()?)?;
        SyncEngine::push_with_fence(&layout, st, force, dek.as_ref(), lease_epoch.or(self.owner_epoch))
    }
    pub fn sync_pull(&self, name_or_id: &str, force: bool) -> Result<SyncTransferSummary> {
        let st = self.require_store()?;
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_blocking(&layout.lock_path())?;
        SyncEngine::pull_if_needed(&self.ctx, &id, st, force, self.ctx.master_kek.as_ref())?
            .ok_or_else(|| SandboxError::sbx_not_found(format!("sandbox '{name_or_id}' not found in remote object store")))
    }
    pub fn sync_evict(&self, name_or_id: &str) -> Result<(String, u64)> {
        let st = self.require_store()?;
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let _lock = SandboxLock::exclusive_nonblock(&layout.lock_path(), &id)?;
        let alias = layout.load_config().ok().and_then(|c| c.name);
        let dek = self.try_unwrap_local_or_remote_dek(&layout, st)?;
        let rev = SyncEngine::evict_local_cache(&layout, st, dek.as_ref())?;
        self.remove_local_alias_if_owned(alias.as_deref(), &id);
        Ok((id, rev))
    }

    fn resolve_optional_lock(&self, name_or_id: &str, exclusive: bool) -> Result<(String, SandboxLayout, Option<SandboxLock>)> {
        let id = self.resolve_id_any(name_or_id)?;
        let layout = SandboxLayout::new(&self.ctx, &id);
        let lock = layout.root.exists().then(|| if exclusive { SandboxLock::exclusive_nonblock(&layout.lock_path(), &id) } else { SandboxLock::shared(&layout.lock_path()) }).transpose()?;
        Ok((id, layout, lock))
    }

    fn with_sandbox_read<T>(&self, name_or_id: &str, op: impl FnOnce(&SandboxLayout, &SandboxConfig, Option<&Dek>) -> Result<T>) -> Result<(String, T, Option<u64>)> {
        let (layout, cfg, _lock) = self.resolve_and_hydrate_locked(name_or_id, LockMode::Shared)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let res = op(&layout, &cfg, dek.as_ref())?;
        Ok((layout.id.clone(), res, SyncEngine::load_local_sync_revision(&layout)))
    }

    fn with_sandbox_write<T>(&self, name_or_id: &str, op: impl FnOnce(&SandboxLayout, &mut SandboxConfig, Option<&Dek>) -> Result<T>) -> Result<(String, T, Option<u64>)> {
        let (layout, mut cfg, _lock) = self.resolve_and_hydrate_locked(name_or_id, LockMode::ExclusiveNonblock)?;
        let dek = self.unwrap_sandbox_dek(&cfg)?;
        let res = op(&layout, &mut cfg, dek.as_ref())?;
        let rev = self.auto_flush_if_enabled(&layout, dek.as_ref())?;
        Ok((layout.id, res, rev))
    }

    fn unwrap_sandbox_dek(&self, cfg: &SandboxConfig) -> Result<Option<Dek>> {
        let Some(ref enc_cfg) = cfg.encryption else { return Ok(None) };
        let kek = self.ctx.master_kek.as_ref().ok_or_else(|| SandboxError::crypto_key(format!("sandbox '{}' is encrypted: supply --key-file or RSANDBOX_MASTER_KEY", cfg.id)))?;
        Ok(Some(Dek::unwrap(enc_cfg, kek, &cfg.id)?))
    }

    fn resolve_keychain_kek(&self) -> Result<Kek> {
        match &self.ctx.master_kek { Some(kek) => Ok(kek.clone()), None => Kek::load_or_init_default(&self.ctx.home_dir.join(".keychain_master.key")) }
    }

    fn resolve_keychain_cipher_ro(&self, cfg: &SandboxConfig, ws_dek: Option<&Dek>) -> Result<Option<KeychainCipher>> {
        if let Some(dek) = ws_dek { return Ok(Some(dek.derive_keychain_cipher(&cfg.id)?)); }
        if let Some(ref kc_enc) = cfg.keychain_encryption {
            return Ok(Some(Dek::unwrap(kc_enc, &self.resolve_keychain_kek()?, &cfg.id)?.derive_keychain_cipher(&cfg.id)?));
        }
        Ok(None)
    }

    fn resolve_keychain_cipher_rw(&self, layout: &SandboxLayout, cfg: &mut SandboxConfig, ws_dek: Option<&Dek>) -> Result<KeychainCipher> {
        if let Some(cipher) = self.resolve_keychain_cipher_ro(cfg, ws_dek)? { return Ok(cipher); }
        let kc_dek = Dek::generate()?;
        cfg.keychain_encryption = Some(kc_dek.wrap(&self.resolve_keychain_kek()?, &cfg.id)?);
        layout.save_config(cfg)?;
        kc_dek.derive_keychain_cipher(&cfg.id)
    }

    fn try_unwrap_local_or_remote_dek(&self, layout: &SandboxLayout, store: &dyn ObjectStore) -> Result<Option<Dek>> {
        if let Ok(cfg) = layout.load_config() { return self.unwrap_sandbox_dek(&cfg); }
        if let Some(bytes) = store.get(&format!("sandboxes/{}/_meta/config.json", layout.id))? {
            return self.unwrap_sandbox_dek(&serde_json::from_slice::<SandboxConfig>(&bytes)?);
        }
        Ok(None)
    }

    fn require_store(&self) -> Result<&dyn ObjectStore> {
        self.store_ref().ok_or_else(|| SandboxError::invalid_arg("no object storage configured: pass --store-url (or set RSANDBOX_STORE_URL)"))
    }

    fn resolve_and_hydrate_locked(&self, name_or_id: &str, mode: LockMode) -> Result<(SandboxLayout, SandboxConfig, SandboxLock)> {
        let id = self.resolve_id_any(name_or_id)?;
        let (layout, mut holding_exclusive) = (SandboxLayout::new(&self.ctx, &id), matches!(mode, LockMode::ExclusiveNonblock));
        let lock_path = layout.lock_path();
        let mut lock = if holding_exclusive { SandboxLock::exclusive_nonblock(&lock_path, &id)? } else { SandboxLock::shared(&lock_path)? };

        if matches!(self.ctx.sync_mode, SyncMode::Auto) && let Some(st) = self.store_ref() {
            let needs_pull = !layout.config_path().is_file()
                || SyncEngine::fetch_remote_manifest(&id, st)?.is_some_and(|rm| SyncEngine::load_local_sync_revision(&layout).is_none_or(|rev| rev < rm.revision));
            if needs_pull {
                if !holding_exclusive { drop(lock); lock = SandboxLock::exclusive_blocking(&lock_path)?; holding_exclusive = true; }
                let _ = SyncEngine::pull_if_needed(&self.ctx, &id, st, false, self.ctx.master_kek.as_ref())?;
            }
        }
        if !layout.config_path().is_file() { return Err(SandboxError::sbx_not_found(format!("sandbox '{name_or_id}' not found"))); }
        if layout.needs_storage_recovery() {
            if !holding_exclusive { drop(lock); lock = SandboxLock::exclusive_blocking(&lock_path)?; holding_exclusive = true; }
            layout.recover_storage()?;
        }

        let mut cfg = layout.load_config()?;
        if cfg.keychain_db.is_none() || cfg.image_digest.is_none() {
            if !holding_exclusive { drop(lock); lock = SandboxLock::exclusive_blocking(&lock_path)?; holding_exclusive = true; cfg = layout.load_config()?; }
            if cfg.image_digest.is_none() {
                cfg.image_digest = Some(ImageManager::resolve_generation(&self.ctx, &cfg.image, None, self.store_ref())?.0);
                layout.save_config(&cfg)?;
            }
            if cfg.keychain_db.is_none() {
                let dek = self.unwrap_sandbox_dek(&cfg)?;
                sqlite::migrate_default_keychain(&layout, dek.as_ref(), &mut cfg)?;
            }
        }
        if matches!(mode, LockMode::Shared) && holding_exclusive {
            drop(lock);
            lock = SandboxLock::shared(&lock_path)?;
            if !layout.config_path().is_file() { return Err(SandboxError::sbx_not_found(format!("sandbox '{name_or_id}' not found"))); }
            cfg = layout.load_config()?;
        }
        Ok((layout, cfg, lock))
    }

    fn auto_flush_if_enabled(&self, layout: &SandboxLayout, dek: Option<&Dek>) -> Result<Option<u64>> {
        if matches!(self.ctx.sync_mode, SyncMode::Auto) && let Some(st) = self.store_ref() {
            let epoch = match self.owner_epoch { Some(ep) => Some(ep), None => crate::telemetry::parse_owner_epoch_env()? };
            return Ok(Some(SyncEngine::push_with_fence(layout, st, false, dek, epoch)?.revision));
        }
        Ok(SyncEngine::load_local_sync_revision(layout))
    }

    fn effective_base_rootfs(&self, layout: &SandboxLayout, cfg: &SandboxConfig) -> Result<PathBuf> {
        let (_, base_rootfs) = ImageManager::resolve_generation(&self.ctx, &cfg.image, cfg.image_digest.as_deref(), self.store_ref())?;
        if let Some(allow_cmds) = &cfg.allow_cmds {
            if !layout.cmd_base_dir().is_dir() {
                let _cmd_lock = SandboxLock::exclusive_blocking(&layout.root.join(".rsbx_cmd_base.lock"))?;
                if !layout.cmd_base_dir().is_dir() {
                    let extra_dirs = cfg.env.get("PATH").map(|p| safe_readonly_path_dirs(p)).unwrap_or_default();
                    build_filtered_command_rootfs_with_extra_dirs(&base_rootfs, allow_cmds, &extra_dirs, &layout.cmd_base_dir())?;
                }
            }
            Ok(layout.cmd_base_dir())
        } else { Ok(base_rootfs) }
    }

    fn find_local_id_by_name_or_id(&self, query: &str) -> Option<String> {
        validate_identifier(query, "sandbox identifier").ok()?;
        let sb_dir = self.ctx.sandboxes_dir();
        if !sb_dir.is_dir() { return None; }
        if sb_dir.join(query).join("config.json").is_file() { return Some(query.to_string()); }
        let alias_file = self.ctx.aliases_dir().join(query);
        if let Ok(mapped_id) = fs::read_to_string(&alias_file) {
            let id = mapped_id.trim();
            if validate_identifier(id, "sandbox id").is_ok() {
                if sb_dir.join(id).join("config.json").is_file() { return Some(id.to_string()); }
                let cand = SandboxLayout::new(&self.ctx, id);
                if let Ok(_guard) = SandboxLock::exclusive_nonblock(&cand.lock_path(), id)
                    && !sb_dir.join(id).join("config.json").is_file()
                    && fs::read_to_string(&alias_file).ok().as_deref().map(str::trim) == Some(id)
                { let _ = fs::remove_file(&alias_file); }
            } else { let _ = fs::remove_file(&alias_file); }
        }
        // Fast miss for canonical `sbx_<12hex>` IDs.
        if query.len() == 16 && query.strip_prefix("sbx_").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())) { return None; }
        for entry in fs::read_dir(&sb_dir).ok()?.flatten() {
            if let Ok(raw) = fs::read_to_string(entry.path().join("config.json"))
                && let Ok(cfg) = serde_json::from_str::<SandboxConfig>(&raw)
                && cfg.name.as_deref() == Some(query) && validate_identifier(&cfg.id, "sandbox id").is_ok()
            {
                let _ = atomic_write_file(&alias_file, cfg.id.as_bytes(), None, false);
                return Some(cfg.id);
            }
        }
        None
    }

    fn resolve_id_any(&self, name_or_id: &str) -> Result<String> {
        validate_identifier(name_or_id, "sandbox identifier")?;
        if let Some(id) = self.find_local_id_by_name_or_id(name_or_id) { return Ok(id); }
        if let Some(st) = self.store_ref() && let Some(remote_id) = SyncEngine::resolve_remote_alias(name_or_id, st)? {
            validate_identifier(&remote_id, "remote sandbox id")?;
            return Ok(remote_id);
        }
        Err(SandboxError::sbx_not_found(format!("sandbox '{name_or_id}' not found")))
    }
}

fn is_nested_mount_path(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim_end_matches('/'), b.trim_end_matches('/'));
    (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/')) || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
}

pub fn is_forbidden_cli_bound_env_key(k: &str) -> bool {
    matches!(
        k,
        "LD_PRELOAD" | "LD_AUDIT" | "LD_LIBRARY_PATH" | "GLIBC_TUNABLES"
            | "OPENSSL_CONF" | "OPENSSL_CONF_INCLUDE" | "OPENSSL_ENGINES" | "OPENSSL_MODULES"
            | "GCONV_PATH" | "LOCPATH" | "HOSTALIASES" | "BASH_ENV" | "ENV"
    )
        || k.starts_with("LD_")
        || k.starts_with("DYLD_")
}

fn generate_sandbox_id() -> Result<String> { Ok(format!("sbx_{}", crate::crypto::random_token_hex(6)?)) }

fn parse_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in pairs {
        let (k, v) = item.split_once('=').ok_or_else(|| SandboxError::invalid_arg(format!("invalid --env '{item}': expected KEY=VALUE")))?;
        let key = k.trim();
        if key.is_empty() || key.contains('\0') || v.contains('\0') { return Err(SandboxError::invalid_arg(format!("invalid --env key in '{item}'"))); }
        map.insert(key.to_string(), v.to_string());
    }
    Ok(map)
}

#[cfg(target_os = "linux")]
fn read_bounded_stdin(reader: impl std::io::Read, flag: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = Vec::new();
    reader.take((MAX_EXEC_STDIN_BYTES as u64).saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_EXEC_STDIN_BYTES { return Err(SandboxError::invalid_arg(format!("{flag} exceeds maximum allowed size ({MAX_EXEC_STDIN_BYTES} bytes)"))); }
    Ok(buf)
}

#[cfg(target_os = "linux")]
fn read_keychain_overrides_from_fd(fd: i32) -> Result<BTreeMap<String, zeroize::Zeroizing<String>>> {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    const MAX_KEYCHAIN_FD_BYTES: u64 = 4 * 1024 * 1024;
    if fd <= 2 {
        return Err(SandboxError::invalid_arg("--keychain-fd must be > 2 (cannot reuse stdin/stdout/stderr)"));
    }
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(SandboxError::invalid_arg(format!("invalid --keychain-fd {fd}: must be an open file descriptor > 2")));
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_KEYCHAIN_FD_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| SandboxError::vault(format!("failed to read --keychain-fd {fd}: {e}")))?;
    if raw.len() as u64 > MAX_KEYCHAIN_FD_BYTES {
        return Err(SandboxError::invalid_arg(format!(
            "--keychain-fd {fd} exceeds maximum allowed size ({MAX_KEYCHAIN_FD_BYTES} bytes)"
        )));
    }
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed: BTreeMap<String, String> = serde_json::from_slice(&raw)
        .map_err(|e| SandboxError::invalid_arg(format!("invalid JSON in --keychain-fd {fd}: {e}")))?;
    Ok(parsed.into_iter().map(|(k, v)| (k, zeroize::Zeroizing::new(v))).collect())
}

#[cfg(target_os = "linux")]
fn append_sandbox_net_events(layout: &SandboxLayout, summary: &NetExecSummary) {
    use std::os::unix::fs::OpenOptionsExt;
    const MAX_NET_EVENTS_FILE_BYTES: u64 = 1024 * 1024;
    if summary.events.is_empty() { return; }
    let path = layout.net_events_path();
    if fs::metadata(&path).is_ok_and(|m| m.len() >= MAX_NET_EVENTS_FILE_BYTES) { let _ = fs::rename(&path, layout.root.join("net_events.jsonl.1")); }
    let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&path) else { return };
    let (ts, mut buf) = (Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true), String::new());
    for ev in &summary.events {
        let rec = SandboxNetEventRecord {
            timestamp: ts.clone(), policy: summary.policy.clone(), caller_cli: ev.caller_cli.clone(),
            target: ev.target.clone(), allowed: ev.allowed, reason: ev.reason.clone(),
        };
        if let Ok(line) = serde_json::to_string(&rec) { buf.push_str(&line); buf.push('\n'); }
    }
    let _ = file.write_all(buf.as_bytes());
}
