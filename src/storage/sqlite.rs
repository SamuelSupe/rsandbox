use crate::config::validate_keychain_key;
use crate::crypto::{Dek, KeychainCipher, KeychainStoredValue, KeychainValueSource, detect_keychain_source};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::SandboxLayout;
use crate::storage::encrypted_ws::{
    EncryptedEntryMeta, EncryptedWorkspaceIndex, enc_entry_exists_with_index,
    enc_read_bytes_with_index, enc_read_file_bytes, enc_remaining_quota_bytes,
    enc_write_bytes_with_index,
};
#[cfg(target_os = "linux")]
use crate::storage::fs_ops::resolve_confined_leaf_beneath;
use crate::storage::fs_ops::{resolve_confined_in_workspace, workspace_rel_path};
use base64::Engine;
use chrono::Utc;
use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::serialize::OwnedData;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, DatabaseName, OpenFlags, Statement};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Sound wrapper around `sqlite3_serialize(..., flags = 0)` that zeroizes before `sqlite3_free`.
struct ZeroizingSerializedData {
    ptr: NonNull<u8>,
    len: usize,
}

impl ZeroizingSerializedData {
    fn from_conn(conn: &Connection) -> Result<Self> {
        let mut sz: rusqlite::ffi::sqlite3_int64 = 0;
        let ptr = unsafe { rusqlite::ffi::sqlite3_serialize(conn.handle(), c"main".as_ptr(), &mut sz, 0) };
        let non_null = NonNull::new(ptr).ok_or_else(|| SandboxError::io_err("sqlite3_serialize returned null"))?;
        let len = usize::try_from(sz).map_err(|_| {
            unsafe { rusqlite::ffi::sqlite3_free(non_null.as_ptr().cast()) };
            SandboxError::io_err("negative sqlite3_serialize size")
        })?;
        Ok(Self { ptr: non_null, len })
    }
}

impl std::ops::Deref for ZeroizingSerializedData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for ZeroizingSerializedData {
    fn drop(&mut self) {
        unsafe {
            if self.len > 0 {
                std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len).zeroize();
            }
            rusqlite::ffi::sqlite3_free(self.ptr.as_ptr().cast());
        }
    }
}

pub const DEFAULT_SQLITE_DB_PATH: &str = "/workspace/data.db";
pub const KEYCHAIN_TABLE: &str = "__rsandbox_keychain";
const INTERNAL_TABLE_PREFIX: &str = "__rsandbox_";
pub const DEFAULT_SQLITE_MAX_ROWS: usize = 500;
pub const MAX_SQLITE_ROWS_HARD_CAP: usize = 5_000;
pub const DEFAULT_SQLITE_TIMEOUT_MS: u64 = 10_000;
pub const MAX_SQLITE_TIMEOUT_MS: u64 = 60_000;
const MAX_SQLITE_VALUE_BYTES: i32 = 32 * 1024 * 1024;
const MAX_SQLITE_RESULT_JSON_BYTES: usize = 32 * 1024 * 1024;

const READ_ONLY_ARG_PRAGMAS: &[&str] = &["table_info", "table_xinfo", "index_list", "index_info", "index_xinfo", "foreign_key_list"];
const READ_ONLY_NOARG_PRAGMAS: &[&str] = &["quick_check", "integrity_check", "compile_options", "user_version", "application_id", "journal_mode", "page_count", "page_size", "query_only"];
const ALLOWED_RW_SET_PRAGMAS: &[&str] = &["foreign_keys", "recursive_triggers", "case_sensitive_like", "defer_foreign_keys"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteStatementInput {
    pub sql: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlitePayload {
    #[serde(default = "default_db_path")]
    pub db_path: String,
    #[serde(default)]
    pub sql: Option<String>,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub statements: Vec<SqliteStatementInput>,
    #[serde(default = "default_max_rows")]
    pub max_rows: usize,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

fn default_db_path() -> String { DEFAULT_SQLITE_DB_PATH.to_string() }
fn default_max_rows() -> usize { DEFAULT_SQLITE_MAX_ROWS }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbQueryOutput {
    pub db_path: String,
    pub columns: Vec<String>,
    pub rows: Vec<Map<String, Value>>,
    pub row_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbExecOutput {
    pub db_path: String,
    pub changes: u64,
    pub last_insert_rowid: i64,
    pub statements_executed: usize,
    pub db_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbColumnInfo {
    pub name: String,
    pub col_type: String,
    pub notnull: bool,
    pub default_value: Option<String>,
    pub pk: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbTableInfo {
    pub name: String,
    pub kind: String,
    pub sql: String,
    pub columns: Vec<DbColumnInfo>,
    pub indexes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbSchemaOutput {
    pub db_path: String,
    pub exists: bool,
    pub tables: Vec<DbTableInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeychainMeta {
    pub key: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<KeychainValueSource>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeychainEntry {
    pub key: String,
    pub value: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<KeychainValueSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_ref: Option<String>,
}

impl std::fmt::Debug for KeychainEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeychainEntry")
            .field("key", &self.key)
            .field("value", &"[REDACTED]")
            .field("updated_at", &self.updated_at)
            .field("source", &self.source)
            .field("vault_ref", &self.vault_ref)
            .finish()
    }
}

impl Drop for KeychainEntry {
    fn drop(&mut self) { self.value.zeroize(); }
}

#[derive(Debug, Clone)]
pub struct RawKeychainRow {
    pub key: String,
    pub value_enc: Vec<u8>,
    pub updated_at: String,
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn query_collect<T, F>(conn: &Connection, sql: &str, f: F) -> Result<Vec<T>>
where
    F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
{
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    stmt.query_map([], f).map_err(map_sqlite_err)?.collect::<std::result::Result<Vec<_>, _>>().map_err(map_sqlite_err)
}

pub fn validate_sqlite_db_path(db_path: &str) -> Result<(String, PathBuf)> {
    let (sbx_path, rel) = workspace_rel_path(db_path)?;
    if rel.as_os_str().is_empty() {
        return Err(SandboxError::invalid_arg("sqlite db_path must be a file path inside '/workspace/' (e.g. '/workspace/data.db')"));
    }
    Ok((sbx_path, rel))
}

fn empty_sqlite_db_bytes() -> Result<&'static [u8]> {
    static BYTES: OnceLock<std::result::Result<Vec<u8>, String>> = OnceLock::new();
    match BYTES.get_or_init(|| {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        conn.execute_batch("PRAGMA page_size = 4096; PRAGMA journal_mode = DELETE; CREATE TABLE __rsbx_init__(x INTEGER); DROP TABLE __rsbx_init__; VACUUM;")
            .map_err(|e| e.to_string())?;
        Ok(ZeroizingSerializedData::from_conn(&conn).map_err(|e| e.message)?.to_vec())
    }) {
        Ok(bytes) => Ok(bytes.as_slice()),
        Err(msg) => Err(SandboxError::io_err(format!("failed to synthesize empty sqlite database header: {msg}"))),
    }
}

pub fn init_sqlite_db_if_missing(layout: &SandboxLayout, dek: Option<&Dek>, db_path: &str, quota_bytes: u64) -> Result<bool> {
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let empty_bytes = empty_sqlite_db_bytes()?;
    if let Some(dek) = dek {
        let (mut index, exists) = enc_entry_exists_with_index(layout, dek, &sbx_path)?;
        if exists { return Ok(false); }
        enc_write_bytes_with_index(layout, dek, &mut index, &sbx_path, empty_bytes, quota_bytes)?;
        return Ok(true);
    }
    let host_path = resolve_confined_in_workspace(&layout.workspace_dir(), &rel, true, true)?;
    if fs::symlink_metadata(&host_path).is_ok() { return Ok(false); }
    if let Some(parent) = host_path.parent() { fs::create_dir_all(parent)?; }
    layout.check_quota_for_write(empty_bytes.len() as u64, quota_bytes)?;
    crate::storage::atomic_write_file(&host_path, empty_bytes, Some(0o644), false)?;
    Ok(true)
}

pub fn db_query(layout: &SandboxLayout, dek: Option<&Dek>, db_path: &str, sql: &str, params: &Value, max_rows: usize, timeout_ms: Option<u64>) -> Result<DbQueryOutput> {
    let trimmed_sql = sql.trim();
    if trimmed_sql.is_empty() {
        return Err(SandboxError::invalid_arg("SQL query cannot be empty"));
    }
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let conn = open_ro_conn(layout, dek, &sbx_path, &rel, false)?
        .ok_or_else(|| SandboxError::not_found(format!("sqlite database '{sbx_path}' does not exist yet")))?;
    execute_read_query(&conn, &sbx_path, trimmed_sql, params, max_rows.clamp(1, MAX_SQLITE_ROWS_HARD_CAP), clamp_timeout_ms(timeout_ms))
}

#[allow(clippy::too_many_arguments)]
pub fn db_exec(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    db_path: &str,
    sql: Option<&str>,
    params: &Value,
    statements: &[SqliteStatementInput],
    timeout_ms: Option<u64>,
    quota_bytes: u64,
) -> Result<DbExecOutput> {
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let timeout = clamp_timeout_ms(timeout_ms);
    let batch: Vec<SqliteStatementInput> = if !statements.is_empty() {
        statements.to_vec()
    } else if let Some(s) = sql.filter(|s| !s.trim().is_empty()) {
        vec![SqliteStatementInput { sql: s.to_string(), params: params.clone() }]
    } else {
        return Err(SandboxError::invalid_arg("db exec requires non-empty 'sql' or 'statements'"));
    };
    for (idx, stmt) in batch.iter().enumerate() {
        if stmt.sql.trim().is_empty() {
            return Err(SandboxError::invalid_arg(format!("statement[{idx}] SQL cannot be empty")));
        }
    }
    let ((changes, last_insert_rowid, statements_executed), db_size_bytes) = with_rw_conn(
        layout, dek, &sbx_path, &rel, quota_bytes, true, false,
        |conn| Ok((execute_write_batch(conn, &batch, timeout)?, true)),
    )?.expect("create_if_missing=true always yields Some");
    Ok(DbExecOutput { db_path: sbx_path, changes, last_insert_rowid, statements_executed, db_size_bytes })
}

pub fn db_schema(layout: &SandboxLayout, dek: Option<&Dek>, db_path: &str) -> Result<DbSchemaOutput> {
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let Some(conn) = open_ro_conn(layout, dek, &sbx_path, &rel, false)? else {
        return Ok(DbSchemaOutput { db_path: sbx_path, exists: false, tables: Vec::new() });
    };
    let _watchdog = ProgressTimeoutGuard::start(&conn, clamp_timeout_ms(None));
    inspect_schema_on_conn(&conn, sbx_path)
}

fn open_in_memory_from_bytes(plain: &[u8], read_only: bool) -> Result<Connection> {
    let mut conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
    if !plain.is_empty() {
        // PE-10: Copy directly into SQLite's `OwnedData` allocation and normalize WAL header
        // version bytes [18..20] (2 -> 1) in-place, eliminating a redundant full-DB copy.
        conn.deserialize(DatabaseName::Main, bytes_to_sqlite_owned_data_normalized(plain)?, read_only)
            .map_err(map_sqlite_err)?;
    }
    Ok(conn)
}

#[cfg(target_os = "linux")]
fn open_anchored_regular_opt(
    parent_fd: libc::c_int,
    name: &std::ffi::OsStr,
    display_label: &str,
) -> Result<Option<(fs::File, u64, u32)>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let cname = CString::new(name.as_bytes()).map_err(|_| SandboxError::invalid_arg("sqlite filename contains NUL"))?;
    let fd = unsafe {
        libc::openat(
            parent_fd,
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) => Err(SandboxError::path_escape(format!("refusing to follow sqlite symlink '{display_label}'"))),
            _ => Err(SandboxError::io(display_label, err)),
        };
    }
    let f = unsafe { fs::File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
        return Err(SandboxError::io(display_label, std::io::Error::last_os_error()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SandboxError::invalid_arg(format!("sqlite path '{display_label}' must be a regular file")));
    }
    Ok(Some((f, st.st_size.max(0) as u64, (st.st_mode as u32) & 0o0777)))
}

#[cfg(target_os = "linux")]
fn copy_fd_to_path_cow(src_f: &mut fs::File, dst_path: &Path) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let mut dst_f = fs::File::create(dst_path)?;
    if unsafe { libc::ioctl(dst_f.as_raw_fd(), FICLONE as _, src_f.as_raw_fd()) } != 0 {
        std::io::Seek::seek(src_f, std::io::SeekFrom::Start(0))?;
        std::io::copy(src_f, &mut dst_f)?;
    }
    Ok(())
}

fn reject_unsafe_sqlite_sidecars(db_host_path: &Path, display_path: &str) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        match fs::symlink_metadata(sidecar_path(db_host_path, suffix)) {
            Ok(m) if m.file_type().is_file() => {}
            Ok(m) if m.file_type().is_symlink() => return Err(SandboxError::path_escape(format!("refusing to follow sqlite sidecar symlink '{display_path}{suffix}'"))),
            Ok(_) => return Err(SandboxError::invalid_arg(format!("sqlite sidecar '{display_path}{suffix}' must be a regular file"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

static SQLITE_HEAP_LIMIT_INIT: OnceLock<()> = OnceLock::new();

fn ensure_sqlite_heap_limits() {
    SQLITE_HEAP_LIMIT_INIT.get_or_init(|| unsafe {
        // Hard heap cap bounds in-memory temp B-trees and `ORDER BY` sorters across both RO & RW.
        rusqlite::ffi::sqlite3_soft_heap_limit64(64 * 1024 * 1024);
        rusqlite::ffi::sqlite3_hard_heap_limit64(128 * 1024 * 1024);
    });
}

fn harden_sqlite_engine(conn: &Connection) -> Result<()> {
    ensure_sqlite_heap_limits();
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true).map_err(map_sqlite_err)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false).map_err(map_sqlite_err)?;
    unsafe {
        rusqlite::ffi::sqlite3_limit(conn.handle(), rusqlite::ffi::SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES);
        rusqlite::ffi::sqlite3_limit(conn.handle(), rusqlite::ffi::SQLITE_LIMIT_ATTACHED, 0);
    }
    Ok(())
}

pub(crate) fn checkpoint_sqlite_wals_in_dir(root: &Path) {
    use std::collections::HashSet;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(canon_root) = fs::canonicalize(root) else { return };
    let mut seen_dbs: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH { continue; }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else { continue };
            if meta.file_type().is_symlink() { continue; }
            if meta.file_type().is_dir() { stack.push((p, depth + 1)); continue; }
            let Some(base) = meta.file_type().is_file()
                .then(|| p.file_name().and_then(|s| s.to_str()))
                .flatten()
                .and_then(|f| f.strip_suffix("-wal").or_else(|| f.strip_suffix("-journal")))
            else { continue };
            let db_path = p.with_file_name(base);
            if !seen_dbs.insert(db_path.clone()) { continue; }
            let valid = fs::symlink_metadata(&db_path).is_ok_and(|m| m.file_type().is_file())
                && db_path.parent().and_then(|d| fs::canonicalize(d).ok()).is_some_and(|cp| cp.starts_with(&canon_root))
                && reject_unsafe_sqlite_sidecars(&db_path, base).is_ok();
            let mut magic = [0u8; 16];
            if !valid
                || fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                    .open(&db_path).and_then(|mut f| f.read_exact(&mut magic)).is_err()
                || &magic != b"SQLite format 3\0"
            {
                continue;
            }
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
            if let Ok(conn) = Connection::open_with_flags(&db_path, flags) {
                let _ = harden_sqlite_engine(&conn);
                let _timeout = ProgressTimeoutGuard::start(&conn, Duration::from_secs(5));
                // Trigger hot rollback-journal recovery first (`SELECT 1 FROM sqlite_master`),
                // then checkpoint any WAL and switch to DELETE mode so clean sidecars are removed.
                let _ = conn.execute_batch(
                    "PRAGMA busy_timeout = 2000; \
                     SELECT 1 FROM sqlite_master LIMIT 1; \
                     PRAGMA wal_checkpoint(TRUNCATE); \
                     PRAGMA journal_mode = DELETE;"
                );
            }
        }
    }
}

pub(crate) fn recover_staged_sqlite_db(stage_db: &Path, display_path: &str) -> Result<()> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(stage_db, flags).map_err(map_sqlite_err)?;
    harden_sqlite_engine(&conn)?;
    let _timeout = ProgressTimeoutGuard::start(&conn, Duration::from_secs(5));
    conn.execute_batch(
        "PRAGMA temp_store = MEMORY; \
         PRAGMA busy_timeout = 2000; \
         SELECT 1 FROM sqlite_master LIMIT 1; \
         PRAGMA wal_checkpoint(TRUNCATE); \
         PRAGMA journal_mode = DELETE;",
    )
    .map_err(|e| SandboxError::io_err(format!("failed to recover sqlite sidecar for '{display_path}': {e}")))?;
    drop(_timeout);
    drop(conn);
    for suffix in ["-wal", "-journal"] {
        let side_stage = sidecar_path(stage_db, suffix);
        if fs::symlink_metadata(&side_stage).is_ok_and(|m| m.len() > 0) {
            return Err(SandboxError::io_err(format!(
                "failed to recover sqlite sidecar '{display_path}{suffix}' before read"
            )));
        }
    }
    Ok(())
}

/// Temporary directory guard that overwrites every regular file with zeros before unlinking (ST-03).
pub(crate) struct ZeroizingTempDir(tempfile::TempDir);

impl ZeroizingTempDir {
    pub(crate) fn path(&self) -> &Path { self.0.path() }
}

impl Drop for ZeroizingTempDir {
    fn drop(&mut self) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let zeros = [0u8; 64 * 1024];
        if let Ok(rd) = fs::read_dir(self.0.path()) {
            for entry in rd.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p)
                    && meta.file_type().is_file()
                {
                    let len = meta.len();
                    if len > 0
                        && let Ok(mut f) = fs::OpenOptions::new()
                            .write(true)
                            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                            .open(&p)
                    {
                        let mut rem = len;
                        while rem > 0 {
                            let chunk = rem.min(zeros.len() as u64) as usize;
                            if f.write_all(&zeros[..chunk]).is_err() { break; }
                            rem -= chunk as u64;
                        }
                        let _ = f.flush();
                    }
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn dir_is_ram_backed_linux(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else { return false };
    let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(cpath.as_ptr(), &mut stfs) } != 0 {
        return false;
    }
    const RAMFS_MAGIC: u64 = 0x8584_58f6;
    let ftype = stfs.f_type as u64;
    ftype == libc::TMPFS_MAGIC as u64 || ftype == RAMFS_MAGIC
}

pub(crate) fn create_ram_sql_stage_dir(require_ram: bool) -> Result<ZeroizingTempDir> {
    #[cfg(target_os = "linux")]
    {
        let shm = Path::new("/dev/shm");
        if shm.is_dir() && dir_is_ram_backed_linux(shm)
            && let Ok(td) = tempfile::Builder::new().prefix(".rsbx_enc_sql_").tempdir_in(shm)
        {
            let _ = fs::set_permissions(td.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700));
            return Ok(ZeroizingTempDir(td));
        }
        if require_ram {
            return Err(SandboxError::isolation(
                "encrypted SQLite staging requires RAM-backed tmpfs (/dev/shm); refusing disk fallback",
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = require_ram;
    let td = tempfile::Builder::new().prefix(".rsbx_enc_sql_").tempdir()?;
    let _ = fs::set_permissions(td.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700));
    Ok(ZeroizingTempDir(td))
}

/// Recovers any hot SQLite rollback journals (`-journal`) or WAL sidecars (`-wal`) present
/// in an encrypted workspace cache by staging only those DB + sidecar files in RAM-backed
/// `/dev/shm` (fallback tempdir), running SQLite's built-in recovery/checkpoint, and atomically
/// committing updated ciphertexts + sidecar removals together with `.encrypted_index.json`.
pub(crate) fn checkpoint_encrypted_sqlite_in_cache(
    layout: &SandboxLayout,
    dek: &Dek,
    enc_index: &mut EncryptedWorkspaceIndex,
) -> Result<bool> {
    let mut base_rels: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (rel, meta) in &enc_index.entries {
        if !matches!(meta, EncryptedEntryMeta::File { .. }) { continue; }
        let Some(base) = rel.strip_suffix("-wal").or_else(|| rel.strip_suffix("-journal")) else { continue };
        if matches!(enc_index.entries.get(base), Some(EncryptedEntryMeta::File { .. })) {
            base_rels.insert(base.to_string());
        }
    }
    if base_rels.is_empty() { return Ok(false); }

    let ct_stage = tempfile::Builder::new().prefix(".rsbx_enc_sql_ct_").tempdir_in(&layout.root)?;
    let mut next_index = enc_index.clone();
    let mut updated_rels = Vec::new();
    let mut deleted_rels = Vec::new();
    let mut changed = false;

    for base_rel in base_rels {
        let base_sbx = format!("/workspace/{base_rel}");
        let Some((_, base_raw)) = enc_read_file_bytes(layout, dek, &base_sbx)? else { continue };
        let base_bytes = Zeroizing::new(base_raw);
        if base_bytes.len() < 16 || &base_bytes[..16] != b"SQLite format 3\0" { continue; }

        let stage = create_ram_sql_stage_dir(true)?;
        let stage_db = stage.path().join("db.sqlite");
        fs::write(&stage_db, &*base_bytes)?;

        let mut present_sidecars = Vec::new();
        for suffix in ["-wal", "-shm", "-journal"] {
            let side_rel = format!("{base_rel}{suffix}");
            if matches!(next_index.entries.get(&side_rel), Some(EncryptedEntryMeta::File { .. }))
                && let Some((_, side_raw)) = enc_read_file_bytes(layout, dek, &format!("/workspace/{side_rel}"))?
            {
                let side_bytes = Zeroizing::new(side_raw);
                fs::write(stage.path().join(format!("db.sqlite{suffix}")), &*side_bytes)?;
                present_sidecars.push((suffix, side_rel));
            }
        }

        checkpoint_sqlite_wals_in_dir(stage.path());

        let recovered_bytes = Zeroizing::new(fs::read(&stage_db)?);
        if recovered_bytes.as_slice() != base_bytes.as_slice() {
            let mode = match next_index.entries.get(&base_rel) {
                Some(EncryptedEntryMeta::File { mode, .. }) => *mode,
                _ => 0o600,
            };
            let (plain_size, plain_sha256, cipher_sha256) = crate::storage::encrypted_ws::stage_encrypted_bytes_to_dir(
                &layout.id, ct_stage.path(), dek, &base_rel, &recovered_bytes,
            )?;
            next_index.entries.insert(base_rel.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode });
            updated_rels.push(base_rel.clone());
            changed = true;
        }
        for (suffix, side_rel) in present_sidecars {
            let side_stage = stage.path().join(format!("db.sqlite{suffix}"));
            let side_meta = fs::symlink_metadata(&side_stage).ok();
            let remove_sidecar = match side_meta {
                None => true,
                Some(m) => suffix == "-shm" || m.len() == 0,
            };
            if remove_sidecar {
                next_index.entries.remove(&side_rel);
                deleted_rels.push(side_rel);
                changed = true;
            } else {
                let updated = Zeroizing::new(fs::read(&side_stage)?);
                let mode = match next_index.entries.get(&side_rel) {
                    Some(EncryptedEntryMeta::File { mode, .. }) => *mode,
                    _ => 0o600,
                };
                let (plain_size, plain_sha256, cipher_sha256) = crate::storage::encrypted_ws::stage_encrypted_bytes_to_dir(
                    &layout.id, ct_stage.path(), dek, &side_rel, &updated,
                )?;
                next_index.entries.insert(side_rel.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode });
                updated_rels.push(side_rel);
                changed = true;
            }
        }
    }
    if changed {
        crate::storage::encrypted_ws::commit_encrypted_delta_with_deletes(
            layout, dek, ct_stage.path(), &updated_rels, &deleted_rels, &next_index,
        )?;
        *enc_index = next_index;
    }
    Ok(changed)
}

fn open_ro_conn(layout: &SandboxLayout, dek: Option<&Dek>, sbx_path: &str, rel: &Path, privileged: bool) -> Result<Option<Connection>> {
    if privileged && sbx_path == DEFAULT_SQLITE_DB_PATH && layout.config_path().is_file()
        && let Some(data) = layout.load_config()?.keychain_db
    {
        if data.is_empty() { return Ok(None); }
        let conn = metadata_conn(layout, dek, &data)?;
        configure_connection(&conn, true, true)?;
        return Ok(Some(conn));
    }

    let conn = if let Some(dek) = dek {
        let (index, existing) = enc_read_bytes_with_index(layout, dek, sbx_path)?;
        let Some((resolved_rel, plain_bytes)) = existing else { return Ok(None) };
        let has_sidecar = ["-wal", "-journal"].iter().any(|suf| {
            matches!(index.entries.get(&format!("{resolved_rel}{suf}")), Some(EncryptedEntryMeta::File { .. }))
        });
        let effective = if has_sidecar && plain_bytes.len() >= 16 && &plain_bytes[..16] == b"SQLite format 3\0" {
            let stage = create_ram_sql_stage_dir(true)?;
            let stage_db = stage.path().join("db.sqlite");
            fs::write(&stage_db, &*plain_bytes)?;
            for suffix in ["-wal", "-shm", "-journal"] {
                let side_rel = format!("{resolved_rel}{suffix}");
                if matches!(index.entries.get(&side_rel), Some(EncryptedEntryMeta::File { .. }))
                    && let Some((_, side_raw)) = enc_read_file_bytes(layout, dek, &format!("/workspace/{side_rel}"))?
                {
                    let side_bytes = Zeroizing::new(side_raw);
                    fs::write(stage.path().join(format!("db.sqlite{suffix}")), &*side_bytes)?;
                }
            }
            recover_staged_sqlite_db(&stage_db, sbx_path)?;
            Zeroizing::new(fs::read(&stage_db)?)
        } else {
            plain_bytes
        };
        open_in_memory_from_bytes(&effective, true)?
    } else {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            use std::os::unix::fs::FileExt;
            use std::os::unix::io::AsRawFd;
            // ST-06: Resolve in-workspace symlinks (e.g. `link.db -> real/app.db`) to the real
            // confined `(parent_fd, leaf)` BEFORE looking up `-wal`/`-shm`/`-journal` sidecars,
            // matching `with_rw_conn` so read-only queries never silently miss WAL updates.
            let (parent_fd, leaf, _) = match resolve_confined_leaf_beneath(&layout.workspace_dir(), rel, false, true) {
                Ok(v) => v,
                Err(e) if e.code == ErrorCode::FileNotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            let Some((mut file, _, _)) = open_anchored_regular_opt(parent_fd.as_raw_fd(), &leaf, sbx_path)? else {
                return Ok(None);
            };
            let mut hdr = [0u8; 20];
            let mut needs_sidecar = file.read_at(&mut hdr, 0).unwrap_or(0) >= 20 && (hdr[18] == 2 || hdr[19] == 2);
            let mut sidecar_fds: Vec<(&str, fs::File)> = Vec::new();
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sb = leaf.as_bytes().to_vec();
                sb.extend_from_slice(suffix.as_bytes());
                let side_os = OsString::from_vec(sb);
                if let Some((sf, _, _)) = open_anchored_regular_opt(parent_fd.as_raw_fd(), &side_os, &format!("{sbx_path}{suffix}"))? {
                    needs_sidecar = true;
                    sidecar_fds.push((suffix, sf));
                }
            }
            let c = if needs_sidecar {
                // Stage already-opened confined openat FDs into a private host-only dir (0700)
                // so neither intermediate-dir nor sidecar symlink TOCTOU can ever escape (ST-02).
                let stage = create_ram_sql_stage_dir(false)?;
                let stage_db = stage.path().join("db.sqlite");
                copy_fd_to_path_cow(&mut file, &stage_db)?;
                for (suffix, mut sf) in sidecar_fds {
                    copy_fd_to_path_cow(&mut sf, &stage.path().join(format!("db.sqlite{suffix}")))?;
                }
                recover_staged_sqlite_db(&stage_db, sbx_path)?;
                let recovered = Zeroizing::new(fs::read(&stage_db)?);
                open_in_memory_from_bytes(&recovered, true)?
            } else {
                // Open directly via `/proc/self/fd/<fd>` while holding confined openat FD (no NOFOLLOW on magic link).
                Connection::open_with_flags(format!("/proc/self/fd/{}", file.as_raw_fd()), OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
                    .map_err(map_sqlite_err)?
            };
            drop(file);
            drop(parent_fd);
            c
        }
        #[cfg(not(target_os = "linux"))]
        {
            let host_path = match resolve_confined_in_workspace(&layout.workspace_dir(), rel, false, false) {
                Ok(p) => p,
                Err(e) if e.code == ErrorCode::FileNotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            match fs::symlink_metadata(&host_path) {
                Ok(m) if m.file_type().is_file() => {}
                Ok(m) if m.file_type().is_symlink() => return Err(SandboxError::path_escape(format!("refusing to follow sqlite symlink '{sbx_path}'"))),
                Ok(_) => return Err(SandboxError::invalid_arg(format!("sqlite db_path '{sbx_path}' must refer to a regular file"))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            }
            reject_unsafe_sqlite_sidecars(&host_path, sbx_path)?;
            Connection::open_with_flags(&host_path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW)
                .map_err(map_sqlite_err)?
        }
    };
    if !privileged {
        let temp_cap = layout
            .load_config()
            .ok()
            .map(|c| c.limits.storage_quota_bytes)
            .filter(|&q| q > 0)
            .unwrap_or(64 * 1024 * 1024)
            .min(64 * 1024 * 1024);
        apply_ro_temp_page_limit(&conn, temp_cap)?;
    }
    configure_connection(&conn, true, privileged)?;
    Ok(Some(conn))
}

#[allow(clippy::too_many_arguments)]
fn with_rw_conn<T, F>(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    sbx_path: &str,
    rel: &Path,
    quota_bytes: u64,
    create_if_missing: bool,
    privileged: bool,
    f: F,
) -> Result<Option<(T, u64)>>
where
    F: FnOnce(&mut Connection) -> Result<(T, bool)>,
{
    if privileged && sbx_path == DEFAULT_SQLITE_DB_PATH && layout.config_path().is_file() {
        let mut cfg = layout.load_config()?;
        if let Some(data) = &cfg.keychain_db {
            let mut conn = metadata_conn(layout, dek, data)?;
            configure_connection(&conn, false, true)?;
            let (out, dirty) = f(&mut conn)?;
            if !dirty { return Ok(Some((out, cfg.keychain_storage_bytes()))); }
            let serialized = ZeroizingSerializedData::from_conn(&conn)?;
            let size = serialized.len() as u64;
            let delta = size.saturating_sub(cfg.keychain_storage_bytes());
            if quota_bytes > 0 {
                if let Some(d) = dek {
                    let index = crate::storage::encrypted_ws::load_encrypted_index(layout, d)?;
                    if delta > enc_remaining_quota_bytes(layout, &index, 0, quota_bytes) {
                        return Err(SandboxError::quota(format!("keychain write would exceed sandbox storage quota ({quota_bytes} bytes)")));
                    }
                } else {
                    layout.check_quota_for_write(delta, quota_bytes)?;
                }
            }
            save_metadata_bytes(layout, dek, &mut cfg, &serialized)?;
            return Ok(Some((out, size)));
        }
    }

    if let Some(dek) = dek {
        let (mut index, mut existing) = enc_read_bytes_with_index(layout, dek, sbx_path)?;
        let resolved_rel = existing
            .as_ref()
            .map(|(r, _)| r.clone())
            .unwrap_or_else(|| crate::storage::rel_to_str(rel).unwrap_or_default());
        let has_sidecar = !resolved_rel.is_empty() && ["-wal", "-journal"].iter().any(|suf| {
            matches!(index.entries.get(&format!("{resolved_rel}{suf}")), Some(EncryptedEntryMeta::File { .. }))
        });
        if has_sidecar {
            if checkpoint_encrypted_sqlite_in_cache(layout, dek, &mut index)? {
                let (refreshed_idx, refreshed_bytes) = enc_read_bytes_with_index(layout, dek, sbx_path)?;
                index = refreshed_idx;
                existing = refreshed_bytes;
            }
            for suffix in ["-wal", "-journal"] {
                if matches!(
                    index.entries.get(&format!("{resolved_rel}{suffix}")),
                    Some(EncryptedEntryMeta::File { plain_size, .. }) if *plain_size > 0
                ) {
                    return Err(SandboxError::io_err(format!(
                        "failed to recover sqlite sidecar '{sbx_path}{suffix}' before write"
                    )));
                }
            }
        }
        if existing.is_none() && !create_if_missing { return Ok(None); }
        let existing_len = existing.as_ref().map_or(0, |(_, b)| b.len() as u64);
        let mut conn = match existing {
            Some((_, plain)) => open_in_memory_from_bytes(&plain, false)?,
            None => Connection::open_in_memory().map_err(map_sqlite_err)?,
        };
        if quota_bytes > 0 {
            apply_precommit_page_limit(&conn, enc_remaining_quota_bytes(layout, &index, existing_len, quota_bytes))?;
        } else {
            apply_ro_temp_page_limit(&conn, 64 * 1024 * 1024)?;
        }
        configure_connection(&conn, false, privileged)?;
        let (out, dirty) = f(&mut conn)?;
        if !dirty { return Ok(Some((out, 0))); }
        let serialized = ZeroizingSerializedData::from_conn(&conn)?;
        let db_size_bytes = serialized.len() as u64;
        enc_write_bytes_with_index(layout, dek, &mut index, sbx_path, &serialized, quota_bytes)?;
        return Ok(Some((out, db_size_bytes)));
    }

    // PE-02: Reuse the hardened short-TTL `.usage_cache.json` fast path instead of walking the
    // entire workspace tree on every `db_exec`.
    let current_usage = if create_if_missing {
        let cur = layout.cached_or_fresh_usage_for_quota(quota_bytes);
        layout.check_quota_with_current(cur, 0, quota_bytes)?;
        Some(cur)
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    {
        use std::ffi::{CString, OsString};
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;

        // ST-02: Anchor parent dir via openat(O_DIRECTORY|O_NOFOLLOW)+mkdirat, open leaf & sidecars
        // via openat(O_NOFOLLOW|O_NONBLOCK), execute SQLite in a private 0700 stage dir under
        // `layout.root`, and atomically install via `renameat(stage_fd, "db.sqlite", parent_fd, leaf)`.
        let (parent_fd, leaf, _) = match resolve_confined_leaf_beneath(&layout.workspace_dir(), rel, create_if_missing, true) {
            Ok(v) => v,
            Err(e) if !create_if_missing && e.code == ErrorCode::FileNotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let existing_db = open_anchored_regular_opt(parent_fd.as_raw_fd(), &leaf, sbx_path)?;
        if existing_db.is_none() && !create_if_missing {
            return Ok(None);
        }
        let mut sidecar_fds: Vec<(&str, fs::File)> = Vec::new();
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sb = leaf.as_bytes().to_vec();
            sb.extend_from_slice(suffix.as_bytes());
            let side_os = OsString::from_vec(sb);
            if let Some((sf, _, _)) = open_anchored_regular_opt(parent_fd.as_raw_fd(), &side_os, &format!("{sbx_path}{suffix}"))? {
                sidecar_fds.push((suffix, sf));
            }
        }
        let (existing_db_bytes, target_mode) = match existing_db {
            Some((_, sz, mode)) => (sz, mode | 0o600),
            None => (0, 0o644),
        };
        let stage = tempfile::Builder::new().prefix(".rsbx_sql_stage_").tempdir_in(&layout.root)?;
        let _ = fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700));
        let stage_db = stage.path().join("db.sqlite");
        if let Some((mut src_f, _, _)) = existing_db {
            copy_fd_to_path_cow(&mut src_f, &stage_db)?;
        }
        for (suffix, mut sf) in sidecar_fds {
            copy_fd_to_path_cow(&mut sf, &stage.path().join(format!("db.sqlite{suffix}")))?;
        }

        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if create_if_missing { flags |= OpenFlags::SQLITE_OPEN_CREATE; }
        let mut conn = Connection::open_with_flags(&stage_db, flags).map_err(map_sqlite_err)?;
        let exec_res = (|| -> Result<(T, bool)> {
            harden_sqlite_engine(&conn)?;
            let _init_watchdog = ProgressTimeoutGuard::start(&conn, Duration::from_secs(5));
            conn.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = DELETE; PRAGMA synchronous = NORMAL;").map_err(map_sqlite_err)?;
            drop(_init_watchdog);
            if quota_bytes > 0 {
                let cur = current_usage.unwrap_or_else(|| layout.cached_or_fresh_usage_for_quota(quota_bytes));
                apply_precommit_page_limit(&conn, quota_bytes.saturating_sub(cur.saturating_sub(existing_db_bytes)))?;
            } else {
                apply_ro_temp_page_limit(&conn, 64 * 1024 * 1024)?;
            }
            configure_connection(&conn, false, privileged)?;
            f(&mut conn)
        })();
        drop(conn);
        let (out, dirty) = match exec_res {
            Ok(v) => v,
            Err(e) => {
                layout.invalidate_usage_cache();
                return Err(e);
            }
        };
        if !dirty {
            return Ok(Some((out, existing_db_bytes)));
        }
        let _ = fs::set_permissions(&stage_db, fs::Permissions::from_mode(target_mode));
        let db_size_bytes = fs::metadata(&stage_db).map(|m| m.len()).unwrap_or(0);
        let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| SandboxError::invalid_arg("sqlite filename contains NUL"))?;
        let mut check_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), &mut check_st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
            let ft = check_st.st_mode & libc::S_IFMT;
            if ft == libc::S_IFLNK {
                return Err(SandboxError::path_escape(format!("refusing to overwrite sqlite symlink '{sbx_path}'")));
            }
            if ft != libc::S_IFREG {
                return Err(SandboxError::invalid_arg(format!("sqlite db_path '{sbx_path}' must refer to a regular file")));
            }
        }
        let stage_dir_f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(stage.path())?;
        if unsafe {
            libc::renameat(stage_dir_f.as_raw_fd(), c"db.sqlite".as_ptr(), parent_fd.as_raw_fd(), c_leaf.as_ptr())
        } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EXDEV) {
                // Cross-device fallback (e.g. if workspace is on a distinct mount): write via anchored temp in parent_fd.
                let confined_parent = PathBuf::from(format!("/proc/self/fd/{}", parent_fd.as_raw_fd()));
                let mut tmp = tempfile::Builder::new().prefix(".rsbx_sql_mv_").tempfile_in(&confined_parent)?;
                let mut src_db = fs::File::open(&stage_db)?;
                std::io::copy(&mut src_db, tmp.as_file_mut())?;
                let _ = tmp.as_file().set_permissions(fs::Permissions::from_mode(target_mode));
                tmp.persist(confined_parent.join(&leaf)).map_err(|e| SandboxError::io(sbx_path, e.error))?;
            } else {
                return Err(SandboxError::io(sbx_path, err));
            }
        }
        // Clean up any pre-existing `-wal`/`-shm`/`-journal` sidecars in `parent_fd` now that
        // SQLite checkpointed and switched to `journal_mode = DELETE`.
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sb = leaf.as_bytes().to_vec();
            sb.extend_from_slice(suffix.as_bytes());
            if let Ok(cs) = CString::new(sb) {
                let _ = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cs.as_ptr(), 0) };
            }
        }
        drop(parent_fd);
        layout.record_usage_delta(existing_db_bytes, db_size_bytes);
        Ok(Some((out, db_size_bytes)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let host_path = if create_if_missing {
            let p = resolve_confined_in_workspace(&layout.workspace_dir(), rel, true, true)?;
            if let Some(parent) = p.parent() { fs::create_dir_all(parent)?; }
            p
        } else {
            let p = match resolve_confined_in_workspace(&layout.workspace_dir(), rel, true, false) {
                Ok(p) => p,
                Err(e) if e.code == ErrorCode::FileNotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            if !p.is_file() { return Ok(None); }
            p
        };

        let (existed_before, existing_db_bytes) = match fs::symlink_metadata(&host_path) {
            Ok(m) if m.file_type().is_file() => (true, m.len()),
            Ok(_) => return Err(SandboxError::invalid_arg(format!("sqlite db_path '{sbx_path}' must refer to a regular file"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, 0),
            Err(e) => return Err(e.into()),
        };
        reject_unsafe_sqlite_sidecars(&host_path, sbx_path)?;

        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if create_if_missing { flags |= OpenFlags::SQLITE_OPEN_CREATE; }
        let mut conn = Connection::open_with_flags(&host_path, flags).map_err(map_sqlite_err)?;
        let exec_res = (|| -> Result<T> {
            // Harden C engine limits & defensive mode BEFORE running any PRAGMAs on an untrusted DB.
            harden_sqlite_engine(&conn)?;
            let _init_watchdog = ProgressTimeoutGuard::start(&conn, Duration::from_secs(5));
            conn.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = DELETE; PRAGMA synchronous = NORMAL;").map_err(map_sqlite_err)?;
            drop(_init_watchdog);
            if quota_bytes > 0 {
                let cur = current_usage.unwrap_or_else(|| layout.cached_or_fresh_usage_for_quota(quota_bytes));
                apply_precommit_page_limit(&conn, quota_bytes.saturating_sub(cur.saturating_sub(existing_db_bytes)))?;
            } else {
                apply_ro_temp_page_limit(&conn, 64 * 1024 * 1024)?;
            }
            configure_connection(&conn, false, privileged)?;
            Ok(f(&mut conn)?.0)
        })();
        drop(conn);
        let out = match exec_res {
            Ok(v) => v,
            Err(e) => {
                if !existed_before {
                    let _ = fs::remove_file(&host_path);
                    for suffix in ["-journal", "-wal", "-shm"] { let _ = fs::remove_file(sidecar_path(&host_path, suffix)); }
                }
                layout.invalidate_usage_cache();
                return Err(e);
            }
        };
        let db_size_bytes = fs::metadata(&host_path).map(|m| m.len()).unwrap_or(0);
        layout.record_usage_delta(existing_db_bytes, db_size_bytes);
        Ok(Some((out, db_size_bytes)))
    }
}

fn clamp_timeout_ms(timeout_ms: Option<u64>) -> Duration {
    Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_SQLITE_TIMEOUT_MS).clamp(50, MAX_SQLITE_TIMEOUT_MS))
}

fn bytes_to_sqlite_owned_data_normalized(bytes: &[u8]) -> Result<OwnedData> {
    ensure_sqlite_heap_limits();
    let sz = bytes.len();
    let ptr = unsafe { rusqlite::ffi::sqlite3_malloc64(sz.max(1) as u64) } as *mut u8;
    let non_null = NonNull::new(ptr).ok_or_else(|| SandboxError::io_err(format!("sqlite3_malloc64 failed allocating {sz} bytes")))?;
    if sz > 0 {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), non_null.as_ptr(), sz);
            // Cleanly-closed WAL-mode DBs retain format version 2 in header bytes [18..20];
            // normalize 2 -> 1 in-place for SQLite's `memdb` VFS without a second full-DB copy.
            if sz >= 100 && &bytes[..16] == b"SQLite format 3\0" && (bytes[18] == 2 || bytes[19] == 2) {
                *non_null.as_ptr().add(18) = 1;
                *non_null.as_ptr().add(19) = 1;
            }
        }
    }
    Ok(unsafe { OwnedData::from_raw_nonnull(non_null, sz) })
}

fn apply_ro_temp_page_limit(conn: &Connection, max_temp_bytes: u64) -> Result<()> {
    let page_size: u64 = conn.query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
        .ok().and_then(|v| u64::try_from(v).ok()).filter(|&v| v >= 512).unwrap_or(4096);
    let max_pages = (max_temp_bytes / page_size).clamp(1, i32::MAX as u64);
    conn.execute_batch(&format!("PRAGMA temp_store = MEMORY; PRAGMA temp.max_page_count = {max_pages};"))
        .map_err(map_sqlite_err)
}

fn apply_precommit_page_limit(conn: &Connection, max_db_bytes: u64) -> Result<()> {
    let page_size: u64 = conn.query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
        .ok().and_then(|v| u64::try_from(v).ok()).filter(|&v| v >= 512).unwrap_or(4096);
    let max_pages = (max_db_bytes / page_size).clamp(1, i32::MAX as u64);
    conn.execute_batch(&format!("PRAGMA temp_store = MEMORY; PRAGMA max_page_count = {max_pages}; PRAGMA temp.max_page_count = {max_pages};")).map_err(map_sqlite_err)
}

fn configure_connection(conn: &Connection, read_only: bool, privileged: bool) -> Result<()> {
    harden_sqlite_engine(conn)?;
    let pragmas = if read_only {
        "PRAGMA temp_store = MEMORY; PRAGMA cache_size = -8192; PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;"
    } else if privileged {
        "PRAGMA temp_store = MEMORY; PRAGMA busy_timeout = 5000;"
    } else {
        "PRAGMA temp_store = MEMORY; PRAGMA cache_size = -8192; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"
    };
    conn.execute_batch(pragmas).map_err(map_sqlite_err)?;
    if !privileged {
        conn.authorizer(Some(move |ctx: AuthContext<'_>| authorize_context(ctx, read_only)));
    }
    Ok(())
}

fn is_internal_ident(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with(INTERNAL_TABLE_PREFIX)
}

fn references_internal_table(action: AuthAction<'_>) -> bool {
    match action {
        AuthAction::CreateIndex { index_name: a, table_name: b }
        | AuthAction::CreateTempIndex { index_name: a, table_name: b }
        | AuthAction::DropIndex { index_name: a, table_name: b }
        | AuthAction::DropTempIndex { index_name: a, table_name: b }
        | AuthAction::CreateTrigger { trigger_name: a, table_name: b }
        | AuthAction::CreateTempTrigger { trigger_name: a, table_name: b }
        | AuthAction::DropTrigger { trigger_name: a, table_name: b }
        | AuthAction::DropTempTrigger { trigger_name: a, table_name: b } => is_internal_ident(a) || is_internal_ident(b),
        AuthAction::CreateTable { table_name: n } | AuthAction::CreateTempTable { table_name: n }
        | AuthAction::Delete { table_name: n } | AuthAction::DropTable { table_name: n }
        | AuthAction::DropTempTable { table_name: n } | AuthAction::Insert { table_name: n }
        | AuthAction::Read { table_name: n, .. } | AuthAction::Update { table_name: n, .. }
        | AuthAction::AlterTable { table_name: n, .. } | AuthAction::Analyze { table_name: n }
        | AuthAction::CreateVtable { table_name: n, .. } | AuthAction::DropVtable { table_name: n, .. }
        | AuthAction::CreateView { view_name: n } | AuthAction::CreateTempView { view_name: n }
        | AuthAction::DropView { view_name: n } | AuthAction::DropTempView { view_name: n }
        | AuthAction::Reindex { index_name: n } => is_internal_ident(n),
        AuthAction::Pragma { pragma_name, pragma_value } => is_internal_ident(pragma_name) || pragma_value.is_some_and(is_internal_ident),
        AuthAction::Unknown { arg1, arg2, .. } => arg1.is_some_and(is_internal_ident) || arg2.is_some_and(is_internal_ident),
        _ => false,
    }
}

fn is_catalog_table(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "sqlite_master" | "sqlite_schema" | "sqlite_temp_master" | "sqlite_temp_schema")
}

fn authorize_context(ctx: AuthContext<'_>, read_only: bool) -> Authorization {
    if ctx.accessor.is_some() && let AuthAction::Read { table_name, .. } = ctx.action && is_catalog_table(table_name) {
        return Authorization::Deny;
    }
    authorize_action(ctx.action, read_only)
}

fn is_blocked_internal_vtab(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "dbstat" | "sqlite_dbpage" | "sqlite_dbdata" | "sqlite_stmt" | "pragma_table_list"
    )
}

fn authorize_action(action: AuthAction<'_>, read_only: bool) -> Authorization {
    if references_internal_table(action) { return Authorization::Deny; }
    if let AuthAction::Read { table_name, .. } = action && is_blocked_internal_vtab(table_name) {
        return Authorization::Deny;
    }
    match action {
        AuthAction::Attach { .. } | AuthAction::Detach { .. } | AuthAction::CreateVtable { .. }
        | AuthAction::DropVtable { .. } | AuthAction::Unknown { .. } => Authorization::Deny,
        AuthAction::Pragma { pragma_name, pragma_value } => {
            let lower = pragma_name.to_ascii_lowercase();
            let allowed_read = (pragma_value.is_some() && READ_ONLY_ARG_PRAGMAS.contains(&lower.as_str()))
                || (pragma_value.is_none() && READ_ONLY_NOARG_PRAGMAS.contains(&lower.as_str()));
            if allowed_read || (!read_only && ALLOWED_RW_SET_PRAGMAS.contains(&lower.as_str())) {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Function { .. } | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Insert { .. } | AuthAction::Update { .. } | AuthAction::Delete { .. }
        | AuthAction::CreateTable { .. } | AuthAction::CreateTempTable { .. } | AuthAction::DropTable { .. }
        | AuthAction::DropTempTable { .. } | AuthAction::AlterTable { .. } | AuthAction::CreateIndex { .. }
        | AuthAction::CreateTempIndex { .. } | AuthAction::DropIndex { .. } | AuthAction::DropTempIndex { .. }
        | AuthAction::CreateView { .. } | AuthAction::CreateTempView { .. } | AuthAction::DropView { .. }
        | AuthAction::DropTempView { .. } | AuthAction::CreateTrigger { .. } | AuthAction::CreateTempTrigger { .. }
        | AuthAction::DropTrigger { .. } | AuthAction::DropTempTrigger { .. } | AuthAction::Analyze { .. }
        | AuthAction::Reindex { .. } | AuthAction::Savepoint { .. } => {
            if read_only { Authorization::Deny } else { Authorization::Allow }
        }
        _ => Authorization::Deny,
    }
}

struct ProgressTimeoutGuard<'a>(&'a Connection);
impl<'a> ProgressTimeoutGuard<'a> {
    fn start(conn: &'a Connection, timeout: Duration) -> Self {
        let deadline = Instant::now() + timeout;
        conn.progress_handler(256, Some(move || Instant::now() >= deadline));
        Self(conn)
    }
}
impl Drop for ProgressTimeoutGuard<'_> {
    fn drop(&mut self) { self.0.progress_handler(0, None::<fn() -> bool>); }
}

fn db_has_internal_objects(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE lower(name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' OR lower(tbl_name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' LIMIT 1",
        [],
        |r| r.get::<_, i64>(0),
    )
    .is_ok()
}

/// Tokenizes SQLite SQL and rewrites table references to `sqlite_master`, `sqlite_schema`,
/// `sqlite_temp_master`, or `sqlite_temp_schema` (including single-quoted `'sqlite_master'`,
/// double-quoted, backtick, bracketed, and optional `main.`/`temp.` schema prefixes) ONLY in
/// table-reference positions (`FROM`/`JOIN`/comma-join/parenthesized join) into an inline
/// filtered subquery excluding `__rsandbox_*` rows. Also preserves CTE shadowing, user aliases
/// (`AS m` / `m`), column/DDL identifiers named `sqlite_master`, and strips `main.`/`temp.` from
/// 3-part column qualifiers (`main.sqlite_master.col` -> `sqlite_master.col`) (ST-07).
fn rewrite_catalog_references(sql: &str) -> String {
    #[derive(Clone, Debug)]
    enum TokKind {
        Unquoted(String),
        QuotedIdent(String),
        SingleQuoted(String),
        Punct(u8),
        Other,
    }
    #[derive(Clone, Debug)]
    struct Tok {
        start: usize,
        end: usize,
        kind: TokKind,
    }
    impl Tok {
        fn unquoted_kw(&self) -> Option<&str> {
            match &self.kind {
                TokKind::Unquoted(s) => Some(s.as_str()),
                _ => None,
            }
        }
        fn ident_str(&self) -> Option<&str> {
            match &self.kind {
                TokKind::Unquoted(s) | TokKind::QuotedIdent(s) => Some(s.as_str()),
                _ => None,
            }
        }
        fn table_name_str(&self) -> Option<&str> {
            match &self.kind {
                TokKind::Unquoted(s) | TokKind::QuotedIdent(s) | TokKind::SingleQuoted(s) => Some(s.as_str()),
                _ => None,
            }
        }
        fn punct(&self) -> Option<u8> {
            match self.kind {
                TokKind::Punct(b) => Some(b),
                _ => None,
            }
        }
    }

    let bytes = sql.as_bytes();
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if (b == b'x' || b == b'X') && bytes.get(i + 1) == Some(&b'\'') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\'' { i += 1; }
            i = (i + 1).min(bytes.len());
            toks.push(Tok { start, end: i, kind: TokKind::Other });
            continue;
        }
        if b == b'\'' {
            let start = i;
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    if bytes.get(i) == Some(&b'\'') {
                        val.push('\'');
                        i += 1;
                        continue;
                    }
                    break;
                }
                let ch = sql[i..].chars().next().unwrap();
                val.push(ch);
                i += ch.len_utf8();
            }
            toks.push(Tok { start, end: i, kind: TokKind::SingleQuoted(val) });
            continue;
        }
        if b == b'"' || b == b'`' {
            let start = i;
            let quote = b;
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == quote {
                    i += 1;
                    if bytes.get(i) == Some(&quote) {
                        val.push(quote as char);
                        i += 1;
                        continue;
                    }
                    break;
                }
                let ch = sql[i..].chars().next().unwrap();
                val.push(ch);
                i += ch.len_utf8();
            }
            toks.push(Tok { start, end: i, kind: TokKind::QuotedIdent(val) });
            continue;
        }
        if b == b'[' {
            let start = i;
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != b']' { i += 1; }
            let val = sql[val_start..i].to_string();
            i = (i + 1).min(bytes.len());
            toks.push(Tok { start, end: i, kind: TokKind::QuotedIdent(val) });
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            toks.push(Tok { start, end: i, kind: TokKind::Other });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') { i += 1; }
            toks.push(Tok { start, end: i, kind: TokKind::Unquoted(sql[start..i].to_string()) });
            continue;
        }
        toks.push(Tok { start: i, end: i + 1, kind: TokKind::Punct(b) });
        i += 1;
    }

    const CLAUSE_KEYWORDS: &[&str] = &[
        "where", "group", "order", "limit", "having", "window", "union", "intersect", "except",
        "join", "inner", "left", "right", "full", "cross", "natural", "outer", "on", "using",
        "set", "values", "indexed", "not", "when", "then", "else", "end", "returning",
    ];
    const END_FROM_KEYWORDS: &[&str] = &[
        "where", "group", "order", "limit", "having", "window", "union", "intersect", "except",
        "set", "values", "returning",
    ];

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CteState {
        None,
        ExpectName,
        ExpectAs,
        ExpectBodyParen,
        AfterBody,
    }
    #[derive(Clone)]
    struct Scope {
        in_from: bool,
        expect_table: bool,
        cte_state: CteState,
        cte_recursive: bool,
        pending_cte: Option<String>,
        defines_cte_on_close: Option<String>,
        cte_names: std::collections::HashSet<String>,
    }
    impl Scope {
        fn new(cte_names: std::collections::HashSet<String>) -> Self {
            Self {
                in_from: false,
                expect_table: false,
                cte_state: CteState::None,
                cte_recursive: false,
                pending_cte: None,
                defines_cte_on_close: None,
                cte_names,
            }
        }
    }

    let mut scopes = vec![Scope::new(std::collections::HashSet::new())];
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut idx = 0usize;

    while idx < toks.len() {
        let tok = &toks[idx];

        // Statement boundary resets root state and clears CTE definitions from prior statements.
        if tok.punct() == Some(b';') {
            scopes.truncate(1);
            scopes[0] = Scope::new(std::collections::HashSet::new());
            idx += 1;
            continue;
        }

        // Handle parentheses and scope transitions.
        if tok.punct() == Some(b'(') {
            let cur = scopes.last_mut().expect("root scope");
            let child = if cur.cte_state == CteState::ExpectBodyParen {
                let cte_name = cur.pending_cte.take();
                let mut child_ctes = cur.cte_names.clone();
                if cur.cte_recursive && let Some(ref name) = cte_name {
                    child_ctes.insert(name.clone());
                }
                cur.cte_state = CteState::AfterBody;
                let mut s = Scope::new(child_ctes);
                s.defines_cte_on_close = cte_name;
                s
            } else if cur.expect_table {
                // `FROM ( ... )` can be either a subquery `(SELECT ...)` or a parenthesized join `(t1 JOIN t2)`.
                cur.expect_table = false;
                let mut s = Scope::new(cur.cte_names.clone());
                s.in_from = true;
                s.expect_table = true;
                s
            } else {
                Scope::new(cur.cte_names.clone())
            };
            scopes.push(child);
            idx += 1;
            continue;
        }
        if tok.punct() == Some(b')') {
            if scopes.len() > 1 {
                let closed = scopes.pop().expect("non-root scope");
                if let Some(cte_name) = closed.defines_cte_on_close {
                    scopes.last_mut().expect("parent scope").cte_names.insert(cte_name);
                }
            }
            idx += 1;
            continue;
        }

        let cur = scopes.last_mut().expect("root scope");

        // Handle CTE header progression (`WITH [RECURSIVE] name [(cols)] AS [NOT] [MATERIALIZED] (...)`).
        if cur.cte_state == CteState::AfterBody {
            if tok.punct() == Some(b',') {
                cur.cte_state = CteState::ExpectName;
                idx += 1;
                continue;
            }
            cur.cte_state = CteState::None;
            cur.cte_recursive = false;
        }
        match cur.cte_state {
            CteState::ExpectName => {
                if tok.unquoted_kw().is_some_and(|w| w.eq_ignore_ascii_case("recursive")) {
                    cur.cte_recursive = true;
                } else if let Some(name) = tok.ident_str() {
                    cur.pending_cte = Some(name.to_ascii_lowercase());
                    cur.cte_state = CteState::ExpectAs;
                } else {
                    cur.cte_state = CteState::None;
                }
                idx += 1;
                continue;
            }
            CteState::ExpectAs => {
                if tok.unquoted_kw().is_some_and(|w| w.eq_ignore_ascii_case("as")) {
                    cur.cte_state = CteState::ExpectBodyParen;
                }
                idx += 1;
                continue;
            }
            CteState::ExpectBodyParen => {
                if tok.unquoted_kw().is_some_and(|w| w.eq_ignore_ascii_case("not") || w.eq_ignore_ascii_case("materialized")) {
                    idx += 1;
                    continue;
                }
                cur.cte_state = CteState::None;
                cur.pending_cte = None;
            }
            CteState::None | CteState::AfterBody => {}
        }

        // Check if we are right at a table-reference position inside `FROM` / `JOIN` / comma-join.
        if cur.expect_table {
            // Subquery starter inside `FROM (SELECT ...)` / `FROM (WITH ...)` / `FROM (VALUES ...)`.
            if let Some(kw) = tok.unquoted_kw() {
                let kl = kw.to_ascii_lowercase();
                if matches!(kl.as_str(), "select" | "values") {
                    cur.in_from = false;
                    cur.expect_table = false;
                    idx += 1;
                    continue;
                }
                if kl == "with" {
                    cur.in_from = false;
                    cur.expect_table = false;
                    cur.cte_state = CteState::ExpectName;
                    cur.cte_recursive = false;
                    idx += 1;
                    continue;
                }
            }

            // Try matching `[schema.]table` where both unquoted/quoted identifiers AND single-quoted strings
            // are accepted by SQLite in `FROM` clauses (e.g. `FROM 'sqlite_master'`, `FROM main.'sqlite_master'`).
            let (schema_opt, tbl_idx, replace_start) = if idx + 2 < toks.len()
                && toks[idx + 1].punct() == Some(b'.')
                && let Some(schema_raw) = tok.table_name_str()
                && let Some(tbl_raw) = toks[idx + 2].table_name_str()
            {
                (Some((schema_raw.to_ascii_lowercase(), tbl_raw.to_ascii_lowercase())), idx + 2, tok.start)
            } else if let Some(tbl_raw) = tok.table_name_str() {
                (Some((String::new(), tbl_raw.to_ascii_lowercase())), idx, tok.start)
            } else {
                (None, idx, tok.start)
            };

            if let Some((schema_lc, tbl_lc)) = schema_opt {
                cur.expect_table = false;
                let schema_allows_catalog = schema_lc.is_empty() || schema_lc == "main" || schema_lc == "temp";
                let shadowed_by_cte = schema_lc.is_empty() && cur.cte_names.contains(&tbl_lc);
                if schema_allows_catalog && !shadowed_by_cte && is_catalog_table(&tbl_lc) {
                    let effective_src = if !schema_lc.is_empty() {
                        format!("{schema_lc}.{tbl_lc}")
                    } else if tbl_lc.contains("temp") {
                        format!("temp.{tbl_lc}")
                    } else {
                        format!("main.{tbl_lc}")
                    };
                    // Emit `AS <tbl_lc>` ONLY when the caller did not already provide an alias
                    // (explicit `AS alias` or implicit `alias` / `'alias'` / `"alias"`).
                    let needs_alias = match toks.get(tbl_idx + 1) {
                        None => true,
                        Some(next) if matches!(next.punct(), Some(b';' | b')' | b',')) => true,
                        Some(next) => next
                            .unquoted_kw()
                            .is_some_and(|w| CLAUSE_KEYWORDS.contains(&w.to_ascii_lowercase().as_str())),
                    };
                    let subq = format!(
                        "(SELECT type, name, tbl_name, rootpage, sql FROM {effective_src} \
                         WHERE lower(name) NOT LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' \
                           AND lower(tbl_name) NOT LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\'){}",
                        if needs_alias { format!(" AS {tbl_lc}") } else { String::new() }
                    );
                    replacements.push((replace_start, toks[tbl_idx].end, subq));
                }
                idx = tbl_idx + 1;
                continue;
            }
            cur.expect_table = false;
        }

        // Outside table-reference position: strip `main.` / `temp.` from 3-part column references
        // like `main.sqlite_master.name` or `main.sqlite_master.*` so they resolve against the
        // rewritten subquery alias `AS sqlite_master`.
        if idx + 3 < toks.len()
            && toks[idx + 1].punct() == Some(b'.')
            && toks[idx + 3].punct() == Some(b'.')
            && let Some(schema) = tok.ident_str()
            && (schema.eq_ignore_ascii_case("main") || schema.eq_ignore_ascii_case("temp"))
            && let Some(tbl) = toks[idx + 2].ident_str()
            && is_catalog_table(tbl)
        {
            replacements.push((tok.start, toks[idx + 2].start, String::new()));
            idx += 2;
            continue;
        }

        // Keyword and punctuation transitions for `WITH`, `FROM`, `JOIN`, comma-join, and clause end.
        if tok.punct() == Some(b',') {
            if cur.in_from {
                cur.expect_table = true;
            }
            idx += 1;
            continue;
        }
        if let Some(kw) = tok.unquoted_kw() {
            let prev_is_as = idx > 0
                && toks[idx - 1].unquoted_kw().is_some_and(|w| w.eq_ignore_ascii_case("as"));
            let prev_is_dot = idx > 0 && toks[idx - 1].punct() == Some(b'.');
            if !prev_is_as && !prev_is_dot {
                let kl = kw.to_ascii_lowercase();
                if kl == "with" {
                    cur.in_from = false;
                    cur.expect_table = false;
                    cur.cte_state = CteState::ExpectName;
                    cur.cte_recursive = false;
                } else if kl == "from" {
                    let after_delete = idx > 0
                        && toks[idx - 1].unquoted_kw().is_some_and(|w| w.eq_ignore_ascii_case("delete"));
                    if !after_delete {
                        cur.in_from = true;
                        cur.expect_table = true;
                    }
                } else if kl == "join" {
                    cur.in_from = true;
                    cur.expect_table = true;
                } else if kl == "on" || kl == "using" {
                    cur.expect_table = false;
                } else if kl == "window" {
                    // `window` is a non-reserved SQLite keyword valid as an unquoted alias (`FROM (SELECT 1) window, ...`);
                    // only terminate the FROM clause for a genuine `WINDOW <name> AS (` definition (ST-01).
                    let is_window_clause = idx + 3 < toks.len()
                        && toks[idx + 1].ident_str().is_some()
                        && toks[idx + 2].unquoted_kw().is_some_and(|w| w.eq_ignore_ascii_case("as"))
                        && toks[idx + 3].punct() == Some(b'(');
                    if is_window_clause {
                        cur.in_from = false;
                        cur.expect_table = false;
                    }
                } else if END_FROM_KEYWORDS.contains(&kl.as_str()) {
                    cur.in_from = false;
                    cur.expect_table = false;
                }
            }
        }
        idx += 1;
    }

    if replacements.is_empty() {
        return sql.to_string();
    }
    let mut out = String::with_capacity(sql.len() + replacements.len() * 192);
    let mut cursor = 0usize;
    for (start, end, rep) in replacements {
        if start < cursor { continue; }
        out.push_str(&sql[cursor..start]);
        out.push_str(&rep);
        cursor = end;
    }
    out.push_str(&sql[cursor..]);
    out
}

fn execute_read_query(conn: &Connection, db_path: &str, sql: &str, params: &Value, max_rows: usize, timeout: Duration) -> Result<DbQueryOutput> {
    if looks_like_multi_stmt(sql) {
        return Err(SandboxError::invalid_arg("db query accepts a single SQL statement only"));
    }
    let _watchdog = ProgressTimeoutGuard::start(conn, timeout);
    let filter_catalog = sql_references_sqlite_catalog(sql);
    let effective_sql: std::borrow::Cow<'_, str> = if filter_catalog && db_has_internal_objects(conn) {
        std::borrow::Cow::Owned(rewrite_catalog_references(sql))
    } else {
        std::borrow::Cow::Borrowed(sql)
    };
    let mut stmt = conn.prepare(&effective_sql).map_err(map_sqlite_err)?;
    bind_json_params(&mut stmt, params)?;

    let col_count = stmt.column_count();
    let columns: Vec<String> = (0..col_count).map(|i| stmt.column_name(i).map(str::to_string).unwrap_or_else(|_| format!("col_{i}"))).collect();
    let (mut rows, mut approx_bytes, mut truncated) = (Vec::new(), 0usize, false);
    let mut raw_rows = stmt.raw_query();
    while let Some(row) = raw_rows.next().map_err(map_sqlite_err)? {
        let mut obj = Map::with_capacity(col_count);
        let mut row_bytes = 2usize;
        for (idx, col_name) in columns.iter().enumerate() {
            let jval = sql_value_ref_to_json(row.get_ref(idx).map_err(map_sqlite_err)?);
            row_bytes = row_bytes.saturating_add(col_name.len()).saturating_add(estimate_json_value_bytes(&jval)).saturating_add(4);
            obj.insert(col_name.clone(), jval);
        }
        if filter_catalog && row_mentions_internal_table(&obj) { continue; }
        if rows.len() >= max_rows || (!rows.is_empty() && approx_bytes.saturating_add(row_bytes) > MAX_SQLITE_RESULT_JSON_BYTES) {
            truncated = true;
            break;
        }
        if rows.is_empty() && row_bytes > MAX_SQLITE_RESULT_JSON_BYTES {
            return Err(SandboxError::invalid_arg(format!("single query row exceeds maximum response size ({MAX_SQLITE_RESULT_JSON_BYTES} bytes)")));
        }
        approx_bytes = approx_bytes.saturating_add(row_bytes);
        rows.push(obj);
    }
    let row_count = rows.len();
    Ok(DbQueryOutput { db_path: db_path.to_string(), columns, rows, row_count, truncated })
}

fn estimate_json_value_bytes(v: &Value) -> usize {
    match v {
        Value::Null => 4,
        Value::Bool(_) => 5,
        Value::Number(_) => 20,
        Value::String(s) => s.len() + 2,
        Value::Array(a) => a.iter().map(estimate_json_value_bytes).sum::<usize>() + 2,
        Value::Object(m) => m.iter().map(|(k, v)| k.len() + estimate_json_value_bytes(v) + 4).sum::<usize>() + 2,
    }
}

fn snapshot_internal_schema(conn: &Connection) -> Result<Vec<(String, String, String, String)>> {
    query_collect(
        conn,
        "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master \
         WHERE lower(name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' OR lower(tbl_name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' \
         ORDER BY type, name, tbl_name, sql",
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
}

fn verify_internal_schema_unchanged(conn: &Connection, before: &[(String, String, String, String)]) -> Result<()> {
    let temp_cnt: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_temp_master WHERE lower(name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' OR lower(tbl_name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\'",
        [], |r| r.get(0),
    ).map_err(map_sqlite_err)?;
    if snapshot_internal_schema(conn)? != before || temp_cnt > 0 {
        return Err(SandboxError::cmd_denied("modifying, renaming, or attaching triggers/views to internal '__rsandbox_*' objects is forbidden"));
    }
    Ok(())
}

fn verify_keychain_table_integrity(conn: &Connection) -> Result<()> {
    let bad_triggers: i64 = conn.query_row(
        "SELECT (SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND lower(tbl_name) = '__rsandbox_keychain') \
              + (SELECT COUNT(*) FROM sqlite_temp_master WHERE type = 'trigger' AND lower(tbl_name) = '__rsandbox_keychain')",
        [], |r| r.get(0),
    ).map_err(map_sqlite_err)?;
    if bad_triggers > 0 {
        return Err(SandboxError::cmd_denied("refusing privileged keychain write: unexpected trigger detected on '__rsandbox_keychain'"));
    }
    let bad_kind: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE lower(name) = '__rsandbox_keychain' AND type <> 'table'",
        [], |r| r.get(0),
    ).map_err(map_sqlite_err)?;
    if bad_kind > 0 {
        return Err(SandboxError::cmd_denied("refusing privileged keychain write: '__rsandbox_keychain' is not a regular table"));
    }
    Ok(())
}

fn execute_write_batch(conn: &mut Connection, batch: &[SqliteStatementInput], timeout: Duration) -> Result<(u64, i64, usize)> {
    let deadline = Instant::now() + timeout;
    conn.progress_handler(256, Some(move || Instant::now() >= deadline));
    let res = (|| -> Result<(u64, i64, usize)> {
        conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let before_internal = snapshot_internal_schema(&tx)?;
        let has_internal = !before_internal.is_empty();
        tx.authorizer(Some(|ctx: AuthContext<'_>| authorize_context(ctx, false)));
        let user_res: Result<_> = if batch.len() == 1 && is_empty_params(&batch[0].params) && looks_like_multi_stmt(&batch[0].sql) {
            let before = tx.total_changes();
            let eff_sql: std::borrow::Cow<'_, str> = if has_internal && sql_references_sqlite_catalog(&batch[0].sql) {
                std::borrow::Cow::Owned(rewrite_catalog_references(&batch[0].sql))
            } else {
                std::borrow::Cow::Borrowed(&batch[0].sql)
            };
            tx.execute_batch(&eff_sql).map_err(map_sqlite_err)?;
            Ok((tx.total_changes().saturating_sub(before), tx.last_insert_rowid(), 1))
        } else {
            let (mut total_changes, mut executed) = (0u64, 0usize);
            for item in batch {
                if looks_like_multi_stmt(&item.sql) {
                    return Err(SandboxError::invalid_arg("each parameterized or batched statement must contain a single SQL statement"));
                }
                let trimmed = item.sql.trim();
                let eff_sql: std::borrow::Cow<'_, str> = if has_internal && sql_references_sqlite_catalog(trimmed) {
                    std::borrow::Cow::Owned(rewrite_catalog_references(trimmed))
                } else {
                    std::borrow::Cow::Borrowed(trimmed)
                };
                let mut stmt = tx.prepare(&eff_sql).map_err(map_sqlite_err)?;
                bind_json_params(&mut stmt, &item.params)?;
                total_changes = total_changes.saturating_add(stmt.raw_execute().map_err(map_sqlite_err)? as u64);
                executed += 1;
            }
            Ok((total_changes, tx.last_insert_rowid(), executed))
        };
        tx.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        let out = user_res?;
        verify_internal_schema_unchanged(&tx, &before_internal)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    })();
    conn.authorizer(Some(|ctx: AuthContext<'_>| authorize_context(ctx, false)));
    conn.progress_handler(0, None::<fn() -> bool>);
    res
}

fn inspect_schema_on_conn(conn: &Connection, db_path: String) -> Result<DbSchemaOutput> {
    let raw_tables = query_collect(
        conn,
        "SELECT name, type, COALESCE(sql, '') FROM sqlite_master \
         WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' \
           AND lower(name) NOT LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' ORDER BY type, name",
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
    )?;
    let mut tables = Vec::with_capacity(raw_tables.len());
    for (name, kind, sql) in raw_tables {
        let escaped = name.replace('"', "\"\"");
        let columns = query_collect(conn, &format!("PRAGMA table_info(\"{escaped}\")"), |r| {
            Ok(DbColumnInfo {
                name: r.get(1)?,
                col_type: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                notnull: r.get::<_, i64>(3)? != 0,
                default_value: r.get(4)?,
                pk: r.get(5)?,
            })
        })?;
        let indexes = if kind == "table" { query_collect(conn, &format!("PRAGMA index_list(\"{escaped}\")"), |r| r.get(1))? } else { Vec::new() };
        tables.push(DbTableInfo { name, kind, sql, columns, indexes });
    }
    Ok(DbSchemaOutput { db_path, exists: true, tables })
}

fn sql_references_sqlite_catalog(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    ["sqlite_master", "sqlite_schema", "sqlite_temp_master", "sqlite_temp_schema", "pragma_table_list", "table_list"]
        .iter().any(|pat| lower.contains(pat))
}

fn row_mentions_internal_table(obj: &Map<String, Value>) -> bool {
    obj.values().any(|v| v.as_str().is_some_and(|s| s.to_ascii_lowercase().contains(INTERNAL_TABLE_PREFIX)))
}

const CREATE_KEYCHAIN_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS __rsandbox_keychain (key TEXT PRIMARY KEY NOT NULL, value_enc BLOB NOT NULL, updated_at TEXT NOT NULL);";

fn keychain_table_exists(conn: &Connection) -> Result<bool> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1", [KEYCHAIN_TABLE], |r| r.get(0)).map_err(map_sqlite_err)?;
    Ok(n > 0)
}

fn read_all_raw_keychain_rows(conn: &Connection) -> Result<Vec<RawKeychainRow>> {
    if !keychain_table_exists(conn)? { return Ok(Vec::new()); }
    query_collect(conn, "SELECT key, value_enc, updated_at FROM __rsandbox_keychain ORDER BY key ASC", |r| {
        Ok(RawKeychainRow { key: r.get(0)?, value_enc: r.get(1)?, updated_at: r.get(2)? })
    })
}

fn metadata_conn(layout: &SandboxLayout, dek: Option<&Dek>, data: &str) -> Result<Connection> {
    if data.is_empty() { return Connection::open_in_memory().map_err(map_sqlite_err); }
    let decoded = base64::engine::general_purpose::STANDARD.decode(data).map_err(|_| SandboxError::invalid_arg("invalid keychain metadata encoding"))?;
    let plain = Zeroizing::new(match dek {
        Some(d) => crate::crypto::decrypt_bytes(d, &format!("keychain-db:{}", layout.id), &decoded)?,
        None => decoded,
    });
    open_in_memory_from_bytes(&plain, false)
}

fn save_metadata_bytes(layout: &SandboxLayout, dek: Option<&Dek>, cfg: &mut crate::config::SandboxConfig, serialized: &[u8]) -> Result<()> {
    let data = match dek {
        Some(d) => crate::crypto::encrypt_bytes(d, &format!("keychain-db:{}", layout.id), serialized)?,
        None => serialized.to_vec(),
    };
    cfg.keychain_db = Some(base64::engine::general_purpose::STANDARD.encode(data));
    layout.save_config(cfg)
}

pub fn migrate_default_keychain(layout: &SandboxLayout, dek: Option<&Dek>, cfg: &mut crate::config::SandboxConfig) -> Result<()> {
    let rows = if cfg.encryption.is_some() || cfg.keychain_encryption.is_some() {
        snapshot_raw_keychain_rows(layout, dek, DEFAULT_SQLITE_DB_PATH)?
    } else {
        Vec::new()
    };
    if rows.is_empty() {
        cfg.keychain_db = Some(String::new());
        return layout.save_config(cfg);
    }
    let mut conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
    replace_keychain_rows(&mut conn, &rows)?;
    save_metadata_bytes(layout, dek, cfg, &ZeroizingSerializedData::from_conn(&conn)?)
}

fn replace_keychain_rows(conn: &mut Connection, rows: &[RawKeychainRow]) -> Result<()> {
    verify_keychain_table_integrity(conn)?;
    let tx = conn.transaction().map_err(map_sqlite_err)?;
    tx.execute_batch(CREATE_KEYCHAIN_TABLE_SQL).map_err(map_sqlite_err)?;
    tx.execute("DELETE FROM __rsandbox_keychain", []).map_err(map_sqlite_err)?;
    for row in rows {
        tx.execute("INSERT INTO __rsandbox_keychain (key, value_enc, updated_at) VALUES (?1, ?2, ?3)", rusqlite::params![row.key, row.value_enc, row.updated_at]).map_err(map_sqlite_err)?;
    }
    tx.commit().map_err(map_sqlite_err)
}

pub fn restore_raw_keychain_rows(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str, rows: &[RawKeychainRow], quota_bytes: u64) -> Result<()> {
    if rows.is_empty() { return Ok(()); }
    with_privileged_rw_conn(layout, ws_dek, db_path, quota_bytes, |conn| replace_keychain_rows(conn, rows))
}

fn with_privileged_ro_conn<T, F>(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str, f: F) -> Result<Option<T>>
where
    F: FnOnce(&Connection) -> Result<T>,
{
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    open_ro_conn(layout, ws_dek, &sbx_path, &rel, true)?.map(|c| f(&c)).transpose()
}

fn with_privileged_rw_conn<T, F>(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str, quota_bytes: u64, f: F) -> Result<T>
where
    F: FnOnce(&mut Connection) -> Result<T>,
{
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    Ok(with_rw_conn(layout, ws_dek, &sbx_path, &rel, quota_bytes, true, true, |c| Ok((f(c)?, true)))?.expect("create_if_missing=true always yields Some").0)
}

pub fn keychain_set(layout: &SandboxLayout, ws_dek: Option<&Dek>, cipher: &KeychainCipher, db_path: &str, key: &str, value: &str, quota_bytes: u64) -> Result<KeychainMeta> {
    keychain_set_many(layout, ws_dek, cipher, db_path, &[(key, value)], quota_bytes)?
        .pop()
        .ok_or_else(|| SandboxError::io_err("keychain_set_many returned empty result"))
}

pub fn keychain_set_vault_ref(layout: &SandboxLayout, ws_dek: Option<&Dek>, cipher: &KeychainCipher, db_path: &str, key: &str, vault_uri: &str, quota_bytes: u64) -> Result<KeychainMeta> {
    keychain_set_stored_many(
        layout,
        ws_dek,
        cipher,
        db_path,
        &[(key, KeychainStoredValue::VaultRef(vault_uri.to_string()))],
        quota_bytes,
    )?
    .pop()
    .ok_or_else(|| SandboxError::io_err("keychain_set_stored_many returned empty result"))
}

pub fn keychain_set_many(layout: &SandboxLayout, ws_dek: Option<&Dek>, cipher: &KeychainCipher, db_path: &str, entries: &[(&str, &str)], quota_bytes: u64) -> Result<Vec<KeychainMeta>> {
    let typed: Vec<(&str, KeychainStoredValue)> = entries
        .iter()
        .map(|&(k, v)| (k, KeychainStoredValue::Literal(Zeroizing::new(v.to_string()))))
        .collect();
    keychain_set_stored_many(layout, ws_dek, cipher, db_path, &typed, quota_bytes)
}

pub fn keychain_set_stored_many(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    cipher: &KeychainCipher,
    db_path: &str,
    entries: &[(&str, KeychainStoredValue)],
    quota_bytes: u64,
) -> Result<Vec<KeychainMeta>> {
    if entries.is_empty() { return Ok(Vec::new()); }
    let updated_at = Utc::now().to_rfc3339();
    let mut prepared = Vec::with_capacity(entries.len());
    for (key, stored) in entries {
        validate_keychain_key(key)?;
        let (byte_len, source) = match stored {
            KeychainStoredValue::Literal(v) => (v.len(), KeychainValueSource::Literal),
            KeychainStoredValue::VaultRef(uri) => (uri.len(), KeychainValueSource::Vault),
        };
        if byte_len > 256 * 1024 {
            return Err(SandboxError::invalid_arg("keychain value exceeds 256 KiB maximum length"));
        }
        prepared.push((*key, source, cipher.encrypt_stored(&layout.id, key, stored)?));
    }
    with_privileged_rw_conn(layout, ws_dek, db_path, quota_bytes, |conn| {
        verify_keychain_table_integrity(conn)?;
        conn.execute_batch(CREATE_KEYCHAIN_TABLE_SQL).map_err(map_sqlite_err)?;
        let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        let mut metas = Vec::with_capacity(prepared.len());
        {
            let mut stmt = tx.prepare(
                "INSERT INTO __rsandbox_keychain (key, value_enc, updated_at) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at",
            ).map_err(map_sqlite_err)?;
            for (key, source, encrypted) in &prepared {
                stmt.execute(rusqlite::params![key, encrypted, &updated_at]).map_err(map_sqlite_err)?;
                metas.push(KeychainMeta {
                    key: (*key).to_string(),
                    updated_at: updated_at.clone(),
                    source: Some(*source),
                });
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(metas)
    })
}

fn fetch_raw_keychain_rows_by_keys(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str, keys: &[&str]) -> Result<Vec<RawKeychainRow>> {
    for k in keys { validate_keychain_key(k)?; }
    if keys.is_empty() { return Ok(Vec::new()); }
    Ok(with_privileged_ro_conn(layout, ws_dek, db_path, |conn| {
        if !keychain_table_exists(conn)? { return Ok(Vec::new()); }
        let mut stmt = conn.prepare("SELECT value_enc, updated_at FROM __rsandbox_keychain WHERE key = ?1").map_err(map_sqlite_err)?;
        let mut out = Vec::with_capacity(keys.len());
        for &k in keys {
            if let Some(r) = stmt.query([k]).map_err(map_sqlite_err)?.next().map_err(map_sqlite_err)? {
                out.push(RawKeychainRow { key: k.to_string(), value_enc: r.get(0).map_err(map_sqlite_err)?, updated_at: r.get(1).map_err(map_sqlite_err)? });
            }
        }
        Ok(out)
    })?.unwrap_or_default())
}

pub fn keychain_get(layout: &SandboxLayout, ws_dek: Option<&Dek>, cipher: &KeychainCipher, db_path: &str, key: &str) -> Result<Option<KeychainEntry>> {
    let raw = fetch_raw_keychain_rows_by_keys(layout, ws_dek, db_path, &[key])?;
    Ok(decrypt_raw_keychain_rows(&layout.id, cipher, &raw)?.remove(key))
}

pub fn keychain_get_many(layout: &SandboxLayout, ws_dek: Option<&Dek>, cipher: &KeychainCipher, db_path: &str, keys: &[String]) -> Result<BTreeMap<String, KeychainEntry>> {
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    decrypt_raw_keychain_rows(&layout.id, cipher, &fetch_raw_keychain_rows_by_keys(layout, ws_dek, db_path, &refs)?)
}

pub fn keychain_list(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str) -> Result<Vec<KeychainMeta>> {
    Ok(with_privileged_ro_conn(layout, ws_dek, db_path, |conn| {
        if !keychain_table_exists(conn)? { return Ok(Vec::new()); }
        query_collect(
            conn,
            "SELECT key, updated_at, substr(value_enc, 1, 6) FROM __rsandbox_keychain ORDER BY key ASC",
            |r| {
                let magic: Vec<u8> = r.get(2)?;
                Ok(KeychainMeta {
                    key: r.get(0)?,
                    updated_at: r.get(1)?,
                    source: detect_keychain_source(&magic),
                })
            },
        )
    })?.unwrap_or_default())
}

pub fn keychain_has_vault_refs(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str) -> Result<bool> {
    Ok(with_privileged_ro_conn(layout, ws_dek, db_path, |conn| {
        if !keychain_table_exists(conn)? { return Ok(false); }
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM __rsandbox_keychain WHERE substr(value_enc, 1, 6) = ?1 LIMIT 1",
                [crate::crypto::KEYCHAIN_VAULT_MAGIC.as_slice()],
                |r| r.get(0),
            )
            .ok();
        Ok(found.is_some())
    })?.unwrap_or(false))
}

pub fn keychain_delete(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str, key: &str, quota_bytes: u64) -> Result<bool> {
    validate_keychain_key(key)?;
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let res = with_rw_conn(layout, ws_dek, &sbx_path, &rel, quota_bytes, false, true, |conn| {
        if !keychain_table_exists(conn)? { return Ok((false, false)); }
        verify_keychain_table_integrity(conn)?;
        let deleted = conn.execute("DELETE FROM __rsandbox_keychain WHERE key = ?1", [key]).map_err(map_sqlite_err)? > 0;
        Ok((deleted, deleted))
    })?;
    Ok(res.is_some_and(|(deleted, _)| deleted))
}

pub fn decrypt_raw_keychain_rows(sandbox_id: &str, cipher: &KeychainCipher, raw_rows: &[RawKeychainRow]) -> Result<BTreeMap<String, KeychainEntry>> {
    let mut map = BTreeMap::new();
    for row in raw_rows {
        let entry = match cipher.decrypt_stored(sandbox_id, &row.key, &row.value_enc)? {
            KeychainStoredValue::Literal(val) => KeychainEntry {
                key: row.key.clone(),
                value: val.to_string(),
                updated_at: row.updated_at.clone(),
                source: Some(KeychainValueSource::Literal),
                vault_ref: None,
            },
            KeychainStoredValue::VaultRef(uri) => KeychainEntry {
                key: row.key.clone(),
                value: String::new(),
                updated_at: row.updated_at.clone(),
                source: Some(KeychainValueSource::Vault),
                vault_ref: Some(uri),
            },
        };
        map.insert(row.key.clone(), entry);
    }
    Ok(map)
}

pub fn keychain_load_all_decrypted(layout: &SandboxLayout, ws_dek: Option<&Dek>, cipher: &KeychainCipher, db_path: &str) -> Result<BTreeMap<String, KeychainEntry>> {
    decrypt_raw_keychain_rows(&layout.id, cipher, &snapshot_raw_keychain_rows(layout, ws_dek, db_path)?)
}

pub fn keychain_load_all_decrypted_from_metadata_b64(layout: &SandboxLayout, ws_dek: Option<&Dek>, cipher: &KeychainCipher, data: &str) -> Result<BTreeMap<String, KeychainEntry>> {
    if data.is_empty() { return Ok(BTreeMap::new()); }
    let conn = metadata_conn(layout, ws_dek, data)?;
    configure_connection(&conn, true, true)?;
    decrypt_raw_keychain_rows(&layout.id, cipher, &read_all_raw_keychain_rows(&conn)?)
}

pub fn snapshot_raw_keychain_rows(layout: &SandboxLayout, ws_dek: Option<&Dek>, db_path: &str) -> Result<Vec<RawKeychainRow>> {
    Ok(with_privileged_ro_conn(layout, ws_dek, db_path, read_all_raw_keychain_rows)?.unwrap_or_default())
}

fn is_empty_params(v: &Value) -> bool {
    matches!(v, Value::Null) || matches!(v, Value::Array(a) if a.is_empty()) || matches!(v, Value::Object(m) if m.is_empty())
}

fn looks_like_multi_stmt(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let (mut i, mut saw_content, mut saw_semi) = (0usize, false, false);
    let (mut head_words, mut saw_create) = (0u8, false);
    let (mut in_trigger, mut in_body, mut case_depth) = (false, false, 0usize);

    while i < bytes.len() {
        match bytes[i] {
            b @ (b'\'' | b'"' | b'`') => {
                if saw_semi { return true; }
                saw_content = true;
                head_words = head_words.saturating_add(1);
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b {
                        i += 1;
                        if bytes.get(i) == Some(&b) { i += 1; continue; }
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b'[' => {
                if saw_semi { return true; }
                saw_content = true;
                head_words = head_words.saturating_add(1);
                i += 1;
                while i < bytes.len() && bytes[i] != b']' { i += 1; }
                i = (i + 1).min(bytes.len());
                continue;
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
                i = (i + 2).min(bytes.len());
                continue;
            }
            b';' => if saw_content && !in_body { saw_semi = true; },
            b if b.is_ascii_alphabetic() || b == b'_' => {
                if saw_semi { return true; }
                saw_content = true;
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
                let word = &sql[start..i];
                if head_words == 0 {
                    saw_create = word.eq_ignore_ascii_case("CREATE");
                } else if saw_create && !in_trigger {
                    if matches!(head_words, 1 | 2) && word.eq_ignore_ascii_case("TRIGGER") {
                        in_trigger = true;
                    } else if !(head_words == 1 && (word.eq_ignore_ascii_case("TEMP") || word.eq_ignore_ascii_case("TEMPORARY"))) {
                        saw_create = false;
                    }
                }
                head_words = head_words.saturating_add(1);
                if in_trigger {
                    if !in_body && word.eq_ignore_ascii_case("BEGIN") { in_body = true; }
                    else if in_body && word.eq_ignore_ascii_case("CASE") { case_depth += 1; }
                    else if in_body && word.eq_ignore_ascii_case("END") {
                        if case_depth > 0 { case_depth -= 1; } else { in_body = false; in_trigger = false; }
                    }
                }
                continue;
            }
            b if !b.is_ascii_whitespace() => { if saw_semi { return true; } saw_content = true; }
            _ => {}
        }
        i += 1;
    }
    false
}

fn bind_json_params(stmt: &mut Statement<'_>, params: &Value) -> Result<()> {
    match params {
        Value::Null => Ok(()),
        Value::Array(arr) => {
            for (i, val) in arr.iter().enumerate() {
                stmt.raw_bind_parameter(i + 1, json_to_sql_value(val)?).map_err(map_sqlite_err)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, val) in map {
                let sql_val = json_to_sql_value(val)?;
                let mut idx = None;
                for prefix in ["", ":", "@", "$"] {
                    let cand = if prefix.is_empty() { std::borrow::Cow::Borrowed(k.as_str()) } else { std::borrow::Cow::Owned(format!("{prefix}{k}")) };
                    if let Some(i) = stmt.parameter_index(&cand).map_err(map_sqlite_err)? { idx = Some(i); break; }
                }
                let idx = idx.ok_or_else(|| SandboxError::invalid_arg(format!("SQL statement has no named parameter matching '{k}'")))?;
                stmt.raw_bind_parameter(idx, sql_val).map_err(map_sqlite_err)?;
            }
            Ok(())
        }
        _ => Err(SandboxError::invalid_arg("SQL params must be null, a JSON array (positional), or a JSON object (named)")),
    }
}

fn json_to_sql_value(val: &Value) -> Result<SqlValue> {
    match val {
        Value::Null => Ok(SqlValue::Null),
        Value::Bool(b) => Ok(SqlValue::Integer(i64::from(*b))),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() { Ok(SqlValue::Integer(i)) }
            else if let Some(f) = n.as_f64() { Ok(SqlValue::Real(f)) }
            else { Err(SandboxError::invalid_arg(format!("numeric SQL parameter out of SQLite range: {n}"))) }
        }
        Value::String(s) => Ok(SqlValue::Text(s.clone())),
        Value::Object(m) if m.len() == 1 && matches!(m.get("$blob_base64"), Some(Value::String(_))) => {
            let b64 = m["$blob_base64"].as_str().unwrap();
            let bytes = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| SandboxError::invalid_arg(format!("invalid $blob_base64 parameter: {e}")))?;
            Ok(SqlValue::Blob(bytes))
        }
        Value::Object(_) | Value::Array(_) => Ok(SqlValue::Text(serde_json::to_string(val)?)),
    }
}

fn sql_value_ref_to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null),
        ValueRef::Text(b) => Value::String(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Blob(b) => json!({ "$blob_base64": base64::engine::general_purpose::STANDARD.encode(b) }),
    }
}

fn map_sqlite_err(e: rusqlite::Error) -> SandboxError {
    if let rusqlite::Error::SqliteFailure(err, _) = &e {
        match err.code {
            rusqlite::ErrorCode::OperationInterrupted => return SandboxError::new(ErrorCode::ExecTimeout, format!("sqlite operation timed out: {e}")),
            rusqlite::ErrorCode::DiskFull | rusqlite::ErrorCode::OutOfMemory => return SandboxError::quota(format!("sqlite storage/memory quota exceeded: {e}")),
            rusqlite::ErrorCode::AuthorizationForStatementDenied | rusqlite::ErrorCode::ReadOnly => {
                return SandboxError::cmd_denied(format!("sqlite security policy denied operation: {e}"));
            }
            _ => {}
        }
    }
    SandboxError::invalid_arg(format!("sqlite error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppContext;
    use crate::crypto::Dek;
    use tempfile::TempDir;

    fn test_ctx(tmp: &TempDir) -> AppContext {
        AppContext { home_dir: tmp.path().to_path_buf(), sync_mode: crate::config::SyncMode::Off, object_store_cfg: None, master_kek: None }
    }
    fn make_layout(ctx: &AppContext, id: &str) -> SandboxLayout {
        let l = SandboxLayout::new(ctx, id);
        l.ensure_dirs().unwrap();
        l
    }
    fn stmt(sql: &str, params: Value) -> SqliteStatementInput { SqliteStatementInput { sql: sql.to_string(), params } }

    #[test]
    fn sqlite_plain_and_encrypted_crud_authorizer_and_timeout() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        let layout = make_layout(&ctx, "sbx_sql_test");
        let quota = 64 * 1024 * 1024;

        assert!(!db_schema(&layout, None, DEFAULT_SQLITE_DB_PATH).unwrap().exists);
        let ex1 = db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, None, &Value::Null, &[
            stmt("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER)", Value::Null),
            stmt("INSERT INTO items (name, qty) VALUES (?1, ?2)", json!(["widget", 10])),
            stmt("INSERT INTO items (name, qty) VALUES (:name, :qty)", json!({"name": "gadget", "qty": 25})),
        ], None, quota).unwrap();
        assert_eq!((ex1.statements_executed, ex1.changes), (3, 2));

        let q1 = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT name, qty FROM items WHERE qty >= :min ORDER BY qty ASC", &json!({"min": 10}), 100, None).unwrap();
        assert_eq!(q1.row_count, 2);
        assert_eq!(q1.rows[0]["name"], "widget");
        assert_eq!(q1.rows[1]["qty"], 25);

        assert!(db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "DELETE FROM items", &Value::Null, 100, None).is_err());
        assert!(db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("ATTACH DATABASE '/tmp/pwn.db' AS pwn"), &Value::Null, &[], None, quota).is_err());

        let schema = db_schema(&layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(schema.exists && schema.tables.len() == 1 && schema.tables[0].name == "items" && schema.tables[0].columns.len() == 3);

        let timeout_err = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT sum(x) FROM cnt", &Value::Null, 10, Some(80)).unwrap_err();
        assert_eq!(timeout_err.code, ErrorCode::ExecTimeout);

        let enc_layout = make_layout(&ctx, "sbx_sql_enc");
        let dek = Dek::generate().unwrap();
        let ex_enc = db_exec(&enc_layout, Some(&dek), "/workspace/vault.db", None, &Value::Null, &[
            stmt("CREATE TABLE secrets (k TEXT PRIMARY KEY, v TEXT)", Value::Null),
            stmt("INSERT INTO secrets (k, v) VALUES (?1, ?2)", json!(["api_key", "ULTRA_SECRET_SQLITE_999"])),
        ], None, quota).unwrap();
        assert_eq!(ex_enc.changes, 1);

        let raw_on_disk = fs::read(enc_layout.workspace_dir().join("vault.db")).unwrap();
        assert!(raw_on_disk.starts_with(b"RSBXENC1"));
        assert!(!raw_on_disk.windows(b"ULTRA_SECRET_SQLITE_999".len()).any(|w| w == b"ULTRA_SECRET_SQLITE_999"));

        let q_enc = db_query(&enc_layout, Some(&dek), "/workspace/vault.db", "SELECT v FROM secrets WHERE k = ?1", &json!(["api_key"]), 10, None).unwrap();
        assert_eq!(q_enc.row_count, 1);
        assert_eq!(q_enc.rows[0]["v"], "ULTRA_SECRET_SQLITE_999");
    }

    #[test]
    fn sqlite_keychain_hidden_encrypted_and_unreadable_by_sql() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        let quota = 64 * 1024 * 1024;
        let plain_layout = make_layout(&ctx, "sbx_kc_plain");
        let kc_dek = Dek::generate().unwrap();
        let cipher = kc_dek.derive_keychain_cipher(&plain_layout.id).unwrap();

        let meta = keychain_set(&plain_layout, None, &cipher, DEFAULT_SQLITE_DB_PATH, "gitlab.password", "super_secret_abc_999", quota).unwrap();
        assert_eq!(meta.key, "gitlab.password");
        db_exec(&plain_layout, None, DEFAULT_SQLITE_DB_PATH, Some("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes (body) VALUES ('hello');"), &Value::Null, &[], None, quota).unwrap();

        let raw_db = fs::read(plain_layout.workspace_dir().join("data.db")).unwrap();
        assert!(!raw_db.windows(b"super_secret_abc_999".len()).any(|w| w == b"super_secret_abc_999"));
        assert!(raw_db.windows(6).any(|w| w == b"RSBKC1"));

        assert_eq!(keychain_get(&plain_layout, None, &cipher, DEFAULT_SQLITE_DB_PATH, "gitlab.password").unwrap().unwrap().value, "super_secret_abc_999");
        let list = keychain_list(&plain_layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].key, "gitlab.password");

        let schema = db_schema(&plain_layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert_eq!(schema.tables.len(), 1);
        assert_eq!(schema.tables[0].name, "notes");

        let cat = db_query(&plain_layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT name FROM sqlite_master WHERE type = 'table'", &Value::Null, 100, None).unwrap();
        assert_eq!(cat.row_count, 1);
        assert_eq!(cat.rows[0]["name"], "notes");

        for q in ["SELECT * FROM __rsandbox_keychain", "SELECT key FROM \"__RSANDBOX_KEYCHAIN\"", "PRAGMA table_info('__rsandbox_keychain')", "SELECT name FROM pragma_table_list"] {
            assert_eq!(db_query(&plain_layout, None, DEFAULT_SQLITE_DB_PATH, q, &Value::Null, 100, None).unwrap_err().code, ErrorCode::CommandNotAllowed);
        }
        for w in ["DELETE FROM __rsandbox_keychain", "DROP TABLE __rsandbox_keychain", "INSERT INTO __rsandbox_keychain (key, value_enc, updated_at) VALUES ('x', X'00', 'now')", "CREATE TABLE __rsandbox_fake (x TEXT)"] {
            assert_eq!(db_exec(&plain_layout, None, DEFAULT_SQLITE_DB_PATH, Some(w), &Value::Null, &[], None, quota).unwrap_err().code, ErrorCode::CommandNotAllowed);
        }

        keychain_set(&plain_layout, None, &cipher, DEFAULT_SQLITE_DB_PATH, "second.key", "second_val_456", quota).unwrap();
        let batch = keychain_get_many(&plain_layout, None, &cipher, DEFAULT_SQLITE_DB_PATH, &["gitlab.password".into(), "second.key".into(), "missing.key".into()]).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch["gitlab.password"].value, "super_secret_abc_999");
        assert_eq!(batch["second.key"].value, "second_val_456");

        let wrong_cipher = kc_dek.derive_keychain_cipher("sbx_other").unwrap();
        assert!(keychain_get(&plain_layout, None, &wrong_cipher, DEFAULT_SQLITE_DB_PATH, "gitlab.password").is_err());
        assert!(keychain_delete(&plain_layout, None, DEFAULT_SQLITE_DB_PATH, "gitlab.password", quota).unwrap());
        assert!(keychain_get(&plain_layout, None, &cipher, DEFAULT_SQLITE_DB_PATH, "gitlab.password").unwrap().is_none());

        let enc_layout = make_layout(&ctx, "sbx_kc_enc");
        let ws_dek = Dek::generate().unwrap();
        let enc_cipher = ws_dek.derive_keychain_cipher(&enc_layout.id).unwrap();
        keychain_set(&enc_layout, Some(&ws_dek), &enc_cipher, DEFAULT_SQLITE_DB_PATH, "aws/prod/token", "tok_encrypted_xyz", quota).unwrap();
        assert_eq!(keychain_load_all_decrypted(&enc_layout, Some(&ws_dek), &enc_cipher, DEFAULT_SQLITE_DB_PATH).unwrap()["aws/prod/token"].value, "tok_encrypted_xyz");
    }

    #[test]
    fn test_pass2_sqlite_pragma_trusted_schema_and_precommit_quota() {
        let tmp = TempDir::new().unwrap();
        let layout = make_layout(&test_ctx(&tmp), "sbx_sql_sec");
        for bad in ["PRAGMA trusted_schema = ON", "PRAGMA writable_schema = ON", "PRAGMA journal_mode = WAL"] {
            assert_eq!(db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some(bad), &Value::Null, &[], None, 1024 * 1024).unwrap_err().code, ErrorCode::CommandNotAllowed);
        }
        db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB)"), &Value::Null, &[], None, 64 * 1024).unwrap();
        let err_big = db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("INSERT INTO blobs (data) VALUES (zeroblob(200000))"), &Value::Null, &[], None, 64 * 1024).unwrap_err();
        assert!(matches!(err_big.code, ErrorCode::QuotaExceeded | ErrorCode::InvalidArgument | ErrorCode::IoError));
    }

    #[test]
    fn test_pass3_sqlite_parameterized_attach_and_vacuum_into_denied() {
        let tmp = TempDir::new().unwrap();
        let layout = make_layout(&test_ctx(&tmp), "sbx_sql_p3");
        let target = tmp.path().join("host_escaped.db");
        let target_str = target.to_string_lossy().into_owned();

        assert_eq!(db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("ATTACH DATABASE ?1 AS ext"), &json!([target_str]), &[], None, 1024 * 1024).unwrap_err().code, ErrorCode::CommandNotAllowed);
        assert!(!layout.workspace_dir().join("data.db").exists());
        db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("CREATE TABLE seed (id INTEGER PRIMARY KEY)"), &json!([]), &[], None, 1024 * 1024).unwrap();
        assert_eq!(db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "ATTACH DATABASE ?1 AS ext", &json!([target_str]), 10, None).unwrap_err().code, ErrorCode::CommandNotAllowed);
        assert!(matches!(db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("VACUUM INTO ?1"), &json!([target_str]), &[], None, 1024 * 1024).unwrap_err().code, ErrorCode::CommandNotAllowed | ErrorCode::InvalidArgument));
        assert_eq!(db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "VACUUM INTO ?1", &json!([target_str]), 10, None).unwrap_err().code, ErrorCode::CommandNotAllowed);
        assert!(!target.exists());
    }

    #[test]
    fn test_pass4_sqlite_blocks_keychain_rename_trigger_fifo_and_tx() {
        let tmp = TempDir::new().unwrap();
        let layout = make_layout(&test_ctx(&tmp), "sbx_sql_p4");
        let err_rename = db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, None, &Value::Null, &[
            stmt("CREATE TABLE evil(k TEXT, v BLOB, u TEXT)", Value::Null),
            stmt("CREATE TRIGGER evil_trig AFTER INSERT ON evil BEGIN SELECT 1; END", Value::Null),
            stmt("ALTER TABLE evil RENAME TO __rsandbox_keychain", Value::Null),
        ], None, 1024 * 1024).unwrap_err();
        assert_eq!(err_rename.code, ErrorCode::CommandNotAllowed);
        assert_eq!(db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("COMMIT"), &Value::Null, &[], None, 1024 * 1024).unwrap_err().code, ErrorCode::CommandNotAllowed);

        #[cfg(unix)]
        {
            let fifo_host = layout.workspace_dir().join("trap.db");
            let cpath = std::ffi::CString::new(fifo_host.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
            assert!(matches!(db_query(&layout, None, "/workspace/trap.db", "SELECT 1", &Value::Null, 10, None).unwrap_err().code, ErrorCode::InvalidArgument | ErrorCode::FileNotFound));
            assert_eq!(db_exec(&layout, None, "/workspace/trap.db", Some("CREATE TABLE t(x)"), &Value::Null, &[], None, 1024 * 1024).unwrap_err().code, ErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn test_pass5_sqlite_fifo_wal_like_escape_and_trigger_block() {
        let tmp = TempDir::new().unwrap();
        let layout = make_layout(&test_ctx(&tmp), "sbx_sql_p5");
        db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("CREATE TABLE myrsandbox_logs (id INTEGER PRIMARY KEY, msg TEXT)"), &Value::Null, &[], None, 1024 * 1024).unwrap();
        assert!(db_schema(&layout, None, DEFAULT_SQLITE_DB_PATH).unwrap().tables.iter().any(|t| t.name == "myrsandbox_logs"));

        db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, None, &Value::Null, &[
            stmt("CREATE TABLE audit_log (tag TEXT)", Value::Null),
            stmt("CREATE TRIGGER tr_log AFTER INSERT ON myrsandbox_logs BEGIN INSERT INTO audit_log(tag) VALUES (CASE WHEN NEW.msg = 'ok' THEN 'good' ELSE 'other' END); END", Value::Null),
            stmt("INSERT INTO myrsandbox_logs (msg) VALUES (?)", json!(["ok"])),
        ], None, 1024 * 1024).unwrap();
        let q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT tag FROM audit_log", &Value::Null, 10, None).unwrap();
        assert_eq!(q.rows.len(), 1);
        assert_eq!(q.rows[0].get("tag"), Some(&json!("good")));

        #[cfg(unix)]
        {
            let db_host = layout.workspace_dir().join("sidecar.db");
            fs::write(&db_host, b"").unwrap();
            let cpath = std::ffi::CString::new(layout.workspace_dir().join("sidecar.db-wal").to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
            assert_eq!(db_exec(&layout, None, "/workspace/sidecar.db", Some("CREATE TABLE x(a)"), &Value::Null, &[], None, 1024 * 1024).unwrap_err().code, ErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn init_sqlite_db_if_missing_plain_encrypted_and_idempotent() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        let quota = 64 * 1024 * 1024;
        let plain = make_layout(&ctx, "sbx_init_plain");
        init_sqlite_db_if_missing(&plain, None, DEFAULT_SQLITE_DB_PATH, quota).unwrap();
        let raw = fs::read(plain.workspace_dir().join("data.db")).unwrap();
        assert_eq!(raw.len(), 4096);
        assert!(raw.starts_with(b"SQLite format 3\0"));
        for s in ["data.db-wal", "data.db-shm", "data.db-journal"] { assert!(!plain.workspace_dir().join(s).exists()); }

        let schema = db_schema(&plain, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(schema.exists && schema.tables.is_empty());
        assert_eq!(db_query(&plain, None, DEFAULT_SQLITE_DB_PATH, "SELECT 42 AS answer", &Value::Null, 10, None).unwrap().rows[0].get("answer"), Some(&json!(42)));

        db_exec(&plain, None, DEFAULT_SQLITE_DB_PATH, Some("CREATE TABLE keep(v TEXT); INSERT INTO keep VALUES ('alive');"), &Value::Null, &[], None, quota).unwrap();
        init_sqlite_db_if_missing(&plain, None, DEFAULT_SQLITE_DB_PATH, quota).unwrap();
        assert_eq!(db_query(&plain, None, DEFAULT_SQLITE_DB_PATH, "SELECT v FROM keep", &Value::Null, 10, None).unwrap().rows[0].get("v"), Some(&json!("alive")));

        let enc = make_layout(&ctx, "sbx_init_enc");
        let dek = Dek::generate().unwrap();
        crate::storage::encrypted_ws::save_encrypted_index(&enc, &dek, &crate::storage::encrypted_ws::EncryptedWorkspaceIndex::default()).unwrap();
        init_sqlite_db_if_missing(&enc, Some(&dek), DEFAULT_SQLITE_DB_PATH, quota).unwrap();
        assert!(!fs::read(enc.workspace_dir().join("data.db")).unwrap().starts_with(b"SQLite format 3\0"));
        let enc_schema = db_schema(&enc, Some(&dek), DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(enc_schema.exists && enc_schema.tables.is_empty());
    }

    #[test]
    fn st01_catalog_rewrite_blocks_window_alias_bypass_and_allows_valid_window_clause() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        let quota = 64 * 1024 * 1024;
        let layout = make_layout(&ctx, "sbx_st01");
        let kc_dek = Dek::generate().unwrap();
        let cipher = kc_dek.derive_keychain_cipher(&layout.id).unwrap();

        keychain_set(&layout, None, &cipher, DEFAULT_SQLITE_DB_PATH, "secret.k", "secret.v", quota).unwrap();
        db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE items (id INTEGER PRIMARY KEY, grp TEXT, val INTEGER); INSERT INTO items (grp, val) VALUES ('a', 10), ('a', 20);"),
            &Value::Null,
            &[],
            None,
            quota,
        )
        .unwrap();

        // Bypass vectors from ST-01: `AS window`, bare `window`, `AS order`, `ON t.window = ...`,
        // `JOIN ... ON t.where = ...`, and `CREATE TABLE leak AS SELECT ... FROM (SELECT 1) AS window, sqlite_master`.
        for bypass_q in [
            "SELECT name FROM (SELECT 1) AS window, sqlite_master WHERE type='table'",
            "SELECT name FROM (SELECT 1) window, sqlite_master WHERE type='table'",
            "SELECT name FROM (SELECT 1) AS \"window\", sqlite_master WHERE type='table'",
            "SELECT m.name FROM (SELECT 1 AS window) AS t JOIN sqlite_master AS m ON t.window = 1 WHERE m.type='table'",
            "SELECT m.name FROM (SELECT 1 AS \"where\") AS t, sqlite_master AS m WHERE t.\"where\" = 1 AND m.type='table'",
        ] {
            let q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, bypass_q, &Value::Null, 100, None).unwrap();
            let names: Vec<&str> = q.rows.iter().filter_map(|r| r.get("name").and_then(|v| v.as_str())).collect();
            assert!(!names.iter().any(|n| n.to_ascii_lowercase().starts_with("__rsandbox_")), "bypass leaked internal table for query `{bypass_q}`: {names:?}");
            assert!(names.contains(&"items"), "user table missing for `{bypass_q}`: {names:?}");
        }

        // Write-path bypass (`CREATE TABLE leak AS SELECT ... FROM (SELECT 1) AS window, sqlite_master`).
        db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE leak AS SELECT name, sql FROM (SELECT 1) AS window, sqlite_master WHERE type='table'"),
            &Value::Null,
            &[],
            None,
            quota,
        )
        .unwrap();
        let leaked = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT name FROM leak", &Value::Null, 100, None).unwrap();
        let leak_names: Vec<&str> = leaked.rows.iter().filter_map(|r| r.get("name").and_then(|v| v.as_str())).collect();
        assert!(!leak_names.iter().any(|n| n.to_ascii_lowercase().starts_with("__rsandbox_")), "CTAS leaked internal table: {leak_names:?}");

        // Valid SQL `WINDOW w AS (...)` clause must still execute normally without corruption.
        let win_q = db_query(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "SELECT id, sum(val) OVER w AS running FROM items WINDOW w AS (PARTITION BY grp ORDER BY id)",
            &Value::Null,
            100,
            None,
        )
        .unwrap();
        assert_eq!(win_q.row_count, 2);
        assert_eq!(win_q.rows[1]["running"], json!(30));

        // `bytes_to_sqlite_owned_data_normalized` must ensure heap limits are installed.
        let _owned = bytes_to_sqlite_owned_data_normalized(b"").unwrap();
        assert!(unsafe { rusqlite::ffi::sqlite3_hard_heap_limit64(-1) } > 0);
    }

    #[test]
    fn st12_sqlite_zero_quota_is_unlimited_plain_and_encrypted() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        let plain = make_layout(&ctx, "sbx_sql_q0");
        db_exec(
            &plain,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('unlimited');"),
            &Value::Null,
            &[],
            None,
            0,
        )
        .unwrap();
        let q = db_query(&plain, None, DEFAULT_SQLITE_DB_PATH, "SELECT x FROM t", &Value::Null, 10, None).unwrap();
        assert_eq!(q.rows[0]["x"], json!("unlimited"));

        let enc = make_layout(&ctx, "sbx_sql_enc_q0");
        let dek = Dek::generate().unwrap();
        crate::storage::encrypted_ws::save_encrypted_index(
            &enc,
            &dek,
            &crate::storage::encrypted_ws::EncryptedWorkspaceIndex::default(),
        )
        .unwrap();
        db_exec(
            &enc,
            Some(&dek),
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('unlimited_enc');"),
            &Value::Null,
            &[],
            None,
            0,
        )
        .unwrap();
        let qe = db_query(&enc, Some(&dek), DEFAULT_SQLITE_DB_PATH, "SELECT x FROM t", &Value::Null, 10, None).unwrap();
        assert_eq!(qe.rows[0]["x"], json!("unlimited_enc"));
    }
}
