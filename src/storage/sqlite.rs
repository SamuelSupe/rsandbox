use crate::config::validate_keychain_key;
use crate::crypto::{Dek, KeychainCipher};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::SandboxLayout;
use crate::storage::encrypted_ws::{
    enc_read_bytes_with_index, enc_read_file_bytes, enc_remaining_quota_bytes,
    enc_write_bytes_with_index,
};
#[cfg(target_os = "linux")]
use crate::storage::fs_ops::open_confined_regular_file;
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
use std::ptr::NonNull;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Sound wrapper around `sqlite3_serialize(..., flags = 0)` that always owns a unique
/// `sqlite3_malloc64` buffer (`*mut u8`) and zeroizes every byte before `sqlite3_free`
/// (eliminating Stacked/Tree Borrows UB and ensuring `deserialize`d in-memory DBs are zeroized).
struct ZeroizingSerializedData {
    ptr: NonNull<u8>,
    len: usize,
}

impl ZeroizingSerializedData {
    fn from_conn(conn: &Connection) -> Result<Self> {
        let mut sz: rusqlite::ffi::sqlite3_int64 = 0;
        let ptr = unsafe {
            rusqlite::ffi::sqlite3_serialize(
                conn.handle(),
                c"main".as_ptr(),
                &mut sz,
                0,
            )
        };
        let Some(non_null) = NonNull::new(ptr) else {
            return Err(SandboxError::new(
                ErrorCode::IoError,
                "sqlite3_serialize returned null",
            ));
        };
        let len = usize::try_from(sz).map_err(|_| {
            unsafe { rusqlite::ffi::sqlite3_free(non_null.as_ptr() as *mut std::ffi::c_void) };
            SandboxError::new(ErrorCode::IoError, "negative sqlite3_serialize size")
        })?;
        Ok(Self { ptr: non_null, len })
    }
}

impl std::ops::Deref for ZeroizingSerializedData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: `self.ptr` is valid for `self.len` bytes until `Drop`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for ZeroizingSerializedData {
    fn drop(&mut self) {
        // SAFETY: `flags = 0` gives us sole ownership of a `sqlite3_malloc64` allocation.
        unsafe {
            if self.len > 0 {
                std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len).zeroize();
            }
            rusqlite::ffi::sqlite3_free(self.ptr.as_ptr() as *mut std::ffi::c_void);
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

const READ_ONLY_ARG_PRAGMAS: &[&str] = &[
    "table_info",
    "table_xinfo",
    "index_list",
    "index_info",
    "index_xinfo",
    "foreign_key_list",
];

const READ_ONLY_NOARG_PRAGMAS: &[&str] = &[
    "quick_check",
    "integrity_check",
    "compile_options",
    "user_version",
    "application_id",
    "journal_mode",
    "page_count",
    "page_size",
    "query_only",
];

/// Strict allowlist of PRAGMAs permitted to mutate settings in `db_exec`.
/// Blocks dangerous settings such as `trusted_schema`, `writable_schema`, `cache_size`,
/// `mmap_size`, `synchronous`, `locking_mode`, `max_page_count`, `journal_mode`, and `database_list`.
const ALLOWED_RW_SET_PRAGMAS: &[&str] = &[
    "foreign_keys",
    "recursive_triggers",
    "case_sensitive_like",
    "defer_foreign_keys",
];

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

fn default_db_path() -> String {
    DEFAULT_SQLITE_DB_PATH.to_string()
}

fn default_max_rows() -> usize {
    DEFAULT_SQLITE_MAX_ROWS
}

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
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeychainEntry {
    pub key: String,
    pub value: String,
    pub updated_at: String,
}

impl std::fmt::Debug for KeychainEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeychainEntry")
            .field("key", &self.key)
            .field("value", &"[REDACTED]")
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl Drop for KeychainEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct RawKeychainRow {
    pub key: String,
    pub value_enc: Vec<u8>,
    pub updated_at: String,
}

/// Validates that `db_path` refers to a file strictly inside `/workspace/` (not `/workspace` itself).
pub fn validate_sqlite_db_path(db_path: &str) -> Result<(String, std::path::PathBuf)> {
    let (sbx_path, rel) = workspace_rel_path(db_path)?;
    if rel.as_os_str().is_empty() {
        return Err(SandboxError::invalid_arg(
            "sqlite db_path must be a file path inside '/workspace/' (e.g. '/workspace/data.db')",
        ));
    }
    Ok((sbx_path, rel))
}

/// Returns the canonical, valid 4096-byte empty SQLite 3 database header (`journal_mode = DELETE`,
/// `user_version = 0`, 0 tables), generated once in memory so sandbox provisioning stays sub-millisecond
/// with zero transient `-journal`/`-wal`/`-shm` sidecars.
fn empty_sqlite_db_bytes() -> Result<&'static [u8]> {
    static BYTES: OnceLock<std::result::Result<Vec<u8>, String>> = OnceLock::new();
    let res = BYTES.get_or_init(|| {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA journal_mode = DELETE;
             CREATE TABLE __rsbx_init__(x INTEGER);
             DROP TABLE __rsbx_init__;
             VACUUM;",
        )
        .map_err(|e| e.to_string())?;
        let serialized = ZeroizingSerializedData::from_conn(&conn).map_err(|e| e.message)?;
        Ok(serialized.to_vec())
    });
    match res {
        Ok(bytes) => Ok(bytes.as_slice()),
        Err(msg) => Err(SandboxError::new(
            ErrorCode::IoError,
            format!("failed to synthesize empty sqlite database header: {msg}"),
        )),
    }
}

/// Initializes an empty, valid SQLite repository at `db_path` (default `/workspace/data.db`) if
/// it does not yet exist. Safe and idempotent for both plaintext and AEAD-encrypted sandboxes
/// (leaves zero plaintext bytes on host disk in encrypted mode and never overwrites existing data).
/// Returns whether a database was created.
pub fn init_sqlite_db_if_missing(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    db_path: &str,
    quota_bytes: u64,
) -> Result<bool> {
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let empty_bytes = empty_sqlite_db_bytes()?;

    if let Some(dek) = dek {
        let (mut index, existing) = enc_read_bytes_with_index(layout, dek, &sbx_path)?;
        if existing.is_some() {
            return Ok(false);
        }
        enc_write_bytes_with_index(layout, dek, &mut index, &sbx_path, empty_bytes, quota_bytes)?;
        return Ok(true);
    }

    let host_path = resolve_confined_in_workspace(&layout.workspace_dir(), &rel, true, true)?;
    if fs::symlink_metadata(&host_path).is_ok() {
        return Ok(false);
    }
    if let Some(parent) = host_path.parent() {
        fs::create_dir_all(parent)?;
    }
    layout.check_quota_for_write(empty_bytes.len() as u64, quota_bytes)?;
    crate::storage::atomic_write_file(&host_path, empty_bytes, Some(0o644), false)?;
    Ok(true)
}

/// Executes a strictly read-only parameterized SQL query against a confined sandbox SQLite DB.
///
/// Security guarantees:
/// - Plain sandboxes open with `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`.
/// - Encrypted sandboxes decrypt strictly in RAM (`deserialize_read_only`), zero plaintext on disk.
/// - SQLite Authorizer denies all mutations, `ATTACH`, `DETACH`, and unsafe `PRAGMA`s.
/// - Extensions disabled + defensive mode enabled + interrupt-based wall-clock timeout.
pub fn db_query(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    db_path: &str,
    sql: &str,
    params: &Value,
    max_rows: usize,
    timeout_ms: Option<u64>,
) -> Result<DbQueryOutput> {
    let trimmed_sql = sql.trim();
    if trimmed_sql.is_empty() {
        return Err(SandboxError::invalid_arg("SQL query cannot be empty"));
    }
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let row_cap = max_rows.clamp(1, MAX_SQLITE_ROWS_HARD_CAP);
    let timeout = clamp_timeout_ms(timeout_ms);

    let Some(conn) = open_ro_conn(layout, dek, &sbx_path, &rel, false)? else {
        return Err(SandboxError::new(
            ErrorCode::FileNotFound,
            format!("sqlite database '{sbx_path}' does not exist yet"),
        ));
    };
    execute_read_query(&conn, &sbx_path, trimmed_sql, params, row_cap, timeout)
}

/// Executes one parameterized write statement OR an atomic multi-statement transaction against a
/// confined sandbox SQLite DB (creating the DB file and parent dirs if they do not yet exist).
///
/// Security & persistence guarantees:
/// - Plain sandboxes enforce `PRAGMA journal_mode = DELETE` so no `-wal`/`-shm` sidecar files
///   linger across Object Storage 1:1 sync or cross-node hibernation/migration.
/// - Encrypted sandboxes run 100% in RAM (`deserialize` -> in-memory RW ->
///   `serialize` -> AEAD encrypt -> zeroize), leaving ZERO plaintext bytes on disk!
/// - SQLite Authorizer strictly forbids `ATTACH`, `DETACH`, `LOAD_EXTENSION`, and `writable_schema`.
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
    } else if let Some(s) = sql
        && !s.trim().is_empty()
    {
        vec![SqliteStatementInput {
            sql: s.to_string(),
            params: params.clone(),
        }]
    } else {
        return Err(SandboxError::invalid_arg(
            "db exec requires non-empty 'sql' or 'statements'",
        ));
    };

    for (idx, stmt) in batch.iter().enumerate() {
        if stmt.sql.trim().is_empty() {
            return Err(SandboxError::invalid_arg(format!(
                "statement[{idx}] SQL cannot be empty"
            )));
        }
    }

    let ((changes, last_rowid, executed), db_size_bytes) = with_rw_conn(
        layout,
        dek,
        &sbx_path,
        &rel,
        quota_bytes,
        true,
        false,
        |conn| {
            let out = execute_write_batch(conn, &batch, timeout)?;
            Ok((out, true))
        },
    )?
    .expect("create_if_missing=true always yields Some");

    Ok(DbExecOutput {
        db_path: sbx_path,
        changes,
        last_insert_rowid: last_rowid,
        statements_executed: executed,
        db_size_bytes,
    })
}

/// Inspects tables, views, column definitions, and indexes of a confined sandbox SQLite DB.
pub fn db_schema(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    db_path: &str,
) -> Result<DbSchemaOutput> {
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let Some(conn) = open_ro_conn(layout, dek, &sbx_path, &rel, false)? else {
        return Ok(DbSchemaOutput {
            db_path: sbx_path,
            exists: false,
            tables: Vec::new(),
        });
    };
    let _watchdog = ProgressTimeoutGuard::start(&conn, clamp_timeout_ms(None));
    inspect_schema_on_conn(&conn, sbx_path)
}

fn open_in_memory_from_bytes(plain: &[u8], read_only: bool) -> Result<Connection> {
    let mut conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
    if !plain.is_empty() {
        let owned = bytes_to_sqlite_owned_data(plain)?;
        conn.deserialize(DatabaseName::Main, owned, read_only)
            .map_err(map_sqlite_err)?;
    }
    Ok(conn)
}

/// Rejects any non-regular SQLite companion sidecar (`-wal`, `-shm`, `-journal`) such as a
/// guest-created FIFO or symlink BEFORE SQLite opens the database, preventing indefinite hangs
/// on named pipes or symlink escapes.
fn reject_unsafe_sqlite_sidecars(db_host_path: &std::path::Path, display_path: &str) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut os = db_host_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = std::path::PathBuf::from(os);
        match fs::symlink_metadata(&sidecar) {
            Ok(m) if m.file_type().is_file() => {}
            Ok(m) if m.file_type().is_symlink() => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("refusing to follow sqlite sidecar symlink '{display_path}{suffix}'"),
                ));
            }
            Ok(_) => {
                return Err(SandboxError::invalid_arg(format!(
                    "sqlite sidecar '{display_path}{suffix}' must be a regular file"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Folds guest-created SQLite `-wal` sidecars inside `root` back into their main `.db` files and
/// switches `journal_mode` to `DELETE`. Strictly confines canonical paths within `root` and skips
/// symlinks, FIFOs, or non-SQLite files so hostile guest entries can never hang or escape `root`.
pub(crate) fn checkpoint_sqlite_wals_in_dir(root: &std::path::Path) {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let Ok(canon_root) = fs::canonicalize(root) else {
        return;
    };

    fn walk(canon_root: &std::path::Path, dir: &std::path::Path) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                walk(canon_root, &p);
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(base_name) = fname.strip_suffix("-wal") else {
                continue;
            };
            let db_path = p.with_file_name(base_name);
            let Ok(db_meta) = fs::symlink_metadata(&db_path) else {
                continue;
            };
            if !db_meta.file_type().is_file() {
                continue;
            }
            let Some(parent) = db_path.parent() else {
                continue;
            };
            let Ok(canon_parent) = fs::canonicalize(parent) else {
                continue;
            };
            if !canon_parent.starts_with(canon_root) {
                continue;
            }
            if reject_unsafe_sqlite_sidecars(&db_path, base_name).is_err() {
                continue;
            }
            let mut magic = [0u8; 16];
            let is_sqlite = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&db_path)
                .and_then(|mut f| f.read_exact(&mut magic))
                .is_ok()
                && &magic == b"SQLite format 3\0";
            if !is_sqlite {
                continue;
            }
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW;
            if let Ok(conn) = Connection::open_with_flags(&db_path, flags) {
                let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
                let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false);
                unsafe {
                    rusqlite::ffi::sqlite3_limit(
                        conn.handle(),
                        rusqlite::ffi::SQLITE_LIMIT_LENGTH,
                        MAX_SQLITE_VALUE_BYTES,
                    );
                    rusqlite::ffi::sqlite3_limit(
                        conn.handle(),
                        rusqlite::ffi::SQLITE_LIMIT_ATTACHED,
                        0,
                    );
                }
                let _timeout = ProgressTimeoutGuard::start(&conn, Duration::from_secs(2));
                let _ = conn.execute_batch(
                    "PRAGMA busy_timeout = 2000; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;",
                );
            }
        }
    }

    walk(&canon_root, root);
}

fn open_ro_conn(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    sbx_path: &str,
    rel: &std::path::Path,
    privileged: bool,
) -> Result<Option<Connection>> {
    if privileged
        && sbx_path == DEFAULT_SQLITE_DB_PATH
        && layout.config_path().is_file()
        && let Some(data) = layout.load_config()?.keychain_db
    {
        let conn = metadata_conn(layout, dek, &data)?;
        configure_connection(&conn, true, true)?;
        return Ok(Some(conn));
    }

    let conn = if let Some(dek) = dek {
        let Some((_, plain_bytes)) = enc_read_file_bytes(layout, dek, sbx_path)? else {
            return Ok(None);
        };
        let plain = Zeroizing::new(plain_bytes);
        open_in_memory_from_bytes(&plain, true)?
    } else {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{FileExt, MetadataExt};
            use std::os::unix::io::AsRawFd;
            let file = match open_confined_regular_file(&layout.workspace_dir(), rel) {
                Ok(f) => f,
                Err(e) if e.code == ErrorCode::FileNotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            // Check whether the DB is in WAL mode (SQLite header bytes 18/19 == 2) or has a
            // confined sibling `-wal` / `-shm` / `-journal` file. Any non-regular sidecar (such as
            // a guest-created FIFO or escaping symlink) fails closed immediately.
            let mut hdr = [0u8; 20];
            let hdr_n = file.read_at(&mut hdr, 0).unwrap_or(0);
            let is_wal_hdr = hdr_n >= 20 && (hdr[18] == 2 || hdr[19] == 2);
            let sidecar_exists = |suffix: &str| -> Result<bool> {
                let mut os = rel.as_os_str().to_os_string();
                os.push(suffix);
                match open_confined_regular_file(&layout.workspace_dir(), std::path::Path::new(&os))
                {
                    Ok(_) => Ok(true),
                    Err(e) if e.code == ErrorCode::FileNotFound => Ok(false),
                    Err(e) => Err(e),
                }
            };
            let has_wal = sidecar_exists("-wal")?;
            let has_shm = sidecar_exists("-shm")?;
            let has_journal = sidecar_exists("-journal")?;
            let needs_sidecar_path = is_wal_hdr || has_wal || has_shm || has_journal;

            let c = if needs_sidecar_path {
                let fd_meta = file.metadata()?;
                let host_path =
                    resolve_confined_in_workspace(&layout.workspace_dir(), rel, false, false)?;
                let path_meta = fs::symlink_metadata(&host_path)?;
                if !path_meta.file_type().is_file()
                    || path_meta.dev() != fd_meta.dev()
                    || path_meta.ino() != fd_meta.ino()
                {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        "sqlite database changed identity during confined open",
                    ));
                }
                reject_unsafe_sqlite_sidecars(&host_path, sbx_path)?;
                Connection::open_with_flags(
                    &host_path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX
                        | OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )
                .map_err(map_sqlite_err)?
            } else {
                // Open directly via `/proc/self/fd/<fd>` while holding the confined openat2 FD so a
                // concurrent guest cannot swap the workspace file for a symlink to a host SQLite DB.
                // Do NOT set SQLITE_OPEN_NOFOLLOW here because `/proc/self/fd/<fd>` is a kernel magic link.
                let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
                Connection::open_with_flags(
                    &fd_path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(map_sqlite_err)?
            };
            drop(file);
            c
        }
        #[cfg(not(target_os = "linux"))]
        {
            let host_path = match resolve_confined_in_workspace(
                &layout.workspace_dir(),
                rel,
                false,
                false,
            ) {
                Ok(p) => p,
                Err(e) if e.code == ErrorCode::FileNotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            match fs::symlink_metadata(&host_path) {
                Ok(m) if m.file_type().is_file() => {}
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!("refusing to follow sqlite symlink '{sbx_path}'"),
                    ));
                }
                Ok(_) => {
                    return Err(SandboxError::invalid_arg(format!(
                        "sqlite db_path '{sbx_path}' must refer to a regular file"
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            }
            reject_unsafe_sqlite_sidecars(&host_path, sbx_path)?;
            Connection::open_with_flags(
                &host_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(map_sqlite_err)?
        }
    };

    configure_connection(&conn, true, privileged)?;
    Ok(Some(conn))
}

#[allow(clippy::too_many_arguments)]
fn with_rw_conn<T, F>(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    sbx_path: &str,
    rel: &std::path::Path,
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
            if !dirty {
                return Ok(Some((out, cfg.keychain_storage_bytes())));
            }
            let serialized = ZeroizingSerializedData::from_conn(&conn)?;
            let size = serialized.len() as u64;
            let delta = size.saturating_sub(cfg.keychain_storage_bytes());
            if let Some(d) = dek {
                let index = crate::storage::encrypted_ws::load_encrypted_index(layout, d)?;
                let remaining = enc_remaining_quota_bytes(layout, &index, 0, quota_bytes);
                if delta > remaining {
                    return Err(SandboxError::new(
                        ErrorCode::QuotaExceeded,
                        format!(
                            "keychain write would exceed sandbox storage quota ({quota_bytes} bytes)"
                        ),
                    ));
                }
            } else {
                layout.check_quota_for_write(delta, quota_bytes)?;
            }
            save_metadata_bytes(layout, dek, &mut cfg, &serialized)?;
            return Ok(Some((out, size)));
        }
    }

    if let Some(dek) = dek {
        let (mut index, existing) = enc_read_bytes_with_index(layout, dek, sbx_path)?;
        if existing.is_none() && !create_if_missing {
            return Ok(None);
        }
        let existing_len = existing.as_ref().map_or(0, |b| b.len() as u64);
        let mut conn = if let Some(plain_bytes) = existing {
            open_in_memory_from_bytes(&plain_bytes, false)?
        } else {
            Connection::open_in_memory().map_err(map_sqlite_err)?
        };
        {
            let remaining = enc_remaining_quota_bytes(layout, &index, existing_len, quota_bytes);
            apply_precommit_page_limit(&conn, remaining)?;
        }
        configure_connection(&conn, false, privileged)?;
        let (out, dirty) = f(&mut conn)?;
        if !dirty {
            return Ok(Some((out, 0)));
        }
        let serialized = ZeroizingSerializedData::from_conn(&conn)?;
        let db_size_bytes = serialized.len() as u64;
        enc_write_bytes_with_index(layout, dek, &mut index, sbx_path, &serialized, quota_bytes)?;
        Ok(Some((out, db_size_bytes)))
    } else {
        let current_usage = if create_if_missing {
            let cur = layout.writable_usage_bytes();
            layout.check_quota_with_current(cur, 0, quota_bytes)?;
            Some(cur)
        } else {
            None
        };
        let host_path = if create_if_missing {
            let p = resolve_confined_in_workspace(&layout.workspace_dir(), rel, true, true)?;
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            p
        } else {
            let p = match resolve_confined_in_workspace(&layout.workspace_dir(), rel, true, false) {
                Ok(p) => p,
                Err(e) if e.code == ErrorCode::FileNotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            if !p.is_file() {
                return Ok(None);
            }
            p
        };

        // Reject FIFOs, sockets, directories, and symlinks on both the DB file and its companion
        // `-wal`/`-shm`/`-journal` sidecars BEFORE SQLite's open(2) to prevent indefinite blocking
        // on guest-created named pipes while holding the exclusive sandbox lock.
        let (existed_before, existing_db_bytes) = match fs::symlink_metadata(&host_path) {
            Ok(m) if m.file_type().is_file() => (true, m.len()),
            Ok(_) => {
                return Err(SandboxError::invalid_arg(format!(
                    "sqlite db_path '{sbx_path}' must refer to a regular file"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, 0),
            Err(e) => return Err(e.into()),
        };
        reject_unsafe_sqlite_sidecars(&host_path, sbx_path)?;

        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if create_if_missing {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let mut conn = Connection::open_with_flags(&host_path, flags).map_err(map_sqlite_err)?;
        let exec_res = (|| -> Result<T> {
            // Set busy_timeout FIRST so journal_mode = DELETE waits cleanly under contention
            conn.execute_batch(
                "PRAGMA busy_timeout = 5000; PRAGMA journal_mode = DELETE; PRAGMA synchronous = NORMAL;",
            )
            .map_err(map_sqlite_err)?;
            {
                let cur = current_usage.unwrap_or_else(|| layout.writable_usage_bytes());
                let remaining = quota_bytes.saturating_sub(cur.saturating_sub(existing_db_bytes));
                apply_precommit_page_limit(&conn, remaining)?;
            }
            configure_connection(&conn, false, privileged)?;
            let (out, _dirty) = f(&mut conn)?;
            Ok(out)
        })();
        drop(conn);
        let out = match exec_res {
            Ok(v) => v,
            Err(e) => {
                if !existed_before {
                    let _ = fs::remove_file(&host_path);
                    for suffix in ["-journal", "-wal", "-shm"] {
                        let mut sidecar = host_path.as_os_str().to_os_string();
                        sidecar.push(suffix);
                        let _ = fs::remove_file(std::path::PathBuf::from(sidecar));
                    }
                }
                return Err(e);
            }
        };

        let db_size_bytes = fs::metadata(&host_path).map(|m| m.len()).unwrap_or(0);
        Ok(Some((out, db_size_bytes)))
    }
}

fn clamp_timeout_ms(timeout_ms: Option<u64>) -> Duration {
    let ms = timeout_ms
        .unwrap_or(DEFAULT_SQLITE_TIMEOUT_MS)
        .clamp(50, MAX_SQLITE_TIMEOUT_MS);
    Duration::from_millis(ms)
}

/// Copies an in-memory decrypted SQLite database image into a SQLite-owned buffer
/// (`sqlite3_malloc64`) so `Connection::deserialize` can attach it with zero disk I/O.
fn bytes_to_sqlite_owned_data(bytes: &[u8]) -> Result<OwnedData> {
    let sz = bytes.len();
    let alloc_sz = sz.max(1) as u64;
    let ptr = unsafe { rusqlite::ffi::sqlite3_malloc64(alloc_sz) } as *mut u8;
    let Some(non_null) = NonNull::new(ptr) else {
        return Err(SandboxError::new(
            ErrorCode::IoError,
            format!("sqlite3_malloc64 failed allocating {sz} bytes"),
        ));
    };
    if sz > 0 {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), non_null.as_ptr(), sz);
        }
    }
    Ok(unsafe { OwnedData::from_raw_nonnull(non_null, sz) })
}

fn apply_precommit_page_limit(conn: &Connection, max_db_bytes: u64) -> Result<()> {
    let page_size: u64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
        .ok()
        .and_then(|v| u64::try_from(v).ok())
        .filter(|&v| v >= 512)
        .unwrap_or(4096);
    let max_pages = (max_db_bytes / page_size).clamp(1, i32::MAX as u64);
    conn.execute_batch(&format!("PRAGMA max_page_count = {max_pages};"))
        .map_err(map_sqlite_err)?;
    Ok(())
}

fn configure_connection(conn: &Connection, read_only: bool, privileged: bool) -> Result<()> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(map_sqlite_err)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(map_sqlite_err)?;
    // Cap per-value string/blob allocation (prevents `SELECT zeroblob(1_000_000_000)` host OOM)
    // and enforce `SQLITE_LIMIT_ATTACHED = 0` at the C engine level (blocks dynamic ATTACH/VACUUM INTO).
    unsafe {
        rusqlite::ffi::sqlite3_limit(
            conn.handle(),
            rusqlite::ffi::SQLITE_LIMIT_LENGTH,
            MAX_SQLITE_VALUE_BYTES,
        );
        rusqlite::ffi::sqlite3_limit(conn.handle(), rusqlite::ffi::SQLITE_LIMIT_ATTACHED, 0);
    }

    if read_only {
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")
            .map_err(map_sqlite_err)?;
    } else if privileged {
        conn.execute_batch("PRAGMA busy_timeout = 5000;")
            .map_err(map_sqlite_err)?;
    } else {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
            .map_err(map_sqlite_err)?;
    }

    if !privileged {
        conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            authorize_action(ctx.action, read_only)
        }));
    }
    Ok(())
}

fn is_internal_ident(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with(INTERNAL_TABLE_PREFIX)
}

fn references_internal_table(action: AuthAction<'_>) -> bool {
    match action {
        AuthAction::CreateIndex {
            index_name,
            table_name,
        }
        | AuthAction::CreateTempIndex {
            index_name,
            table_name,
        }
        | AuthAction::DropIndex {
            index_name,
            table_name,
        }
        | AuthAction::DropTempIndex {
            index_name,
            table_name,
        } => is_internal_ident(index_name) || is_internal_ident(table_name),
        AuthAction::CreateTable { table_name }
        | AuthAction::CreateTempTable { table_name }
        | AuthAction::Delete { table_name }
        | AuthAction::DropTable { table_name }
        | AuthAction::DropTempTable { table_name }
        | AuthAction::Insert { table_name }
        | AuthAction::Read { table_name, .. }
        | AuthAction::Update { table_name, .. }
        | AuthAction::AlterTable { table_name, .. }
        | AuthAction::Analyze { table_name }
        | AuthAction::CreateVtable { table_name, .. }
        | AuthAction::DropVtable { table_name, .. } => is_internal_ident(table_name),
        AuthAction::CreateTrigger {
            trigger_name,
            table_name,
        }
        | AuthAction::CreateTempTrigger {
            trigger_name,
            table_name,
        }
        | AuthAction::DropTrigger {
            trigger_name,
            table_name,
        }
        | AuthAction::DropTempTrigger {
            trigger_name,
            table_name,
        } => is_internal_ident(trigger_name) || is_internal_ident(table_name),
        AuthAction::CreateView { view_name }
        | AuthAction::CreateTempView { view_name }
        | AuthAction::DropView { view_name }
        | AuthAction::DropTempView { view_name } => is_internal_ident(view_name),
        AuthAction::Reindex { index_name } => is_internal_ident(index_name),
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => {
            is_internal_ident(pragma_name)
                || pragma_value.is_some_and(is_internal_ident)
        }
        AuthAction::Unknown { arg1, arg2, .. } => {
            arg1.is_some_and(is_internal_ident) || arg2.is_some_and(is_internal_ident)
        }
        AuthAction::Select
        | AuthAction::Transaction { .. }
        | AuthAction::Attach { .. }
        | AuthAction::Detach { .. }
        | AuthAction::Function { .. }
        | AuthAction::Savepoint { .. }
        | AuthAction::Recursive => false,
        _ => false,
    }
}

/// Strictly fail-closed SQLite authorizer:
/// - Denies ALL access to `__rsandbox_*` internal tables/indexes/triggers/views.
/// - Denies `Attach`, `Detach`, `CreateVtable`, `DropVtable`, and `AuthAction::Unknown`
///   (critical: rusqlite maps non-literal `ATTACH DATABASE ?1` / `VACUUM INTO ?1` to
///   `AuthAction::Unknown { code: SQLITE_ATTACH, arg1: None, .. }`).
/// - Uses an explicit allowlist of safe DML/DDL actions in read-write mode (never `_ => Allow`).
fn authorize_action(action: AuthAction<'_>, read_only: bool) -> Authorization {
    if references_internal_table(action) {
        return Authorization::Deny;
    }
    match action {
        AuthAction::Attach { .. }
        | AuthAction::Detach { .. }
        | AuthAction::CreateVtable { .. }
        | AuthAction::DropVtable { .. }
        | AuthAction::Unknown { .. } => Authorization::Deny,
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => {
            let lower = pragma_name.to_ascii_lowercase();
            let allowed_read = READ_ONLY_ARG_PRAGMAS.contains(&lower.as_str())
                || (pragma_value.is_none() && READ_ONLY_NOARG_PRAGMAS.contains(&lower.as_str()));
            if read_only {
                if allowed_read {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            } else if allowed_read || ALLOWED_RW_SET_PRAGMAS.contains(&lower.as_str()) {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Insert { .. }
        | AuthAction::Update { .. }
        | AuthAction::Delete { .. }
        | AuthAction::CreateTable { .. }
        | AuthAction::CreateTempTable { .. }
        | AuthAction::DropTable { .. }
        | AuthAction::DropTempTable { .. }
        | AuthAction::AlterTable { .. }
        | AuthAction::CreateIndex { .. }
        | AuthAction::CreateTempIndex { .. }
        | AuthAction::DropIndex { .. }
        | AuthAction::DropTempIndex { .. }
        | AuthAction::CreateView { .. }
        | AuthAction::CreateTempView { .. }
        | AuthAction::DropView { .. }
        | AuthAction::DropTempView { .. }
        | AuthAction::CreateTrigger { .. }
        | AuthAction::CreateTempTrigger { .. }
        | AuthAction::DropTrigger { .. }
        | AuthAction::DropTempTrigger { .. }
        | AuthAction::Analyze { .. }
        | AuthAction::Reindex { .. }
        | AuthAction::Savepoint { .. } => {
            if read_only {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }
        _ => Authorization::Deny,
    }
}

/// Zero-thread wall-clock deadline enforced directly inside SQLite's VM progress callback.
/// Eliminates per-query OS thread spawn/join overhead and POSIX Condvar spurious wakeups.
struct ProgressTimeoutGuard<'a>(&'a Connection);

impl<'a> ProgressTimeoutGuard<'a> {
    fn start(conn: &'a Connection, timeout: Duration) -> Self {
        let deadline = Instant::now() + timeout;
        conn.progress_handler(256, Some(move || Instant::now() >= deadline));
        Self(conn)
    }
}

impl Drop for ProgressTimeoutGuard<'_> {
    fn drop(&mut self) {
        self.0.progress_handler(0, None::<fn() -> bool>);
    }
}

fn execute_read_query(
    conn: &Connection,
    db_path: &str,
    sql: &str,
    params: &Value,
    max_rows: usize,
    timeout: Duration,
) -> Result<DbQueryOutput> {
    if looks_like_multi_stmt(sql) {
        return Err(SandboxError::invalid_arg(
            "db query accepts a single SQL statement only",
        ));
    }
    let _watchdog = ProgressTimeoutGuard::start(conn, timeout);
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    bind_json_params(&mut stmt, params)?;

    let col_count = stmt.column_count();
    let columns: Vec<String> = (0..col_count)
        .map(|i| {
            stmt.column_name(i)
                .map(str::to_string)
                .unwrap_or_else(|_| format!("col_{i}"))
        })
        .collect();

    let filter_catalog = sql_references_sqlite_catalog(sql);
    let mut rows = Vec::new();
    let mut approx_json_bytes = 0usize;
    let mut truncated = false;
    let mut raw_rows = stmt.raw_query();
    while let Some(row) = raw_rows.next().map_err(map_sqlite_err)? {
        let mut obj = Map::with_capacity(col_count);
        let mut row_bytes = 2usize;
        for (idx, col_name) in columns.iter().enumerate() {
            let val_ref = row.get_ref(idx).map_err(map_sqlite_err)?;
            let jval = sql_value_ref_to_json(val_ref);
            row_bytes = row_bytes
                .saturating_add(col_name.len())
                .saturating_add(estimate_json_value_bytes(&jval))
                .saturating_add(4);
            obj.insert(col_name.clone(), jval);
        }
        if filter_catalog && row_mentions_internal_table(&obj) {
            continue;
        }
        if rows.len() >= max_rows
            || (!rows.is_empty()
                && approx_json_bytes.saturating_add(row_bytes) > MAX_SQLITE_RESULT_JSON_BYTES)
        {
            truncated = true;
            break;
        }
        if rows.is_empty() && row_bytes > MAX_SQLITE_RESULT_JSON_BYTES {
            return Err(SandboxError::invalid_arg(format!(
                "single query row exceeds maximum response size ({MAX_SQLITE_RESULT_JSON_BYTES} bytes)"
            )));
        }
        approx_json_bytes = approx_json_bytes.saturating_add(row_bytes);
        rows.push(obj);
    }

    let row_count = rows.len();
    Ok(DbQueryOutput {
        db_path: db_path.to_string(),
        columns,
        rows,
        row_count,
        truncated,
    })
}

fn estimate_json_value_bytes(v: &Value) -> usize {
    match v {
        Value::Null => 4,
        Value::Bool(_) => 5,
        Value::Number(_) => 20,
        Value::String(s) => s.len() + 2,
        Value::Array(a) => a.iter().map(estimate_json_value_bytes).sum::<usize>() + 2,
        Value::Object(m) => {
            m.iter()
                .map(|(k, v)| k.len() + estimate_json_value_bytes(v) + 4)
                .sum::<usize>()
                + 2
        }
    }
}

/// Captures all `sqlite_master` entries touching `__rsandbox_*` (used to detect and roll back
/// `ALTER TABLE evil RENAME TO __rsandbox_keychain`, which SQLite's authorizer only reports
/// with the *source* table name before rewriting `sqlite_schema` via nested parse).
fn snapshot_internal_schema(conn: &Connection) -> Result<Vec<(String, String, String, String)>> {
    let mut stmt = conn
        .prepare(
            "SELECT type, name, tbl_name, COALESCE(sql, '') \
             FROM sqlite_master \
             WHERE lower(name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' \
                OR lower(tbl_name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' \
             ORDER BY type, name, tbl_name, sql",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(map_sqlite_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;
    Ok(rows)
}

fn has_temp_internal_schema(conn: &Connection) -> Result<bool> {
    let cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_temp_master \
             WHERE lower(name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' \
                OR lower(tbl_name) LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\'",
            [],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(cnt > 0)
}

fn verify_internal_schema_unchanged(
    conn: &Connection,
    before: &[(String, String, String, String)],
) -> Result<()> {
    let after = snapshot_internal_schema(conn)?;
    if after != before || has_temp_internal_schema(conn)? {
        return Err(SandboxError::new(
            ErrorCode::CommandNotAllowed,
            "modifying, renaming, or attaching triggers/views to internal '__rsandbox_*' objects is forbidden",
        ));
    }
    Ok(())
}

/// Verifies `__rsandbox_keychain` has not been tampered with (no attacker-injected triggers and
/// valid table schema) before privileged host keychain DML executes without the user authorizer.
fn verify_keychain_table_integrity(conn: &Connection) -> Result<()> {
    let bad_triggers: i64 = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM sqlite_master \
                     WHERE type = 'trigger' AND lower(tbl_name) = '__rsandbox_keychain') \
                  + (SELECT COUNT(*) FROM sqlite_temp_master \
                     WHERE type = 'trigger' AND lower(tbl_name) = '__rsandbox_keychain')",
            [],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    if bad_triggers > 0 {
        return Err(SandboxError::new(
            ErrorCode::CommandNotAllowed,
            "refusing privileged keychain write: unexpected trigger detected on '__rsandbox_keychain'",
        ));
    }
    let bad_kind: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE lower(name) = '__rsandbox_keychain' AND type <> 'table'",
            [],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    if bad_kind > 0 {
        return Err(SandboxError::new(
            ErrorCode::CommandNotAllowed,
            "refusing privileged keychain write: '__rsandbox_keychain' is not a regular table",
        ));
    }
    Ok(())
}

fn execute_write_batch(
    conn: &mut Connection,
    batch: &[SqliteStatementInput],
    timeout: Duration,
) -> Result<(u64, i64, usize)> {
    let deadline = Instant::now() + timeout;
    conn.progress_handler(256, Some(move || Instant::now() >= deadline));
    // Temporarily lift the user authorizer ONLY while our own host code opens `BEGIN`,
    // inspects `sqlite_master` for `__rsandbox_*` schema integrity, and runs `COMMIT`.
    // During all user SQL statements, the strict authorizer is active with `AuthAction::Transaction`
    // denied, preventing user SQL from issuing premature `COMMIT;` / `ROLLBACK;` statements.
    let res = (|| -> Result<(u64, i64, usize)> {
        let mut total_changes = 0u64;
        let mut executed = 0usize;

        conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let before_internal = snapshot_internal_schema(&tx)?;

        tx.authorizer(Some(|ctx: AuthContext<'_>| authorize_action(ctx.action, false)));
        let user_res: Result<(u64, i64, usize)> = if batch.len() == 1
            && is_empty_params(&batch[0].params)
            && looks_like_multi_stmt(&batch[0].sql)
        {
            let before = tx.total_changes();
            tx.execute_batch(&batch[0].sql).map_err(map_sqlite_err)?;
            let changes = tx.total_changes().saturating_sub(before);
            let last_rowid = tx.last_insert_rowid();
            Ok((changes, last_rowid, 1))
        } else {
            for item in batch {
                if looks_like_multi_stmt(&item.sql) {
                    return Err(SandboxError::invalid_arg(
                        "each parameterized or batched statement must contain a single SQL statement",
                    ));
                }
                let mut stmt = tx.prepare(item.sql.trim()).map_err(map_sqlite_err)?;
                bind_json_params(&mut stmt, &item.params)?;
                let changed = stmt.raw_execute().map_err(map_sqlite_err)?;
                total_changes = total_changes.saturating_add(changed as u64);
                executed += 1;
            }
            let last_rowid = tx.last_insert_rowid();
            Ok((total_changes, last_rowid, executed))
        };
        tx.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);

        let (changes, last_rowid, count) = user_res?;
        verify_internal_schema_unchanged(&tx, &before_internal)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok((changes, last_rowid, count))
    })();
    // Always restore user authorizer and clear progress handler on exit.
    conn.authorizer(Some(|ctx: AuthContext<'_>| authorize_action(ctx.action, false)));
    conn.progress_handler(0, None::<fn() -> bool>);
    res
}

fn inspect_schema_on_conn(conn: &Connection, db_path: String) -> Result<DbSchemaOutput> {
    let mut stmt = conn
        .prepare(
            "SELECT name, type, COALESCE(sql, '') \
             FROM sqlite_master \
             WHERE type IN ('table', 'view') \
               AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' \
               AND lower(name) NOT LIKE '\\_\\_rsandbox\\_%' ESCAPE '\\' \
             ORDER BY type, name",
        )
        .map_err(map_sqlite_err)?;
    let raw_tables: Vec<(String, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(map_sqlite_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut tables = Vec::with_capacity(raw_tables.len());
    for (name, kind, sql) in raw_tables {
        let escaped = name.replace('"', "\"\"");
        let mut col_stmt = conn
            .prepare(&format!("PRAGMA table_info(\"{escaped}\")"))
            .map_err(map_sqlite_err)?;
        let columns: Vec<DbColumnInfo> = col_stmt
            .query_map([], |r| {
                Ok(DbColumnInfo {
                    name: r.get(1)?,
                    col_type: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    notnull: r.get::<_, i64>(3)? != 0,
                    default_value: r.get(4)?,
                    pk: r.get(5)?,
                })
            })
            .map_err(map_sqlite_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;

        let mut indexes = Vec::new();
        if kind == "table" {
            let mut idx_stmt = conn
                .prepare(&format!("PRAGMA index_list(\"{escaped}\")"))
                .map_err(map_sqlite_err)?;
            let idx_names: Vec<String> = idx_stmt
                .query_map([], |r| r.get(1))
                .map_err(map_sqlite_err)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?;
            indexes = idx_names;
        }

        tables.push(DbTableInfo {
            name,
            kind,
            sql,
            columns,
            indexes,
        });
    }

    Ok(DbSchemaOutput {
        db_path,
        exists: true,
        tables,
    })
}

fn sql_references_sqlite_catalog(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    lower.contains("sqlite_master")
        || lower.contains("sqlite_schema")
        || lower.contains("sqlite_temp_master")
        || lower.contains("sqlite_temp_schema")
        || lower.contains("pragma_table_list")
        || lower.contains("table_list")
}

fn row_mentions_internal_table(obj: &Map<String, Value>) -> bool {
    obj.values().any(|v| {
        v.as_str()
            .is_some_and(|s| s.to_ascii_lowercase().contains(INTERNAL_TABLE_PREFIX))
    })
}

const CREATE_KEYCHAIN_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS __rsandbox_keychain (
    key        TEXT PRIMARY KEY NOT NULL,
    value_enc  BLOB NOT NULL,
    updated_at TEXT NOT NULL
);";

fn keychain_table_exists(conn: &Connection) -> Result<bool> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [KEYCHAIN_TABLE],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(exists > 0)
}

fn metadata_conn(layout: &SandboxLayout, dek: Option<&Dek>, data: &str) -> Result<Connection> {
    if data.is_empty() {
        return Connection::open_in_memory().map_err(map_sqlite_err);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| SandboxError::invalid_arg("invalid keychain metadata encoding"))?;
    let plain = Zeroizing::new(if let Some(d) = dek {
        crate::crypto::decrypt_bytes(d, &format!("keychain-db:{}", layout.id), &decoded)?
    } else {
        decoded
    });
    open_in_memory_from_bytes(&plain, false)
}

fn save_metadata_bytes(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    cfg: &mut crate::config::SandboxConfig,
    serialized: &[u8],
) -> Result<()> {
    let data = if let Some(d) = dek {
        crate::crypto::encrypt_bytes(d, &format!("keychain-db:{}", layout.id), serialized)?
    } else {
        serialized.to_vec()
    };
    cfg.keychain_db = Some(base64::engine::general_purpose::STANDARD.encode(data));
    layout.save_config(cfg)
}

fn save_metadata_conn(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    cfg: &mut crate::config::SandboxConfig,
    conn: &Connection,
) -> Result<()> {
    let bytes = ZeroizingSerializedData::from_conn(conn)?;
    save_metadata_bytes(layout, dek, cfg, &bytes)
}

pub fn migrate_default_keychain(
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    cfg: &mut crate::config::SandboxConfig,
) -> Result<()> {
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
    save_metadata_conn(layout, dek, cfg, &conn)
}

fn replace_keychain_rows(conn: &mut Connection, rows: &[RawKeychainRow]) -> Result<()> {
    verify_keychain_table_integrity(conn)?;
    let tx = conn.transaction().map_err(map_sqlite_err)?;
    tx.execute_batch(CREATE_KEYCHAIN_TABLE_SQL)
        .map_err(map_sqlite_err)?;
    tx.execute("DELETE FROM __rsandbox_keychain", [])
        .map_err(map_sqlite_err)?;
    for row in rows {
        tx.execute(
            "INSERT INTO __rsandbox_keychain (key, value_enc, updated_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![row.key, row.value_enc, row.updated_at],
        )
        .map_err(map_sqlite_err)?;
    }
    tx.commit().map_err(map_sqlite_err)
}

/// Restores a nonempty ciphertext snapshot in one transaction. Errors preserve the destination database.
pub fn restore_raw_keychain_rows(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    db_path: &str,
    rows: &[RawKeychainRow],
    quota_bytes: u64,
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    with_privileged_rw_conn(layout, ws_dek, db_path, quota_bytes, |conn| {
        replace_keychain_rows(conn, rows)
    })
}

fn with_privileged_ro_conn<T, F>(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    db_path: &str,
    f: F,
) -> Result<Option<T>>
where
    F: FnOnce(&Connection) -> Result<T>,
{
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let Some(conn) = open_ro_conn(layout, ws_dek, &sbx_path, &rel, true)? else {
        return Ok(None);
    };
    f(&conn).map(Some)
}

fn with_privileged_rw_conn<T, F>(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    db_path: &str,
    quota_bytes: u64,
    f: F,
) -> Result<T>
where
    F: FnOnce(&mut Connection) -> Result<T>,
{
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    let (out, _) = with_rw_conn(
        layout,
        ws_dek,
        &sbx_path,
        &rel,
        quota_bytes,
        true,
        true,
        |conn| Ok((f(conn)?, true)),
    )?
    .expect("create_if_missing=true always yields Some");
    Ok(out)
}

/// Inserts or updates a secret key in the hidden `__rsandbox_keychain` table.
/// Values are ALWAYS AES-256-GCM encrypted before being persisted to SQLite.
pub fn keychain_set(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    cipher: &KeychainCipher,
    db_path: &str,
    key: &str,
    value: &str,
    quota_bytes: u64,
) -> Result<KeychainMeta> {
    let mut out = keychain_set_many(
        layout,
        ws_dek,
        cipher,
        db_path,
        &[(key, value)],
        quota_bytes,
    )?;
    out.pop().ok_or_else(|| {
        SandboxError::new(ErrorCode::IoError, "keychain_set_many returned empty result")
    })
}

/// Inserts or updates multiple secret keys in a single atomic SQLite transaction and single
/// encrypted-workspace / `config.json` commit (avoids O(K²) serialization on `fork --copy-keychain`).
pub fn keychain_set_many(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    cipher: &KeychainCipher,
    db_path: &str,
    entries: &[(&str, &str)],
    quota_bytes: u64,
) -> Result<Vec<KeychainMeta>> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let updated_at = Utc::now().to_rfc3339();
    let mut prepared: Vec<(&str, Vec<u8>)> = Vec::with_capacity(entries.len());
    for &(key, value) in entries {
        validate_keychain_key(key)?;
        if value.len() > 256 * 1024 {
            return Err(SandboxError::invalid_arg(
                "keychain value exceeds 256 KiB maximum length",
            ));
        }
        let encrypted = cipher.encrypt_value(&layout.id, key, value.as_bytes())?;
        prepared.push((key, encrypted));
    }
    with_privileged_rw_conn(layout, ws_dek, db_path, quota_bytes, |conn| {
        verify_keychain_table_integrity(conn)?;
        conn.execute_batch(CREATE_KEYCHAIN_TABLE_SQL)
            .map_err(map_sqlite_err)?;
        let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        let mut metas = Vec::with_capacity(prepared.len());
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO __rsandbox_keychain (key, value_enc, updated_at) \
                     VALUES (?1, ?2, ?3) \
                     ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at",
                )
                .map_err(map_sqlite_err)?;
            for (key, encrypted) in &prepared {
                stmt.execute(rusqlite::params![key, encrypted, &updated_at])
                    .map_err(map_sqlite_err)?;
                metas.push(KeychainMeta {
                    key: (*key).to_string(),
                    updated_at: updated_at.clone(),
                });
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(metas)
    })
}

/// Reads and decrypts a single secret key from `__rsandbox_keychain`.
pub fn keychain_get(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    cipher: &KeychainCipher,
    db_path: &str,
    key: &str,
) -> Result<Option<KeychainEntry>> {
    validate_keychain_key(key)?;
    let row: Option<(Vec<u8>, String)> = with_privileged_ro_conn(layout, ws_dek, db_path, |conn| {
        if !keychain_table_exists(conn)? {
            return Ok(None);
        }
        let mut stmt = conn
            .prepare("SELECT value_enc, updated_at FROM __rsandbox_keychain WHERE key = ?1")
            .map_err(map_sqlite_err)?;
        let mut rows = stmt.query([key]).map_err(map_sqlite_err)?;
        if let Some(r) = rows.next().map_err(map_sqlite_err)? {
            Ok(Some((r.get(0).map_err(map_sqlite_err)?, r.get(1).map_err(map_sqlite_err)?)))
        } else {
            Ok(None)
        }
    })?
    .flatten();

    let Some((value_enc, updated_at)) = row else {
        return Ok(None);
    };
    let value = cipher.decrypt_value(&layout.id, key, &value_enc)?;
    Ok(Some(KeychainEntry {
        key: key.to_string(),
        value,
        updated_at,
    }))
}

/// Lists metadata (key names + timestamps ONLY; never decrypts values) from `__rsandbox_keychain`.
pub fn keychain_list(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    db_path: &str,
) -> Result<Vec<KeychainMeta>> {
    let entries = with_privileged_ro_conn(layout, ws_dek, db_path, |conn| {
        if !keychain_table_exists(conn)? {
            return Ok(Vec::new());
        }
        let mut stmt = conn
            .prepare("SELECT key, updated_at FROM __rsandbox_keychain ORDER BY key ASC")
            .map_err(map_sqlite_err)?;
        let mapped = stmt
            .query_map([], |r| {
                Ok(KeychainMeta {
                    key: r.get(0)?,
                    updated_at: r.get(1)?,
                })
            })
            .map_err(map_sqlite_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;
        Ok(mapped)
    })?;
    Ok(entries.unwrap_or_default())
}

/// Deletes a single key from `__rsandbox_keychain`. Returns `true` if a row was removed.
pub fn keychain_delete(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    db_path: &str,
    key: &str,
    quota_bytes: u64,
) -> Result<bool> {
    validate_keychain_key(key)?;
    let (sbx_path, rel) = validate_sqlite_db_path(db_path)?;
    // Single-pass open: never creates a missing DB and skips re-serialization when key is absent.
    let res = with_rw_conn(
        layout,
        ws_dek,
        &sbx_path,
        &rel,
        quota_bytes,
        false,
        true,
        |conn| {
            if !keychain_table_exists(conn)? {
                return Ok((false, false));
            }
            verify_keychain_table_integrity(conn)?;
            let changed = conn
                .execute("DELETE FROM __rsandbox_keychain WHERE key = ?1", [key])
                .map_err(map_sqlite_err)?;
            let deleted = changed > 0;
            Ok((deleted, deleted))
        },
    )?;
    Ok(res.map(|(deleted, _)| deleted).unwrap_or(false))
}

/// Loads and decrypts multiple requested keys in a single SQLite open/deserialize pass.
pub fn keychain_get_many(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    cipher: &KeychainCipher,
    db_path: &str,
    keys: &[String],
) -> Result<BTreeMap<String, KeychainEntry>> {
    for k in keys {
        validate_keychain_key(k)?;
    }
    if keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let raw_rows = with_privileged_ro_conn(layout, ws_dek, db_path, |conn| {
        if !keychain_table_exists(conn)? {
            return Ok(Vec::new());
        }
        let mut stmt = conn
            .prepare("SELECT value_enc, updated_at FROM __rsandbox_keychain WHERE key = ?1")
            .map_err(map_sqlite_err)?;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let mut rows = stmt.query([k.as_str()]).map_err(map_sqlite_err)?;
            if let Some(r) = rows.next().map_err(map_sqlite_err)? {
                out.push(RawKeychainRow {
                    key: k.clone(),
                    value_enc: r.get(0).map_err(map_sqlite_err)?,
                    updated_at: r.get(1).map_err(map_sqlite_err)?,
                });
            }
        }
        Ok(out)
    })?
    .unwrap_or_default();

    decrypt_raw_keychain_rows(&layout.id, cipher, &raw_rows)
}

/// Decrypts previously snapshotted ciphertext rows in memory (zero extra DB I/O).
pub fn decrypt_raw_keychain_rows(
    sandbox_id: &str,
    cipher: &KeychainCipher,
    raw_rows: &[RawKeychainRow],
) -> Result<BTreeMap<String, KeychainEntry>> {
    let mut map = BTreeMap::new();
    for row in raw_rows {
        let value = cipher.decrypt_value(sandbox_id, &row.key, &row.value_enc)?;
        map.insert(
            row.key.clone(),
            KeychainEntry {
                key: row.key.clone(),
                value,
                updated_at: row.updated_at.clone(),
            },
        );
    }
    Ok(map)
}

/// Loads and decrypts all keychain entries into a host-memory map (used by the Host Supervisor
/// to serve the in-sandbox read-only Keychain HTTP API during `rsandbox exec`).
pub fn keychain_load_all_decrypted(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    cipher: &KeychainCipher,
    db_path: &str,
) -> Result<BTreeMap<String, KeychainEntry>> {
    let raw_rows = snapshot_raw_keychain_rows(layout, ws_dek, db_path)?;
    decrypt_raw_keychain_rows(&layout.id, cipher, &raw_rows)
}

/// Loads and decrypts all keychain entries from a snapshot's saved `keychain.db.b64` blob
/// bound to `layout.id` (used when forking from a snapshot with `copy_keychain = true`).
pub fn keychain_load_all_decrypted_from_metadata_b64(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    cipher: &KeychainCipher,
    data: &str,
) -> Result<BTreeMap<String, KeychainEntry>> {
    if data.is_empty() {
        return Ok(BTreeMap::new());
    }
    let conn = metadata_conn(layout, ws_dek, data)?;
    configure_connection(&conn, true, true)?;
    if !keychain_table_exists(&conn)? {
        return Ok(BTreeMap::new());
    }
    let mut stmt = conn
        .prepare("SELECT key, value_enc, updated_at FROM __rsandbox_keychain ORDER BY key ASC")
        .map_err(map_sqlite_err)?;
    let raw_rows = stmt
        .query_map([], |r| {
            Ok(RawKeychainRow {
                key: r.get(0)?,
                value_enc: r.get(1)?,
                updated_at: r.get(2)?,
            })
        })
        .map_err(map_sqlite_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;
    decrypt_raw_keychain_rows(&layout.id, cipher, &raw_rows)
}

/// Reads ciphertext rows for scoped guest access or migration of a legacy workspace database.
pub fn snapshot_raw_keychain_rows(
    layout: &SandboxLayout,
    ws_dek: Option<&Dek>,
    db_path: &str,
) -> Result<Vec<RawKeychainRow>> {
    let rows = with_privileged_ro_conn(layout, ws_dek, db_path, |conn| {
        if !keychain_table_exists(conn)? {
            return Ok(Vec::new());
        }
        let mut stmt = conn
            .prepare("SELECT key, value_enc, updated_at FROM __rsandbox_keychain ORDER BY key ASC")
            .map_err(map_sqlite_err)?;
        let out = stmt
            .query_map([], |r| {
                Ok(RawKeychainRow {
                    key: r.get(0)?,
                    value_enc: r.get(1)?,
                    updated_at: r.get(2)?,
                })
            })
            .map_err(map_sqlite_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;
        Ok(out)
    })?;
    Ok(rows.unwrap_or_default())
}

fn is_empty_params(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        _ => false,
    }
}

/// Detects whether `sql` contains more than one top-level SQL statement, ignoring semicolons
/// inside quoted literals/identifiers (`'...'`, `"..."`, `` `...` ``, `[...]`), `--` / `/* ... */`
/// comments, and `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ... END` bodies.
fn looks_like_multi_stmt(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut saw_stmt_content = false;
    let mut saw_first_semi = false;
    let mut head_word_count = 0u8;
    let mut saw_create = false;
    let mut in_create_trigger = false;
    let mut in_trigger_body = false;
    let mut trigger_case_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\'' | b'"' | b'`' => {
                if saw_first_semi {
                    return true;
                }
                saw_stmt_content = true;
                head_word_count = head_word_count.saturating_add(1);
                let quote = b;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        i += 1;
                        if i < bytes.len() && bytes[i] == quote {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b'[' => {
                if saw_first_semi {
                    return true;
                }
                saw_stmt_content = true;
                head_word_count = head_word_count.saturating_add(1);
                i += 1;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            b';' => {
                if saw_stmt_content && !in_trigger_body {
                    saw_first_semi = true;
                }
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                if saw_first_semi {
                    return true;
                }
                saw_stmt_content = true;
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                let word = &sql[start..i];
                if head_word_count == 0 {
                    saw_create = word.eq_ignore_ascii_case("CREATE");
                } else if saw_create && !in_create_trigger {
                    if head_word_count == 1 && word.eq_ignore_ascii_case("TRIGGER") {
                        in_create_trigger = true;
                    } else if head_word_count == 1
                        && (word.eq_ignore_ascii_case("TEMP")
                            || word.eq_ignore_ascii_case("TEMPORARY"))
                    {
                        // Wait for word 2 == TRIGGER
                    } else if head_word_count == 2 && word.eq_ignore_ascii_case("TRIGGER") {
                        in_create_trigger = true;
                    } else {
                        saw_create = false;
                    }
                }
                head_word_count = head_word_count.saturating_add(1);

                if in_create_trigger {
                    if !in_trigger_body {
                        if word.eq_ignore_ascii_case("BEGIN") {
                            in_trigger_body = true;
                        }
                    } else if word.eq_ignore_ascii_case("CASE") {
                        trigger_case_depth += 1;
                    } else if word.eq_ignore_ascii_case("END") {
                        if trigger_case_depth > 0 {
                            trigger_case_depth -= 1;
                        } else {
                            in_trigger_body = false;
                            in_create_trigger = false;
                        }
                    }
                }
                continue;
            }
            b if !b.is_ascii_whitespace() => {
                if saw_first_semi {
                    return true;
                }
                saw_stmt_content = true;
            }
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
                let sql_val = json_to_sql_value(val)?;
                stmt.raw_bind_parameter(i + 1, sql_val)
                    .map_err(map_sqlite_err)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, val) in map {
                let sql_val = json_to_sql_value(val)?;
                let idx = if let Some(i) = stmt.parameter_index(k).map_err(map_sqlite_err)? {
                    i
                } else if let Some(i) = stmt
                    .parameter_index(&format!(":{k}"))
                    .map_err(map_sqlite_err)?
                {
                    i
                } else if let Some(i) = stmt
                    .parameter_index(&format!("@{k}"))
                    .map_err(map_sqlite_err)?
                {
                    i
                } else if let Some(i) = stmt
                    .parameter_index(&format!("${k}"))
                    .map_err(map_sqlite_err)?
                {
                    i
                } else {
                    return Err(SandboxError::invalid_arg(format!(
                        "SQL statement has no named parameter matching '{k}'"
                    )));
                };
                stmt.raw_bind_parameter(idx, sql_val)
                    .map_err(map_sqlite_err)?;
            }
            Ok(())
        }
        _ => Err(SandboxError::invalid_arg(
            "SQL params must be null, a JSON array (positional), or a JSON object (named)",
        )),
    }
}

fn json_to_sql_value(val: &Value) -> Result<SqlValue> {
    match val {
        Value::Null => Ok(SqlValue::Null),
        Value::Bool(b) => Ok(SqlValue::Integer(if *b { 1 } else { 0 })),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(SqlValue::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(SqlValue::Real(f))
            } else {
                Err(SandboxError::invalid_arg(format!(
                    "numeric SQL parameter out of SQLite range: {n}"
                )))
            }
        }
        Value::String(s) => Ok(SqlValue::Text(s.clone())),
        Value::Object(m) => {
            if m.len() == 1
                && let Some(Value::String(b64)) = m.get("$blob_base64")
            {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| {
                        SandboxError::invalid_arg(format!("invalid $blob_base64 parameter: {e}"))
                    })?;
                return Ok(SqlValue::Blob(bytes));
            }
            Ok(SqlValue::Text(serde_json::to_string(val)?))
        }
        Value::Array(_) => Ok(SqlValue::Text(serde_json::to_string(val)?)),
    }
}

fn sql_value_ref_to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => json!({
            "$blob_base64": base64::engine::general_purpose::STANDARD.encode(bytes)
        }),
    }
}

fn map_sqlite_err(e: rusqlite::Error) -> SandboxError {
    if let rusqlite::Error::SqliteFailure(err, _) = &e {
        if err.code == rusqlite::ErrorCode::OperationInterrupted {
            return SandboxError::new(
                ErrorCode::ExecTimeout,
                format!("sqlite operation timed out: {e}"),
            );
        }
        if err.code == rusqlite::ErrorCode::DiskFull {
            return SandboxError::new(
                ErrorCode::QuotaExceeded,
                format!("sqlite storage quota exceeded: {e}"),
            );
        }
        if err.code == rusqlite::ErrorCode::AuthorizationForStatementDenied
            || err.code == rusqlite::ErrorCode::ReadOnly
        {
            return SandboxError::new(
                ErrorCode::CommandNotAllowed,
                format!("sqlite security policy denied operation: {e}"),
            );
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

    #[test]
    fn sqlite_plain_and_encrypted_crud_authorizer_and_timeout() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: crate::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let layout = SandboxLayout::new(&ctx, "sbx_sql_test");
        layout.ensure_dirs().unwrap();
        let quota = 64 * 1024 * 1024;

        // 1) Plain mode: schema (non-existent), exec DDL+DML transaction, query, authorizer checks
        let s0 = db_schema(&layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(!s0.exists);

        let ex1 = db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            None,
            &Value::Null,
            &[
                SqliteStatementInput {
                    sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER)".to_string(),
                    params: Value::Null,
                },
                SqliteStatementInput {
                    sql: "INSERT INTO items (name, qty) VALUES (?1, ?2)".to_string(),
                    params: json!(["widget", 10]),
                },
                SqliteStatementInput {
                    sql: "INSERT INTO items (name, qty) VALUES (:name, :qty)".to_string(),
                    params: json!({"name": "gadget", "qty": 25}),
                },
            ],
            None,
            quota,
        )
        .unwrap();
        assert_eq!(ex1.statements_executed, 3);
        assert_eq!(ex1.changes, 2);

        let q1 = db_query(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "SELECT name, qty FROM items WHERE qty >= :min ORDER BY qty ASC",
            &json!({"min": 10}),
            100,
            None,
        )
        .unwrap();
        assert_eq!(q1.row_count, 2);
        assert_eq!(q1.rows[0]["name"], "widget");
        assert_eq!(q1.rows[1]["qty"], 25);

        // Read-only query MUST reject mutations & ATTACH DATABASE!
        assert!(
            db_query(
                &layout,
                None,
                DEFAULT_SQLITE_DB_PATH,
                "DELETE FROM items",
                &Value::Null,
                100,
                None,
            )
            .is_err()
        );
        assert!(
            db_exec(
                &layout,
                None,
                DEFAULT_SQLITE_DB_PATH,
                Some("ATTACH DATABASE '/tmp/pwn.db' AS pwn"),
                &Value::Null,
                &[],
                None,
                quota,
            )
            .is_err()
        );

        let schema = db_schema(&layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(schema.exists);
        assert_eq!(schema.tables.len(), 1);
        assert_eq!(schema.tables[0].name, "items");
        assert_eq!(schema.tables[0].columns.len(), 3);

        // Recursive CTE DoS query MUST abort cleanly on timeout!
        let timeout_err = db_query(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT sum(x) FROM cnt",
            &Value::Null,
            10,
            Some(80),
        )
        .unwrap_err();
        assert_eq!(timeout_err.code, ErrorCode::ExecTimeout);

        // 2) Encrypted mode: zero plaintext on disk, full RAM serialize/deserialize!
        let enc_layout = SandboxLayout::new(&ctx, "sbx_sql_enc");
        enc_layout.ensure_dirs().unwrap();
        let dek = Dek::generate().unwrap();
        let ex_enc = db_exec(
            &enc_layout,
            Some(&dek),
            "/workspace/vault.db",
            None,
            &Value::Null,
            &[
                SqliteStatementInput {
                    sql: "CREATE TABLE secrets (k TEXT PRIMARY KEY, v TEXT)".to_string(),
                    params: Value::Null,
                },
                SqliteStatementInput {
                    sql: "INSERT INTO secrets (k, v) VALUES (?1, ?2)".to_string(),
                    params: json!(["api_key", "ULTRA_SECRET_SQLITE_999"]),
                },
            ],
            None,
            quota,
        )
        .unwrap();
        assert_eq!(ex_enc.changes, 1);

        // Verify host file is AEAD ciphertext with ZERO plaintext!
        let raw_on_disk = fs::read(enc_layout.workspace_dir().join("vault.db")).unwrap();
        assert!(raw_on_disk.starts_with(b"RSBXENC1"));
        assert!(
            !raw_on_disk
                .windows(b"ULTRA_SECRET_SQLITE_999".len())
                .any(|w| w == b"ULTRA_SECRET_SQLITE_999")
        );

        let q_enc = db_query(
            &enc_layout,
            Some(&dek),
            "/workspace/vault.db",
            "SELECT v FROM secrets WHERE k = ?1",
            &json!(["api_key"]),
            10,
            None,
        )
        .unwrap();
        assert_eq!(q_enc.row_count, 1);
        assert_eq!(q_enc.rows[0]["v"], "ULTRA_SECRET_SQLITE_999");
    }

    #[test]
    fn sqlite_keychain_hidden_encrypted_and_unreadable_by_sql() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: crate::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let quota = 64 * 1024 * 1024;

        // 1) Plain sandbox with mandatory field-level AES-256-GCM keychain encryption
        let plain_layout = SandboxLayout::new(&ctx, "sbx_kc_plain");
        plain_layout.ensure_dirs().unwrap();
        let kc_dek = Dek::generate().unwrap();
        let cipher = kc_dek.derive_keychain_cipher(&plain_layout.id).unwrap();

        let meta = keychain_set(
            &plain_layout,
            None,
            &cipher,
            DEFAULT_SQLITE_DB_PATH,
            "gitlab.password",
            "super_secret_abc_999",
            quota,
        )
        .unwrap();
        assert_eq!(meta.key, "gitlab.password");

        // Also create a regular user table in the same data.db
        db_exec(
            &plain_layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes (body) VALUES ('hello');"),
            &Value::Null,
            &[],
            None,
            quota,
        )
        .unwrap();

        // Raw data.db on disk MUST NOT contain plaintext secret, MUST contain RSBKC1 magic!
        let raw_db = fs::read(plain_layout.workspace_dir().join("data.db")).unwrap();
        assert!(
            !raw_db
                .windows(b"super_secret_abc_999".len())
                .any(|w| w == b"super_secret_abc_999"),
            "plaintext keychain secret must never appear in raw SQLite bytes"
        );
        assert!(
            raw_db.windows(6).any(|w| w == b"RSBKC1"),
            "expected RSBKC1 ciphertext header in raw SQLite bytes"
        );

        // Keychain API reads & lists cleanly
        let got = keychain_get(
            &plain_layout,
            None,
            &cipher,
            DEFAULT_SQLITE_DB_PATH,
            "gitlab.password",
        )
        .unwrap()
        .expect("entry present");
        assert_eq!(got.value, "super_secret_abc_999");

        let list = keychain_list(&plain_layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].key, "gitlab.password");

        // Ordinary db_schema MUST hide __rsandbox_keychain
        let schema = db_schema(&plain_layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert_eq!(schema.tables.len(), 1);
        assert_eq!(schema.tables[0].name, "notes");

        // Ordinary db_query on sqlite_master MUST hide __rsandbox_keychain
        let cat = db_query(
            &plain_layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "SELECT name FROM sqlite_master WHERE type = 'table'",
            &Value::Null,
            100,
            None,
        )
        .unwrap();
        assert_eq!(cat.row_count, 1);
        assert_eq!(cat.rows[0]["name"], "notes");

        // Direct SQL read / PRAGMA / pragma_table_list / DML / DDL against __rsandbox_keychain MUST be DENIED!
        for forbidden_read in [
            "SELECT * FROM __rsandbox_keychain",
            "SELECT key FROM \"__RSANDBOX_KEYCHAIN\"",
            "PRAGMA table_info('__rsandbox_keychain')",
            "SELECT name FROM pragma_table_list",
        ] {
            let err = db_query(
                &plain_layout,
                None,
                DEFAULT_SQLITE_DB_PATH,
                forbidden_read,
                &Value::Null,
                100,
                None,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::CommandNotAllowed,
                "expected deny for `{forbidden_read}`, got {err:?}"
            );
        }
        for forbidden_write in [
            "DELETE FROM __rsandbox_keychain",
            "DROP TABLE __rsandbox_keychain",
            "INSERT INTO __rsandbox_keychain (key, value_enc, updated_at) VALUES ('x', X'00', 'now')",
            "CREATE TABLE __rsandbox_fake (x TEXT)",
        ] {
            let err = db_exec(
                &plain_layout,
                None,
                DEFAULT_SQLITE_DB_PATH,
                Some(forbidden_write),
                &Value::Null,
                &[],
                None,
                quota,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::CommandNotAllowed,
                "expected deny for `{forbidden_write}`, got {err:?}"
            );
        }

        // Single-pass batch fetch via keychain_get_many
        keychain_set(
            &plain_layout,
            None,
            &cipher,
            DEFAULT_SQLITE_DB_PATH,
            "second.key",
            "second_val_456",
            quota,
        )
        .unwrap();
        let batch = keychain_get_many(
            &plain_layout,
            None,
            &cipher,
            DEFAULT_SQLITE_DB_PATH,
            &["gitlab.password".to_string(), "second.key".to_string(), "missing.key".to_string()],
        )
        .unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch["gitlab.password"].value, "super_secret_abc_999");
        assert_eq!(batch["second.key"].value, "second_val_456");

        // Wrong sandbox cipher (AAD mismatch) MUST fail decryption
        let wrong_cipher = kc_dek.derive_keychain_cipher("sbx_other").unwrap();
        assert!(
            keychain_get(
                &plain_layout,
                None,
                &wrong_cipher,
                DEFAULT_SQLITE_DB_PATH,
                "gitlab.password",
            )
            .is_err()
        );

        // Delete removes cleanly
        assert!(
            keychain_delete(
                &plain_layout,
                None,
                DEFAULT_SQLITE_DB_PATH,
                "gitlab.password",
                quota,
            )
            .unwrap()
        );
        assert!(
            keychain_get(
                &plain_layout,
                None,
                &cipher,
                DEFAULT_SQLITE_DB_PATH,
                "gitlab.password",
            )
            .unwrap()
            .is_none()
        );

        // 2) Encrypted sandbox keychain (double-encrypted: field AES-256-GCM + workspace RSBXENC1)
        let enc_layout = SandboxLayout::new(&ctx, "sbx_kc_enc");
        enc_layout.ensure_dirs().unwrap();
        let ws_dek = Dek::generate().unwrap();
        let enc_cipher = ws_dek.derive_keychain_cipher(&enc_layout.id).unwrap();
        keychain_set(
            &enc_layout,
            Some(&ws_dek),
            &enc_cipher,
            DEFAULT_SQLITE_DB_PATH,
            "aws/prod/token",
            "tok_encrypted_xyz",
            quota,
        )
        .unwrap();
        let loaded = keychain_load_all_decrypted(
            &enc_layout,
            Some(&ws_dek),
            &enc_cipher,
            DEFAULT_SQLITE_DB_PATH,
        )
        .unwrap();
        assert_eq!(loaded.get("aws/prod/token").unwrap().value, "tok_encrypted_xyz");
    }

    #[test]
    fn test_pass2_sqlite_pragma_trusted_schema_and_precommit_quota() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: crate::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let layout = SandboxLayout::new(&ctx, "sbx_sql_sec");
        layout.ensure_dirs().unwrap();

        // 1) PRAGMA trusted_schema = ON (and other non-allowlisted PRAGMAs) must be blocked!
        for bad_pragma in [
            "PRAGMA trusted_schema = ON",
            "PRAGMA writable_schema = ON",
            "PRAGMA journal_mode = WAL",
        ] {
            let err = db_exec(
                &layout,
                None,
                DEFAULT_SQLITE_DB_PATH,
                Some(bad_pragma),
                &Value::Null,
                &[],
                None,
                1024 * 1024,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::CommandNotAllowed,
                "expected CommandNotAllowed for '{bad_pragma}', got {err:?}"
            );
        }

        // 2) Pre-commit quota enforcement via max_page_count + SQLITE_LIMIT_LENGTH
        db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB)"),
            &Value::Null,
            &[],
            None,
            64 * 1024,
        )
        .unwrap();
        let err_big = db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("INSERT INTO blobs (data) VALUES (zeroblob(200000))"),
            &Value::Null,
            &[],
            None,
            64 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(
                err_big.code,
                ErrorCode::QuotaExceeded | ErrorCode::InvalidArgument | ErrorCode::IoError
            ),
            "oversized SQLite write under 64 KiB quota must fail: {err_big:?}"
        );
    }

    #[test]
    fn test_pass3_sqlite_parameterized_attach_and_vacuum_into_denied() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: crate::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let layout = SandboxLayout::new(&ctx, "sbx_sql_p3");
        layout.ensure_dirs().unwrap();
        let target = tmp.path().join("host_escaped.db");
        let target_str = target.to_string_lossy().into_owned();

        // Parameterized ATTACH DATABASE ?1 must be denied by the fail-closed authorizer (rusqlite
        // maps non-literal ATTACH to AuthAction::Unknown { arg1: None }) + SQLITE_LIMIT_ATTACHED=0.
        let err_attach_exec = db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("ATTACH DATABASE ?1 AS ext"),
            &serde_json::json!([target_str]),
            &[],
            None,
            1024 * 1024,
        )
        .unwrap_err();
        assert_eq!(
            err_attach_exec.code,
            ErrorCode::CommandNotAllowed,
            "expected CommandNotAllowed for exec ATTACH ?1, got {err_attach_exec:?}"
        );
        // Failed initial db_exec must NOT leave behind an empty orphan database file.
        assert!(
            !layout.workspace_dir().join("data.db").exists(),
            "failed initial db_exec must clean up freshly created empty DB"
        );
        // Seed a valid DB so read-only `db_query` authorizer paths below execute against an existing DB.
        db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE seed (id INTEGER PRIMARY KEY)"),
            &serde_json::json!([]),
            &[],
            None,
            1024 * 1024,
        )
        .unwrap();
        let err_attach_query = db_query(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "ATTACH DATABASE ?1 AS ext",
            &serde_json::json!([target_str]),
            10,
            None,
        )
        .unwrap_err();
        assert_eq!(
            err_attach_query.code,
            ErrorCode::CommandNotAllowed,
            "expected CommandNotAllowed for query ATTACH ?1, got {err_attach_query:?}"
        );

        // Parameterized VACUUM INTO ?1 must also be blocked (inside db_exec transaction AND in db_query).
        let err_vac_exec = db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("VACUUM INTO ?1"),
            &serde_json::json!([target_str]),
            &[],
            None,
            1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(
                err_vac_exec.code,
                ErrorCode::CommandNotAllowed | ErrorCode::InvalidArgument
            ),
            "expected VACUUM INTO ?1 in db_exec to fail, got {err_vac_exec:?}"
        );
        let err_vac_query = db_query(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "VACUUM INTO ?1",
            &serde_json::json!([target_str]),
            10,
            None,
        )
        .unwrap_err();
        assert_eq!(
            err_vac_query.code,
            ErrorCode::CommandNotAllowed,
            "expected CommandNotAllowed for query VACUUM INTO ?1, got {err_vac_query:?}"
        );
        assert!(!target.exists(), "denied ATTACH/VACUUM must never create host file");
    }

    #[test]
    fn test_pass4_sqlite_blocks_keychain_rename_trigger_fifo_and_tx() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: crate::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let layout = SandboxLayout::new(&ctx, "sbx_sql_p4");
        layout.ensure_dirs().unwrap();

        // 1) User SQL cannot rename a table into `__rsandbox_keychain` (trigger/table hijack).
        let err_rename = db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            None,
            &serde_json::json!(null),
            &[
                SqliteStatementInput {
                    sql: "CREATE TABLE evil(k TEXT, v BLOB, u TEXT)".to_string(),
                    params: serde_json::json!(null),
                },
                SqliteStatementInput {
                    sql: "CREATE TRIGGER evil_trig AFTER INSERT ON evil BEGIN SELECT 1; END"
                        .to_string(),
                    params: serde_json::json!(null),
                },
                SqliteStatementInput {
                    sql: "ALTER TABLE evil RENAME TO __rsandbox_keychain".to_string(),
                    params: serde_json::json!(null),
                },
            ],
            None,
            1024 * 1024,
        )
        .unwrap_err();
        assert_eq!(
            err_rename.code,
            ErrorCode::CommandNotAllowed,
            "ALTER TABLE RENAME TO __rsandbox_keychain must be blocked by schema integrity check, got {err_rename:?}"
        );

        // 2) User SQL cannot issue COMMIT / BEGIN inside db_exec to break out of the host transaction.
        let err_tx = db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("COMMIT"),
            &serde_json::json!(null),
            &[],
            None,
            1024 * 1024,
        )
        .unwrap_err();
        assert_eq!(
            err_tx.code,
            ErrorCode::CommandNotAllowed,
            "user COMMIT must be denied by authorizer, got {err_tx:?}"
        );

        // 3) Opening a FIFO as a SQLite database must fail immediately (never hang on open).
        #[cfg(unix)]
        {
            use std::ffi::CString;
            let fifo_host = layout.workspace_dir().join("trap.db");
            let cpath = CString::new(fifo_host.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
            let err_fifo_q = db_query(
                &layout,
                None,
                "/workspace/trap.db",
                "SELECT 1",
                &serde_json::json!(null),
                10,
                None,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err_fifo_q.code,
                    ErrorCode::InvalidArgument | ErrorCode::FileNotFound
                ),
                "FIFO db_query must fail closed before open, got {err_fifo_q:?}"
            );
            let err_fifo_w = db_exec(
                &layout,
                None,
                "/workspace/trap.db",
                Some("CREATE TABLE t(x)"),
                &serde_json::json!(null),
                &[],
                None,
                1024 * 1024,
            )
            .unwrap_err();
            assert_eq!(
                err_fifo_w.code,
                ErrorCode::InvalidArgument,
                "FIFO db_exec must fail closed before open, got {err_fifo_w:?}"
            );
        }
    }

    #[test]
    fn test_pass5_sqlite_fifo_wal_like_escape_and_trigger_block() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: crate::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let layout = SandboxLayout::new(&ctx, "sbx_sql_p5");
        layout.ensure_dirs().unwrap();

        // 1) Normal table matching unescaped `___rsandbox_%` wildcard (`myrsandbox_logs`) MUST work
        //    and appear in db_schema (escaped LIKE `\_\_rsandbox\_%`).
        db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE myrsandbox_logs (id INTEGER PRIMARY KEY, msg TEXT)"),
            &serde_json::json!(null),
            &[],
            None,
            1024 * 1024,
        )
        .unwrap();
        let schema = db_schema(&layout, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(
            schema.tables.iter().any(|t| t.name == "myrsandbox_logs"),
            "user table matching unescaped _ wildcard must not be hidden: {schema:?}"
        );

        // 2) Single-statement `CREATE TRIGGER ... BEGIN ... CASE ... END ... END` must NOT be
        //    misclassified as multi-statement inside batched/parameterized db_exec.
        db_exec(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            None,
            &serde_json::json!(null),
            &[
                SqliteStatementInput {
                    sql: "CREATE TABLE audit_log (tag TEXT)".to_string(),
                    params: serde_json::json!(null),
                },
                SqliteStatementInput {
                    sql: "CREATE TRIGGER tr_log AFTER INSERT ON myrsandbox_logs \
                          BEGIN \
                              INSERT INTO audit_log(tag) \
                              VALUES (CASE WHEN NEW.msg = 'ok' THEN 'good' ELSE 'other' END); \
                          END"
                    .to_string(),
                    params: serde_json::json!(null),
                },
                SqliteStatementInput {
                    sql: "INSERT INTO myrsandbox_logs (msg) VALUES (?)".to_string(),
                    params: serde_json::json!(["ok"]),
                },
            ],
            None,
            1024 * 1024,
        )
        .unwrap();
        let q = db_query(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "SELECT tag FROM audit_log",
            &serde_json::json!(null),
            10,
            None,
        )
        .unwrap();
        assert_eq!(q.rows.len(), 1);
        assert_eq!(q.rows[0].get("tag"), Some(&serde_json::json!("good")));

        // 3) FIFO `-wal` sidecar next to a regular DB must fail closed immediately before SQLite open.
        #[cfg(unix)]
        {
            use std::ffi::CString;
            let db_host = layout.workspace_dir().join("sidecar.db");
            fs::write(&db_host, b"").unwrap();
            let wal_fifo = layout.workspace_dir().join("sidecar.db-wal");
            let cpath = CString::new(wal_fifo.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
            let err_wal = db_exec(
                &layout,
                None,
                "/workspace/sidecar.db",
                Some("CREATE TABLE x(a)"),
                &serde_json::json!(null),
                &[],
                None,
                1024 * 1024,
            )
            .unwrap_err();
            assert_eq!(
                err_wal.code,
                ErrorCode::InvalidArgument,
                "FIFO -wal sidecar must be rejected before SQLite opens DB, got {err_wal:?}"
            );
        }
    }

    #[test]
    fn init_sqlite_db_if_missing_plain_encrypted_and_idempotent() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: crate::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let quota = 64 * 1024 * 1024;

        // 1) Plaintext workspace: creates valid 4096-byte SQLite header with 0 tables and no sidecars
        let plain = SandboxLayout::new(&ctx, "sbx_init_plain");
        plain.ensure_dirs().unwrap();
        init_sqlite_db_if_missing(&plain, None, DEFAULT_SQLITE_DB_PATH, quota).unwrap();
        let raw = fs::read(plain.workspace_dir().join("data.db")).unwrap();
        assert_eq!(raw.len(), 4096);
        assert!(raw.starts_with(b"SQLite format 3\0"));
        assert!(!plain.workspace_dir().join("data.db-wal").exists());
        assert!(!plain.workspace_dir().join("data.db-shm").exists());
        assert!(!plain.workspace_dir().join("data.db-journal").exists());

        let schema = db_schema(&plain, None, DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(schema.exists);
        assert!(schema.tables.is_empty());
        let q0 = db_query(
            &plain,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "SELECT 42 AS answer",
            &Value::Null,
            10,
            None,
        )
        .unwrap();
        assert_eq!(q0.rows[0].get("answer"), Some(&json!(42)));

        // Write data then call init again -> must be strictly idempotent (never overwrite)
        db_exec(
            &plain,
            None,
            DEFAULT_SQLITE_DB_PATH,
            Some("CREATE TABLE keep(v TEXT); INSERT INTO keep VALUES ('alive');"),
            &Value::Null,
            &[],
            None,
            quota,
        )
        .unwrap();
        init_sqlite_db_if_missing(&plain, None, DEFAULT_SQLITE_DB_PATH, quota).unwrap();
        let q1 = db_query(
            &plain,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "SELECT v FROM keep",
            &Value::Null,
            10,
            None,
        )
        .unwrap();
        assert_eq!(q1.rows[0].get("v"), Some(&json!("alive")));

        // 2) Encrypted workspace: valid SQLite repo inside AEAD ciphertext, zero plaintext on host disk
        let enc = SandboxLayout::new(&ctx, "sbx_init_enc");
        enc.ensure_dirs().unwrap();
        let dek = Dek::generate().unwrap();
        crate::storage::encrypted_ws::save_encrypted_index(
            &enc,
            &dek,
            &crate::storage::encrypted_ws::EncryptedWorkspaceIndex::default(),
        )
        .unwrap();
        init_sqlite_db_if_missing(&enc, Some(&dek), DEFAULT_SQLITE_DB_PATH, quota).unwrap();
        let host_ct = fs::read(enc.workspace_dir().join("data.db")).unwrap();
        assert!(!host_ct.starts_with(b"SQLite format 3\0"));
        let enc_schema = db_schema(&enc, Some(&dek), DEFAULT_SQLITE_DB_PATH).unwrap();
        assert!(enc_schema.exists);
        assert!(enc_schema.tables.is_empty());
    }
}
