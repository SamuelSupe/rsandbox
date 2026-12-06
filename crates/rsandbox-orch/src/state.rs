use crate::error::{OrchError, Result};
use crate::model::{
    AuditEventView, AuditListQuery, AuditListResponse, NodeRecord, SandboxInstance, SandboxProfile,
    SandboxState, SandboxType,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_EVENTS_LOG_BYTES: u64 = 32 * 1024 * 1024;
const MAX_AUDIT_TAIL_SCAN_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub sandbox_id: String,
    #[serde(default)]
    pub request_hash: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClusterState {
    pub profiles: BTreeMap<String, SandboxProfile>,
    #[serde(default)]
    pub types: BTreeMap<String, SandboxType>,
    pub sandboxes: BTreeMap<String, SandboxInstance>,
    pub nodes: BTreeMap<String, NodeRecord>,
    #[serde(default)]
    pub idempotency: BTreeMap<String, IdempotencyRecord>,
    #[serde(skip)]
    name_index: HashMap<String, String>,
}

impl ClusterState {
    pub fn rebuild_name_index(&mut self) {
        self.name_index.clear();
        for (id, sbx) in &self.sandboxes {
            if sbx.state != SandboxState::Terminated
                && let Some(ref name) = sbx.name
            {
                self.name_index.insert(name.clone(), id.clone());
            }
        }
    }

    pub fn index_sandbox(&mut self, id: &str, name: Option<&str>, state: SandboxState) {
        if let Some(n) = name {
            if state == SandboxState::Terminated {
                if self.name_index.get(n).map(String::as_str) == Some(id) {
                    self.name_index.remove(n);
                }
            } else {
                self.name_index.insert(n.to_string(), id.to_string());
            }
        }
    }

    pub fn resolve_sandbox_id(&self, id_or_name: &str) -> Option<String> {
        if self.sandboxes.contains_key(id_or_name) {
            return Some(id_or_name.to_string());
        }
        if let Some(id) = self.name_index.get(id_or_name)
            && let Some(sbx) = self.sandboxes.get(id)
            && sbx.name.as_deref() == Some(id_or_name)
            && sbx.state != SandboxState::Terminated
        {
            return Some(id.clone());
        }
        None
    }

    /// Computes authoritative live sandbox counts per node (including transitional shutting-down
    /// slots, excluding `Stopped`/`Terminated`/`Hibernated`/`Failed` and optionally `exclude_id`).
    pub fn live_node_counts(&self, exclude_id: Option<&str>) -> HashMap<&str, usize> {
        let mut live_counts: HashMap<&str, usize> = HashMap::new();
        for s in self.sandboxes.values() {
            if exclude_id != Some(s.id.as_str())
                && matches!(
                    s.state,
                    SandboxState::Running
                        | SandboxState::Provisioning
                        | SandboxState::WarmPooled
                        | SandboxState::Migrating
                        | SandboxState::Hibernating
                        | SandboxState::Stopping
                        | SandboxState::Terminating
                )
                && let Some(ref nid) = s.assigned_node
            {
                *live_counts.entry(nid.as_str()).or_insert(0) += 1;
            }
        }
        live_counts
    }
}

/// Zero-dependency durable state store backed by atomic write+fsync+rename (`state.json`, mode `0600`)
/// plus append-only NDJSON audit log (`events.jsonl`, mode `0600`).
#[derive(Clone)]
pub struct StateStore {
    state_dir: PathBuf,
}

impl StateStore {
    pub fn new(state_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self { state_dir: dir })
    }

    pub fn state_path(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    pub fn events_path(&self) -> PathBuf {
        self.state_dir.join("events.jsonl")
    }

    pub fn load(&self) -> Result<ClusterState> {
        let path = self.state_path();
        if !path.is_file() {
            return Ok(ClusterState::default());
        }
        let raw = fs::read_to_string(&path)?;
        let mut state: ClusterState = serde_json::from_str(&raw).map_err(|e| {
            OrchError::internal(format!("failed to parse state file '{}': {e}", path.display()))
        })?;
        // Crash recovery: discard interrupted warm-pool placeholders (parity with PG reconciler)
        // and revert any mid-transition user sandboxes to recoverable Failed state.
        state.sandboxes.retain(|_, sbx| !sbx.is_warm_provisioning);
        for sbx in state.sandboxes.values_mut() {
            match sbx.state {
                SandboxState::Provisioning
                | SandboxState::Migrating
                | SandboxState::Hibernating
                | SandboxState::Stopping
                | SandboxState::Terminating => {
                    sbx.last_error = Some(format!(
                        "controller restarted before {:?} was acknowledged",
                        sbx.state
                    ));
                    sbx.state = SandboxState::Failed;
                }
                _ => {}
            }
        }
        state.rebuild_name_index();
        Ok(state)
    }

    pub fn save(&self, state: &ClusterState) -> Result<()> {
        let payload = serde_json::to_vec(state)?;
        self.save_bytes(&payload)
    }

    pub fn save_bytes(&self, payload: &[u8]) -> Result<()> {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .state_dir
            .join(format!(".state.json.tmp.{}.{seq}", std::process::id()));
        let write_res = (|| -> Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(payload)?;
            f.sync_all()?;
            fs::rename(&tmp, self.state_path())?;
            if let Ok(dir) = fs::File::open(&self.state_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_res
    }

    pub fn prune_expired_idempotency(state: &mut ClusterState, max_age_secs: i64) -> usize {
        let cutoff = Utc::now() - chrono::Duration::seconds(max_age_secs);
        let before = state.idempotency.len();
        state.idempotency.retain(|_, rec| rec.created_at >= cutoff);
        before.saturating_sub(state.idempotency.len())
    }

    pub fn export_state(&self) -> Result<ClusterState> {
        self.load()
    }

    pub fn import_state(&self, state: &ClusterState) -> Result<()> {
        self.save(state)
    }

    pub fn append_event(&self, event: &AuditEvent) {
        if let Ok(line) = serde_json::to_string(event) {
            self.append_events_lines(std::slice::from_ref(&line));
        }
    }

    pub fn append_events_lines(&self, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        let path = self.events_path();
        if fs::metadata(&path).map(|m| m.len()).unwrap_or(0) >= MAX_EVENTS_LOG_BYTES {
            let rotated = self.state_dir.join("events.jsonl.1");
            let _ = fs::rename(&path, &rotated);
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(f) = opts.open(&path) {
            let mut w = BufWriter::new(f);
            for line in lines {
                let _ = writeln!(w, "{line}");
            }
            let _ = w.flush();
        }
    }

    /// Reads recent audit events from local `events.jsonl` in reverse chronological order,
    /// bounded to the trailing 4 MiB chunk to prevent unbounded memory usage.
    pub fn list_audit_events(
        &self,
        query: &AuditListQuery,
        controller_id: &str,
    ) -> Result<AuditListResponse> {
        let path = self.events_path();
        if !path.is_file() {
            return Ok(AuditListResponse {
                events: Vec::new(),
                has_more: false,
            });
        }
        let mut f = fs::File::open(&path)?;
        let len = f.metadata()?.len();
        let seek_offset = len.saturating_sub(MAX_AUDIT_TAIL_SCAN_BYTES);
        if seek_offset > 0 {
            f.seek(SeekFrom::Start(seek_offset))?;
        }
        let mut buf = Vec::with_capacity((len - seek_offset) as usize);
        f.read_to_end(&mut buf)?;

        // When seeking mid-file, discard the partial leading line before the first newline.
        let slice = if seek_offset > 0 {
            match buf.iter().position(|&b| b == b'\n') {
                Some(idx) => &buf[idx + 1..],
                None => &[],
            }
        } else {
            &buf[..]
        };

        let text = String::from_utf8_lossy(slice);
        let limit = query.clamped_limit();
        let filter_sbx = query.sandbox_id.as_deref().filter(|s| !s.is_empty());
        let filter_node = query.node_id.as_deref().filter(|s| !s.is_empty());
        let filter_kind = query.kind.as_deref().filter(|s| !s.is_empty());
        let before_ts = query.before_ts;

        let mut events = Vec::with_capacity(limit.min(64));
        let mut has_more = false;

        for line in text.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) else {
                continue;
            };
            if let Some(ts) = before_ts
                && ev.timestamp >= ts
            {
                continue;
            }
            if let Some(sbx) = filter_sbx
                && ev.sandbox_id.as_deref() != Some(sbx)
            {
                continue;
            }
            if let Some(node) = filter_node
                && ev.node_id.as_deref() != Some(node)
            {
                continue;
            }
            if let Some(kind) = filter_kind
                && ev.kind != kind
            {
                continue;
            }
            if events.len() >= limit {
                has_more = true;
                break;
            }
            events.push(AuditEventView {
                id: None,
                timestamp: ev.timestamp,
                controller: Some(controller_id.to_string()),
                kind: ev.kind,
                sandbox_id: ev.sandbox_id,
                node_id: ev.node_id,
                detail: ev.detail,
            });
        }

        Ok(AuditListResponse { events, has_more })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SyncStrategy;

    #[test]
    fn state_store_atomic_roundtrip_and_crash_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::new(tmp.path()).unwrap();

        let mut st = ClusterState::default();
        st.profiles.insert(
            "py".to_string(),
            serde_json::from_value(serde_json::json!({ "name": "py" })).unwrap(),
        );
        let now = Utc::now();
        st.sandboxes.insert(
            "orch_1".to_string(),
            SandboxInstance {
                pending_shutdown: None,
                is_warm_provisioning: false,
                profile_updated_at: None,
                image_digest: None,
                id: "orch_1".to_string(),
                name: Some("agent-1".to_string()),
                profile: "py".to_string(),
                sandbox_type: None,
                state: SandboxState::Provisioning,
                rsandbox_id: Some("sbx_deadbeef0001".to_string()),
                assigned_node: Some("worker-1".to_string()),
                last_node: None,
                lease_epoch: 2,
                sync_revision: Some(1),
                encrypted: false,
                sync_strategy: SyncStrategy::WriteBack,
                idle_ttl_secs: 60,
                mounts: Vec::new(),
                env: BTreeMap::new(),
                node_selector: BTreeMap::new(),
                created_at: now,
                updated_at: now,
                last_active_at: now,
                last_error: None,
                forked_from: None,
                forked_from_snapshot: None,
            },
        );
        store.save(&st).unwrap();

        let loaded = store.load().unwrap();
        assert!(loaded.profiles.contains_key("py"));
        let sbx = loaded.sandboxes.get("orch_1").unwrap();
        // An interrupted wake retains its last known owner for reconciliation.
        assert_eq!(sbx.state, SandboxState::Failed);
        assert_eq!(sbx.assigned_node.as_deref(), Some("worker-1"));
        assert_eq!(
            loaded.resolve_sandbox_id("agent-1").as_deref(),
            Some("orch_1")
        );
    }
}
