use crate::error::{OrchError, Result};
use crate::model::{
    AuditEventView, AuditListQuery, AuditListResponse, AuditOutcome, NodeRecord, NodeState, SandboxInstance,
    SandboxProfile, SandboxState, SandboxType,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_EVENTS_LOG_BYTES: u64 = 32 * 1024 * 1024;
const MAX_AUDIT_TAIL_SCAN_BYTES: u64 = 4 * 1024 * 1024;

type FileStamp = (u64, u64, u64, i64, i64, i64, i64);
type SandboxIndex = Arc<HashMap<String, Vec<(u32, u32)>>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub actor: Option<String>,
    #[serde(default)] pub outcome: AuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub node_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub sandbox_id: String,
    #[serde(default)] pub request_hash: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClusterState {
    pub profiles: BTreeMap<String, SandboxProfile>,
    #[serde(default)] pub types: BTreeMap<String, SandboxType>,
    pub sandboxes: BTreeMap<String, SandboxInstance>,
    pub nodes: BTreeMap<String, NodeRecord>,
    #[serde(default)] pub idempotency: BTreeMap<String, IdempotencyRecord>,
    #[serde(skip)] name_index: HashMap<String, String>,
}

impl ClusterState {
    pub fn rebuild_name_index(&mut self) {
        self.name_index.clear();
        for (id, sbx) in &self.sandboxes {
            if sbx.state != SandboxState::Terminated && let Some(ref name) = sbx.name {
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
        self.name_index.get(id_or_name).and_then(|id| {
            let sbx = self.sandboxes.get(id)?;
            (sbx.name.as_deref() == Some(id_or_name) && sbx.state != SandboxState::Terminated)
                .then(|| id.clone())
        })
    }

    /// Authoritative live sandbox counts per node (including transitional shutting-down slots).
    pub fn live_node_counts(&self, exclude_id: Option<&str>) -> HashMap<&str, usize> {
        let mut live_counts: HashMap<&str, usize> = HashMap::new();
        for s in self.sandboxes.values() {
            if exclude_id != Some(s.id.as_str())
                && (matches!(
                    s.state,
                    SandboxState::Running | SandboxState::Provisioning | SandboxState::WarmPooled
                        | SandboxState::Migrating | SandboxState::Hibernating
                        | SandboxState::Stopping | SandboxState::Terminating
                ) || (s.state == SandboxState::Failed && s.pending_shutdown.is_some()))
                && let Some(ref nid) = s.assigned_node
            {
                *live_counts.entry(nid.as_str()).or_insert(0) += 1;
            }
        }
        live_counts
    }
}

struct AuditTailCache {
    stamp: FileStamp,
    slice_start: usize,
    data: Arc<Vec<u8>>,
    by_sandbox: SandboxIndex,
}

fn open_0600(opts: &mut OpenOptions, path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Zero-dependency durable state store backed by atomic write+fsync+rename (`state.json`, mode `0600`)
/// plus append-only NDJSON audit log (`events.jsonl`, mode `0600`).
#[derive(Clone)]
pub struct StateStore {
    state_dir: PathBuf,
    audit_cache: Arc<Mutex<Option<AuditTailCache>>>,
}

impl StateStore {
    pub fn new(state_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self { state_dir: dir, audit_cache: Arc::new(Mutex::new(None)) })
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
        let mut state: ClusterState = serde_json::from_str(&fs::read_to_string(&path)?).map_err(|e| {
            OrchError::internal(format!("failed to parse state file '{}': {e}", path.display()))
        })?;
        // Crash recovery: discard warm-pool placeholders and revert mid-transition sandboxes to Failed.
        state.sandboxes.retain(|_, sbx| !sbx.is_warm_provisioning);
        for sbx in state.sandboxes.values_mut() {
            if matches!(
                sbx.state,
                SandboxState::Provisioning | SandboxState::Migrating | SandboxState::Hibernating
                    | SandboxState::Stopping | SandboxState::Terminating
            ) {
                sbx.last_error = Some(format!("controller restarted before {:?} was acknowledged", sbx.state));
                sbx.state = SandboxState::Failed;
            }
        }
        // Backfill persistent `cordoned` flag for pre-OR-12 state snapshots containing Draining nodes.
        for node in state.nodes.values_mut() {
            if node.state == NodeState::Draining {
                node.cordoned = true;
            }
        }
        state.rebuild_name_index();
        Ok(state)
    }

    pub fn save(&self, state: &ClusterState) -> Result<()> {
        self.save_bytes(&serde_json::to_vec(state)?)
    }

    pub fn save_bytes(&self, payload: &[u8]) -> Result<()> {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self.state_dir.join(format!(".state.json.tmp.{}.{seq}", std::process::id()));
        let res = (|| -> Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            let mut f = open_0600(&mut opts, &tmp)?;
            f.write_all(payload)?;
            f.sync_all()?;
            fs::rename(&tmp, self.state_path())?;
            if let Ok(dir) = fs::File::open(&self.state_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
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
        let rotated = fs::metadata(&path).map(|m| m.len()).unwrap_or(0) >= MAX_EVENTS_LOG_BYTES;
        if rotated {
            let _ = fs::rename(&path, self.state_dir.join("events.jsonl.1"));
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        let mut written_bytes = 0u64;
        let mut write_ok = false;
        if let Ok(f) = open_0600(&mut opts, &path) {
            let mut w = BufWriter::new(f);
            write_ok = true;
            for line in lines {
                if w.write_all(line.as_bytes()).is_err() || w.write_all(b"\n").is_err() {
                    write_ok = false;
                    break;
                }
                written_bytes = written_bytes.saturating_add(line.len() as u64 + 1);
            }
            if write_ok && w.flush().is_err() {
                write_ok = false;
            }
        }
        if rotated || !write_ok || written_bytes == 0 {
            *self.audit_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return;
        }
        let Ok(m) = fs::symlink_metadata(&path) else {
            *self.audit_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return;
        };
        let new_stamp: FileStamp = (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
        let mut guard = self.audit_cache.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cache) = guard.as_mut() else { return };
        let same_file = cache.stamp.0 == new_stamp.0 && cache.stamp.1 == new_stamp.1;
        let expected_len = cache.stamp.2.saturating_add(written_bytes);
        let ends_with_nl = cache.data.is_empty() || cache.data.last() == Some(&b'\n');
        if !same_file || new_stamp.2 != expected_len || !ends_with_nl {
            *guard = None;
            return;
        }
        let data = Arc::make_mut(&mut cache.data);
        let by_sandbox = Arc::make_mut(&mut cache.by_sandbox);
        for line in lines {
            let rel_start = data.len() - cache.slice_start;
            data.extend_from_slice(line.as_bytes());
            let rel_end = data.len() - cache.slice_start;
            data.push(b'\n');
            index_sandbox_line(by_sandbox, &data[cache.slice_start + rel_start..cache.slice_start + rel_end], rel_start, rel_end);
        }
        let active_len = data.len().saturating_sub(cache.slice_start);
        if active_len > MAX_AUDIT_TAIL_SCAN_BYTES as usize {
            let cut = data.len() - MAX_AUDIT_TAIL_SCAN_BYTES as usize;
            let drop_prefix = data[cut..].iter().position(|&b| b == b'\n').map_or(data.len(), |off| cut + off + 1);
            data.drain(..drop_prefix);
            cache.slice_start = 0;
            *by_sandbox = build_sandbox_line_index(data);
        }
        cache.stamp = new_stamp;
    }

    fn load_audit_tail(&self, path: &Path) -> Result<(Arc<Vec<u8>>, usize, SandboxIndex)> {
        let m = fs::symlink_metadata(path)?;
        let stamp: FileStamp = (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
        if let Some(c) = self.audit_cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref() && c.stamp == stamp {
            return Ok((Arc::clone(&c.data), c.slice_start, Arc::clone(&c.by_sandbox)));
        }

        let mut f = fs::File::open(path)?;
        let seek_offset = m.len().saturating_sub(MAX_AUDIT_TAIL_SCAN_BYTES);
        if seek_offset > 0 {
            f.seek(SeekFrom::Start(seek_offset))?;
        }
        let mut buf = Vec::with_capacity((m.len() - seek_offset) as usize);
        f.read_to_end(&mut buf)?;
        let slice_start = if seek_offset > 0 {
            buf.iter().position(|&b| b == b'\n').map_or(buf.len(), |i| i + 1)
        } else {
            0
        };
        let by_sandbox = Arc::new(build_sandbox_line_index(&buf[slice_start..]));
        let data = Arc::new(buf);
        *self.audit_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(AuditTailCache {
            stamp,
            slice_start,
            data: Arc::clone(&data),
            by_sandbox: Arc::clone(&by_sandbox),
        });
        Ok((data, slice_start, by_sandbox))
    }

    /// Reads recent audit events in reverse chronological order, bounded to the trailing 4 MiB chunk.
    pub fn list_audit_events(&self, query: &AuditListQuery, controller_id: &str) -> Result<AuditListResponse> {
        let path = self.events_path();
        if !path.is_file() {
            return Ok(AuditListResponse { events: Vec::new(), has_more: false });
        }
        let (buf, slice_start, by_sandbox) = self.load_audit_tail(&path)?;
        let slice = &buf[slice_start..];
        let limit = query.clamped_limit();
        let filter_sbx = query.sandbox_id.as_deref().filter(|s| !s.is_empty());
        let filter_node = query.node_id.as_deref().filter(|s| !s.is_empty());
        let filter_kind = query.kind.as_deref().filter(|s| !s.is_empty());
        let filter_actor = query.actor.as_deref().filter(|s| !s.is_empty());
        let before_ts = query.before_ts;

        let mut events = Vec::with_capacity(limit.min(64));
        let mut has_more = false;
        let mut process_line = |line_bytes: &[u8]| -> bool {
            let trimmed = line_bytes.trim_ascii();
            let Ok(ev) = (!trimmed.is_empty())
                .then(|| serde_json::from_slice::<AuditEvent>(trimmed))
                .transpose()
                .ok()
                .flatten()
                .ok_or(())
            else {
                return false;
            };
            if before_ts.is_some_and(|ts| ev.timestamp >= ts)
                || query.since_ts.is_some_and(|ts| ev.timestamp < ts)
                || query.outcome.is_some_and(|o| ev.outcome != o)
                || filter_sbx.is_some_and(|s| ev.sandbox_id.as_deref() != Some(s))
                || filter_node.is_some_and(|n| ev.node_id.as_deref() != Some(n))
                || filter_kind.is_some_and(|k| ev.kind != k)
                || filter_actor.is_some_and(|a| ev.actor.as_deref() != Some(a))
            {
                return false;
            }
            if events.len() >= limit {
                has_more = true;
                return true;
            }
            events.push(AuditEventView {
                id: None,
                timestamp: ev.timestamp,
                controller: Some(controller_id.to_string()),
                kind: ev.kind,
                actor: ev.actor,
                outcome: ev.outcome,
                sandbox_id: ev.sandbox_id,
                node_id: ev.node_id,
                detail: ev.detail,
            });
            false
        };

        // O(1) indexed fast-path for standard `sandbox_id` queries.
        if let Some(sbx) = filter_sbx && !sbx.contains('\\') && !sbx.contains('"') {
            if let Some(offsets) = by_sandbox.get(sbx) {
                for &(st, en) in offsets.iter().rev() {
                    if process_line(&slice[st as usize..en as usize]) {
                        break;
                    }
                }
            }
            return Ok(AuditListResponse { events, has_more });
        }

        // Fast Reverse BMH scan on inner unquoted needle bytes for `node_id`/`kind`/`actor`/escaped `sandbox_id`.
        let primary_needle: Option<Vec<u8>> = filter_sbx
            .or(filter_node)
            .or(filter_kind)
            .or(filter_actor)
            .and_then(|s| serde_json::to_string(s).ok())
            .map(|q| q.as_bytes()[1..q.len() - 1].to_vec());

        if let Some(ref needle) = primary_needle && !needle.is_empty() {
            let m = needle.len();
            let mut shift = [m; 256];
            for (i, &b) in needle.iter().enumerate().skip(1) {
                shift[b as usize] = shift[b as usize].min(i);
            }
            let (first, last) = (needle[0], needle[m - 1]);
            let mut end_bound = slice.len();
            while end_bound >= m {
                let mut pos = end_bound - m;
                let mut found = None;
                loop {
                    let b = slice[pos];
                    if b == first && slice[pos + m - 1] == last && &slice[pos..pos + m] == needle.as_slice() {
                        found = Some(pos);
                        break;
                    }
                    let step = shift[b as usize];
                    if pos < step {
                        break;
                    }
                    pos -= step;
                }
                let Some(hit) = found else { break };
                let line_start = slice[..hit].iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
                let line_end = slice[hit + m..end_bound].iter().position(|&b| b == b'\n').map_or(end_bound, |off| hit + m + off);
                if process_line(&slice[line_start..line_end]) || line_start == 0 {
                    break;
                }
                end_bound = line_start.saturating_sub(1);
            }
        } else {
            for line_bytes in slice.rsplit(|&b| b == b'\n') {
                if process_line(line_bytes) {
                    break;
                }
            }
        }
        Ok(AuditListResponse { events, has_more })
    }
}

#[inline]
fn index_sandbox_line(map: &mut HashMap<String, Vec<(u32, u32)>>, line: &[u8], start: usize, end: usize) {
    const KEY: &[u8] = b"\"sandbox_id\":\"";
    if let Some(kpos) = line.windows(KEY.len()).position(|w| w == KEY) {
        let vstart = kpos + KEY.len();
        if let Some(vend) = line[vstart..].iter().position(|&b| b == b'"' || b == b'\\')
            && line[vstart + vend] == b'"'
            && let Ok(sbx) = std::str::from_utf8(&line[vstart..vstart + vend])
            && !sbx.is_empty()
        {
            if let Some(vec) = map.get_mut(sbx) {
                vec.push((start as u32, end as u32));
            } else {
                map.insert(sbx.to_string(), vec![(start as u32, end as u32)]);
            }
        }
    }
}

/// Builds a compact `sandbox_id -> [(line_start, line_end)]` offset index in a single linear byte pass.
fn build_sandbox_line_index(slice: &[u8]) -> HashMap<String, Vec<(u32, u32)>> {
    let mut map: HashMap<String, Vec<(u32, u32)>> = HashMap::new();
    let (mut start, n) = (0usize, slice.len());
    while start < n {
        let end = slice[start..].iter().position(|&b| b == b'\n').map_or(n, |off| start + off);
        index_sandbox_line(&mut map, &slice[start..end], start, end);
        start = end.saturating_add(1);
    }
    map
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
        st.profiles.insert("py".to_string(), serde_json::from_value(serde_json::json!({ "name": "py" })).unwrap());
        let now = Utc::now();
        st.sandboxes.insert(
            "orch_1".to_string(),
            SandboxInstance {
                pending_shutdown: None, shutdown_generation: 0, is_warm_provisioning: false, fork_pending_hibernate: false, requires_versioned_blobs: false, profile_updated_at: None, image_digest: None,
                id: "orch_1".to_string(), name: Some("agent-1".to_string()), profile: "py".to_string(),
                sandbox_type: None, state: SandboxState::Provisioning, rsandbox_id: Some("sbx_deadbeef0001".to_string()),
                assigned_node: Some("worker-1".to_string()), last_node: None, lease_epoch: 2, sync_revision: Some(1),
                encrypted: false, sync_strategy: SyncStrategy::WriteBack, idle_ttl_secs: 60,
                mounts: Vec::new(), env: BTreeMap::new(), node_selector: BTreeMap::new(),
                created_at: now, updated_at: now, last_active_at: now, last_error: None,
                forked_from: None, forked_from_snapshot: None, has_vault_keychain: false,
            },
        );
        store.save(&st).unwrap();

        let loaded = store.load().unwrap();
        assert!(loaded.profiles.contains_key("py"));
        let sbx = loaded.sandboxes.get("orch_1").unwrap();
        assert_eq!(sbx.state, SandboxState::Failed);
        assert_eq!(sbx.assigned_node.as_deref(), Some("worker-1"));
        assert_eq!(loaded.resolve_sandbox_id("agent-1").as_deref(), Some("orch_1"));
    }

    #[test]
    fn append_events_lines_updates_audit_cache_incrementally() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::new(tmp.path()).unwrap();
        let mk = |sbx: &str, detail: &str| AuditEvent {
            timestamp: Utc::now(),
            kind: "sandbox.exec".into(),
            actor: Some("admin".into()),
            outcome: AuditOutcome::Success,
            sandbox_id: Some(sbx.into()),
            node_id: Some("wk-1".into()),
            detail: detail.into(),
        };
        store.append_event(&mk("sbx_a", "ev-1"));
        let r1 = store.list_audit_events(&AuditListQuery { sandbox_id: Some("sbx_a".into()), ..Default::default() }, "c1").unwrap();
        assert_eq!(r1.events.len(), 1);
        assert!(store.audit_cache.lock().unwrap().is_some());

        store.append_event(&mk("sbx_a", "ev-2"));
        store.append_event(&mk("sbx_b", "ev-3"));
        assert!(store.audit_cache.lock().unwrap().is_some(), "incremental append must keep audit_cache warm");

        let r2 = store.list_audit_events(&AuditListQuery { sandbox_id: Some("sbx_a".into()), ..Default::default() }, "c1").unwrap();
        assert_eq!(r2.events.len(), 2);
        assert_eq!(r2.events[0].detail, "ev-2");
        assert_eq!(r2.events[1].detail, "ev-1");
        let r3 = store.list_audit_events(&AuditListQuery { sandbox_id: Some("sbx_b".into()), ..Default::default() }, "c1").unwrap();
        assert_eq!(r3.events.len(), 1);
        assert_eq!(r3.events[0].detail, "ev-3");
    }

    #[test]
    fn load_backfills_cordoned_for_legacy_draining_nodes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::new(tmp.path()).unwrap();
        let now = Utc::now();
        let mut st = ClusterState::default();
        st.nodes.insert(
            "wk-legacy".into(),
            NodeRecord {
                node_id: "wk-legacy".into(),
                rpc_url: "http://127.0.0.1:19999".into(),
                direct_url: None,
                state: NodeState::Draining,
                cordoned: false,
                capabilities: crate::model::NodeCapabilities::detect_local(),
                max_sandboxes: 4,
                active_sandboxes: 0,
                cache_used_bytes: 0,
                cache_budget_bytes: 0,
                labels: BTreeMap::new(),
                images: Vec::new(),
                image_digests: BTreeMap::new(),
                cached_sandboxes: Vec::new(),
                cached_datasets: Vec::new(),
                registered_at: now,
                last_heartbeat_at: now,
            },
        );
        // Simulate legacy state.json lacking `"cordoned"` key (`skip_serializing_if = "is_false"` omits it).
        store.save(&st).unwrap();
        let raw = fs::read_to_string(store.state_path()).unwrap();
        assert!(!raw.contains("\"cordoned\""));

        let loaded = store.load().unwrap();
        let node = loaded.nodes.get("wk-legacy").unwrap();
        assert_eq!(node.state, NodeState::Draining);
        assert!(node.cordoned, "StateStore::load must backfill cordoned=true for legacy Draining nodes");
    }
}
