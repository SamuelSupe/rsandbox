use crate::error::{OrchError, Result};
use crate::model::{
    AttachedImage, ServiceInfo, ServiceLogEntry, ServiceLogsResponse, ServiceStatus,
    SessionExecResponse, SessionInfo, SessionKind, SessionStatus, SessionStreamEvent,
};
use chrono::{DateTime, Utc};
use regex::RegexBuilder;
use rsandbox::runtime::linux::cgroup::{WorkerCgroupManager, kill_cgroup_dir};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{Mutex, mpsc, watch};

pub const MAX_SESSIONS_PER_SANDBOX: usize = 4;
pub const MAX_SERVICES_PER_SANDBOX: usize = 4;
pub const DEFAULT_SESSION_IDLE_TIMEOUT_SECS: u64 = 900;
pub const MAX_SESSION_IDLE_TIMEOUT_SECS: u64 = 86_400;
pub const DEFAULT_SESSION_EVAL_TIMEOUT_MS: u64 = 30_000;
pub const MAX_SESSION_EVAL_TIMEOUT_MS: u64 = 600_000;
pub const DEFAULT_SESSION_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
pub const MAX_SESSION_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub const SERVICE_LOG_MAX_BYTES: usize = 512 * 1024;
pub const SERVICE_LOG_MAX_LINES: usize = 4096;
pub const MAX_ATTACHED_IMAGES: usize = 4;
pub const MAX_ATTACHED_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SESSION_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SERVICE_LINE_READ_BYTES: usize = 32 * 1024;

/// Compact zero-dependency Python 3 persistent REPL driver running inside Stage 2.
/// Preserves `globals` (variables, imports, DataFrames, SQLite connections) across calls,
/// streams stdout/stderr chunks in real time tagged with a per-request protocol token, and handles
/// SIGALRM timeouts + SIGINT KeyboardInterrupt cleanly without crashing the kernel.
pub const PYTHON_REPL_DRIVER: &str = r#"
import ast, io, json, os, signal, sys, traceback

_proto_fd = os.dup(1)
_proto_out = os.fdopen(_proto_fd, "w", buffering=1, encoding="utf-8", errors="replace")

def _emit(obj):
    _proto_out.write(json.dumps(obj, ensure_ascii=False) + "\n")
    _proto_out.flush()

class _StreamProxy(io.TextIOBase):
    def __init__(self, name):
        self._name = name
        self._id = ""
        self._proto = ""
    def write(self, s):
        if s:
            _emit({"event": self._name, "id": self._id, "_proto": self._proto, "data": str(s)})
        return len(s)
    def flush(self):
        pass

_out_proxy = _StreamProxy("stdout")
_err_proxy = _StreamProxy("stderr")
sys.stdout = _out_proxy
sys.stderr = _err_proxy

class _EvalTimeout(BaseException):
    pass

def _on_alarm(signum, frame):
    raise _EvalTimeout("session execution timed out")

signal.signal(signal.SIGALRM, _on_alarm)
_ns = {"__name__": "__main__", "__builtins__": __builtins__}

_emit({"event": "ready", "cwd": os.getcwd()})

while True:
    try:
        _raw = sys.stdin.readline()
    except KeyboardInterrupt:
        continue
    if not _raw:
        break
    _raw = _raw.strip()
    if not _raw:
        continue
    try:
        _req = json.loads(_raw)
    except Exception as _e:
        _emit({"event": "error", "message": f"invalid request json: {_e}"})
        continue
    if _req.get("op") == "close":
        break
    _rid = str(_req.get("id", ""))
    _ptok = str(_req.get("_proto", ""))
    _code = str(_req.get("code", ""))
    _timeout_ms = int(_req.get("timeout_ms", 30000))
    _out_proxy._id = _rid
    _err_proxy._id = _rid
    _out_proxy._proto = _ptok
    _err_proxy._proto = _ptok
    _ec = 0
    _timed_out = False
    try:
        if _timeout_ms > 0:
            signal.setitimer(signal.ITIMER_REAL, _timeout_ms / 1000.0)
        _tree = ast.parse(_code, filename="<session>", mode="exec")
        if _tree.body and isinstance(_tree.body[-1], ast.Expr):
            _last = _tree.body.pop()
            if _tree.body:
                exec(compile(_tree, "<session>", "exec"), _ns, _ns)
            _val = eval(compile(ast.Expression(_last.value), "<session>", "eval"), _ns, _ns)
            if _val is not None:
                print(repr(_val))
        else:
            exec(compile(_tree, "<session>", "exec"), _ns, _ns)
    except _EvalTimeout:
        _timed_out = True
        _ec = 124
        _err_proxy.write("Execution timed out\n")
    except KeyboardInterrupt:
        _ec = 130
        _err_proxy.write("KeyboardInterrupt\n")
    except SystemExit as _se:
        _ec = _se.code if isinstance(_se.code, int) else 1
    except BaseException:
        _ec = 1
        traceback.print_exc(file=_err_proxy)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    _emit({"event": "done", "id": _rid, "_proto": _ptok, "exit_code": _ec, "timed_out": _timed_out, "cwd": os.getcwd()})
"#;

/// Compact zero-dependency Node.js persistent VM REPL driver running inside Stage 2.
pub const NODE_REPL_DRIVER: &str = r#"
const fs = require('fs');
const readline = require('readline');
const util = require('util');
const vm = require('vm');

process.on('SIGINT', () => {});

const protoWrite = (obj) => {
  fs.writeSync(1, JSON.stringify(obj) + '\n');
};

let currentId = '';
let currentProto = '';
const emitStream = (stream, args) => {
  const text = util.format(...args) + '\n';
  protoWrite({ event: stream, id: currentId, _proto: currentProto, data: text });
};

const customConsole = {
  log: (...a) => emitStream('stdout', a),
  info: (...a) => emitStream('stdout', a),
  debug: (...a) => emitStream('stdout', a),
  warn: (...a) => emitStream('stderr', a),
  error: (...a) => emitStream('stderr', a),
};

const ctx = vm.createContext({
  console: customConsole,
  process,
  Buffer,
  require,
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  URL,
  URLSearchParams,
  fetch: globalThis.fetch,
});
ctx.globalThis = ctx;
ctx.global = ctx;

protoWrite({ event: 'ready', cwd: process.cwd() });

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const queue = [];
let busy = false;

async function drain() {
  if (busy) return;
  busy = true;
  while (queue.length > 0) {
    const raw = queue.shift();
    if (!raw || !raw.trim()) continue;
    let req;
    try {
      req = JSON.parse(raw);
    } catch (e) {
      protoWrite({ event: 'error', message: String(e) });
      continue;
    }
    if (req.op === 'close') {
      process.exit(0);
    }
    currentId = String(req.id || '');
    currentProto = String(req._proto || '');
    const code = String(req.code || '');
    const timeoutMs = Number(req.timeout_ms || 30000);
    let exitCode = 0;
    let timedOut = false;
    let timer = null;
    try {
      const hasAwait = /\bawait\b/.test(code);
      const result = hasAwait
        ? await Promise.race([
            vm.runInContext(`(async () => {\n${code}\n})()`, ctx, { timeout: timeoutMs }),
            new Promise((_, rej) => {
              timer = setTimeout(() => rej(Object.assign(new Error('Execution timed out'), { _rsbxTimeout: true })), timeoutMs);
            }),
          ])
        : vm.runInContext(code, ctx, { timeout: timeoutMs });
      if (result !== undefined) {
        protoWrite({ event: 'stdout', id: currentId, _proto: currentProto, data: util.inspect(result) + '\n' });
      }
    } catch (e) {
      if (e && (e._rsbxTimeout || e.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT')) {
        timedOut = true;
        exitCode = 124;
      } else {
        exitCode = 1;
      }
      protoWrite({ event: 'stderr', id: currentId, _proto: currentProto, data: (e && e.stack ? e.stack : String(e)) + '\n' });
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
    protoWrite({ event: 'done', id: currentId, _proto: currentProto, exit_code: exitCode, timed_out: timedOut, cwd: process.cwd() });
  }
  busy = false;
}

rl.on('line', (line) => {
  queue.push(line);
  void drain();
});
"#;

/// Wrapper for the Stage 1 control socketpair FD held on the Worker host side.
#[derive(Clone)]
pub struct Stage1SyncCtrl {
    #[cfg(unix)]
    fd: Arc<std::sync::Mutex<Option<std::os::fd::OwnedFd>>>,
}

impl Stage1SyncCtrl {
    #[cfg(unix)]
    pub fn from_owned(fd: std::os::fd::OwnedFd) -> Self {
        Self {
            fd: Arc::new(std::sync::Mutex::new(Some(fd))),
        }
    }

    /// Sends a 1-byte control command (`b'F'` flush, `b'S'` sync-in, `b'I'` SIGINT, `b'T'` SIGTERM,
    /// `b'K'` SIGKILL Stage 2) to Stage 1 and waits up to `timeout` for the 1-byte ack (`b'O'` / `b'E'`).
    /// On read timeout or short I/O after write, poisons/closes the control socket so a delayed
    /// reply can never desynchronize a subsequent command.
    pub async fn send_cmd(&self, cmd: u8, timeout: Duration) -> Result<bool> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd_mtx = Arc::clone(&self.fd);
            tokio::task::spawn_blocking(move || -> Result<bool> {
                let mut guard = fd_mtx.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref owned) = *guard else {
                    return Ok(false);
                };
                let raw_fd = owned.as_raw_fd();
                // Configure socket recv/send timeouts so a dead Stage 1 never blocks forever.
                let tv = libc::timeval {
                    tv_sec: timeout.as_secs() as libc::time_t,
                    tv_usec: timeout.subsec_micros() as libc::suseconds_t,
                };
                unsafe {
                    let _ = libc::setsockopt(
                        raw_fd,
                        libc::SOL_SOCKET,
                        libc::SO_RCVTIMEO,
                        (&tv as *const libc::timeval).cast(),
                        std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                    );
                    let _ = libc::setsockopt(
                        raw_fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDTIMEO,
                        (&tv as *const libc::timeval).cast(),
                        std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                    );
                }
                let buf = [cmd];
                let wn = loop {
                    let n = unsafe { libc::write(raw_fd, buf.as_ptr().cast(), 1) };
                    if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break n;
                };
                if wn != 1 {
                    *guard = None;
                    return Ok(false);
                }
                let mut reply = [0u8; 1];
                let rn = loop {
                    let n = unsafe { libc::read(raw_fd, reply.as_mut_ptr().cast(), 1) };
                    if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break n;
                };
                if rn != 1 {
                    // Poison/close socket on timeout or peer EOF so delayed acks cannot desync.
                    *guard = None;
                    return Ok(false);
                }
                Ok(reply[0] == b'O')
            })
            .await
            .map_err(|e| OrchError::internal(format!("sync ctrl join error: {e}")))?
        }
        #[cfg(not(unix))]
        {
            let _ = (cmd, timeout);
            Ok(false)
        }
    }

    pub fn close(&self) {
        #[cfg(unix)]
        {
            // Never block a Tokio worker thread waiting behind a long blocking `send_cmd`.
            match self.fd.try_lock() {
                Ok(mut guard) => {
                    *guard = None;
                }
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    *e.into_inner() = None;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    let fd_mtx = Arc::clone(&self.fd);
                    tokio::task::spawn_blocking(move || {
                        let mut guard = fd_mtx.lock().unwrap_or_else(|e| e.into_inner());
                        *guard = None;
                    });
                }
            }
        }
    }
}

/// Bounded in-memory ring buffer for managed background service logs.
pub struct RingLogBuffer {
    entries: VecDeque<ServiceLogEntry>,
    total_bytes: usize,
    next_seq: u64,
    dropped_any: bool,
}

impl Default for RingLogBuffer {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            total_bytes: 0,
            next_seq: 1,
            dropped_any: false,
        }
    }
}

impl RingLogBuffer {
    pub fn push(&mut self, stream: &str, mut line: String) {
        // Bound individual line length to 16 KiB to avoid one massive line evicting the whole ring.
        const MAX_LINE_BYTES: usize = 16 * 1024;
        if line.len() > MAX_LINE_BYTES {
            let mut end = MAX_LINE_BYTES;
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
            line.push_str("...[truncated]");
        }
        let line_bytes = line.len();
        let entry = ServiceLogEntry {
            seq: self.next_seq,
            timestamp: Utc::now(),
            stream: stream.to_string(),
            line,
        };
        self.next_seq += 1;
        self.total_bytes += line_bytes;
        self.entries.push_back(entry);
        while self.entries.len() > SERVICE_LOG_MAX_LINES || self.total_bytes > SERVICE_LOG_MAX_BYTES
        {
            if let Some(evicted) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.line.len());
                self.dropped_any = true;
            } else {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns `(entries, cursor_seq, truncated)` for lines strictly after `since_seq`.
    /// Passing `since_seq = Some(prev_cursor_seq)` on subsequent polls yields zero gaps and
    /// zero duplicates. `truncated` reflects only whether lines after `since_seq` were lost.
    pub fn snapshot(
        &self,
        tail: Option<usize>,
        since_seq: Option<u64>,
    ) -> (Vec<ServiceLogEntry>, u64, bool) {
        let min_seq = since_seq.unwrap_or(0);
        let limit = tail.unwrap_or(200).clamp(1, SERVICE_LOG_MAX_LINES);
        let matching = self.entries.iter().filter(|e| e.seq > min_seq).count();
        let skip = matching.saturating_sub(limit);
        let cut = skip > 0;
        let out: Vec<ServiceLogEntry> = self
            .entries
            .iter()
            .filter(|e| e.seq > min_seq)
            .skip(skip)
            .cloned()
            .collect();
        let cursor = out
            .last()
            .map(|e| e.seq)
            .unwrap_or_else(|| self.next_seq.saturating_sub(1));
        let gap_before_oldest = self
            .entries
            .front()
            .is_some_and(|first| first.seq > min_seq.saturating_add(1))
            || (self.entries.is_empty() && self.dropped_any && min_seq == 0);
        (out, cursor, cut || gap_before_oldest)
    }
}

/// Live metadata for a persistent REPL session.
pub struct SessionMeta {
    pub session_id: String,
    pub sandbox_id: String,
    pub kind: SessionKind,
    pub status: SessionStatus,
    pub cwd: String,
    pub exec_count: u64,
    pub idle_timeout_secs: u64,
    pub created_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
}

impl SessionMeta {
    pub fn to_info(&self) -> SessionInfo {
        SessionInfo {
            session_id: self.session_id.clone(),
            sandbox_id: self.sandbox_id.clone(),
            kind: self.kind,
            status: self.status,
            cwd: self.cwd.clone(),
            exec_count: self.exec_count,
            idle_timeout_secs: self.idle_timeout_secs,
            created_at: self.created_at,
            last_active_at: self.last_active_at,
            exit_code: self.exit_code,
            error: self.error.clone(),
        }
    }
}

/// Internal runtime I/O state of a persistent REPL session (serialized per-session via Mutex).
pub struct SessionIo {
    pub kind: SessionKind,
    pub stdin: ChildStdin,
    pub stdout_rx: mpsc::Receiver<String>,
    pub stderr_rx: mpsc::Receiver<String>,
    pub child: Child,
}

/// Owns a long-lived persistent execution session inside the sandbox isolation stack.
pub struct PersistentSessionHandle {
    pub meta: Arc<Mutex<SessionMeta>>,
    pub io: Arc<Mutex<Option<SessionIo>>>,
    pub sync_ctrl: Stage1SyncCtrl,
    pub pid: Option<u32>,
    pub cgroup_mgr: Option<WorkerCgroupManager>,
    pub cgroup_leaf: Option<PathBuf>,
    pub encrypted: bool,
}

impl PersistentSessionHandle {
    pub async fn info(&self) -> SessionInfo {
        self.meta.lock().await.to_info()
    }

    /// Atomically checks whether this session is idle-expired or already terminal (`Exited`/`Failed`),
    /// transitioning `Running -> Exited` under a single lock so heartbeat reaping cannot race with
    /// an incoming `eval()`.
    pub async fn try_claim_for_reap(&self) -> bool {
        let mut m = self.meta.lock().await;
        match m.status {
            SessionStatus::Busy => false,
            SessionStatus::Exited | SessionStatus::Failed => true,
            SessionStatus::Running => {
                let elapsed = (Utc::now() - m.last_active_at).num_seconds().max(0) as u64;
                if elapsed >= m.idle_timeout_secs {
                    m.status = SessionStatus::Exited;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Sends `FLUSH_NOW` (`b'F'`) to Stage 1 if this session is on an encrypted sandbox.
    pub async fn flush_encrypted(&self) -> Result<()> {
        if !self.encrypted {
            return Ok(());
        }
        let ok = self.sync_ctrl.send_cmd(b'F', Duration::from_secs(30)).await?;
        if !ok {
            return Err(OrchError::internal(
                "Stage 1 encrypted session FLUSH_NOW failed or timed out",
            ));
        }
        Ok(())
    }

    /// Sends `SYNC_IN` (`b'S'`) to Stage 1 if this session is on an encrypted sandbox.
    pub async fn sync_in_encrypted(&self) -> Result<()> {
        if !self.encrypted {
            return Ok(());
        }
        let ok = self.sync_ctrl.send_cmd(b'S', Duration::from_secs(30)).await?;
        if !ok {
            return Err(OrchError::internal(
                "Stage 1 encrypted session SYNC_IN failed or timed out",
            ));
        }
        Ok(())
    }

    /// Interrupts the currently running evaluation (SIGINT) without terminating the REPL kernel.
    pub async fn interrupt(&self) -> Result<bool> {
        self.sync_ctrl.send_cmd(b'I', Duration::from_secs(5)).await
    }

    /// Evaluates code inside the persistent session, streaming stdout/stderr chunks if `stream_tx` is provided.
    pub async fn eval(
        &self,
        code: &str,
        timeout_ms: u64,
        max_output_bytes: usize,
        stream_tx: Option<mpsc::Sender<SessionStreamEvent>>,
    ) -> Result<SessionExecResponse> {
        let (session_id, sandbox_id, kind) = {
            let mut m = self.meta.lock().await;
            match m.status {
                SessionStatus::Running => {
                    m.status = SessionStatus::Busy;
                    m.last_active_at = Utc::now();
                }
                SessionStatus::Busy => {
                    return Err(OrchError::conflict(format!(
                        "session '{}' is already busy executing another command",
                        m.session_id
                    )));
                }
                SessionStatus::Exited | SessionStatus::Failed => {
                    return Err(OrchError::conflict(format!(
                        "session '{}' is {:?} and can no longer execute commands",
                        m.session_id, m.status
                    )));
                }
            }
            (m.session_id.clone(), m.sandbox_id.clone(), m.kind)
        };

        if let Some(ref tx) = stream_tx {
            let _ = tx
                .send(SessionStreamEvent::Started {
                    session_id: session_id.clone(),
                    sandbox_id: sandbox_id.clone(),
                })
                .await;
        }

        let started = Instant::now();
        let mut io_guard = self.io.lock().await;
        let Some(io) = io_guard.as_mut() else {
            let mut m = self.meta.lock().await;
            m.status = SessionStatus::Exited;
            return Err(OrchError::conflict(format!(
                "session '{session_id}' has already closed"
            )));
        };

        let eval_res = match kind {
            SessionKind::Shell => {
                eval_shell(
                    io,
                    &self.sync_ctrl,
                    code,
                    timeout_ms,
                    max_output_bytes,
                    stream_tx.as_ref(),
                )
                .await
            }
            SessionKind::Python | SessionKind::Node => {
                eval_json_repl(
                    io,
                    &self.sync_ctrl,
                    code,
                    timeout_ms,
                    max_output_bytes,
                    stream_tx.as_ref(),
                )
                .await
            }
        };

        let duration_ms = started.elapsed().as_millis() as u64;
        match eval_res {
            Ok(out) => {
                // Flush encrypted tmpfs changes to host ciphertext immediately so subsequent
                // `fs_read` / `fs_patch` / `db_query` / `attached_images` see fresh artifacts!
                drop(io_guard);
                self.flush_encrypted().await?;

                {
                    let mut m = self.meta.lock().await;
                    m.cwd = out.cwd.clone();
                    m.exec_count += 1;
                    m.last_active_at = Utc::now();
                    if m.status == SessionStatus::Busy {
                        m.status = SessionStatus::Running;
                    }
                }
                Ok(SessionExecResponse {
                    session_id,
                    sandbox_id,
                    exit_code: out.exit_code,
                    stdout: out.stdout,
                    stderr: out.stderr,
                    stdout_truncated: out.stdout_truncated,
                    stderr_truncated: out.stderr_truncated,
                    timed_out: out.timed_out,
                    cwd: out.cwd,
                    duration_ms,
                    attached_images: Vec::new(),
                })
            }
            Err(err) => {
                // Session broke or timed out beyond recovery: mark Failed (never holding meta lock
                // across awaits) and tear down Stage 2/child/cgroup cleanly so nothing leaks.
                let broken_io = io_guard.take();
                drop(io_guard);
                {
                    let mut m = self.meta.lock().await;
                    m.status = SessionStatus::Failed;
                    m.error = Some(err.message.clone());
                    m.last_active_at = Utc::now();
                }
                self.teardown_taken_io(broken_io).await;
                Err(err)
            }
        }
    }

    async fn teardown_taken_io(&self, taken: Option<SessionIo>) {
        if let Some(mut io) = taken {
            drop(io.stdin);
            // Try Stage 1 `b'K'` first so Stage 2 dies immediately while Stage 1 still completes
            // its final encrypted tmpfs flush cleanly!
            let _ = self.sync_ctrl.send_cmd(b'K', Duration::from_secs(2)).await;
            let exit_code = match tokio::time::timeout(Duration::from_secs(3), io.child.wait()).await
            {
                Ok(Ok(status)) => status.code(),
                _ => {
                    if let Some(ref leaf) = self.cgroup_leaf {
                        kill_cgroup_dir(leaf);
                    }
                    self.force_kill_host_process_group();
                    let _ = io.child.kill().await;
                    io.child.wait().await.ok().and_then(|s| s.code())
                }
            };
            let mut m = self.meta.lock().await;
            if m.status != SessionStatus::Failed {
                m.status = SessionStatus::Exited;
            }
            m.exit_code = exit_code;
            m.last_active_at = Utc::now();
        }
        self.sync_ctrl.close();
        if let (Some(mgr), Some(leaf)) = (self.cgroup_mgr.clone(), self.cgroup_leaf.clone()) {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = mgr.finish_and_remove_exec_leaf(&leaf);
            })
            .await;
        }
    }

    fn force_kill_host_process_group(&self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid
            && pid > 1
        {
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }

    /// Gracefully terminates the persistent session (triggering final Stage 1 encrypted flush)
    /// and removes its cgroup leaf directory. Bounded so a stuck eval never stalls shutdown,
    /// heartbeats, or self-fencing.
    pub async fn close_gracefully(&self) {
        let _ = self.sync_ctrl.send_cmd(b'T', Duration::from_secs(2)).await;
        match tokio::time::timeout(Duration::from_secs(2), self.io.lock()).await {
            Ok(mut guard) => {
                let taken = guard.take();
                drop(guard);
                self.teardown_taken_io(taken).await;
            }
            Err(_) => {
                // `eval()` is still holding `self.io` (e.g., guest ignored SIGTERM).
                // Send Stage 1 `b'K'` to kill Stage 2 without killing Stage 1 so `eval()` exits
                // promptly while still flushing encrypted tmpfs; escalate to cgroup/pgid kill if needed.
                let _ = self.sync_ctrl.send_cmd(b'K', Duration::from_secs(2)).await;
                if let Ok(mut guard) =
                    tokio::time::timeout(Duration::from_secs(2), self.io.lock()).await
                {
                    let taken = guard.take();
                    drop(guard);
                    self.teardown_taken_io(taken).await;
                    return;
                }
                if let Some(ref leaf) = self.cgroup_leaf {
                    kill_cgroup_dir(leaf);
                }
                self.force_kill_host_process_group();
                self.sync_ctrl.close();
                if let (Some(mgr), Some(leaf)) = (self.cgroup_mgr.clone(), self.cgroup_leaf.clone())
                {
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = mgr.finish_and_remove_exec_leaf(&leaf);
                    })
                    .await;
                }
            }
        }
    }
}

struct RawEvalOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    timed_out: bool,
    cwd: String,
}

fn append_bounded(buf: &mut String, truncated: &mut bool, chunk: &str, max_bytes: usize) {
    if *truncated || chunk.is_empty() {
        return;
    }
    if buf.len() + chunk.len() <= max_bytes {
        buf.push_str(chunk);
    } else {
        let avail = max_bytes.saturating_sub(buf.len());
        if avail > 0 {
            let mut end = avail.min(chunk.len());
            while end > 0 && !chunk.is_char_boundary(end) {
                end -= 1;
            }
            buf.push_str(&chunk[..end]);
        }
        *truncated = true;
    }
}

async fn eval_shell(
    io: &mut SessionIo,
    sync_ctrl: &Stage1SyncCtrl,
    code: &str,
    timeout_ms: u64,
    max_output_bytes: usize,
    stream_tx: Option<&mpsc::Sender<SessionStreamEvent>>,
) -> Result<RawEvalOutput> {
    let tok = rsandbox::crypto::random_token_hex(16)
        .map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
    let eof_marker = format!("__RSBX_EOF_{tok}__");
    let out_sentinel = format!("__RSBX_OUT_END_{tok}__:");
    let err_sentinel = format!("__RSBX_ERR_END_{tok}__");

    // Wrap user snippet in a single-quoted heredoc so arbitrary quotes/backticks/newlines execute verbatim
    // inside the persistent shell process (preserving `cd`, exports, functions, variables).
    let mut script = String::with_capacity(code.len() + 256);
    script.push_str("eval \"$(cat <<'");
    script.push_str(&eof_marker);
    script.push_str("'\n");
    script.push_str(code);
    if !code.ends_with('\n') {
        script.push('\n');
    }
    script.push_str(&eof_marker);
    script.push_str("\n)\"\n__rsbx_ec=$?\n");
    script.push_str(&format!(
        "printf '\\n{out_sentinel}%d:%s\\n' \"$__rsbx_ec\" \"$PWD\"\n"
    ));
    script.push_str(&format!("printf '\\n{err_sentinel}\\n' >&2\n"));

    io.stdin
        .write_all(script.as_bytes())
        .await
        .map_err(|e| OrchError::internal(format!("session stdin write failed: {e}")))?;
    io.stdin
        .flush()
        .await
        .map_err(|e| OrchError::internal(format!("session stdin flush failed: {e}")))?;

    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();
    let mut stdout_trunc = false;
    let mut stderr_trunc = false;
    let mut out_done = false;
    let mut err_done = false;
    let mut exit_code = 0i32;
    let mut cwd = "/workspace".to_string();
    let mut timed_out = false;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let mut interrupt_sent = false;
    let mut hard_deadline = deadline + Duration::from_secs(2);

    while !out_done || !err_done {
        let now = tokio::time::Instant::now();
        if !interrupt_sent && now >= deadline {
            timed_out = true;
            interrupt_sent = true;
            let _ = sync_ctrl.send_cmd(b'I', Duration::from_secs(2)).await;
            hard_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        }
        let target_deadline = if interrupt_sent {
            hard_deadline
        } else {
            deadline
        };
        if tokio::time::Instant::now() >= target_deadline && interrupt_sent {
            return Err(OrchError::timeout(
                "shell session timed out and did not respond to interrupt",
            ));
        }

        tokio::select! {
            _ = tokio::time::sleep_until(target_deadline) => {
                continue;
            }
            maybe_out = io.stdout_rx.recv(), if !out_done => {
                match maybe_out {
                    Some(line) => {
                        if let Some(rest) = line.trim_end_matches(['\r', '\n']).strip_prefix(&out_sentinel) {
                            if let Some((ec_s, cwd_s)) = rest.split_once(':') {
                                exit_code = ec_s.parse::<i32>().unwrap_or(0);
                                if !cwd_s.is_empty() {
                                    cwd = cwd_s.to_string();
                                }
                            }
                            out_done = true;
                        } else {
                            append_bounded(&mut stdout_buf, &mut stdout_trunc, &line, max_output_bytes);
                            if let Some(tx) = stream_tx {
                                let _ = tx.send(SessionStreamEvent::Stdout { data: line }).await;
                            }
                        }
                    }
                    None => {
                        return Err(OrchError::conflict("shell session process exited unexpectedly"));
                    }
                }
            }
            maybe_err = io.stderr_rx.recv(), if !err_done => {
                match maybe_err {
                    Some(line) => {
                        if line.trim_end_matches(['\r', '\n']) == err_sentinel {
                            err_done = true;
                        } else {
                            append_bounded(&mut stderr_buf, &mut stderr_trunc, &line, max_output_bytes);
                            if let Some(tx) = stream_tx {
                                let _ = tx.send(SessionStreamEvent::Stderr { data: line }).await;
                            }
                        }
                    }
                    None => {
                        return Err(OrchError::conflict("shell session stderr closed unexpectedly"));
                    }
                }
            }
        }
    }

    // Trim the single separator newline emitted right before our sentinels if present.
    if stdout_buf.ends_with('\n') && stdout_buf.ends_with("\n\n") {
        stdout_buf.pop();
    } else if stdout_buf == "\n" {
        stdout_buf.clear();
    }
    if stderr_buf.ends_with('\n') && stderr_buf.ends_with("\n\n") {
        stderr_buf.pop();
    } else if stderr_buf == "\n" {
        stderr_buf.clear();
    }
    if timed_out && exit_code == 0 {
        exit_code = 124;
    }

    Ok(RawEvalOutput {
        exit_code,
        stdout: stdout_buf,
        stderr: stderr_buf,
        stdout_truncated: stdout_trunc,
        stderr_truncated: stderr_trunc,
        timed_out,
        cwd,
    })
}

async fn eval_json_repl(
    io: &mut SessionIo,
    sync_ctrl: &Stage1SyncCtrl,
    code: &str,
    timeout_ms: u64,
    max_output_bytes: usize,
    stream_tx: Option<&mpsc::Sender<SessionStreamEvent>>,
) -> Result<RawEvalOutput> {
    let req_id = rsandbox::crypto::random_token_hex(8)
        .map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
    let proto_tok = rsandbox::crypto::random_token_hex(8)
        .map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
    let payload = serde_json::json!({
        "id": req_id,
        "_proto": proto_tok,
        "code": code,
        "timeout_ms": timeout_ms,
    });
    let mut line = serde_json::to_string(&payload)?;
    line.push('\n');
    io.stdin
        .write_all(line.as_bytes())
        .await
        .map_err(|e| OrchError::internal(format!("session stdin write failed: {e}")))?;
    io.stdin
        .flush()
        .await
        .map_err(|e| OrchError::internal(format!("session stdin flush failed: {e}")))?;

    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();
    let mut stdout_trunc = false;
    let mut stderr_trunc = false;
    let mut stderr_closed = false;

    // Give the in-sandbox SIGALRM/vm timeout 3s extra headroom before host SIGINT fallback.
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(timeout_ms.saturating_add(3_000));
    let mut interrupt_sent = false;
    let mut hard_deadline = deadline + Duration::from_secs(3);

    loop {
        let now = tokio::time::Instant::now();
        if !interrupt_sent && now >= deadline {
            interrupt_sent = true;
            let _ = sync_ctrl.send_cmd(b'I', Duration::from_secs(2)).await;
            hard_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        }
        let target_deadline = if interrupt_sent {
            hard_deadline
        } else {
            deadline
        };
        if tokio::time::Instant::now() >= target_deadline && interrupt_sent {
            return Err(OrchError::timeout(
                "REPL session timed out and did not respond to interrupt",
            ));
        }

        tokio::select! {
            _ = tokio::time::sleep_until(target_deadline) => {
                continue;
            }
            maybe_err = io.stderr_rx.recv(), if !stderr_closed => {
                match maybe_err {
                    Some(raw_err) => {
                        append_bounded(&mut stderr_buf, &mut stderr_trunc, &raw_err, max_output_bytes);
                        if let Some(tx) = stream_tx {
                            let _ = tx.send(SessionStreamEvent::Stderr { data: raw_err }).await;
                        }
                    }
                    None => {
                        stderr_closed = true;
                    }
                }
            }
            maybe_line = io.stdout_rx.recv() => {
                let Some(raw_line) = maybe_line else {
                    return Err(OrchError::conflict("REPL session process exited unexpectedly"));
                };
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed = serde_json::from_str::<serde_json::Value>(trimmed).ok();
                let is_proto_frame = parsed.as_ref().is_some_and(|v| {
                    v.get("_proto").and_then(|p| p.as_str()) == Some(proto_tok.as_str())
                        && v.get("id").and_then(|id| id.as_str()) == Some(req_id.as_str())
                });
                if !is_proto_frame {
                    // Check for unauthenticated driver-level JSON parse error only if no _proto present.
                    if let Some(ref val) = parsed
                        && val.get("event").and_then(|v| v.as_str()) == Some("error")
                        && val.get("id").is_none()
                        && let Some(msg) = val.get("message").and_then(|v| v.as_str())
                        && msg.starts_with("invalid request json:")
                    {
                        return Err(OrchError::internal(msg.to_string()));
                    }
                    // Non-protocol line (raw stdout or guest JSON written directly to fd 1).
                    append_bounded(&mut stdout_buf, &mut stdout_trunc, &raw_line, max_output_bytes);
                    if let Some(tx) = stream_tx {
                        let _ = tx.send(SessionStreamEvent::Stdout { data: raw_line }).await;
                    }
                    continue;
                }
                let val = parsed.expect("verified Some above");
                match val.get("event").and_then(|v| v.as_str()) {
                    Some("stdout") => {
                        if let Some(data) = val.get("data").and_then(|v| v.as_str()) {
                            append_bounded(&mut stdout_buf, &mut stdout_trunc, data, max_output_bytes);
                            if let Some(tx) = stream_tx {
                                let _ = tx.send(SessionStreamEvent::Stdout { data: data.to_string() }).await;
                            }
                        }
                    }
                    Some("stderr") => {
                        if let Some(data) = val.get("data").and_then(|v| v.as_str()) {
                            append_bounded(&mut stderr_buf, &mut stderr_trunc, data, max_output_bytes);
                            if let Some(tx) = stream_tx {
                                let _ = tx.send(SessionStreamEvent::Stderr { data: data.to_string() }).await;
                            }
                        }
                    }
                    Some("done") => {
                        let mut exit_code = val.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                        let mut timed_out = val.get("timed_out").and_then(|v| v.as_bool()).unwrap_or(false);
                        if interrupt_sent {
                            timed_out = true;
                            if exit_code == 0 || exit_code == 130 {
                                exit_code = 124;
                            }
                        }
                        let cwd = val.get("cwd").and_then(|v| v.as_str()).unwrap_or("/workspace").to_string();
                        return Ok(RawEvalOutput {
                            exit_code,
                            stdout: stdout_buf,
                            stderr: stderr_buf,
                            stdout_truncated: stdout_trunc,
                            stderr_truncated: stderr_trunc,
                            timed_out,
                            cwd,
                        });
                    }
                    Some("error") => {
                        let msg = val.get("message").and_then(|v| v.as_str()).unwrap_or("REPL protocol error");
                        return Err(OrchError::internal(msg.to_string()));
                    }
                    _ => {
                        append_bounded(&mut stdout_buf, &mut stdout_trunc, &raw_line, max_output_bytes);
                        if let Some(tx) = stream_tx {
                            let _ = tx.send(SessionStreamEvent::Stdout { data: raw_line }).await;
                        }
                    }
                }
            }
        }
    }
}

/// Reads one newline-delimited line asynchronously up to `max_bytes`, draining any oversized
/// remainder to `\n`/EOF so malicious guests printing gigabytes without `\n` cannot OOM the worker.
async fn read_bounded_line_async<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut exceeded = false;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Ok((!buf.is_empty() || exceeded).then_some(exceeded));
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            if !exceeded {
                let take = nl + 1;
                if buf.len().saturating_add(take) > max_bytes {
                    let room = max_bytes.saturating_sub(buf.len());
                    buf.extend_from_slice(&avail[..room]);
                    exceeded = true;
                } else {
                    buf.extend_from_slice(&avail[..take]);
                }
            }
            reader.consume(nl + 1);
            return Ok(Some(exceeded));
        }
        let len = avail.len();
        if !exceeded {
            if buf.len().saturating_add(len) > max_bytes {
                let room = max_bytes.saturating_sub(buf.len());
                buf.extend_from_slice(&avail[..room]);
                exceeded = true;
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(len);
    }
}

/// Spawns a bounded line-reader task feeding `mpsc::Sender<String>` from an `AsyncRead`.
pub fn spawn_line_reader<R>(reader: R) -> mpsc::Receiver<String>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<String>(256);
    tokio::spawn(async move {
        let mut br = BufReader::new(reader);
        let mut buf = Vec::with_capacity(4096);
        loop {
            match read_bounded_line_async(&mut br, &mut buf, MAX_SESSION_LINE_BYTES).await {
                Ok(None) => break,
                Ok(Some(exceeded)) => {
                    let mut s = String::from_utf8_lossy(&buf).into_owned();
                    if exceeded {
                        s.push_str("...[line truncated]\n");
                    }
                    if tx.send(s).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    rx
}

/// Waits for the initial readiness handshake from a newly spawned persistent session.
pub async fn await_session_ready(io: &mut SessionIo, timeout: Duration) -> Result<String> {
    match io.kind {
        SessionKind::Shell => {
            let tok = rsandbox::crypto::random_token_hex(8)
                .map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
            let ready_prefix = format!("__RSBX_READY_{tok}__:");
            let init = format!("trap ':' INT\nprintf '{ready_prefix}%s\\n' \"$PWD\"\n");
            io.stdin
                .write_all(init.as_bytes())
                .await
                .map_err(|e| OrchError::internal(format!("shell init write failed: {e}")))?;
            io.stdin
                .flush()
                .await
                .map_err(|e| OrchError::internal(format!("shell init flush failed: {e}")))?;

            let deadline = tokio::time::Instant::now() + timeout;
            let mut err_acc = String::new();
            let mut stderr_closed = false;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err(OrchError::timeout(format!("shell session failed to initialize in time{}", if err_acc.is_empty() { String::new() } else { format!(": {err_acc}") })));
                    }
                    maybe_err = io.stderr_rx.recv(), if !stderr_closed => {
                        match maybe_err {
                            Some(e) if err_acc.len() < 1024 => err_acc.push_str(&e),
                            Some(_) => {}
                            None => stderr_closed = true,
                        }
                    }
                    maybe_out = io.stdout_rx.recv() => {
                        match maybe_out {
                            Some(line) => {
                                if let Some(cwd) = line.trim_end_matches(['\r', '\n']).strip_prefix(&ready_prefix) {
                                    return Ok(if cwd.is_empty() { "/workspace".to_string() } else { cwd.to_string() });
                                }
                            }
                            None => {
                                return Err(OrchError::bad_request(format!(
                                    "shell session exited during startup{}",
                                    if err_acc.trim().is_empty() { String::new() } else { format!(": {}", err_acc.trim()) }
                                )));
                            }
                        }
                    }
                }
            }
        }
        SessionKind::Python | SessionKind::Node => {
            let deadline = tokio::time::Instant::now() + timeout;
            let mut err_acc = String::new();
            let mut stderr_closed = false;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err(OrchError::timeout(format!("{} session failed to start in time{}", io.kind.as_str(), if err_acc.is_empty() { String::new() } else { format!(": {err_acc}") })));
                    }
                    maybe_err = io.stderr_rx.recv(), if !stderr_closed => {
                        match maybe_err {
                            Some(e) if err_acc.len() < 2048 => err_acc.push_str(&e),
                            Some(_) => {}
                            None => stderr_closed = true,
                        }
                    }
                    maybe_out = io.stdout_rx.recv() => {
                        match maybe_out {
                            Some(line) => {
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim())
                                    && val.get("event").and_then(|v| v.as_str()) == Some("ready")
                                {
                                    let cwd = val.get("cwd").and_then(|v| v.as_str()).unwrap_or("/workspace").to_string();
                                    return Ok(cwd);
                                }
                            }
                            None => {
                                return Err(OrchError::bad_request(format!(
                                    "{} session exited during startup (is {} installed in image?){}",
                                    io.kind.as_str(),
                                    io.kind.as_str(),
                                    if err_acc.trim().is_empty() { String::new() } else { format!(": {}", err_acc.trim()) }
                                )));
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------------- Managed Background Services ----------------

pub struct ServiceState {
    pub name: String,
    pub sandbox_id: String,
    pub command: Vec<String>,
    pub workdir: String,
    pub status: ServiceStatus,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub exit_code: Option<i32>,
    pub ready_matched: bool,
    pub error: Option<String>,
    pub logs: RingLogBuffer,
}

impl ServiceState {
    pub fn to_info(&self) -> ServiceInfo {
        ServiceInfo {
            name: self.name.clone(),
            sandbox_id: self.sandbox_id.clone(),
            command: self.command.clone(),
            workdir: self.workdir.clone(),
            status: self.status,
            started_at: self.started_at,
            updated_at: self.updated_at,
            exit_code: self.exit_code,
            log_lines: self.logs.len(),
            log_bytes: self.logs.bytes(),
            ready_matched: self.ready_matched,
            error: self.error.clone(),
        }
    }
}

pub struct ManagedServiceHandle {
    pub state: Arc<Mutex<ServiceState>>,
    pub status_rx: watch::Receiver<ServiceStatus>,
    pub sync_ctrl: Stage1SyncCtrl,
    pub stop_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    pub supervisor_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub encrypted: bool,
}

impl ManagedServiceHandle {
    pub async fn info(&self) -> ServiceInfo {
        self.state.lock().await.to_info()
    }

    pub async fn logs(&self, tail: Option<usize>, since_seq: Option<u64>) -> ServiceLogsResponse {
        let st = self.state.lock().await;
        let (entries, next_seq, truncated) = st.logs.snapshot(tail, since_seq);
        ServiceLogsResponse {
            name: st.name.clone(),
            sandbox_id: st.sandbox_id.clone(),
            status: st.status,
            next_seq,
            entries,
            truncated,
        }
    }

    pub async fn flush_encrypted(&self) -> Result<()> {
        if !self.encrypted {
            return Ok(());
        }
        let ok = self.sync_ctrl.send_cmd(b'F', Duration::from_secs(30)).await?;
        if !ok {
            return Err(OrchError::internal(
                "Stage 1 encrypted service FLUSH_NOW failed or timed out",
            ));
        }
        Ok(())
    }

    pub async fn sync_in_encrypted(&self) -> Result<()> {
        if !self.encrypted {
            return Ok(());
        }
        let ok = self.sync_ctrl.send_cmd(b'S', Duration::from_secs(30)).await?;
        if !ok {
            return Err(OrchError::internal(
                "Stage 1 encrypted service SYNC_IN failed or timed out",
            ));
        }
        Ok(())
    }

    pub async fn stop_gracefully(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.supervisor_task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(9), handle).await;
        }
        self.sync_ctrl.close();
    }
}

/// Validates and compiles an optional `ready_regex` BEFORE spawning a background service process.
pub fn compile_service_ready_regex(
    ready_regex_raw: Option<&str>,
) -> Result<Option<Arc<regex::Regex>>> {
    match ready_regex_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pat) => Ok(Some(Arc::new(
            RegexBuilder::new(pat)
                .size_limit(512 * 1024)
                .build()
                .map_err(|e| OrchError::bad_request(format!("invalid ready_regex: {e}")))?,
        ))),
        None => Ok(None),
    }
}

/// Spawns the background log-collector & lifecycle supervisor for a managed service child process.
#[allow(clippy::too_many_arguments)]
pub fn spawn_managed_service_supervisor(
    mut child: Child,
    state: Arc<Mutex<ServiceState>>,
    initial_status: ServiceStatus,
    compiled_re: Option<Arc<regex::Regex>>,
    sync_ctrl: Stage1SyncCtrl,
    cgroup_mgr: Option<WorkerCgroupManager>,
    cgroup_leaf: Option<PathBuf>,
    encrypted: bool,
) -> ManagedServiceHandle {
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (status_tx, status_rx) = watch::channel(initial_status);

    let state_bg = Arc::clone(&state);
    let leaf_bg = cgroup_leaf.clone();
    let ctrl_bg = sync_ctrl.clone();
    let status_tx_arc = Arc::new(status_tx);

    let spawn_pump = |stream_name: &'static str,
                      reader: Option<Box<dyn AsyncRead + Unpin + Send>>,
                      st: Arc<Mutex<ServiceState>>,
                      re: Option<Arc<regex::Regex>>,
                      st_tx: Arc<watch::Sender<ServiceStatus>>| {
        tokio::spawn(async move {
            let Some(r) = reader else { return };
            let mut br = BufReader::new(r);
            let mut buf = Vec::with_capacity(2048);
            loop {
                match read_bounded_line_async(&mut br, &mut buf, MAX_SERVICE_LINE_READ_BYTES).await {
                    Ok(None) => break,
                    Ok(Some(exceeded)) => {
                        let mut line = String::from_utf8_lossy(&buf)
                            .trim_end_matches(['\r', '\n'])
                            .to_string();
                        if exceeded {
                            line.push_str("...[truncated]");
                        }
                        let matched = re.as_ref().is_some_and(|rx| rx.is_match(&line));
                        let mut guard = st.lock().await;
                        guard.logs.push(stream_name, line);
                        guard.updated_at = Utc::now();
                        if matched && !guard.ready_matched {
                            guard.ready_matched = true;
                            if guard.status == ServiceStatus::Starting {
                                guard.status = ServiceStatus::Ready;
                                let _ = st_tx.send(ServiceStatus::Ready);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        })
    };

    let mut out_task = spawn_pump(
        "stdout",
        stdout.map(|s| Box::new(s) as Box<dyn AsyncRead + Unpin + Send>),
        Arc::clone(&state_bg),
        compiled_re.clone(),
        Arc::clone(&status_tx_arc),
    );
    let mut err_task = spawn_pump(
        "stderr",
        stderr.map(|s| Box::new(s) as Box<dyn AsyncRead + Unpin + Send>),
        Arc::clone(&state_bg),
        compiled_re,
        Arc::clone(&status_tx_arc),
    );

    let sup_task = tokio::spawn(async move {
        let mut requested_stop = false;
        let exit_status = tokio::select! {
            res = child.wait() => res.ok(),
            _ = &mut stop_rx => {
                requested_stop = true;
                let _ = ctrl_bg.send_cmd(b'T', Duration::from_secs(2)).await;
                match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
                    Ok(Ok(st)) => Some(st),
                    _ => {
                        // Kill Stage 2 via `b'K'` first so Stage 1 completes final encrypted flush.
                        let _ = ctrl_bg.send_cmd(b'K', Duration::from_secs(1)).await;
                        match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                            Ok(Ok(st)) => Some(st),
                            _ => {
                                if let Some(ref leaf) = leaf_bg {
                                    kill_cgroup_dir(leaf);
                                }
                                let _ = child.kill().await;
                                child.wait().await.ok()
                            }
                        }
                    }
                }
            }
        };
        if tokio::time::timeout(Duration::from_secs(1), &mut out_task)
            .await
            .is_err()
        {
            out_task.abort();
        }
        if tokio::time::timeout(Duration::from_secs(1), &mut err_task)
            .await
            .is_err()
        {
            err_task.abort();
        }
        let final_status = {
            let mut guard = state_bg.lock().await;
            let code = exit_status.and_then(|s| s.code());
            guard.exit_code = code;
            let st = if requested_stop || code == Some(0) {
                ServiceStatus::Exited
            } else {
                guard.error = Some(match code {
                    Some(c) => format!("service exited with status {c}"),
                    None => "service terminated by signal".to_string(),
                });
                ServiceStatus::Failed
            };
            guard.status = st;
            guard.updated_at = Utc::now();
            st
        };
        let _ = status_tx_arc.send(final_status);
        if let (Some(mgr), Some(leaf)) = (cgroup_mgr, leaf_bg) {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = mgr.finish_and_remove_exec_leaf(&leaf);
            })
            .await;
        }
    });

    ManagedServiceHandle {
        state,
        status_rx,
        sync_ctrl,
        stop_tx: Mutex::new(Some(stop_tx)),
        supervisor_task: Mutex::new(Some(sup_task)),
        encrypted,
    }
}

/// Creates a Unix socketpair `(parent_ctrl, child_raw_fd)` where BOTH FDs are created with
/// `FD_CLOEXEC` (zero multi-threaded FD leak into unrelated spawns; `apply_unix_pre_exec_with_ctrl`
/// duplicates `child_raw_fd` onto FD 4 exclusively inside the target child).
#[cfg(unix)]
pub fn create_sync_ctrl_socketpair() -> Result<(Stage1SyncCtrl, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(OrchError::internal(format!(
            "socketpair for session sync_ctrl failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    unsafe {
        let _ = libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        let parent = std::os::fd::OwnedFd::from_raw_fd(fds[0]);
        let child = std::os::fd::OwnedFd::from_raw_fd(fds[1]);
        Ok((Stage1SyncCtrl::from_owned(parent), child))
    }
}

/// Helper to collect newly created/modified workspace image artifacts (up to `MAX_ATTACHED_IMAGES`,
/// each ≤ `MAX_ATTACHED_IMAGE_BYTES`) after a session eval when `auto_attach_images` is true.
pub fn collect_attached_images(
    mgr: &rsandbox::runtime::SandboxManager,
    rsandbox_id: &str,
    before_sizes: &std::collections::HashMap<String, u64>,
) -> Vec<AttachedImage> {
    let Ok((_, glob_out, _)) = mgr.fs_glob(
        rsandbox_id,
        &rsandbox::storage::patch::FsGlobOptions {
            pattern: "**/*.{png,jpg,jpeg,webp,gif}".to_string(),
            base_path: None,
            include_dirs: false,
            max_results: 64,
        },
    ) else {
        return Vec::new();
    };
    let mut attached = Vec::new();
    for entry in glob_out.entries {
        if attached.len() >= MAX_ATTACHED_IMAGES {
            break;
        }
        if entry.kind != "file"
            || entry.size == 0
            || entry.size > MAX_ATTACHED_IMAGE_BYTES as u64
        {
            continue;
        }
        // Only attach images newly created or size-changed during this eval.
        if before_sizes.get(&entry.path) == Some(&entry.size) {
            continue;
        }
        if let Ok((_, read_out, _)) =
            mgr.fs_read(rsandbox_id, &entry.path, MAX_ATTACHED_IMAGE_BYTES, None, None)
            && read_out.encoding == "base64"
            && !read_out.truncated
            && let Some(mime) = read_out.mime_type
            && mime.starts_with("image/")
        {
            attached.push(AttachedImage {
                path: entry.path,
                mime_type: mime,
                data_base64: read_out.content,
                size_bytes: read_out.size,
            });
        }
    }
    attached
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_log_buffer_incremental_cursor_has_zero_gaps() {
        let mut ring = RingLogBuffer::default();
        // Empty poll returns cursor 0 and not truncated.
        let (e0, c0, t0) = ring.snapshot(Some(10), None);
        assert!(e0.is_empty());
        assert_eq!(c0, 0);
        assert!(!t0);

        // Push 3 lines and poll from c0 (0): should get lines 1..=3 and cursor 3.
        ring.push("stdout", "line1".into());
        ring.push("stdout", "line2".into());
        ring.push("stderr", "line3".into());
        let (e1, c1, t1) = ring.snapshot(Some(10), Some(c0));
        assert_eq!(e1.len(), 3);
        assert_eq!(e1[0].seq, 1);
        assert_eq!(e1[2].seq, 3);
        assert_eq!(c1, 3);
        assert!(!t1);

        // Push line 4 and poll from c1 (3): must receive line 4 (no off-by-one skip!).
        ring.push("stdout", "line4".into());
        let (e2, c2, t2) = ring.snapshot(Some(10), Some(c1));
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].seq, 4);
        assert_eq!(e2[0].line, "line4");
        assert_eq!(c2, 4);
        assert!(!t2);

        // Polling again from c2 (4) returns empty with cursor still 4.
        let (e3, c3, t3) = ring.snapshot(Some(10), Some(c2));
        assert!(e3.is_empty());
        assert_eq!(c3, 4);
        assert!(!t3);
    }
}
