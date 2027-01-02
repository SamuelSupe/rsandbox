use crate::error::{OrchError, Result};
use crate::model::{
    AttachedImage, ServiceInfo, ServiceLogEntry, ServiceLogsResponse, ServiceStatus,
    SessionExecResponse, SessionInfo, SessionKind, SessionStatus, SessionStreamEvent,
};
use chrono::{DateTime, Utc};
use regex::RegexBuilder;
use rsandbox::runtime::linux::cgroup::{WorkerCgroupManager, kill_cgroup_dir};
use rsandbox::storage::patch::{FsGlobEntry, FsGlobOptions};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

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
pub const MAX_STREAM_PENDING_BYTES: usize = 4 * 1024 * 1024;
const MAX_SESSION_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SERVICE_LINE_READ_BYTES: usize = 32 * 1024;
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Compact zero-dependency Python 3 persistent REPL driver running inside Stage 2.
///
/// Uses a two-process supervisor + detached inner worker (`start_new_session=True`) architecture:
/// - Normal turns keep full persistent `_ns` state in the inner child and bind output attribution
///   per-request (and per spawned `Thread`/`Timer` via `Thread.__init__` capture) instead of a
///   shared global request ID, so late background threads from a prior turn cannot pollute the
///   next command's stdout/stderr.
/// - On timeout or `SIGINT`, the outer supervisor immediately `SIGKILL`s the inner child's entire
///   process group, waits until the process group is fully terminated so no delayed `Timer`/thread
///   or subprocess can write files after timeout, and respawns a fresh inner worker at `last_cwd`.
pub const PYTHON_REPL_DRIVER: &str = r#"
import codecs, json, os, signal, subprocess, sys, threading, time

_INNER_CODE = r'''
import ast, io, json, os, sys, threading, traceback

_proto_fd = int(os.environ.pop("_RSBX_PROTO_FD"))
_sync_tok = os.environ.pop("_RSBX_SYNC_TOK", "")
_raw_out_fd = os.dup(1)
_raw_err_fd = os.dup(2)
_proto_out = os.fdopen(_proto_fd, "w", buffering=1, encoding="utf-8", errors="replace")
_emit_lock = threading.Lock()
def _emit(obj):
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with _emit_lock:
        try:
            _proto_out.write(line)
            _proto_out.flush()
        except Exception:
            pass

def _write_all_fd(fd, data):
    try:
        mv = memoryview(data)
        while mv:
            n = os.write(fd, mv)
            if n <= 0:
                break
            mv = mv[n:]
    except Exception:
        pass

_main_tid = threading.get_ident()
_main_req = None

_orig_thread_init = threading.Thread.__init__
def _rsbx_thread_init(self, *args, **kwargs):
    _orig_thread_init(self, *args, **kwargs)
    cur = threading.current_thread()
    self._rsbx_req = _main_req if cur.ident == _main_tid else getattr(cur, "_rsbx_req", None)
threading.Thread.__init__ = _rsbx_thread_init

class _StreamProxy(io.TextIOBase):
    def __init__(self, name):
        self._name = name
    def write(self, s):
        if s:
            cur = threading.current_thread()
            req = _main_req if cur.ident == _main_tid else getattr(cur, "_rsbx_req", None)
            if req is not None and req["active"]:
                text = str(s)
                for i in range(0, len(text), 16384):
                    _emit({"event": self._name, "id": req["id"], "_proto": req["proto"], "data": text[i:i + 16384]})
        return len(s)
    def flush(self):
        pass

_out_proxy, _err_proxy = _StreamProxy("stdout"), _StreamProxy("stderr")
sys.stdout, sys.stderr = _out_proxy, _err_proxy
_ns = {"__name__": "__main__", "__builtins__": __builtins__}
_emit({"event": "ready", "cwd": os.getcwd()})

while True:
    _raw = sys.stdin.readline()
    if not _raw:
        break
    _raw = _raw.strip()
    if not _raw:
        continue
    try:
        _req = json.loads(_raw)
    except Exception:
        continue
    _rid = str(_req.get("id", ""))
    _ptok = str(_req.get("_proto", ""))
    _code = str(_req.get("code", ""))
    _state = {"id": _rid, "proto": _ptok, "active": True}
    _main_req = _state
    _ec = 0
    try:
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
    except KeyboardInterrupt:
        _ec = 130
        _err_proxy.write("KeyboardInterrupt\n")
    except SystemExit as _se:
        _ec = _se.code if isinstance(_se.code, int) else 1
    except BaseException:
        _ec = 1
        traceback.print_exc(file=_err_proxy)
    finally:
        _state["active"] = False
        _main_req = None
    for _s in (sys.__stdout__, sys.__stderr__):
        try:
            if _s is not None:
                _s.flush()
        except Exception:
            pass
    _eot = f"\x00RSBX_EOT:{_sync_tok}:{_rid}:{_ptok}\x00".encode("utf-8")
    _write_all_fd(_raw_out_fd, _eot)
    _write_all_fd(_raw_err_fd, _eot)
    _emit({"event": "done", "id": _rid, "_proto": _ptok, "exit_code": _ec, "timed_out": False, "cwd": os.getcwd()})
'''

_outer_out = os.fdopen(os.dup(1), "w", buffering=1, encoding="utf-8", errors="replace")
_outer_lock = threading.Lock()
def _outer_emit(obj):
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with _outer_lock:
        try:
            _outer_out.write(line)
            _outer_out.flush()
        except Exception:
            pass

_state_lock = threading.Lock()
_child = None
_last_cwd = os.getcwd()
_active_req = None
_sigint_flag = False

class _ChildProc:
    def __init__(self, proc, proto_file, sync_tok):
        self.proc = proc
        self.proto_file = proto_file
        self.sync_tok = sync_tok
        self.ready_ev = threading.Event()
        self.ready_ok = False
        self.closed_ev = threading.Event()
        self.rc = None
        self.threads = []

def _kill_child_now(c):
    if c is None:
        return
    try:
        os.killpg(c.proc.pid, signal.SIGKILL)
    except Exception:
        pass
    try:
        c.proc.kill()
    except Exception:
        pass

def _kill_and_reap(c):
    global _child
    if c is None:
        return
    with _state_lock:
        if _child is c:
            _child = None
    _kill_child_now(c)
    c.closed_ev.wait(timeout=2.0)
    cur_t = threading.current_thread()
    for t in getattr(c, "threads", ()):
        if t is not cur_t:
            try:
                t.join(timeout=0.5)
            except Exception:
                pass
    for stream in (c.proc.stdin, c.proc.stdout, c.proc.stderr, c.proto_file):
        try:
            if stream is not None:
                stream.close()
        except Exception:
            pass

def _finish_done_locked(req):
    global _last_cwd
    if req["settled"] or req["done_msg"] is None:
        return
    req["settled"] = True
    req["outcome"] = ("done",)
    msg = req["done_msg"]
    cwd = msg.get("cwd")
    if isinstance(cwd, str) and cwd:
        _last_cwd = cwd
    _outer_emit(msg)
    req["done_ev"].set()

def _maybe_finish_done_locked(req):
    if req["done_msg"] is not None and req["stdout_drained"] and req["stderr_drained"]:
        _finish_done_locked(req)

def _trigger_abort(req, exit_code, timed_out, err_msg):
    with _state_lock:
        if _active_req is not req or req["settled"]:
            return
        req["settled"] = True
        req["outcome"] = ("abort", exit_code, timed_out, err_msg)
        c = req["child"]
    _kill_child_now(c)
    req["done_ev"].set()

def _spawn_inner():
    global _child, _last_cwd
    proto_r, proto_w = os.pipe()
    os.set_inheritable(proto_w, True)
    sync_tok = os.urandom(16).hex()
    env = os.environ.copy()
    env["_RSBX_PROTO_FD"] = str(proto_w)
    env["_RSBX_SYNC_TOK"] = sync_tok
    try:
        proc = subprocess.Popen(
            [sys.executable, "-u", "-c", _INNER_CODE],
            cwd=_last_cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            pass_fds=(proto_w,),
            start_new_session=True,
            env=env,
        )
    finally:
        os.close(proto_w)
    proto_file = os.fdopen(proto_r, "r", encoding="utf-8", errors="replace")
    c = _ChildProc(proc, proto_file, sync_tok)

    def _proto_pump():
        global _last_cwd
        try:
            for line in c.proto_file:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                ev = msg.get("event")
                if ev == "ready":
                    cwd = msg.get("cwd")
                    if isinstance(cwd, str) and cwd:
                        _last_cwd = cwd
                    c.ready_ok = True
                    c.ready_ev.set()
                    continue
                with _state_lock:
                    req = _active_req
                    if req is None or req["settled"] or req["child"] is not c:
                        continue
                    if msg.get("id") != req["id"] or msg.get("_proto") != req["proto"]:
                        continue
                    if ev in ("stdout", "stderr"):
                        _outer_emit(msg)
                    elif ev == "done":
                        req["done_msg"] = msg
                        req["proto_done_at"] = time.monotonic()
                        _maybe_finish_done_locked(req)
        except Exception:
            pass

    def _raw_pump(stream, ev_name):
        drain_key = ev_name + "_drained"
        prefix = f"\x00RSBX_EOT:{c.sync_tok}:".encode("utf-8")
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        buf = b""
        fd = stream.fileno()
        def _emit_chunk(data, final=False):
            text = decoder.decode(data, final=final)
            if final:
                decoder.reset()
            if not text:
                return
            with _state_lock:
                req = _active_req
                if req is not None and not req["settled"] and req["child"] is c:
                    _outer_emit({"event": ev_name, "id": req["id"], "_proto": req["proto"], "data": text})
        try:
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    if buf:
                        _emit_chunk(buf, final=True)
                        buf = b""
                    else:
                        _emit_chunk(b"", final=True)
                    with _state_lock:
                        req = _active_req
                        if req is not None and not req["settled"] and req["child"] is c:
                            req[drain_key] = True
                            _maybe_finish_done_locked(req)
                    break
                buf += chunk
                while buf:
                    idx = buf.find(prefix)
                    if idx != -1:
                        if idx > 0:
                            _emit_chunk(buf[:idx], final=True)
                        else:
                            _emit_chunk(b"", final=True)
                        end = buf.find(b"\x00", idx + len(prefix))
                        if end == -1:
                            buf = buf[idx:]
                            break
                        meta = buf[idx + len(prefix):end].decode("utf-8", errors="replace")
                        buf = buf[end + 1:]
                        parts = meta.split(":", 1)
                        if len(parts) == 2:
                            m_rid, m_ptok = parts
                            with _state_lock:
                                req = _active_req
                                if (
                                    req is not None
                                    and not req["settled"]
                                    and req["child"] is c
                                    and req["id"] == m_rid
                                    and req["proto"] == m_ptok
                                ):
                                    req[drain_key] = True
                                    _maybe_finish_done_locked(req)
                    else:
                        keep = 0
                        tail_start = max(0, len(buf) - (len(prefix) - 1))
                        nul_pos = buf.rfind(b"\x00", tail_start)
                        if nul_pos != -1 and prefix.startswith(buf[nul_pos:]):
                            keep = len(buf) - nul_pos
                        safe_len = len(buf) - keep
                        if safe_len > 0:
                            _emit_chunk(buf[:safe_len], final=False)
                            buf = buf[safe_len:]
                        break
        except Exception:
            with _state_lock:
                req = _active_req
                if req is not None and not req["settled"] and req["child"] is c:
                    req[drain_key] = True
                    _maybe_finish_done_locked(req)

    def _waiter():
        global _child
        try:
            rc = c.proc.wait()
        except Exception:
            rc = 1
        c.rc = rc
        c.closed_ev.set()
        c.ready_ev.set()
        with _state_lock:
            if _child is c:
                _child = None
            req = _active_req
            if req is not None and not req["settled"] and req["child"] is c:
                req["settled"] = True
                req["outcome"] = ("crashed", rc)
                req["done_ev"].set()

    for fn, args in (
        (_proto_pump, ()),
        (_raw_pump, (c.proc.stdout, "stdout")),
        (_raw_pump, (c.proc.stderr, "stderr")),
        (_waiter, ()),
    ):
        t = threading.Thread(target=fn, args=args, daemon=True)
        c.threads.append(t)
        t.start()

    c.ready_ev.wait(timeout=15.0)
    if not c.ready_ok:
        _kill_and_reap(c)
        raise RuntimeError(f"inner python worker failed to start (rc={c.rc})")
    with _state_lock:
        _child = c
    return c

def _ensure_child():
    with _state_lock:
        c = _child
    if c is not None and c.proc.poll() is None:
        return c
    return _spawn_inner()

def _on_sigint(signum, frame):
    global _sigint_flag
    _sigint_flag = True

def _on_sigterm(signum, frame):
    _kill_child_now(_child)
    os._exit(0)

signal.signal(signal.SIGINT, _on_sigint)
signal.signal(signal.SIGTERM, _on_sigterm)

try:
    _ensure_child()
except Exception as _e:
    _outer_emit({"event": "error", "message": str(_e)})
    sys.exit(1)

_outer_emit({"event": "ready", "cwd": _last_cwd})

try:
    while True:
        _raw = sys.stdin.readline()
        if not _raw:
            break
        _raw = _raw.strip()
        if not _raw:
            continue
        try:
            _req = json.loads(_raw)
        except Exception as _e:
            _outer_emit({"event": "error", "message": f"invalid request json: {_e}"})
            continue
        if _req.get("op") == "close":
            break
        _sigint_flag = False
        _rid = str(_req.get("id", ""))
        _ptok = str(_req.get("_proto", ""))
        _code = str(_req.get("code", ""))
        _timeout_ms = 30000 if _req.get("timeout_ms") is None else int(_req.get("timeout_ms"))
        try:
            _c = _ensure_child()
        except Exception as _e:
            _outer_emit({"event": "stderr", "id": _rid, "_proto": _ptok, "data": f"{_e}\n"})
            _outer_emit({"event": "done", "id": _rid, "_proto": _ptok, "exit_code": 1, "timed_out": False, "cwd": _last_cwd})
            continue

        _done_ev = threading.Event()
        _req_obj = {
            "id": _rid, "proto": _ptok, "child": _c, "settled": False, "outcome": None, "done_ev": _done_ev,
            "done_msg": None, "proto_done_at": None, "stdout_drained": False, "stderr_drained": False,
        }
        with _state_lock:
            _active_req = _req_obj

        _timer = None
        if _timeout_ms > 0:
            _timer = threading.Timer(_timeout_ms / 1000.0, _trigger_abort, args=(_req_obj, 124, True, "Execution timed out\n"))
            _timer.daemon = True
            _timer.start()

        try:
            _payload = (json.dumps({"id": _rid, "_proto": _ptok, "code": _code}) + "\n").encode("utf-8")
            _mv = memoryview(_payload)
            while _mv:
                _n = _c.proc.stdin.write(_mv)
                if not _n:
                    raise BrokenPipeError("short write to inner worker stdin")
                _mv = _mv[_n:]
            _c.proc.stdin.flush()
        except Exception as _e:
            _trigger_abort(_req_obj, 1, False, f"{_e}\n")

        while not _done_ev.wait(timeout=0.02):
            if _sigint_flag:
                _sigint_flag = False
                _trigger_abort(_req_obj, 130, False, "KeyboardInterrupt\n")
            else:
                with _state_lock:
                    if (
                        not _req_obj["settled"]
                        and _req_obj["done_msg"] is not None
                        and _req_obj["proto_done_at"] is not None
                        and (time.monotonic() - _req_obj["proto_done_at"]) >= 2.0
                    ):
                        _finish_done_locked(_req_obj)

        if _timer is not None:
            _timer.cancel()

        _outcome = _req_obj["outcome"]
        with _state_lock:
            _active_req = None

        if _outcome and _outcome[0] == "abort":
            _, _ec, _to, _msg = _outcome
            _kill_and_reap(_c)
            try:
                _ensure_child()
            except Exception:
                pass
            if _msg:
                _outer_emit({"event": "stderr", "id": _rid, "_proto": _ptok, "data": _msg})
            _outer_emit({"event": "done", "id": _rid, "_proto": _ptok, "exit_code": _ec, "timed_out": _to, "cwd": _last_cwd})
        elif _outcome and _outcome[0] == "crashed":
            _, _rc = _outcome
            _kill_and_reap(_c)
            try:
                _ensure_child()
            except Exception:
                pass
            if _rc is not None and _rc < 0:
                _outer_emit({"event": "stderr", "id": _rid, "_proto": _ptok, "data": f"Python session worker terminated by signal {-_rc}\n"})
            _ec = _rc if (_rc is not None and _rc >= 0) else 1
            _outer_emit({"event": "done", "id": _rid, "_proto": _ptok, "exit_code": _ec, "timed_out": False, "cwd": _last_cwd})
finally:
    _kill_and_reap(_child)
"#;

/// Compact zero-dependency Node.js persistent VM REPL driver running inside Stage 2.
///
/// Uses a two-process supervisor + detached inner VM worker architecture:
/// - Normal turns keep full persistent VM state in the inner child and bind output attribution
///   via `AsyncLocalStorage` (never a mutable global request ID), so late fire-and-forget timers
///   from an earlier turn cannot leak output into a subsequent command.
/// - On timeout or `SIGINT`, the outer supervisor immediately `SIGKILL`s the inner child's entire
///   process group, awaits child termination so no delayed async callbacks can keep mutating files,
///   and respawns a fresh inner VM at `lastCwd` before returning `done`.
pub const NODE_REPL_DRIVER: &str = r#"
const fs = require('fs'), readline = require('readline'), cp = require('child_process'), crypto = require('crypto');
const { StringDecoder } = require('string_decoder');
const INNER_CODE = `
const fs = require('fs'), readline = require('readline'), util = require('util'), vm = require('vm');
const { AsyncLocalStorage } = require('async_hooks');
const syncTok = String(process.env._RSBX_SYNC_TOK || '');
delete process.env._RSBX_SYNC_TOK;
const als = new AsyncLocalStorage();
const _sleepBuf = new Int32Array(new SharedArrayBuffer(4));
const writeAllFd = (fd, buf) => {
  let off = 0, retries = 0;
  while (off < buf.length) {
    try {
      const n = fs.writeSync(fd, buf, off, buf.length - off);
      if (n <= 0) break;
      off += n;
      retries = 0;
    } catch (e) {
      if (e && (e.code === 'EAGAIN' || e.code === 'EWOULDBLOCK' || e.code === 'EINTR')) {
        if (++retries > 10000) break;
        Atomics.wait(_sleepBuf, 0, 0, 1);
        continue;
      }
      break;
    }
  }
};
const protoWrite = (obj) => { writeAllFd(3, Buffer.from(JSON.stringify(obj) + '\\n', 'utf8')); };
const emitChunked = (stream, id, proto, text) => {
  const MAX_CHUNK = 16384;
  let i = 0;
  while (i < text.length) {
    let end = Math.min(i + MAX_CHUNK, text.length);
    if (end < text.length) {
      const ch = text.charCodeAt(end - 1);
      if (ch >= 0xD800 && ch <= 0xDBFF) end -= 1;
    }
    if (end <= i) end = Math.min(i + MAX_CHUNK, text.length);
    protoWrite({ event: stream, id, _proto: proto, data: text.slice(i, end) });
    i = end;
  }
};
const emitRaw = (stream, chunk) => {
  const st = als.getStore();
  if (!st || !st.active) return;
  const data = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : (typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
  if (data.length > 0) emitChunked(stream, st.id, st.proto, data);
};
process.stdout.write = (chunk, enc, cb) => {
  const fn = typeof enc === 'function' ? enc : cb;
  emitRaw('stdout', chunk);
  if (typeof fn === 'function') fn();
  return true;
};
process.stderr.write = (chunk, enc, cb) => {
  const fn = typeof enc === 'function' ? enc : cb;
  emitRaw('stderr', chunk);
  if (typeof fn === 'function') fn();
  return true;
};
const emitStream = (stream, args) => {
  const st = als.getStore();
  if (!st || !st.active) return;
  emitChunked(stream, st.id, st.proto, util.format(...args) + '\\n');
};
const customConsole = {
  log: (...a) => emitStream('stdout', a), info: (...a) => emitStream('stdout', a), debug: (...a) => emitStream('stdout', a),
  warn: (...a) => emitStream('stderr', a), error: (...a) => emitStream('stderr', a),
};
process.on('uncaughtException', (e) => {
  const st = als.getStore();
  if (st && st.active) emitChunked('stderr', st.id, st.proto, (e && e.stack ? e.stack : String(e)) + '\\n');
});
process.on('unhandledRejection', (e) => {
  const st = als.getStore();
  if (st && st.active) emitChunked('stderr', st.id, st.proto, (e && e.stack ? e.stack : String(e)) + '\\n');
});
const ctx = vm.createContext({
  console: customConsole, process, Buffer, require, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, URLSearchParams, fetch: globalThis.fetch,
});
ctx.globalThis = ctx; ctx.global = ctx;
protoWrite({ event: 'ready', cwd: process.cwd() });
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const queue = []; let busy = false;
async function drain() {
  if (busy) return;
  busy = true;
  while (queue.length > 0) {
    const raw = queue.shift();
    if (!raw || !raw.trim()) continue;
    let req;
    try { req = JSON.parse(raw); } catch { continue; }
    const id = String(req.id || ''), proto = String(req._proto || '');
    const code = String(req.code || ''), timeoutMs = req.timeout_ms === undefined ? 30000 : Number(req.timeout_ms);
    const reqState = { id, proto, active: true };
    let exitCode = 0, timedOut = false, timeoutErrMsg = '';
    await als.run(reqState, async () => {
      try {
        const vmOpts = timeoutMs > 0 ? { timeout: timeoutMs } : {};
        const result = /\\bawait\\b/.test(code)
          ? await vm.runInContext('(async () => {\\n' + code + '\\n})()', ctx, vmOpts)
          : vm.runInContext(code, ctx, vmOpts);
        if (result !== undefined && reqState.active) {
          emitChunked('stdout', id, proto, util.inspect(result) + '\\n');
        }
      } catch (e) {
        if (e && e.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {
          timedOut = true;
          timeoutErrMsg = (e && e.stack ? e.stack : 'Error: Execution timed out') + '\\n';
        } else {
          exitCode = 1;
          if (reqState.active) emitChunked('stderr', id, proto, (e && e.stack ? e.stack : String(e)) + '\\n');
        }
      } finally {
        reqState.active = false;
      }
    });
    if (timedOut) {
      protoWrite({ event: 'timed_out', id, _proto: proto, message: timeoutErrMsg });
    } else {
      const eot = Buffer.from('\\x00RSBX_EOT:' + syncTok + ':' + id + ':' + proto + '\\x00', 'utf8');
      writeAllFd(1, eot);
      writeAllFd(2, eot);
      protoWrite({ event: 'done', id, _proto: proto, exit_code: exitCode, timed_out: false, cwd: process.cwd() });
    }
  }
  busy = false;
}
rl.on('line', (line) => { queue.push(line); void drain(); });
`;

const _outerSleepBuf = new Int32Array(new SharedArrayBuffer(4));
const outerWrite = (obj) => {
  const buf = Buffer.from(JSON.stringify(obj) + '\n', 'utf8');
  let off = 0, retries = 0;
  while (off < buf.length) {
    try {
      const n = fs.writeSync(1, buf, off, buf.length - off);
      if (n <= 0) break;
      off += n;
      retries = 0;
    } catch (e) {
      if (e && (e.code === 'EAGAIN' || e.code === 'EWOULDBLOCK' || e.code === 'EINTR')) {
        if (++retries > 10000) break;
        Atomics.wait(_outerSleepBuf, 0, 0, 1);
        continue;
      }
      break;
    }
  }
};
let child = null, lastCwd = process.cwd(), activeReq = null, shuttingDown = false, stdinClosed = false;

function killChildSync(c) {
  if (!c) return;
  if (child === c) child = null;
  if (c.pid) {
    try { process.kill(-c.pid, 'SIGKILL'); } catch {}
    try { c.kill('SIGKILL'); } catch {}
  }
}

async function killChild(c) {
  if (!c) return;
  killChildSync(c);
  if (c._closedPromise) {
    await Promise.race([c._closedPromise, new Promise((r) => setTimeout(r, 1500))]);
  }
}

function finishDone(req) {
  if (!req || req.settled || !req.doneMsg) return;
  req.settled = true;
  if (req.timer) { clearTimeout(req.timer); req.timer = null; }
  if (req.drainTimer) { clearTimeout(req.drainTimer); req.drainTimer = null; }
  const msg = req.doneMsg;
  if (typeof msg.cwd === 'string' && msg.cwd) lastCwd = msg.cwd;
  outerWrite(msg);
  req.resolve();
}

function maybeFinishDone(req) {
  if (req && !req.settled && req.doneMsg && req.stdoutDrained && req.stderrDrained) {
    finishDone(req);
  }
}

function spawnInner() {
  return new Promise((resolve, reject) => {
    const syncTok = crypto.randomBytes(16).toString('hex');
    const c = cp.spawn(process.execPath, ['-e', INNER_CODE], {
      cwd: lastCwd,
      detached: true,
      env: Object.assign({}, process.env, { _RSBX_SYNC_TOK: syncTok }),
      stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
    });
    let readySettled = false;
    let closedResolve = null;
    c._closedPromise = new Promise((r) => { closedResolve = r; });
    c.stdin.on('error', () => {});
    c.on('error', (err) => {
      if (child === c) child = null;
      if (closedResolve) { closedResolve(); closedResolve = null; }
      if (!readySettled) { readySettled = true; reject(err); }
    });
    const attachRawPump = (stream, evName) => {
      const drainKey = evName + 'Drained';
      const prefix = Buffer.from('\x00RSBX_EOT:' + syncTok + ':', 'utf8');
      let buf = Buffer.alloc(0);
      let dec = new StringDecoder('utf8');
      const emitSlice = (slice, final) => {
        const text = final ? (dec.write(slice) + dec.end()) : dec.write(slice);
        if (final) dec = new StringDecoder('utf8');
        if (text && child === c && activeReq && !activeReq.settled && activeReq.child === c) {
          for (let i = 0; i < text.length; i += 16384) {
            outerWrite({ event: evName, id: activeReq.id, _proto: activeReq.proto, data: text.slice(i, i + 16384) });
          }
        }
      };
      stream.on('data', (chunk) => {
        buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
        while (buf.length > 0) {
          const idx = buf.indexOf(prefix);
          if (idx !== -1) {
            emitSlice(idx > 0 ? buf.subarray(0, idx) : Buffer.alloc(0), true);
            const end = buf.indexOf(0, idx + prefix.length);
            if (end === -1) {
              buf = buf.subarray(idx);
              break;
            }
            const meta = buf.subarray(idx + prefix.length, end).toString('utf8');
            buf = buf.subarray(end + 1);
            const sep = meta.indexOf(':');
            if (sep !== -1) {
              const mId = meta.slice(0, sep), mProto = meta.slice(sep + 1);
              if (activeReq && !activeReq.settled && activeReq.child === c && activeReq.id === mId && activeReq.proto === mProto) {
                activeReq[drainKey] = true;
                maybeFinishDone(activeReq);
              }
            }
          } else {
            let keep = 0;
            const tailStart = Math.max(0, buf.length - (prefix.length - 1));
            const nulPos = buf.lastIndexOf(0, buf.length - 1);
            if (nulPos >= tailStart) {
              const tail = buf.subarray(nulPos);
              if (prefix.subarray(0, tail.length).equals(tail)) keep = tail.length;
            }
            const safeLen = buf.length - keep;
            if (safeLen > 0) {
              emitSlice(buf.subarray(0, safeLen), false);
              buf = buf.subarray(safeLen);
            }
            break;
          }
        }
      });
      stream.on('end', () => {
        emitSlice(buf, true);
        buf = Buffer.alloc(0);
        if (activeReq && !activeReq.settled && activeReq.child === c) {
          activeReq[drainKey] = true;
          maybeFinishDone(activeReq);
        }
      });
    };
    attachRawPump(c.stdout, 'stdout');
    attachRawPump(c.stderr, 'stderr');
    const fd3Rl = readline.createInterface({ input: c.stdio[3], crlfDelay: Infinity });
    fd3Rl.on('line', (line) => {
      if (!line || !line.trim()) return;
      let msg;
      try { msg = JSON.parse(line); } catch { return; }
      if (msg.event === 'ready') {
        if (typeof msg.cwd === 'string' && msg.cwd) lastCwd = msg.cwd;
        if (!readySettled) { readySettled = true; child = c; resolve(c); }
        return;
      }
      if (!activeReq || activeReq.settled || activeReq.child !== c) return;
      if (msg.id !== activeReq.id || msg._proto !== activeReq.proto) return;
      if (msg.event === 'stdout' || msg.event === 'stderr') {
        outerWrite(msg);
      } else if (msg.event === 'timed_out') {
        void abortActiveRequest(124, true, msg.message || 'Error: Execution timed out\n');
      } else if (msg.event === 'done') {
        const req = activeReq;
        req.doneMsg = msg;
        if (!req.drainTimer) {
          req.drainTimer = setTimeout(() => finishDone(req), 2000);
        }
        maybeFinishDone(req);
      }
    });
    c.on('close', (code, sig) => {
      try { fd3Rl.close(); } catch {}
      if (child === c) child = null;
      if (closedResolve) { closedResolve(); closedResolve = null; }
      if (!readySettled) {
        readySettled = true;
        reject(new Error(`inner node worker exited before ready (code=${code}, sig=${sig})`));
        return;
      }
      if (activeReq && !activeReq.settled && activeReq.child === c) {
        const req = activeReq;
        req.settled = true;
        if (req.timer) { clearTimeout(req.timer); req.timer = null; }
        if (req.drainTimer) { clearTimeout(req.drainTimer); req.drainTimer = null; }
        (async () => {
          if (!shuttingDown) { try { await ensureChild(); } catch {} }
          if (sig) outerWrite({ event: 'stderr', id: req.id, _proto: req.proto, data: `Node session worker terminated by signal ${sig}\n` });
          outerWrite({ event: 'done', id: req.id, _proto: req.proto, exit_code: code === null ? 1 : code, timed_out: false, cwd: lastCwd });
          req.resolve();
        })();
      }
    });
  });
}

let spawning = null;
async function ensureChild() {
  if (child && child.exitCode === null && !child.killed) return child;
  if (!spawning) {
    spawning = spawnInner().finally(() => { spawning = null; });
  }
  return spawning;
}

async function abortActiveRequest(exitCode, timedOut, errMsg) {
  const req = activeReq;
  if (!req || req.settled) return;
  req.settled = true;
  if (req.timer) { clearTimeout(req.timer); req.timer = null; }
  if (req.drainTimer) { clearTimeout(req.drainTimer); req.drainTimer = null; }
  await killChild(req.child);
  if (!shuttingDown) { try { await ensureChild(); } catch {} }
  if (errMsg) outerWrite({ event: 'stderr', id: req.id, _proto: req.proto, data: errMsg });
  outerWrite({ event: 'done', id: req.id, _proto: req.proto, exit_code: exitCode, timed_out: timedOut, cwd: lastCwd });
  req.resolve();
}

process.on('SIGINT', () => {
  if (activeReq && !activeReq.settled) {
    void abortActiveRequest(130, false, 'Error: Interrupted\n');
  }
});
process.on('SIGTERM', () => {
  shuttingDown = true;
  killChildSync(child);
  process.exit(0);
});

const startupPromise = (async () => {
  try {
    await ensureChild();
    outerWrite({ event: 'ready', cwd: lastCwd });
  } catch (e) {
    outerWrite({ event: 'error', message: String(e) });
    process.exit(1);
  }
})();

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const queue = []; let busy = false;
async function drain() {
  if (busy) return;
  busy = true;
  await startupPromise;
  while (queue.length > 0) {
    const raw = queue.shift();
    if (!raw || !raw.trim()) continue;
    let req;
    try { req = JSON.parse(raw); } catch (e) { outerWrite({ event: 'error', message: 'invalid request json: ' + String(e) }); continue; }
    if (req.op === 'close') {
      shuttingDown = true;
      killChildSync(child);
      process.exit(0);
    }
    const id = String(req.id || ''), proto = String(req._proto || '');
    const code = String(req.code || ''), timeoutMs = req.timeout_ms === undefined ? 30000 : Number(req.timeout_ms);
    let c;
    try { c = await ensureChild(); } catch (e) {
      outerWrite({ event: 'stderr', id, _proto: proto, data: String(e) + '\n' });
      outerWrite({ event: 'done', id, _proto: proto, exit_code: 1, timed_out: false, cwd: lastCwd });
      continue;
    }
    let doneResolve = null;
    const donePromise = new Promise((r) => { doneResolve = r; });
    activeReq = {
      id, proto, child: c, settled: false, timer: null, drainTimer: null,
      doneMsg: null, stdoutDrained: false, stderrDrained: false, resolve: doneResolve,
    };
    if (timeoutMs > 0) {
      activeReq.timer = setTimeout(() => {
        void abortActiveRequest(124, true, 'Error: Execution timed out\n');
      }, timeoutMs);
    }
    try {
      c.stdin.write(JSON.stringify({ id, _proto: proto, code, timeout_ms: timeoutMs }) + '\n');
    } catch (e) {
      void abortActiveRequest(1, false, String(e) + '\n');
    }
    await donePromise;
    activeReq = null;
  }
  busy = false;
  if (stdinClosed) {
    shuttingDown = true;
    killChildSync(child);
    process.exit(0);
  }
}
rl.on('line', (line) => { queue.push(line); void drain(); });
rl.on('close', () => {
  stdinClosed = true;
  if (!busy) {
    shuttingDown = true;
    killChildSync(child);
    process.exit(0);
  }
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
    pub fn from_owned(fd: std::os::fd::OwnedFd) -> Self { Self { fd: Arc::new(std::sync::Mutex::new(Some(fd))) } }

    /// Sends a 1-byte control command (`F`/`S`/`I`/`T`/`K`) to Stage 1 and awaits the 1-byte ack (`O`/`E`).
    /// Poisons/closes the socket on timeout or short I/O so delayed replies never desync future commands.
    pub async fn send_cmd(&self, cmd: u8, timeout: Duration) -> Result<bool> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd_mtx = Arc::clone(&self.fd);
            tokio::task::spawn_blocking(move || -> Result<bool> {
                let mut guard = fd_mtx.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref owned) = *guard else { return Ok(false) };
                let raw_fd = owned.as_raw_fd();
                let tv = libc::timeval { tv_sec: timeout.as_secs() as libc::time_t, tv_usec: timeout.subsec_micros() as libc::suseconds_t };
                for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
                    unsafe { let _ = libc::setsockopt(raw_fd, libc::SOL_SOCKET, opt, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as libc::socklen_t); }
                }
                fn retry_io(mut f: impl FnMut() -> isize) -> isize {
                    loop {
                        let n = f();
                        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                        return n;
                    }
                }
                let (buf, mut reply) = ([cmd], [0u8; 1]);
                if retry_io(|| unsafe { libc::write(raw_fd, buf.as_ptr().cast(), 1) }) != 1
                    || retry_io(|| unsafe { libc::read(raw_fd, reply.as_mut_ptr().cast(), 1) }) != 1
                {
                    *guard = None;
                    return Ok(false);
                }
                Ok(reply[0] == b'O')
            }).await.map_err(|e| OrchError::internal(format!("sync ctrl join error: {e}")))?
        }
        #[cfg(not(unix))]
        { let _ = (cmd, timeout); Ok(false) }
    }

    pub async fn wait_eof(&self, timeout: Duration) -> bool {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd_mtx = Arc::clone(&self.fd);
            tokio::task::spawn_blocking(move || {
                let guard = fd_mtx.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref owned) = *guard else { return true };
                let raw_fd = owned.as_raw_fd();
                let deadline = Instant::now() + timeout;
                loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    let ms = rem.as_millis().min(i32::MAX as u128) as libc::c_int;
                    let mut pfd = libc::pollfd { fd: raw_fd, events: libc::POLLIN | libc::POLLHUP, revents: 0 };
                    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                    if rc < 0 {
                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                        return true;
                    }
                    if rc == 0 { return false; }
                    if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 { return true; }
                    if (pfd.revents & libc::POLLIN) != 0 {
                        let mut b = [0u8; 1];
                        let n = unsafe { libc::recv(raw_fd, b.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
                        if n <= 0 { return true; }
                    }
                    if rem.is_zero() { return false; }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }).await.unwrap_or(true)
        }
        #[cfg(not(unix))]
        { let _ = timeout; true }
    }

    pub fn close(&self) {
        #[cfg(unix)]
        match self.fd.try_lock() {
            Ok(mut g) => *g = None,
            Err(std::sync::TryLockError::Poisoned(e)) => *e.into_inner() = None,
            Err(std::sync::TryLockError::WouldBlock) => {
                let fd_mtx = Arc::clone(&self.fd);
                tokio::task::spawn_blocking(move || *fd_mtx.lock().unwrap_or_else(|e| e.into_inner()) = None);
            }
        }
    }
}

async fn send_encrypted_ctrl(encrypted: bool, ctrl: &Stage1SyncCtrl, cmd: u8, label: &str) -> Result<()> {
    if !encrypted { return Ok(()); }
    if !ctrl.send_cmd(cmd, Duration::from_secs(30)).await? {
        return Err(OrchError::internal(format!("Stage 1 encrypted {label} failed or timed out")));
    }
    Ok(())
}

fn force_kill_pid(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(p) = pid && p > 1 {
        unsafe { let _ = libc::kill(-(p as libc::pid_t), libc::SIGKILL); let _ = libc::kill(p as libc::pid_t, libc::SIGKILL); }
    }
}

async fn remove_cgroup_leaf(mgr: Option<WorkerCgroupManager>, leaf: Option<PathBuf>) {
    if let (Some(mgr), Some(leaf)) = (mgr, leaf) {
        let _ = tokio::task::spawn_blocking(move || { let _ = mgr.finish_and_remove_exec_leaf(&leaf); }).await;
    }
}

async fn kill_and_wait_child(
    child: &mut Child, sync_ctrl: &Stage1SyncCtrl, leaf: Option<&PathBuf>, pid: Option<u32>,
    ctrl_cmd: u8, ctrl_secs: u64, wait_secs: u64,
) -> Option<std::process::ExitStatus> {
    let _ = sync_ctrl.send_cmd(ctrl_cmd, Duration::from_secs(ctrl_secs)).await;
    match tokio::time::timeout(Duration::from_secs(wait_secs), child.wait()).await {
        Ok(Ok(st)) => Some(st),
        _ => {
            if let Some(lp) = leaf { kill_cgroup_dir(lp); }
            force_kill_pid(pid);
            let _ = child.kill().await;
            child.wait().await.ok()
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
    fn default() -> Self { Self { entries: VecDeque::new(), total_bytes: 0, next_seq: 1, dropped_any: false } }
}

impl RingLogBuffer {
    pub fn push(&mut self, stream: &str, mut line: String) {
        const MAX_LINE_BYTES: usize = 16 * 1024;
        if line.len() > MAX_LINE_BYTES {
            let mut end = MAX_LINE_BYTES;
            while !line.is_char_boundary(end) { end -= 1; }
            line.truncate(end);
            line.push_str("...[truncated]");
        }
        self.total_bytes += line.len();
        self.entries.push_back(ServiceLogEntry { seq: self.next_seq, timestamp: Utc::now(), stream: stream.to_string(), line });
        self.next_seq += 1;
        while self.entries.len() > SERVICE_LOG_MAX_LINES || self.total_bytes > SERVICE_LOG_MAX_BYTES {
            let Some(evicted) = self.entries.pop_front() else { break };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.line.len());
            self.dropped_any = true;
        }
    }

    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    pub fn bytes(&self) -> usize { self.total_bytes }

    /// O(1) slice-offset snapshot returning `(entries, cursor_seq, truncated)` strictly after `since_seq`.
    pub fn snapshot(&self, tail: Option<usize>, since_seq: Option<u64>) -> (Vec<ServiceLogEntry>, u64, bool) {
        let (min_seq, limit) = (since_seq.unwrap_or(0), tail.unwrap_or(200).clamp(1, SERVICE_LOG_MAX_LINES));
        let start_idx = self.entries.front().map_or(0, |first| {
            min_seq.saturating_add(1).saturating_sub(first.seq).min(self.entries.len() as u64) as usize
        });
        let skip = self.entries.len().saturating_sub(start_idx).saturating_sub(limit);
        let out: Vec<ServiceLogEntry> = self.entries.iter().skip(start_idx + skip).cloned().collect();
        let cursor = out.last().map(|e| e.seq).unwrap_or_else(|| self.next_seq.saturating_sub(1));
        let gap_before_oldest = self.entries.front().is_some_and(|f| f.seq > min_seq.saturating_add(1))
            || (self.entries.is_empty() && self.dropped_any && min_seq == 0);
        (out, cursor, skip > 0 || gap_before_oldest)
    }
}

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
    pub keychain_isolated: bool,
}

impl SessionMeta {
    pub fn to_info(&self) -> SessionInfo {
        SessionInfo {
            session_id: self.session_id.clone(), sandbox_id: self.sandbox_id.clone(), kind: self.kind,
            status: self.status, cwd: self.cwd.clone(), exec_count: self.exec_count,
            idle_timeout_secs: self.idle_timeout_secs, created_at: self.created_at,
            last_active_at: self.last_active_at, exit_code: self.exit_code,
            error: self.error.clone(), keychain_isolated: self.keychain_isolated,
        }
    }
}

pub struct SessionLineRx {
    rx: mpsc::Receiver<(String, OwnedSemaphorePermit)>,
}

impl SessionLineRx {
    pub async fn recv(&mut self) -> Option<String> {
        self.rx.recv().await.map(|(line, _permit)| line)
    }

    pub fn drain_pending(&mut self) {
        while self.rx.try_recv().is_ok() {}
    }
}

struct EvalActiveGuard {
    active: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl EvalActiveGuard {
    fn activate(active: &Arc<AtomicBool>, notify: &Arc<Notify>) -> Self {
        active.store(true, Ordering::Release);
        Self { active: Arc::clone(active), notify: Arc::clone(notify) }
    }
}

impl Drop for EvalActiveGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        self.notify.notify_waiters();
    }
}

struct ResetBoolOnDrop(Arc<AtomicBool>);
impl Drop for ResetBoolOnDrop {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub struct SessionIo {
    pub kind: SessionKind,
    pub stdin: ChildStdin,
    pub stdout_rx: SessionLineRx,
    pub stderr_rx: SessionLineRx,
    pub eval_active: Arc<AtomicBool>,
    pub eval_notify: Arc<Notify>,
    pub child: Child,
}

impl SessionIo {
    fn drain_pending(&mut self) {
        self.stdout_rx.drain_pending();
        self.stderr_rx.drain_pending();
    }
}

pub struct PersistentSessionHandle {
    pub meta: Arc<Mutex<SessionMeta>>,
    pub io: Arc<Mutex<Option<SessionIo>>>,
    pub sync_ctrl: Stage1SyncCtrl,
    pub pid: Option<u32>,
    pub cgroup_mgr: Option<WorkerCgroupManager>,
    pub cgroup_leaf: Option<PathBuf>,
    pub encrypted: bool,
    pub tearing_down: Arc<AtomicBool>,
}

impl PersistentSessionHandle {
    pub async fn info(&self) -> SessionInfo { self.meta.lock().await.to_info() }

    async fn reap_if_exited(&self) -> bool {
        let exited_status = {
            let Ok(mut guard) = self.io.try_lock() else { return false };
            let Some(io) = guard.as_mut() else { return true };
            match io.child.try_wait() {
                Ok(Some(st)) => {
                    let _ = guard.take();
                    Some(st)
                }
                _ => None,
            }
        };
        let Some(st) = exited_status else { return false };
        let code = st.code();
        {
            let mut m = self.meta.lock().await;
            m.exit_code = code;
            if m.status != SessionStatus::Failed {
                m.status = if code == Some(0) { SessionStatus::Exited } else { SessionStatus::Failed };
            }
            m.last_active_at = Utc::now();
        }
        self.sync_ctrl.close();
        remove_cgroup_leaf(self.cgroup_mgr.clone(), self.cgroup_leaf.clone()).await;
        true
    }

    pub async fn try_claim_for_reap(&self) -> bool {
        {
            let mut m = self.meta.lock().await;
            match m.status {
                SessionStatus::Busy => return false,
                SessionStatus::Exited | SessionStatus::Failed => return true,
                SessionStatus::Running if (Utc::now() - m.last_active_at).num_seconds().max(0) as u64 >= m.idle_timeout_secs => {
                    m.status = SessionStatus::Exited;
                    return true;
                }
                SessionStatus::Running => {}
            }
        }
        self.reap_if_exited().await
    }

    pub async fn wait_teardown(&self) {
        if !self.tearing_down.load(Ordering::Acquire) {
            return;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(if self.encrypted { 22 } else { 6 });
        while self.tearing_down.load(Ordering::Acquire) {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, self.io.lock()).await {
                Ok(guard) => {
                    let done = !self.tearing_down.load(Ordering::Acquire);
                    drop(guard);
                    if done {
                        break;
                    }
                    // Yield briefly if we raced ahead of the spawned cancel teardown task before
                    // it acquired `self.io`.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(_) => break,
            }
        }
    }

    pub async fn flush_encrypted(&self) -> Result<()> {
        if !self.encrypted {
            return Ok(());
        }
        if self.tearing_down.load(Ordering::Acquire) {
            self.wait_teardown().await;
            if self.tearing_down.load(Ordering::Acquire) {
                return Err(OrchError::internal("Stage 1 encrypted session teardown timed out before flush"));
            }
        }
        if matches!(self.meta.lock().await.status, SessionStatus::Exited | SessionStatus::Failed) {
            return Ok(());
        }
        if self.reap_if_exited().await {
            return Ok(());
        }
        match send_encrypted_ctrl(self.encrypted, &self.sync_ctrl, b'F', "session FLUSH_NOW").await {
            Ok(()) => Ok(()),
            Err(err) => {
                if self.tearing_down.load(Ordering::Acquire) {
                    self.wait_teardown().await;
                    if !self.tearing_down.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    return Err(err);
                }
                if matches!(self.meta.lock().await.status, SessionStatus::Exited | SessionStatus::Failed)
                    || self.reap_if_exited().await
                {
                    return Ok(());
                }
                // Wait briefly in case Stage 1 closed the control socket as it began its normal exit flush.
                if let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(5), self.io.lock()).await {
                    let exited = match guard.as_mut() {
                        None => Some(None),
                        Some(io) => match tokio::time::timeout(Duration::from_secs(5), io.child.wait()).await {
                            Ok(Ok(st)) => {
                                let _ = guard.take();
                                Some(Some(st))
                            }
                            _ => None,
                        },
                    };
                    drop(guard);
                    if let Some(st_opt) = exited {
                        if let Some(st) = st_opt {
                            let code = st.code();
                            let mut m = self.meta.lock().await;
                            m.exit_code = code;
                            if m.status != SessionStatus::Failed {
                                m.status = if code == Some(0) { SessionStatus::Exited } else { SessionStatus::Failed };
                            }
                            m.last_active_at = Utc::now();
                        }
                        self.sync_ctrl.close();
                        remove_cgroup_leaf(self.cgroup_mgr.clone(), self.cgroup_leaf.clone()).await;
                        return Ok(());
                    }
                }
                Err(err)
            }
        }
    }
    pub async fn sync_in_encrypted(&self) -> Result<()> {
        if !self.encrypted || matches!(self.meta.lock().await.status, SessionStatus::Exited | SessionStatus::Failed) {
            return Ok(());
        }
        send_encrypted_ctrl(self.encrypted, &self.sync_ctrl, b'S', "session SYNC_IN").await
    }
    pub async fn interrupt(&self) -> Result<bool> { self.sync_ctrl.send_cmd(b'I', Duration::from_secs(5)).await }

    pub async fn eval(
        &self, code: &str, timeout_ms: u64, max_output_bytes: usize,
        stream_tx: Option<mpsc::Sender<SessionStreamEvent>>,
    ) -> Result<SessionExecResponse> {
        let (session_id, sandbox_id, kind) = {
            let mut m = self.meta.lock().await;
            match m.status {
                SessionStatus::Running => { m.status = SessionStatus::Busy; m.last_active_at = Utc::now(); }
                SessionStatus::Busy => return Err(OrchError::conflict(format!("session '{}' is already busy executing another command", m.session_id))),
                SessionStatus::Exited | SessionStatus::Failed => {
                    return Err(OrchError::conflict(format!("session '{}' is {:?} and can no longer execute commands", m.session_id, m.status)));
                }
            }
            (m.session_id.clone(), m.sandbox_id.clone(), m.kind)
        };

        // RAII guard: if dropped mid-eval, mark Failed and tear down I/O so session never stays Busy.
        struct BusyCancelGuard {
            meta: Arc<Mutex<SessionMeta>>, io: Arc<Mutex<Option<SessionIo>>>,
            sync_ctrl: Stage1SyncCtrl, cgroup_mgr: Option<WorkerCgroupManager>,
            cgroup_leaf: Option<PathBuf>, pid: Option<u32>, encrypted: bool,
            tearing_down: Arc<AtomicBool>, armed: bool,
        }
        impl Drop for BusyCancelGuard {
            fn drop(&mut self) {
                if !self.armed { return; }
                let (meta, io, sync_ctrl, cg_mgr, leaf, pid, encrypted, tearing_down) = (
                    Arc::clone(&self.meta), Arc::clone(&self.io), self.sync_ctrl.clone(),
                    self.cgroup_mgr.clone(), self.cgroup_leaf.clone(), self.pid, self.encrypted,
                    Arc::clone(&self.tearing_down),
                );
                let mark_failed = |m: &mut SessionMeta| {
                    if m.status == SessionStatus::Busy {
                        m.status = SessionStatus::Failed;
                        m.error = Some("session evaluation cancelled mid-flight".to_string());
                        m.last_active_at = Utc::now();
                    }
                };
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    // Mark `tearing_down` synchronously BEFORE transitioning status to Failed so
                    // concurrent `flush_encrypted()` / `wait_teardown()` cannot observe Failed
                    // while Stage 1 is still alive or flushing.
                    tearing_down.store(true, Ordering::Release);
                    if let Ok(mut m) = meta.try_lock() { mark_failed(&mut m); }
                    rt.spawn(async move {
                        let _reset_on_unwind = ResetBoolOnDrop(Arc::clone(&tearing_down));
                        mark_failed(&mut *meta.lock().await);
                        let mut guard = io.lock().await;
                        if let Some(mut session_io) = guard.take() {
                            drop(session_io.stdin);
                            let kill_wait = if encrypted { 15 } else { 3 };
                            let _ = kill_and_wait_child(&mut session_io.child, &sync_ctrl, leaf.as_ref(), pid, b'K', 2, kill_wait).await;
                        }
                        sync_ctrl.close();
                        remove_cgroup_leaf(cg_mgr, leaf).await;
                        tearing_down.store(false, Ordering::Release);
                        drop(guard);
                    });
                } else if let Ok(mut m) = meta.try_lock() {
                    mark_failed(&mut m);
                }
            }
        }
        let mut busy_guard = BusyCancelGuard {
            meta: Arc::clone(&self.meta), io: Arc::clone(&self.io), sync_ctrl: self.sync_ctrl.clone(),
            cgroup_mgr: self.cgroup_mgr.clone(), cgroup_leaf: self.cgroup_leaf.clone(),
            pid: self.pid, encrypted: self.encrypted, tearing_down: Arc::clone(&self.tearing_down), armed: true,
        };

        if let Some(ref tx) = stream_tx {
            let _ = tx.send(SessionStreamEvent::Started { session_id: session_id.clone(), sandbox_id: sandbox_id.clone() }).await;
        }

        let started = Instant::now();
        let mut io_guard = self.io.lock().await;
        let Some(io) = io_guard.as_mut() else {
            self.meta.lock().await.status = SessionStatus::Exited;
            busy_guard.armed = false;
            return Err(OrchError::conflict(format!("session '{session_id}' has already closed")));
        };

        io.drain_pending();
        let active_guard = EvalActiveGuard::activate(&io.eval_active, &io.eval_notify);
        let eval_res = match kind {
            SessionKind::Shell => eval_shell(io, &self.sync_ctrl, code, timeout_ms, max_output_bytes, stream_tx.as_ref()).await,
            SessionKind::Python | SessionKind::Node => eval_json_repl(io, &self.sync_ctrl, code, timeout_ms, max_output_bytes, stream_tx.as_ref()).await,
        };
        drop(active_guard);
        io.drain_pending();
        let duration_ms = started.elapsed().as_millis() as u64;

        match eval_res {
            Ok(out) => {
                drop(io_guard);
                if let Err(err) = self.flush_encrypted().await {
                    let mut guard = self.io.lock().await;
                    let broken = guard.take();
                    self.mark_failed(&err.message).await;
                    busy_guard.armed = false;
                    self.tearing_down.store(true, Ordering::Release);
                    let _reset = ResetBoolOnDrop(Arc::clone(&self.tearing_down));
                    self.teardown_taken_io(broken, 0).await;
                    self.tearing_down.store(false, Ordering::Release);
                    drop(guard);
                    return Err(err);
                }
                {
                    let mut m = self.meta.lock().await;
                    m.cwd = out.cwd.clone();
                    m.exec_count += 1;
                    m.last_active_at = Utc::now();
                    if m.status == SessionStatus::Busy { m.status = SessionStatus::Running; }
                }
                busy_guard.armed = false;
                Ok(SessionExecResponse {
                    session_id, sandbox_id, exit_code: out.exit_code, stdout: out.stdout, stderr: out.stderr,
                    stdout_truncated: out.stdout_truncated, stderr_truncated: out.stderr_truncated,
                    timed_out: out.timed_out, cwd: out.cwd, duration_ms, attached_images: Vec::new(),
                })
            }
            Err(err) => {
                let broken = io_guard.take();
                self.mark_failed(&err.message).await;
                busy_guard.armed = false;
                // Keep `io_guard` held across child teardown so a concurrent `close_gracefully`
                // waits for Stage 1 to finish flushing instead of SIGKILLing mid-flush.
                self.tearing_down.store(true, Ordering::Release);
                let _reset = ResetBoolOnDrop(Arc::clone(&self.tearing_down));
                self.teardown_taken_io(broken, 0).await;
                self.tearing_down.store(false, Ordering::Release);
                drop(io_guard);
                Err(err)
            }
        }
    }

    async fn mark_failed(&self, msg: &str) {
        let mut m = self.meta.lock().await;
        (m.status, m.error, m.last_active_at) = (SessionStatus::Failed, Some(msg.to_string()), Utc::now());
    }

    async fn teardown_taken_io(&self, taken: Option<SessionIo>, graceful_wait_secs: u64) {
        if let Some(mut io) = taken {
            drop(io.stdin);
            let exit_status = if graceful_wait_secs > 0 {
                match tokio::time::timeout(Duration::from_secs(graceful_wait_secs), io.child.wait()).await {
                    Ok(Ok(st)) => Some(st),
                    _ => {
                        let kill_wait = if self.encrypted { 15 } else { 3 };
                        kill_and_wait_child(&mut io.child, &self.sync_ctrl, self.cgroup_leaf.as_ref(), self.pid, b'K', 2, kill_wait).await
                    }
                }
            } else {
                let kill_wait = if self.encrypted { 15 } else { 3 };
                kill_and_wait_child(&mut io.child, &self.sync_ctrl, self.cgroup_leaf.as_ref(), self.pid, b'K', 2, kill_wait).await
            };
            let exit_code = exit_status.and_then(|s| s.code());
            let mut m = self.meta.lock().await;
            if m.status != SessionStatus::Failed { m.status = SessionStatus::Exited; }
            (m.exit_code, m.last_active_at) = (exit_code, Utc::now());
        }
        self.sync_ctrl.close();
        remove_cgroup_leaf(self.cgroup_mgr.clone(), self.cgroup_leaf.clone()).await;
    }

    async fn try_close_with_cmd(&self, cmd: u8) -> bool {
        let _ = self.sync_ctrl.send_cmd(cmd, Duration::from_secs(2)).await;
        let lock_wait_secs = if cmd == b'T' {
            if self.encrypted { 16 } else { 4 }
        } else if self.encrypted {
            20
        } else {
            5
        };
        if let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(lock_wait_secs), self.io.lock()).await {
            let taken = guard.take();
            let graceful_secs = if cmd == b'T' { if self.encrypted { 15 } else { 3 } } else { 0 };
            self.tearing_down.store(true, Ordering::Release);
            let _reset = ResetBoolOnDrop(Arc::clone(&self.tearing_down));
            self.teardown_taken_io(taken, graceful_secs).await;
            self.tearing_down.store(false, Ordering::Release);
            drop(guard);
            return true;
        }
        false
    }

    pub async fn close_gracefully(&self) {
        if self.tearing_down.load(Ordering::Acquire) {
            self.wait_teardown().await;
            let wait_secs = if self.encrypted { 5 } else { 2 };
            if let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(wait_secs), self.io.lock()).await {
                let taken = guard.take();
                if taken.is_some() {
                    self.teardown_taken_io(taken, 0).await;
                }
                drop(guard);
                return;
            }
        }
        if self.try_close_with_cmd(b'T').await || self.try_close_with_cmd(b'K').await { return; }
        force_kill_pid(self.pid);
        if let Some(ref leaf) = self.cgroup_leaf { kill_cgroup_dir(leaf); }
        self.sync_ctrl.close();
        remove_cgroup_leaf(self.cgroup_mgr.clone(), self.cgroup_leaf.clone()).await;
    }

    /// Terminates Stage 1 immediately without triggering its graceful exit flush.
    /// Used before `snapshot restore` and during quarantine so encrypted sessions do not flush
    /// stale pre-restore tmpfs back over the restored snapshot or live cache.
    pub async fn close_discarding_state(&self) {
        // Kill Stage 1 FIRST before killing Stage 2's cgroup so Stage 1 cannot wake up from
        // `waitpid(stage2)` and run its graceful exit flush.
        force_kill_pid(self.pid);
        if let Some(ref leaf) = self.cgroup_leaf { kill_cgroup_dir(leaf); }
        if let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(2), self.io.lock()).await
            && let Some(mut io) = guard.take()
        {
            drop(io.stdin);
            let _ = io.child.kill().await;
            let exit_code = tokio::time::timeout(Duration::from_secs(3), io.child.wait())
                .await.ok().and_then(std::result::Result::ok).and_then(|s| s.code());
            drop(guard);
            let mut m = self.meta.lock().await;
            if m.status != SessionStatus::Failed { m.status = SessionStatus::Exited; }
            (m.exit_code, m.last_active_at) = (exit_code, Utc::now());
        }
        self.sync_ctrl.close();
        remove_cgroup_leaf(self.cgroup_mgr.clone(), self.cgroup_leaf.clone()).await;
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

struct EvalBuffers<'a> {
    stdout: String,
    stderr: String,
    stdout_trunc: bool,
    stderr_trunc: bool,
    max_bytes: usize,
    stream_tx: Option<&'a mpsc::Sender<SessionStreamEvent>>,
}

impl<'a> EvalBuffers<'a> {
    fn new(max_bytes: usize, stream_tx: Option<&'a mpsc::Sender<SessionStreamEvent>>) -> Self {
        Self { stdout: String::new(), stderr: String::new(), stdout_trunc: false, stderr_trunc: false, max_bytes, stream_tx }
    }

    async fn push(&mut self, is_err: bool, mut data: String, deadline: tokio::time::Instant) -> Result<()> {
        if self.stream_tx.is_some_and(|tx| tx.is_closed()) {
            return Err(OrchError::conflict("session output stream client disconnected"));
        }
        let (buf, trunc) = if is_err { (&mut self.stderr, &mut self.stderr_trunc) } else { (&mut self.stdout, &mut self.stdout_trunc) };
        if *trunc || data.is_empty() { return Ok(()); }
        let mut end = data.len().min(self.max_bytes.saturating_sub(buf.len()));
        while !data.is_char_boundary(end) { end -= 1; }
        *trunc = end < data.len();
        data.truncate(end);
        if data.is_empty() { return Ok(()); }
        buf.push_str(&data);
        if let Some(tx) = self.stream_tx {
            let ev = if is_err { SessionStreamEvent::Stderr { data } } else { SessionStreamEvent::Stdout { data } };
            // Bound each streaming send independently of the overall eval deadline (up to 600s)
            // and treat SendError / send timeout as stream cancellation so stalled/disconnected
            // clients cannot pin `op_lock` for 10 minutes.
            let send_deadline = deadline.min(tokio::time::Instant::now() + STREAM_SEND_TIMEOUT);
            match tokio::time::timeout_at(send_deadline, tx.send(ev)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(OrchError::conflict("session output stream client disconnected")),
                Err(_) => return Err(OrchError::timeout("session output stream stalled")),
            }
        }
        Ok(())
    }

    fn finish(self, exit_code: i32, timed_out: bool, cwd: String) -> RawEvalOutput {
        RawEvalOutput {
            exit_code, stdout: self.stdout, stderr: self.stderr,
            stdout_truncated: self.stdout_trunc, stderr_truncated: self.stderr_trunc, timed_out, cwd,
        }
    }
}

async fn write_stdin_all(stdin: &mut ChildStdin, bytes: &[u8], deadline: tokio::time::Instant) -> Result<()> {
    tokio::time::timeout_at(deadline, async {
        stdin.write_all(bytes).await?;
        stdin.flush().await
    }).await.map_err(|_| OrchError::timeout("session stdin write timed out"))?
        .map_err(|e| OrchError::internal(format!("session stdin write failed: {e}")))
}

async fn step_eval_deadline(
    sync_ctrl: &Stage1SyncCtrl, deadline: tokio::time::Instant, hard_deadline: &mut tokio::time::Instant,
    interrupt_sent: &mut bool, grace_secs: u64, timeout_msg: &str,
) -> Result<tokio::time::Instant> {
    if !*interrupt_sent && tokio::time::Instant::now() >= deadline {
        *interrupt_sent = true;
        let _ = sync_ctrl.send_cmd(b'I', Duration::from_secs(2)).await;
        *hard_deadline = tokio::time::Instant::now() + Duration::from_secs(grace_secs);
    }
    let target = if *interrupt_sent { *hard_deadline } else { deadline };
    if *interrupt_sent && tokio::time::Instant::now() >= target { return Err(OrchError::timeout(timeout_msg)); }
    Ok(target)
}

async fn wait_stream_closed(stream_tx: Option<&mpsc::Sender<SessionStreamEvent>>) {
    match stream_tx {
        Some(tx) => tx.closed().await,
        None => std::future::pending().await,
    }
}

async fn eval_shell(
    io: &mut SessionIo, sync_ctrl: &Stage1SyncCtrl, code: &str,
    timeout_ms: u64, max_output_bytes: usize, stream_tx: Option<&mpsc::Sender<SessionStreamEvent>>,
) -> Result<RawEvalOutput> {
    let tok = rsandbox::crypto::random_token_hex(16).map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
    let (out_sentinel, err_sentinel) = (format!("__RSBX_OUT_END_{tok}__:"), format!("__RSBX_ERR_END_{tok}__"));
    // POSIX single-quote escape avoids external `cat` (immune to `PATH=""` or `cat()` function
    // shadowing). Wrapping `command eval` in `if ...; then ...; else ...; fi` + `set +e` prevents
    // `set -e` from killing the persistent shell before sentinels print, while `command -p printf`
    // bypasses any user-defined `printf` function/alias and broken `PATH`.
    let escaped_code = code.replace('\'', "'\\''");
    let script = format!(
        "if command eval '{escaped_code}'; then __rsbx_ec=0; else __rsbx_ec=$?; fi\n\
         set +e\n\
         command -p printf '\\n{out_sentinel}%d:%s\\n' \"$__rsbx_ec\" \"$PWD\"\n\
         command -p printf '\\n{err_sentinel}\\n' >&2\n"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    write_stdin_all(&mut io.stdin, script.as_bytes(), deadline).await?;

    let mut bufs = EvalBuffers::new(max_output_bytes, stream_tx);
    let (mut out_done, mut err_done, mut exit_code, mut cwd) = (false, false, 0i32, "/workspace".to_string());
    let (mut hard_deadline, mut interrupt_sent, mut stream_closed) = (deadline + Duration::from_secs(2), false, false);

    while !out_done || !err_done {
        let target = step_eval_deadline(sync_ctrl, deadline, &mut hard_deadline, &mut interrupt_sent, 2, "shell session timed out and did not respond to interrupt").await?;
        tokio::select! {
            _ = tokio::time::sleep_until(target) => continue,
            _ = wait_stream_closed(stream_tx), if !stream_closed => {
                stream_closed = true;
                if !interrupt_sent {
                    interrupt_sent = true;
                    let _ = sync_ctrl.send_cmd(b'I', Duration::from_secs(2)).await;
                    hard_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                }
            }
            maybe_out = io.stdout_rx.recv(), if !out_done => match maybe_out {
                Some(line) => if let Some(rest) = line.trim_end_matches(['\r', '\n']).strip_prefix(&out_sentinel) {
                    if let Some((ec_s, cwd_s)) = rest.split_once(':') {
                        exit_code = ec_s.parse().unwrap_or(0);
                        if !cwd_s.is_empty() { cwd = cwd_s.to_string(); }
                    }
                    out_done = true;
                } else { bufs.push(false, line, target).await?; },
                None => return Err(OrchError::conflict("shell session process exited unexpectedly")),
            },
            maybe_err = io.stderr_rx.recv(), if !err_done => match maybe_err {
                Some(line) if line.trim_end_matches(['\r', '\n']) == err_sentinel => err_done = true,
                Some(line) => bufs.push(true, line, target).await?,
                None => return Err(OrchError::conflict("shell session stderr closed unexpectedly")),
            },
        }
    }
    for buf in [&mut bufs.stdout, &mut bufs.stderr] {
        if buf.ends_with("\n\n") { buf.pop(); } else if buf == "\n" { buf.clear(); }
    }
    if interrupt_sent && exit_code == 0 { exit_code = 124; }
    Ok(bufs.finish(exit_code, interrupt_sent, cwd))
}

async fn eval_json_repl(
    io: &mut SessionIo, sync_ctrl: &Stage1SyncCtrl, code: &str,
    timeout_ms: u64, max_output_bytes: usize, stream_tx: Option<&mpsc::Sender<SessionStreamEvent>>,
) -> Result<RawEvalOutput> {
    let req_id = rsandbox::crypto::random_token_hex(8).map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
    let proto_tok = rsandbox::crypto::random_token_hex(8).map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
    let mut line = serde_json::to_string(&serde_json::json!({ "id": req_id, "_proto": proto_tok, "code": code, "timeout_ms": timeout_ms }))?;
    line.push('\n');
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.saturating_add(3_000));
    write_stdin_all(&mut io.stdin, line.as_bytes(), deadline).await?;

    let (mut bufs, mut stderr_closed) = (EvalBuffers::new(max_output_bytes, stream_tx), false);
    let (mut hard_deadline, mut interrupt_sent, mut stream_closed) = (deadline + Duration::from_secs(3), false, false);

    loop {
        let target = step_eval_deadline(sync_ctrl, deadline, &mut hard_deadline, &mut interrupt_sent, 3, "REPL session timed out and did not respond to interrupt").await?;
        tokio::select! {
            _ = tokio::time::sleep_until(target) => continue,
            _ = wait_stream_closed(stream_tx), if !stream_closed => {
                stream_closed = true;
                if !interrupt_sent {
                    interrupt_sent = true;
                    let _ = sync_ctrl.send_cmd(b'I', Duration::from_secs(2)).await;
                    hard_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                }
            }
            maybe_err = io.stderr_rx.recv(), if !stderr_closed => match maybe_err {
                Some(raw_err) => bufs.push(true, raw_err, target).await?,
                None => stderr_closed = true,
            },
            maybe_line = io.stdout_rx.recv() => {
                let Some(raw_line) = maybe_line else { return Err(OrchError::conflict("REPL session process exited unexpectedly")); };
                let trimmed = raw_line.trim();
                if trimmed.is_empty() { continue; }
                let parsed = serde_json::from_str::<serde_json::Value>(trimmed).ok();
                let is_proto = parsed.as_ref().is_some_and(|v| {
                    v.get("_proto").and_then(serde_json::Value::as_str) == Some(proto_tok.as_str())
                        && v.get("id").and_then(serde_json::Value::as_str) == Some(req_id.as_str())
                });
                if !is_proto {
                    if let Some(ref v) = parsed {
                        if v.get("_proto").is_some() {
                            // Ignore stale/mismatched protocol frames so they never pollute stdout.
                            continue;
                        }
                        if v.get("event").and_then(serde_json::Value::as_str) == Some("error")
                            && v.get("id").is_none()
                            && let Some(msg) = v.get("message").and_then(serde_json::Value::as_str)
                            && msg.starts_with("invalid request json:")
                        {
                            return Err(OrchError::internal(msg.to_string()));
                        }
                    }
                    bufs.push(false, raw_line, target).await?;
                    continue;
                }
                let val = parsed.expect("verified Some");
                match val.get("event").and_then(serde_json::Value::as_str) {
                    Some("stdout") => if let Some(d) = val.get("data").and_then(serde_json::Value::as_str) { bufs.push(false, d.to_string(), target).await?; },
                    Some("stderr") => if let Some(d) = val.get("data").and_then(serde_json::Value::as_str) { bufs.push(true, d.to_string(), target).await?; },
                    Some("done") => {
                        let mut exit_code = val.get("exit_code").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32;
                        let mut timed_out = val.get("timed_out").and_then(serde_json::Value::as_bool).unwrap_or(false);
                        if interrupt_sent { timed_out = true; if exit_code == 0 || exit_code == 130 { exit_code = 124; } }
                        let cwd = val.get("cwd").and_then(serde_json::Value::as_str).unwrap_or("/workspace").to_string();
                        return Ok(bufs.finish(exit_code, timed_out, cwd));
                    }
                    Some("error") => return Err(OrchError::internal(val.get("message").and_then(serde_json::Value::as_str).unwrap_or("REPL protocol error"))),
                    _ => bufs.push(false, raw_line, target).await?,
                }
            }
        }
    }
}

async fn read_bounded_line_async<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R, buf: &mut Vec<u8>, max_bytes: usize) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut exceeded = false;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() { return Ok((!buf.is_empty() || exceeded).then_some(exceeded)); }
        let nl = avail.iter().position(|&b| b == b'\n');
        let take = nl.map_or(avail.len(), |i| i + 1);
        if !exceeded {
            if buf.len().saturating_add(take) > max_bytes {
                let room = max_bytes.saturating_sub(buf.len());
                buf.extend_from_slice(&avail[..room]);
                exceeded = true;
            } else {
                buf.extend_from_slice(&avail[..take]);
            }
        }
        reader.consume(take);
        if nl.is_some() { return Ok(Some(exceeded)); }
    }
}

async fn read_bounded_line_if_active<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
    eval_active: &AtomicBool,
) -> std::io::Result<Option<Option<bool>>> {
    buf.clear();
    let mut capturing = false;
    let mut saw_any = false;
    let mut exceeded = false;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if !saw_any {
                return Ok(None);
            }
            return Ok(Some(capturing.then_some(exceeded)));
        }
        saw_any = true;
        if !capturing && eval_active.load(Ordering::Acquire) {
            capturing = true;
        }
        let nl = avail.iter().position(|&b| b == b'\n');
        let take = nl.map_or(avail.len(), |i| i + 1);
        if capturing && !exceeded {
            if buf.len().saturating_add(take) > max_bytes {
                let room = max_bytes.saturating_sub(buf.len());
                buf.extend_from_slice(&avail[..room]);
                exceeded = true;
            } else {
                buf.extend_from_slice(&avail[..take]);
            }
        }
        reader.consume(take);
        if nl.is_some() {
            return Ok(Some(capturing.then_some(exceeded)));
        }
    }
}

pub fn spawn_line_reader<R: AsyncRead + Unpin + Send + 'static>(
    reader: R,
    eval_active: Arc<AtomicBool>,
    eval_notify: Arc<Notify>,
) -> SessionLineRx {
    let (tx, rx) = mpsc::channel::<(String, OwnedSemaphorePermit)>(256);
    let budget = Arc::new(Semaphore::new(MAX_STREAM_PENDING_BYTES));
    tokio::spawn(async move {
        let (mut br, mut buf) = (BufReader::new(reader), Vec::with_capacity(4096));
        while let Ok(Some(maybe_exceeded)) =
            read_bounded_line_if_active(&mut br, &mut buf, MAX_SESSION_LINE_BYTES, &eval_active).await
        {
            let Some(exceeded) = maybe_exceeded else {
                continue;
            };
            let mut s = String::from_utf8_lossy(&buf).into_owned();
            if exceeded {
                s.push_str("...[line truncated]\n");
            }
            if buf.capacity() > 64 * 1024 {
                buf = Vec::with_capacity(4096);
            }
            let cost = s.len().clamp(1, MAX_STREAM_PENDING_BYTES) as u32;
            let permit = loop {
                let notified = eval_notify.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if !eval_active.load(Ordering::Acquire) {
                    break None;
                }
                tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    _ = &mut notified => continue,
                    res = Arc::clone(&budget).acquire_many_owned(cost) => match res {
                        Ok(p) => break Some(p),
                        Err(_) => return,
                    }
                }
            };
            let Some(permit) = permit else {
                continue;
            };
            loop {
                let notified = eval_notify.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if !eval_active.load(Ordering::Acquire) {
                    break;
                }
                let reserve_res = tokio::select! {
                    biased;
                    _ = &mut notified => continue,
                    res = tx.reserve() => res,
                };
                match reserve_res {
                    Ok(slot) => {
                        slot.send((s, permit));
                        break;
                    }
                    Err(_) => return,
                }
            }
        }
    });
    SessionLineRx { rx }
}

pub async fn await_session_ready(io: &mut SessionIo, timeout: Duration) -> Result<String> {
    let active_guard = EvalActiveGuard::activate(&io.eval_active, &io.eval_notify);
    let deadline = tokio::time::Instant::now() + timeout;
    let (ready_prefix, err_cap, kind_name) = match io.kind {
        SessionKind::Shell => {
            let tok = rsandbox::crypto::random_token_hex(8).map_err(|e| OrchError::internal(format!("token gen failed: {e}")))?;
            let prefix = format!("__RSBX_READY_{tok}__:");
            let init = format!("trap ':' INT\nprintf '{prefix}%s\\n' \"$PWD\"\n");
            write_stdin_all(&mut io.stdin, init.as_bytes(), deadline).await?;
            (Some(prefix), 1024usize, "shell")
        }
        SessionKind::Python | SessionKind::Node => (None, 2048usize, io.kind.as_str()),
    };
    let (mut err_acc, mut stderr_closed) = (String::new(), false);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                let tail = if err_acc.is_empty() { String::new() } else { format!(": {err_acc}") };
                return Err(OrchError::timeout(format!("{kind_name} session failed to start in time{tail}")));
            }
            maybe_err = io.stderr_rx.recv(), if !stderr_closed => match maybe_err {
                Some(e) if err_acc.len() < err_cap => err_acc.push_str(&e),
                Some(_) => {}
                None => stderr_closed = true,
            },
            maybe_out = io.stdout_rx.recv() => match maybe_out {
                Some(line) => {
                    if let Some(ref prefix) = ready_prefix {
                        if let Some(cwd) = line.trim_end_matches(['\r', '\n']).strip_prefix(prefix.as_str()) {
                            let cwd = if cwd.is_empty() { "/workspace".to_string() } else { cwd.to_string() };
                            drop(active_guard);
                            io.drain_pending();
                            return Ok(cwd);
                        }
                    } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim())
                        && v.get("event").and_then(serde_json::Value::as_str) == Some("ready")
                    {
                        let cwd = v.get("cwd").and_then(serde_json::Value::as_str).unwrap_or("/workspace").to_string();
                        drop(active_guard);
                        io.drain_pending();
                        return Ok(cwd);
                    }
                }
                None => {
                    let tail = if err_acc.trim().is_empty() { String::new() } else { format!(": {}", err_acc.trim()) };
                    let hint = if ready_prefix.is_some() { "" } else { " (is runtime installed in image?)" };
                    return Err(OrchError::bad_request(format!("{kind_name} session exited during startup{hint}{tail}")));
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
    pub keychain_isolated: bool,
    /// Set to `true` when the managed process exits (after Stage 1's exit flush completes) so
    /// the periodic checkpoint loop still uploads its final writes at least once even after
    /// `is_service_active(status)` becomes `false`.
    pub exited_uncheckpointed: bool,
}

impl ServiceState {
    pub fn to_info(&self) -> ServiceInfo {
        ServiceInfo {
            name: self.name.clone(), sandbox_id: self.sandbox_id.clone(), command: self.command.clone(),
            workdir: self.workdir.clone(), status: self.status, started_at: self.started_at,
            updated_at: self.updated_at, exit_code: self.exit_code, log_lines: self.logs.len(),
            log_bytes: self.logs.bytes(), ready_matched: self.ready_matched,
            error: self.error.clone(), keychain_isolated: self.keychain_isolated,
        }
    }
}

pub struct ManagedServiceHandle {
    pub state: Arc<Mutex<ServiceState>>,
    pub status_rx: watch::Receiver<ServiceStatus>,
    pub sync_ctrl: Stage1SyncCtrl,
    pub stop_tx: Mutex<Option<tokio::sync::oneshot::Sender<bool>>>,
    pub supervisor_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub encrypted: bool,
}

impl ManagedServiceHandle {
    pub async fn info(&self) -> ServiceInfo { self.state.lock().await.to_info() }

    pub async fn logs(&self, tail: Option<usize>, since_seq: Option<u64>) -> ServiceLogsResponse {
        let st = self.state.lock().await;
        let (entries, next_seq, truncated) = st.logs.snapshot(tail, since_seq);
        ServiceLogsResponse { name: st.name.clone(), sandbox_id: st.sandbox_id.clone(), status: st.status, next_seq, entries, truncated }
    }

    pub async fn flush_encrypted(&self) -> Result<()> {
        if !self.encrypted || !crate::worker::is_service_active(*self.status_rx.borrow()) {
            return Ok(());
        }
        match send_encrypted_ctrl(self.encrypted, &self.sync_ctrl, b'F', "service FLUSH_NOW").await {
            Ok(()) => Ok(()),
            Err(err) => {
                // The service may have exited normally right as we sent FLUSH_NOW; wait briefly
                // for the supervisor task to confirm child.wait() completed (meaning Stage 1 has
                // already executed its final exit flush to disk).
                let mut rx = self.status_rx.clone();
                if tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| !crate::worker::is_service_active(*s))).await.is_ok_and(|r| r.is_ok()) {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
    }
    pub async fn sync_in_encrypted(&self) -> Result<()> {
        if !self.encrypted || !crate::worker::is_service_active(*self.status_rx.borrow()) {
            return Ok(());
        }
        send_encrypted_ctrl(self.encrypted, &self.sync_ctrl, b'S', "service SYNC_IN").await
    }

    pub async fn stop_gracefully(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() { let _ = tx.send(false); }
        if let Some(handle) = self.supervisor_task.lock().await.take() {
            // Exceeds the supervisor's worst-case SIGTERM -> SIGKILL -> encrypted flush wait (31s).
            let wait_secs = if self.encrypted { 36 } else { 14 };
            let _ = tokio::time::timeout(Duration::from_secs(wait_secs), handle).await;
        }
        self.sync_ctrl.close();
    }

    /// Terminates the managed service Stage 1 immediately without graceful exit flush.
    /// Used after `snapshot restore` so encrypted services do not flush stale pre-restore tmpfs
    /// back over the newly restored snapshot.
    pub async fn stop_discarding_state(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() { let _ = tx.send(true); }
        if let Some(handle) = self.supervisor_task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
        }
        self.sync_ctrl.close();
    }
}

pub fn compile_service_ready_regex(ready_regex_raw: Option<&str>) -> Result<Option<Arc<regex::Regex>>> {
    ready_regex_raw.map(str::trim).filter(|s| !s.is_empty()).map(|pat| {
        RegexBuilder::new(pat).size_limit(512 * 1024).build().map(Arc::new)
            .map_err(|e| OrchError::bad_request(format!("invalid ready_regex: {e}")))
    }).transpose()
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_managed_service_supervisor(
    mut child: Child, state: Arc<Mutex<ServiceState>>, initial_status: ServiceStatus,
    compiled_re: Option<Arc<regex::Regex>>, sync_ctrl: Stage1SyncCtrl,
    cgroup_mgr: Option<WorkerCgroupManager>, cgroup_leaf: Option<PathBuf>, encrypted: bool,
) -> ManagedServiceHandle {
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<bool>();
    let (status_tx, status_rx) = watch::channel(initial_status);
    let (state_bg, leaf_bg, ctrl_bg, status_tx_arc) = (Arc::clone(&state), cgroup_leaf.clone(), sync_ctrl.clone(), Arc::new(status_tx));
    let ready_flag = Arc::new(AtomicBool::new(compiled_re.is_none()));

    let spawn_pump = |stream_name: &'static str, reader: Option<Box<dyn AsyncRead + Unpin + Send>>,
                      st: Arc<Mutex<ServiceState>>, re: Option<Arc<regex::Regex>>,
                      rflag: Arc<AtomicBool>, st_tx: Arc<watch::Sender<ServiceStatus>>| {
        tokio::spawn(async move {
            let Some(r) = reader else { return };
            let (mut br, mut buf) = (BufReader::new(r), Vec::with_capacity(2048));
            while let Ok(Some(exceeded)) = read_bounded_line_async(&mut br, &mut buf, MAX_SERVICE_LINE_READ_BYTES).await {
                let mut line = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
                if exceeded { line.push_str("...[truncated]"); }
                let matched = !rflag.load(Ordering::Relaxed) && re.as_ref().is_some_and(|rx| rx.is_match(&line));
                let mut g = st.lock().await;
                g.logs.push(stream_name, line);
                g.updated_at = Utc::now();
                if matched && !g.ready_matched {
                    g.ready_matched = true;
                    rflag.store(true, Ordering::Relaxed);
                    if g.status == ServiceStatus::Starting {
                        g.status = ServiceStatus::Ready;
                        let _ = st_tx.send(ServiceStatus::Ready);
                    }
                }
            }
        })
    };

    let mut out_task = spawn_pump("stdout", stdout.map(|s| Box::new(s) as _), Arc::clone(&state_bg), compiled_re.clone(), Arc::clone(&ready_flag), Arc::clone(&status_tx_arc));
    let mut err_task = spawn_pump("stderr", stderr.map(|s| Box::new(s) as _), Arc::clone(&state_bg), compiled_re, ready_flag, Arc::clone(&status_tx_arc));

    let sup_task = tokio::spawn(async move {
        let mut requested_stop = false;
        let exit_status = tokio::select! {
            res = child.wait() => res.ok(),
            stop_mode = &mut stop_rx => {
                requested_stop = true;
                let discard = stop_mode.unwrap_or(false);
                if discard {
                    // Kill Stage 1 FIRST before killing Stage 2's cgroup so Stage 1 cannot wake up
                    // from `waitpid(stage2)` and flush stale tmpfs back to disk.
                    force_kill_pid(child.id());
                    if let Some(ref lp) = leaf_bg { kill_cgroup_dir(lp); }
                    let _ = child.kill().await;
                    tokio::time::timeout(Duration::from_secs(3), child.wait()).await.ok().and_then(std::result::Result::ok)
                } else {
                    let _ = ctrl_bg.send_cmd(b'T', Duration::from_secs(2)).await;
                    let grace_secs = if encrypted { 15 } else { 3 };
                    match tokio::time::timeout(Duration::from_secs(grace_secs), child.wait()).await {
                        Ok(Ok(st)) => Some(st),
                        _ => {
                            let pid = child.id();
                            let kill_wait = if encrypted { 10 } else { 2 };
                            kill_and_wait_child(&mut child, &ctrl_bg, leaf_bg.as_ref(), pid, b'K', 2, kill_wait).await
                        }
                    }
                }
            }
        };
        for task in [&mut out_task, &mut err_task] {
            if tokio::time::timeout(Duration::from_secs(1), &mut *task).await.is_err() { task.abort(); }
        }
        ctrl_bg.close();
        let final_status = {
            let mut g = state_bg.lock().await;
            let code = exit_status.and_then(|s| s.code());
            g.exit_code = code;
            let st = if requested_stop || code == Some(0) {
                ServiceStatus::Exited
            } else {
                g.error = Some(code.map_or_else(|| "service terminated by signal".into(), |c| format!("service exited with status {c}")));
                ServiceStatus::Failed
            };
            (g.status, g.updated_at) = (st, Utc::now());
            g.exited_uncheckpointed = true;
            st
        };
        let _ = status_tx_arc.send(final_status);
        remove_cgroup_leaf(cgroup_mgr, leaf_bg).await;
    });

    ManagedServiceHandle {
        state, status_rx, sync_ctrl, stop_tx: Mutex::new(Some(stop_tx)),
        supervisor_task: Mutex::new(Some(sup_task)), encrypted,
    }
}

#[cfg(unix)]
pub fn create_sync_ctrl_socketpair() -> Result<(Stage1SyncCtrl, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    if unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds.as_mut_ptr()) } != 0 {
        return Err(OrchError::internal(format!("socketpair for session sync_ctrl failed: {}", std::io::Error::last_os_error())));
    }
    unsafe {
        let _ = libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((Stage1SyncCtrl::from_owned(std::os::fd::OwnedFd::from_raw_fd(fds[0])), std::os::fd::OwnedFd::from_raw_fd(fds[1])))
    }
}

fn attachment_candidates(mgr: &rsandbox::runtime::SandboxManager, rsandbox_id: &str) -> impl Iterator<Item = FsGlobEntry> {
    mgr.fs_glob(rsandbox_id, &FsGlobOptions {
        pattern: "**/*.{png,jpg,jpeg,webp,gif}".into(), base_path: None, include_dirs: false, max_results: 64,
    }).map(|(_, output, _)| output.entries).unwrap_or_default().into_iter()
        .filter(|entry| entry.kind == "file" && entry.size > 0 && entry.size <= MAX_ATTACHED_IMAGE_BYTES as u64)
}

pub(crate) fn snapshot_attachment_digests(
    mgr: &rsandbox::runtime::SandboxManager, rsandbox_id: &str,
) -> HashMap<String, (u64, String)> {
    attachment_candidates(mgr, rsandbox_id).filter_map(|entry| {
        let (_, stat, _) = mgr.fs_stat(rsandbox_id, &entry.path).ok()?;
        Some((entry.path, (stat.size?, stat.sha256?)))
    }).collect()
}

pub fn collect_attached_images(
    mgr: &rsandbox::runtime::SandboxManager, rsandbox_id: &str, before: &HashMap<String, (u64, String)>,
) -> Vec<AttachedImage> {
    let mut attached = Vec::new();
    for entry in attachment_candidates(mgr, rsandbox_id) {
        if attached.len() >= MAX_ATTACHED_IMAGES { break; }
        if let Some((size, sha256)) = before.get(&entry.path)
            && *size == entry.size
            && let Ok((_, stat, _)) = mgr.fs_stat(rsandbox_id, &entry.path)
            && stat.sha256.as_ref() == Some(sha256)
        {
            continue;
        }
        if let Ok((_, read_out, _)) = mgr.fs_read(rsandbox_id, &entry.path, MAX_ATTACHED_IMAGE_BYTES, None, None)
            && read_out.encoding == "base64" && !read_out.truncated
            && let Some(mime) = read_out.mime_type && mime.starts_with("image/")
        {
            attached.push(AttachedImage { path: entry.path, mime_type: mime, data_base64: read_out.content, size_bytes: read_out.size });
        }
    }
    attached
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unresponsive_session_stdin_respects_deadline() {
        let mut child = tokio::process::Command::new("sleep")
            .arg("10").stdin(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let write = write_stdin_all(child.stdin.as_mut().unwrap(), &[0; 256 * 1024], deadline);
        let err = tokio::time::timeout(Duration::from_secs(2), write).await.unwrap().unwrap_err();
        child.kill().await.unwrap();
        assert_eq!(err.code, crate::error::OrchErrorCode::Timeout);
    }

    #[test]
    fn ring_log_buffer_incremental_cursor_has_zero_gaps() {
        let mut ring = RingLogBuffer::default();
        let (e0, c0, t0) = ring.snapshot(Some(10), None);
        assert!(e0.is_empty());
        assert_eq!(c0, 0);
        assert!(!t0);

        ring.push("stdout", "line1".into());
        ring.push("stdout", "line2".into());
        ring.push("stderr", "line3".into());
        let (e1, c1, t1) = ring.snapshot(Some(10), Some(c0));
        assert_eq!(e1.len(), 3);
        assert_eq!(e1[0].seq, 1);
        assert_eq!(e1[2].seq, 3);
        assert_eq!(c1, 3);
        assert!(!t1);

        ring.push("stdout", "line4".into());
        let (e2, c2, t2) = ring.snapshot(Some(10), Some(c1));
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].seq, 4);
        assert_eq!(e2[0].line, "line4");
        assert_eq!(c2, 4);
        assert!(!t2);

        let (e3, c3, t3) = ring.snapshot(Some(10), Some(c2));
        assert!(e3.is_empty());
        assert_eq!(c3, 4);
        assert!(!t3);
    }
}
