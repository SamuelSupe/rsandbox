export interface LeaseTicket {
  sandbox_id: string;
  node_id: string;
  lease_epoch: number;
  worker_direct_url: string;
  ticket: string;
  expires_at: string;
}

export interface SandboxInstance {
  id: string;
  name?: string;
  profile: string;
  sandbox_type?: string;
  state: string;
  assigned_node?: string;
  lease_epoch: number;
  sync_revision?: number;
  encrypted: boolean;
  forked_from?: string;
  forked_from_snapshot?: string;
  [key: string]: unknown;
}

export interface CreateSandboxOptions {
  profile?: string;
  sandbox_type?: string;
  name?: string;
  env?: Record<string, string>;
  mounts?: Array<Record<string, unknown>>;
  idle_ttl_secs?: number;
  auto_start?: boolean;
  require_linux_exec?: boolean;
  idempotencyKey?: string;
  autoHibernate?: boolean;
  autoDestroy?: boolean;
}

export interface ForkSandboxOptions {
  name?: string;
  from_snapshot?: string;
  profile?: string;
  sandbox_type?: string;
  start?: boolean;
  copy_keychain?: boolean;
  env?: Record<string, string>;
  idle_ttl_secs?: number;
  require_linux_exec?: boolean;
  idempotencyKey?: string;
}

export interface ExecOptions {
  workdir?: string;
  env?: Record<string, string>;
  stdin?: string;
  timeout_ms?: number;
  max_output_bytes?: number;
  auto_wake?: boolean;
  signal?: AbortSignal;
}

export interface ExecResponse {
  sandbox_id: string;
  exec_id: string;
  node_id: string;
  lease_epoch: number;
  exit_code: number | null;
  signal: number | null;
  timed_out: boolean;
  oom_killed?: boolean;
  duration_ms: number;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  sync_revision?: number;
  resource_usage?: Record<string, unknown>;
}

export type ExecStreamEvent =
  | { event: "started"; exec_id: string; sandbox_id: string; node_id: string; lease_epoch: number }
  | { event: "stdout"; data: string }
  | { event: "stderr"; data: string }
  | {
      event: "exit";
      exec_id: string;
      exit_code: number | null;
      signal: number | null;
      timed_out: boolean;
      oom_killed?: boolean;
      duration_ms: number;
      sync_revision?: number;
    }
  | { event: "error"; code: string; message: string };

export interface FsReadResponse {
  path: string;
  size_bytes: number;
  size?: number;
  truncated: boolean;
  encoding: "utf-8" | "base64" | string;
  content: string;
  mime_type?: string;
}

export interface FsListEntry {
  path: string;
  name?: string;
  kind: string;
  size?: number;
  mode_octal?: string;
  modified_at?: string;
  [key: string]: unknown;
}

export interface ActiveExecInfo {
  exec_id: string;
  sandbox_id: string;
  command: string[];
  workdir: string;
  started_at: string;
  [key: string]: unknown;
}

export interface SearchReplaceEdit {
  old_string: string;
  new_string: string;
  replace_all?: boolean;
  expected_occurrences?: number;
}

export interface FsPatchOptions {
  edits?: SearchReplaceEdit[];
  diff?: string;
  dry_run?: boolean;
  auto_wake?: boolean;
}

export interface FsPatchResponse {
  path: string;
  applied: boolean;
  dry_run: boolean;
  hunks_applied: number;
  replacements: number;
  bytes_before: number;
  bytes_after: number;
  lines_added: number;
  lines_removed: number;
  diff_preview: string;
}

export interface FsGlobEntry {
  path: string;
  kind: string;
  size: number;
}

export interface FsGlobResponse {
  base_path: string;
  pattern: string;
  entries: FsGlobEntry[];
  truncated: boolean;
}

export interface FsGrepMatch {
  path: string;
  line: number;
  column: number;
  text: string;
  context_before?: string[];
  context_after?: string[];
}

export interface FsGrepResponse {
  base_path: string;
  pattern: string;
  matches: FsGrepMatch[];
  files_scanned: number;
  bytes_scanned: number;
  truncated: boolean;
}

export type SessionKind = "shell" | "python" | "node";

export interface SessionInfo {
  session_id: string;
  sandbox_id: string;
  kind: SessionKind;
  status: "running" | "busy" | "exited" | "failed";
  cwd: string;
  exec_count: number;
  idle_timeout_secs: number;
  created_at: string;
  last_active_at: string;
  exit_code?: number;
  error?: string;
}

export interface AttachedImage {
  path: string;
  mime_type: string;
  data_base64: string;
  size_bytes: number;
}

export interface SessionExecResponse {
  session_id: string;
  sandbox_id: string;
  exit_code: number;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  timed_out: boolean;
  cwd: string;
  duration_ms: number;
  attached_images?: AttachedImage[];
}

export type SessionStreamEvent =
  | { event: "started"; session_id: string; sandbox_id: string }
  | { event: "stdout"; data: string }
  | { event: "stderr"; data: string }
  | {
      event: "exit";
      session_id: string;
      exit_code: number;
      timed_out: boolean;
      cwd: string;
      duration_ms: number;
      attached_images?: AttachedImage[];
    }
  | { event: "error"; code: string; message: string };

export interface ServiceInfo {
  name: string;
  sandbox_id: string;
  command: string[];
  workdir: string;
  status: "starting" | "ready" | "running" | "exited" | "failed";
  started_at: string;
  updated_at: string;
  exit_code?: number;
  log_lines: number;
  log_bytes: number;
  ready_matched: boolean;
  error?: string;
}

export interface ServiceLogEntry {
  seq: number;
  timestamp: string;
  stream: string;
  line: string;
}

export interface ServiceLogsResponse {
  name: string;
  sandbox_id: string;
  status: string;
  next_seq: number;
  entries: ServiceLogEntry[];
  truncated: boolean;
}

export interface SandboxTypePreset {
  id: string;
  title: string;
  summary: string;
  template: Record<string, unknown>;
}
