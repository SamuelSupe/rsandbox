export type SyncStrategy = 'write_back' | 'write_through';
export type VolumeKind = 'object_store_ro' | 'object_store_rw' | 'host_path';
export type MountAccessMode = 'ro' | 'rw';
export type StorageDriverKind = 'auto' | 'overlay' | 'vfs';
export type NetworkPolicy = 'isolated' | 'cli_bound' | 'host';
export type CgroupMode = 'auto' | 'required' | 'off';
export type ShutdownMode = 'hibernate' | 'stop' | 'destroy';
export type TypeSessionMode = 'stateful' | 'ephemeral';
export type NodeState = 'ready' | 'draining' | 'offline';
export type SandboxState =
  | 'warm_pooled' | 'created' | 'provisioning' | 'running' | 'hibernating'
  | 'hibernated' | 'stopping' | 'stopped' | 'migrating' | 'terminating' | 'terminated' | 'failed';
export type SessionKind = 'shell' | 'python' | 'node';
export type SessionStatus = 'running' | 'busy' | 'exited' | 'failed';
export type ServiceStatus = 'starting' | 'ready' | 'running' | 'exited' | 'failed';

export type ConsoleRole = 'admin' | 'viewer';
export type AuthMethod = 'oidc' | 'api_token' | 'mcp_token' | 'none';
export interface OidcBootstrapInfo {
  enabled: boolean;
  display_name: string;
  login_path: string;
}
export interface AuthUserInfo {
  subject: string;
  email?: string | null;
  name?: string | null;
  role: ConsoleRole;
  auth_method: AuthMethod;
}
export interface AuthMeResponse {
  authenticated: boolean;
  user?: AuthUserInfo | null;
}
export interface LogoutResponse {
  ok: boolean;
  logout_redirect_url?: string | null;
}
export interface UiBootstrapResponse {
  version: string; auth_required: boolean; token_login_enabled: boolean;
  oidc?: OidcBootstrapInfo | null;
  ha_mode: string; store_configured: boolean; metrics_enabled: boolean; mcp_exposed: boolean;
}
export interface ReadinessResponse {
  ok: boolean; ha_mode: string; controller_id: string;
  is_reconcile_leader: boolean; active_controllers: number;
}
export interface MetricsSnapshot {
  nodes_total: number; nodes_ready: number; sandboxes_total: number;
  sandboxes_running: number; sandboxes_hibernated: number; sandboxes_warm_pooled: number;
  singleflight_coalesced_total: number; warm_pool_claims_total: number; auto_hibernations_total: number;
  sandbox_types_total: number; mcp_tool_calls_total: number; mcp_tool_errors_total: number;
  max_running_sandboxes?: number; rate_limited_rejections_total: number;
  controller_id?: string; ha_mode: string; is_reconcile_leader: boolean; active_controllers: number;
}
export type AuditOutcome = "success" | "failure" | "unknown";
export interface AuditEventView {
  id?: number; timestamp: string; controller?: string; kind: string; actor?: string | null; outcome?: AuditOutcome;
  sandbox_id?: string; node_id?: string; detail: string;
}
export interface AuditListResponse { events: AuditEventView[]; has_more: boolean; }
export interface VolumeMountRequest {
  name: string; kind: VolumeKind; source: string; target?: string;
  mode?: MountAccessMode; allow_exec?: boolean; plaintext?: boolean;
}
export interface ResourceLimits {
  timeout_ms: number; max_output_bytes: number; max_file_size_bytes: number; max_open_files: number;
  memory_limit_bytes?: number | null; storage_quota_bytes: number;
  memory_high_bytes?: number | null; memory_swap_max_bytes?: number | null; address_space_limit_bytes?: number | null;
  cpu_quota_us?: number | null; cpu_period_us: number; cpu_weight?: number | null;
  pids_max?: number | null; cgroup_mode: CgroupMode;
}
export interface SandboxProfile {
  name: string; image: string; writable_rootfs: boolean; storage_driver: StorageDriverKind;
  allow_cmds?: string[] | null; network_policy: NetworkPolicy; bind_cli_net: string[];
  max_net_mb: number; allow_private_net: boolean; limits: ResourceLimits;
  encrypted: boolean; key_ref?: string | null; sync_strategy: SyncStrategy;
  checkpoint_interval_secs: number; idle_ttl_secs: number; min_warm_pool: number;
  env: Record<string, string>; default_mounts: VolumeMountRequest[];
  node_selector: Record<string, string>; updated_at?: string;
}
export interface SandboxToolSpec {
  name: string; description: string; input_schema: Record<string, unknown>; binding: Record<string, unknown>;
}
export interface SandboxType {
  name: string; description: string; profile: string; session_mode: TypeSessionMode;
  default_mounts: VolumeMountRequest[]; tools: SandboxToolSpec[]; updated_at?: string;
}
export interface ShutdownSandboxRequest { mode: ShutdownMode; grace_ms?: number; keep_remote?: boolean; }
export interface SandboxInstance {
  id: string; name?: string | null; profile: string; sandbox_type?: string | null; state: SandboxState;
  rsandbox_id?: string | null; assigned_node?: string | null; last_node?: string | null;
  lease_epoch: number; sync_revision?: number | null; encrypted: boolean; sync_strategy: SyncStrategy;
  idle_ttl_secs: number; mounts: VolumeMountRequest[]; env: Record<string, string>;
  node_selector: Record<string, string>; created_at: string; updated_at: string; last_active_at: string;
  last_error?: string | null; image_digest?: string | null; profile_updated_at?: string | null;
  pending_shutdown?: ShutdownSandboxRequest | null; is_warm_provisioning?: boolean;
  forked_from?: string | null; forked_from_snapshot?: string | null;
  has_vault_keychain?: boolean;
}
export interface ForkSandboxRequest {
  name?: string; from_snapshot?: string; profile?: string; sandbox_type?: string;
  start?: boolean; copy_keychain?: boolean; idle_ttl_secs?: number; require_linux_exec?: boolean;
}
export interface SandboxTypePreset { id: string; title: string; summary: string; template: SandboxType; }
export interface CreateSandboxRequest {
  profile?: string; sandbox_type?: string; name?: string; mounts?: VolumeMountRequest[];
  env?: Record<string, string>; idle_ttl_secs?: number; auto_start?: boolean;
  node_selector?: Record<string, string>; require_linux_exec?: boolean;
}
export interface NodeCapabilities {
  worker_protocol: number; os: string; arch: string; linux_namespaces: boolean;
  rootless_overlay: boolean; cgroup_v2: boolean; cgroup_controllers: string[];
}
export interface NodeRecord {
  node_id: string; rpc_url: string; direct_url?: string | null; state: NodeState; cordoned?: boolean;
  capabilities: NodeCapabilities; max_sandboxes: number; active_sandboxes: number;
  cache_used_bytes: number; cache_budget_bytes: number; labels: Record<string, string>;
  images: string[]; image_digests: Record<string, string>; cached_sandboxes: string[];
  cached_datasets: string[]; registered_at: string; last_heartbeat_at: string;
}
export interface ImageManifest {
  name: string; created_at: string; arch: string; digest?: string | null; source: string;
  file_count: number; total_bytes: number; oci_reference?: string | null;
  oci_digest?: string | null; oci_platform?: string | null;
  default_env?: Record<string, string>; oci_workdir?: string | null;
}
export interface PullImageRequest {
  reference: string; name?: string; platform?: string; username?: string; password?: string;
  registry_token?: string; insecure_http?: boolean; max_unpacked_mb?: number;
  use_blob_cache?: boolean; force?: boolean;
}
export type ImagePullStreamEvent =
  | { stage: 'resolving'; reference: string; local_name: string; platform: string }
  | { stage: 'manifest_resolved'; digest: string; layer_count: number; cached_layers: number; to_download_layers: number }
  | { stage: 'layer'; index: number; total: number; digest: string; status: 'cached' | 'downloading' | 'downloaded' | 'unpacking' | 'unpacked' | string }
  | { stage: 'publishing'; local_name: string; file_count: number; total_bytes: number }
  | { stage: 'completed'; manifest: ImageManifest }
  | { stage: 'error'; code: string; message: string };

export interface SnapshotMeta { name: string; created_at: string; file_count: number; total_bytes: number; }
export interface SandboxNetEventRecord {
  timestamp: string; policy: string; caller_cli: string; target: string; allowed: boolean; reason?: string | null;
}
export interface PtyTicketResponse {
  ticket: string; sandbox_id: string; node_id: string; lease_epoch: number;
  expires_at: string; ws_path: string; direct_ws_url?: string | null;
}
export interface McpToolDef { name: string; description?: string; inputSchema?: Record<string, unknown>; }
export interface McpRpcOutcome {
  endpoint: string; method: string; latencyMs: number; requestId?: string;
  raw: Record<string, unknown>; result?: Record<string, unknown>;
  rpcError?: { code: number; message: string; data?: unknown };
}
export interface ExecRequest {
  command: string[]; workdir?: string; env?: Record<string, string>; stdin?: string;
  timeout_ms?: number; max_output_bytes?: number; auto_wake?: boolean; extra_mounts?: VolumeMountRequest[];
  keychain_keys?: string[];
}
export interface ExecResourceUsage {
  cgroup_enforced: boolean; controllers?: string[]; cpu_usage_us?: number; cpu_throttled_us?: number;
  cpu_nr_throttled?: number; memory_peak_bytes?: number; oom_killed: boolean; pids_peak?: number; pids_rejected?: number;
}
export type ExecStreamEvent =
  | { event: 'started'; exec_id: string; sandbox_id: string; node_id: string; lease_epoch: number }
  | { event: 'stdout'; data: string }
  | { event: 'stderr'; data: string }
  | { event: 'exit'; exec_id: string; exit_code: number | null; signal: number | null; timed_out: boolean; oom_killed?: boolean; duration_ms: number; sync_revision?: number | null; resource_usage?: ExecResourceUsage | null }
  | { event: 'error'; code: string; message: string };

export interface ActiveExecInfo { exec_id: string; sandbox_id: string; command: string[]; started_at: string; }
export interface FsEntryInfo { name: string; path: string; kind: 'file' | 'dir' | 'symlink' | string; size: number; mode: string; }
export interface FsReadOutput {
  path: string; size: number; size_bytes?: number; truncated: boolean; encoding: 'utf-8' | 'base64' | string;
  mime_type?: string | null; total_lines?: number; start_line?: number; end_line?: number; content: string;
}
export interface FsPatchEdit { old_string: string; new_string: string; replace_all?: boolean; expected_occurrences?: number; }
export interface FsPatchRequest {
  path: string; mode: 'search_replace' | 'unified_diff'; edits?: FsPatchEdit[];
  diff?: string; dry_run?: boolean; auto_wake?: boolean;
}
export interface FsPatchOutput {
  path: string; applied: boolean; dry_run: boolean; hunks_applied: number; replacements: number;
  bytes_before: number; bytes_after: number; lines_added: number; lines_removed: number; diff_preview: string;
}
export interface FsGlobEntry { path: string; kind: string; size: number; }
export interface FsGlobOutput { base_path: string; pattern: string; entries: FsGlobEntry[]; truncated: boolean; }
export interface FsGrepMatch {
  path: string; line: number; column: number; text: string; context_before?: string[]; context_after?: string[];
}
export interface FsGrepOutput {
  base_path: string; pattern: string; matches: FsGrepMatch[]; files_scanned: number; bytes_scanned: number; truncated: boolean;
}
export interface SessionInfo {
  session_id: string; sandbox_id: string; kind: SessionKind; status: SessionStatus; cwd: string;
  exec_count: number; idle_timeout_secs: number; created_at: string; last_active_at: string;
  exit_code?: number | null; error?: string | null; keychain_isolated?: boolean;
}
export interface AttachedImage { path: string; mime_type: string; data_base64: string; size_bytes: number; }
export interface SessionExecResponse {
  session_id: string; sandbox_id: string; exit_code: number; stdout: string; stderr: string;
  stdout_truncated: boolean; stderr_truncated: boolean; timed_out: boolean; cwd: string;
  duration_ms: number; attached_images?: AttachedImage[];
}
export interface ServiceInfo {
  name: string; sandbox_id: string; command: string[]; workdir: string; status: ServiceStatus;
  started_at: string; updated_at: string; exit_code?: number | null; log_lines: number;
  log_bytes: number; ready_matched: boolean; error?: string | null; keychain_isolated?: boolean;
}
export interface ServiceLogEntry { seq: number; timestamp: string; stream: string; line: string; }
export interface ServiceLogsResponse {
  name: string; sandbox_id: string; status: ServiceStatus; next_seq: number; entries: ServiceLogEntry[]; truncated: boolean;
}
export interface McpResourceItem { uri: string; name: string; description?: string; mimeType?: string; size?: number; }
export interface McpResourceTemplate { uriTemplate: string; name: string; description?: string; mimeType?: string; }
export interface FsWriteOutput { path: string; bytes_written: number; mode: string; }
export interface DbColumnInfo { name: string; col_type: string; notnull: boolean; default_value: string | null; pk: number; }
export interface DbTableInfo { name: string; kind: string; sql: string; columns: DbColumnInfo[]; indexes: string[]; }
export interface DbSchemaOutput { db_path: string; exists: boolean; tables: DbTableInfo[]; }
export interface DbQueryOutput { db_path: string; columns: string[]; rows: Record<string, unknown>[]; row_count: number; truncated: boolean; }
export interface DbExecOutput { db_path: string; changes: number; last_insert_rowid: number; statements_executed: number; db_size_bytes: number; }
export type KeychainValueSource = 'literal' | 'vault';
export interface KeychainMeta { key: string; updated_at: string; source?: KeychainValueSource; }
export interface KeychainEntry { key: string; value: string; updated_at: string; source?: KeychainValueSource; vault_ref?: string | null; }
export type KeychainSetPayload = string | { value?: string; vault_ref?: string };
export interface LeaseTicketResponse {
  sandbox_id: string; node_id: string; lease_epoch: number; worker_direct_url: string; ticket: string; expires_at: string;
  has_vault_keychain?: boolean;
}
export interface ApiErrorEnvelope { ok: false; error: { code: string; message: string }; }
