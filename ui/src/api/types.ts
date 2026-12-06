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
  | 'warm_pooled'
  | 'created'
  | 'provisioning'
  | 'running'
  | 'hibernating'
  | 'hibernated'
  | 'stopping'
  | 'stopped'
  | 'migrating'
  | 'terminating'
  | 'terminated'
  | 'failed';

export interface UiBootstrapResponse {
  version: string;
  auth_required: boolean;
  ha_mode: string;
  store_configured: boolean;
  metrics_enabled: boolean;
  mcp_exposed: boolean;
}

export interface ReadinessResponse {
  ok: boolean;
  ha_mode: string;
  controller_id: string;
  is_reconcile_leader: boolean;
  active_controllers: number;
}

export interface MetricsSnapshot {
  nodes_total: number;
  nodes_ready: number;
  sandboxes_total: number;
  sandboxes_running: number;
  sandboxes_hibernated: number;
  sandboxes_warm_pooled: number;
  singleflight_coalesced_total: number;
  warm_pool_claims_total: number;
  auto_hibernations_total: number;
  sandbox_types_total: number;
  mcp_tool_calls_total: number;
  mcp_tool_errors_total: number;
  max_running_sandboxes?: number;
  rate_limited_rejections_total: number;
  controller_id?: string;
  ha_mode: string;
  is_reconcile_leader: boolean;
  active_controllers: number;
}

export interface AuditEventView {
  id?: number;
  timestamp: string;
  controller?: string;
  kind: string;
  sandbox_id?: string;
  node_id?: string;
  detail: string;
}

export interface AuditListResponse {
  events: AuditEventView[];
  has_more: boolean;
}

export interface VolumeMountRequest {
  name: string;
  kind: VolumeKind;
  source: string;
  target?: string;
  mode?: MountAccessMode;
  allow_exec?: boolean;
  plaintext?: boolean;
}

export interface ResourceLimits {
  timeout_ms: number;
  max_output_bytes: number;
  max_file_size_bytes: number;
  max_open_files: number;
  memory_limit_bytes?: number | null;
  storage_quota_bytes: number;
  memory_high_bytes?: number | null;
  memory_swap_max_bytes?: number | null;
  address_space_limit_bytes?: number | null;
  cpu_quota_us?: number | null;
  cpu_period_us: number;
  cpu_weight?: number | null;
  pids_max?: number | null;
  cgroup_mode: CgroupMode;
}

export interface SandboxProfile {
  name: string;
  image: string;
  writable_rootfs: boolean;
  storage_driver: StorageDriverKind;
  allow_cmds?: string[] | null;
  network_policy: NetworkPolicy;
  bind_cli_net: string[];
  max_net_mb: number;
  allow_private_net: boolean;
  limits: ResourceLimits;
  encrypted: boolean;
  key_ref?: string | null;
  sync_strategy: SyncStrategy;
  checkpoint_interval_secs: number;
  idle_ttl_secs: number;
  min_warm_pool: number;
  env: Record<string, string>;
  default_mounts: VolumeMountRequest[];
  node_selector: Record<string, string>;
  updated_at?: string;
}

export interface SandboxToolSpec {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  binding: Record<string, unknown>;
}

export interface SandboxType {
  name: string;
  description: string;
  profile: string;
  session_mode: TypeSessionMode;
  default_mounts: VolumeMountRequest[];
  tools: SandboxToolSpec[];
  updated_at?: string;
}

export interface ShutdownSandboxRequest {
  mode: ShutdownMode;
  grace_ms?: number;
  keep_remote?: boolean;
}

export interface SandboxInstance {
  id: string;
  name?: string | null;
  profile: string;
  sandbox_type?: string | null;
  state: SandboxState;
  rsandbox_id?: string | null;
  assigned_node?: string | null;
  last_node?: string | null;
  lease_epoch: number;
  sync_revision?: number | null;
  encrypted: boolean;
  sync_strategy: SyncStrategy;
  idle_ttl_secs: number;
  mounts: VolumeMountRequest[];
  env: Record<string, string>;
  node_selector: Record<string, string>;
  created_at: string;
  updated_at: string;
  last_active_at: string;
  last_error?: string | null;
  image_digest?: string | null;
  profile_updated_at?: string | null;
  pending_shutdown?: ShutdownSandboxRequest | null;
  is_warm_provisioning?: boolean;
}

export interface CreateSandboxRequest {
  profile?: string;
  sandbox_type?: string;
  name?: string;
  mounts?: VolumeMountRequest[];
  env?: Record<string, string>;
  idle_ttl_secs?: number;
  auto_start?: boolean;
  node_selector?: Record<string, string>;
  require_linux_exec?: boolean;
}

export interface NodeCapabilities {
  worker_protocol: number;
  os: string;
  arch: string;
  linux_namespaces: boolean;
  rootless_overlay: boolean;
  cgroup_v2: boolean;
  cgroup_controllers: string[];
}

export interface NodeRecord {
  node_id: string;
  rpc_url: string;
  direct_url?: string | null;
  state: NodeState;
  capabilities: NodeCapabilities;
  max_sandboxes: number;
  active_sandboxes: number;
  cache_used_bytes: number;
  cache_budget_bytes: number;
  labels: Record<string, string>;
  images: string[];
  image_digests: Record<string, string>;
  cached_sandboxes: string[];
  cached_datasets: string[];
  registered_at: string;
  last_heartbeat_at: string;
}

export interface ImageManifest {
  name: string;
  created_at: string;
  arch: string;
  digest?: string | null;
  source: string;
  file_count: number;
  total_bytes: number;
  oci_reference?: string | null;
  oci_digest?: string | null;
  oci_platform?: string | null;
  default_env?: Record<string, string>;
  oci_workdir?: string | null;
}

export interface PullImageRequest {
  reference: string;
  name?: string;
  platform?: string;
  username?: string;
  password?: string;
  registry_token?: string;
  insecure_http?: boolean;
  max_unpacked_mb?: number;
  use_blob_cache?: boolean;
  force?: boolean;
}

export type ImagePullStreamEvent =
  | {
      stage: 'resolving';
      reference: string;
      local_name: string;
      platform: string;
    }
  | {
      stage: 'manifest_resolved';
      digest: string;
      layer_count: number;
      cached_layers: number;
      to_download_layers: number;
    }
  | {
      stage: 'layer';
      index: number;
      total: number;
      digest: string;
      status: 'cached' | 'downloading' | 'downloaded' | 'unpacking' | 'unpacked' | string;
    }
  | {
      stage: 'publishing';
      local_name: string;
      file_count: number;
      total_bytes: number;
    }
  | {
      stage: 'completed';
      manifest: ImageManifest;
    }
  | {
      stage: 'error';
      code: string;
      message: string;
    };

export interface SnapshotMeta {
  name: string;
  created_at: string;
  file_count: number;
  total_bytes: number;
}

export interface SandboxNetEventRecord {
  timestamp: string;
  policy: string;
  caller_cli: string;
  target: string;
  allowed: boolean;
  reason?: string | null;
}

export interface PtyTicketResponse {
  ticket: string;
  sandbox_id: string;
  node_id: string;
  lease_epoch: number;
  expires_at: string;
  ws_path: string;
  direct_ws_url?: string | null;
}

export interface McpToolDef {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpRpcOutcome {
  endpoint: string;
  method: string;
  latencyMs: number;
  requestId?: string;
  raw: Record<string, unknown>;
  result?: Record<string, unknown>;
  rpcError?: { code: number; message: string; data?: unknown };
}

export interface ExecRequest {
  command: string[];
  workdir?: string;
  env?: Record<string, string>;
  stdin?: string;
  timeout_ms?: number;
  max_output_bytes?: number;
  auto_wake?: boolean;
  extra_mounts?: VolumeMountRequest[];
}

export interface ExecResourceUsage {
  cgroup_enforced: boolean;
  controllers?: string[];
  cpu_usage_us?: number;
  cpu_throttled_us?: number;
  cpu_nr_throttled?: number;
  memory_peak_bytes?: number;
  oom_killed: boolean;
  pids_peak?: number;
  pids_rejected?: number;
}

export type ExecStreamEvent =
  | {
      event: 'started';
      exec_id: string;
      sandbox_id: string;
      node_id: string;
      lease_epoch: number;
    }
  | { event: 'stdout'; data: string }
  | { event: 'stderr'; data: string }
  | {
      event: 'exit';
      exec_id: string;
      exit_code: number | null;
      signal: number | null;
      timed_out: boolean;
      oom_killed?: boolean;
      duration_ms: number;
      sync_revision?: number | null;
      resource_usage?: ExecResourceUsage | null;
    }
  | { event: 'error'; code: string; message: string };

export interface ActiveExecInfo {
  exec_id: string;
  sandbox_id: string;
  command: string[];
  started_at: string;
}

export interface FsEntryInfo {
  name: string;
  path: string;
  kind: 'file' | 'dir' | 'symlink' | string;
  size: number;
  mode: string;
}

export interface FsReadOutput {
  path: string;
  size: number;
  truncated: boolean;
  encoding: 'utf-8' | 'base64' | string;
  total_lines?: number;
  start_line?: number;
  end_line?: number;
  content: string;
}

export interface FsWriteOutput {
  path: string;
  bytes_written: number;
  mode: string;
}

export interface DbColumnInfo {
  name: string;
  col_type: string;
  notnull: boolean;
  default_value: string | null;
  pk: number;
}

export interface DbTableInfo {
  name: string;
  kind: string;
  sql: string;
  columns: DbColumnInfo[];
  indexes: string[];
}

export interface DbSchemaOutput {
  db_path: string;
  exists: boolean;
  tables: DbTableInfo[];
}

export interface DbQueryOutput {
  db_path: string;
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  truncated: boolean;
}

export interface DbExecOutput {
  db_path: string;
  changes: number;
  last_insert_rowid: number;
  statements_executed: number;
  db_size_bytes: number;
}

export interface KeychainMeta {
  key: string;
  updated_at: string;
}

export interface KeychainEntry {
  key: string;
  value: string;
  updated_at: string;
}

export interface LeaseTicketResponse {
  sandbox_id: string;
  node_id: string;
  lease_epoch: number;
  worker_direct_url: string;
  ticket: string;
  expires_at: string;
}

export interface ApiErrorEnvelope {
  ok: false;
  error: {
    code: string;
    message: string;
  };
}
