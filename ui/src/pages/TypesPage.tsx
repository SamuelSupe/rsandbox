import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Code2,
  Edit3,
  ListChecks,
  Play,
  Plug,
  Plus,
  RefreshCw,
  Sparkles,
  Terminal,
  Trash2,
  Wrench,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../api/client';
import type {
  SandboxProfile,
  SandboxToolSpec,
  SandboxType,
  SandboxTypePreset,
  TypeSessionMode,
} from '../api/types';
import { useI18n } from '../state/i18n';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';
import { ConfirmModal, SlideOver } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { MountsEditor, cleanVolumeMounts } from '../components/MountsEditor';
import { McpPlayground } from '../components/McpPlayground';
import { formatRelativeTime } from '../utils/format';
import { formatKvLines, parseKvLines } from '../utils/kv';

interface ArgSpecDraft {
  kind: 'literal' | 'param' | 'flag_if_true' | 'keychain';
  value?: string;
  name?: string;
  flag?: string;
  key?: string;
}

function parseCsvList(text: string): string[] {
  return text
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildWorkspacePreset(profileName: string, includeSqlite: boolean): SandboxType {
  const tools: SandboxToolSpec[] = [
    {
      name: 'fs_list',
      description: 'List files and directories inside /workspace',
      input_schema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Optional relative path inside /workspace' },
        },
        additionalProperties: false,
      },
      binding: {
        kind: 'fs_list',
        base_dir: '/workspace',
        path_template: '/workspace/{{path}}',
        allow_subpaths: true,
      },
    },
    {
      name: 'fs_read',
      description: 'Read a UTF-8 file inside /workspace',
      input_schema: {
        type: 'object',
        properties: { path: { type: 'string', minLength: 1 } },
        required: ['path'],
        additionalProperties: false,
      },
      binding: {
        kind: 'fs_read',
        base_dir: '/workspace',
        path_template: '/workspace/{{path}}',
        max_bytes: 4 * 1024 * 1024,
        allow_subpaths: true,
      },
    },
    {
      name: 'fs_write',
      description: 'Write or append a file inside /workspace',
      input_schema: {
        type: 'object',
        properties: {
          path: { type: 'string', minLength: 1 },
          content: { type: 'string' },
          append: { type: 'boolean' },
        },
        required: ['path', 'content'],
        additionalProperties: false,
      },
      binding: {
        kind: 'fs_write',
        base_dir: '/workspace',
        path_template: '/workspace/{{path}}',
        content_param: 'content',
        append: false,
        append_param: 'append',
        allow_subpaths: true,
      },
    },
  ];
  if (includeSqlite) {
    tools.push(
      {
        name: 'sqlite_schema',
        description: 'Inspect SQLite tables and columns',
        input_schema: { type: 'object', properties: {}, additionalProperties: false },
        binding: { kind: 'sqlite_schema', db_path: '/workspace/data.db' },
      },
      {
        name: 'sqlite_query',
        description: 'Execute strictly read-only SQLite SELECT query',
        input_schema: {
          type: 'object',
          properties: {
            sql: { type: 'string', minLength: 1 },
            params: {},
          },
          required: ['sql'],
          additionalProperties: false,
        },
        binding: {
          kind: 'sqlite_query',
          db_path: '/workspace/data.db',
          sql_param: 'sql',
          params_param: 'params',
          max_rows: 200,
          timeout_ms: 10000,
        },
      },
    );
  }
  return {
    name: includeSqlite ? 'workspace-sql' : 'workspace-files',
    description: includeSqlite
      ? 'Standard /workspace file + SQLite read-only MCP sandbox'
      : 'Standard /workspace file MCP sandbox',
    profile: profileName,
    session_mode: 'stateful',
    default_mounts: [],
    tools,
  };
}

function makeToolTemplate(kind: string): SandboxToolSpec {
  switch (kind) {
    case 'exec_argv':
      return {
        name: 'run_cmd',
        description: 'Run a shell-injection-immune command via discrete argv',
        input_schema: {
          type: 'object',
          properties: {
            arg: { type: 'string', description: 'Argument passed safely to executable' },
          },
          required: ['arg'],
          additionalProperties: false,
        },
        binding: {
          kind: 'exec_argv',
          executable: '/bin/echo',
          args: [{ kind: 'param', name: 'arg' }],
          workdir: '/workspace',
          keychain_env: {},
        },
      };
    case 'fs_read':
      return {
        name: 'read_file',
        description: 'Read a file beneath /workspace',
        input_schema: {
          type: 'object',
          properties: { path: { type: 'string', minLength: 1 } },
          required: ['path'],
          additionalProperties: false,
        },
        binding: {
          kind: 'fs_read',
          base_dir: '/workspace',
          path_template: '/workspace/{{path}}',
          max_bytes: 4 * 1024 * 1024,
          allow_subpaths: true,
          multimodal: true,
        },
      };
    case 'fs_write':
      return {
        name: 'write_file',
        description: 'Write content to a file beneath /workspace',
        input_schema: {
          type: 'object',
          properties: {
            path: { type: 'string', minLength: 1 },
            content: { type: 'string' },
            encoding: { type: 'string', enum: ['utf-8', 'base64'] },
          },
          required: ['path', 'content'],
          additionalProperties: false,
        },
        binding: {
          kind: 'fs_write',
          base_dir: '/workspace',
          path_template: '/workspace/{{path}}',
          content_param: 'content',
          encoding_param: 'encoding',
          allow_subpaths: true,
        },
      };
    case 'fs_patch':
      return {
        name: 'fs_patch',
        description: 'Atomically patch a UTF-8 file in /workspace',
        input_schema: {
          type: 'object',
          properties: {
            path: { type: 'string', minLength: 1 },
            mode: { type: 'string', enum: ['search_replace', 'unified_diff'] },
            edits: { type: 'array' },
            diff: { type: 'string' },
            dry_run: { type: 'boolean' },
          },
          required: ['path'],
          additionalProperties: false,
        },
        binding: {
          kind: 'fs_patch',
          base_dir: '/workspace',
          path_template: '/workspace/{{path}}',
          allow_subpaths: true,
        },
      };
    case 'fs_grep':
      return {
        name: 'fs_grep',
        description: 'Search regex or literal patterns across /workspace',
        input_schema: {
          type: 'object',
          properties: {
            pattern: { type: 'string', minLength: 1 },
            base_path: { type: 'string' },
            glob: { type: 'string' },
            case_insensitive: { type: 'boolean' },
            fixed_strings: { type: 'boolean' },
          },
          required: ['pattern'],
          additionalProperties: false,
        },
        binding: {
          kind: 'fs_grep',
          base_dir: '/workspace',
          max_matches: 100,
          max_file_bytes: 2 * 1024 * 1024,
        },
      };
    case 'fs_glob':
      return {
        name: 'fs_glob',
        description: 'Match workspace files using a glob pattern',
        input_schema: {
          type: 'object',
          properties: {
            pattern: { type: 'string', minLength: 1 },
            base_path: { type: 'string' },
            include_dirs: { type: 'boolean' },
          },
          required: ['pattern'],
          additionalProperties: false,
        },
        binding: {
          kind: 'fs_glob',
          base_dir: '/workspace',
          max_results: 500,
        },
      };
    case 'session_exec':
      return {
        name: 'shell_exec',
        description: 'Run code/commands in a persistent stateful session',
        input_schema: {
          type: 'object',
          properties: {
            code: { type: 'string', minLength: 1 },
            reset: { type: 'boolean' },
            timeout_ms: { type: 'integer', minimum: 100, maximum: 300000 },
          },
          required: ['code'],
          additionalProperties: false,
        },
        binding: {
          kind: 'session_exec',
          session_kind: 'shell',
          workdir: '/workspace',
          timeout_ms: 60000,
          auto_attach_images: false,
        },
      };
    case 'service_control':
      return {
        name: 'service_manage',
        description: 'Start, list, inspect logs of, or stop managed background services',
        input_schema: {
          type: 'object',
          properties: {
            action: { type: 'string', enum: ['start', 'list', 'logs', 'stop'] },
            name: { type: 'string' },
            command: { type: 'array', items: { type: 'string' } },
            ready_regex: { type: 'string' },
            wait_ready_ms: { type: 'integer', minimum: 100, maximum: 30000 },
            tail: { type: 'integer', minimum: 1, maximum: 1000 },
          },
          required: ['action'],
          additionalProperties: false,
        },
        binding: {
          kind: 'service_control',
          workdir: '/workspace',
          allowed_executables: [],
        },
      };
    case 'sandbox_fork':
      return {
        name: 'sandbox_fork',
        description: 'Fork this sandbox into an independent child sandbox',
        input_schema: {
          type: 'object',
          properties: {
            name: { type: 'string' },
            from_snapshot: { type: 'string' },
            start: { type: 'boolean' },
          },
          additionalProperties: false,
        },
        binding: {
          kind: 'sandbox_fork',
          allow_copy_keychain: false,
        },
      };
    case 'sqlite_query':
      return {
        name: 'query_db',
        description: 'Run a read-only SQLite query',
        input_schema: {
          type: 'object',
          properties: { sql: { type: 'string', minLength: 1 } },
          required: ['sql'],
          additionalProperties: false,
        },
        binding: {
          kind: 'sqlite_query',
          db_path: '/workspace/data.db',
          sql_param: 'sql',
          max_rows: 200,
          timeout_ms: 10000,
        },
      };
    default:
      return {
        name: 'list_dir',
        description: 'List directory entries beneath /workspace',
        input_schema: {
          type: 'object',
          properties: { path: { type: 'string' } },
          additionalProperties: false,
        },
        binding: {
          kind: 'fs_list',
          base_dir: '/workspace',
          path_template: '/workspace/{{path}}',
          allow_subpaths: true,
        },
      };
  }
}

export function TypesPage() {
  const { t } = useI18n();
  const { tick, markUpdated, triggerRefresh, reportReachabilityFailure, reportReachabilitySuccess } =
    usePolling();
  const { pushError, pushSuccess } = useToast();

  const [view, setView] = useState<'registry' | 'playground'>('registry');
  const [playgroundTool, setPlaygroundTool] = useState<string | undefined>(undefined);

  const [types, setTypes] = useState<SandboxType[]>([]);
  const [profiles, setProfiles] = useState<SandboxProfile[]>([]);
  const [presets, setPresets] = useState<SandboxTypePreset[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editorMode, setEditorMode] = useState<'form' | 'json'>('form');
  const [draft, setDraft] = useState<SandboxType>(() => buildWorkspacePreset('default', true));
  const [expandedToolIdx, setExpandedToolIdx] = useState<number | null>(0);
  const [schemaTexts, setSchemaTexts] = useState<Record<number, string>>({});
  const [keychainEnvTexts, setKeychainEnvTexts] = useState<Record<number, string>>({});
  const [allowedExecTexts, setAllowedExecTexts] = useState<Record<number, string>>({});
  const [rawJson, setRawJson] = useState('');
  const [jsonErr, setJsonErr] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<SandboxType | null>(null);
  const [forceDelete, setForceDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Static server presets only need to load once per mount.
  useEffect(() => {
    const ac = new AbortController();
    api
      .listTypePresets(undefined, ac.signal)
      .then((list) => {
        if (!ac.signal.aborted) setPresets(list);
      })
      .catch(() => {
        // Fallback client presets remain available if the server endpoint is unavailable.
      });
    return () => ac.abort();
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    const load = async () => {
      try {
        const [tList, pList] = await Promise.all([
          api.listTypes(ac.signal),
          api.listProfiles(ac.signal).catch(() => [] as SandboxProfile[]),
        ]);
        if (ac.signal.aborted) return;
        setTypes(tList);
        setProfiles(pList);
        setLoadError(null);
        markUpdated();
        reportReachabilitySuccess();
      } catch (err) {
        if (ac.signal.aborted || isAbortError(err)) return;
        setLoadError(describeError(err));
        reportReachabilityFailure(err);
        pushError('Failed to load sandbox types', err, 'types-load-error');
      } finally {
        if (!ac.signal.aborted) setLoading(false);
      }
    };
    void load();
    return () => ac.abort();
  }, [tick, markUpdated, pushError, reportReachabilityFailure, reportReachabilitySuccess]);

  const syncToolDraftTexts = (st: SandboxType) => {
    const schemas: Record<number, string> = {};
    const kc: Record<number, string> = {};
    const execs: Record<number, string> = {};
    st.tools.forEach((tool, idx) => {
      schemas[idx] = JSON.stringify(tool.input_schema ?? { type: 'object', properties: {} }, null, 2);
      kc[idx] = formatKvLines(tool.binding?.keychain_env as Record<string, string> | undefined);
      execs[idx] = Array.isArray(tool.binding?.allowed_executables)
        ? (tool.binding.allowed_executables as string[]).join(', ')
        : '';
    });
    setSchemaTexts(schemas);
    setKeychainEnvTexts(kc);
    setAllowedExecTexts(execs);
  };

  const openEditor = (existing?: SandboxType) => {
    const base: SandboxType = existing
      ? JSON.parse(JSON.stringify(existing))
      : buildWorkspacePreset(profiles[0]?.name ?? 'default', true);
    setDraft(base);
    syncToolDraftTexts(base);
    setRawJson(JSON.stringify(base, null, 2));
    setJsonErr(null);
    setEditorMode('form');
    setExpandedToolIdx(base.tools.length > 0 ? 0 : null);
    setEditorOpen(true);
  };

  const buildPayloadFromForm = (): SandboxType => {
    const nextTools = draft.tools.map((tool, idx) => {
      const rawSchema = schemaTexts[idx];
      let parsedSchema = tool.input_schema;
      if (rawSchema !== undefined) {
        parsedSchema = JSON.parse(rawSchema) as Record<string, unknown>;
      }
      const nextBinding: Record<string, unknown> = { ...tool.binding };
      if (nextBinding.kind === 'exec_argv' && keychainEnvTexts[idx] !== undefined) {
        nextBinding.keychain_env = parseKvLines(keychainEnvTexts[idx]);
      }
      if (nextBinding.kind === 'service_control' && allowedExecTexts[idx] !== undefined) {
        nextBinding.allowed_executables = parseCsvList(allowedExecTexts[idx]);
      }
      return {
        ...tool,
        name: tool.name.trim(),
        description: tool.description.trim(),
        input_schema: parsedSchema,
        binding: nextBinding,
      };
    });
    return {
      ...draft,
      name: draft.name.trim(),
      description: draft.description.trim(),
      profile: draft.profile.trim(),
      default_mounts: cleanVolumeMounts(draft.default_mounts ?? []),
      tools: nextTools,
    };
  };

  const switchEditorMode = (next: 'form' | 'json') => {
    if (next === editorMode) return;
    if (next === 'json') {
      try {
        const built = buildPayloadFromForm();
        setDraft(built);
        setRawJson(JSON.stringify(built, null, 2));
        setJsonErr(null);
        setEditorMode('json');
      } catch (err) {
        setJsonErr(err instanceof Error ? err.message : 'Invalid tool input_schema JSON');
      }
    } else {
      try {
        const parsed = JSON.parse(rawJson) as SandboxType;
        setDraft(parsed);
        syncToolDraftTexts(parsed);
        setJsonErr(null);
        setEditorMode('form');
      } catch (err) {
        setJsonErr(err instanceof Error ? err.message : 'Invalid JSON');
      }
    }
  };

  const applyServerPreset = (preset: SandboxTypePreset) => {
    const cloned: SandboxType = JSON.parse(JSON.stringify(preset.template));
    if (profiles.length > 0 && !profiles.some((p) => p.name === cloned.profile)) {
      cloned.profile = profiles[0].name;
    }
    setDraft(cloned);
    syncToolDraftTexts(cloned);
    setRawJson(JSON.stringify(cloned, null, 2));
    setJsonErr(null);
    setExpandedToolIdx(0);
  };

  const applyPreset = (includeSqlite: boolean) => {
    const preset = buildWorkspacePreset(profiles[0]?.name ?? 'default', includeSqlite);
    setDraft(preset);
    syncToolDraftTexts(preset);
    setRawJson(JSON.stringify(preset, null, 2));
    setJsonErr(null);
    setExpandedToolIdx(0);
  };

  const updateTool = (idx: number, patch: Partial<SandboxToolSpec>) => {
    setDraft((prev) => ({
      ...prev,
      tools: prev.tools.map((item, i) => (i === idx ? { ...item, ...patch } : item)),
    }));
  };

  const updateToolBinding = (idx: number, patch: Record<string, unknown>) => {
    setDraft((prev) => ({
      ...prev,
      tools: prev.tools.map((item, i) =>
        i === idx ? { ...item, binding: { ...item.binding, ...patch } } : item,
      ),
    }));
  };

  const addTool = (kind: string) => {
    const tpl = makeToolTemplate(kind);
    const nextIdx = draft.tools.length;
    setDraft((prev) => ({ ...prev, tools: [...prev.tools, tpl] }));
    setSchemaTexts((prev) => ({
      ...prev,
      [nextIdx]: JSON.stringify(tpl.input_schema, null, 2),
    }));
    setKeychainEnvTexts((prev) => ({
      ...prev,
      [nextIdx]: formatKvLines(tpl.binding?.keychain_env as Record<string, string> | undefined),
    }));
    setAllowedExecTexts((prev) => ({
      ...prev,
      [nextIdx]: Array.isArray(tpl.binding?.allowed_executables)
        ? (tpl.binding.allowed_executables as string[]).join(', ')
        : '',
    }));
    setExpandedToolIdx(nextIdx);
  };

  const removeTool = (idx: number) => {
    const nextTools = draft.tools.filter((_, i) => i !== idx);
    const reindex = (map: Record<number, string>, fallback: (tool: SandboxToolSpec) => string) => {
      const out: Record<number, string> = {};
      let dst = 0;
      draft.tools.forEach((tool, src) => {
        if (src === idx) return;
        out[dst] = map[src] !== undefined ? map[src] : fallback(tool);
        dst += 1;
      });
      return out;
    };
    setDraft((prev) => ({ ...prev, tools: nextTools }));
    setSchemaTexts(
      reindex(schemaTexts, (tool) => JSON.stringify(tool.input_schema ?? {}, null, 2)),
    );
    setKeychainEnvTexts(
      reindex(keychainEnvTexts, (tool) =>
        formatKvLines(tool.binding?.keychain_env as Record<string, string> | undefined),
      ),
    );
    setAllowedExecTexts(
      reindex(allowedExecTexts, (tool) =>
        Array.isArray(tool.binding?.allowed_executables)
          ? (tool.binding.allowed_executables as string[]).join(', ')
          : '',
      ),
    );
    setExpandedToolIdx((prev) => {
      if (prev === null) return null;
      if (prev === idx) return null;
      return prev > idx ? prev - 1 : prev;
    });
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    let parsed: SandboxType;
    try {
      parsed =
        editorMode === 'json'
          ? (JSON.parse(rawJson) as SandboxType)
          : buildPayloadFromForm();
    } catch (err) {
      setJsonErr(err instanceof Error ? err.message : 'Invalid JSON');
      return;
    }
    setSaving(true);
    setJsonErr(null);
    try {
      await api.upsertType(parsed);
      pushSuccess('SandboxType saved', `Type '${parsed.name}' published to MCP registry.`);
      setEditorOpen(false);
      triggerRefresh();
    } catch (err) {
      pushError('Failed to save SandboxType', err);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (st: SandboxType) => {
    setDeleting(true);
    try {
      await api.deleteType(st.name, forceDelete);
      pushSuccess('SandboxType deleted', `Type '${st.name}' removed.`);
      setDeleteTarget(null);
      setForceDelete(false);
      triggerRefresh();
    } catch (err) {
      pushError('Delete SandboxType failed', err);
    } finally {
      setDeleting(false);
    }
  };

  const origin = window.location.origin;
  const globalMcpSnippet = JSON.stringify(
    {
      mcpServers: {
        rsandbox: {
          command: 'rsandboxd',
          args: ['mcp-stdio', '--url', origin],
          env: { RSANDBOXD_MCP_TOKEN: '<your-mcp-token>' },
        },
      },
    },
    null,
    2,
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Types and MCP views"
          className="inline-flex rounded-lg border border-hairline bg-white dark:bg-[#12161f] p-0.5 text-xs"
        >
          <button
            type="button"
            role="tab"
            aria-selected={view === 'registry'}
            onClick={() => setView('registry')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              view === 'registry'
                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Plug className="h-3.5 w-3.5" />
            SandboxTypes ({types.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === 'playground'}
            onClick={() => setView('playground')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              view === 'playground'
                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Sparkles className="h-3.5 w-3.5" />
            {t('mcp.playground')}
          </button>
        </div>

        <button
          type="button"
          onClick={() => openEditor()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer shrink-0"
        >
          <Plus className="h-3.5 w-3.5" />
          New Sandbox Type
        </button>
      </div>

      {view === 'playground' ? (
        <div className="surface-card rounded-xl p-4">
          <McpPlayground endpoint="/mcp" initialToolName={playgroundTool} />
        </div>
      ) : (
        <>
          {/* Global MCP Client Snippet Card */}
          <div className="surface-card rounded-xl p-4">
            <div className="flex items-center justify-between gap-2 mb-2">
              <div className="flex items-center gap-2 text-xs font-semibold">
                <Terminal className="h-4 w-4 text-emerald-500" />
                Global MCP Endpoint &amp; Claude Desktop / Cursor Config
              </div>
              <CopyButton value={globalMcpSnippet} label="Copy JSON" />
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-2">
              Streamable HTTP: <span className="text-emerald-500">{origin}/mcp</span> (tools
              exposed as <code>&lt;type_name&gt;__&lt;tool_name&gt;</code>; Admin Keychain &amp;
              Image Pull are strictly excluded)
            </div>
            <pre className="rounded-lg bg-slate-50 dark:bg-[#0b0d12] border border-hairline p-3 text-[11px] font-mono overflow-x-auto">
              {globalMcpSnippet}
            </pre>
          </div>

          {loadError && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-300 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="flex items-center gap-2 min-w-0">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span className="break-words">{loadError}</span>
              </div>
              <button
                type="button"
                onClick={triggerRefresh}
                className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 font-medium text-white hover:bg-rose-500 cursor-pointer shrink-0"
              >
                <RefreshCw className="h-3 w-3" />
                Retry
              </button>
            </div>
          )}

          {loading && types.length === 0 ? (
            <div className="surface-card rounded-xl p-8 text-center text-xs text-slate-500">
              Loading sandbox types…
            </div>
          ) : types.length === 0 ? (
            <div className="surface-card rounded-xl p-10 text-center text-xs text-slate-500 space-y-2">
              <Plug className="mx-auto h-7 w-7 text-slate-400" />
              <div>
                No SandboxTypes registered yet. Create one to expose declarative tools on /mcp.
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {types.map((st) => (
                <div key={st.name} className="surface-card rounded-xl p-4 space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold">{st.name}</span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                            st.session_mode === 'ephemeral'
                              ? 'border-cyan-500/25 bg-cyan-500/12 text-cyan-700 dark:text-cyan-300'
                              : 'border-indigo-500/25 bg-indigo-500/12 text-indigo-700 dark:text-indigo-300'
                          }`}
                        >
                          {st.session_mode}
                        </span>
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">
                          profile:{st.profile}
                        </span>
                        {st.default_mounts.length > 0 && (
                          <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">
                            mounts:{st.default_mounts.length}
                          </span>
                        )}
                      </div>
                      {st.description && (
                        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                          {st.description}
                        </p>
                      )}
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => openEditor(st)}
                        className="rounded-lg border border-hairline p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                        title="Edit SandboxType"
                      >
                        <Edit3 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setForceDelete(false);
                          setDeleteTarget(st);
                        }}
                        className="rounded-lg border border-hairline p-1.5 text-slate-500 hover:bg-rose-500/10 hover:text-rose-500 cursor-pointer"
                        title="Delete SandboxType"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
                      <Wrench className="h-3 w-3" /> MCP Tools ({st.tools.length})
                    </div>
                    <div className="space-y-1.5 max-h-56 overflow-y-auto">
                      {st.tools.map((tool) => {
                        const fqName = `${st.name}__${tool.name}`;
                        return (
                          <div
                            key={tool.name}
                            className="surface-subtle rounded-lg px-2.5 py-2 text-[11px]"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                                {fqName}
                              </span>
                              <div className="flex items-center gap-1.5">
                                <span className="rounded bg-slate-200/70 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-300">
                                  {String(tool.binding?.kind ?? 'binding')}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setPlaygroundTool(fqName);
                                    setView('playground');
                                  }}
                                  title={`Test ${fqName} in MCP Playground`}
                                  className="inline-flex items-center gap-0.5 rounded bg-emerald-500/12 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
                                >
                                  <Play className="h-2.5 w-2.5" /> Test
                                </button>
                              </div>
                            </div>
                            <div className="mt-0.5 text-slate-500 dark:text-slate-400">
                              {tool.description}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {st.updated_at && (
                    <div className="text-[10px] font-mono text-slate-400">
                      Updated {formatRelativeTime(st.updated_at)}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {/* Visual Builder + Raw JSON Editor Drawer */}
      <SlideOver
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        title="Register / Edit SandboxType"
        subtitle="Guided Visual Tool Builder ↔ Raw JSON two-way editor for declarative MCP tools"
        widthClass="max-w-3xl"
      >
        <form onSubmit={(e) => void handleSave(e)} className="space-y-4 text-xs">
          {/* Mode + Presets */}
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-hairline">
            <div className="inline-flex rounded-lg border border-hairline p-0.5">
              <button
                type="button"
                onClick={() => switchEditorMode('form')}
                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium cursor-pointer ${
                  editorMode === 'form'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                <ListChecks className="h-3.5 w-3.5" /> Guided Builder
              </button>
              <button
                type="button"
                onClick={() => switchEditorMode('json')}
                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium cursor-pointer ${
                  editorMode === 'json'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                <Code2 className="h-3.5 w-3.5" /> Raw JSON
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-slate-500 inline-flex items-center gap-1">
                <Sparkles className="h-3 w-3 text-emerald-500" /> Presets:
              </span>
              {presets.length > 0 ? (
                presets.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    title={preset.summary}
                    onClick={() => applyServerPreset(preset)}
                    className={`rounded-lg border px-2 py-1 text-[11px] cursor-pointer ${
                      preset.id === 'coding_agent' || preset.id === 'data_analyst'
                        ? 'border-emerald-500/35 bg-emerald-500/8 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/18 font-medium'
                        : 'border-hairline hover:bg-emerald-500/10'
                    }`}
                  >
                    {preset.title}
                  </button>
                ))
              ) : (
                <>
                  <button
                    type="button"
                    onClick={() => applyPreset(false)}
                    className="rounded-lg border border-hairline px-2 py-1 text-[11px] hover:bg-emerald-500/10 cursor-pointer"
                  >
                    Workspace FS
                  </button>
                  <button
                    type="button"
                    onClick={() => applyPreset(true)}
                    className="rounded-lg border border-hairline px-2 py-1 text-[11px] hover:bg-emerald-500/10 cursor-pointer"
                  >
                    FS + SQLite
                  </button>
                </>
              )}
            </div>
          </div>

          {editorMode === 'json' ? (
            <textarea
              rows={24}
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
              spellCheck={false}
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-3 font-mono text-xs leading-relaxed focus:border-emerald-500 focus:outline-none"
            />
          ) : (
            <div className="space-y-4">
              {/* General metadata */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="block font-medium mb-1">
                    Type Name <span className="text-rose-500">*</span>
                  </label>
                  <input
                    required
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    placeholder="python-runner"
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-medium mb-1">
                    Profile <span className="text-rose-500">*</span>
                  </label>
                  <select
                    value={draft.profile}
                    onChange={(e) => setDraft({ ...draft, profile: e.target.value })}
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                  >
                    {profiles.length === 0 && <option value={draft.profile}>{draft.profile}</option>}
                    {profiles.map((p) => (
                      <option key={p.name} value={p.name}>
                        {p.name} ({p.image})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-medium mb-1">Session Mode</label>
                  <select
                    value={draft.session_mode}
                    onChange={(e) =>
                      setDraft({ ...draft, session_mode: e.target.value as TypeSessionMode })
                    }
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                  >
                    <option value="stateful">stateful (pinned sandbox)</option>
                    <option value="ephemeral">ephemeral (auto claim &amp; destroy)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block font-medium mb-1">Description</label>
                <input
                  value={draft.description}
                  onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                  placeholder="Describe what AI agents can do with this sandbox type"
                  className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5"
                />
              </div>

              {/* Default Mounts */}
              <div className="pt-2 border-t border-hairline">
                <MountsEditor
                  value={draft.default_mounts ?? []}
                  onChange={(mounts) => setDraft({ ...draft, default_mounts: mounts })}
                  compact
                />
              </div>

              {/* Visual Tools Builder */}
              <div className="pt-2 border-t border-hairline space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-300">
                    <Wrench className="h-3.5 w-3.5 text-emerald-500" />
                    <span>Tools ({draft.tools.length})</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        'exec_argv',
                        'session_exec',
                        'service_control',
                        'fs_read',
                        'fs_write',
                        'fs_patch',
                        'fs_grep',
                        'fs_glob',
                        'fs_list',
                        'sqlite_query',
                        'sandbox_fork',
                      ] as const
                    ).map((kind) => (
                      <button
                        key={kind}
                        type="button"
                        onClick={() => addTool(kind)}
                        className="inline-flex items-center gap-1 rounded-md border border-hairline px-2 py-1 text-[11px] font-mono hover:bg-emerald-500/10 hover:border-emerald-500/35 cursor-pointer"
                      >
                        <Plus className="h-3 w-3" /> {kind}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  {draft.tools.map((tool, idx) => {
                    const open = expandedToolIdx === idx;
                    const kind = String(tool.binding?.kind ?? 'exec_argv');
                    const args = Array.isArray(tool.binding?.args)
                      ? (tool.binding.args as ArgSpecDraft[])
                      : [];
                    return (
                      <div
                        key={idx}
                        className="rounded-xl border border-hairline bg-slate-50/70 dark:bg-slate-900/40 overflow-hidden"
                      >
                        <div className="flex items-center justify-between gap-2 px-3 py-2">
                          <button
                            type="button"
                            onClick={() => setExpandedToolIdx(open ? null : idx)}
                            className="flex items-center gap-2 text-left min-w-0 flex-1 cursor-pointer"
                          >
                            {open ? (
                              <ChevronDown className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                            )}
                            <span className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 truncate">
                              {tool.name || `(tool #${idx + 1})`}
                            </span>
                            <span className="rounded bg-slate-200/80 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">
                              {kind}
                            </span>
                          </button>
                          <button
                            type="button"
                            onClick={() => removeTool(idx)}
                            className="rounded p-1 text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                            aria-label={`Remove tool ${tool.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>

                        {open && (
                          <div className="border-t border-hairline bg-white dark:bg-[#12161f] p-3 space-y-3">
                            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                              <div>
                                <label className="block text-[11px] text-slate-500 mb-0.5">
                                  Tool Name
                                </label>
                                <input
                                  value={tool.name}
                                  onChange={(e) => updateTool(idx, { name: e.target.value })}
                                  className="w-full rounded border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2 py-1 font-mono"
                                />
                              </div>
                              <div>
                                <label className="block text-[11px] text-slate-500 mb-0.5">
                                  Description
                                </label>
                                <input
                                  value={tool.description}
                                  onChange={(e) => updateTool(idx, { description: e.target.value })}
                                  className="w-full rounded border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2 py-1"
                                />
                              </div>
                            </div>

                            {/* Binding-specific typed editors */}
                            {kind === 'exec_argv' && (
                              <div className="space-y-2.5 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                                  <div>
                                    <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                      Executable
                                    </label>
                                    <input
                                      value={String(tool.binding.executable ?? '')}
                                      onChange={(e) =>
                                        updateToolBinding(idx, { executable: e.target.value })
                                      }
                                      placeholder="/usr/bin/python3"
                                      className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                    />
                                  </div>
                                  <div>
                                    <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                      Workdir
                                    </label>
                                    <input
                                      value={String(tool.binding.workdir ?? '/workspace')}
                                      onChange={(e) =>
                                        updateToolBinding(idx, { workdir: e.target.value })
                                      }
                                      className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                    />
                                  </div>
                                </div>

                                {/* ArgSpec rows */}
                                <div className="space-y-1.5">
                                  <div className="flex items-center justify-between">
                                    <span className="text-[10px] uppercase text-slate-500">
                                      Discrete Argv Specs ({args.length})
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() =>
                                        updateToolBinding(idx, {
                                          args: [...args, { kind: 'literal', value: '' }],
                                        })
                                      }
                                      className="inline-flex items-center gap-0.5 text-[11px] text-emerald-600 dark:text-emerald-400 hover:underline cursor-pointer"
                                    >
                                      <Plus className="h-3 w-3" /> Add Arg
                                    </button>
                                  </div>
                                  {args.map((arg, aIdx) => (
                                    <div key={aIdx} className="flex flex-wrap items-center gap-1.5">
                                      <select
                                        value={arg.kind}
                                        onChange={(e) => {
                                          const k = e.target.value as ArgSpecDraft['kind'];
                                          const nextArgs = [...args];
                                          nextArgs[aIdx] =
                                            k === 'literal'
                                              ? { kind: 'literal', value: '' }
                                              : k === 'param'
                                                ? { kind: 'param', name: '' }
                                                : k === 'flag_if_true'
                                                  ? { kind: 'flag_if_true', name: '', flag: '' }
                                                  : { kind: 'keychain', key: '' };
                                          updateToolBinding(idx, { args: nextArgs });
                                        }}
                                        className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-1 font-mono text-[11px]"
                                      >
                                        <option value="literal">literal</option>
                                        <option value="param">param</option>
                                        <option value="flag_if_true">flag_if_true</option>
                                        <option value="keychain">keychain</option>
                                      </select>
                                      {arg.kind === 'literal' && (
                                        <input
                                          value={arg.value ?? ''}
                                          onChange={(e) => {
                                            const nextArgs = [...args];
                                            nextArgs[aIdx] = { kind: 'literal', value: e.target.value };
                                            updateToolBinding(idx, { args: nextArgs });
                                          }}
                                          placeholder="-c"
                                          className="flex-1 min-w-[120px] rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono text-[11px]"
                                        />
                                      )}
                                      {arg.kind === 'param' && (
                                        <input
                                          value={arg.name ?? ''}
                                          onChange={(e) => {
                                            const nextArgs = [...args];
                                            nextArgs[aIdx] = { ...arg, name: e.target.value };
                                            updateToolBinding(idx, { args: nextArgs });
                                          }}
                                          placeholder="param_name"
                                          className="flex-1 min-w-[120px] rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono text-[11px]"
                                        />
                                      )}
                                      {arg.kind === 'flag_if_true' && (
                                        <>
                                          <input
                                            value={arg.name ?? ''}
                                            onChange={(e) => {
                                              const nextArgs = [...args];
                                              nextArgs[aIdx] = { ...arg, name: e.target.value };
                                              updateToolBinding(idx, { args: nextArgs });
                                            }}
                                            placeholder="bool_param"
                                            className="w-28 rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono text-[11px]"
                                          />
                                          <input
                                            value={arg.flag ?? ''}
                                            onChange={(e) => {
                                              const nextArgs = [...args];
                                              nextArgs[aIdx] = { ...arg, flag: e.target.value };
                                              updateToolBinding(idx, { args: nextArgs });
                                            }}
                                            placeholder="--verbose"
                                            className="flex-1 rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono text-[11px]"
                                          />
                                        </>
                                      )}
                                      {arg.kind === 'keychain' && (
                                        <input
                                          value={arg.key ?? ''}
                                          onChange={(e) => {
                                            const nextArgs = [...args];
                                            nextArgs[aIdx] = { ...arg, key: e.target.value };
                                            updateToolBinding(idx, { args: nextArgs });
                                          }}
                                          placeholder="keychain_key"
                                          className="flex-1 min-w-[120px] rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono text-[11px]"
                                        />
                                      )}
                                      <button
                                        type="button"
                                        onClick={() =>
                                          updateToolBinding(idx, {
                                            args: args.filter((_, i) => i !== aIdx),
                                          })
                                        }
                                        className="rounded p-1 text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                                      >
                                        <Trash2 className="h-3 w-3" />
                                      </button>
                                    </div>
                                  ))}
                                </div>

                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                    Keychain Env Injection (ENV_VAR=keychain_key per line)
                                  </label>
                                  <textarea
                                    rows={2}
                                    value={
                                      keychainEnvTexts[idx] ??
                                      formatKvLines(
                                        tool.binding.keychain_env as
                                          | Record<string, string>
                                          | undefined,
                                      )
                                    }
                                    onChange={(e) =>
                                      setKeychainEnvTexts((prev) => ({
                                        ...prev,
                                        [idx]: e.target.value,
                                      }))
                                    }
                                    onBlur={(e) =>
                                      updateToolBinding(idx, {
                                        keychain_env: parseKvLines(e.target.value),
                                      })
                                    }
                                    placeholder="GITHUB_TOKEN=github_pat"
                                    className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] p-1.5 font-mono text-[11px]"
                                  />
                                </div>
                              </div>
                            )}

                            {kind.startsWith('fs_') && (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                    base_dir
                                  </label>
                                  <input
                                    value={String(tool.binding.base_dir ?? '/workspace')}
                                    onChange={(e) =>
                                      updateToolBinding(idx, { base_dir: e.target.value })
                                    }
                                    className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                  />
                                </div>
                                {kind !== 'fs_grep' && kind !== 'fs_glob' && (
                                  <div>
                                    <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                      path_template
                                    </label>
                                    <input
                                      value={String(tool.binding.path_template ?? '/workspace/{{path}}')}
                                      onChange={(e) =>
                                        updateToolBinding(idx, { path_template: e.target.value })
                                      }
                                      className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                    />
                                  </div>
                                )}
                                {kind === 'fs_grep' && (
                                  <div>
                                    <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                      max_matches
                                    </label>
                                    <input
                                      type="number"
                                      value={Number(tool.binding.max_matches ?? 100)}
                                      onChange={(e) =>
                                        updateToolBinding(idx, { max_matches: Number(e.target.value) || 100 })
                                      }
                                      className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                    />
                                  </div>
                                )}
                                {kind === 'fs_glob' && (
                                  <div>
                                    <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                      max_results
                                    </label>
                                    <input
                                      type="number"
                                      value={Number(tool.binding.max_results ?? 500)}
                                      onChange={(e) =>
                                        updateToolBinding(idx, { max_results: Number(e.target.value) || 500 })
                                      }
                                      className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                    />
                                  </div>
                                )}
                                {kind !== 'fs_grep' && kind !== 'fs_glob' && (
                                  <label className="inline-flex items-center gap-1.5 text-[11px] cursor-pointer">
                                    <input
                                      type="checkbox"
                                      checked={Boolean(tool.binding.allow_subpaths)}
                                      onChange={(e) =>
                                        updateToolBinding(idx, { allow_subpaths: e.target.checked })
                                      }
                                    />
                                    allow_subpaths
                                  </label>
                                )}
                                {kind === 'fs_read' && (
                                  <label className="inline-flex items-center gap-1.5 text-[11px] cursor-pointer">
                                    <input
                                      type="checkbox"
                                      checked={Boolean(tool.binding.multimodal)}
                                      onChange={(e) =>
                                        updateToolBinding(idx, { multimodal: e.target.checked })
                                      }
                                    />
                                    multimodal (return MCP ImageContent / Resource)
                                  </label>
                                )}
                              </div>
                            )}

                            {kind === 'session_exec' && (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                    session_kind
                                  </label>
                                  <select
                                    value={String(tool.binding.session_kind ?? 'shell')}
                                    onChange={(e) =>
                                      updateToolBinding(idx, { session_kind: e.target.value })
                                    }
                                    className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                  >
                                    <option value="shell">shell</option>
                                    <option value="python">python</option>
                                    <option value="node">node</option>
                                  </select>
                                </div>
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                    workdir
                                  </label>
                                  <input
                                    value={String(tool.binding.workdir ?? '/workspace')}
                                    onChange={(e) =>
                                      updateToolBinding(idx, { workdir: e.target.value })
                                    }
                                    className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                  />
                                </div>
                                <label className="inline-flex items-center gap-1.5 text-[11px] self-end pb-1 cursor-pointer">
                                  <input
                                    type="checkbox"
                                    checked={Boolean(tool.binding.auto_attach_images)}
                                    onChange={(e) =>
                                      updateToolBinding(idx, {
                                        auto_attach_images: e.target.checked,
                                      })
                                    }
                                  />
                                  auto_attach_images
                                </label>
                              </div>
                            )}

                            {kind === 'service_control' && (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                    workdir
                                  </label>
                                  <input
                                    value={String(tool.binding.workdir ?? '/workspace')}
                                    onChange={(e) =>
                                      updateToolBinding(idx, { workdir: e.target.value })
                                    }
                                    className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                  />
                                </div>
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                    allowed_executables (comma-separated, empty = any)
                                  </label>
                                  <input
                                    value={
                                      allowedExecTexts[idx] ??
                                      (Array.isArray(tool.binding.allowed_executables)
                                        ? (tool.binding.allowed_executables as string[]).join(', ')
                                        : '')
                                    }
                                    onChange={(e) =>
                                      setAllowedExecTexts((prev) => ({
                                        ...prev,
                                        [idx]: e.target.value,
                                      }))
                                    }
                                    onBlur={(e) =>
                                      updateToolBinding(idx, {
                                        allowed_executables: parseCsvList(e.target.value),
                                      })
                                    }
                                    placeholder="/usr/bin/python3, /usr/bin/node"
                                    className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                  />
                                </div>
                              </div>
                            )}

                            {kind === 'sandbox_fork' && (
                              <div className="rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <label className="inline-flex items-center gap-1.5 text-[11px] cursor-pointer">
                                  <input
                                    type="checkbox"
                                    checked={Boolean(tool.binding.allow_copy_keychain)}
                                    onChange={(e) =>
                                      updateToolBinding(idx, {
                                        allow_copy_keychain: e.target.checked,
                                      })
                                    }
                                  />
                                  allow_copy_keychain (keep false unless agent is trusted to clone secrets)
                                </label>
                              </div>
                            )}

                            {kind.startsWith('sqlite_') && (
                              <div className="rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <label className="block text-[10px] uppercase text-slate-500 mb-0.5">
                                  db_path
                                </label>
                                <input
                                  value={String(
                                    tool.binding.db_path ?? '/workspace/data.db',
                                  )}
                                  onChange={(e) =>
                                    updateToolBinding(idx, { db_path: e.target.value })
                                  }
                                  className="w-full rounded border border-hairline bg-white dark:bg-[#12161f] px-2 py-1 font-mono"
                                />
                              </div>
                            )}

                            <div>
                              <label className="block text-[11px] text-slate-500 mb-0.5">
                                input_schema (JSON Schema)
                              </label>
                              <textarea
                                rows={5}
                                value={
                                  schemaTexts[idx] ??
                                  JSON.stringify(tool.input_schema ?? {}, null, 2)
                                }
                                onChange={(e) =>
                                  setSchemaTexts((prev) => ({ ...prev, [idx]: e.target.value }))
                                }
                                spellCheck={false}
                                className="w-full rounded border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2 font-mono text-[11px]"
                              />
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {jsonErr && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-rose-500">
              JSON Error: {jsonErr}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2 border-t border-hairline">
            <button
              type="button"
              onClick={() => setEditorOpen(false)}
              className="rounded-lg border border-hairline px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-emerald-600 px-4 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
            >
              {saving ? 'Saving…' : 'Save SandboxType'}
            </button>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete SandboxType "${deleteTarget?.name ?? ''}"?`}
        description="Removes this SandboxType and its tools from /mcp. Active sandboxes referencing it block deletion unless Force is enabled."
        confirmLabel="Delete Type"
        danger
        busy={deleting}
        extra={
          <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={forceDelete}
              onChange={(e) => setForceDelete(e.target.checked)}
            />
            <span>Force delete (?force=true)</span>
          </label>
        }
      />
    </div>
  );
}
