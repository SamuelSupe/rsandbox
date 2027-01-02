import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Code2, Edit3, ListChecks, Play, Plug, Plus, Sparkles, Terminal, Trash2, Wrench } from 'lucide-react';
import { api } from '../api/client';
import type { SandboxProfile, SandboxToolSpec, SandboxType, SandboxTypePreset, TypeSessionMode } from '../api/types';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { usePolledData } from '../hooks/usePolled';
import { useToast } from '../state/toast';
import { ConfirmModal, SlideOver } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { MountsEditor, cleanVolumeMounts } from '../components/MountsEditor';
import { McpPlayground } from '../components/McpPlayground';
import { Badge, Btn, Card, CheckBox, EmptyState, ErrorBanner, Field, Input, ModeToggle, PageHeader, Select, Tabs, Textarea } from '../components/ui';
import { formatRelativeTime } from '../utils/format';
import { formatKvLines, parseKvLines } from '../utils/kv';
import { parseSandboxTypeJson } from '../utils/uiHelpers';

interface ArgSpecDraft { kind: 'literal' | 'param' | 'flag_if_true' | 'keychain'; value?: string; name?: string; flag?: string; key?: string; }

const parseCsv = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
const mkTool = (name: string, description: string, properties: Record<string, unknown>, required: string[] | undefined, binding: Record<string, unknown>): SandboxToolSpec => ({
  name, description, input_schema: { type: 'object', properties, ...(required?.length ? { required } : {}), additionalProperties: false }, binding,
});

const TOOL_KINDS = ['exec_argv', 'session_exec', 'service_control', 'fs_read', 'fs_write', 'fs_patch', 'fs_delete', 'fs_grep', 'fs_glob', 'fs_list', 'sqlite_schema', 'sqlite_query', 'sqlite_exec', 'sandbox_fork'] as const;

const TOOL_TEMPLATES: Record<string, () => SandboxToolSpec> = {
  exec_argv: () => mkTool('run_cmd', 'Run a shell-injection-immune command via discrete argv', { arg: { type: 'string', description: 'Argument passed safely to executable' } }, ['arg'], { kind: 'exec_argv', executable: '/bin/echo', args: [{ kind: 'param', name: 'arg' }], workdir: '/workspace', keychain_env: {} }),
  fs_read: () => mkTool('read_file', 'Read a file beneath /workspace', { path: { type: 'string', minLength: 1 } }, ['path'], { kind: 'fs_read', base_dir: '/workspace', path_template: '/workspace/{{path}}', max_bytes: 4 * 1048576, allow_subpaths: true, multimodal: true }),
  fs_write: () => mkTool('write_file', 'Write content to a file beneath /workspace', { path: { type: 'string', minLength: 1 }, content: { type: 'string' }, encoding: { type: 'string', enum: ['utf-8', 'base64'] } }, ['path', 'content'], { kind: 'fs_write', base_dir: '/workspace', path_template: '/workspace/{{path}}', content_param: 'content', encoding_param: 'encoding', allow_subpaths: true }),
  fs_patch: () => mkTool('fs_patch', 'Atomically patch a UTF-8 file in /workspace', { path: { type: 'string', minLength: 1 }, mode: { type: 'string', enum: ['search_replace', 'unified_diff'] }, edits: { type: 'array' }, diff: { type: 'string' }, dry_run: { type: 'boolean' } }, ['path'], { kind: 'fs_patch', base_dir: '/workspace', path_template: '/workspace/{{path}}', allow_subpaths: true }),
  fs_delete: () => mkTool('fs_delete', 'Delete a file or directory beneath /workspace', { path: { type: 'string', minLength: 1 }, recursive: { type: 'boolean' } }, ['path'], { kind: 'fs_delete', base_dir: '/workspace', path_template: '/workspace/{{path}}', recursive: false, recursive_param: 'recursive', allow_subpaths: true }),
  fs_grep: () => mkTool('fs_grep', 'Search regex or literal patterns across /workspace', { pattern: { type: 'string', minLength: 1 }, base_path: { type: 'string' }, glob: { type: 'string' }, case_insensitive: { type: 'boolean' }, fixed_strings: { type: 'boolean' } }, ['pattern'], { kind: 'fs_grep', base_dir: '/workspace', max_matches: 100, max_file_bytes: 2 * 1048576 }),
  fs_glob: () => mkTool('fs_glob', 'Match workspace files using a glob pattern', { pattern: { type: 'string', minLength: 1 }, base_path: { type: 'string' }, include_dirs: { type: 'boolean' } }, ['pattern'], { kind: 'fs_glob', base_dir: '/workspace', max_results: 500 }),
  session_exec: () => mkTool('shell_exec', 'Run code/commands in a persistent stateful session', { code: { type: 'string', minLength: 1 }, reset: { type: 'boolean' }, timeout_ms: { type: 'integer', minimum: 100, maximum: 300000 } }, ['code'], { kind: 'session_exec', session_kind: 'shell', workdir: '/workspace', timeout_ms: 60000, auto_attach_images: false }),
  service_control: () => mkTool('service_manage', 'Start, list, inspect logs of, or stop managed background services', { action: { type: 'string', enum: ['start', 'list', 'logs', 'stop'] }, name: { type: 'string' }, command: { type: 'array', items: { type: 'string' } }, ready_regex: { type: 'string' }, wait_ready_ms: { type: 'integer', minimum: 100, maximum: 30000 }, tail: { type: 'integer', minimum: 1, maximum: 1000 } }, ['action'], { kind: 'service_control', workdir: '/workspace', allowed_executables: [] }),
  sandbox_fork: () => mkTool('sandbox_fork', 'Fork this sandbox into an independent child sandbox', { name: { type: 'string' }, from_snapshot: { type: 'string' }, start: { type: 'boolean' } }, undefined, { kind: 'sandbox_fork', allow_copy_keychain: false }),
  sqlite_schema: () => mkTool('sqlite_schema', 'Inspect SQLite tables, columns, and indexes', {}, undefined, { kind: 'sqlite_schema', db_path: '/workspace/data.db' }),
  sqlite_query: () => mkTool('query_db', 'Run a read-only SQLite query', { sql: { type: 'string', minLength: 1 }, params: {} }, ['sql'], { kind: 'sqlite_query', db_path: '/workspace/data.db', sql_param: 'sql', params_param: 'params', max_rows: 200, timeout_ms: 10000 }),
  sqlite_exec: () => mkTool('sqlite_exec', 'Execute parameterized write SQL or a transaction', { sql: { type: 'string', minLength: 1 }, params: {}, statements: { type: 'array', items: { type: 'object', properties: { sql: { type: 'string', minLength: 1 }, params: {} }, required: ['sql'] } } }, undefined, { kind: 'sqlite_exec', db_path: '/workspace/data.db', sql_param: 'sql', params_param: 'params', statements_param: 'statements', timeout_ms: 15000 }),
  fs_list: () => mkTool('list_dir', 'List directory entries beneath /workspace', { path: { type: 'string' } }, undefined, { kind: 'fs_list', base_dir: '/workspace', path_template: '/workspace/{{path}}', allow_subpaths: true }),
};

function buildWorkspacePreset(profile: string, includeSqlite: boolean): SandboxType {
  const tools: SandboxToolSpec[] = [
    mkTool('fs_list', 'List files and directories inside /workspace', { path: { type: 'string', description: 'Optional relative path inside /workspace' } }, undefined, { kind: 'fs_list', base_dir: '/workspace', path_template: '/workspace/{{path}}', allow_subpaths: true }),
    mkTool('fs_read', 'Read a UTF-8 file inside /workspace', { path: { type: 'string', minLength: 1 } }, ['path'], { kind: 'fs_read', base_dir: '/workspace', path_template: '/workspace/{{path}}', max_bytes: 4 * 1048576, allow_subpaths: true }),
    mkTool('fs_write', 'Write or append a file inside /workspace', { path: { type: 'string', minLength: 1 }, content: { type: 'string' }, append: { type: 'boolean' } }, ['path', 'content'], { kind: 'fs_write', base_dir: '/workspace', path_template: '/workspace/{{path}}', content_param: 'content', append: false, append_param: 'append', allow_subpaths: true }),
    ...(includeSqlite ? [
      mkTool('sqlite_schema', 'Inspect SQLite tables and columns', {}, undefined, { kind: 'sqlite_schema', db_path: '/workspace/data.db' }),
      mkTool('sqlite_query', 'Execute strictly read-only SQLite SELECT query', { sql: { type: 'string', minLength: 1 }, params: {} }, ['sql'], { kind: 'sqlite_query', db_path: '/workspace/data.db', sql_param: 'sql', params_param: 'params', max_rows: 200, timeout_ms: 10000 }),
    ] : []),
  ];
  return {
    name: includeSqlite ? 'workspace-sql' : 'workspace-files',
    description: includeSqlite ? 'Standard /workspace file + SQLite read-only MCP sandbox' : 'Standard /workspace file MCP sandbox',
    profile, session_mode: 'stateful', default_mounts: [], tools,
  };
}

interface ToolTexts { schema: string; kc: string; execs: string; }
const toolToText = (tool: SandboxToolSpec): ToolTexts => ({
  schema: JSON.stringify(tool.input_schema ?? { type: 'object', properties: {} }, null, 2),
  kc: formatKvLines(tool.binding?.keychain_env as Record<string, string> | undefined),
  execs: Array.isArray(tool.binding?.allowed_executables) ? (tool.binding.allowed_executables as string[]).join(', ') : '',
});

export function TypesPage() {
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  const { pushError, pushSuccess } = useToast();
  const [view, setView] = useState<'registry' | 'playground'>('registry');
  const [playgroundTool, setPlaygroundTool] = useState<string | undefined>(undefined);
  const [presets, setPresets] = useState<SandboxTypePreset[]>([]);

  const { data, loading, error: loadError, reload } = usePolledData(
    async (sig) => {
      const [types, profiles] = await Promise.all([api.listTypes(sig), api.listProfiles(sig).catch(() => [] as SandboxProfile[])]);
      return { types, profiles };
    },
    { initial: { types: [] as SandboxType[], profiles: [] as SandboxProfile[] }, errorTitle: 'Failed to load sandbox types', dedupeKey: 'types-load-error' },
  );
  const { types, profiles } = data;

  useEffect(() => {
    const ac = new AbortController();
    api.listTypePresets(undefined, ac.signal).then((l) => { if (!ac.signal.aborted) setPresets(l); }).catch(() => {});
    return () => ac.abort();
  }, []);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editorMode, setEditorMode] = useState<'form' | 'json'>('form');
  const [draft, setDraft] = useState<SandboxType>(() => buildWorkspacePreset('default', true));
  const [expandedIdx, setExpandedIdx] = useState<number | null>(0);
  const [toolTexts, setToolTexts] = useState<ToolTexts[]>([]);
  const [rawJson, setRawJson] = useState('');
  const [jsonErr, setJsonErr] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<SandboxType | null>(null);
  const [forceDelete, setForceDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const loadDraft = (st: SandboxType) => {
    setDraft(st); setToolTexts(st.tools.map(toolToText)); setRawJson(JSON.stringify(st, null, 2));
    setJsonErr(null); setExpandedIdx(st.tools.length > 0 ? 0 : null);
  };

  const openEditor = (existing?: SandboxType) => {
    loadDraft(existing ? JSON.parse(JSON.stringify(existing)) : buildWorkspacePreset(profiles[0]?.name ?? 'default', true));
    setEditorMode('form'); setEditorOpen(true);
  };

  const buildPayload = (): SandboxType => ({
    ...draft, name: draft.name.trim(), description: draft.description.trim(), profile: draft.profile.trim(),
    default_mounts: cleanVolumeMounts(draft.default_mounts ?? []),
    tools: draft.tools.map((tool, i) => {
      const tt = toolTexts[i];
      const nextBinding: Record<string, unknown> = { ...tool.binding };
      if (nextBinding.kind === 'exec_argv' && tt) nextBinding.keychain_env = parseKvLines(tt.kc);
      if (nextBinding.kind === 'service_control' && tt) nextBinding.allowed_executables = parseCsv(tt.execs);
      return {
        ...tool, name: tool.name.trim(), description: tool.description.trim(),
        input_schema: tt ? (JSON.parse(tt.schema) as Record<string, unknown>) : tool.input_schema,
        binding: nextBinding,
      };
    }),
  });

  const switchMode = (next: 'form' | 'json') => {
    if (next === editorMode) return;
    try {
      if (next === 'json') {
        const built = buildPayload();
        setDraft(built); setRawJson(JSON.stringify(built, null, 2));
      } else {
        const parsed = parseSandboxTypeJson(rawJson, profiles[0]?.name ?? 'default');
        setDraft(parsed); setToolTexts(parsed.tools.map(toolToText));
      }
      setJsonErr(null); setEditorMode(next);
    } catch (err) { setJsonErr(err instanceof Error ? err.message : 'Invalid JSON'); }
  };

  const applyServerPreset = (preset: SandboxTypePreset) => {
    const cloned: SandboxType = JSON.parse(JSON.stringify(preset.template));
    if (profiles.length > 0 && !profiles.some((p) => p.name === cloned.profile)) cloned.profile = profiles[0].name;
    loadDraft(cloned);
  };

  const updateTool = (i: number, patch: Partial<SandboxToolSpec>) =>
    setDraft((p) => ({ ...p, tools: p.tools.map((x, idx) => (idx === i ? { ...x, ...patch } : x)) }));
  const updateBinding = (i: number, patch: Record<string, unknown>) =>
    setDraft((p) => ({ ...p, tools: p.tools.map((x, idx) => (idx === i ? { ...x, binding: { ...x.binding, ...patch } } : x)) }));
  const setToolTxt = (i: number, patch: Partial<ToolTexts>) =>
    setToolTexts((p) => p.map((x, idx) => (idx === i ? { ...x, ...patch } : x)));

  const addTool = (kind: string) => {
    const tpl = (TOOL_TEMPLATES[kind] ?? TOOL_TEMPLATES.fs_list)();
    const idx = draft.tools.length;
    setDraft((p) => ({ ...p, tools: [...p.tools, tpl] }));
    setToolTexts((p) => [...p, toolToText(tpl)]);
    setExpandedIdx(idx);
  };

  const removeTool = (idx: number) => {
    setDraft((p) => ({ ...p, tools: p.tools.filter((_, i) => i !== idx) }));
    setToolTexts((p) => p.filter((_, i) => i !== idx));
    setExpandedIdx((p) => (p === null || p === idx ? null : p > idx ? p - 1 : p));
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    let parsed: SandboxType;
    try { parsed = editorMode === 'json' ? parseSandboxTypeJson(rawJson, profiles[0]?.name ?? 'default') : buildPayload(); }
    catch (err) { setJsonErr(err instanceof Error ? err.message : 'Invalid JSON'); return; }
    setSaving(true); setJsonErr(null);
    try {
      await api.upsertType(parsed);
      pushSuccess('SandboxType saved', `Type '${parsed.name}' published to MCP registry.`);
      setEditorOpen(false); reload();
    } catch (err) { pushError('Failed to save SandboxType', err); }
    finally { setSaving(false); }
  };

  const handleDelete = async (st: SandboxType) => {
    setDeleting(true);
    try {
      await api.deleteType(st.name, forceDelete);
      pushSuccess('SandboxType deleted', `Type '${st.name}' removed.`);
      setDeleteTarget(null); setForceDelete(false); reload();
    } catch (err) { pushError('Delete SandboxType failed', err); }
    finally { setDeleting(false); }
  };

  const origin = window.location.origin;
  const globalMcpSnippet = JSON.stringify({ mcpServers: { rsandbox: { command: 'rsandboxd', args: ['mcp-stdio', '--url', origin], env: { RSANDBOXD_MCP_TOKEN: '<your-mcp-token>' } } } }, null, 2);
  const subInput = 'bg-white dark:bg-[#12161f] !py-1 !px-2';

  return (
    <div className="space-y-4">
      <PageHeader
        left={
          <Tabs value={view} onChange={setView} ariaLabel="Types and MCP views" tabs={[
            { id: 'registry', label: `SandboxTypes (${types.length})`, icon: <Plug className="h-3.5 w-3.5" /> },
            { id: 'playground', label: t('mcp.playground'), icon: <Sparkles className="h-3.5 w-3.5" /> },
          ]} />
        }
        right={isAdmin ? <Btn variant="primary" size="md" onClick={() => openEditor()}><Plus className="h-3.5 w-3.5" /> New Sandbox Type</Btn> : undefined}
      />

      {view === 'playground' ? (
        <Card className="p-4"><McpPlayground endpoint="/mcp" initialToolName={playgroundTool} /></Card>
      ) : (
        <>
          <Card className="p-4">
            <div className="flex items-center justify-between gap-2 mb-2">
              <div className="flex items-center gap-2 text-xs font-semibold"><Terminal className="h-4 w-4 text-emerald-500" /> Global MCP Endpoint &amp; Claude Desktop / Cursor Config</div>
              <CopyButton value={globalMcpSnippet} label="Copy JSON" />
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-2">
              Streamable HTTP: <span className="text-emerald-500">{origin}/mcp</span> (tools exposed as <code>&lt;type_name&gt;__&lt;tool_name&gt;</code>; Admin Keychain &amp; Image Pull are strictly excluded)
            </div>
            <pre className="rounded-lg bg-slate-50 dark:bg-[#0b0d12] border border-hairline p-3 text-[11px] font-mono overflow-x-auto">{globalMcpSnippet}</pre>
          </Card>

          {loadError && <ErrorBanner message={loadError} onRetry={reload} />}

          {loading && types.length === 0 ? (
            <Card><EmptyState description="Loading sandbox types…" /></Card>
          ) : types.length === 0 ? (
            <Card><EmptyState className="p-10" icon={<Plug className="h-7 w-7" />} description="No SandboxTypes registered yet. Create one to expose declarative tools on /mcp." /></Card>
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {types.map((st) => (
                <Card key={st.name} className="p-4 space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold">{st.name}</span>
                        <Badge pill tone={st.session_mode === 'ephemeral' ? 'cyan' : 'indigo'} className="!text-[10px]">{st.session_mode}</Badge>
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">profile:{st.profile}</span>
                        {st.default_mounts.length > 0 && <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">mounts:{st.default_mounts.length}</span>}
                      </div>
                      {st.description && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{st.description}</p>}
                    </div>
                    {isAdmin && (
                      <div className="flex items-center gap-1">
                        <Btn size="xs" onClick={() => openEditor(st)} title="Edit SandboxType"><Edit3 className="h-3.5 w-3.5" /></Btn>
                        <Btn size="xs" variant="ghost" onClick={() => { setForceDelete(false); setDeleteTarget(st); }} title="Delete SandboxType" className="border border-hairline hover:!bg-rose-500/10 hover:!text-rose-500"><Trash2 className="h-3.5 w-3.5" /></Btn>
                      </div>
                    )}
                  </div>
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 flex items-center gap-1.5"><Wrench className="h-3 w-3" /> MCP Tools ({st.tools.length})</div>
                    <div className="space-y-1.5 max-h-56 overflow-y-auto">
                      {st.tools.map((tool) => {
                        const fq = `${st.name}__${tool.name}`;
                        return (
                          <div key={tool.name} className="surface-subtle rounded-lg px-2.5 py-2 text-[11px]">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-emerald-600 dark:text-emerald-400">{fq}</span>
                              <div className="flex items-center gap-1.5">
                                <span className="rounded bg-slate-200/70 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-300">{String(tool.binding?.kind ?? 'binding')}</span>
                                <button type="button" onClick={() => { setPlaygroundTool(fq); setView('playground'); }} title={`Test ${fq} in MCP Playground`} className="inline-flex items-center gap-0.5 rounded bg-emerald-500/12 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 cursor-pointer">
                                  <Play className="h-2.5 w-2.5" /> Test
                                </button>
                              </div>
                            </div>
                            <div className="mt-0.5 text-slate-500 dark:text-slate-400">{tool.description}</div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                  {st.updated_at && <div className="text-[10px] font-mono text-slate-400">Updated {formatRelativeTime(st.updated_at)}</div>}
                </Card>
              ))}
            </div>
          )}
        </>
      )}

      <SlideOver open={editorOpen} onClose={() => setEditorOpen(false)} title="Register / Edit SandboxType" subtitle="Guided Visual Tool Builder ↔ Raw JSON two-way editor for declarative MCP tools" widthClass="max-w-3xl">
        <form onSubmit={(e) => void handleSave(e)} className="space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-hairline">
            <ModeToggle solid value={editorMode} onChange={switchMode} options={[
              { value: 'form', label: 'Guided Builder', icon: <ListChecks className="h-3.5 w-3.5" /> },
              { value: 'json', label: 'Raw JSON', icon: <Code2 className="h-3.5 w-3.5" /> },
            ]} />
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-slate-500 inline-flex items-center gap-1"><Sparkles className="h-3 w-3 text-emerald-500" /> Presets:</span>
              {presets.length > 0 ? presets.map((preset) => (
                <button key={preset.id} type="button" title={preset.summary} onClick={() => applyServerPreset(preset)}
                  className={`rounded-lg border px-2 py-1 text-[11px] cursor-pointer ${preset.id === 'coding_agent' || preset.id === 'data_analyst' ? 'border-emerald-500/35 bg-emerald-500/8 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/18 font-medium' : 'border-hairline hover:bg-emerald-500/10'}`}
                >
                  {preset.title}
                </button>
              )) : (
                <>
                  <Btn size="xs" onClick={() => loadDraft(buildWorkspacePreset(profiles[0]?.name ?? 'default', false))}>Workspace FS</Btn>
                  <Btn size="xs" onClick={() => loadDraft(buildWorkspacePreset(profiles[0]?.name ?? 'default', true))}>FS + SQLite</Btn>
                </>
              )}
            </div>
          </div>

          {editorMode === 'json' ? (
            <Textarea mono rows={24} value={rawJson} onChange={(e) => setRawJson(e.target.value)} spellCheck={false} className="p-3 leading-relaxed" />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <Field label="Type Name" required><Input mono required value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder="python-runner" /></Field>
                <Field label="Profile" required>
                  <Select mono value={draft.profile} onChange={(e) => setDraft({ ...draft, profile: e.target.value })}>
                    {profiles.length === 0 && <option value={draft.profile}>{draft.profile}</option>}
                    {profiles.map((p) => <option key={p.name} value={p.name}>{p.name} ({p.image})</option>)}
                  </Select>
                </Field>
                <Field label="Session Mode">
                  <Select mono value={draft.session_mode} onChange={(e) => setDraft({ ...draft, session_mode: e.target.value as TypeSessionMode })}>
                    <option value="stateful">stateful (pinned sandbox)</option>
                    <option value="ephemeral">ephemeral (auto claim &amp; destroy)</option>
                  </Select>
                </Field>
              </div>
              <Field label="Description"><Input value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} placeholder="Describe what AI agents can do with this sandbox type" /></Field>
              <div className="pt-2 border-t border-hairline"><MountsEditor value={draft.default_mounts ?? []} onChange={(default_mounts) => setDraft({ ...draft, default_mounts })} compact /></div>

              <div className="pt-2 border-t border-hairline space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-300"><Wrench className="h-3.5 w-3.5 text-emerald-500" /> Tools ({draft.tools.length})</div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {TOOL_KINDS.map((kind) => (
                      <button key={kind} type="button" onClick={() => addTool(kind)} className="inline-flex items-center gap-1 rounded-md border border-hairline px-2 py-1 text-[11px] font-mono hover:bg-emerald-500/10 hover:border-emerald-500/35 cursor-pointer">
                        <Plus className="h-3 w-3" /> {kind}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  {draft.tools.map((tool, idx) => {
                    const open = expandedIdx === idx;
                    const kind = String(tool.binding?.kind ?? 'exec_argv');
                    const args = Array.isArray(tool.binding?.args) ? (tool.binding.args as ArgSpecDraft[]) : [];
                    const tt = toolTexts[idx] ?? toolToText(tool);
                    const bField = (lbl: string, key: string, fallback = '', num = false, ph?: string) => (
                      <div>
                        <label className="block text-[10px] uppercase text-slate-500 mb-0.5">{lbl}</label>
                        <Input mono type={num ? 'number' : 'text'} value={num ? Number(tool.binding[key] ?? fallback) : String(tool.binding[key] ?? fallback)}
                          onChange={(e) => updateBinding(idx, { [key]: num ? (Number(e.target.value) || Number(fallback)) : e.target.value })} placeholder={ph} className={subInput} />
                      </div>
                    );
                    return (
                      <div key={idx} className="rounded-xl border border-hairline bg-slate-50/70 dark:bg-slate-900/40 overflow-hidden">
                        <div className="flex items-center justify-between gap-2 px-3 py-2">
                          <button type="button" onClick={() => setExpandedIdx(open ? null : idx)} className="flex items-center gap-2 text-left min-w-0 flex-1 cursor-pointer">
                            {open ? <ChevronDown className="h-3.5 w-3.5 text-slate-400 shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 text-slate-400 shrink-0" />}
                            <span className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 truncate">{tool.name || `(tool #${idx + 1})`}</span>
                            <span className="rounded bg-slate-200/80 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">{kind}</span>
                          </button>
                          <button type="button" onClick={() => removeTool(idx)} className="rounded p-1 text-rose-500 hover:bg-rose-500/10 cursor-pointer" aria-label={`Remove tool ${tool.name}`}><Trash2 className="h-3.5 w-3.5" /></button>
                        </div>

                        {open && (
                          <div className="border-t border-hairline bg-white dark:bg-[#12161f] p-3 space-y-3">
                            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                              <Field label="Tool Name"><Input mono value={tool.name} onChange={(e) => updateTool(idx, { name: e.target.value })} className="!py-1 !px-2" /></Field>
                              <Field label="Description"><Input value={tool.description} onChange={(e) => updateTool(idx, { description: e.target.value })} className="!py-1 !px-2" /></Field>
                            </div>

                            {kind === 'exec_argv' && (
                              <div className="space-y-2.5 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                                  {bField('Executable', 'executable', '', false, '/usr/bin/python3')}
                                  {bField('Workdir', 'workdir', '/workspace')}
                                </div>
                                <div className="space-y-1.5">
                                  <div className="flex items-center justify-between">
                                    <span className="text-[10px] uppercase text-slate-500">Discrete Argv Specs ({args.length})</span>
                                    <button type="button" onClick={() => updateBinding(idx, { args: [...args, { kind: 'literal', value: '' }] })} className="inline-flex items-center gap-0.5 text-[11px] text-emerald-600 dark:text-emerald-400 hover:underline cursor-pointer"><Plus className="h-3 w-3" /> Add Arg</button>
                                  </div>
                                  {args.map((arg, aIdx) => {
                                    const setArg = (next: ArgSpecDraft) => updateBinding(idx, { args: args.map((a, i) => (i === aIdx ? next : a)) });
                                    return (
                                      <div key={aIdx} className="flex flex-wrap items-center gap-1.5">
                                        <select value={arg.kind} onChange={(e) => {
                                          const k = e.target.value as ArgSpecDraft['kind'];
                                          setArg(k === 'literal' ? { kind: k, value: '' } : k === 'param' ? { kind: k, name: '' } : k === 'flag_if_true' ? { kind: k, name: '', flag: '' } : { kind: k, key: '' });
                                        }} className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-1 font-mono text-[11px]">
                                          {(['literal', 'param', 'flag_if_true', 'keychain'] as const).map((k) => <option key={k} value={k}>{k}</option>)}
                                        </select>
                                        {arg.kind === 'literal' && <Input mono value={arg.value ?? ''} onChange={(e) => setArg({ kind: 'literal', value: e.target.value })} placeholder="-c" className="!w-auto flex-1 min-w-[120px] !py-1 !px-2 text-[11px] bg-white dark:bg-[#12161f]" />}
                                        {arg.kind === 'param' && <Input mono value={arg.name ?? ''} onChange={(e) => setArg({ ...arg, name: e.target.value })} placeholder="param_name" className="!w-auto flex-1 min-w-[120px] !py-1 !px-2 text-[11px] bg-white dark:bg-[#12161f]" />}
                                        {arg.kind === 'flag_if_true' && (
                                          <>
                                            <Input mono value={arg.name ?? ''} onChange={(e) => setArg({ ...arg, name: e.target.value })} placeholder="bool_param" className="!w-28 !py-1 !px-2 text-[11px] bg-white dark:bg-[#12161f]" />
                                            <Input mono value={arg.flag ?? ''} onChange={(e) => setArg({ ...arg, flag: e.target.value })} placeholder="--verbose" className="!w-auto flex-1 !py-1 !px-2 text-[11px] bg-white dark:bg-[#12161f]" />
                                          </>
                                        )}
                                        {arg.kind === 'keychain' && <Input mono value={arg.key ?? ''} onChange={(e) => setArg({ ...arg, key: e.target.value })} placeholder="keychain_key" className="!w-auto flex-1 min-w-[120px] !py-1 !px-2 text-[11px] bg-white dark:bg-[#12161f]" />}
                                        <button type="button" onClick={() => updateBinding(idx, { args: args.filter((_, i) => i !== aIdx) })} className="rounded p-1 text-rose-500 hover:bg-rose-500/10 cursor-pointer"><Trash2 className="h-3 w-3" /></button>
                                      </div>
                                    );
                                  })}
                                </div>
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">Keychain Env Injection (ENV_VAR=keychain_key per line)</label>
                                  <Textarea mono rows={2} value={tt.kc} onChange={(e) => setToolTxt(idx, { kc: e.target.value })} onBlur={(e) => updateBinding(idx, { keychain_env: parseKvLines(e.target.value) })} placeholder="GITHUB_TOKEN=github_pat" className="bg-white dark:bg-[#12161f] p-1.5 text-[11px]" />
                                </div>
                              </div>
                            )}

                            {kind.startsWith('fs_') && (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                {bField('base_dir', 'base_dir', '/workspace')}
                                {kind !== 'fs_grep' && kind !== 'fs_glob' && bField('path_template', 'path_template', '/workspace/{{path}}')}
                                {kind === 'fs_grep' && bField('max_matches', 'max_matches', '100', true)}
                                {kind === 'fs_glob' && bField('max_results', 'max_results', '500', true)}
                                {kind !== 'fs_grep' && kind !== 'fs_glob' && <CheckBox checked={Boolean(tool.binding.allow_subpaths)} onChange={(v) => updateBinding(idx, { allow_subpaths: v })} label="allow_subpaths" className="!text-[11px]" />}
                                {kind === 'fs_read' && <CheckBox checked={Boolean(tool.binding.multimodal)} onChange={(v) => updateBinding(idx, { multimodal: v })} label="multimodal (return MCP ImageContent / Resource)" className="!text-[11px]" />}
                              </div>
                            )}

                            {kind === 'session_exec' && (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">session_kind</label>
                                  <Select mono value={String(tool.binding.session_kind ?? 'shell')} onChange={(e) => updateBinding(idx, { session_kind: e.target.value })} className={subInput}>
                                    <option value="shell">shell</option><option value="python">python</option><option value="node">node</option>
                                  </Select>
                                </div>
                                {bField('workdir', 'workdir', '/workspace')}
                                <CheckBox checked={Boolean(tool.binding.auto_attach_images)} onChange={(v) => updateBinding(idx, { auto_attach_images: v })} label="auto_attach_images" className="!text-[11px] self-end pb-1" />
                              </div>
                            )}

                            {kind === 'service_control' && (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                {bField('workdir', 'workdir', '/workspace')}
                                <div>
                                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">allowed_executables (comma-separated, empty = any)</label>
                                  <Input mono value={tt.execs} onChange={(e) => setToolTxt(idx, { execs: e.target.value })} onBlur={(e) => updateBinding(idx, { allowed_executables: parseCsv(e.target.value) })} placeholder="/usr/bin/python3, /usr/bin/node" className={subInput} />
                                </div>
                              </div>
                            )}

                            {kind === 'sandbox_fork' && (
                              <div className="rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">
                                <CheckBox checked={Boolean(tool.binding.allow_copy_keychain)} onChange={(v) => updateBinding(idx, { allow_copy_keychain: v })} label="allow_copy_keychain (keep false unless agent is trusted to clone secrets)" className="!text-[11px]" />
                              </div>
                            )}

                            {kind.startsWith('sqlite_') && (
                              <div className="rounded-lg border border-hairline p-2.5 bg-slate-50/50 dark:bg-[#0d1118]">{bField('db_path', 'db_path', '/workspace/data.db')}</div>
                            )}

                            <div>
                              <label className="block text-[11px] text-slate-500 mb-0.5">input_schema (JSON Schema)</label>
                              <Textarea mono rows={5} value={tt.schema} onChange={(e) => setToolTxt(idx, { schema: e.target.value })} spellCheck={false} className="p-2 text-[11px]" />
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

          {jsonErr && <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-rose-500">JSON Error: {jsonErr}</div>}

          <div className="flex justify-end gap-2 pt-2 border-t border-hairline">
            <Btn onClick={() => setEditorOpen(false)}>Cancel</Btn>
            <Btn type="submit" variant="primary" size="md" disabled={saving}>{saving ? 'Saving…' : 'Save SandboxType'}</Btn>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget} onClose={() => setDeleteTarget(null)} onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete SandboxType "${deleteTarget?.name ?? ''}"?`}
        description="Removes this SandboxType and its tools from /mcp. Active sandboxes referencing it block deletion unless Force is enabled."
        confirmLabel="Delete Type" danger busy={deleting}
        extra={<CheckBox checked={forceDelete} onChange={setForceDelete} label="Force delete (?force=true)" className="text-slate-600 dark:text-slate-300" />}
      />
    </div>
  );
}
