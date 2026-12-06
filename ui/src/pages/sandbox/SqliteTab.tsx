import React, { useEffect, useState } from 'react';
import { AlertTriangle, Database, Play, RefreshCw, ShieldAlert, Table2 } from 'lucide-react';
import { api, describeError } from '../../api/client';
import type { DbExecOutput, DbQueryOutput, DbSchemaOutput } from '../../api/types';
import { useToast } from '../../state/toast';
import { ConfirmModal } from '../../components/SlideOver';
import { formatBytes } from '../../utils/format';

const DEFAULT_DB_PATH = '/workspace/data.db';

export function SqliteTab({ sandboxId }: { sandboxId: string }) {
  const { pushError, pushSuccess } = useToast();

  const [dbPath, setDbPath] = useState(DEFAULT_DB_PATH);
  const [schema, setSchema] = useState<DbSchemaOutput | null>(null);
  const [loadingSchema, setLoadingSchema] = useState(false);
  const [schemaError, setSchemaError] = useState<string | null>(null);

  const [mode, setMode] = useState<'query' | 'exec'>('query');
  const [sql, setSql] = useState('SELECT name, type FROM sqlite_master ORDER BY name;');
  const [paramsText, setParamsText] = useState('');
  const [running, setRunning] = useState(false);

  const [queryOut, setQueryOut] = useState<DbQueryOutput | null>(null);
  const [execOut, setExecOut] = useState<DbExecOutput | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [confirmExecOpen, setConfirmExecOpen] = useState(false);

  const loadSchema = async (path = dbPath) => {
    setLoadingSchema(true);
    setSchemaError(null);
    try {
      const s = await api.dbSchema(sandboxId, path);
      setSchema(s);
    } catch (err) {
      setSchemaError(describeError(err));
      pushError('Failed to inspect SQLite schema', err);
    } finally {
      setLoadingSchema(false);
    }
  };

  useEffect(() => {
    setQueryOut(null);
    setExecOut(null);
    setRunError(null);
    void loadSchema(DEFAULT_DB_PATH);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sandboxId]);

  const parseParams = (): unknown => {
    const trimmed = paramsText.trim();
    if (!trimmed) return undefined;
    return JSON.parse(trimmed);
  };

  const runQuery = async () => {
    let params: unknown;
    try {
      params = parseParams();
    } catch (e) {
      const msg = describeError(e);
      setQueryOut(null);
      setExecOut(null);
      setRunError(`Invalid JSON params: ${msg}`);
      pushError('Invalid JSON params', e);
      return;
    }
    setRunning(true);
    setExecOut(null);
    setRunError(null);
    try {
      const out = await api.dbQuery(sandboxId, sql, params, dbPath);
      setQueryOut(out);
    } catch (err) {
      // Clear stale query rows so an invalid SQL statement never appears to return old data
      setQueryOut(null);
      setRunError(describeError(err));
      pushError('SQLite query failed', err);
    } finally {
      setRunning(false);
    }
  };

  const runExec = async () => {
    let params: unknown;
    try {
      params = parseParams();
    } catch (e) {
      const msg = describeError(e);
      setExecOut(null);
      setQueryOut(null);
      setRunError(`Invalid JSON params: ${msg}`);
      pushError('Invalid JSON params', e);
      return;
    }
    setRunning(true);
    setQueryOut(null);
    setRunError(null);
    try {
      const out = await api.dbExec(sandboxId, sql, params, dbPath);
      setExecOut(out);
      setConfirmExecOpen(false);
      pushSuccess(
        'SQLite write executed',
        `${out.statements_executed} stmt(s), ${out.changes} row(s) changed`,
      );
      await loadSchema(dbPath);
    } catch (err) {
      setExecOut(null);
      setConfirmExecOpen(false);
      setRunError(describeError(err));
      pushError('SQLite exec failed', err);
    } finally {
      setRunning(false);
    }
  };

  const triggerSubmit = () => {
    if (!sql.trim() || running) return;
    if (mode === 'query') {
      void runQuery();
    } else {
      setConfirmExecOpen(true);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    triggerSubmit();
  };

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      {/* Left Schema Sidebar */}
      <div className="surface-card rounded-xl lg:col-span-4 flex flex-col overflow-hidden min-h-[360px] lg:min-h-[420px]">
        <div className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] p-3 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <label
              htmlFor="sqlite-db-path"
              className="font-semibold inline-flex items-center gap-1.5"
            >
              <Database className="h-3.5 w-3.5 text-emerald-500" />
              SQLite Schema
            </label>
            <button
              type="button"
              onClick={() => void loadSchema(dbPath)}
              className="rounded p-1 text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
              title="Reload schema"
              aria-label="Reload SQLite schema"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingSchema ? 'animate-spin' : ''}`} />
            </button>
          </div>
          <div className="flex gap-1.5">
            <input
              id="sqlite-db-path"
              type="text"
              aria-label="SQLite database file path"
              value={dbPath}
              onChange={(e) => setDbPath(e.target.value)}
              className="flex-1 min-w-0 rounded border border-hairline bg-white dark:bg-[#0b0d12] px-2 py-1 font-mono text-[11px]"
            />
            <button
              type="button"
              onClick={() => void loadSchema(dbPath)}
              className="rounded border border-hairline px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
            >
              Load
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-3 space-y-2.5 text-xs">
          {schemaError ? (
            <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-rose-700 dark:text-rose-300 space-y-2">
              <div className="flex items-center gap-1.5 font-medium">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                Schema load failed
              </div>
              <div className="text-[11px] break-words">{schemaError}</div>
              <button
                type="button"
                onClick={() => void loadSchema(dbPath)}
                className="rounded bg-rose-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-rose-500 cursor-pointer"
              >
                Retry
              </button>
            </div>
          ) : !schema ? (
            <div className="text-center text-slate-500 dark:text-slate-400 py-8">
              Loading schema…
            </div>
          ) : !schema.exists ? (
            <div className="text-center text-slate-500 dark:text-slate-400 py-8 space-y-1.5 px-2">
              <p>Database does not exist yet at</p>
              <code className="inline-block rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] break-all">
                {schema.db_path}
              </code>
              <p className="text-[11px] pt-1">
                Switch to Write/DDL mode and run <code>CREATE TABLE ...</code> to initialize it.
              </p>
            </div>
          ) : schema.tables.length === 0 ? (
            <div className="text-center text-slate-500 dark:text-slate-400 py-8 space-y-1.5 px-2">
              <div className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                Database Ready (0 tables)
              </div>
              <p className="text-[11px]">
                Initialized at <code className="font-mono">{schema.db_path}</code>. Run SQL queries
                or switch to Write/DDL mode to create tables.
              </p>
            </div>
          ) : (
            schema.tables.map((t) => (
              <div key={t.name} className="surface-subtle rounded-lg p-2.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setMode('query');
                      setRunError(null);
                      setSql(`SELECT * FROM "${t.name.replace(/"/g, '""')}" LIMIT 50;`);
                    }}
                    className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Table2 className="h-3.5 w-3.5" />
                    {t.name}
                  </button>
                  <span className="font-mono text-[10px] uppercase text-slate-500 dark:text-slate-400">
                    {t.kind}
                  </span>
                </div>
                <div className="space-y-0.5 pl-1 font-mono text-[11px]">
                  {t.columns.map((c) => (
                    <div
                      key={c.name}
                      className="flex items-center justify-between text-slate-600 dark:text-slate-400"
                    >
                      <span>
                        {c.name}
                        {c.pk > 0 && (
                          <span className="ml-1 text-[9px] text-amber-600 dark:text-amber-400 font-semibold">
                            PK
                          </span>
                        )}
                      </span>
                      <span className="text-[10px] opacity-85">
                        {c.col_type || 'ANY'}
                        {c.notnull ? ' NOT NULL' : ''}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Right Query / Exec Console */}
      <div className="surface-card rounded-xl lg:col-span-8 flex flex-col overflow-hidden min-h-[380px] lg:min-h-[420px]">
        <form onSubmit={handleSubmit} className="border-b border-hairline p-3.5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex rounded-lg border border-hairline p-0.5 bg-slate-50 dark:bg-[#0b0d12]">
              <button
                type="button"
                onClick={() => setMode('query')}
                className={`rounded px-2.5 py-1 font-medium cursor-pointer ${
                  mode === 'query'
                    ? 'bg-white dark:bg-[#181e2a] shadow-sm text-emerald-700 dark:text-emerald-300'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Read-Only Query (SELECT)
              </button>
              <button
                type="button"
                onClick={() => setMode('exec')}
                className={`rounded px-2.5 py-1 font-medium cursor-pointer ${
                  mode === 'exec'
                    ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Write / DDL Exec
              </button>
            </div>

            <button
              type="submit"
              disabled={running || !sql.trim()}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50 cursor-pointer ${
                mode === 'exec'
                  ? 'bg-amber-600 hover:bg-amber-500'
                  : 'bg-emerald-600 hover:bg-emerald-500'
              }`}
            >
              <Play className="h-3.5 w-3.5" />
              {running ? 'Running…' : mode === 'exec' ? 'Execute Write SQL' : 'Run Query'}
              <kbd className="hidden sm:inline rounded bg-black/20 px-1 text-[10px] font-mono">
                ⌘↵
              </kbd>
            </button>
          </div>

          {mode === 'exec' && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              <span>
                Write/DDL mode executes with SQLite authorizer &amp; <code>journal_mode=DELETE</code>{' '}
                (sync-safe). Requires confirmation.
              </span>
            </div>
          )}

          <textarea
            rows={5}
            aria-label="SQL statement editor"
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                triggerSubmit();
              }
            }}
            spellCheck={false}
            placeholder="SELECT * FROM items LIMIT 50;"
            className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2.5 font-mono text-xs leading-relaxed focus:border-emerald-500 focus:outline-none"
          />

          <input
            type="text"
            aria-label="Optional bound JSON parameters"
            value={paramsText}
            onChange={(e) => setParamsText(e.target.value)}
            placeholder='Optional bound JSON params, e.g. ["alice", 42] or {"id": 1}'
            className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-[11px] focus:border-emerald-500 focus:outline-none"
          />
        </form>

        {/* Results Pane */}
        <div className="flex-1 overflow-auto p-3.5 text-xs">
          {runError && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3.5 text-rose-700 dark:text-rose-300 space-y-1"
            >
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{mode === 'exec' ? 'SQLite Write Error' : 'SQLite Query Error'}</span>
              </div>
              <pre className="font-mono text-[11px] whitespace-pre-wrap break-words">{runError}</pre>
            </div>
          )}

          {execOut && !runError && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 font-mono text-xs text-emerald-700 dark:text-emerald-300 space-y-1">
              <div className="font-semibold">Execution Succeeded</div>
              <div>
                statements={execOut.statements_executed} · changes={execOut.changes} ·
                last_insert_rowid={execOut.last_insert_rowid} · db_size=
                {formatBytes(execOut.db_size_bytes)}
              </div>
            </div>
          )}

          {queryOut && !runError && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                <span>
                  {queryOut.row_count} row(s)
                  {queryOut.truncated ? ' (truncated at max_rows)' : ''}
                </span>
                <span className="truncate">{queryOut.db_path}</span>
              </div>
              {queryOut.columns.length === 0 ? (
                <div className="text-slate-500 dark:text-slate-400">Query returned no columns.</div>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-hairline">
                  <table className="w-full text-left font-mono text-[11px]">
                    <thead>
                      <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-slate-600 dark:text-slate-400">
                        {queryOut.columns.map((col) => (
                          <th key={col} className="px-3 py-2 font-semibold whitespace-nowrap">
                            {col}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/50 dark:divide-slate-800/60">
                      {queryOut.rows.map((row, rIdx) => (
                        <tr key={rIdx} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                          {queryOut.columns.map((col) => {
                            const val = row[col];
                            return (
                              <td key={col} className="px-3 py-1.5 max-w-xs truncate">
                                {val === null || val === undefined ? (
                                  <span className="text-slate-400 italic">NULL</span>
                                ) : typeof val === 'object' ? (
                                  JSON.stringify(val)
                                ) : (
                                  String(val)
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {!queryOut && !execOut && !runError && (
            <div className="py-10 text-center text-slate-500 dark:text-slate-400">
              Run a read-only SELECT query or switch to Write/DDL mode to inspect or modify the
              sandbox SQLite database. Press <kbd className="rounded border border-hairline px-1 font-mono text-[10px]">⌘↵</kbd> to execute.
            </div>
          )}
        </div>
      </div>

      <ConfirmModal
        open={confirmExecOpen}
        onClose={() => setConfirmExecOpen(false)}
        onConfirm={() => void runExec()}
        title="Execute mutating SQLite statement?"
        description={`Target database: ${dbPath}`}
        confirmLabel="Execute Write SQL"
        danger
        busy={running}
        extra={
          <pre className="rounded-lg bg-slate-100 dark:bg-[#0b0d12] border border-hairline p-2.5 font-mono text-[11px] max-h-36 overflow-auto whitespace-pre-wrap">
            {sql}
          </pre>
        }
      />
    </div>
  );
}
