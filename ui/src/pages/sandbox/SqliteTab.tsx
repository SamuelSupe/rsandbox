import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, Database, Play, RefreshCw, ShieldAlert, Table2 } from 'lucide-react';
import { api, describeError, isAbortError } from '../../api/client';
import type { DbExecOutput, DbQueryOutput, DbSchemaOutput } from '../../api/types';
import { useAuth } from '../../state/auth';
import { useToast } from '../../state/toast';
import { ConfirmModal } from '../../components/SlideOver';
import { Badge, Btn, Card, Input, ModeToggle, Textarea } from '../../components/ui';
import { formatBytes } from '../../utils/format';

const DEFAULT_DB_PATH = '/workspace/data.db';

export function SqliteTab({ sandboxId }: { sandboxId: string }) {
  const { isAdmin } = useAuth();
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

  const aborts = useRef<{ schema?: AbortController; sql?: AbortController }>({});
  const sbxGenRef = useRef(0);

  const loadSchema = useCallback(async (path: string) => {
    aborts.current.schema?.abort();
    const ac = (aborts.current.schema = new AbortController());
    const gen = sbxGenRef.current;
    setLoadingSchema(true); setSchemaError(null);
    try {
      const res = await api.dbSchema(sandboxId, path, isAdmin, ac.signal);
      if (ac.signal.aborted || gen !== sbxGenRef.current) return;
      setSchema(res);
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err) || gen !== sbxGenRef.current) return;
      setSchemaError(describeError(err)); pushError('Failed to inspect SQLite schema', err);
    } finally {
      if (!ac.signal.aborted && gen === sbxGenRef.current) setLoadingSchema(false);
    }
  }, [sandboxId, isAdmin, pushError]);

  const effectiveMode: 'query' | 'exec' = isAdmin ? mode : 'query';

  useEffect(() => {
    sbxGenRef.current += 1;
    Object.values(aborts.current).forEach((c) => c?.abort());
    aborts.current = {};
    setDbPath(DEFAULT_DB_PATH);
    setSchema(null); setSchemaError(null);
    setQueryOut(null); setExecOut(null); setRunError(null); setConfirmExecOpen(false); setRunning(false);
    void loadSchema(DEFAULT_DB_PATH);
    return () => {
      sbxGenRef.current += 1;
      Object.values(aborts.current).forEach((c) => c?.abort());
    };
  }, [sandboxId, isAdmin, loadSchema]);

  const executeSql = async (isWrite: boolean) => {
    let params: unknown;
    try { params = paramsText.trim() ? JSON.parse(paramsText.trim()) : undefined; }
    catch (e) { setQueryOut(null); setExecOut(null); setRunError(`Invalid JSON params: ${describeError(e)}`); pushError('Invalid JSON params', e); return; }

    aborts.current.sql?.abort();
    const ac = (aborts.current.sql = new AbortController());
    const gen = sbxGenRef.current;
    setRunning(true); setRunError(null);
    if (isWrite) setQueryOut(null); else setExecOut(null);
    try {
      if (isWrite) {
        const out = await api.dbExec(sandboxId, sql, params, dbPath, true, ac.signal);
        if (ac.signal.aborted || gen !== sbxGenRef.current) return;
        setExecOut(out); setConfirmExecOpen(false);
        pushSuccess('SQLite write executed', `${out.statements_executed} stmt(s), ${out.changes} row(s) changed`);
        await loadSchema(dbPath);
      } else {
        const out = await api.dbQuery(sandboxId, sql, params, dbPath, 200, isAdmin, ac.signal);
        if (ac.signal.aborted || gen !== sbxGenRef.current) return;
        setQueryOut(out);
      }
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err) || gen !== sbxGenRef.current) return;
      if (isWrite) { setExecOut(null); setConfirmExecOpen(false); } else setQueryOut(null);
      setRunError(describeError(err));
      pushError(isWrite ? 'SQLite exec failed' : 'SQLite query failed', err);
    } finally {
      if (aborts.current.sql === ac) {
        aborts.current.sql = undefined;
        if (gen === sbxGenRef.current) setRunning(false);
      }
    }
  };

  const triggerSubmit = () => { if (!sql.trim() || running) return; if (effectiveMode === 'query') void executeSql(false); else setConfirmExecOpen(true); };

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <Card className="lg:col-span-4 flex flex-col overflow-hidden min-h-[360px] lg:min-h-[420px]">
        <div className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] p-3 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <label htmlFor="sqlite-db-path" className="font-semibold inline-flex items-center gap-1.5"><Database className="h-3.5 w-3.5 text-emerald-500" /> SQLite Schema</label>
            <button type="button" onClick={() => void loadSchema(dbPath)} className="rounded p-1 text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer" title="Reload schema" aria-label="Reload SQLite schema">
              <RefreshCw className={`h-3.5 w-3.5 ${loadingSchema ? 'animate-spin' : ''}`} />
            </button>
          </div>
          <div className="flex gap-1.5">
            <Input id="sqlite-db-path" mono aria-label="SQLite database file path" value={dbPath} onChange={(e) => setDbPath(e.target.value)} className="flex-1 min-w-0 !py-1 !px-2 text-[11px] bg-white dark:bg-[#0b0d12]" />
            <Btn size="xs" onClick={() => void loadSchema(dbPath)}>Load</Btn>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-3 space-y-2.5 text-xs">
          {schemaError ? (
            <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-rose-700 dark:text-rose-300 space-y-2">
              <div className="flex items-center gap-1.5 font-medium"><AlertTriangle className="h-3.5 w-3.5 shrink-0" /> Schema load failed</div>
              <div className="text-[11px] break-words">{schemaError}</div>
              <Btn variant="danger" size="xs" onClick={() => void loadSchema(dbPath)}>Retry</Btn>
            </div>
          ) : !schema ? (
            <div className="text-center text-slate-500 dark:text-slate-400 py-8">Loading schema…</div>
          ) : !schema.exists ? (
            <div className="text-center text-slate-500 dark:text-slate-400 py-8 space-y-1.5 px-2">
              <p>Database does not exist yet at</p>
              <code className="inline-block rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] break-all">{schema.db_path}</code>
              {isAdmin && <p className="text-[11px] pt-1">Switch to Write/DDL mode and run <code>CREATE TABLE ...</code> to initialize it.</p>}
            </div>
          ) : schema.tables.length === 0 ? (
            <div className="text-center text-slate-500 dark:text-slate-400 py-8 space-y-1.5 px-2">
              <Badge pill tone="emerald">Database Ready (0 tables)</Badge>
              <p className="text-[11px]">Initialized at <code className="font-mono">{schema.db_path}</code>.{isAdmin ? ' Run SQL queries or switch to Write/DDL mode to create tables.' : ' No tables defined yet.'}</p>
            </div>
          ) : schema.tables.map((t) => (
            <div key={t.name} className="surface-subtle rounded-lg p-2.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <button type="button" onClick={() => { setMode('query'); setRunError(null); setSql(`SELECT * FROM "${t.name.replace(/"/g, '""')}" LIMIT 50;`); }} className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-1.5 cursor-pointer">
                  <Table2 className="h-3.5 w-3.5" /> {t.name}
                </button>
                <span className="font-mono text-[10px] uppercase text-slate-500 dark:text-slate-400">{t.kind}</span>
              </div>
              <div className="space-y-0.5 pl-1 font-mono text-[11px]">
                {t.columns.map((c) => (
                  <div key={c.name} className="flex items-center justify-between text-slate-600 dark:text-slate-400">
                    <span>{c.name}{c.pk > 0 && <span className="ml-1 text-[9px] text-amber-600 dark:text-amber-400 font-semibold">PK</span>}</span>
                    <span className="text-[10px] opacity-85">{c.col_type || 'ANY'}{c.notnull ? ' NOT NULL' : ''}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card className="lg:col-span-8 flex flex-col overflow-hidden min-h-[380px] lg:min-h-[420px]">
        <form onSubmit={(e) => { e.preventDefault(); triggerSubmit(); }} className="border-b border-hairline p-3.5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <ModeToggle
              value={effectiveMode}
              onChange={(m) => setMode(isAdmin ? m : 'query')}
              options={isAdmin ? [{ value: 'query', label: 'Read-Only Query (SELECT)' }, { value: 'exec', label: 'Write / DDL Exec' }] : [{ value: 'query', label: 'Read-Only Query (SELECT)' }]}
            />
            <Btn type="submit" disabled={running || !sql.trim()} className={effectiveMode === 'exec' ? 'bg-amber-600 text-white hover:bg-amber-500 border-0' : 'bg-emerald-600 text-white hover:bg-emerald-500 border-0'}>
              <Play className="h-3.5 w-3.5" /> {running ? 'Running…' : effectiveMode === 'exec' ? 'Execute Write SQL' : 'Run Query'}
              <kbd className="hidden sm:inline rounded bg-black/20 px-1 text-[10px] font-mono">⌘↵</kbd>
            </Btn>
          </div>
          {effectiveMode === 'exec' && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              <span>Write/DDL mode executes with SQLite authorizer &amp; <code>journal_mode=DELETE</code> (sync-safe). Requires confirmation.</span>
            </div>
          )}
          <Textarea mono rows={5} aria-label="SQL statement editor" value={sql} onChange={(e) => setSql(e.target.value)} onKeyDown={(e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); triggerSubmit(); } }} spellCheck={false} placeholder="SELECT * FROM items LIMIT 50;" className="p-2.5 leading-relaxed" />
          <Input mono aria-label="Optional bound JSON parameters" value={paramsText} onChange={(e) => setParamsText(e.target.value)} placeholder='Optional bound JSON params, e.g. ["alice", 42] or {"id": 1}' className="text-[11px]" />
        </form>

        <div className="flex-1 overflow-auto p-3.5 text-xs">
          {runError && (
            <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3.5 text-rose-700 dark:text-rose-300 space-y-1">
              <div className="flex items-center gap-1.5 font-semibold"><AlertTriangle className="h-4 w-4 shrink-0" /> {effectiveMode === 'exec' ? 'SQLite Write Error' : 'SQLite Query Error'}</div>
              <pre className="font-mono text-[11px] whitespace-pre-wrap break-words">{runError}</pre>
            </div>
          )}
          {execOut && !runError && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 font-mono text-xs text-emerald-700 dark:text-emerald-300 space-y-1">
              <div className="font-semibold">Execution Succeeded</div>
              <div>statements={execOut.statements_executed} · changes={execOut.changes} · last_insert_rowid={execOut.last_insert_rowid} · db_size={formatBytes(execOut.db_size_bytes)}</div>
            </div>
          )}
          {queryOut && !runError && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                <span>{queryOut.row_count} row(s){queryOut.truncated ? ' (truncated at max_rows)' : ''}</span>
                <span className="truncate">{queryOut.db_path}</span>
              </div>
              {queryOut.columns.length === 0 ? <div className="text-slate-500 dark:text-slate-400">Query returned no columns.</div> : (
                <div className="overflow-x-auto rounded-lg border border-hairline">
                  <table className="w-full text-left font-mono text-[11px]">
                    <thead>
                      <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-slate-600 dark:text-slate-400">
                        {queryOut.columns.map((c) => <th key={c} className="px-3 py-2 font-semibold whitespace-nowrap">{c}</th>)}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/50 dark:divide-slate-800/60">
                      {queryOut.rows.map((row, rIdx) => (
                        <tr key={rIdx} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                          {queryOut.columns.map((col) => {
                            const val = row[col];
                            return <td key={col} className="px-3 py-1.5 max-w-xs truncate">{val == null ? <span className="text-slate-400 italic">NULL</span> : typeof val === 'object' ? JSON.stringify(val) : String(val)}</td>;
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
              Run a read-only SELECT query or switch to Write/DDL mode to inspect or modify the sandbox SQLite database. Press <kbd className="rounded border border-hairline px-1 font-mono text-[10px]">⌘↵</kbd> to execute.
            </div>
          )}
        </div>
      </Card>

      <ConfirmModal
        open={confirmExecOpen} onClose={() => setConfirmExecOpen(false)} onConfirm={() => void executeSql(true)}
        title="Execute mutating SQLite statement?" description={`Target database: ${dbPath}`} confirmLabel="Execute Write SQL" danger busy={running}
        extra={<pre className="rounded-lg bg-slate-100 dark:bg-[#0b0d12] border border-hairline p-2.5 font-mono text-[11px] max-h-36 overflow-auto whitespace-pre-wrap">{sql}</pre>}
      />
    </div>
  );
}
