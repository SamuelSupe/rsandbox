import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle, ArrowUp, Code2, Diff, Download, Edit3, FileCode, FilePlus, Folder,
  FolderPlus, Image as ImageIcon, Link2, RefreshCw, Save, Search, Trash2, Upload,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../../api/client';
import type { FsEntryInfo, FsGrepOutput, FsPatchOutput, FsReadOutput } from '../../api/types';
import { useAuth } from '../../state/auth';
import { useI18n } from '../../state/i18n';
import { useToast } from '../../state/toast';
import { ConfirmModal } from '../../components/SlideOver';
import { Btn, CheckBox, Input, ModeToggle, Textarea } from '../../components/ui';
import { buildSafeImageDataUrl, prepareFileDownload, resolveActiveFile, triggerBrowserDownload } from '../../utils/fileOps';
import { formatBytes } from '../../utils/format';

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const KW_RE = /\b(fn|pub|let|mut|const|var|function|return|if|else|for|while|match|struct|enum|impl|import|from|export|async|await|def|class|try|except|SELECT|FROM|WHERE|INSERT|INTO|VALUES|CREATE|TABLE|UPDATE|DELETE)\b/g;

const blobToBase64 = (blob: Blob) => new Promise<string>((resolve, reject) => {
  const r = new FileReader();
  r.onload = () => { const s = typeof r.result === 'string' ? r.result : ''; const i = s.indexOf(','); resolve(i >= 0 ? s.slice(i + 1) : s); };
  r.onerror = () => reject(r.error ?? new Error('Failed to encode file as base64'));
  r.readAsDataURL(blob);
});

function highlightLine(line: string, ext: string): React.ReactNode {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith('--')) return <span className="text-slate-500 italic">{line}</span>;
  if (ext === 'json') {
    return line.split(/("[^"]*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?)/g).map((part, i) => {
      if (!part) return null;
      const cls = /^"[^"]*"\s*:$/.test(part) ? 'text-sky-600 dark:text-sky-400'
        : /^".*"$/.test(part) ? 'text-emerald-600 dark:text-emerald-400'
        : /^(true|false|null)$/.test(part) ? 'text-purple-600 dark:text-purple-400'
        : /^-?\d/.test(part) ? 'text-amber-600 dark:text-amber-400' : '';
      return <span key={i} className={cls}>{part}</span>;
    });
  }
  return line.split(KW_RE).map((p, i) => i % 2 === 1 ? <span key={i} className="text-purple-600 dark:text-purple-400 font-medium">{p}</span> : <span key={i}>{p}</span>);
}

export function FilesTab({ sandboxId }: { sandboxId: string }) {
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  const { pushError, pushSuccess } = useToast();

  const [grep, setGrep] = useState({ open: false, pattern: '', glob: '', ignoreCase: true, fixed: false, busy: false, result: null as FsGrepOutput | null });
  const [patch, setPatch] = useState({ open: false, mode: 'search_replace' as 'search_replace' | 'unified_diff', old: '', next: '', all: false, diff: '', busy: false, preview: null as FsPatchOutput | null });

  const [currentDir, setCurrentDir] = useState('/workspace');
  const [entries, setEntries] = useState<FsEntryInfo[]>([]);
  const [loadingDir, setLoadingDir] = useState(false);
  const [dirError, setDirError] = useState<string | null>(null);

  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [fileData, setFileData] = useState<FsReadOutput | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [editorText, setEditorText] = useState('');
  const [dirty, setDirty] = useState(false);
  const [previewMode, setPreviewMode] = useState(false);
  const [loadingFile, setLoadingFile] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  const [createKind, setCreateKind] = useState<'file' | 'folder' | null>(null);
  const [createPath, setCreatePath] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<FsEntryInfo | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [pendingNav, setPendingNav] = useState<(() => void) | null>(null);

  const uploadRef = useRef<HTMLInputElement | null>(null);
  const aborts = useRef<{ dir?: AbortController; file?: AbortController; download?: AbortController; grep?: AbortController }>({});
  const gens = useRef({ dir: 0, file: 0 });

  const loadDir = useCallback(async (dirPath: string) => {
    aborts.current.dir?.abort();
    const ac = (aborts.current.dir = new AbortController());
    const gen = ++gens.current.dir;
    setLoadingDir(true); setDirError(null);
    try {
      const list = await api.fsList(sandboxId, dirPath, isAdmin, ac.signal);
      if (ac.signal.aborted || gen !== gens.current.dir) return;
      setEntries([...list].sort((a, b) => (a.kind === 'dir') !== (b.kind === 'dir') ? (a.kind === 'dir' ? -1 : 1) : a.name.localeCompare(b.name)));
      setCurrentDir(dirPath);
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err) || gen !== gens.current.dir) return;
      setDirError(describeError(err)); pushError('Failed to list directory', err);
    } finally { if (gen === gens.current.dir) setLoadingDir(false); }
  }, [sandboxId, isAdmin, pushError]);

  useEffect(() => {
    aborts.current.file?.abort(); aborts.current.download?.abort(); aborts.current.grep?.abort(); gens.current.file += 1;
    setSelectedPath(null); setFileData(null); setFileError(null); setEditorText(''); setDirty(false); setDownloading(false);
    setPreviewMode(false); setGrep((g) => ({ ...g, result: null })); setPatch((p) => ({ ...p, open: false, preview: null }));
    setCreateKind(null); setCreatePath(''); setDeleteTarget(null); setPendingNav(null); setDirError(null);
    void loadDir('/workspace');
    return () => { Object.values(aborts.current).forEach((c) => c?.abort()); };
  }, [sandboxId, loadDir]);

  const openFile = useCallback(async (path: string) => {
    aborts.current.file?.abort();
    const ac = (aborts.current.file = new AbortController());
    const gen = ++gens.current.file;
    setLoadingFile(true);
    setSelectedPath(path);
    setFileData(null);
    setFileError(null);
    setEditorText('');
    setDirty(false);
    setPatch((p) => ({ ...p, preview: null }));
    try {
      const out = await api.fsRead(sandboxId, path, 2 * 1024 * 1024, isAdmin, ac.signal);
      if (ac.signal.aborted || gen !== gens.current.file) return;
      if (out.path) setSelectedPath(out.path);
      setFileData(out); setEditorText(out.encoding === 'utf-8' ? out.content : ''); setDirty(false);
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err) || gen !== gens.current.file) return;
      setFileError(describeError(err)); setFileData(null); pushError('Failed to read file', err);
    } finally { if (gen === gens.current.file) setLoadingFile(false); }
  }, [sandboxId, isAdmin, pushError]);

  const guardDirty = (action: () => void) => (dirty ? setPendingNav(() => action) : action());
  const activeFile = resolveActiveFile(fileData, selectedPath);
  const readableText = Boolean(activeFile && activeFile.encoding === 'utf-8' && !activeFile.truncated);
  const editable = isAdmin && readableText;

  const handleSave = useCallback(async () => {
    if (!activeFile || !editable || saving || !dirty) return;
    const targetPath = activeFile.path;
    setSaving(true);
    try {
      const out = await api.fsWrite(sandboxId, targetPath, editorText, false);
      const savedPath = out.path || targetPath;
      pushSuccess('File saved', `${savedPath} (${formatBytes(out.bytes_written)})`);
      setDirty(false);
      await openFile(savedPath); await loadDir(currentDir);
    } catch (err) { pushError('Save file failed', err); }
    finally { setSaving(false); }
  }, [activeFile, editable, saving, dirty, sandboxId, editorText, pushSuccess, openFile, loadDir, currentDir, pushError]);

  useEffect(() => {
    if (!selectedPath || !editable) return;
    const onKey = (e: KeyboardEvent) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') { e.preventDefault(); if (dirty && !saving) void handleSave(); } };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selectedPath, editable, dirty, saving, handleSave]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = createPath.trim();
    if (!raw || !createKind) return;
    const full = raw.startsWith('/') ? raw : `${currentDir.replace(/\/$/, '')}/${raw.replace(/^\/+/, '')}`;
    setSaving(true);
    try {
      let createdFilePath: string | null = null;
      if (createKind === 'folder') {
        const out = await api.fsMkdir(sandboxId, full);
        pushSuccess('Folder created', out.created_dir || full);
      } else {
        const out = await api.fsWrite(sandboxId, full, '', false, true, 'utf-8', true);
        createdFilePath = out.path || full;
        pushSuccess('File created', createdFilePath);
      }
      setCreateKind(null); setCreatePath('');
      await loadDir(currentDir);
      if (createdFilePath) await openFile(createdFilePath);
    } catch (err) { pushError(`Create ${createKind} failed`, err); }
    finally { setSaving(false); }
  };

  const handleUpload = async (fileList: FileList | null) => {
    if (!fileList?.length) return;
    setUploading(true);
    let uploaded = 0;
    try {
      for (const file of Array.from(fileList)) {
        if (file.size > MAX_UPLOAD_BYTES) { pushError(`Skipped ${file.name}`, `File exceeds ${formatBytes(MAX_UPLOAD_BYTES)} upload limit.`); continue; }
        const dest = `${currentDir.replace(/\/$/, '')}/${file.name}`;
        const head = new Uint8Array(await file.slice(0, 8192).arrayBuffer());
        let isUtf8 = !head.includes(0), text = '';
        if (isUtf8) {
          try {
            const bytes = new Uint8Array(await file.arrayBuffer());
            if (bytes.includes(0)) isUtf8 = false;
            else text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
          } catch { isUtf8 = false; }
        }
        await api.fsWrite(sandboxId, dest, isUtf8 ? text : await blobToBase64(file), false, true, isUtf8 ? 'utf-8' : 'base64');
        uploaded++;
      }
      if (uploaded > 0) { pushSuccess('Upload complete', `Uploaded ${uploaded} file(s) to ${currentDir}`); await loadDir(currentDir); }
    } catch (err) { pushError('Upload failed', err); }
    finally { setUploading(false); if (uploadRef.current) uploadRef.current.value = ''; }
  };

  const handleRunGrep = async (e: React.FormEvent) => {
    e.preventDefault();
    const pat = grep.pattern.trim();
    if (!pat) return;
    aborts.current.grep?.abort();
    const ac = (aborts.current.grep = new AbortController());
    setGrep((g) => ({ ...g, busy: true }));
    try {
      const res = await api.fsGrep(sandboxId, pat, {
        base_path: currentDir, case_insensitive: grep.ignoreCase, fixed_strings: grep.fixed,
        auto_wake: isAdmin,
        ...(grep.glob.trim() ? { glob: grep.glob.trim() } : {}), max_matches: 150,
      }, ac.signal);
      if (!ac.signal.aborted) setGrep((g) => ({ ...g, result: res }));
    } catch (err) { if (!ac.signal.aborted && !isAbortError(err)) pushError('Workspace grep failed', err); }
    finally { if (!ac.signal.aborted) setGrep((g) => ({ ...g, busy: false })); }
  };

  const executePatch = async (dryRun: boolean) => {
    if (!selectedPath) return;
    setPatch((p) => ({ ...p, busy: true }));
    try {
      const out = await api.fsPatch(sandboxId, {
        path: selectedPath, mode: patch.mode,
        ...(patch.mode === 'search_replace' ? { edits: [{ old_string: patch.old, new_string: patch.next, replace_all: patch.all }] } : { diff: patch.diff }),
        dry_run: dryRun, auto_wake: true,
      });
      setPatch((p) => ({ ...p, preview: out }));
      if (!dryRun && out.applied) { pushSuccess('Patch applied', `${out.path} (${out.replacements} change(s))`); await openFile(selectedPath); await loadDir(currentDir); }
    } catch (err) { pushError(dryRun ? 'Patch preview failed' : 'Apply patch failed', err); }
    finally { setPatch((p) => ({ ...p, busy: false })); }
  };

  const handleDownload = async () => {
    if (!activeFile || loadingFile || downloading) return;
    const targetPath = activeFile.path;
    aborts.current.download?.abort();
    const ac = (aborts.current.download = new AbortController());
    setDownloading(true);
    try {
      const result = await prepareFileDownload({
        sandboxId,
        targetPath,
        activeFile,
        editable,
        dirty,
        editorText,
        autoWake: isAdmin,
        signal: ac.signal,
        fetchDownload: api.fsDownload,
      });
      if (ac.signal.aborted) return;
      triggerBrowserDownload(result.blob, result.filename);
    } catch (err) {
      if (!ac.signal.aborted && !isAbortError(err)) pushError('Download file failed', err);
    } finally {
      if (aborts.current.download === ac) {
        aborts.current.download = undefined;
        setDownloading(false);
      }
    }
  };

  const handleDelete = async (entry: FsEntryInfo) => {
    setDeleting(true);
    try {
      await api.fsDelete(sandboxId, entry.path, entry.kind === 'dir');
      pushSuccess('Deleted', entry.path);
      if (selectedPath === entry.path || (entry.kind === 'dir' && selectedPath?.startsWith(`${entry.path}/`))) {
        aborts.current.file?.abort(); gens.current.file += 1; setLoadingFile(false);
        setSelectedPath(null); setFileData(null); setEditorText(''); setDirty(false); setPatch((p) => ({ ...p, open: false, preview: null }));
      }
      setDeleteTarget(null); await loadDir(currentDir);
    } catch (err) { pushError('Delete failed', err); }
    finally { setDeleting(false); }
  };

  const goParent = () => {
    if (currentDir === '/workspace') return;
    const idx = currentDir.lastIndexOf('/');
    guardDirty(() => void loadDir(idx <= '/workspace'.length ? '/workspace' : currentDir.slice(0, idx)));
  };

  const fileExt = (selectedPath?.split('.').pop() ?? '').toLowerCase();
  const showHighlighted = previewMode || !isAdmin;
  const highlightedLines = useMemo(() => (showHighlighted ? editorText.split('\n').map((l) => highlightLine(l, fileExt)) : []), [showHighlighted, editorText, fileExt]);

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <div
        className={`surface-card rounded-xl lg:col-span-4 flex flex-col overflow-hidden min-h-[340px] lg:min-h-[440px] transition-colors ${isAdmin && dragActive ? 'ring-2 ring-emerald-500 bg-emerald-500/5' : ''}`}
        onDragOver={(e) => { if (!isAdmin) return; e.preventDefault(); if (!dragActive) setDragActive(true); }}
        onDragLeave={(e) => { if (!isAdmin) return; if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragActive(false); }}
        onDrop={(e) => { if (!isAdmin) return; e.preventDefault(); setDragActive(false); void handleUpload(e.dataTransfer.files); }}
      >
        <div className="flex items-center justify-between gap-2 border-b border-hairline px-3 py-2.5 bg-slate-50/70 dark:bg-[#0e1219]">
          <div className="flex items-center gap-1.5 min-w-0 font-mono text-xs">
            <button type="button" disabled={currentDir === '/workspace'} onClick={goParent} title="Parent directory" aria-label="Go to parent directory" className="rounded p-1 text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800 disabled:opacity-30 cursor-pointer"><ArrowUp className="h-3.5 w-3.5" /></button>
            <span className="truncate font-semibold">{currentDir}</span>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            {isAdmin && (
              <>
                <button type="button" onClick={() => { setCreatePath(''); setCreateKind((p) => (p === 'file' ? null : 'file')); }} title="New file" aria-label="Create new file" className="rounded p-1 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/15 cursor-pointer"><FilePlus className="h-3.5 w-3.5" /></button>
                <button type="button" onClick={() => { setCreatePath(''); setCreateKind((p) => (p === 'folder' ? null : 'folder')); }} title="New folder" aria-label="Create new folder" className="rounded p-1 text-amber-600 dark:text-amber-400 hover:bg-amber-500/15 cursor-pointer"><FolderPlus className="h-3.5 w-3.5" /></button>
              </>
            )}
            <button type="button" onClick={() => setGrep((g) => ({ ...g, open: !g.open }))} title="Search across workspace (fs/grep)" aria-label="Search across workspace" className={`rounded p-1 cursor-pointer ${grep.open ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-300' : 'text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800'}`}><Search className="h-3.5 w-3.5" /></button>
            {isAdmin && (
              <>
                <button type="button" disabled={uploading} onClick={() => uploadRef.current?.click()} title="Upload UTF-8 or binary file(s) into current directory" aria-label="Upload files" className="rounded p-1 text-sky-600 dark:text-sky-400 hover:bg-sky-500/15 disabled:opacity-40 cursor-pointer"><Upload className="h-3.5 w-3.5" /></button>
                <input ref={uploadRef} type="file" multiple className="hidden" onChange={(e) => void handleUpload(e.target.files)} />
              </>
            )}
            <button type="button" onClick={() => void loadDir(currentDir)} title="Refresh directory" aria-label="Refresh directory" className="rounded p-1 text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"><RefreshCw className={`h-3.5 w-3.5 ${loadingDir ? 'animate-spin' : ''}`} /></button>
          </div>
        </div>

        {createKind && (
          <form onSubmit={(e) => void handleCreate(e)} className="border-b border-hairline p-2.5 bg-emerald-500/5 flex items-center gap-1.5">
            <Input mono autoFocus aria-label={createKind === 'folder' ? 'New folder name' : 'New file path'} value={createPath} onChange={(e) => setCreatePath(e.target.value)} placeholder={createKind === 'folder' ? 'e.g. src/utils' : 'e.g. notes.txt or sub/app.py'} className="flex-1 min-w-0 !py-1 !px-2 bg-white dark:bg-[#0b0d12]" />
            <Btn type="submit" variant="primary" size="xs" disabled={saving}>{createKind === 'folder' ? 'Mkdir' : 'Create'}</Btn>
          </form>
        )}

        {grep.open && (
          <div className="border-b border-hairline p-2.5 bg-slate-50/90 dark:bg-[#0c1017] space-y-2 text-xs">
            <form onSubmit={(e) => void handleRunGrep(e)} className="space-y-1.5">
              <div className="flex items-center gap-1.5">
                <Input mono value={grep.pattern} onChange={(e) => setGrep((g) => ({ ...g, pattern: e.target.value }))} placeholder={`${t('files.grep')} pattern (regex or text)…`} className="flex-1 min-w-0 !py-1 !px-2 bg-white dark:bg-[#0b0d12]" />
                <Btn type="submit" variant="primary" size="xs" disabled={grep.busy || !grep.pattern.trim()}>{grep.busy ? '…' : t('files.grep')}</Btn>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
                <Input mono value={grep.glob} onChange={(e) => setGrep((g) => ({ ...g, glob: e.target.value }))} placeholder="glob e.g. *.py" className="!w-28 !py-0.5 !px-1.5 text-[11px] bg-white dark:bg-[#0b0d12]" />
                <CheckBox checked={grep.ignoreCase} onChange={(v) => setGrep((g) => ({ ...g, ignoreCase: v }))} label="Aa" className="!text-[11px]" />
                <CheckBox checked={grep.fixed} onChange={(v) => setGrep((g) => ({ ...g, fixed: v }))} label="Literal" className="!text-[11px]" />
              </div>
            </form>
            {grep.result && (
              <div className="max-h-44 overflow-y-auto space-y-1 border-t border-hairline pt-1.5">
                <div className="text-[10px] font-mono text-slate-500">{grep.result.matches.length} match(es) across {grep.result.files_scanned} file(s){grep.result.truncated ? ' (truncated)' : ''}</div>
                {grep.result.matches.length === 0 ? <div className="text-[11px] text-slate-500">No matches found.</div>
                  : grep.result.matches.map((m, i) => (
                    <button key={`${m.path}:${m.line}:${i}`} type="button" onClick={() => guardDirty(() => void openFile(m.path))} className="w-full text-left rounded px-1.5 py-1 hover:bg-emerald-500/10 cursor-pointer block">
                      <div className="font-mono text-[10px] text-emerald-700 dark:text-emerald-400 truncate">{m.path}:{m.line}</div>
                      <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 truncate">{m.text}</div>
                    </button>
                  ))}
              </div>
            )}
          </div>
        )}

        <div className="flex-1 overflow-y-auto divide-y divide-slate-200/50 dark:divide-slate-800/60">
          {dirError ? (
            <div role="alert" className="p-4 text-xs text-rose-700 dark:text-rose-300 space-y-2">
              <div className="flex items-center gap-1.5 font-medium"><AlertTriangle className="h-3.5 w-3.5 shrink-0" /> Failed to list directory</div>
              <div className="text-[11px] break-words">{dirError}</div>
              <Btn variant="danger" size="xs" onClick={() => void loadDir(currentDir)}>Retry</Btn>
            </div>
          ) : entries.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400 space-y-2.5">
              <div>{isAdmin ? 'Directory is empty. Drag & drop text files here or create one below.' : 'Directory is empty.'}</div>
              {isAdmin && (
                <div className="flex justify-center gap-2">
                  <Btn size="xs" onClick={() => { setCreatePath(''); setCreateKind('file'); }}><FilePlus className="h-3.5 w-3.5 text-emerald-500" /> New file</Btn>
                  <Btn size="xs" onClick={() => { setCreatePath(''); setCreateKind('folder'); }}><FolderPlus className="h-3.5 w-3.5 text-amber-500" /> New folder</Btn>
                </div>
              )}
            </div>
          ) : entries.map((entry) => (
            <div key={entry.path} className={`group flex items-center justify-between gap-2 px-2 py-1 text-xs ${selectedPath === entry.path ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'}`}>
              <button type="button" onClick={() => entry.kind === 'dir' ? guardDirty(() => void loadDir(entry.path)) : entry.path !== selectedPath ? guardDirty(() => void openFile(entry.path)) : undefined} className="flex flex-1 items-center gap-2 min-w-0 py-1 px-1 text-left cursor-pointer">
                {entry.kind === 'dir' ? <Folder className="h-3.5 w-3.5 text-amber-500 shrink-0" /> : entry.kind === 'symlink' ? <Link2 className="h-3.5 w-3.5 text-cyan-500 shrink-0" /> : <FileCode className="h-3.5 w-3.5 text-slate-400 shrink-0" />}
                <span className="truncate font-mono">{entry.name}</span>
              </button>
              <div className="flex items-center gap-1.5 shrink-0 pr-1">
                <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">{entry.kind === 'dir' ? 'dir' : formatBytes(entry.size)}</span>
                {isAdmin && (
                  <button type="button" title={`Delete ${entry.name}`} aria-label={`Delete ${entry.name}`} onClick={() => setDeleteTarget(entry)} className="rounded p-1 text-slate-400 opacity-65 sm:opacity-45 group-hover:opacity-100 focus-visible:opacity-100 hover:text-rose-500 hover:bg-rose-500/10 cursor-pointer transition-opacity">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>

        <div className="border-t border-hairline px-3 py-1.5 text-[10px] text-slate-500 bg-slate-50/50 dark:bg-[#0e1219]">
          {isAdmin ? (uploading ? 'Uploading files…' : dragActive ? `Drop files to upload into ${currentDir}` : 'Tip: drag & drop UTF-8 or binary files (images, data) to upload') : t('role.readOnlyNotice')}
        </div>
      </div>

      <div className="surface-card rounded-xl lg:col-span-8 flex flex-col overflow-hidden min-h-[380px] lg:min-h-[440px]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-2.5 bg-slate-50/70 dark:bg-[#0e1219] text-xs">
          <div className="font-mono truncate min-w-0">
            {selectedPath ? <span>{selectedPath} {dirty && <span className="text-amber-600 dark:text-amber-400 font-semibold">(unsaved)</span>}</span>
              : <span className="text-slate-500 dark:text-slate-400">Select a file from /workspace to inspect, download, or edit</span>}
          </div>
          {activeFile && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                {formatBytes(activeFile.size_bytes ?? activeFile.size)} · {activeFile.encoding}{activeFile.mime_type ? ` · ${activeFile.mime_type}` : ''}
              </span>
              {editable && (
                <>
                  <Btn size="xs" variant={patch.open ? 'emeraldSoft' : 'secondary'} onClick={() => setPatch((p) => ({ ...p, preview: null, open: !p.open }))}><Diff className="h-3 w-3" /> {t('files.patch')}</Btn>
                  <Btn size="xs" onClick={() => setPreviewMode((v) => !v)}>{previewMode ? <><Edit3 className="h-3 w-3" /> Edit</> : <><Code2 className="h-3 w-3" /> Highlighted</>}</Btn>
                </>
              )}
              <Btn size="xs" disabled={loadingFile || downloading} onClick={() => void handleDownload()} title="Download full file">
                <Download className="h-3 w-3" /> {downloading ? 'Downloading…' : 'Download'}
              </Btn>
              {editable && (
                <Btn size="xs" variant="primary" disabled={saving || !dirty} onClick={() => void handleSave()}>
                  <Save className="h-3.5 w-3.5" /> <span>{saving ? 'Saving…' : 'Save'}</span>
                  <kbd className="hidden sm:inline rounded bg-black/20 px-1 text-[10px] font-mono">⌘S</kbd>
                </Btn>
              )}
            </div>
          )}
        </div>

        {patch.open && editable && selectedPath && (
          <div className="border-b border-hairline bg-slate-50/90 dark:bg-[#0d1118] p-3 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <ModeToggle solid value={patch.mode} onChange={(mode) => setPatch((p) => ({ ...p, mode }))} options={[{ value: 'search_replace', label: 'Search & Replace' }, { value: 'unified_diff', label: 'Unified Diff' }]} />
              <div className="flex items-center gap-1.5">
                <Btn size="xs" disabled={patch.busy} onClick={() => void executePatch(true)}>Dry Run Preview</Btn>
                <Btn size="xs" variant="primary" disabled={patch.busy} onClick={() => (dirty ? guardDirty(() => void executePatch(false)) : void executePatch(false))}>Apply Patch</Btn>
              </div>
            </div>
            {patch.mode === 'search_replace' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <div>
                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">old_string</label>
                  <Textarea mono rows={2} value={patch.old} onChange={(e) => setPatch((p) => ({ ...p, old: e.target.value }))} spellCheck={false} className="bg-white dark:bg-[#0b0d12] p-1.5 text-[11px]" />
                </div>
                <div>
                  <label className="block text-[10px] uppercase text-slate-500 mb-0.5">new_string</label>
                  <Textarea mono rows={2} value={patch.next} onChange={(e) => setPatch((p) => ({ ...p, next: e.target.value }))} spellCheck={false} className="bg-white dark:bg-[#0b0d12] p-1.5 text-[11px]" />
                </div>
                <CheckBox checked={patch.all} onChange={(all) => setPatch((p) => ({ ...p, all }))} label="replace_all" className="!text-[11px]" />
              </div>
            ) : (
              <Textarea mono rows={4} value={patch.diff} onChange={(e) => setPatch((p) => ({ ...p, diff: e.target.value }))} placeholder="@@ -1,3 +1,3 @@" spellCheck={false} className="bg-white dark:bg-[#0b0d12] p-2 text-[11px]" />
            )}
            {patch.preview && (
              <div className="space-y-1">
                <div className="font-mono text-[10px] text-slate-500">
                  {patch.preview.dry_run ? 'DRY RUN' : 'APPLIED'} · +{patch.preview.lines_added} / -{patch.preview.lines_removed} · {patch.preview.replacements} replacement(s)
                </div>
                <pre className="rounded-lg bg-[#0d1117] p-2 font-mono text-[11px] text-emerald-200 overflow-auto max-h-40">{patch.preview.diff_preview || '(no diff output)'}</pre>
              </div>
            )}
          </div>
        )}

        <div className="flex-1 flex flex-col">
          {loadingFile ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">Reading file…</div>
          ) : fileError ? (
            <div role="alert" className="p-6 text-xs text-rose-700 dark:text-rose-300 space-y-2">
              <div className="flex items-center gap-1.5 font-semibold"><AlertTriangle className="h-4 w-4 shrink-0" /> Failed to read file</div>
              <div className="font-mono text-[11px] break-words">{fileError}</div>
              {selectedPath && <Btn variant="danger" size="xs" onClick={() => void openFile(selectedPath)}>Retry</Btn>}
            </div>
          ) : !activeFile ? (
            <div className="flex-1 flex flex-col items-center justify-center text-xs text-slate-500 dark:text-slate-400 p-8 text-center">
              <p className="max-w-md leading-relaxed">All filesystem reads, writes, uploads, and mkdir calls are strictly confined beneath <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px]">/workspace</code> with symlink-escape and path-traversal enforcement.</p>
            </div>
          ) : !readableText ? (
            <div className="p-5 space-y-3 text-xs">
              {(() => {
                const safeImgSrc = activeFile.encoding === 'base64' && !activeFile.truncated
                  ? buildSafeImageDataUrl(activeFile.mime_type, activeFile.content)
                  : null;
                return safeImgSrc ? (
                  <div className="space-y-3">
                    <div className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-emerald-800 dark:text-emerald-300">
                      <ImageIcon className="h-4 w-4 shrink-0" /> Image preview ({activeFile.mime_type}, {formatBytes(activeFile.size_bytes ?? activeFile.size)})
                    </div>
                    <div className="rounded-xl border border-hairline bg-slate-100/70 dark:bg-[#0b0d12] p-4 flex items-center justify-center">
                      <img src={safeImgSrc} alt={activeFile.path} className="max-h-96 max-w-full rounded shadow-sm object-contain" />
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-amber-800 dark:text-amber-300 flex items-center gap-2">
                      <AlertTriangle className="h-4 w-4 shrink-0" />
                      <span>{activeFile.truncated
                        ? `Preview truncated at ${formatBytes(activeFile.size_bytes ?? activeFile.size)} — inline editing disabled; use Download above to fetch the full file.`
                        : `Binary file (${activeFile.mime_type ?? activeFile.encoding}, ${formatBytes(activeFile.size_bytes ?? activeFile.size)}) — use Download above to save locally.`}</span>
                    </div>
                    <pre className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-3 font-mono text-[11px] overflow-auto max-h-80 break-all">{activeFile.content.slice(0, 4000)}</pre>
                  </>
                );
              })()}
            </div>
          ) : showHighlighted ? (
            <div className="flex-1 overflow-auto bg-slate-50/50 dark:bg-[#0b0d12] p-3 font-mono text-xs leading-relaxed">
              {highlightedLines.map((node, i) => (
                <div key={i} className="flex gap-3 hover:bg-slate-200/40 dark:hover:bg-slate-800/40 px-1">
                  <span className="w-9 shrink-0 select-none text-right text-slate-400 text-[11px]">{i + 1}</span>
                  <span className="whitespace-pre-wrap break-all flex-1">{node}</span>
                </div>
              ))}
            </div>
          ) : (
            <textarea aria-label={`Editor for ${selectedPath ?? 'file'}`} value={editorText} onChange={(e) => { setEditorText(e.target.value); setDirty(true); }} spellCheck={false} className="flex-1 w-full resize-none bg-transparent p-4 font-mono text-xs leading-relaxed focus:outline-none min-h-[360px]" />
          )}
        </div>
      </div>

      <ConfirmModal
        open={!!deleteTarget} onClose={() => setDeleteTarget(null)} onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete ${deleteTarget?.kind === 'dir' ? 'directory' : 'file'} "${deleteTarget?.name ?? ''}"?`}
        description={`Path: ${deleteTarget?.path ?? ''}${deleteTarget?.kind === 'dir' ? ' (recursive delete)' : ''}`}
        confirmLabel="Delete" danger busy={deleting}
      />

      <ConfirmModal
        open={!!pendingNav} onClose={() => setPendingNav(null)}
        onConfirm={() => { const next = pendingNav; setPendingNav(null); setEditorText(activeFile?.encoding === 'utf-8' ? activeFile.content : ''); setDirty(false); next?.(); }}
        title="Discard unsaved changes?"
        description={`You have unsaved edits in ${selectedPath ?? 'the current file'}. Discard them and continue?`}
        confirmLabel="Discard & Continue" danger
      />
    </div>
  );
}
