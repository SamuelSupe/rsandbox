import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUp,
  Code2,
  Download,
  Edit3,
  FileCode,
  FilePlus,
  Folder,
  FolderPlus,
  Link2,
  RefreshCw,
  Save,
  Trash2,
  Upload,
} from 'lucide-react';
import { api, describeError } from '../../api/client';
import type { FsEntryInfo, FsReadOutput } from '../../api/types';
import { useToast } from '../../state/toast';
import { ConfirmModal } from '../../components/SlideOver';
import { formatBytes } from '../../utils/format';

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

function highlightLine(line: string, ext: string): React.ReactNode {
  const trimmed = line.trimStart();
  if (
    trimmed.startsWith('#') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('--')
  ) {
    return <span className="text-slate-500 italic">{line}</span>;
  }
  if (ext === 'json') {
    const parts = line.split(/("[^"]*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?)/g);
    return parts.map((part, i) => {
      if (!part) return null;
      if (/^"[^"]*"\s*:$/.test(part)) {
        return (
          <span key={i} className="text-sky-600 dark:text-sky-400">
            {part}
          </span>
        );
      }
      if (/^".*"$/.test(part)) {
        return (
          <span key={i} className="text-emerald-600 dark:text-emerald-400">
            {part}
          </span>
        );
      }
      if (/^(true|false|null)$/.test(part)) {
        return (
          <span key={i} className="text-purple-600 dark:text-purple-400">
            {part}
          </span>
        );
      }
      if (/^-?\d/.test(part)) {
        return (
          <span key={i} className="text-amber-600 dark:text-amber-400">
            {part}
          </span>
        );
      }
      return <span key={i}>{part}</span>;
    });
  }
  const kwRegex =
    /\b(fn|pub|let|mut|const|var|function|return|if|else|for|while|match|struct|enum|impl|import|from|export|async|await|def|class|try|except|SELECT|FROM|WHERE|INSERT|INTO|VALUES|CREATE|TABLE|UPDATE|DELETE)\b/g;
  const parts = line.split(kwRegex);
  return parts.map((part, i) =>
    i % 2 === 1 ? (
      <span key={i} className="text-purple-600 dark:text-purple-400 font-medium">
        {part}
      </span>
    ) : (
      <span key={i}>{part}</span>
    ),
  );
}

export function FilesTab({ sandboxId }: { sandboxId: string }) {
  const { pushError, pushSuccess } = useToast();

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
  const [saving, setSaving] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  const [createKind, setCreateKind] = useState<'file' | 'folder' | null>(null);
  const [createPath, setCreatePath] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<FsEntryInfo | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Unsaved-changes guard when navigating away from a dirty open file
  const [pendingNav, setPendingNav] = useState<(() => void) | null>(null);

  const uploadInputRef = useRef<HTMLInputElement | null>(null);

  const loadDir = useCallback(
    async (dirPath: string) => {
      setLoadingDir(true);
      setDirError(null);
      try {
        const list = await api.fsList(sandboxId, dirPath);
        const sorted = [...list].sort((a, b) => {
          if (a.kind === 'dir' && b.kind !== 'dir') return -1;
          if (a.kind !== 'dir' && b.kind === 'dir') return 1;
          return a.name.localeCompare(b.name);
        });
        setEntries(sorted);
        setCurrentDir(dirPath);
      } catch (err) {
        setDirError(describeError(err));
        pushError('Failed to list directory', err);
      } finally {
        setLoadingDir(false);
      }
    },
    [sandboxId, pushError],
  );

  useEffect(() => {
    setSelectedPath(null);
    setFileData(null);
    setFileError(null);
    setEditorText('');
    setDirty(false);
    setPreviewMode(false);
    void loadDir('/workspace');
  }, [sandboxId, loadDir]);

  const openFile = useCallback(
    async (path: string) => {
      setLoadingFile(true);
      setSelectedPath(path);
      setFileError(null);
      try {
        const out = await api.fsRead(sandboxId, path);
        setFileData(out);
        setEditorText(out.encoding === 'utf-8' ? out.content : '');
        setDirty(false);
      } catch (err) {
        setFileError(describeError(err));
        setFileData(null);
        pushError('Failed to read file', err);
      } finally {
        setLoadingFile(false);
      }
    },
    [sandboxId, pushError],
  );

  const guardDirty = (action: () => void) => {
    if (dirty) {
      setPendingNav(() => action);
    } else {
      action();
    }
  };

  const editable = Boolean(fileData && fileData.encoding === 'utf-8' && !fileData.truncated);

  const handleSave = useCallback(async () => {
    if (!selectedPath || !editable || saving || !dirty) return;
    setSaving(true);
    try {
      const out = await api.fsWrite(sandboxId, selectedPath, editorText, false);
      pushSuccess('File saved', `${out.path} (${formatBytes(out.bytes_written)})`);
      setDirty(false);
      await openFile(selectedPath);
      await loadDir(currentDir);
    } catch (err) {
      pushError('Save file failed', err);
    } finally {
      setSaving(false);
    }
  }, [
    selectedPath,
    editable,
    saving,
    dirty,
    sandboxId,
    editorText,
    pushSuccess,
    openFile,
    loadDir,
    currentDir,
    pushError,
  ]);

  // Global Cmd/Ctrl+S save shortcut while editing an open UTF-8 file
  useEffect(() => {
    if (!selectedPath || !editable) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        if (dirty && !saving) {
          void handleSave();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedPath, editable, dirty, saving, handleSave]);

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = createPath.trim();
    if (!raw || !createKind) return;
    const full = raw.startsWith('/')
      ? raw
      : `${currentDir.replace(/\/$/, '')}/${raw.replace(/^\/+/, '')}`;
    setSaving(true);
    try {
      if (createKind === 'folder') {
        await api.fsMkdir(sandboxId, full);
        pushSuccess('Folder created', full);
        setCreateKind(null);
        setCreatePath('');
        await loadDir(currentDir);
      } else {
        await api.fsWrite(sandboxId, full, '', false);
        pushSuccess('File created', full);
        setCreateKind(null);
        setCreatePath('');
        await loadDir(currentDir);
        await openFile(full);
      }
    } catch (err) {
      pushError(`Create ${createKind} failed`, err);
    } finally {
      setSaving(false);
    }
  };

  const handleUploadFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setUploading(true);
    let uploaded = 0;
    try {
      for (const file of Array.from(fileList)) {
        if (file.size > MAX_UPLOAD_BYTES) {
          pushError(
            `Skipped ${file.name}`,
            `File exceeds ${formatBytes(MAX_UPLOAD_BYTES)} UTF-8 upload limit.`,
          );
          continue;
        }
        const buf = await file.arrayBuffer();
        let text: string;
        try {
          text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
        } catch {
          pushError(
            `Skipped ${file.name}`,
            'Binary file upload is not supported on text /fs/write endpoint (use UTF-8 text/code files).',
          );
          continue;
        }
        const dest = `${currentDir.replace(/\/$/, '')}/${file.name}`;
        await api.fsWrite(sandboxId, dest, text, false);
        uploaded += 1;
      }
      if (uploaded > 0) {
        pushSuccess('Upload complete', `Uploaded ${uploaded} file(s) to ${currentDir}`);
        await loadDir(currentDir);
      }
    } catch (err) {
      pushError('Upload failed', err);
    } finally {
      setUploading(false);
      if (uploadInputRef.current) uploadInputRef.current.value = '';
    }
  };

  const handleDownloadFile = () => {
    if (!fileData || !selectedPath) return;
    const filename = selectedPath.split('/').pop() || 'file';
    let blob: Blob;
    if (fileData.encoding === 'base64') {
      const binStr = atob(fileData.content);
      const bytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i++) {
        bytes[i] = binStr.charCodeAt(i);
      }
      blob = new Blob([bytes], { type: 'application/octet-stream' });
    } else {
      blob = new Blob([editable ? editorText : fileData.content], {
        type: 'text/plain;charset=utf-8',
      });
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDelete = async (entry: FsEntryInfo) => {
    setDeleting(true);
    try {
      await api.fsDelete(sandboxId, entry.path, entry.kind === 'dir');
      pushSuccess('Deleted', entry.path);
      if (selectedPath === entry.path) {
        setSelectedPath(null);
        setFileData(null);
        setEditorText('');
        setDirty(false);
      }
      setDeleteTarget(null);
      await loadDir(currentDir);
    } catch (err) {
      pushError('Delete failed', err);
    } finally {
      setDeleting(false);
    }
  };

  const goParent = () => {
    if (currentDir === '/workspace') return;
    const idx = currentDir.lastIndexOf('/');
    const parent = idx <= '/workspace'.length ? '/workspace' : currentDir.slice(0, idx);
    guardDirty(() => void loadDir(parent));
  };

  const fileExt = (selectedPath?.split('.').pop() ?? '').toLowerCase();

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      {/* Left Directory Pane with Drag-and-Drop Upload */}
      <div
        className={`surface-card rounded-xl lg:col-span-4 flex flex-col overflow-hidden min-h-[340px] lg:min-h-[440px] transition-colors ${
          dragActive ? 'ring-2 ring-emerald-500 bg-emerald-500/5' : ''
        }`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          void handleUploadFiles(e.dataTransfer.files);
        }}
      >
        <div className="flex items-center justify-between gap-2 border-b border-hairline px-3 py-2.5 bg-slate-50/70 dark:bg-[#0e1219]">
          <div className="flex items-center gap-1.5 min-w-0 font-mono text-xs">
            <button
              type="button"
              disabled={currentDir === '/workspace'}
              onClick={goParent}
              title="Parent directory"
              aria-label="Go to parent directory"
              className="rounded p-1 text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800 disabled:opacity-30 cursor-pointer"
            >
              <ArrowUp className="h-3.5 w-3.5" />
            </button>
            <span className="truncate font-semibold">{currentDir}</span>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => {
                setCreatePath('');
                setCreateKind((prev) => (prev === 'file' ? null : 'file'));
              }}
              title="New file"
              aria-label="Create new file"
              className="rounded p-1 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/15 cursor-pointer"
            >
              <FilePlus className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setCreatePath('');
                setCreateKind((prev) => (prev === 'folder' ? null : 'folder'));
              }}
              title="New folder"
              aria-label="Create new folder"
              className="rounded p-1 text-amber-600 dark:text-amber-400 hover:bg-amber-500/15 cursor-pointer"
            >
              <FolderPlus className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              disabled={uploading}
              onClick={() => uploadInputRef.current?.click()}
              title="Upload UTF-8 file(s) into current directory"
              aria-label="Upload files"
              className="rounded p-1 text-sky-600 dark:text-sky-400 hover:bg-sky-500/15 disabled:opacity-40 cursor-pointer"
            >
              <Upload className="h-3.5 w-3.5" />
            </button>
            <input
              ref={uploadInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => void handleUploadFiles(e.target.files)}
            />
            <button
              type="button"
              onClick={() => void loadDir(currentDir)}
              title="Refresh directory"
              aria-label="Refresh directory"
              className="rounded p-1 text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingDir ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {createKind && (
          <form
            onSubmit={(e) => void handleCreateSubmit(e)}
            className="border-b border-hairline p-2.5 bg-emerald-500/5 flex items-center gap-1.5"
          >
            <input
              type="text"
              autoFocus
              aria-label={createKind === 'folder' ? 'New folder name' : 'New file path'}
              value={createPath}
              onChange={(e) => setCreatePath(e.target.value)}
              placeholder={
                createKind === 'folder' ? 'e.g. src/utils' : 'e.g. notes.txt or sub/app.py'
              }
              className="flex-1 min-w-0 rounded border border-hairline bg-white dark:bg-[#0b0d12] px-2 py-1 font-mono text-xs focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={saving}
              className="rounded bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer shrink-0"
            >
              {createKind === 'folder' ? 'Mkdir' : 'Create'}
            </button>
          </form>
        )}

        <div className="flex-1 overflow-y-auto divide-y divide-slate-200/50 dark:divide-slate-800/60">
          {dirError ? (
            <div role="alert" className="p-4 text-xs text-rose-700 dark:text-rose-300 space-y-2">
              <div className="flex items-center gap-1.5 font-medium">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                Failed to list directory
              </div>
              <div className="text-[11px] break-words">{dirError}</div>
              <button
                type="button"
                onClick={() => void loadDir(currentDir)}
                className="rounded bg-rose-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-rose-500 cursor-pointer"
              >
                Retry
              </button>
            </div>
          ) : entries.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400 space-y-2.5">
              <div>Directory is empty. Drag &amp; drop text files here or create one below.</div>
              <div className="flex justify-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setCreatePath('');
                    setCreateKind('file');
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2.5 py-1 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <FilePlus className="h-3.5 w-3.5 text-emerald-500" />
                  New file
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setCreatePath('');
                    setCreateKind('folder');
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2.5 py-1 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <FolderPlus className="h-3.5 w-3.5 text-amber-500" />
                  New folder
                </button>
              </div>
            </div>
          ) : (
            entries.map((entry) => {
              const isSelected = selectedPath === entry.path;
              return (
                <div
                  key={entry.path}
                  className={`group flex items-center justify-between gap-2 px-2 py-1 text-xs ${
                    isSelected
                      ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                      : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => {
                      if (entry.kind === 'dir') {
                        guardDirty(() => void loadDir(entry.path));
                      } else if (entry.path !== selectedPath) {
                        guardDirty(() => void openFile(entry.path));
                      }
                    }}
                    className="flex flex-1 items-center gap-2 min-w-0 py-1 px-1 text-left cursor-pointer"
                  >
                    {entry.kind === 'dir' ? (
                      <Folder className="h-3.5 w-3.5 text-amber-500 shrink-0" />
                    ) : entry.kind === 'symlink' ? (
                      <Link2 className="h-3.5 w-3.5 text-cyan-500 shrink-0" />
                    ) : (
                      <FileCode className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                    )}
                    <span className="truncate font-mono">{entry.name}</span>
                  </button>
                  <div className="flex items-center gap-1.5 shrink-0 pr-1">
                    <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      {entry.kind === 'dir' ? 'dir' : formatBytes(entry.size)}
                    </span>
                    <button
                      type="button"
                      title={`Delete ${entry.name}`}
                      aria-label={`Delete ${entry.name}`}
                      onClick={() => setDeleteTarget(entry)}
                      className="rounded p-1 text-slate-400 opacity-65 sm:opacity-45 group-hover:opacity-100 focus-visible:opacity-100 hover:text-rose-500 hover:bg-rose-500/10 cursor-pointer transition-opacity"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="border-t border-hairline px-3 py-1.5 text-[10px] text-slate-500 bg-slate-50/50 dark:bg-[#0e1219]">
          {uploading
            ? 'Uploading files…'
            : dragActive
              ? 'Drop files to upload into ' + currentDir
              : 'Tip: drag & drop UTF-8 files here to upload'}
        </div>
      </div>

      {/* Right File Editor / Viewer Pane */}
      <div className="surface-card rounded-xl lg:col-span-8 flex flex-col overflow-hidden min-h-[380px] lg:min-h-[440px]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-2.5 bg-slate-50/70 dark:bg-[#0e1219] text-xs">
          <div className="font-mono truncate min-w-0">
            {selectedPath ? (
              <span>
                {selectedPath}{' '}
                {dirty && (
                  <span className="text-amber-600 dark:text-amber-400 font-semibold">
                    (unsaved)
                  </span>
                )}
              </span>
            ) : (
              <span className="text-slate-500 dark:text-slate-400">
                Select a file from /workspace to inspect, download, or edit
              </span>
            )}
          </div>
          {fileData && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                {formatBytes(fileData.size)} · {fileData.encoding}
              </span>
              {editable && (
                <button
                  type="button"
                  onClick={() => setPreviewMode((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  {previewMode ? (
                    <>
                      <Edit3 className="h-3 w-3" /> Edit
                    </>
                  ) : (
                    <>
                      <Code2 className="h-3 w-3" /> Highlighted
                    </>
                  )}
                </button>
              )}
              <button
                type="button"
                onClick={handleDownloadFile}
                className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                title="Download file"
              >
                <Download className="h-3 w-3" /> Download
              </button>
              {editable && (
                <button
                  type="button"
                  disabled={saving || !dirty}
                  onClick={() => void handleSave()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-40 cursor-pointer"
                >
                  <Save className="h-3.5 w-3.5" />
                  <span>{saving ? 'Saving…' : 'Save'}</span>
                  <kbd className="hidden sm:inline rounded bg-black/20 px-1 text-[10px] font-mono">
                    ⌘S
                  </kbd>
                </button>
              )}
            </div>
          )}
        </div>

        <div className="flex-1 flex flex-col">
          {loadingFile ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
              Reading file…
            </div>
          ) : fileError ? (
            <div role="alert" className="p-6 text-xs text-rose-700 dark:text-rose-300 space-y-2">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                Failed to read file
              </div>
              <div className="font-mono text-[11px] break-words">{fileError}</div>
              {selectedPath && (
                <button
                  type="button"
                  onClick={() => void openFile(selectedPath)}
                  className="rounded-lg bg-rose-600 px-3 py-1 text-xs font-medium text-white hover:bg-rose-500 cursor-pointer"
                >
                  Retry
                </button>
              )}
            </div>
          ) : !fileData ? (
            <div className="flex-1 flex flex-col items-center justify-center text-xs text-slate-500 dark:text-slate-400 p-8 text-center">
              <p className="max-w-md leading-relaxed">
                All filesystem reads, writes, uploads, and mkdir calls are strictly confined
                beneath{' '}
                <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px]">
                  /workspace
                </code>{' '}
                with symlink-escape and path-traversal enforcement.
              </p>
            </div>
          ) : !editable ? (
            <div className="p-5 space-y-3 text-xs">
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-amber-800 dark:text-amber-300 flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>
                  {fileData.encoding !== 'utf-8'
                    ? `Binary file (${fileData.encoding}, ${formatBytes(fileData.size)}) — use Download above to save locally.`
                    : `File truncated at ${formatBytes(fileData.size)} — inline editing disabled to prevent accidental truncation.`}
                </span>
              </div>
              <pre className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-3 font-mono text-[11px] overflow-auto max-h-80 break-all">
                {fileData.content.slice(0, 4000)}
              </pre>
            </div>
          ) : previewMode ? (
            <div className="flex-1 overflow-auto bg-slate-50/50 dark:bg-[#0b0d12] p-3 font-mono text-xs leading-relaxed">
              {editorText.split('\n').map((line, i) => (
                <div key={i} className="flex gap-3 hover:bg-slate-200/40 dark:hover:bg-slate-800/40 px-1">
                  <span className="w-9 shrink-0 select-none text-right text-slate-400 text-[11px]">
                    {i + 1}
                  </span>
                  <span className="whitespace-pre-wrap break-all flex-1">
                    {highlightLine(line, fileExt)}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <textarea
              aria-label={`Editor for ${selectedPath ?? 'file'}`}
              value={editorText}
              onChange={(e) => {
                setEditorText(e.target.value);
                setDirty(true);
              }}
              spellCheck={false}
              className="flex-1 w-full resize-none bg-transparent p-4 font-mono text-xs leading-relaxed focus:outline-none min-h-[360px]"
            />
          )}
        </div>
      </div>

      {/* Delete Entry Confirm Modal */}
      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete ${deleteTarget?.kind === 'dir' ? 'directory' : 'file'} "${deleteTarget?.name ?? ''}"?`}
        description={`Path: ${deleteTarget?.path ?? ''}${
          deleteTarget?.kind === 'dir' ? ' (recursive delete)' : ''
        }`}
        confirmLabel="Delete"
        danger
        busy={deleting}
      />

      {/* Unsaved Changes Guard Modal */}
      <ConfirmModal
        open={!!pendingNav}
        onClose={() => setPendingNav(null)}
        onConfirm={() => {
          const next = pendingNav;
          setPendingNav(null);
          setEditorText(fileData?.encoding === 'utf-8' ? fileData.content : '');
          setDirty(false);
          next?.();
        }}
        title="Discard unsaved changes?"
        description={`You have unsaved edits in ${selectedPath ?? 'the current file'}. Discard them and continue?`}
        confirmLabel="Discard & Continue"
        danger
      />
    </div>
  );
}
