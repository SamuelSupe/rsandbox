import type { FsReadOutput } from '../api/types';

export interface FsDownloadResult {
  blob: Blob;
  path: string;
  size: number;
}

export type FsDownloadFetcher = (
  sandboxId: string,
  path: string,
  autoWake: boolean,
  signal?: AbortSignal,
) => Promise<FsDownloadResult>;

export interface PrepareFileDownloadParams {
  sandboxId: string;
  targetPath: string;
  activeFile: FsReadOutput | null;
  editable: boolean;
  dirty: boolean;
  editorText: string;
  autoWake: boolean;
  signal?: AbortSignal;
  fetchDownload: FsDownloadFetcher;
}

export interface PreparedDownload {
  blob: Blob;
  filename: string;
  path: string;
}

export function filenameFromPath(path: string): string {
  const clean = path.replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  const base = idx >= 0 ? clean.slice(idx + 1) : clean;
  return base || 'file';
}

export function resolveActiveFile(fileData: FsReadOutput | null, selectedPath: string | null): FsReadOutput | null {
  if (!fileData || !selectedPath) return null;
  return fileData.path === selectedPath ? fileData : null;
}

/**
 * Prepares a complete file download whose filename is strictly bound to the
 * exact path that was read, avoiding preview truncation (2 MiB cap) and
 * file-switch content/filename races.
 */
export async function prepareFileDownload(params: PrepareFileDownloadParams): Promise<PreparedDownload> {
  const { sandboxId, targetPath, activeFile, editable, dirty, editorText, autoWake, signal, fetchDownload } = params;
  // Only download from the local editor buffer when the user has unsaved edits
  // for this exact, non-truncated UTF-8 file.
  if (editable && dirty && activeFile && activeFile.path === targetPath && !activeFile.truncated) {
    return {
      blob: new Blob([editorText], { type: 'text/plain;charset=utf-8' }),
      filename: filenameFromPath(activeFile.path),
      path: activeFile.path,
    };
  }
  const downloaded = await fetchDownload(sandboxId, targetPath, autoWake, signal);
  const boundPath = downloaded.path || targetPath;
  return {
    blob: downloaded.blob,
    filename: filenameFromPath(boundPath),
    path: boundPath,
  };
}

export function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator === 'undefined' || !navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      return false;
    }
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export const SAFE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);
const BASE64_BODY_RE = /^[A-Za-z0-9+/=\r\n]+$/;

export function isSafePreviewImageMime(mime: string | null | undefined): boolean {
  if (typeof mime !== 'string') return false;
  return SAFE_IMAGE_MIMES.has(mime.trim().toLowerCase());
}

export function buildSafeImageDataUrl(mime: string | null | undefined, base64: string | null | undefined): string | null {
  if (!isSafePreviewImageMime(mime) || typeof base64 !== 'string') return null;
  const cleanB64 = base64.replace(/\s+/g, '');
  if (!cleanB64 || !BASE64_BODY_RE.test(cleanB64)) return null;
  return `data:${mime!.trim().toLowerCase()};base64,${cleanB64}`;
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}
