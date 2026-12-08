export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || Number.isNaN(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let val = bytes / 1024, idx = 0;
  while (val >= 1024 && idx < units.length - 1) { val /= 1024; idx++; }
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms == null || Number.isNaN(ms)) return '—';
  if (ms < 1) return `${(ms * 1000).toFixed(0)}µs`;
  if (ms < 1000) return `${Math.round(ms)}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)}s`;
  return `${Math.floor(ms / 60_000)}m ${Math.round((ms % 60_000) / 1000)}s`;
}

export function formatMicros(us: number | null | undefined): string {
  if (us == null) return '—';
  if (us < 1000) return `${us}µs`;
  return us < 1_000_000 ? `${(us / 1000).toFixed(1)}ms` : `${(us / 1_000_000).toFixed(2)}s`;
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diff = Math.round((Date.now() - ts) / 1000);
  if (Math.abs(diff) < 5) return 'just now';
  const a = Math.abs(diff);
  const unit = a < 60 ? `${a}s` : a < 3600 ? `${Math.floor(a / 60)}m` : a < 86400 ? `${Math.floor(a / 3600)}h` : `${Math.floor(a / 86400)}d`;
  return diff > 0 ? `${unit} ago` : `in ${unit}`;
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

export function shortDigest(digest: string | null | undefined, len = 12): string {
  if (!digest) return '—';
  const clean = digest.replace(/^sha256:/, '');
  return clean.length > len ? `${clean.slice(0, len)}…` : clean;
}

export function formatCpuCores(quotaUs?: number | null, periodUs = 100_000): string {
  if (!quotaUs || !periodUs) return 'Unlimited';
  const c = quotaUs / periodUs;
  return `${c % 1 === 0 ? c.toFixed(0) : c.toFixed(2)} vCPU`;
}
