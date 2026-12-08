export interface PromSample { name: string; labels: Record<string, string>; value: number; rawLine: string; }
export interface PromMetricFamily { name: string; help: string; type: string; samples: PromSample[]; }
export interface HistogramStats { count: number; avgMs: number | null; p50Ms: number | null; p95Ms: number | null; }

/** Quote-aware Prometheus label scanner respecting "...", \", \\, and \n escapes (handles {id} in routes). */
function parseLabeledSample(line: string, braceStart: number): { name: string; labels: Record<string, string>; after: string } | null {
  const name = line.slice(0, braceStart);
  const labels: Record<string, string> = {};
  const n = line.length;
  let i = braceStart + 1;

  while (i < n) {
    while (i < n && (line[i] === ' ' || line[i] === '\t' || line[i] === ',')) i++;
    if (i >= n || line[i] === '}') break;
    const kStart = i;
    while (i < n && line[i] !== '=' && line[i] !== '}' && line[i] !== ' ' && line[i] !== '\t') i++;
    const key = line.slice(kStart, i);
    while (i < n && (line[i] === ' ' || line[i] === '\t')) i++;
    if (line[i] !== '=') return null;
    i++;
    while (i < n && (line[i] === ' ' || line[i] === '\t')) i++;
    if (line[i] !== '"') return null;
    i++;
    let val = '';
    let closed = false;
    while (i < n) {
      const ch = line[i++];
      if (ch === '\\' && i < n) {
        const esc = line[i++];
        val += esc === 'n' ? '\n' : esc;
      } else if (ch === '"') {
        closed = true;
        break;
      } else {
        val += ch;
      }
    }
    if (!closed) return null;
    if (key) labels[key] = val;
  }

  if (i >= n || line[i] !== '}') return null;
  return { name, labels, after: line.slice(i + 1).trim() };
}

export function parsePrometheusText(text: string): PromMetricFamily[] {
  const families = new Map<string, PromMetricFamily>();
  const ensure = (name: string): PromMetricFamily => {
    let f = families.get(name);
    if (!f) families.set(name, (f = { name, help: '', type: 'untyped', samples: [] }));
    return f;
  };

  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('# HELP ') || line.startsWith('# TYPE ')) {
      const rest = line.slice(7);
      const sp = rest.indexOf(' ');
      if (sp > 0) {
        const fam = ensure(rest.slice(0, sp));
        if (line[2] === 'H') fam.help = rest.slice(sp + 1);
        else fam.type = rest.slice(sp + 1);
      }
      continue;
    }
    if (line.startsWith('#')) continue;

    const sp0 = line.search(/\s/);
    const braceStart = line.indexOf('{');
    let name: string;
    let labels: Record<string, string> = {};
    let afterLabels: string;

    if (braceStart !== -1 && (sp0 === -1 || braceStart < sp0)) {
      const parsed = parseLabeledSample(line, braceStart);
      if (!parsed) continue;
      ({ name, labels, after: afterLabels } = parsed);
    } else {
      if (sp0 === -1) continue;
      name = line.slice(0, sp0);
      afterLabels = line.slice(sp0 + 1).trim();
    }

    const value = Number(afterLabels.split(/\s+/)[0]);
    if (Number.isNaN(value)) continue;
    const baseName = name.replace(/_(bucket|sum|count)$/, '');
    const fam = families.has(name) ? ensure(name) : ensure(baseName);
    fam.samples.push({ name, labels, value, rawLine: line });
  }

  return Array.from(families.values()).sort((a, b) => a.name.localeCompare(b.name));
}

export function sumMetric(families: PromMetricFamily[], metricName: string, filter?: Record<string, string>): number {
  const fam = families.find((f) => f.name === metricName);
  if (!fam) return 0;
  let total = 0;
  for (const s of fam.samples) {
    if (s.name !== metricName) continue;
    if (filter && !Object.entries(filter).every(([k, v]) => s.labels[k] === v)) continue;
    total += s.value;
  }
  return total;
}

export function sumMetricExcluding(
  families: PromMetricFamily[],
  metricName: string,
  excludeLabel: string,
  excludedValues: ReadonlySet<string>,
): number {
  const fam = families.find((f) => f.name === metricName);
  if (!fam) return 0;
  let total = 0;
  for (const s of fam.samples) {
    if (s.name !== metricName) continue;
    const val = s.labels[excludeLabel];
    if (val && excludedValues.has(val)) continue;
    total += s.value;
  }
  return total;
}

function interpolateBucketMs(sorted: [number, number][], total: number, q: number): number | null {
  if (total <= 0 || sorted.length === 0) return null;
  const target = total * q;
  let prevBound = 0;
  let prevCount = 0;
  for (const [bound, count] of sorted) {
    if (count >= target) {
      const frac = Math.min(1, Math.max(0, (target - prevCount) / Math.max(count - prevCount, 1e-9)));
      return (prevBound + (bound - prevBound) * frac) * 1000;
    }
    prevBound = bound;
    prevCount = count;
  }
  return sorted[sorted.length - 1][0] * 1000;
}

export function getHistogramStats(families: PromMetricFamily[], metricName: string): HistogramStats {
  const fam = families.find((f) => f.name === metricName);
  if (!fam) return { count: 0, avgMs: null, p50Ms: null, p95Ms: null };

  const buckets = new Map<number, number>();
  let infTotal = 0, countSum = 0, sumSec = 0;
  for (const s of fam.samples) {
    if (s.name === `${metricName}_count`) countSum += s.value;
    else if (s.name === `${metricName}_sum`) sumSec += s.value;
    else if (s.name === `${metricName}_bucket` && s.labels.le) {
      if (s.labels.le === '+Inf') infTotal += s.value;
      else {
        const le = Number(s.labels.le);
        if (!Number.isNaN(le)) buckets.set(le, (buckets.get(le) ?? 0) + s.value);
      }
    }
  }

  const count = Math.round(countSum || infTotal);
  if (count <= 0) return { count: 0, avgMs: null, p50Ms: null, p95Ms: null };
  const sorted = Array.from(buckets.entries()).sort((a, b) => a[0] - b[0]);
  return {
    count,
    avgMs: countSum > 0 ? (sumSec / countSum) * 1000 : null,
    p50Ms: interpolateBucketMs(sorted, infTotal || count, 0.5),
    p95Ms: interpolateBucketMs(sorted, infTotal || count, 0.95),
  };
}
