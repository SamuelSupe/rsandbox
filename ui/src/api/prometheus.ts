export interface PromSample {
  name: string;
  labels: Record<string, string>;
  value: number;
  rawLine: string;
}

export interface PromMetricFamily {
  name: string;
  help: string;
  type: string;
  samples: PromSample[];
}

export interface HistogramStats {
  count: number;
  avgMs: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
}

export function parsePrometheusText(text: string): PromMetricFamily[] {
  const families = new Map<string, PromMetricFamily>();

  const ensure = (name: string): PromMetricFamily => {
    let f = families.get(name);
    if (!f) {
      f = { name, help: '', type: 'untyped', samples: [] };
      families.set(name, f);
    }
    return f;
  };

  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('# HELP ')) {
      const rest = line.slice(7);
      const sp = rest.indexOf(' ');
      if (sp > 0) {
        const name = rest.slice(0, sp);
        ensure(name).help = rest.slice(sp + 1);
      }
      continue;
    }
    if (line.startsWith('# TYPE ')) {
      const rest = line.slice(7);
      const sp = rest.indexOf(' ');
      if (sp > 0) {
        const name = rest.slice(0, sp);
        ensure(name).type = rest.slice(sp + 1);
      }
      continue;
    }
    if (line.startsWith('#')) continue;

    const braceStart = line.indexOf('{');
    let name: string;
    const labels: Record<string, string> = {};
    let afterLabels: string;

    if (braceStart !== -1) {
      name = line.slice(0, braceStart);
      const braceEnd = line.indexOf('}', braceStart);
      if (braceEnd === -1) continue;
      const labelBody = line.slice(braceStart + 1, braceEnd);
      const re = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(labelBody)) !== null) {
        labels[m[1]] = m[2].replace(/\\"/g, '"').replace(/\\\\/g, '\\');
      }
      afterLabels = line.slice(braceEnd + 1).trim();
    } else {
      const sp = line.search(/\s/);
      if (sp === -1) continue;
      name = line.slice(0, sp);
      afterLabels = line.slice(sp + 1).trim();
    }

    const valToken = afterLabels.split(/\s+/)[0];
    const value = Number(valToken);
    if (Number.isNaN(value)) continue;

    const baseName = name.endsWith('_bucket')
      ? name.slice(0, -7)
      : name.endsWith('_sum')
        ? name.slice(0, -4)
        : name.endsWith('_count')
          ? name.slice(0, -6)
          : name;

    const fam = families.has(name) ? ensure(name) : ensure(baseName);
    fam.samples.push({ name, labels, value, rawLine: line });
  }

  return Array.from(families.values()).sort((a, b) => a.name.localeCompare(b.name));
}

export function sumMetric(
  families: PromMetricFamily[],
  metricName: string,
  filter?: Record<string, string>,
): number {
  const fam = families.find((f) => f.name === metricName);
  if (!fam) return 0;
  let total = 0;
  for (const s of fam.samples) {
    if (s.name !== metricName) continue;
    if (filter && !Object.entries(filter).every(([k, v]) => s.labels[k] === v)) {
      continue;
    }
    total += s.value;
  }
  return total;
}

/**
 * Sums metric samples matching `metricName` while optionally excluding samples where any
 * `[labelKey, excludedValues]` matches (e.g. excluding UI/probe routes from HTTP totals).
 */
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
      const deltaCount = Math.max(count - prevCount, 1e-9);
      const frac = Math.min(1, Math.max(0, (target - prevCount) / deltaCount));
      return (prevBound + (bound - prevBound) * frac) * 1000;
    }
    prevBound = bound;
    prevCount = count;
  }
  return sorted[sorted.length - 1][0] * 1000;
}

/**
 * Extracts exact sample count & mean from `_count`/`_sum`, plus bucket-interpolated p50/p95.
 * Callers should display exact `avgMs` when `count < 5` so wide bucket boundaries don't inflate
 * low-N quantiles.
 */
export function getHistogramStats(
  families: PromMetricFamily[],
  metricName: string,
): HistogramStats {
  const fam = families.find((f) => f.name === metricName);
  if (!fam) return { count: 0, avgMs: null, p50Ms: null, p95Ms: null };

  const buckets = new Map<number, number>();
  let infTotal = 0;
  let countSum = 0;
  let sumSec = 0;

  for (const s of fam.samples) {
    if (s.name === `${metricName}_count`) {
      countSum += s.value;
    } else if (s.name === `${metricName}_sum`) {
      sumSec += s.value;
    } else if (s.name === `${metricName}_bucket`) {
      const leRaw = s.labels.le;
      if (!leRaw) continue;
      if (leRaw === '+Inf') {
        infTotal += s.value;
      } else {
        const le = Number(leRaw);
        if (!Number.isNaN(le)) {
          buckets.set(le, (buckets.get(le) ?? 0) + s.value);
        }
      }
    }
  }

  const count = Math.round(countSum || infTotal);
  if (count <= 0) return { count: 0, avgMs: null, p50Ms: null, p95Ms: null };

  const avgMs = countSum > 0 ? (sumSec / countSum) * 1000 : null;
  const sorted = Array.from(buckets.entries()).sort((a, b) => a[0] - b[0]);
  return {
    count,
    avgMs,
    p50Ms: interpolateBucketMs(sorted, infTotal || count, 0.5),
    p95Ms: interpolateBucketMs(sorted, infTotal || count, 0.95),
  };
}
