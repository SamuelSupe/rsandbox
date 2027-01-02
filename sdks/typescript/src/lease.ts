import type { LeaseTicket } from "./types.js";

const DEFAULT_UNREACHABLE_BACKOFF_MS = 5_000;
export const DEFAULT_MAX_ENTRIES = 1024;
const FORBIDDEN_URL_CHARS_RE = /[\s\x00-\x1f\x7f]/;

export function validateWorkerDirectUrl(raw: string): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed || FORBIDDEN_URL_CHARS_RE.test(trimmed)) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
  if (!parsed.hostname || parsed.username || parsed.password || parsed.search || parsed.hash) return undefined;
  return trimmed.replace(/\/+$/, "");
}

const normalizeTicket = (t: LeaseTicket, cleanUrl: string): LeaseTicket => ({ ...t, worker_direct_url: cleanUrl });

function raceWithAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (val) => { signal.removeEventListener("abort", onAbort); resolve(val); },
      (err) => { signal.removeEventListener("abort", onAbort); reject(err); },
    );
  });
}

export class LeaseTicketCache {
  private readonly marginMs: number;
  private readonly backoffMs: number;
  private readonly maxEntries: number;
  private readonly entries = new Map<string, { ticket: LeaseTicket; expiresMs: number; effectiveMarginMs: number }>();
  private readonly backoffUntil = new Map<string, number>();
  private readonly inflight = new Map<string, Promise<LeaseTicket | undefined>>();
  private invalidationSeq = 0;
  private clearSeq = 0;
  private readonly invalidatedAt = new Map<string, number>();

  constructor(
    refreshMarginSeconds = 15,
    unreachableBackoffSeconds = DEFAULT_UNREACHABLE_BACKOFF_MS / 1000,
    maxEntries = DEFAULT_MAX_ENTRIES,
  ) {
    this.marginMs = Math.max(1, refreshMarginSeconds) * 1000;
    this.backoffMs = Math.max(0.5, unreachableBackoffSeconds) * 1000;
    this.maxEntries = Math.max(1, Math.trunc(maxEntries));
  }

  private pruneExpiredEntries(nowMs: number): void {
    for (const [k, entry] of this.entries) {
      if (entry.expiresMs - nowMs <= entry.effectiveMarginMs) this.entries.delete(k);
    }
  }

  private pruneExpiredBackoffs(nowMs: number): void {
    for (const [k, deadline] of this.backoffUntil) {
      if (nowMs >= deadline) this.backoffUntil.delete(k);
    }
  }

  pruneExpired(nowMs = Date.now()): void {
    this.pruneExpiredEntries(nowMs);
    this.pruneExpiredBackoffs(nowMs);
  }

  get size(): number { return this.entries.size; }
  get backoffSize(): number { return this.backoffUntil.size; }

  get(sandboxId: string, nowMs = Date.now()): LeaseTicket | undefined {
    const entry = this.entries.get(sandboxId);
    if (!entry) return undefined;
    if (entry.expiresMs - nowMs <= entry.effectiveMarginMs) { this.entries.delete(sandboxId); return undefined; }
    // LRU touch: move to most-recently-used position
    this.entries.delete(sandboxId);
    this.entries.set(sandboxId, entry);
    return entry.ticket;
  }

  isInBackoff(sandboxId: string, nowMs = Date.now()): boolean {
    const deadline = this.backoffUntil.get(sandboxId);
    if (deadline === undefined) return false;
    if (nowMs >= deadline) { this.backoffUntil.delete(sandboxId); return false; }
    return true;
  }

  markUnreachable(sandboxId: string, expectedTicket?: string, backoffMs = this.backoffMs): void {
    this.invalidate(sandboxId, expectedTicket);
    if (backoffMs > 0) {
      const nowMs = Date.now();
      if (!this.backoffUntil.has(sandboxId) && this.backoffUntil.size >= this.maxEntries) {
        this.pruneExpiredBackoffs(nowMs);
        while (this.backoffUntil.size >= this.maxEntries) {
          const oldest = this.backoffUntil.keys().next().value;
          if (oldest === undefined) break;
          this.backoffUntil.delete(oldest);
        }
      }
      this.backoffUntil.delete(sandboxId);
      this.backoffUntil.set(sandboxId, nowMs + backoffMs);
    }
  }

  private recordInvalidation(sandboxId: string): void {
    this.invalidationSeq += 1;
    if (!this.invalidatedAt.has(sandboxId) && this.invalidatedAt.size >= this.maxEntries) {
      const oldest = this.invalidatedAt.keys().next().value;
      if (oldest !== undefined) this.invalidatedAt.delete(oldest);
    }
    this.invalidatedAt.delete(sandboxId);
    this.invalidatedAt.set(sandboxId, this.invalidationSeq);
  }

  private isStaleSince(sandboxId: string, startSeq: number): boolean {
    return this.clearSeq > startSeq || (this.invalidatedAt.get(sandboxId) ?? 0) > startSeq;
  }

  put(sandboxId: string, ticket: LeaseTicket, nowMs = Date.now(), minSeq?: number): void {
    if (ticket.sandbox_id !== sandboxId) return;
    const cleanUrl = validateWorkerDirectUrl(ticket.worker_direct_url);
    if (!cleanUrl) return;
    const expiresMs = Date.parse(ticket.expires_at);
    if (Number.isNaN(expiresMs)) return;
    const ttlMs = Math.max(0, expiresMs - nowMs);
    const effectiveMarginMs = ttlMs > 0 ? Math.min(this.marginMs, Math.max(1_000, ttlMs / 3)) : this.marginMs;
    if (minSeq !== undefined && expiresMs - nowMs <= effectiveMarginMs) return;
    if (minSeq !== undefined && this.isStaleSince(sandboxId, minSeq)) return;
    const cur = this.entries.get(sandboxId);
    if (cur && (ticket.lease_epoch < cur.ticket.lease_epoch || (ticket.lease_epoch === cur.ticket.lease_epoch && expiresMs <= cur.expiresMs))) return;
    if (!cur && this.entries.size >= this.maxEntries) {
      this.pruneExpiredEntries(nowMs);
      while (this.entries.size >= this.maxEntries) {
        const oldest = this.entries.keys().next().value;
        if (oldest === undefined) break;
        this.entries.delete(oldest);
      }
    }
    this.entries.delete(sandboxId);
    this.entries.set(sandboxId, { ticket: normalizeTicket(ticket, cleanUrl), expiresMs, effectiveMarginMs });
    this.backoffUntil.delete(sandboxId);
  }

  invalidate(sandboxId: string, expectedTicket?: string): void {
    if (expectedTicket === undefined) {
      this.entries.delete(sandboxId);
      this.backoffUntil.delete(sandboxId);
      this.recordInvalidation(sandboxId);
      return;
    }
    if (this.entries.get(sandboxId)?.ticket.ticket === expectedTicket) this.entries.delete(sandboxId);
  }

  async getOrMint(
    sandboxId: string,
    mintFn: () => Promise<LeaseTicket | undefined>,
    signal?: AbortSignal,
  ): Promise<LeaseTicket | undefined> {
    if (signal?.aborted) throw signal.reason ?? new DOMException("Aborted", "AbortError");
    if (this.isInBackoff(sandboxId)) return undefined;
    const cached = this.get(sandboxId);
    if (cached) return cached;
    let promise = this.inflight.get(sandboxId);
    if (!promise) {
      const startSeq = this.invalidationSeq;
      const run = (async () => {
        try {
          const ticket = await mintFn();
          if (!ticket?.worker_direct_url) return undefined;
          if (this.isStaleSince(sandboxId, startSeq)) return undefined;
          this.put(sandboxId, ticket, Date.now(), startSeq);
          if (this.isStaleSince(sandboxId, startSeq)) return undefined;
          return this.get(sandboxId);
        } catch {
          return undefined;
        }
      })();
      promise = run.finally(() => { if (this.inflight.get(sandboxId) === promise) this.inflight.delete(sandboxId); });
      this.inflight.set(sandboxId, promise);
    }
    return raceWithAbort(promise, signal);
  }

  clear(): void {
    this.entries.clear();
    this.backoffUntil.clear();
    this.inflight.clear();
    this.invalidationSeq += 1;
    this.clearSeq = this.invalidationSeq;
    this.invalidatedAt.clear();
  }
}
