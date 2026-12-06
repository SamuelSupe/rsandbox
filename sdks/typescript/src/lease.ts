import type { LeaseTicket } from "./types.js";

const DEFAULT_UNREACHABLE_BACKOFF_MS = 5_000;

export class LeaseTicketCache {
  private readonly marginMs: number;
  private readonly backoffMs: number;
  private readonly entries = new Map<
    string,
    { ticket: LeaseTicket; expiresMs: number; effectiveMarginMs: number }
  >();
  private readonly backoffUntil = new Map<string, number>();
  private readonly inflight = new Map<string, Promise<LeaseTicket | undefined>>();

  constructor(refreshMarginSeconds = 15, unreachableBackoffSeconds = DEFAULT_UNREACHABLE_BACKOFF_MS / 1000) {
    this.marginMs = Math.max(1, refreshMarginSeconds) * 1000;
    this.backoffMs = Math.max(0.5, unreachableBackoffSeconds) * 1000;
  }

  get(sandboxId: string, nowMs = Date.now()): LeaseTicket | undefined {
    const entry = this.entries.get(sandboxId);
    if (!entry) return undefined;
    if (entry.expiresMs - nowMs <= entry.effectiveMarginMs) {
      this.entries.delete(sandboxId);
      return undefined;
    }
    return entry.ticket;
  }

  isInBackoff(sandboxId: string, nowMs = Date.now()): boolean {
    const deadline = this.backoffUntil.get(sandboxId);
    if (deadline === undefined) return false;
    if (nowMs >= deadline) {
      this.backoffUntil.delete(sandboxId);
      return false;
    }
    return true;
  }

  markUnreachable(sandboxId: string, expectedTicket?: string, backoffMs = this.backoffMs): void {
    this.invalidate(sandboxId, expectedTicket);
    if (backoffMs > 0) {
      this.backoffUntil.set(sandboxId, Date.now() + backoffMs);
    }
  }

  put(sandboxId: string, ticket: LeaseTicket, nowMs = Date.now()): void {
    const expiresMs = Date.parse(ticket.expires_at);
    if (Number.isNaN(expiresMs)) return;
    const existing = this.entries.get(sandboxId);
    if (existing) {
      if (ticket.lease_epoch < existing.ticket.lease_epoch) return;
      if (ticket.lease_epoch === existing.ticket.lease_epoch && expiresMs <= existing.expiresMs) {
        return;
      }
    }
    const ttlMs = Math.max(0, expiresMs - nowMs);
    const effectiveMarginMs =
      ttlMs > 0 ? Math.min(this.marginMs, Math.max(1_000, ttlMs / 3)) : this.marginMs;
    this.entries.set(sandboxId, {
      ticket: {
        ...ticket,
        worker_direct_url: ticket.worker_direct_url.replace(/\/+$/, ""),
      },
      expiresMs,
      effectiveMarginMs,
    });
    this.backoffUntil.delete(sandboxId);
  }

  invalidate(sandboxId: string, expectedTicket?: string): void {
    if (expectedTicket === undefined) {
      this.entries.delete(sandboxId);
      this.backoffUntil.delete(sandboxId);
      return;
    }
    const cur = this.entries.get(sandboxId);
    if (cur && cur.ticket.ticket === expectedTicket) {
      this.entries.delete(sandboxId);
    }
  }

  async getOrMint(
    sandboxId: string,
    mintFn: () => Promise<LeaseTicket | undefined>
  ): Promise<LeaseTicket | undefined> {
    if (this.isInBackoff(sandboxId)) return undefined;
    const cached = this.get(sandboxId);
    if (cached) return cached;
    const existing = this.inflight.get(sandboxId);
    if (existing) return existing;

    const promise = (async () => {
      try {
        const ticket = await mintFn();
        if (ticket && ticket.worker_direct_url) {
          this.put(sandboxId, ticket);
          return this.get(sandboxId) ?? {
            ...ticket,
            worker_direct_url: ticket.worker_direct_url.replace(/\/+$/, ""),
          };
        }
        return undefined;
      } catch {
        return undefined;
      }
    })();

    this.inflight.set(sandboxId, promise);
    void promise.finally(() => {
      if (this.inflight.get(sandboxId) === promise) {
        this.inflight.delete(sandboxId);
      }
    });
    return promise;
  }

  clear(): void {
    this.entries.clear();
    this.backoffUntil.clear();
    this.inflight.clear();
  }
}
