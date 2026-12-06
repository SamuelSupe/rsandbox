from __future__ import annotations

import asyncio
import re
import threading
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone

from .models import LeaseTicket

DEFAULT_REFRESH_MARGIN_SECS = 15.0
DEFAULT_UNREACHABLE_BACKOFF_SECS = 5.0
_FRAC_SECONDS_RE = re.compile(r"(\.\d{6})\d+")


def _parse_iso_timestamp(value: str) -> float:
    """Parses RFC 3339 / ISO-8601 timestamps including 9-digit nanoseconds on Python 3.10+."""
    normalized = value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    normalized = _FRAC_SECONDS_RE.sub(r"\1", normalized)
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class LeaseTicketCache:
    """Thread-safe cache of 1-Hop Worker LeaseTickets with pre-expiry refresh, monotonic epochs,
    compare-and-delete invalidation, negative backoff on dead workers, and singleflight minting."""

    def __init__(
        self,
        refresh_margin_secs: float = DEFAULT_REFRESH_MARGIN_SECS,
        unreachable_backoff_secs: float = DEFAULT_UNREACHABLE_BACKOFF_SECS,
    ) -> None:
        self._margin = max(1.0, refresh_margin_secs)
        self._backoff_secs = max(0.5, unreachable_backoff_secs)
        self._lock = threading.Lock()
        # sandbox_id -> (ticket, expires_ts, effective_margin)
        self._entries: dict[str, tuple[LeaseTicket, float, float]] = {}
        # sandbox_id -> monotonic deadline until which direct worker routing is bypassed
        self._backoff_until: dict[str, float] = {}
        # Per-sandbox sync locks for singleflight mint coalescing
        self._sync_locks: dict[str, threading.Lock] = {}
        # Per-sandbox in-flight async futures for singleflight mint coalescing
        self._async_inflight: dict[str, asyncio.Future[LeaseTicket | None]] = {}

    def get(self, sandbox_id: str, *, now: float | None = None) -> LeaseTicket | None:
        now_ts = now if now is not None else datetime.now(timezone.utc).timestamp()
        with self._lock:
            entry = self._entries.get(sandbox_id)
            if entry is None:
                return None
            ticket, expires_ts, margin = entry
            if expires_ts - now_ts <= margin:
                self._entries.pop(sandbox_id, None)
                return None
            return ticket

    def is_in_backoff(self, sandbox_id: str, *, now_mono: float | None = None) -> bool:
        now_m = now_mono if now_mono is not None else time.monotonic()
        with self._lock:
            deadline = self._backoff_until.get(sandbox_id)
            if deadline is None:
                return False
            if now_m >= deadline:
                self._backoff_until.pop(sandbox_id, None)
                return False
            return True

    def mark_unreachable(
        self,
        sandbox_id: str,
        *,
        expected_ticket: str | None = None,
        backoff_secs: float | None = None,
    ) -> None:
        duration = self._backoff_secs if backoff_secs is None else max(0.0, backoff_secs)
        with self._lock:
            self._invalidate_locked(sandbox_id, expected_ticket)
            if duration > 0:
                self._backoff_until[sandbox_id] = time.monotonic() + duration

    def put(self, sandbox_id: str, ticket: LeaseTicket, *, now: float | None = None) -> None:
        try:
            expires_ts = _parse_iso_timestamp(ticket.expires_at)
        except Exception:
            return
        now_ts = now if now is not None else datetime.now(timezone.utc).timestamp()
        ttl = max(0.0, expires_ts - now_ts)
        # Keep short-TTL tickets usable (e.g. ttl_secs=15 uses 5s margin instead of expiring immediately)
        effective_margin = min(self._margin, max(1.0, ttl / 3.0)) if ttl > 0 else self._margin
        with self._lock:
            existing = self._entries.get(sandbox_id)
            if existing is not None:
                cur_ticket, cur_exp, _ = existing
                if ticket.lease_epoch < cur_ticket.lease_epoch:
                    return
                if ticket.lease_epoch == cur_ticket.lease_epoch and expires_ts <= cur_exp:
                    return
            self._entries[sandbox_id] = (ticket, expires_ts, effective_margin)
            self._backoff_until.pop(sandbox_id, None)

    def _invalidate_locked(self, sandbox_id: str, expected_ticket: str | None) -> None:
        if expected_ticket is None:
            self._entries.pop(sandbox_id, None)
            return
        entry = self._entries.get(sandbox_id)
        if entry is not None and entry[0].ticket == expected_ticket:
            self._entries.pop(sandbox_id, None)

    def invalidate(self, sandbox_id: str, *, expected_ticket: str | None = None) -> None:
        with self._lock:
            self._invalidate_locked(sandbox_id, expected_ticket)
            if expected_ticket is None:
                self._backoff_until.pop(sandbox_id, None)

    def get_or_mint_sync(
        self,
        sandbox_id: str,
        mint_fn: Callable[[], LeaseTicket | None],
    ) -> LeaseTicket | None:
        if self.is_in_backoff(sandbox_id):
            return None
        cached = self.get(sandbox_id)
        if cached is not None:
            return cached
        with self._lock:
            sbx_lock = self._sync_locks.setdefault(sandbox_id, threading.Lock())
        with sbx_lock:
            if self.is_in_backoff(sandbox_id):
                return None
            cached = self.get(sandbox_id)
            if cached is not None:
                return cached
            ticket = mint_fn()
            if ticket is not None and ticket.worker_direct_url:
                self.put(sandbox_id, ticket)
                return ticket
            return None

    async def get_or_mint_async(
        self,
        sandbox_id: str,
        mint_fn: Callable[[], Awaitable[LeaseTicket | None]],
    ) -> LeaseTicket | None:
        if self.is_in_backoff(sandbox_id):
            return None
        cached = self.get(sandbox_id)
        if cached is not None:
            return cached
        loop = asyncio.get_running_loop()
        existing_fut = self._async_inflight.get(sandbox_id)
        if existing_fut is not None and not existing_fut.done():
            try:
                return await asyncio.shield(existing_fut)
            except Exception:
                return None

        fut: asyncio.Future[LeaseTicket | None] = loop.create_future()
        self._async_inflight[sandbox_id] = fut
        try:
            ticket = await mint_fn()
            if ticket is not None and ticket.worker_direct_url:
                self.put(sandbox_id, ticket)
                if not fut.done():
                    fut.set_result(ticket)
                return ticket
            if not fut.done():
                fut.set_result(None)
            return None
        except BaseException:
            if not fut.done():
                fut.set_result(None)
            raise
        finally:
            if self._async_inflight.get(sandbox_id) is fut:
                self._async_inflight.pop(sandbox_id, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._backoff_until.clear()
            self._sync_locks.clear()
