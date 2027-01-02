from __future__ import annotations

import asyncio
from collections import OrderedDict
import re
import threading
import time
import zlib
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .models import LeaseTicket

DEFAULT_REFRESH_MARGIN_SECS = 15.0
DEFAULT_UNREACHABLE_BACKOFF_SECS = 5.0
DEFAULT_MAX_ENTRIES = 1024
_FRAC_SECONDS_RE = re.compile(r"(\.\d{6})\d+")


def _validate_worker_direct_url(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return None
    parsed = urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        return None
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        return None
    if parsed.query or parsed.fragment:
        return None
    return raw.rstrip("/")


def _parse_iso_timestamp(value: str) -> float:
    norm = value.strip()
    if norm.endswith(("Z", "z")):
        norm = norm[:-1] + "+00:00"
    dt = datetime.fromisoformat(_FRAC_SECONDS_RE.sub(r"\1", norm))
    return (dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)).timestamp()


class LeaseTicketCache:
    """Thread-safe cache of 1-Hop Worker LeaseTickets with pre-expiry refresh, monotonic epochs,
    compare-and-delete invalidation, negative backoff on dead workers, and singleflight minting."""

    def __init__(
        self,
        refresh_margin_secs: float = DEFAULT_REFRESH_MARGIN_SECS,
        unreachable_backoff_secs: float = DEFAULT_UNREACHABLE_BACKOFF_SECS,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        self._margin = max(1.0, refresh_margin_secs)
        self._backoff_secs = max(0.5, unreachable_backoff_secs)
        self._max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[LeaseTicket, float, float]] = OrderedDict()
        self._backoff_until: OrderedDict[str, float] = OrderedDict()
        self._invalidation_seq = 0
        self._clear_seq = 0
        self._invalidated_at: OrderedDict[str, int] = OrderedDict()
        self._sync_lock_stripes: tuple[threading.Lock, ...] = tuple(threading.Lock() for _ in range(64))
        self._async_inflight: dict[str, asyncio.Future[LeaseTicket | None]] = {}

    def _prune_expired_entries_locked(self, now_ts: float) -> None:
        expired = [sid for sid, (_, exp, margin) in self._entries.items() if exp - now_ts <= margin]
        for sid in expired:
            self._entries.pop(sid, None)

    def _prune_expired_backoffs_locked(self, now_m: float) -> None:
        expired = [sid for sid, deadline in self._backoff_until.items() if now_m >= deadline]
        for sid in expired:
            self._backoff_until.pop(sid, None)

    def prune_expired(self, *, now: float | None = None, now_mono: float | None = None) -> None:
        now_ts = now if now is not None else datetime.now(timezone.utc).timestamp()
        now_m = now_mono if now_mono is not None else time.monotonic()
        with self._lock:
            self._prune_expired_entries_locked(now_ts)
            self._prune_expired_backoffs_locked(now_m)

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
            self._entries.move_to_end(sandbox_id)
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
        self, sandbox_id: str, *, expected_ticket: str | None = None, backoff_secs: float | None = None
    ) -> None:
        duration = self._backoff_secs if backoff_secs is None else max(0.0, backoff_secs)
        now_m = time.monotonic()
        with self._lock:
            self._invalidate_locked(sandbox_id, expected_ticket)
            if duration > 0:
                if sandbox_id not in self._backoff_until and len(self._backoff_until) >= self._max_entries:
                    self._prune_expired_backoffs_locked(now_m)
                    while len(self._backoff_until) >= self._max_entries:
                        self._backoff_until.popitem(last=False)
                self._backoff_until[sandbox_id] = now_m + duration
                self._backoff_until.move_to_end(sandbox_id)

    def _record_invalidation_locked(self, sandbox_id: str) -> None:
        self._invalidation_seq += 1
        if sandbox_id not in self._invalidated_at and len(self._invalidated_at) >= self._max_entries:
            self._invalidated_at.popitem(last=False)
        self._invalidated_at[sandbox_id] = self._invalidation_seq
        self._invalidated_at.move_to_end(sandbox_id)

    def _is_stale_since_locked(self, sandbox_id: str, start_seq: int) -> bool:
        return self._clear_seq > start_seq or self._invalidated_at.get(sandbox_id, 0) > start_seq

    def put(self, sandbox_id: str, ticket: LeaseTicket, *, now: float | None = None, min_seq: int | None = None) -> None:
        if ticket.sandbox_id != sandbox_id:
            return
        clean_url = _validate_worker_direct_url(ticket.worker_direct_url)
        if clean_url is None:
            return
        try:
            expires_ts = _parse_iso_timestamp(ticket.expires_at)
        except Exception:
            return
        now_ts = now if now is not None else datetime.now(timezone.utc).timestamp()
        ttl = max(0.0, expires_ts - now_ts)
        effective_margin = min(self._margin, max(1.0, ttl / 3.0)) if ttl > 0 else self._margin
        if min_seq is not None and expires_ts - now_ts <= effective_margin:
            return
        if ticket.worker_direct_url != clean_url:
            ticket = LeaseTicket(
                sandbox_id=ticket.sandbox_id,
                node_id=ticket.node_id,
                lease_epoch=ticket.lease_epoch,
                worker_direct_url=clean_url,
                ticket=ticket.ticket,
                expires_at=ticket.expires_at,
                has_vault_keychain=ticket.has_vault_keychain,
            )
        with self._lock:
            if min_seq is not None and self._is_stale_since_locked(sandbox_id, min_seq):
                return
            if (existing := self._entries.get(sandbox_id)) is not None:
                cur_ticket, cur_exp, _ = existing
                if ticket.lease_epoch < cur_ticket.lease_epoch or (ticket.lease_epoch == cur_ticket.lease_epoch and expires_ts <= cur_exp):
                    return
            elif len(self._entries) >= self._max_entries:
                self._prune_expired_entries_locked(now_ts)
                while len(self._entries) >= self._max_entries:
                    self._entries.popitem(last=False)
            self._entries[sandbox_id] = (ticket, expires_ts, effective_margin)
            self._entries.move_to_end(sandbox_id)
            self._backoff_until.pop(sandbox_id, None)

    def _invalidate_locked(self, sandbox_id: str, expected_ticket: str | None) -> None:
        entry = self._entries.get(sandbox_id)
        if expected_ticket is None or (entry is not None and entry[0].ticket == expected_ticket):
            self._entries.pop(sandbox_id, None)

    def invalidate(self, sandbox_id: str, *, expected_ticket: str | None = None) -> None:
        with self._lock:
            self._invalidate_locked(sandbox_id, expected_ticket)
            if expected_ticket is None:
                self._backoff_until.pop(sandbox_id, None)
                self._record_invalidation_locked(sandbox_id)

    def _accept(self, sandbox_id: str, ticket: LeaseTicket | None, *, min_seq: int) -> LeaseTicket | None:
        if ticket is None or not ticket.worker_direct_url:
            return None
        self.put(sandbox_id, ticket, min_seq=min_seq)
        with self._lock:
            if self._is_stale_since_locked(sandbox_id, min_seq):
                return None
        return self.get(sandbox_id)

    def get_or_mint_sync(self, sandbox_id: str, mint_fn: Callable[[], LeaseTicket | None]) -> LeaseTicket | None:
        if self.is_in_backoff(sandbox_id): return None
        if (cached := self.get(sandbox_id)) is not None: return cached
        sbx_lock = self._sync_lock_stripes[zlib.crc32(sandbox_id.encode("utf-8")) & 63]
        with sbx_lock:
            if self.is_in_backoff(sandbox_id): return None
            if (cached := self.get(sandbox_id)) is not None: return cached
            with self._lock:
                start_seq = self._invalidation_seq
            return self._accept(sandbox_id, mint_fn(), min_seq=start_seq)

    async def get_or_mint_async(self, sandbox_id: str, mint_fn: Callable[[], Awaitable[LeaseTicket | None]]) -> LeaseTicket | None:
        if self.is_in_backoff(sandbox_id): return None
        if (cached := self.get(sandbox_id)) is not None: return cached
        if (existing := self._async_inflight.get(sandbox_id)) is not None and not existing.done():
            try: return await asyncio.shield(existing)
            except Exception: return None
        with self._lock:
            start_seq = self._invalidation_seq
        fut: asyncio.Future[LeaseTicket | None] = asyncio.get_running_loop().create_future()
        self._async_inflight[sandbox_id] = fut
        try:
            result = self._accept(sandbox_id, await mint_fn(), min_seq=start_seq)
            if not fut.done(): fut.set_result(result)
            return result
        except BaseException:
            if not fut.done(): fut.set_result(None)
            raise
        finally:
            if self._async_inflight.get(sandbox_id) is fut:
                self._async_inflight.pop(sandbox_id, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._backoff_until.clear()
            self._invalidation_seq += 1
            self._clear_seq = self._invalidation_seq
            self._invalidated_at.clear()
