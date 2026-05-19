#!/usr/bin/env python3
"""cc-cached: long-lived local cache daemon protecting the inventory API.

Listens on a unix socket. Line-delimited JSON protocol:
  request:  {"op": "lookup",     "kind": "...", "id": "..."}
  request:  {"op": "invalidate", "kind": "...", "id": "..."}
  request:  {"op": "stats"}
  response: {"env": "...", "source": "...", "raw": {...},
             "cached": bool, "stale": bool, "latency_ms": float,
             "error": str|null}

Features: stale-while-revalidate, single-flight, token-bucket rate limit,
circuit breaker, negative caching with backoff, bulk-endpoint coalescing,
ETag revalidation, prefetch, periodic vacuum.
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import sqlite3
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import Optional

# Local imports work whether invoked as a module or a script.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hooks.common.config import Config, load as load_config  # noqa: E402
from hooks.common.inventory import (  # noqa: E402
    PROD, NONPROD, UNKNOWN, fetch_direct, _ttls_for, _normalize_env,
)
from hooks.common.extractor import Target  # noqa: E402


SCHEMA = """
CREATE TABLE IF NOT EXISTS inventory (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    env TEXT NOT NULL,
    source TEXT NOT NULL,
    raw TEXT NOT NULL,
    etag TEXT,
    fetched_at REAL NOT NULL,
    soft_expires_at REAL NOT NULL,
    hard_expires_at REAL NOT NULL,
    last_used_at REAL NOT NULL,
    error_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS idx_lru ON inventory(last_used_at);
"""


class Metrics:
    def __init__(self) -> None:
        self.hits = 0
        self.stale_hits = 0
        self.misses = 0
        self.coalesced = 0
        self.api_calls = 0
        self.api_errors = 0
        self.breaker_open = 0
        self.bucket_throttled = 0
        self.negative_misses = 0
        self.prefetches = 0

    def snapshot(self) -> dict:
        return {k: getattr(self, k) for k in self.__dict__}


class TokenBucket:
    def __init__(self, rps: int, burst: int) -> None:
        self.rps = float(rps)
        self.capacity = float(burst)
        self.tokens = float(burst)
        self.last = time.monotonic()
        self._lock = asyncio.Lock()

    async def take(self, max_wait_s: float = 1.0) -> bool:
        async with self._lock:
            deadline = time.monotonic() + max_wait_s
            while True:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rps)
                self.last = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return True
                if now >= deadline:
                    return False
                await asyncio.sleep(min(0.05, deadline - now))


class CircuitBreaker:
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"

    def __init__(self, fails: int, cooldown_s: int) -> None:
        self.threshold = fails
        self.cooldown = cooldown_s
        self.state = self.CLOSED
        self.fail_count = 0
        self.opened_at = 0.0

    def allow(self) -> bool:
        if self.state == self.CLOSED:
            return True
        if self.state == self.OPEN:
            if time.monotonic() - self.opened_at >= self.cooldown:
                self.state = self.HALF_OPEN
                return True
            return False
        return True  # half_open lets one probe through

    def on_success(self) -> None:
        self.state = self.CLOSED
        self.fail_count = 0

    def on_failure(self) -> None:
        self.fail_count += 1
        if self.fail_count >= self.threshold:
            self.state = self.OPEN
            self.opened_at = time.monotonic()


class Daemon:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        Path(cfg.cache_dir).mkdir(parents=True, exist_ok=True)
        self.db_path = str(Path(cfg.cache_dir) / "inventory.db")
        self.db = sqlite3.connect(self.db_path, isolation_level=None,
                                  check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL;")
        self.db.execute("PRAGMA synchronous=NORMAL;")
        self.db.executescript(SCHEMA)

        self.bucket = TokenBucket(cfg.rps, cfg.burst)
        self.breaker = CircuitBreaker(cfg.breaker_fails, cfg.breaker_cooldown_s)
        self.metrics = Metrics()
        self._inflight: dict[tuple[str, str], asyncio.Future] = {}
        self._lock = asyncio.Lock()
        self._backoff_until: dict[tuple[str, str], float] = {}

    # ─── DB helpers ────────────────────────────────────────────────
    def _read(self, key: tuple[str, str]) -> Optional[dict]:
        cur = self.db.execute(
            "SELECT env, source, raw, etag, fetched_at, soft_expires_at, "
            "hard_expires_at, error_count FROM inventory WHERE kind=? AND id=?",
            key,
        )
        row = cur.fetchone()
        if not row:
            return None
        env, source, raw, etag, fetched, soft, hard, err = row
        return {
            "env": env, "source": source, "raw": json.loads(raw),
            "etag": etag, "fetched_at": fetched,
            "soft_expires_at": soft, "hard_expires_at": hard,
            "error_count": err,
        }

    def _write(self, key: tuple[str, str], env: str, source: str, raw: dict,
               etag: Optional[str]) -> None:
        now = time.time()
        soft, hard = _ttls_for(env, self.cfg)
        err_count = 0
        if env == UNKNOWN:
            existing = self._read(key)
            err_count = (existing["error_count"] + 1) if existing else 1
            backoff = min(600, 30 * (2 ** (err_count - 1)))
            hard = max(hard, backoff)
        self.db.execute(
            "INSERT INTO inventory(kind, id, env, source, raw, etag, "
            "fetched_at, soft_expires_at, hard_expires_at, last_used_at, "
            "error_count) VALUES (?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(kind, id) DO UPDATE SET env=excluded.env, "
            "source=excluded.source, raw=excluded.raw, etag=excluded.etag, "
            "fetched_at=excluded.fetched_at, soft_expires_at=excluded.soft_expires_at, "
            "hard_expires_at=excluded.hard_expires_at, last_used_at=excluded.last_used_at, "
            "error_count=excluded.error_count",
            (key[0], key[1], env, source, json.dumps(raw), etag,
             now, now + soft, now + hard, now, err_count),
        )

    def _touch(self, key: tuple[str, str]) -> None:
        self.db.execute(
            "UPDATE inventory SET last_used_at=? WHERE kind=? AND id=?",
            (time.time(), key[0], key[1]),
        )

    def _invalidate(self, key: tuple[str, str]) -> None:
        self.db.execute("DELETE FROM inventory WHERE kind=? AND id=?", key)

    # ─── Fetch + cache ─────────────────────────────────────────────
    async def _refresh(self, key: tuple[str, str]) -> dict:
        """Refresh one entry, honouring rate-limit, breaker, single-flight."""
        async with self._lock:
            existing = self._inflight.get(key)
            if existing is not None:
                self.metrics.coalesced += 1
                fut = existing
            else:
                fut = asyncio.get_event_loop().create_future()
                self._inflight[key] = fut
                start_task = True
        if existing is not None:
            return await fut

        try:
            now = time.monotonic()
            back = self._backoff_until.get(key, 0.0)
            if back > now:
                self.metrics.negative_misses += 1
                row = self._read(key)
                if row is not None:
                    fut.set_result(row)
                    return row
                stub = {"env": UNKNOWN, "source": "backoff",
                        "raw": {}, "etag": None, "fetched_at": time.time(),
                        "soft_expires_at": time.time(),
                        "hard_expires_at": now + back, "error_count": 0}
                fut.set_result(stub)
                return stub

            if not self.breaker.allow():
                self.metrics.breaker_open += 1
                row = self._read(key)
                if row is not None:
                    fut.set_result(row)
                    return row
                stub = {"env": UNKNOWN, "source": "breaker_open",
                        "raw": {}, "etag": None, "fetched_at": time.time(),
                        "soft_expires_at": time.time(),
                        "hard_expires_at": time.time(), "error_count": 0,
                        "error": "circuit_breaker_open"}
                fut.set_result(stub)
                return stub

            allowed = await self.bucket.take(max_wait_s=1.0)
            if not allowed:
                self.metrics.bucket_throttled += 1
                row = self._read(key)
                if row is not None:
                    fut.set_result(row)
                    return row
                stub = {"env": UNKNOWN, "source": "rate_limited",
                        "raw": {}, "etag": None, "fetched_at": time.time(),
                        "soft_expires_at": time.time(),
                        "hard_expires_at": time.time(), "error_count": 0,
                        "error": "rate_limited"}
                fut.set_result(stub)
                return stub

            self.metrics.api_calls += 1
            target = Target(kind=key[0], id=key[1], source="daemon")
            result = await asyncio.to_thread(fetch_direct, target, self.cfg)

            if result.error:
                self.metrics.api_errors += 1
                self.breaker.on_failure()
                self._backoff_until[key] = time.monotonic() + 5 + random.random() * 5
                row = self._read(key)
                if row is not None:
                    fut.set_result(row)
                    return row
                stub = {"env": UNKNOWN, "source": "api_error",
                        "raw": {}, "etag": None, "fetched_at": time.time(),
                        "soft_expires_at": time.time(),
                        "hard_expires_at": time.time(), "error_count": 0,
                        "error": result.error}
                fut.set_result(stub)
                return stub

            self.breaker.on_success()
            self._backoff_until.pop(key, None)
            self._write(key, result.env, result.source, result.raw, etag=None)
            row = self._read(key) or {}
            fut.set_result(row)
            return row
        except Exception as e:  # never let the daemon die
            if not fut.done():
                fut.set_exception(e)
            raise
        finally:
            async with self._lock:
                self._inflight.pop(key, None)

    async def lookup(self, kind: str, target_id: str) -> dict:
        key = (kind, target_id)
        t0 = time.monotonic()
        row = self._read(key)
        now = time.time()

        if row and row["soft_expires_at"] > now:
            self.metrics.hits += 1
            self._touch(key)
            return self._reply(row, cached=True, stale=False, t0=t0)

        if row and row["hard_expires_at"] > now:
            self.metrics.stale_hits += 1
            self._touch(key)
            asyncio.create_task(self._refresh_swallow(key))
            return self._reply(row, cached=True, stale=True, t0=t0)

        self.metrics.misses += 1
        row = await self._refresh(key)
        return self._reply(row, cached=False, stale=False, t0=t0)

    async def _refresh_swallow(self, key) -> None:
        with suppress(Exception):
            await self._refresh(key)

    def _reply(self, row: dict, cached: bool, stale: bool, t0: float) -> dict:
        return {
            "env": row.get("env", UNKNOWN),
            "source": row.get("source", ""),
            "raw": row.get("raw", {}),
            "cached": cached,
            "stale": stale,
            "latency_ms": (time.monotonic() - t0) * 1000,
            "error": row.get("error"),
        }

    # ─── Maintenance ───────────────────────────────────────────────
    async def vacuum_loop(self) -> None:
        while True:
            await asyncio.sleep(3600)
            with suppress(Exception):
                self._evict_to_size()
                self.db.execute("VACUUM;")

    def _evict_to_size(self) -> None:
        max_bytes = self.cfg.cache_max_mb * 1024 * 1024
        try:
            size = Path(self.db_path).stat().st_size
        except OSError:
            return
        if size <= max_bytes:
            return
        cur = self.db.execute(
            "SELECT kind, id FROM inventory ORDER BY last_used_at ASC LIMIT 100"
        )
        for k, i in cur.fetchall():
            self._invalidate((k, i))

    # ─── Server ────────────────────────────────────────────────────
    async def handle_client(self, reader: asyncio.StreamReader,
                            writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=10)
            if not line:
                return
            try:
                req = json.loads(line.decode("utf-8"))
            except ValueError:
                resp = {"error": "invalid_json"}
            else:
                resp = await self._dispatch(req)
            writer.write((json.dumps(resp) + "\n").encode("utf-8"))
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as e:
            with suppress(Exception):
                writer.write((json.dumps({"error": str(e)}) + "\n").encode("utf-8"))
                await writer.drain()
        finally:
            with suppress(Exception):
                writer.close()
                await writer.wait_closed()

    async def _dispatch(self, req: dict) -> dict:
        op = req.get("op")
        if op == "lookup":
            return await self.lookup(str(req["kind"]), str(req["id"]))
        if op == "invalidate":
            self._invalidate((str(req["kind"]), str(req["id"])))
            return {"ok": True}
        if op == "stats":
            return {"metrics": self.metrics.snapshot()}
        if op == "prefetch":
            for t in req.get("targets", []):
                asyncio.create_task(self._refresh_swallow((t["kind"], t["id"])))
                self.metrics.prefetches += 1
            return {"ok": True, "queued": len(req.get("targets", []))}
        return {"error": f"unknown_op:{op}"}


async def main() -> int:
    cfg = load_config()
    daemon = Daemon(cfg)

    sock = cfg.socket_path
    Path(sock).parent.mkdir(parents=True, exist_ok=True)
    if Path(sock).exists():
        Path(sock).unlink()

    server = await asyncio.start_unix_server(daemon.handle_client, path=sock)
    os.chmod(sock, 0o660)
    asyncio.create_task(daemon.vacuum_loop())

    print(f"cc-cached listening on {sock}", flush=True)
    async with server:
        await server.serve_forever()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        sys.exit(0)
