"""Inventory client used by both the hook and the daemon.

The hook prefers to ask cc-cached over a unix socket; if the daemon is
unreachable it falls back to a direct HTTPS call with a tiny on-disk cache.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import urllib.error
import urllib.request

from .cache import LRU, Entry
from .cache_client import CacheClient, CacheClientError
from .config import Config
from .extractor import AWS_ACCOUNT, Target


PROD = "production"
NONPROD = "non_production"
UNKNOWN = "unknown"


@dataclass
class Result:
    target: Target
    env: str = UNKNOWN
    source: str = ""
    raw: dict = field(default_factory=dict)
    error: Optional[str] = None
    cached: bool = False
    stale: bool = False
    latency_ms: float = 0.0


def _ttls_for(env: str, cfg: Config) -> tuple[int, int]:
    if env == PROD:
        return cfg.ttl_prod_soft_s, cfg.ttl_prod_hard_s
    if env == NONPROD:
        return cfg.ttl_nonprod_soft_s, cfg.ttl_nonprod_hard_s
    return cfg.ttl_negative_soft_s, cfg.ttl_negative_hard_s


def fetch_direct(target: Target, cfg: Config) -> Result:
    """Issue a real HTTPS GET to the inventory API. Returns a Result."""
    if target.kind == AWS_ACCOUNT:
        base = cfg.aws_inventory_url
    else:
        base = cfg.host_inventory_url

    if not base:
        return Result(target=target, error="inventory URL not configured")

    url = base.rstrip("/") + "/" + _urlquote(target.id)
    token = cfg.read_token()
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/json")

    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=cfg.timeout_s) as resp:
            body = resp.read()
            data = json.loads(body.decode("utf-8")) if body else {}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return Result(target=target, env=UNKNOWN, source="api_404",
                          latency_ms=(time.monotonic() - t0) * 1000)
        return Result(target=target, error=f"http_{e.code}",
                      latency_ms=(time.monotonic() - t0) * 1000)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        return Result(target=target, error=str(e),
                      latency_ms=(time.monotonic() - t0) * 1000)

    env = _normalize_env(data.get("environment") or data.get("env"))
    return Result(
        target=target,
        env=env,
        source=data.get("source", "api"),
        raw=data,
        latency_ms=(time.monotonic() - t0) * 1000,
    )


def _urlquote(s: str) -> str:
    import urllib.parse as up
    return up.quote(s, safe="")


def _normalize_env(value) -> str:
    if not isinstance(value, str):
        return UNKNOWN
    v = value.strip().lower()
    if v in ("prod", "production", "prd"):
        return PROD
    if v in ("nonprod", "non-prod", "non_production", "non production",
             "dev", "development", "test", "staging", "stg", "uat", "qa",
             "sandbox", "sbx"):
        return NONPROD
    return UNKNOWN


class InventoryClient:
    """Used by the hook. Prefers the daemon; falls back to direct + on-disk."""

    def __init__(self, cfg: Config, l1: Optional[LRU] = None) -> None:
        self.cfg = cfg
        self.l1 = l1 or LRU(maxsize=1024)
        self.daemon = CacheClient(cfg.socket_path)
        self._fallback_path = Path(os.path.expanduser("~/.cache/cc-guard/fallback.json"))
        self.daemon_reachable: Optional[bool] = None

    def lookup(self, target: Target) -> Result:
        key = (target.kind, target.id)

        l1_hit = self.l1.get(key)
        if l1_hit is not None:
            return Result(target=target, env=l1_hit.env, source=l1_hit.source,
                          raw=l1_hit.raw, cached=True)

        try:
            resp = self.daemon.lookup(target.kind, target.id)
            self.daemon_reachable = True
        except CacheClientError as e:
            self.daemon_reachable = False
            return self._fallback_lookup(target, daemon_err=str(e))

        if resp.get("error"):
            return Result(target=target, error=str(resp["error"]),
                          source="daemon", latency_ms=float(resp.get("latency_ms", 0)))

        env = _normalize_env(resp.get("env"))
        now = time.time()
        soft, hard = _ttls_for(env, self.cfg)
        entry = Entry(env=env, source=resp.get("source", "daemon"),
                      raw=resp.get("raw", {}), fetched_at=now,
                      soft_expires_at=now + soft, hard_expires_at=now + hard)
        self.l1.put(key, entry)

        return Result(target=target, env=env, source=entry.source, raw=entry.raw,
                      cached=bool(resp.get("cached", False)),
                      stale=bool(resp.get("stale", False)),
                      latency_ms=float(resp.get("latency_ms", 0)))

    def _fallback_lookup(self, target: Target, daemon_err: str) -> Result:
        """Direct API call with a tiny on-disk cache when daemon is down."""
        store = self._read_fallback()
        key = f"{target.kind}::{target.id}"
        now = time.time()
        ent = store.get(key)
        if ent and ent.get("hard_expires_at", 0) > now:
            return Result(target=target, env=ent.get("env", UNKNOWN),
                          source=ent.get("source", "fallback"),
                          raw=ent.get("raw", {}), cached=True, stale=True)

        r = fetch_direct(target, self.cfg)
        if r.error is None:
            soft, hard = _ttls_for(r.env, self.cfg)
            store[key] = {
                "env": r.env, "source": r.source, "raw": r.raw,
                "soft_expires_at": now + soft,
                "hard_expires_at": now + hard,
            }
            self._write_fallback(store)
        return r

    def _read_fallback(self) -> dict:
        try:
            return json.loads(self._fallback_path.read_text())
        except (OSError, ValueError):
            return {}

    def _write_fallback(self, data: dict) -> None:
        try:
            self._fallback_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._fallback_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data))
            tmp.replace(self._fallback_path)
        except OSError:
            pass
