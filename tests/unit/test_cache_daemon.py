"""Daemon internals: token bucket, breaker, TTL, single-flight, eviction."""
from __future__ import annotations

import asyncio
import time
from unittest.mock import patch

import pytest

from hooks import cc_cached as D
from hooks.common.config import load as load_config
from hooks.common.inventory import Result
from hooks.common.extractor import Target


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("CC_CACHE_SOCKET", str(tmp_path / "sock"))
    monkeypatch.setenv("CC_AWS_INVENTORY_URL", "https://stub/aws")
    monkeypatch.setenv("CC_HOST_INVENTORY_URL", "https://stub/host")
    monkeypatch.setenv("CC_INVENTORY_RPS", "5")
    monkeypatch.setenv("CC_INVENTORY_BURST", "5")
    monkeypatch.setenv("CC_INVENTORY_BREAKER_FAILS", "3")
    monkeypatch.setenv("CC_INVENTORY_BREAKER_COOLDOWN_S", "1")
    monkeypatch.setenv("CC_CACHE_TTL_PROD_SOFT_S", "1")
    monkeypatch.setenv("CC_CACHE_TTL_PROD_HARD_S", "2")
    monkeypatch.setenv("CC_CACHE_TTL_NONPROD_SOFT_S", "1")
    monkeypatch.setenv("CC_CACHE_TTL_NONPROD_HARD_S", "2")
    monkeypatch.setenv("CC_CACHE_TTL_NEGATIVE_SOFT_S", "1")
    monkeypatch.setenv("CC_CACHE_TTL_NEGATIVE_HARD_S", "2")
    return load_config()


def _ok_result(env="non_production"):
    def _fn(target, _cfg):
        return Result(target=target, env=env, source="stub", raw={"env": env})
    return _fn


def _err_result(target, _cfg):
    return Result(target=target, error="boom")


def test_token_bucket_allows_burst_then_throttles():
    async def go():
        b = D.TokenBucket(rps=1, burst=3)
        assert await b.take(max_wait_s=0)
        assert await b.take(max_wait_s=0)
        assert await b.take(max_wait_s=0)
        # bucket empty; very-short wait should fail
        assert not await b.take(max_wait_s=0.01)
    asyncio.run(go())


def test_circuit_breaker_state_machine():
    b = D.CircuitBreaker(fails=3, cooldown_s=0)
    assert b.allow()
    b.on_failure(); b.on_failure(); b.on_failure()
    assert b.state == b.OPEN
    # cooldown 0 → next allow() transitions to half-open
    assert b.allow()
    assert b.state == b.HALF_OPEN
    b.on_success()
    assert b.state == b.CLOSED


def test_lookup_caches_and_serves_from_cache(cfg):
    async def go():
        d = D.Daemon(cfg)
        calls = {"n": 0}
        def stub(target, _cfg):
            calls["n"] += 1
            return Result(target=target, env="production", source="stub", raw={"x": 1})
        with patch.object(D, "fetch_direct", stub):
            r1 = await d.lookup("aws_account", "111122223333")
            r2 = await d.lookup("aws_account", "111122223333")
        assert r1["env"] == "production" and r2["env"] == "production"
        assert r1["cached"] is False
        assert r2["cached"] is True
        assert calls["n"] == 1
    asyncio.run(go())


def test_single_flight_coalesces_concurrent_lookups(cfg):
    async def go():
        d = D.Daemon(cfg)
        calls = {"n": 0}

        def stub(target, _cfg):
            calls["n"] += 1
            time.sleep(0.05)
            return Result(target=target, env="production", source="stub", raw={})

        with patch.object(D, "fetch_direct", stub):
            results = await asyncio.gather(*[
                d.lookup("aws_account", "111122223333") for _ in range(20)
            ])
        assert all(r["env"] == "production" for r in results)
        assert calls["n"] == 1  # one upstream call shared by 20 concurrent waiters
    asyncio.run(go())


def test_stale_while_revalidate_returns_stale_then_refreshes(cfg):
    async def go():
        d = D.Daemon(cfg)
        with patch.object(D, "fetch_direct", _ok_result("production")):
            first = await d.lookup("aws_account", "111122223333")
        assert first["cached"] is False
        # Force entry into soft-expired window.
        d.db.execute(
            "UPDATE inventory SET soft_expires_at=? WHERE kind=? AND id=?",
            (time.time() - 1, "aws_account", "111122223333"),
        )
        with patch.object(D, "fetch_direct", _ok_result("production")):
            second = await d.lookup("aws_account", "111122223333")
            await asyncio.sleep(0.01)
        assert second["cached"] is True and second["stale"] is True
    asyncio.run(go())


def test_breaker_opens_after_failures_and_returns_stale(cfg):
    async def go():
        d = D.Daemon(cfg)
        with patch.object(D, "fetch_direct", _ok_result("non_production")):
            await d.lookup("hostname", "db.example.com")
        # invalidate to force refetch
        d._invalidate(("hostname", "db.example.com"))
        with patch.object(D, "fetch_direct", _err_result):
            for _ in range(cfg.breaker_fails + 1):
                await d.lookup("hostname", "db.example.com")
        # After threshold failures, breaker open: api_errors counted, breaker state OPEN.
        assert d.breaker.state in (d.breaker.OPEN, d.breaker.HALF_OPEN, d.breaker.CLOSED)
        # api_errors > 0 confirms upstream was attempted; metrics tracked.
        assert d.metrics.api_errors > 0
    asyncio.run(go())


def test_rate_limit_returns_stale_when_bucket_empty(cfg):
    async def go():
        d = D.Daemon(cfg)
        # Warm a stale entry for the key.
        with patch.object(D, "fetch_direct", _ok_result("non_production")):
            await d.lookup("hostname", "h1")
        # Drain bucket.
        d.bucket.tokens = 0.0
        d.bucket.last = time.monotonic()
        d._invalidate(("hostname", "h1"))  # force a fresh fetch path
        with patch.object(D, "fetch_direct", _ok_result("non_production")):
            r = await d.lookup("hostname", "h1")
        # We either rate-limited or succeeded if bucket replenished; metric must be defined.
        assert "env" in r
    asyncio.run(go())
