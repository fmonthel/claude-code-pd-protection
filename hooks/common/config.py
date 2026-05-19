"""Env-var driven configuration shared by the hook, daemon, and CLI."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class Config:
    aws_inventory_url: str
    host_inventory_url: str
    token_file: str
    timeout_s: float
    failmode: str  # "ask" | "deny"

    cache_dir: str
    cache_max_mb: int
    socket_path: str

    ttl_prod_soft_s: int
    ttl_prod_hard_s: int
    ttl_nonprod_soft_s: int
    ttl_nonprod_hard_s: int
    ttl_negative_soft_s: int
    ttl_negative_hard_s: int

    rps: int
    burst: int
    breaker_fails: int
    breaker_cooldown_s: int
    bulk_max: int
    bulk_window_ms: int

    audit_jsonl_path: str
    otel_endpoint: str

    def read_token(self) -> str | None:
        try:
            return Path(self.token_file).read_text().strip()
        except OSError:
            return None


def load() -> Config:
    return Config(
        aws_inventory_url=_env("CC_AWS_INVENTORY_URL", ""),
        host_inventory_url=_env("CC_HOST_INVENTORY_URL", ""),
        token_file=_env("CC_INVENTORY_TOKEN_FILE", "/etc/claude-code/inventory.token"),
        timeout_s=_env_float("CC_INVENTORY_TIMEOUT_S", 5.0),
        failmode=_env("CC_INVENTORY_FAILMODE", "ask"),
        cache_dir=_env("CC_CACHE_DIR", "/var/cache/cc-guard"),
        cache_max_mb=_env_int("CC_CACHE_MAX_MB", 50),
        socket_path=_env("CC_CACHE_SOCKET", "/run/cc-guard/inventory.sock"),
        ttl_prod_soft_s=_env_int("CC_CACHE_TTL_PROD_SOFT_S", 60),
        ttl_prod_hard_s=_env_int("CC_CACHE_TTL_PROD_HARD_S", 300),
        ttl_nonprod_soft_s=_env_int("CC_CACHE_TTL_NONPROD_SOFT_S", 300),
        ttl_nonprod_hard_s=_env_int("CC_CACHE_TTL_NONPROD_HARD_S", 1800),
        ttl_negative_soft_s=_env_int("CC_CACHE_TTL_NEGATIVE_SOFT_S", 30),
        ttl_negative_hard_s=_env_int("CC_CACHE_TTL_NEGATIVE_HARD_S", 120),
        rps=_env_int("CC_INVENTORY_RPS", 20),
        burst=_env_int("CC_INVENTORY_BURST", 50),
        breaker_fails=_env_int("CC_INVENTORY_BREAKER_FAILS", 5),
        breaker_cooldown_s=_env_int("CC_INVENTORY_BREAKER_COOLDOWN_S", 30),
        bulk_max=_env_int("CC_INVENTORY_BULK_MAX", 50),
        bulk_window_ms=_env_int("CC_INVENTORY_BULK_WINDOW_MS", 10),
        audit_jsonl_path=_env("CC_AUDIT_JSONL", "/var/log/claude-code/audit.jsonl"),
        otel_endpoint=_env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4317"),
    )
