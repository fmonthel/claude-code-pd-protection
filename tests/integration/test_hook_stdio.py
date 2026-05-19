"""End-to-end hook test: spawn pretooluse_guard.py, feed JSON, assert decision.

Matrix:
  (prod, non-prod, unknown) × (read, write) × Bash
We bypass the daemon by setting CC_CACHE_SOCKET to a non-existent path, so
the hook falls back to direct HTTPS — which we monkeypatch into a stub by
running the hook inline (same process) rather than as a subprocess.
"""
from __future__ import annotations

import json
import time
from unittest.mock import patch

import pytest

import hooks.pretooluse_guard as G
from hooks.common.inventory import Result, PROD, NONPROD, UNKNOWN
from hooks.common.extractor import Target


def _payload(cmd: str) -> dict:
    return {
        "tool_name": "Bash",
        "tool_input": {"command": cmd},
        "session_id": "test-session",
        "cwd": "/tmp",
    }


def _stub_lookup(env: str, error: str | None = None):
    """Patch InventoryClient.lookup to return a fixed env."""
    def fn(self, target):
        return Result(target=target, env=env, source="stub",
                      raw={"env": env}, error=error)
    return fn


def _decision(out):
    return out["hookSpecificOutput"]["permissionDecision"]


def test_no_target_returns_ask(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    out = G.run(_payload("ls -la /tmp"))
    assert _decision(out) == "ask"


def test_prod_read_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    with patch("hooks.common.inventory.InventoryClient.lookup", _stub_lookup(PROD)):
        out = G.run(_payload("psql -h db.prod.example.com -d app -c 'SELECT 1'"))
    assert _decision(out) == "allow"


def test_prod_write_denied(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    with patch("hooks.common.inventory.InventoryClient.lookup", _stub_lookup(PROD)):
        out = G.run(_payload("psql -h db.prod.example.com -d app -c 'DELETE FROM t'"))
    assert _decision(out) == "deny"


def test_prod_aws_terminate_denied(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    cmd = "aws ec2 terminate-instances --instance-ids i-x arn:aws:iam::123456789012:role/r"
    with patch("hooks.common.inventory.InventoryClient.lookup", _stub_lookup(PROD)):
        out = G.run(_payload(cmd))
    assert _decision(out) == "deny"


def test_nonprod_write_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    cmd = "psql -h db.dev.example.com -d app -c 'DELETE FROM t WHERE id=1'"
    with patch("hooks.common.inventory.InventoryClient.lookup", _stub_lookup(NONPROD)):
        out = G.run(_payload(cmd))
    assert _decision(out) == "allow"


def test_unknown_target_returns_ask(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    cmd = "psql -h mystery.example.com -d app -c 'SELECT 1'"
    with patch("hooks.common.inventory.InventoryClient.lookup", _stub_lookup(UNKNOWN)):
        out = G.run(_payload(cmd))
    assert _decision(out) == "ask"


def test_inventory_error_returns_ask_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("CC_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("CC_INVENTORY_FAILMODE", "ask")
    cmd = "ssh user@bastion.example.com ls"
    with patch("hooks.common.inventory.InventoryClient.lookup",
               _stub_lookup(UNKNOWN, error="connection refused")):
        out = G.run(_payload(cmd))
    assert _decision(out) == "ask"
    assert "Inventory lookup failed" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_audit_jsonl_written(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("CC_AUDIT_JSONL", str(audit_path))
    with patch("hooks.common.inventory.InventoryClient.lookup", _stub_lookup(PROD)):
        G.run(_payload("psql -h db.prod.example.com -d app -c 'DROP TABLE t'"))
    lines = audit_path.read_text().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["decision"] == "deny"
    assert rec["verb_class"] == "write"
    assert any(t["env"] == "production" for t in rec["targets"])


def test_subprocess_decision_via_stdin(tmp_path, monkeypatch):
    """Smoke: ensure the script can be invoked over stdin (no inventory configured → ask)."""
    import subprocess, sys, os
    env = os.environ.copy()
    env["CC_AUDIT_JSONL"] = str(tmp_path / "audit.jsonl")
    env["CC_AWS_INVENTORY_URL"] = ""
    env["CC_HOST_INVENTORY_URL"] = ""
    env["CC_CACHE_SOCKET"] = str(tmp_path / "nope.sock")
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    env["PYTHONPATH"] = repo
    payload = json.dumps(_payload("aws ec2 terminate-instances --instance-ids i-x "
                                  "arn:aws:iam::123456789012:role/r"))
    r = subprocess.run(
        [sys.executable, os.path.join(repo, "hooks/pretooluse_guard.py")],
        input=payload, capture_output=True, text=True, env=env, timeout=10,
    )
    assert r.returncode == 0
    out = json.loads(r.stdout)
    # No inventory URL + no daemon → lookup falls back, fetch_direct returns error
    # → failmode=ask (default) returns ask.
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
