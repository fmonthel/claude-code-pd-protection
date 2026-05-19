#!/usr/bin/env python3
"""PreToolUse hook: classify the tool call, look up inventory, decide.

Reads PreToolUse JSON on stdin; writes a `{"hookSpecificOutput": ...}`
JSON document on stdout that Claude Code respects as the permission
decision.

Decision matrix:
  unknown target            -> ask
  inventory unreachable     -> ask (failmode "ask"; deny if configured)
  any target env=production AND verb in {write,mixed,unknown} -> deny
  any target env=production AND verb=read                     -> allow
  otherwise                                                   -> allow
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hooks.common import audit, classifier, extractor  # noqa: E402
from hooks.common.config import load as load_config  # noqa: E402
from hooks.common.inventory import (  # noqa: E402
    InventoryClient, PROD, NONPROD, UNKNOWN as INV_UNKNOWN,
)


def _decide(decision: str, reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def _record(payload: dict, decision: str, reason: str, targets, results,
            verb: str, latency_ms: float) -> dict:
    return {
        "event": "pretool_decision",
        "session_id": payload.get("session_id", ""),
        "tool": payload.get("tool_name", ""),
        "tool_input_redacted": audit.redacted_input(payload.get("tool_input", {})),
        "targets": [
            {"kind": t.kind, "id": t.id, "source": t.source,
             "env": r.env if r else INV_UNKNOWN,
             "inv_source": r.source if r else "",
             "inv_error": r.error if r else None,
             "cached": r.cached if r else False,
             "stale": r.stale if r else False}
            for t, r in zip(targets, results)
        ],
        "verb_class": verb,
        "decision": decision,
        "reason": reason,
        "inventory_latency_ms": latency_ms,
    }


def run(payload: dict) -> dict:
    cfg = load_config()
    tool = payload.get("tool_name", "")
    tool_input = payload.get("tool_input", {}) or {}

    targets = extractor.extract(tool, tool_input)
    verb = classifier.classify(tool, tool_input)

    if not targets:
        decision = "ask"
        reason = ("Could not identify a production-relevant target in this "
                  f"{tool} call. Please confirm.")
        audit.emit(cfg, _record(payload, decision, reason, [], [], verb, 0.0))
        return _decide(decision, reason)

    client = InventoryClient(cfg)
    t0 = time.monotonic()
    results = [client.lookup(t) for t in targets]
    latency_ms = (time.monotonic() - t0) * 1000

    if any(r.error for r in results):
        bad = [f"{t.kind}:{t.id} ({r.error})"
               for t, r in zip(targets, results) if r.error]
        decision = "ask" if cfg.failmode == "ask" else "deny"
        reason = ("Inventory lookup failed; cannot verify if target is "
                  f"production. Please confirm. Failures: {', '.join(bad)}")
        audit.emit(cfg, _record(payload, decision, reason, targets, results, verb, latency_ms))
        return _decide(decision, reason)

    unknown = [(t, r) for t, r in zip(targets, results) if r.env == INV_UNKNOWN]
    if unknown:
        ids = ", ".join(f"{t.kind}:{t.id}" for t, _ in unknown)
        decision = "ask"
        reason = (f"Target(s) not found in inventory: {ids}. "
                  "Please confirm whether this is safe to connect to.")
        audit.emit(cfg, _record(payload, decision, reason, targets, results, verb, latency_ms))
        return _decide(decision, reason)

    prod_hits = [(t, r) for t, r in zip(targets, results) if r.env == PROD]
    if prod_hits and verb in (classifier.WRITE, classifier.MIXED, classifier.UNKNOWN):
        ids = ", ".join(f"{t.kind}:{t.id}" for t, _ in prod_hits)
        decision = "deny"
        reason = (f"Blocked {verb} operation on production target(s): {ids}. "
                  "Production writes via Claude Code require an out-of-band "
                  "change process.")
        audit.emit(cfg, _record(payload, decision, reason, targets, results, verb, latency_ms))
        return _decide(decision, reason)

    if prod_hits and verb == classifier.READ:
        decision = "allow"
        reason = "Read-only operation on production; permitted."
        audit.emit(cfg, _record(payload, decision, reason, targets, results, verb, latency_ms))
        return _decide(decision, reason)

    decision = "allow"
    reason = "Target(s) are non-production; permitted."
    audit.emit(cfg, _record(payload, decision, reason, targets, results, verb, latency_ms))
    return _decide(decision, reason)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        # Fail-closed on malformed payload.
        print(json.dumps(_decide("ask", "Malformed hook payload; please confirm.")))
        return 0
    try:
        output = run(payload)
    except Exception as e:
        # Never block-fail in a way Claude can't recover from; ask the user.
        output = _decide("ask", f"cc-guard error: {e}. Please confirm.")
    print(json.dumps(output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
