#!/usr/bin/env python3
"""PostToolUse hook: record completion of a tool call for the audit trail.

Receives the original tool input and the tool result. Re-classifies and
re-extracts targets so we have a tamper-evident record of what ran and
what came back, then writes audit event "posttool_complete".
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hooks.common import audit, classifier, extractor  # noqa: E402
from hooks.common.config import load as load_config  # noqa: E402


def _truncate(value, limit: int = 4096):
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "...[truncated]"
    return value


def run(payload: dict) -> dict:
    cfg = load_config()
    tool = payload.get("tool_name", "")
    tool_input = payload.get("tool_input", {}) or {}
    tool_response = payload.get("tool_response", {})

    targets = extractor.extract(tool, tool_input)
    verb = classifier.classify(tool, tool_input)

    record = {
        "event": "posttool_complete",
        "session_id": payload.get("session_id", ""),
        "tool": tool,
        "tool_input_redacted": audit.redacted_input(tool_input),
        "tool_response_summary": {
            "ok": not bool(payload.get("tool_response_error")),
            "preview": _truncate(
                tool_response if isinstance(tool_response, str)
                else json.dumps(tool_response, default=str)[:4096]
            ),
        },
        "targets": [{"kind": t.kind, "id": t.id, "source": t.source} for t in targets],
        "verb_class": verb,
        "ts": time.time(),
    }
    audit.emit(cfg, record)
    return {}


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    try:
        run(payload)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
