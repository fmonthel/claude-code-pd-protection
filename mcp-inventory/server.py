#!/usr/bin/env python3
"""Read-only MCP server exposing inventory lookups to Claude.

Defence in depth: Claude can proactively check if a resource is production
before proposing an action. The PreToolUse hook remains the enforcement
boundary; this only improves UX so Claude plans around prod.

Stdio JSON-RPC, minimal MCP-compatible surface: tools/list and tools/call.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hooks.common.cache_client import CacheClient, CacheClientError  # noqa: E402
from hooks.common.config import load as load_config  # noqa: E402


TOOLS = [
    {
        "name": "lookup_aws_account",
        "description": "Return inventory classification for an AWS account ID. "
                       "Returns environment ('production'|'non_production'|'unknown') "
                       "plus source and raw inventory record.",
        "inputSchema": {
            "type": "object",
            "properties": {"account_id": {"type": "string", "pattern": "^[0-9]{12}$"}},
            "required": ["account_id"],
        },
    },
    {
        "name": "lookup_host",
        "description": "Return inventory classification for a hostname or DB endpoint. "
                       "Use this BEFORE running any command against an unfamiliar host.",
        "inputSchema": {
            "type": "object",
            "properties": {"host": {"type": "string"}},
            "required": ["host"],
        },
    },
]


def _ok(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(req_id, code: int, message: str):
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def _call_tool(name: str, args: dict) -> dict:
    cfg = load_config()
    client = CacheClient(cfg.socket_path)
    if name == "lookup_aws_account":
        try:
            r = client.lookup("aws_account", args["account_id"])
        except CacheClientError as e:
            return {"isError": True, "content": [{"type": "text",
                                                  "text": f"daemon unreachable: {e}"}]}
        return {"content": [{"type": "text", "text": json.dumps(r)}]}
    if name == "lookup_host":
        try:
            r = client.lookup("hostname", args["host"])
        except CacheClientError as e:
            return {"isError": True, "content": [{"type": "text",
                                                  "text": f"daemon unreachable: {e}"}]}
        return {"content": [{"type": "text", "text": json.dumps(r)}]}
    return {"isError": True, "content": [{"type": "text", "text": f"unknown tool {name}"}]}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            continue
        method = req.get("method")
        req_id = req.get("id")

        if method == "initialize":
            resp = _ok(req_id, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cc-inventory", "version": "0.1.0"},
            })
        elif method == "tools/list":
            resp = _ok(req_id, {"tools": TOOLS})
        elif method == "tools/call":
            params = req.get("params", {})
            resp = _ok(req_id, _call_tool(params.get("name", ""),
                                          params.get("arguments", {}) or {}))
        else:
            resp = _err(req_id, -32601, f"method not found: {method}")

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
