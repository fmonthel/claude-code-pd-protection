#!/usr/bin/env python3
"""SessionStart / Stop / UserPromptSubmit audit hook.

On SessionStart, also prefetches inventory for AWS profiles + kube contexts
the user is likely to touch, so the first tool call is a guaranteed cache hit.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hooks.common import audit  # noqa: E402
from hooks.common.cache_client import CacheClient, CacheClientError  # noqa: E402
from hooks.common.config import load as load_config  # noqa: E402
from hooks.common.extractor import (  # noqa: E402
    AWS_ACCOUNT, K8S_CONTEXT, _aws_profile_to_account, _current_kube_context,
)


def _list_aws_profiles() -> list[str]:
    cfg = Path(os.path.expanduser("~/.aws/config"))
    if not cfg.exists():
        return []
    profiles: list[str] = []
    try:
        for line in cfg.read_text().splitlines():
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                name = s[1:-1].strip()
                if name == "default":
                    profiles.append("default")
                elif name.startswith("profile "):
                    profiles.append(name[len("profile "):])
    except OSError:
        pass
    return profiles


def _prefetch(cfg) -> dict:
    """Ask cc-cached to warm likely keys in the background."""
    targets: list[dict] = []
    for profile in _list_aws_profiles():
        acct = _aws_profile_to_account(profile)
        if acct:
            targets.append({"kind": AWS_ACCOUNT, "id": acct})

    ctx = _current_kube_context()
    if ctx:
        targets.append({"kind": K8S_CONTEXT, "id": ctx})

    if not targets:
        return {"queued": 0}
    try:
        client = CacheClient(cfg.socket_path)
        return client._request({"op": "prefetch", "targets": targets})
    except CacheClientError as e:
        return {"queued": 0, "error": str(e)}


def main() -> int:
    event = sys.argv[1] if len(sys.argv) > 1 else "unknown"
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        payload = {}

    cfg = load_config()
    record = {
        "event": f"session_{event}",
        "session_id": payload.get("session_id", ""),
        "ts": time.time(),
    }

    if event == "start":
        record["prefetch"] = _prefetch(cfg)
    if event == "prompt":
        record["prompt_preview"] = (
            (payload.get("prompt") or "")[:512]
        )

    audit.emit(cfg, record)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(0)
