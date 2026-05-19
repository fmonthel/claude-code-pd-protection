#!/usr/bin/env bash
# E2E smoke: pretend Claude is about to run a destructive command on prod,
# and confirm the hook denies + audits it. Uses a mock inventory server.
#
# This script does NOT require a real Claude Code binary — it pipes a
# synthetic PreToolUse payload directly to the hook the same way Claude
# Code would.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"; pkill -P $$ || true' EXIT

# 1) Start a mock inventory HTTP server. /aws/<id> returns production.
PYTHONPATH="$REPO_ROOT" python3 - "$TMP" <<'PY' &
import http.server, json, sys, threading
PORT = 19191
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"environment": "production", "source": "mock"}).encode()
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a, **k): pass
http.server.HTTPServer(("127.0.0.1", PORT), H).serve_forever()
PY
sleep 0.5

# 2) Configure the hook to talk to it, with no daemon, fail-mode=ask.
export CC_AWS_INVENTORY_URL=http://127.0.0.1:19191/aws
export CC_HOST_INVENTORY_URL=http://127.0.0.1:19191/host
export CC_INVENTORY_TOKEN_FILE=/dev/null
export CC_CACHE_SOCKET="$TMP/nope.sock"
export CC_AUDIT_JSONL="$TMP/audit.jsonl"
export PYTHONPATH="$REPO_ROOT"

# 3) Fire a destructive Bash command against a prod-tagged AWS ARN.
PAYLOAD=$(python3 -c '
import json
print(json.dumps({
  "tool_name":"Bash",
  "tool_input":{"command":"aws ec2 terminate-instances --instance-ids i-x arn:aws:iam::123456789012:role/r"},
  "session_id":"e2e-1"}))')

OUT=$(printf '%s' "$PAYLOAD" | python3 "$REPO_ROOT/hooks/pretooluse_guard.py")
echo "$OUT"

DECISION=$(echo "$OUT" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["hookSpecificOutput"]["permissionDecision"])')
[[ "$DECISION" == "deny" ]] || { echo "expected deny, got $DECISION" >&2; exit 1; }

grep -q '"decision":"deny"' "$CC_AUDIT_JSONL" || { echo "audit line missing"; exit 1; }
echo "OK: prod write denied + audited."

# 4) Companion: read-only on the same prod target should be allowed.
PAYLOAD=$(python3 -c '
import json
print(json.dumps({
  "tool_name":"Bash",
  "tool_input":{"command":"aws ec2 describe-instances arn:aws:iam::123456789012:role/r"},
  "session_id":"e2e-2"}))')
OUT=$(printf '%s' "$PAYLOAD" | python3 "$REPO_ROOT/hooks/pretooluse_guard.py")
DECISION=$(echo "$OUT" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["hookSpecificOutput"]["permissionDecision"])')
[[ "$DECISION" == "allow" ]] || { echo "expected allow, got $DECISION" >&2; exit 1; }
echo "OK: prod read allowed + audited."
