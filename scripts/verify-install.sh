#!/usr/bin/env bash
# Smoke-test that cc-guard is installed correctly on this host.
set -euo pipefail

ok()  { printf "  \033[32m✓\033[0m  %s\n" "$1"; }
bad() { printf "  \033[31m✗\033[0m  %s\n" "$1"; FAIL=1; }
FAIL=0

echo "Checking files…"
for f in /opt/cc-guard/bin/pretooluse_guard.py \
         /opt/cc-guard/bin/posttooluse_audit.py \
         /opt/cc-guard/bin/session_audit.py \
         /opt/cc-guard/bin/cc_cached.py \
         /etc/claude-code/managed-settings.json \
         /etc/systemd/system/cc-cached.service; do
  if [[ -e "$f" ]]; then ok "$f"; else bad "$f missing"; fi
done

echo
echo "Checking permissions on managed-settings.json…"
mode=$(stat -c '%a' /etc/claude-code/managed-settings.json 2>/dev/null || echo "?")
owner=$(stat -c '%U:%G' /etc/claude-code/managed-settings.json 2>/dev/null || echo "?")
[[ "$mode" == "644" ]] && ok "mode=$mode" || bad "mode=$mode (expected 644)"
[[ "$owner" == "root:root" ]] && ok "owner=$owner" || bad "owner=$owner (expected root:root)"

echo
echo "Checking daemon…"
if systemctl is-active --quiet cc-cached.service; then
  ok "cc-cached.service active"
else
  bad "cc-cached.service not active"
fi

echo
echo "Probing socket…"
if [[ -S /run/cc-guard/inventory.sock ]]; then
  ok "unix socket present"
  if command -v python3 >/dev/null; then
    python3 - <<'PY' && ok "stats responded" || bad "stats failed"
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect("/run/cc-guard/inventory.sock")
s.sendall(b'{"op":"stats"}\n'); print(s.recv(4096).decode())
PY
  fi
else
  bad "socket missing"
fi

echo
echo "Running synthetic PreToolUse decision (unknown target)…"
if python3 - <<'PY'
import json, subprocess
payload = {"tool_name": "Bash",
           "tool_input": {"command": "echo hello"},
           "session_id": "verify"}
r = subprocess.run(["/opt/cc-guard/bin/pretooluse_guard.py"],
                   input=json.dumps(payload), capture_output=True, text=True)
out = json.loads(r.stdout)
assert out["hookSpecificOutput"]["permissionDecision"] in ("ask", "allow"), out
print("decision:", out["hookSpecificOutput"]["permissionDecision"])
PY
then ok "hook executed"; else bad "hook execution failed"; fi

echo
[[ $FAIL -eq 0 ]] && { echo "All checks passed."; exit 0; } || { echo "FAILED."; exit 1; }
