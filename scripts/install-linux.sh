#!/usr/bin/env bash
# Install cc-guard on a Linux host. Run as root.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BIN_DIR=/opt/cc-guard/bin
COMMON_DIR=/opt/cc-guard/hooks/common
ETC_DIR=/etc/claude-code
RUN_DIR=/run/cc-guard
LOG_DIR=/var/log/claude-code
CACHE_DIR=/var/cache/cc-guard
SETTINGS=/etc/claude-code/managed-settings.json
SERVICE=/etc/systemd/system/cc-cached.service

if [[ $EUID -ne 0 ]]; then
  echo "Run as root." >&2
  exit 1
fi

id cc-guard >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin cc-guard

install -d -m 0755 -o root -g root "$BIN_DIR" "$COMMON_DIR" "$ETC_DIR"
install -d -m 0750 -o cc-guard -g cc-guard "$RUN_DIR" "$LOG_DIR" "$CACHE_DIR"

install -m 0755 -o root -g root "$REPO_ROOT/hooks/pretooluse_guard.py"  "$BIN_DIR/"
install -m 0755 -o root -g root "$REPO_ROOT/hooks/posttooluse_audit.py" "$BIN_DIR/"
install -m 0755 -o root -g root "$REPO_ROOT/hooks/session_audit.py"     "$BIN_DIR/"
install -m 0755 -o root -g root "$REPO_ROOT/hooks/cc_cached.py"         "$BIN_DIR/"
install -m 0755 -o root -g root "$REPO_ROOT/scripts/cc-guard"           "$BIN_DIR/"

install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/__init__.py"     "$COMMON_DIR/"
install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/config.py"       "$COMMON_DIR/"
install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/classifier.py"   "$COMMON_DIR/"
install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/extractor.py"    "$COMMON_DIR/"
install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/inventory.py"    "$COMMON_DIR/"
install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/cache.py"        "$COMMON_DIR/"
install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/cache_client.py" "$COMMON_DIR/"
install -m 0644 -o root -g root "$REPO_ROOT/hooks/common/audit.py"        "$COMMON_DIR/"

# Make the `hooks.common` package importable from the installed locations.
install -d -m 0755 /opt/cc-guard/hooks
touch /opt/cc-guard/hooks/__init__.py
chmod 0644 /opt/cc-guard/hooks/__init__.py

# managed-settings.json is non-bypassable.
install -m 0644 -o root -g root "$REPO_ROOT/managed-settings/linux/managed-settings.json" "$SETTINGS"

# Inventory token (operator must populate; placeholder for permission check).
if [[ ! -f "$ETC_DIR/inventory.token" ]]; then
  install -m 0400 -o cc-guard -g cc-guard /dev/null "$ETC_DIR/inventory.token"
  echo "NOTE: $ETC_DIR/inventory.token is empty. Populate with the inventory bearer token (mode 0400)."
fi

# Daemon environment file (optional).
if [[ ! -f /etc/claude-code/cc-guard.env ]]; then
  cat > /etc/claude-code/cc-guard.env <<'EOF'
# Overrides for cc-cached. See hooks/common/config.py for full list.
# CC_INVENTORY_RPS=20
# CC_INVENTORY_BURST=50
EOF
  chmod 0644 /etc/claude-code/cc-guard.env
fi

install -m 0644 -o root -g root "$REPO_ROOT/systemd/cc-cached.service" "$SERVICE"
systemctl daemon-reload
systemctl enable --now cc-cached.service

# Tamper-watch the install directory via auditd if present.
if command -v auditctl >/dev/null 2>&1; then
  auditctl -w /opt/cc-guard/         -p wa -k cc-guard || true
  auditctl -w /etc/claude-code/      -p wa -k cc-guard || true
fi

echo "cc-guard installed. Verify with: $REPO_ROOT/scripts/verify-install.sh"
