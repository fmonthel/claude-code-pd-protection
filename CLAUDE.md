# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`cc-guard` is a production-data protection layer for Claude Code. It hooks Claude Code's
`PreToolUse` event (wired in via non-bypassable enterprise managed-settings), classifies
each tool call as read/write, resolves the target's environment via inventory APIs, and
applies an allow-read / deny-write policy on production. Unknown targets or unreachable
inventory escalate to `ask`. There is no build step — it's pure-Python 3.11 stdlib plus
optional OpenTelemetry.

## Commands

```bash
# Unit + integration tests (PYTHONPATH=. is required — package is not installed)
PYTHONPATH=. pytest -q tests/unit tests/integration

# A single test
PYTHONPATH=. pytest -q tests/unit/test_classifier.py::test_name

# E2E smoke (spawns the hook + a mock inventory server; no Claude binary needed)
bash tests/e2e/test_aws_s3_rm_denied.sh

# Manually exercise the hook (the way Claude Code invokes it — JSON on stdin)
echo '{"tool_name":"Bash","tool_input":{"command":"aws s3 rm s3://x"},"session_id":"smoke"}' \
  | python3 hooks/pretooluse_guard.py
```

`pytest-asyncio` is needed for the daemon tests. CI (`.github/workflows/ci.yml`) runs the
unit/integration job, then the e2e job, on Python 3.11.

## Architecture

The decision flow spans several processes, deliberately:

1. **`hooks/pretooluse_guard.py`** — short-lived, runs once per tool call. Orchestrates
   `extractor` → `classifier` → `InventoryClient`, then maps the result through the
   decision matrix in its module docstring. Always exits 0 and prints a
   `{"hookSpecificOutput": {...}}` decision; any exception or malformed payload
   fail-closes to `ask`.
2. **`hooks/common/extractor.py`** — statically parses tool input into `Target`s
   (`aws_account` / `hostname` / `database` / `k8s_context`) from AWS ARNs/profiles, DB
   CLIs, ssh, kubectl, curl, and structured MCP args. No target found → hook asks.
3. **`hooks/common/classifier.py`** — labels the call `read`/`write`/`mixed`/`unknown`.
   It is intentionally conservative: dynamic shell constructs (`$(...)`, backticks,
   `| sh`, `base64 -d |`, `eval`) and unparseable script bodies return `unknown`, which
   the hook escalates rather than allows. In a pipeline, any writing segment makes the
   whole command `write`.
4. **`hooks/common/inventory.py`** — `InventoryClient.lookup()` is the hook's read path:
   L1 in-process LRU → `cc-cached` daemon over a unix socket → if the daemon is down, a
   direct HTTPS call backed by a tiny on-disk fallback cache. `_normalize_env()` is the
   single place env strings (prod/staging/dev/...) map to `PROD`/`NONPROD`/`UNKNOWN`.
5. **`hooks/cc_cached.py`** — long-lived asyncio daemon, the shared source of cached
   truth across all hook invocations and sessions. SQLite (WAL) store plus
   stale-while-revalidate, single-flight coalescing, token-bucket rate limit, circuit
   breaker, and negative caching with exponential backoff. Speaks line-delimited JSON;
   `hooks/common/cache_client.py` is the client.

The daemon imports `fetch_direct`, `_ttls_for`, and `_normalize_env` from
`inventory.py` — so the hook's fallback path and the daemon share identical fetch and
TTL semantics. Change those helpers in one place only.

Audit is a separate concern: `hooks/common/audit.py` is a dual sink (append-only JSONL +
optional OTLP log record) that is always best-effort and never raises into the decision
path. `posttooluse_audit.py` and `session_audit.py` handle completion auditing and
SessionStart prefetch / Stop / UserPromptSubmit events.

## Conventions that matter here

- **Fail-closed, never fail-open.** Every error path in the hook resolves to `ask` or
  `deny`, never silent `allow`. The classifier resolving `unknown` is a feature: prefer
  asking the user over guessing. Preserve this when editing decision logic.
- **All config is env-driven** through `hooks/common/config.py` (`Config` dataclass,
  `load()`). Add new knobs there with a `CC_*` env var and a default; don't read
  `os.environ` ad hoc elsewhere.
- **The hook must stay dependency-free** (stdlib only) so it runs on any host. OTLP is
  imported guardedly in `audit.py` and degrades to JSONL-only if absent.
- **Two enforcement layers exist.** `cc-guard` is the dynamic policy hook; the static
  `permissions.deny` globs in `managed-settings/{linux,macos,windows}/managed-settings.json`
  are a coarser backstop for catastrophic commands. The same file wires the hooks and
  sets default `CC_*` / OTEL env. Keep the three OS variants in sync.
- **Classifier/extractor verb and target tables** (e.g. `SHELL_WRITE`,
  `AWS_WRITE_PREFIXES`, MCP hint lists) are the main thing that grows over time; adding a
  command usually means adding to the right set, not changing control flow.

## Deployment shape (context, not usually edited)

`scripts/install-linux.sh` installs hooks to `/opt/cc-guard/bin`, the package to
`/opt/cc-guard/hooks/common`, managed-settings to `/etc/claude-code/`, and runs the
daemon under systemd (`systemd/cc-cached.service`) as the `cc-guard` user. The threat
model and its limits (obfuscation, two-step attacks, root bypass) are documented in
`README.md` — read that section before claiming the guard blocks something.
