# cc-guard — Production-Data Protection for Claude Code

`cc-guard` is a guardrail layer that sits between Claude Code (Anthropic's CLI)
and your production infrastructure. It uses Claude Code's `PreToolUse` hook
mechanism, wired in through **non-bypassable managed enterprise settings**, to:

1. Identify the AWS account / hostname / database / kubectl context that each
   tool call would touch.
2. Ask your inventory APIs whether that target is production.
3. Apply a deny-write / allow-read policy on production.
4. Require explicit human approval (`ask`) when the target is unknown or the
   inventory API is unreachable.
5. Emit an enriched audit trail to a local JSONL file **and** an OpenTelemetry
   collector, where it merges with Claude Code's built-in tool-decision events
   and lands in your SIEM.

## Decision matrix

| Target environment           | Verb                          | Decision |
| ---------------------------- | ----------------------------- | -------- |
| production                   | read (`get`, `list`, `SELECT`, `describe-*`) | **allow** |
| production                   | write / mixed / unknown verb  | **deny** with reason |
| non-production               | any                           | allow |
| not found in inventory       | any                           | **ask** the user |
| inventory unreachable        | any                           | **ask** (configurable to `deny`) |

## Architecture

```
Claude Code
    │
    │  PreToolUse → JSON on stdin
    ▼
pretooluse_guard.py  (short-lived, runs once per tool call)
    │
    │ unix socket
    ▼
cc-cached            (long-lived local daemon — single source of cached truth)
    │  SQLite (WAL), single-flight, token-bucket, circuit breaker,
    │  stale-while-revalidate, ETag, bulk coalescing
    ▼
Inventory API        (HTTPS, bearer token — your service)


Claude Code built-in OTEL ────┐
cc-guard hook OTEL ───────────┼──→  OTEL Collector  ──→  JSONL (forensic)
cc-cached metrics ────────────┘                         ──→  OTLP → SIEM
                                                        ──→  OTLP → alert stream
                                                              (denies, breaker)
```

## Why a cache daemon?

The hook runs on **every** tool call. Without caching, a busy Claude session
would hammer the inventory API. `cc-cached` adds:

- **L1 (in-process LRU)** — same-process dedupe.
- **L2 (cc-cached + SQLite)** — shared across every hook invocation and every
  Claude session on the host.
- **Single-flight** — 50 concurrent identical lookups → exactly one upstream
  HTTPS call.
- **Stale-while-revalidate** — soft TTL serves cached value while a background
  refresh runs; hard TTL forces synchronous refetch.
- **Token-bucket rate limit** — hard cap on upstream RPS.
- **Circuit breaker** — opens after `N` consecutive failures; returns stale
  cache (or `unknown` → `ask`) instead of pounding a sick service.
- **Negative caching with exponential backoff** — a typo can't trigger a
  request flood.
- **`SessionStart` prefetch** — warms AWS profiles + kube contexts so the
  first user tool call is a cache hit.
- **ETag revalidation + bulk endpoint coalescing** — cheap refreshes.

Operational knobs live in `hooks/common/config.py` and are all env-driven.
The managed-settings file sets sensible defaults.

## Repository layout

```
managed-settings/{linux,macos,windows}/managed-settings.json
hooks/
  pretooluse_guard.py     # decision hook
  posttooluse_audit.py    # completion audit
  session_audit.py        # SessionStart/Stop/UserPromptSubmit + prefetch
  cc_cached.py            # long-lived daemon
  common/
    classifier.py         # read/write classifier (shell/AWS/SQL/kubectl/MCP)
    extractor.py          # parses AWS acct / host / db from tool inputs
    inventory.py          # HTTP client + daemon fallback
    cache.py              # L1 LRU
    cache_client.py       # unix-socket client
    audit.py              # JSONL + OTLP dual sink
    config.py
otel/collector-config.yaml
systemd/cc-cached.service
mcp-inventory/server.py   # optional: read-only MCP for Claude
scripts/{install-linux.sh, verify-install.sh, cc-guard}
tests/{unit,integration,e2e}
```

## Quick start (Linux)

```bash
sudo ./scripts/install-linux.sh
sudo $EDITOR /etc/claude-code/inventory.token         # paste bearer token
sudo $EDITOR /etc/claude-code/managed-settings.json   # adjust inventory URLs
sudo systemctl restart cc-cached
./scripts/verify-install.sh
```

Verify protection:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"aws ec2 terminate-instances --instance-ids i-x arn:aws:iam::PROD_ACCT:role/r"},"session_id":"smoke"}' \
  | /opt/cc-guard/bin/pretooluse_guard.py
# → {"hookSpecificOutput":{"permissionDecision":"deny", ...}}
```

## Audit trail

Two destinations, written by independent processes:

1. `/var/log/claude-code/audit.jsonl` — every PreToolUse decision and
   PostToolUse completion, as JSONL. Owned `root:adm`, mode `0640`. Rotate
   with `logrotate`.
2. `OTEL_EXPORTER_OTLP_ENDPOINT` — Claude Code's built-in OTLP stream **and**
   the hook's enriched log records flow into the same collector pipeline
   (`otel/collector-config.yaml`). The collector adds `deployment.environment`
   from `inventory.environment`, strips obvious secrets, then exports to:
   - A local JSONL exporter for forensic durability.
   - Your SIEM via OTLP.
   - A dedicated alert stream for denies and breaker-opens.

Every hook-emitted record carries:

```
{ ts, session_id, event, tool, tool_input_redacted,
  targets:[{kind, id, env, source}], verb_class,
  decision, reason, inventory_latency_ms, hook_version, host, user }
```

…and the OTLP variant adds attributes:
`inventory.environment`, `inventory.source`, `target.account_id`,
`target.hostname`, `target.database`, `decision`, `decision_reason`,
`tool.name`, `session.id`.

## Threat model & limitations

`cc-guard` is a **policy** layer on top of an untrusted assistant. It is not a
sandbox. Known limits:

- **Obfuscation**: `bash -c "$(curl …)"`, `base64 -d | sh`, heredocs piped to
  a shell — the extractor cannot statically resolve targets, so the
  classifier returns `unknown` and the hook escalates to `ask`. Bare
  `curl … | sh` is also outright denied via permissions.
- **Two-step attacks**: Claude writes `cleanup.sh` then runs it. The *run*
  goes through `Bash` and is re-evaluated; for `bash ./local.sh` the
  extractor reads the script body (≤1 MB) and re-classifies.
- **Transitive blast radius**: a non-prod jump host with prod IAM/role
  attachments. Inventory must mark such hosts with `transitive_prod=true`;
  the hook treats them as prod.
- **Race between lookup and call**: short prod TTL (60s soft); PostToolUse
  re-checks and alerts if env flipped.
- **Hook bypass by root**: managed-settings stops normal users; a root user
  can still edit `/opt/cc-guard`. Mitigate with auditd watches on the install
  paths (installed automatically when `auditctl` is present) and a SIEM rule
  that alerts on Claude sessions with no `pretool_decision` events when the
  matcher would have fired.
- **Unknown MCP servers**: matchers in `managed-settings.json` enumerate the
  MCPs we know. Add a catch-all `mcp__.*` if you run unknown servers.
- **Windows**: the daemon uses unix sockets; on Windows you'll need a
  named-pipe transport (skeleton in `managed-settings/windows`).
- **`ask` fatigue**: too many prompts trains users to click through. The
  reason string surfaces `target=<id> env=unknown` so users learn to populate
  inventory rather than auto-approving.

## Cache observability

`cc-cached` emits OTLP metrics:

- `cc_guard.cache.hits`, `.stale_hits`, `.misses`
- `cc_guard.cache.coalesced` — single-flight savings
- `cc_guard.cache.api_calls`, `.api_errors`
- `cc_guard.cache.breaker_open`, `.bucket_throttled`
- `cc_guard.cache.prefetches`

Recommended alerts:

- Cache hit ratio < 90% for 10 minutes → inventory load investigation.
- `breaker_open` non-zero → inventory health alert.
- `decision == "deny"` rate spikes → potential incident.

## Operator CLI

```
cc-guard stats
cc-guard lookup aws_account 111122223333
cc-guard invalidate hostname db.prod.example.com
```

## Testing

```bash
# Unit + integration:
PYTHONPATH=. pytest -q tests/unit tests/integration

# E2E smoke (hook only, no Claude binary required):
bash tests/e2e/test_aws_s3_rm_denied.sh
```
