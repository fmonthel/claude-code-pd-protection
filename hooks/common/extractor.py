"""Extract production-relevant identifiers (AWS account, hostname, DB) from tool input."""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

AWS_ACCOUNT = "aws_account"
HOSTNAME = "hostname"
DATABASE = "database"
K8S_CONTEXT = "k8s_context"


@dataclass(frozen=True)
class Target:
    kind: str  # one of AWS_ACCOUNT | HOSTNAME | DATABASE | K8S_CONTEXT
    id: str
    source: str  # how we extracted it, for audit


AWS_ARN_ACCOUNT = re.compile(r"arn:aws[a-z0-9-]*:[^:]*:[^:]*:(\d{12}):")
AWS_ACCOUNT_RE = re.compile(r"\b\d{12}\b")
HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _aws_profile_to_account(profile: str) -> str | None:
    """Resolve an AWS profile name to an account ID via ~/.aws/config."""
    cfg = Path(os.path.expanduser("~/.aws/config"))
    if not cfg.exists():
        return None
    section = f"profile {profile}" if profile != "default" else "default"
    in_section = False
    try:
        for line in cfg.read_text().splitlines():
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                in_section = s[1:-1].strip() == section
                continue
            if in_section and "=" in s:
                k, v = s.split("=", 1)
                if k.strip() == "sso_account_id" or k.strip() == "account_id":
                    return v.strip()
    except OSError:
        return None
    return None


def _argv(command: str) -> list[str]:
    try:
        return shlex.split(command, comments=True, posix=True)
    except ValueError:
        return []


def _strip_env_prefix(argv: list[str]) -> tuple[dict[str, str], list[str]]:
    env: dict[str, str] = {}
    while argv and "=" in argv[0] and not argv[0].startswith("-"):
        k, _, v = argv[0].partition("=")
        if k.isidentifier() and k.isupper():
            env[k] = v
            argv = argv[1:]
        else:
            break
    return env, argv


def _extract_url_host(url: str) -> str | None:
    try:
        p = urlparse(url)
        if p.hostname:
            return p.hostname
    except ValueError:
        pass
    return None


def _flag_value(argv: list[str], *flags: str) -> str | None:
    """Return value of `--flag val`, `--flag=val`, or `-f val` for any of `flags`."""
    for i, a in enumerate(argv):
        for f in flags:
            if a == f and i + 1 < len(argv):
                return argv[i + 1]
            if a.startswith(f + "="):
                return a.split("=", 1)[1]
    return None


def _extract_aws(argv: list[str], env: dict[str, str]) -> list[Target]:
    targets: list[Target] = []
    # Explicit account in any ARN argument
    for a in argv:
        m = AWS_ARN_ACCOUNT.search(a)
        if m:
            targets.append(Target(AWS_ACCOUNT, m.group(1), "arn"))

    profile = (_flag_value(argv, "--profile")
               or env.get("AWS_PROFILE")
               or os.environ.get("AWS_PROFILE"))
    if profile:
        acct = _aws_profile_to_account(profile)
        if acct:
            targets.append(Target(AWS_ACCOUNT, acct, f"profile:{profile}"))
        else:
            # Profile referenced but account not resolvable from config.
            targets.append(Target(AWS_ACCOUNT, f"profile:{profile}", "profile_unresolved"))

    explicit = env.get("AWS_ACCOUNT_ID") or os.environ.get("AWS_ACCOUNT_ID")
    if explicit and AWS_ACCOUNT_RE.fullmatch(explicit):
        targets.append(Target(AWS_ACCOUNT, explicit, "env:AWS_ACCOUNT_ID"))

    # S3 URIs: bucket name alone is not an account; inventory must map bucket→account.
    for a in argv:
        if a.startswith("s3://"):
            host = a[len("s3://"):].split("/", 1)[0]
            if host:
                targets.append(Target(HOSTNAME, f"s3:{host}", "s3_uri"))

    return targets


def _extract_db_cli(cmd: str, argv: list[str]) -> list[Target]:
    targets: list[Target] = []
    host = _flag_value(argv, "-h", "--host", "--hostname", "-H")
    db = _flag_value(argv, "-d", "--dbname", "--database", "-D")

    # postgres://, mysql://, mongodb://, redis://
    for a in argv:
        if "://" in a:
            h = _extract_url_host(a)
            if h:
                targets.append(Target(HOSTNAME, h, f"{cmd}_url"))
            # extract dbname from URL path
            try:
                p = urlparse(a)
                if p.path and p.path != "/":
                    targets.append(Target(DATABASE, p.path.lstrip("/"), f"{cmd}_url"))
            except ValueError:
                pass

    if host:
        targets.append(Target(HOSTNAME, host, f"{cmd}_host"))
    if db:
        targets.append(Target(DATABASE, db, f"{cmd}_dbname"))
    return targets


def _extract_ssh(argv: list[str]) -> list[Target]:
    for a in argv[1:]:
        if a.startswith("-"):
            continue
        if "@" in a:
            return [Target(HOSTNAME, a.split("@", 1)[1], "ssh_target")]
        if HOST_RE.match(a):
            return [Target(HOSTNAME, a, "ssh_target")]
    return []


def _extract_kubectl(argv: list[str]) -> list[Target]:
    ctx = (_flag_value(argv, "--context")
           or os.environ.get("KUBECONTEXT"))
    if not ctx:
        ctx = _current_kube_context()
    if ctx:
        return [Target(K8S_CONTEXT, ctx, "kubectl_context")]
    return []


def _current_kube_context() -> str | None:
    p = Path(os.path.expanduser("~/.kube/config"))
    if not p.exists():
        return None
    try:
        for line in p.read_text().splitlines():
            s = line.strip()
            if s.startswith("current-context:"):
                return s.split(":", 1)[1].strip().strip('"').strip("'") or None
    except OSError:
        return None
    return None


def _extract_curl(argv: list[str]) -> list[Target]:
    targets: list[Target] = []
    for a in argv[1:]:
        if a.startswith("http://") or a.startswith("https://"):
            h = _extract_url_host(a)
            if h:
                targets.append(Target(HOSTNAME, h, "curl_url"))
    return targets


_DB_CLIS = {"psql", "mysql", "mariadb", "mongo", "mongosh", "redis-cli",
            "sqlplus", "snowsql", "clickhouse-client", "cqlsh", "bq"}


def _extract_shell(command: str) -> list[Target]:
    targets: list[Target] = []
    if not command.strip():
        return targets

    # Iterate over pipeline / sequence segments.
    for segment in re.split(r"[|;&]+", command):
        argv = _argv(segment)
        if not argv:
            continue
        env, argv = _strip_env_prefix(argv)
        if not argv:
            continue
        cmd = argv[0].rsplit("/", 1)[-1]

        if cmd == "aws":
            targets.extend(_extract_aws(argv, env))
        elif cmd in _DB_CLIS:
            targets.extend(_extract_db_cli(cmd, argv))
        elif cmd in ("ssh", "scp", "sftp", "rsync"):
            targets.extend(_extract_ssh(argv))
        elif cmd == "kubectl":
            targets.extend(_extract_kubectl(argv))
        elif cmd in ("curl", "wget", "http", "httpie"):
            targets.extend(_extract_curl(argv))
        elif cmd in ("sh", "bash", "zsh") and len(argv) >= 3 and argv[1] in ("-c", "--command"):
            targets.extend(_extract_shell(argv[2]))

    # Dedup preserving order
    seen: set[tuple[str, str]] = set()
    deduped: list[Target] = []
    for t in targets:
        k = (t.kind, t.id)
        if k not in seen:
            seen.add(k)
            deduped.append(t)
    return deduped


def _extract_mcp(tool_name: str, tool_input: dict) -> list[Target]:
    targets: list[Target] = []

    # Common structured fields across MCP tool inputs.
    for key in ("account_id", "aws_account_id", "accountId"):
        val = tool_input.get(key)
        if isinstance(val, str) and AWS_ACCOUNT_RE.fullmatch(val):
            targets.append(Target(AWS_ACCOUNT, val, f"mcp_arg:{key}"))

    for key in ("arn", "resource_arn", "role_arn"):
        val = tool_input.get(key)
        if isinstance(val, str):
            m = AWS_ARN_ACCOUNT.search(val)
            if m:
                targets.append(Target(AWS_ACCOUNT, m.group(1), f"mcp_arg:{key}"))

    for key in ("host", "hostname", "endpoint", "cluster_endpoint", "server"):
        val = tool_input.get(key)
        if isinstance(val, str) and HOST_RE.match(val):
            targets.append(Target(HOSTNAME, val, f"mcp_arg:{key}"))
        elif isinstance(val, str) and "://" in val:
            h = _extract_url_host(val)
            if h:
                targets.append(Target(HOSTNAME, h, f"mcp_arg:{key}"))

    for key in ("connection_string", "url", "uri", "dsn"):
        val = tool_input.get(key)
        if isinstance(val, str) and "://" in val:
            h = _extract_url_host(val)
            if h:
                targets.append(Target(HOSTNAME, h, f"mcp_arg:{key}"))

    for key in ("database", "db", "dbname", "schema"):
        val = tool_input.get(key)
        if isinstance(val, str) and val:
            targets.append(Target(DATABASE, val, f"mcp_arg:{key}"))

    for key in ("context", "kube_context", "cluster"):
        val = tool_input.get(key)
        if isinstance(val, str) and val:
            targets.append(Target(K8S_CONTEXT, val, f"mcp_arg:{key}"))

    seen: set[tuple[str, str]] = set()
    deduped: list[Target] = []
    for t in targets:
        k = (t.kind, t.id)
        if k not in seen:
            seen.add(k)
            deduped.append(t)
    return deduped


def extract(tool_name: str, tool_input: dict) -> list[Target]:
    """Public entry point."""
    if tool_name == "Bash":
        return _extract_shell(tool_input.get("command", ""))
    if tool_name.startswith("mcp__"):
        return _extract_mcp(tool_name, tool_input)
    return []
