"""Classify a tool invocation as read / write / mixed / unknown."""
from __future__ import annotations

import re
import shlex
from typing import Iterable

READ = "read"
WRITE = "write"
MIXED = "mixed"
UNKNOWN = "unknown"

SHELL_READ = {
    "ls", "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep",
    "rg", "ag", "find", "locate", "ps", "df", "du", "stat", "file", "wc",
    "awk", "which", "whereis", "whoami", "id", "uname", "uptime", "free",
    "top", "htop", "tree", "echo", "printf", "true", "false", "test", "[",
    "env", "printenv", "date", "hostname", "pwd", "history", "tty",
    "readlink", "realpath", "basename", "dirname", "type", "command",
}

SHELL_READ_SUBCMD = {
    "git": {"status", "log", "diff", "show", "blame", "branch", "remote",
            "config", "rev-parse", "ls-files", "ls-tree", "describe",
            "shortlog", "tag", "stash", "reflog", "fsck", "fetch"},
    "docker": {"ps", "images", "inspect", "logs", "version", "info", "history",
               "diff", "port", "top", "stats", "events"},
    "kubectl": {"get", "describe", "logs", "top", "explain", "api-resources",
                "api-versions", "config", "version", "cluster-info", "auth",
                "diff"},
    "helm": {"list", "status", "history", "show", "get", "version", "search",
             "repo"},
    "terraform": {"plan", "show", "state", "output", "version", "fmt",
                  "validate", "providers", "graph"},
    "systemctl": {"status", "list-units", "list-unit-files", "is-active",
                  "is-enabled", "is-failed", "show", "cat"},
}

SHELL_WRITE = {
    "rm", "mv", "cp", "dd", "chmod", "chown", "chgrp", "chattr", "ln",
    "mkdir", "rmdir", "touch", "truncate", "tee", "patch", "install",
    "mkfs", "mkswap", "fsck", "mount", "umount", "swapon", "swapoff",
    "reboot", "shutdown", "halt", "poweroff", "init", "kill", "killall",
    "pkill", "iptables", "ip6tables", "nft", "ufw", "route", "ifconfig",
    "ip", "modprobe", "rmmod", "insmod", "service", "useradd", "userdel",
    "usermod", "groupadd", "groupdel", "passwd", "shred", "wipe",
}

SHELL_WRITE_SUBCMD = {
    "git": {"push", "pull", "merge", "rebase", "commit", "checkout", "reset",
            "clean", "rm", "mv", "add", "restore", "switch", "cherry-pick",
            "revert", "am", "apply", "format-patch"},
    "docker": {"run", "rm", "rmi", "stop", "start", "restart", "kill", "pause",
               "unpause", "rename", "update", "exec", "build", "push", "pull",
               "tag", "commit", "save", "load", "import", "export", "create",
               "prune", "system", "volume", "network", "compose"},
    "kubectl": {"delete", "apply", "create", "patch", "replace", "edit",
                "scale", "cordon", "uncordon", "drain", "taint", "exec",
                "cp", "rollout", "set", "label", "annotate", "expose",
                "run", "autoscale", "attach", "port-forward", "proxy"},
    "helm": {"install", "upgrade", "uninstall", "rollback", "delete", "create",
             "package", "push", "repo-add", "repo-remove", "repo-update",
             "dependency"},
    "terraform": {"apply", "destroy", "import", "taint", "untaint", "refresh",
                  "init", "workspace"},
    "systemctl": {"start", "stop", "restart", "reload", "enable", "disable",
                  "mask", "unmask", "daemon-reload", "edit", "set-property",
                  "isolate", "kill"},
}

AWS_READ_PREFIXES = ("describe-", "get-", "list-", "search-", "show-",
                     "lookup-", "select", "head-", "view-", "test-",
                     "preview-", "scan", "query", "batch-get-")

AWS_WRITE_PREFIXES = ("delete-", "terminate-", "stop-", "put-", "create-",
                      "update-", "modify-", "attach-", "detach-", "disable-",
                      "disassociate-", "associate-", "enable-", "register-",
                      "deregister-", "tag-", "untag-", "restore-", "reboot-",
                      "run-", "start-", "send-", "import-", "export-",
                      "publish-", "promote-", "rotate-", "reset-", "purge-",
                      "abort-", "cancel-", "release-", "revoke-", "authorize-",
                      "add-", "remove-", "set-", "schedule-", "submit-",
                      "copy-", "move-", "replace-", "merge-", "batch-write-",
                      "batch-delete-", "batch-execute-", "batch-put-",
                      "transact-write-", "execute-")

SQL_WRITE = re.compile(
    r"\b(DROP|DELETE|TRUNCATE|UPDATE|INSERT|ALTER|GRANT|REVOKE|CREATE|REPLACE|"
    r"RENAME|MERGE|CALL|VACUUM|REINDEX|CLUSTER|COPY|LOCK|COMMIT|ROLLBACK)\b",
    re.IGNORECASE,
)
SQL_READ_ONLY = re.compile(
    r"^\s*(SELECT|WITH|EXPLAIN|SHOW|DESCRIBE|DESC|VALUES|TABLE)\b",
    re.IGNORECASE,
)

DANGEROUS_DYNAMIC = (
    "eval", "exec", "source",
)

# Indicators that command content is dynamic and cannot be statically classified.
DYNAMIC_PATTERNS = (
    re.compile(r"\$\("),       # $(...)
    re.compile(r"`"),          # backticks
    re.compile(r"<\("),        # process substitution
    re.compile(r"\|\s*(sh|bash|zsh|python|python3|perl|ruby|node)\b"),
    re.compile(r"\bcurl\b[^|]*\|\s*(sh|bash)\b"),
    re.compile(r"\bwget\b[^|]*\|\s*(sh|bash)\b"),
    re.compile(r"\bbase64\s+-d\b[^|]*\|"),
)


def _classify_sql(text: str) -> str:
    if SQL_WRITE.search(text):
        return WRITE
    if SQL_READ_ONLY.match(text):
        return READ
    return UNKNOWN


AWS_GLOBAL_FLAGS_WITH_VALUE = {
    "--profile", "--region", "--endpoint-url", "--output", "--cli-binary-format",
    "--cli-input-json", "--cli-input-yaml", "--ca-bundle",
    "--cli-read-timeout", "--cli-connect-timeout", "--cli-pager",
    "--color",
}
AWS_GLOBAL_FLAGS_BOOL = {
    "--debug", "--no-paginate", "--no-verify-ssl", "--no-cli-pager",
    "--no-sign-request",
}
S3_READ_OPS = {"ls", "presign"}
S3_WRITE_OPS = {"cp", "mv", "rm", "sync", "mb", "rb"}


def _classify_aws(argv: list[str]) -> str:
    """Collect <service> <operation> from `aws` argv, then classify."""
    positionals: list[str] = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in AWS_GLOBAL_FLAGS_WITH_VALUE:
            i += 2
            continue
        if a in AWS_GLOBAL_FLAGS_BOOL:
            i += 1
            continue
        if a.startswith("--"):
            break  # operation-level flag, end of positionals
        if a.startswith("-"):
            i += 1
            continue
        positionals.append(a)
        if len(positionals) >= 2:
            break
        i += 1

    if len(positionals) < 2:
        return UNKNOWN

    service, operation = positionals[0], positionals[1]

    if service == "s3":
        if operation in S3_READ_OPS:
            return READ
        if operation in S3_WRITE_OPS:
            return WRITE
        return UNKNOWN

    if operation.startswith(AWS_READ_PREFIXES):
        return READ
    if operation.startswith(AWS_WRITE_PREFIXES):
        return WRITE
    return UNKNOWN


def _classify_segment(segment: str) -> str:
    """Classify a single pipeline segment."""
    if any(p.search(segment) for p in DYNAMIC_PATTERNS):
        return UNKNOWN

    try:
        argv = shlex.split(segment, comments=True, posix=True)
    except ValueError:
        return UNKNOWN
    if not argv:
        return UNKNOWN

    # Strip env-var assignments at the front: FOO=bar baz cmd
    while argv and "=" in argv[0] and not argv[0].startswith("-"):
        head = argv[0].split("=", 1)[0]
        if head.isidentifier() and head.isupper():
            argv = argv[1:]
        else:
            break
    if not argv:
        return UNKNOWN

    cmd = argv[0].rsplit("/", 1)[-1]

    if cmd in DANGEROUS_DYNAMIC:
        return UNKNOWN
    if cmd in ("sh", "bash", "zsh", "ksh", "dash"):
        # `bash -c "..."` body can't be trusted unless purely literal & safe.
        if len(argv) >= 3 and argv[1] in ("-c", "--command"):
            return _classify_segment(argv[2])
        if len(argv) == 2 and not argv[1].startswith("-"):
            return UNKNOWN  # `bash script.sh` — body is a script we don't parse here
        return UNKNOWN

    if cmd in ("psql", "mysql", "mariadb", "sqlplus", "mongo", "mongosh",
               "redis-cli", "sqlite3", "snowsql", "clickhouse-client",
               "cqlsh", "bq"):
        # If a -c/--command/-e/--execute flag carries SQL, classify it.
        for i, a in enumerate(argv):
            if a in ("-c", "--command", "-e", "--execute") and i + 1 < len(argv):
                return _classify_sql(argv[i + 1])
        # Interactive shell — assume mixed (writes possible).
        return MIXED

    if cmd in ("ssh", "scp", "sftp", "rsync"):
        # Treat scp/rsync as write at destination; ssh runs arbitrary commands.
        if cmd == "ssh":
            # ssh user@host CMD — classify the remote command if present.
            remote_idx = None
            for i, a in enumerate(argv[1:], start=1):
                if a.startswith("-"):
                    continue
                if "@" in a or i == 1:
                    remote_idx = i
                    break
            if remote_idx is not None and remote_idx + 1 < len(argv):
                return _classify_segment(" ".join(argv[remote_idx + 1:]))
            return MIXED
        return WRITE

    if cmd == "aws":
        return _classify_aws(argv)

    if cmd in SHELL_READ_SUBCMD:
        for a in argv[1:]:
            if a.startswith("-"):
                continue
            if a in SHELL_READ_SUBCMD[cmd]:
                return READ
            if a in SHELL_WRITE_SUBCMD.get(cmd, set()):
                return WRITE
            return UNKNOWN
        return UNKNOWN

    if cmd in SHELL_READ:
        return READ
    if cmd in SHELL_WRITE:
        return WRITE

    return UNKNOWN


def classify_shell(command: str) -> str:
    """Classify a shell command. Pipelines: WRITE if any segment writes."""
    if not command or not command.strip():
        return UNKNOWN

    # Dynamic constructs in the full command (e.g. `… | sh`, `… | bash`,
    # `$(…)`, `base64 -d | …`) make static classification unsafe.
    if any(p.search(command) for p in DYNAMIC_PATTERNS):
        return UNKNOWN

    # Split on pipeline / sequence operators while respecting quotes.
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return UNKNOWN

    segments: list[list[str]] = [[]]
    for t in tokens:
        if t in ("|", "||", "&&", ";", "&"):
            segments.append([])
        else:
            segments[-1].append(t)
    segs = [" ".join(_quote(t) for t in s) for s in segments if s]

    results = {_classify_segment(s) for s in segs}
    if WRITE in results:
        return WRITE
    if MIXED in results:
        return MIXED
    if UNKNOWN in results:
        return UNKNOWN if READ not in results else MIXED
    return READ if results == {READ} else UNKNOWN


def _quote(token: str) -> str:
    return shlex.quote(token)


def classify(tool_name: str, tool_input: dict) -> str:
    """Top-level classifier dispatched on tool name."""
    if tool_name == "Bash":
        cmd = tool_input.get("command", "")
        return classify_shell(cmd)

    if tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        return WRITE
    if tool_name in ("Read", "Glob", "Grep"):
        return READ

    if tool_name.startswith("mcp__"):
        return _classify_mcp(tool_name, tool_input)

    return UNKNOWN


_MCP_READ_HINTS = ("read", "get", "list", "describe", "show", "search",
                   "lookup", "query", "select", "find", "fetch", "head",
                   "stat", "view", "preview", "explain")
_MCP_WRITE_HINTS = ("write", "delete", "drop", "remove", "update", "insert",
                    "create", "alter", "patch", "modify", "set", "put",
                    "post", "publish", "send", "exec", "run", "apply",
                    "deploy", "restart", "stop", "start", "terminate",
                    "kill", "scale", "cordon", "drain", "rollback", "commit",
                    "merge", "import", "export", "rotate", "reset", "purge")


def _classify_mcp(tool_name: str, tool_input: dict) -> str:
    """Heuristic for MCP tools: inspect the tool name's verb suffix.

    Tool names look like `mcp__<server>__<operation>`.
    """
    parts = tool_name.split("__")
    if len(parts) < 3:
        return UNKNOWN
    op = parts[-1].lower()

    # SQL-bearing MCPs (postgres, mysql, snowflake) often carry raw query.
    for key in ("query", "sql", "statement", "command"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            sql_class = _classify_sql(val)
            if sql_class != UNKNOWN:
                return sql_class

    for hint in _MCP_WRITE_HINTS:
        if hint in op:
            return WRITE
    for hint in _MCP_READ_HINTS:
        if hint in op:
            return READ
    return UNKNOWN


def is_dynamic(command: str) -> bool:
    """Public helper: does this command contain dynamic constructs?"""
    return any(p.search(command) for p in DYNAMIC_PATTERNS)
