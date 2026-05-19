"""Dual-sink audit emitter: append-only JSONL + OTLP log record.

Both sinks are best-effort and never raise into the hook's decision path.
"""
from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path
from typing import Any

from .config import Config

HOOK_VERSION = "0.1.0"

_OTLP_AVAILABLE = False
try:  # OpenTelemetry is optional at runtime; absence must not break the hook.
    from opentelemetry import _logs as _otel_logs
    from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
    from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
    from opentelemetry.exporter.otlp.proto.grpc._log_exporter import (
        OTLPLogExporter,
    )
    from opentelemetry.sdk.resources import Resource
    _OTLP_AVAILABLE = True
except ImportError:
    pass


_logger = None


def _redact(tool_input: dict) -> dict:
    """Strip likely-secret values; keep shape for forensics."""
    REDACT_KEYS = {"password", "passwd", "secret", "token", "api_key",
                   "apikey", "authorization", "aws_secret_access_key",
                   "private_key", "credentials"}
    out: dict[str, Any] = {}
    for k, v in tool_input.items():
        if k.lower() in REDACT_KEYS:
            out[k] = "***REDACTED***"
        elif isinstance(v, str) and len(v) > 4096:
            out[k] = v[:4096] + "...[truncated]"
        else:
            out[k] = v
    return out


def _ensure_jsonl_dir(path: str) -> None:
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass


def _write_jsonl(path: str, record: dict) -> None:
    _ensure_jsonl_dir(path)
    line = json.dumps(record, separators=(",", ":"), default=str) + "\n"
    try:
        # O_APPEND is atomic for writes <= PIPE_BUF; safe for concurrent hook
        # processes appending decisions to the same file.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        # Last-ditch: try home directory so we never silently lose audit.
        home = Path(os.path.expanduser("~/.cache/cc-guard/audit.jsonl"))
        try:
            home.parent.mkdir(parents=True, exist_ok=True)
            with home.open("a") as f:
                f.write(line)
        except OSError:
            pass


def _get_otlp_logger(cfg: Config):
    global _logger
    if _logger is not None or not _OTLP_AVAILABLE:
        return _logger
    try:
        resource = Resource.create({
            "service.name": "cc-guard",
            "service.version": HOOK_VERSION,
            "host.name": socket.gethostname(),
        })
        provider = LoggerProvider(resource=resource)
        provider.add_log_record_processor(
            BatchLogRecordProcessor(
                OTLPLogExporter(endpoint=cfg.otel_endpoint, insecure=True)
            )
        )
        _otel_logs.set_logger_provider(provider)
        _logger = _otel_logs.get_logger("cc-guard")
    except Exception:
        _logger = None
    return _logger


def emit(cfg: Config, record: dict) -> None:
    """Emit one audit record to both JSONL and OTLP."""
    record.setdefault("ts", time.time())
    record.setdefault("host", socket.gethostname())
    record.setdefault("user", os.environ.get("USER") or os.environ.get("USERNAME", ""))
    record.setdefault("hook_version", HOOK_VERSION)

    _write_jsonl(cfg.audit_jsonl_path, record)

    logger = _get_otlp_logger(cfg)
    if logger is None:
        return
    try:
        attrs = {f"audit.{k}": v for k, v in record.items()
                 if isinstance(v, (str, int, float, bool))}
        # Flatten nested decision data for SIEM-friendly attributes.
        for tgt in record.get("targets", []) or []:
            if isinstance(tgt, dict):
                if tgt.get("env"):
                    attrs["inventory.environment"] = tgt["env"]
                if tgt.get("source"):
                    attrs["inventory.source"] = tgt["source"]
                if tgt.get("kind") == "aws_account":
                    attrs["target.account_id"] = tgt.get("id")
                elif tgt.get("kind") == "hostname":
                    attrs["target.hostname"] = tgt.get("id")
                elif tgt.get("kind") == "database":
                    attrs["target.database"] = tgt.get("id")
        attrs["decision"] = record.get("decision", "")
        attrs["decision_reason"] = record.get("reason", "")
        attrs["tool.name"] = record.get("tool", "")
        attrs["session.id"] = record.get("session_id", "")
        logger.emit(_make_record(record, attrs))
    except Exception:
        # Never let OTLP errors break the hook.
        pass


def _make_record(record: dict, attrs: dict):
    from opentelemetry._logs import LogRecord, SeverityNumber
    severity = SeverityNumber.WARN if record.get("decision") == "deny" else SeverityNumber.INFO
    return LogRecord(
        timestamp=int(record["ts"] * 1e9),
        observed_timestamp=int(time.time() * 1e9),
        severity_text=severity.name,
        severity_number=severity,
        body=json.dumps(record, default=str),
        attributes=attrs,
    )


def redacted_input(tool_input: dict) -> dict:
    return _redact(tool_input)
