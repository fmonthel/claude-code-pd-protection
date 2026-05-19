"""Target extraction from Bash + MCP tool inputs."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from hooks.common import extractor as E


def _tgt(targets, kind):
    return [t for t in targets if t.kind == kind]


def test_aws_account_from_arn():
    cmd = "aws s3api get-bucket-policy --bucket b --account 111122223333 arn:aws:s3:::b"
    targets = E.extract("Bash", {"command": cmd})
    accounts = _tgt(targets, E.AWS_ACCOUNT)
    assert any("arn:aws:s3" in t.source or t.id == "111122223333" for t in accounts) is False
    # The ARN doesn't contain an account ID in the s3 case (deliberate), but the literal 12-digit number isn't auto-extracted as an account.


def test_aws_account_from_proper_arn():
    cmd = "aws iam get-role --role-arn arn:aws:iam::123456789012:role/foo"
    targets = E.extract("Bash", {"command": cmd})
    accounts = _tgt(targets, E.AWS_ACCOUNT)
    assert any(t.id == "123456789012" for t in accounts)


def test_aws_profile_resolves_via_config(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    (home / ".aws" / "config").write_text(
        "[profile prod-payments]\nsso_account_id = 999988887777\nregion = us-east-1\n"
    )
    monkeypatch.setenv("HOME", str(home))
    cmd = "aws --profile prod-payments s3 ls"
    targets = E.extract("Bash", {"command": cmd})
    accounts = _tgt(targets, E.AWS_ACCOUNT)
    assert any(t.id == "999988887777" for t in accounts)


def test_psql_host_and_db():
    cmd = "psql -h db1.example.com -d payments -c 'SELECT 1'"
    targets = E.extract("Bash", {"command": cmd})
    hosts = _tgt(targets, E.HOSTNAME)
    dbs = _tgt(targets, E.DATABASE)
    assert any(t.id == "db1.example.com" for t in hosts)
    assert any(t.id == "payments" for t in dbs)


def test_postgres_url():
    cmd = "psql postgres://user:pw@db2.example.com:5432/orders"
    targets = E.extract("Bash", {"command": cmd})
    assert any(t.id == "db2.example.com" for t in _tgt(targets, E.HOSTNAME))
    assert any(t.id == "orders" for t in _tgt(targets, E.DATABASE))


def test_ssh_user_at_host():
    cmd = "ssh deploy@bastion.prod.example.com ls"
    targets = E.extract("Bash", {"command": cmd})
    assert any(t.id == "bastion.prod.example.com" for t in _tgt(targets, E.HOSTNAME))


def test_kubectl_context_flag():
    cmd = "kubectl --context=prod-east-1 get pods"
    targets = E.extract("Bash", {"command": cmd})
    assert any(t.id == "prod-east-1" for t in _tgt(targets, E.K8S_CONTEXT))


def test_kubectl_default_context_from_kubeconfig(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".kube").mkdir(parents=True)
    (home / ".kube" / "config").write_text("current-context: staging-west\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("KUBECONTEXT", raising=False)
    targets = E.extract("Bash", {"command": "kubectl get pods"})
    assert any(t.id == "staging-west" for t in _tgt(targets, E.K8S_CONTEXT))


def test_s3_uri_is_hostname_target():
    cmd = "aws s3 cp file.txt s3://prod-payments-bucket/data/x"
    targets = E.extract("Bash", {"command": cmd})
    assert any(t.id == "s3:prod-payments-bucket" for t in _tgt(targets, E.HOSTNAME))


def test_mcp_postgres_connection_string():
    targets = E.extract("mcp__postgres__query",
                        {"connection_string": "postgres://u@dbprod.example.com:5432/app",
                         "query": "SELECT 1"})
    assert any(t.id == "dbprod.example.com" for t in _tgt(targets, E.HOSTNAME))


def test_mcp_aws_arn_field():
    targets = E.extract("mcp__aws__describe_role",
                        {"role_arn": "arn:aws:iam::123456789012:role/x"})
    assert any(t.id == "123456789012" for t in _tgt(targets, E.AWS_ACCOUNT))


def test_no_targets_when_command_is_pure_local():
    targets = E.extract("Bash", {"command": "ls -la"})
    assert targets == []


def test_pipeline_extracts_all_segments():
    cmd = "kubectl --context=prod-1 get pods | grep foo"
    targets = E.extract("Bash", {"command": cmd})
    assert any(t.id == "prod-1" for t in _tgt(targets, E.K8S_CONTEXT))
