import json

import pytest

from vulnflow.scope import Scope, ScopeError


def write(ws, body):
    (ws / "scope.yml").write_text(body)
    return ws / "scope.yml"


HEAD = "researcher: R <r@example.org>\npolicy_accepted: vulnflow-cvd-1.0\n"


def test_missing_scope_file_is_refused(tmp_path):
    with pytest.raises(ScopeError, match="no scope file"):
        Scope.load(tmp_path / "scope.yml")


def test_policy_must_be_accepted(workspace):
    path = write(workspace, "researcher: R\ntargets: []\n")
    with pytest.raises(ScopeError, match="policy_accepted"):
        Scope.load(path)


@pytest.mark.parametrize("source", ["http://192.168.1.10:8080/", "https://shop.example.com/login",
                                    "10.0.0.5", "tcp://db.internal:5432", "10.0.0.5:22"])
def test_network_targets_are_rejected(workspace, source):
    path = write(workspace, HEAD + f"targets:\n  - {{name: t, source: '{source}'}}\n")
    with pytest.raises(ScopeError, match="running service|neither"):
        Scope.load(path)


def test_public_repositories_and_local_dirs_are_accepted(workspace):
    path = write(workspace, HEAD + "targets:\n  - {name: a, source: 'https://github.com/owner/repo.git'}\n"
                                   "  - {name: b, source: labs/tinyarchive/v1.0}\n")
    scope = Scope.load(path)
    assert set(scope.targets) == {"a", "b"}
    assert scope.targets["b"].source.endswith("v1.0")


def test_sandbox_network_cannot_be_enabled(workspace):
    path = write(workspace, HEAD + "sandbox: {network: true}\ntargets: []\n")
    with pytest.raises(ScopeError, match="network must be false"):
        Scope.load(path)


def test_out_of_scope_target_is_refused_and_audited(workspace):
    scope = Scope.load(workspace / "scope.yml")
    scope.audit_log = workspace / "audit.log"
    with pytest.raises(ScopeError, match="not listed"):
        scope.require("someone-elses-project", "scan")
    scope.require("tinyarchive", "scan")
    records = [json.loads(l) for l in (workspace / "audit.log").read_text().splitlines()]
    assert [(r["target"], r["allowed"]) for r in records] == [("someone-elses-project", False), ("tinyarchive", True)]
