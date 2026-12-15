"""Baselines, inline suppressions, changed-code scope and the CI exit code (vulnflow/baseline.py)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from vulnflow import baseline as bl
from vulnflow.cli import main
from vulnflow.exporters.sarif import to_sarif
from vulnflow.models import Finding, Location, Severity
from vulnflow.store import Store

SRC = '''import os
import subprocess


def run(cmd):
    subprocess.run(cmd, shell=True)


def other(path):
    return open(path).read()
'''


def finding(line, cwe="CWE-78", path="pkg/mod.py", rule="B602"):
    return Finding(target="t", rule_id=rule, tool="bandit", title="shell", cwe=[cwe], severity=Severity.HIGH,
                   confidence="high", location=Location(path, line, line), rule_ids=[rule])


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text(SRC)
    return tmp_path


def git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
                   check=True, capture_output=True)


def test_stable_key_survives_lines_added_above(repo):
    before = bl.stable_key(finding(6), repo)
    (repo / "pkg" / "mod.py").write_text("# a new header comment\n\n" + SRC)
    assert bl.stable_key(finding(8), repo) == before
    assert bl.stable_key(finding(8, cwe="CWE-22"), repo) != before      # another class is another finding


def test_baseline_round_trip_keeps_reasons_and_rejects_other_files(repo):
    path = repo / bl.FILENAME
    bl.write(path, [finding(6)], repo, reason="admin-only tool")
    b = bl.load(path)
    assert len(b) == 1 and next(iter(b.entries.values()))["reason"] == "admin-only tool"
    bl.write(path, [finding(6), finding(10, cwe="CWE-22")], repo, reason="later", keep=b)
    entries = bl.load(path).entries.values()
    assert sorted(e["reason"] for e in entries) == ["admin-only tool", "later"]
    (repo / "other.json").write_text(json.dumps({"schema": "something-else"}))
    with pytest.raises(ValueError, match="not a VulnFlow baseline"):
        bl.load(repo / "other.json")


@pytest.mark.parametrize("comment,covered,reason", [
    ("  # vulnflow: ignore[CWE-78] input is a constant", True, "input is a constant"),
    ("  # vulnflow: ignore[B602] -- vetted", True, "vetted"),
    ("  # vulnflow: ignore", True, ""),
    ("  # vulnflow: ignore[CWE-22] wrong class", False, None),
    ("  # just a comment", False, None),
])
def test_inline_suppression_on_the_flagged_line(repo, comment, covered, reason):
    (repo / "pkg" / "mod.py").write_text(SRC.replace("shell=True)", "shell=True)" + comment))
    got = bl.inline(finding(6), repo)
    assert (got is not None) == covered and (got if covered else None) == reason


def test_inline_suppression_on_the_line_above_but_not_from_code(repo):
    (repo / "pkg" / "mod.py").write_text(SRC.replace("    subprocess.run(cmd", "    # vulnflow: ignore[CWE-78] ok\n    subprocess.run(cmd"))
    assert bl.inline(finding(7), repo) == "ok"
    (repo / "pkg" / "mod.py").write_text(SRC.replace("def run(cmd):", "def run(cmd):  # vulnflow: ignore"))
    assert bl.inline(finding(6), repo) is None                          # a trailing comment on code above does not count


def test_changed_lines_and_function_scope(repo):
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "checkout", "-q", "-b", "feature")
    (repo / "pkg" / "mod.py").write_text(SRC.replace("def run(cmd):\n", "def run(cmd):\n    cmd = cmd.strip()\n"))
    (repo / "pkg" / "new.py").write_text("x = 1\ny = 2\n")              # untracked: wholly changed
    changed = bl.changed_lines(repo, "main")
    assert changed["pkg/mod.py"] == {6} and changed["pkg/new.py"] == {1, 2}
    assert bl.in_changed_code(finding(7), repo, changed)                 # same function as the change
    assert not bl.in_changed_code(finding(11, cwe="CWE-22"), repo, changed)
    with pytest.raises(RuntimeError):
        bl.changed_lines(repo, "no-such-branch")


def test_apply_precedence_and_sarif_suppressions(repo):
    (repo / "pkg" / "mod.py").write_text(SRC.replace("shell=True)", "shell=True)  # vulnflow: ignore reviewed"))
    base = bl.write(repo / bl.FILENAME, [finding(10, cwe="CWE-22")], repo)
    fs = [finding(6), finding(10, cwe="CWE-22"), finding(2, cwe="CWE-1")]
    res = bl.apply(fs, repo, base, changed={"pkg/mod.py": {2}})
    assert [f.suppressed for f in fs] == ["inline: reviewed", "baseline", ""]
    assert (res.inline, res.baseline, res.unchanged, len(res.reported)) == (1, 1, 0, 1)
    results = to_sarif(fs)["runs"][0]["results"]
    assert results[0]["suppressions"][0] == {"kind": "inSource", "justification": "reviewed"}
    assert results[1]["suppressions"][0]["kind"] == "external" and "suppressions" not in results[2]
    bl.apply(fs, repo)                                                  # no baseline, no scope: only inline remains
    assert [f.suppressed for f in fs] == ["inline: reviewed", "", ""]


def run(ws, *argv):
    return main(["--scope", str(ws / "scope.yml"), *argv])


def test_cli_baseline_then_only_new_findings_fail_the_build(workspace, capsys):
    hunt = ("hunt", "tinyarchive", "-t", "modules", "--offline")
    assert run(workspace, *hunt) == 0
    db = Store(workspace / ".vulnflow" / "vulnflow.db")
    first = [f for f in db.findings("tinyarchive") if not f.suppressed]
    assert first, "the lab has seeded weaknesses"
    assert run(workspace, "baseline", "create", "tinyarchive", "--reason", "seeded on purpose") == 0
    assert (workspace / "labs/tinyarchive/v1.0" / bl.FILENAME).is_file()
    assert run(workspace, *hunt, "--fail-on", "low") == 0                 # everything is accepted
    assert not [f for f in db.findings("tinyarchive") if not f.suppressed]
    pkg = workspace / "labs/tinyarchive/v1.0/tinyarchive"
    shutil.copy(pkg / "__init__.py", pkg / "__init__.py.orig")
    with (pkg / "__init__.py").open("a") as fh:
        fh.write("\n\ndef added(cmd):\n    import os\n    os.system('tar ' + cmd)\n")
    capsys.readouterr()
    assert run(workspace, *hunt, "--fail-on", "low") == 1                 # the new sink fails the build
    out = capsys.readouterr().out
    assert "in the baseline" in out and "failing" in out
    assert run(workspace, "baseline", "show", "tinyarchive") == 0
    assert run(workspace, *hunt, "--fail-on", "nonsense") == 2


def test_cli_fixed_finding_no_longer_fails_a_reused_workspace(workspace):
    """A hunt reports what the code has now: a finding removed by a fix stays in the store, not in the gate."""
    hunt = ("hunt", "tinyarchive", "-t", "modules", "--offline", "--fail-on", "low")
    pkg = workspace / "labs/tinyarchive/v1.0/tinyarchive"
    original = (pkg / "__init__.py").read_text()
    assert run(workspace, "hunt", "tinyarchive", "-t", "modules", "--offline") == 0
    assert run(workspace, "baseline", "create", "tinyarchive", "--reason", "seeded on purpose") == 0
    (pkg / "__init__.py").write_text(original + "\n\ndef added(cmd):\n    import os\n    os.system('tar ' + cmd)\n")
    assert run(workspace, *hunt) == 1                                     # the new sink fails
    (pkg / "__init__.py").write_text(original)                            # ... and is fixed
    assert run(workspace, *hunt) == 0                                     # same workspace: no stale failure
    db = Store(workspace / ".vulnflow" / "vulnflow.db")
    assert any("os.system('tar '" in (f.location.snippet or "") or f.location.start_line > original.count("\n")
               for f in db.findings("tinyarchive")), "the earlier finding is kept for history"


def test_cli_diff_base_needs_git(workspace, capsys):
    assert run(workspace, "hunt", "tinyarchive", "-t", "modules", "--offline", "--diff-base", "main") == 2
    assert "--diff-base main" in capsys.readouterr().err


def test_precommit_hook_fails_only_on_new_code(tmp_path, monkeypatch, capsys):
    from vulnflow import precommit
    (tmp_path / "app.py").write_text("import os\n\n\ndef old(cmd):\n    os.system('ls ' + cmd)\n")
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "base")
    monkeypatch.chdir(tmp_path)
    assert precommit.main(["--fail-on", "low"]) == 0                    # the old sink is not in the change
    with (tmp_path / "app.py").open("a") as fh:
        fh.write("\n\ndef new(cmd):\n    os.system('rm ' + cmd)\n")
    assert precommit.main(["--fail-on", "low"]) == 1
    assert not list(tmp_path.glob(".vulnflow*"))                        # nothing left in the repository
    monkeypatch.chdir(tmp_path.parent)
    assert precommit.main([]) == 2                                      # not a git repository


def test_findings_json_matches_the_published_schema(workspace, capsys):
    import jsonschema
    schema = json.loads((Path(bl.__file__).parent / "schemas" / "findings.schema.json").read_text())
    assert run(workspace, "hunt", "tinyarchive", "-t", "modules", "--offline") == 0
    capsys.readouterr()
    assert run(workspace, "findings", "tinyarchive", "--json", "--all") == 0
    doc = json.loads(capsys.readouterr().out)
    jsonschema.validate(doc, schema)
    assert doc["findings"] and doc["findings"][0]["priority"] >= doc["findings"][-1]["priority"]
