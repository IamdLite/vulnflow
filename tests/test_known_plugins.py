"""Published-CVE lookup and matching, plugin tool files, the generic adapter and the setup wizard
(all offline: network calls are monkeypatched)."""
import json
import os
import stat
import textwrap
from pathlib import Path

import pytest

from vulnflow import installer, known as kn, plugins, tools
from vulnflow.cli import main
from vulnflow.models import Finding, Location, Severity, TriageStatus
from vulnflow.workflow import Workspace


def run(ws, *argv):
    return main(["--plain", "--scope", str(ws / "scope.yml"), *argv])


def finding(path="tinyarchive/__init__.py", line=10, cwe="CWE-22", target="tinyarchive"):
    f = Finding(target, "r1", "semgrep", "path traversal", [cwe], Severity.HIGH, "high", Location(path, line, line))
    f.id = f"id-{path}-{line}-{cwe}"
    return f


def report(*advisories):
    return kn.KnownReport("tinyarchive", [kn.Package("PyPI", "tinyarchive", "1.0")], advisories=list(advisories))


# ------------------------------------------------------------------------------------------ identify
def test_identify_reads_manifests(tmp_path):
    (tmp_path / "pyproject.toml").write_text(textwrap.dedent("""
        [project]
        name = "demo-lib"
        version = "2.3.1"
        [project.urls]
        Source = "https://github.com/example/demo-lib"
    """))
    (tmp_path / "package.json").write_text(json.dumps({"name": "demo-ui", "version": "0.4.0"}))
    pkgs, repo, commit = kn.identify(tmp_path)
    got = {(p.ecosystem, p.name, p.version) for p in pkgs}
    assert ("PyPI", "demo-lib", "2.3.1") in got and ("npm", "demo-ui", "0.4.0") in got
    assert repo == "example/demo-lib" and commit == ""


# ------------------------------------------------------------------------------------------ match
def test_match_verdicts_known_variant_related():
    fixed_here = kn.Advisory("GHSA-aaaa", ["CVE-2024-0001"], "zip slip", "", ["CWE-22"], affects=True,
                             files=["tinyarchive/__init__.py"])
    fixed_before = kn.Advisory("GHSA-bbbb", ["CVE-2023-0002"], "zip slip", "", ["CWE-23"], affects=False,
                               fixed=["0.9"], files=["tinyarchive/__init__.py"])
    elsewhere = kn.Advisory("GHSA-cccc", ["CVE-2024-0003"], "traversal in cli", "", ["CWE-22"], affects=True,
                            files=["tinyarchive/cli.py"])
    other_class = kn.Advisory("GHSA-dddd", [], "xss", "", ["CWE-79"], affects=True, files=["tinyarchive/__init__.py"])

    f1 = finding()
    m = kn.match([f1], report(fixed_here, other_class))
    assert [(x.verdict, x.advisory) for x in m] == [("known", "CVE-2024-0001")]
    assert any("fix changed" in r for r in m[0].reasons)

    m = kn.match([f1], report(fixed_before))
    assert m[0].verdict == "variant" and "incomplete fix" in m[0].reasons[-1]

    m = kn.match([f1], report(elsewhere))
    assert m[0].verdict == "related"

    assert kn.match([f1], report(other_class)) == []
    dep = finding()
    dep.package = "requests"
    assert kn.match([dep], report(fixed_here)) == []          # dependency findings are matched elsewhere


def test_advisory_naming_the_file_counts_as_located():
    a = kn.Advisory("GHSA-eeee", ["CVE-2024-0009"], "Path traversal in extract()",
                    "The helper in __init__.py joins member names", ["CWE-22"], affects=None)
    m = kn.match([finding()], report(a))
    assert m[0].verdict == "known" and "affected versions unknown" in m[0].reasons[-1]


def test_apply_marks_known_and_hot():
    f_known, f_var = finding(line=1), finding(line=2)
    rep = report(kn.Advisory("GHSA-aaaa", ["CVE-2024-0001"], cwes=["CWE-22"]))
    ms = [kn.Match(f_known.id, "CVE-2024-0001", "known", ["r"]), kn.Match(f_var.id, "CVE-2024-0001", "variant", ["r"])]
    counts = kn.apply([f_known, f_var], ms, rep)
    assert counts == {"known": 1, "variant": 1, "related": 0}
    assert f_known.status == TriageStatus.KNOWN and "CVE-2024-0001" in f_known.known_ids
    assert f_var.status == TriageStatus.NEW and f_var.hot and f_var.notes[-1].startswith("variant --")
    kn.apply([f_var], ms, rep)                                   # re-applying does not duplicate notes
    assert sum(n.startswith("variant --") for n in f_var.notes) == 1


def test_lookup_merges_sources_and_flags_affected_versions(monkeypatch, tmp_path):
    monkeypatch.setattr(kn, "CACHE", tmp_path)
    osv_all = [{"id": "GHSA-aaaa", "aliases": ["CVE-2024-0001"], "summary": "zip slip",
                "database_specific": {"cwe_ids": ["CWE-22"]}, "published": "2024-01-02T00:00:00Z",
                "references": [{"type": "FIX", "url": "https://github.com/o/r/commit/abcdef1"}],
                "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]},
               {"id": "PYSEC-1", "aliases": ["CVE-2020-0002"], "summary": "old", "published": "2020-01-01"}]

    def osv(q):
        if "commit" in q:
            return []
        return osv_all[:1] if q.get("version") else osv_all
    gh = kn.Advisory("GHSA-aaaa", ["CVE-2024-0001"], "zip slip (repo)", cwes=["CWE-22", "CWE-59"], sources=["github-repo"])
    gh.ranges = ["< 1.1"]
    monkeypatch.setattr(kn, "_osv", osv)
    monkeypatch.setattr(kn, "_github_repo_advisories", lambda repo, token: [gh])
    monkeypatch.setattr(kn, "_fix_files", lambda url, token: ["tinyarchive/__init__.py"])
    monkeypatch.setattr(kn, "_pypi_info", lambda name: {})
    rep = kn.lookup("tinyarchive", package="tinyarchive", version="1.0", repo="o/r")
    assert len(rep.advisories) == 2
    a = next(x for x in rep.advisories if x.cve == "CVE-2024-0001")
    assert a.affects is True and a.fixed == ["1.1"] and a.files == ["tinyarchive/__init__.py"]
    assert set(a.sources) == {"osv-package", "github-repo"} and "CWE-59" in a.cwes
    assert next(x for x in rep.advisories if x.id == "PYSEC-1").affects is False
    assert rep.affecting == [a]


def test_known_command_and_advisory_recheck(workspace, monkeypatch, capsys):
    monkeypatch.delenv("VULNFLOW_OFFLINE")
    adv = kn.Advisory("GHSA-aaaa", ["CVE-2024-0001"], "zip slip in tinyarchive", "", ["CWE-22"], affects=True,
                      files=["tinyarchive/__init__.py"], sources=["osv-package"], published="2024-01-02")
    monkeypatch.setattr(kn, "lookup", lambda target, root=None, **kw: report(adv))
    w = Workspace(workspace / "scope.yml")
    f = finding()
    f.status = TriageStatus.VERIFIED
    w.store.upsert_findings([f]) if hasattr(w.store, "upsert_findings") else w.store.save(f)
    f = w.store.findings("tinyarchive")[0]

    assert run(workspace, "known", "tinyarchive") == 0
    out = capsys.readouterr().out
    assert "CVE-2024-0001" in out and "1 affect" in out and "known" in out
    assert (workspace / ".vulnflow" / "known" / "tinyarchive.json").is_file()

    f = w.store.get(f.id)
    f.status = TriageStatus.VERIFIED                        # pretend it was verified before the CVE appeared
    w.store.save(f)
    with pytest.raises(PermissionError, match="already published as CVE-2024-0001"):
        Workspace(workspace / "scope.yml").advisory([f], unverified=True)
    assert Workspace(workspace / "scope.yml").store.get(f.id).status == TriageStatus.KNOWN
    assert "advisory-recheck" in (workspace / ".vulnflow" / "audit.log").read_text()


def test_advisory_warns_when_offline(workspace):
    w = Workspace(workspace / "scope.yml")
    root = w.root("tinyarchive", "test")
    warn = w.recheck_known([finding()], root)
    assert warn and "NOT re-checked" in warn[0]


# ------------------------------------------------------------------------------------------ plugins
def write(d: Path, name: str, body: str) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{name}.yml"
    p.write_text(textwrap.dedent(body))
    return p


@pytest.mark.parametrize("body,error", [
    ("name: x1\nimage: foo/bar:latest\ncommand: ['{src}']\n", "pin the image"),
    ("name: x2\nbinary: x2\ncommand: ['--scan', '.']\n", "{src}"),
    ("name: x3\nbinary: x3\ncommand: 'x3 {src}'\n", "list of arguments"),
    ("name: x4\nbinary: x4\ncommand: ['{src}']\noutput: {format: json, file: stdout}\n", "output.fields"),
    ("name: x5\nbinary: x5\ncommand: ['{src}']\noutput: {file: /tmp/r.json}\n", "output.file"),
    ("name: semgrep\nbinary: semgrep\ncommand: ['{src}']\n", "built-in"),
    ("name: Bad Name\nbinary: x\ncommand: ['{src}']\n", "name"),
    ("name: x6\ncommand: ['{src}']\n", "binary"),
])
def test_plugin_validation_errors(tmp_path, body, error):
    p = tmp_path / "t.yml"
    p.write_text(body)
    with pytest.raises(plugins.PluginError, match=error.replace("{", r"\{").replace("}", r"\}")):
        plugins.parse_file(p)


def test_examples_shipped_with_vulnflow_are_valid():
    ex = Path(__file__).resolve().parents[1] / "docs" / "examples" / "tools"
    names = {plugins.parse_file(p)[0].name for p in ex.glob("*.yml")}
    assert {"ruff-security", "bandit-json"} <= names


FAKE = """#!{python}
import json, sys
src, out = sys.argv[1], sys.argv[2]
json.dump({{"report": {{"issues": [
    {{"loc": {{"path": src + "/tinyarchive/__init__.py", "line": 23}}, "check": "FAKE1", "msg": "shell=True",
      "level": "error", "cwe": 78}},
    {{"loc": {{"path": "tinyarchive/__init__.py", "line": 29}}, "check": "FAKE2", "msg": "yaml.load",
      "level": "warning", "cwe": "CWE-502"}}]}}}}, open(out + "/r.json", "w"))
"""


@pytest.fixture
def fake_tool(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / "fakelint"
    exe.write_text(FAKE.format(python=os.environ.get("PYTHON", "/usr/bin/env python3")))
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    tdir = tmp_path / "tooldefs"
    write(tdir, "fakelint", """
        name: fakelint
        category: SAST
        what: test double
        binary: fakelint
        download_mb: 3
        install: manual
        command: ["{src}", "{out}"]
        output:
          file: "{out}/r.json"
          format: json
          results: report.issues
          fields: {file: loc.path, line: loc.line, rule: check, message: msg, severity: level, cwe: cwe}
          severity_map: {error: high, warning: medium}
    """)
    monkeypatch.setenv("VULNFLOW_TOOLS_PATH", str(tdir))
    yield "fakelint"
    plugins.load(None)          # unregister


def test_generic_json_adapter(fake_tool, workspace):
    plugins.load(workspace)
    assert "fakelint" in tools.TOOLS and tools.TOOLS["fakelint"].origin.endswith("fakelint.yml")
    res = plugins.adapter("fakelint").run("tinyarchive", workspace / "labs/tinyarchive/v1.0", workspace)
    by_rule = {f.rule_id: f for f in res.findings}
    assert by_rule["FAKE1"].cwe == ["CWE-78"] and by_rule["FAKE1"].severity == Severity.HIGH
    assert by_rule["FAKE1"].location.path == "tinyarchive/__init__.py"      # absolute path made relative
    assert by_rule["FAKE2"].severity == Severity.MEDIUM and by_rule["FAKE2"].cwe == ["CWE-502"]
    assert by_rule["FAKE1"].location.snippet


def test_plugin_runs_in_hunt_and_lists(fake_tool, workspace, capsys):
    assert run(workspace, "tools", "list") == 0
    assert "fakelint" in capsys.readouterr().out
    assert run(workspace, "tools", "validate", "fakelint", "--target", "tinyarchive") == 0
    assert "2 findings parsed" in capsys.readouterr().out
    assert run(workspace, "hunt", "tinyarchive", "-t", "fakelint", "--no-known") == 0
    fs = Workspace(workspace / "scope.yml").store.findings("tinyarchive")
    assert any("fakelint" in f.tools and f.cwe == ["CWE-78"] for f in fs)


def test_tools_add_scaffold_is_valid_after_editing(workspace, capsys):
    assert run(workspace, "tools", "add", "mytool") == 0
    p = workspace / "vulnflow-tools" / "mytool.yml"
    spec, plug = plugins.parse_file(p)          # the template itself is a valid file
    assert spec.name == "mytool" and plug.output.format == "sarif"


# ------------------------------------------------------------------------------------------ setup
def test_parse_selection():
    items = [installer.Choice(i + 1, tools.ToolSpec(n, "SAST", "", download_mb=10), installed=n == "b")
             for i, n in enumerate("abcd")]
    names = lambda sel: [c.spec.name for c in sel]   # noqa: E731
    assert names(installer.parse_selection("all", items)) == list("abcd")
    assert names(installer.parse_selection("", items)) == ["a", "c", "d"]          # missing ones
    assert names(installer.parse_selection("none", items)) == []
    assert names(installer.parse_selection("1,3", items)) == ["a", "c"]
    assert names(installer.parse_selection("2-4", items)) == ["b", "c", "d"]
    assert names(installer.parse_selection("d, a", items)) == ["a", "d"]
    with pytest.raises(ValueError):
        installer.parse_selection("9", items)
    with pytest.raises(ValueError):
        installer.parse_selection("zzz", items)


def test_setup_non_interactive_lists_sizes(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["--plain", "--scope", str(tmp_path / "scope.yml"), "setup", "--tools", "none"]) == 0
    out = capsys.readouterr().out
    assert (tmp_path / "scope.yml").is_file()                     # wizard created the scope file
    assert "627 MB" in out and "codeql" in out and "download" in out and "nothing to install" in out


def test_tools_status_reports_partial_download(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(installer, "DOWNLOADS", tmp_path)
    monkeypatch.setattr(installer, "_installer_pid", lambda: None)
    (tmp_path / "codeql-bundle-linux64.tar.gz").write_bytes(b"x" * 1000)
    (tmp_path / "codeql-bundle-linux64.tar.gz.json").write_text(json.dumps({"total": 4000, "pid": None}))
    d = installer.downloads()[0]
    assert d.percent == 25.0 and not d.running and not d.complete
    assert main(["--plain", "tools", "status"]) == 0
    out = capsys.readouterr().out
    assert "25.0%" in out and "stopped" in out
