"""v0.4: code-map heuristics, fix mining, benchmark scoring, variants, fuzzing, JS map, reachability, AI triage."""
import json
import textwrap
from pathlib import Path

import pytest

from conftest import ROOT
from vulnflow import ai, bench, codemap, fixes, fuzz, jsmap, reach, sandbox, variants
from vulnflow.adapters.codeql import detect_languages
from vulnflow.adapters.osv_scanner import OsvScannerAdapter
from vulnflow.discover import repo_from_url
from vulnflow.models import Finding, Location, Severity

JSAPP = ROOT / "tests" / "fixtures" / "jsapp"


def _write(tmp_path, name, src):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(src))
    return p


# ------------------------------------------------------------------------------------------ code map
def test_pathlib_receiver_sink_and_str_replace_is_not_a_rename(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(tmp_path, "pkg/arch.py", '''
        import pathlib
        def extract(archive, dest):
            for member in archive.getmembers():
                out = pathlib.Path(dest) / member.name
                out.write_bytes(archive.read(member))
        def clean(text):
            return text.replace("a", "b")
    ''')
    cm = codemap.build(tmp_path)
    kinds = {(s.func.split(":")[-1], s.kind) for s in cm.sinks}
    assert ("extract", "file write") in kinds
    assert not any(f == "clean" for f, _ in kinds)


def test_tornado_redirect_assigned_inside_if_is_still_tainted(tmp_path):
    _write(tmp_path, "app/__init__.py", "")
    _write(tmp_path, "app/login.py", '''
        from tornado.web import RequestHandler
        class LoginHandler(RequestHandler):
            def get(self):
                url = "/"
                if self.current_user:
                    url = self.get_argument("next")
                self.redirect(url)
    ''')
    cm = codemap.build(tmp_path)
    assert any(f.cwe == "CWE-601" and f.confidence in ("high", "medium") for f in cm.flows)


# ------------------------------------------------------------------------------------------ fixes / bench
PATCH = """@@ -3,0 +4,2 @@ def save(dest, name, data):
+    if not is_within_directory(dest, path):
+        raise ValueError(name)
"""
OLD = '''import os
def save(dest, name, data):
    path = os.path.join(dest, name)
    with open(path, "wb") as fh:
        fh.write(data)
'''
NEW = OLD.replace('    with open', '    if not is_within_directory(dest, path):\n        raise ValueError(name)\n    with open')


def test_parse_patch_and_touched_lines():
    removed, added, hunks = fixes.parse_patch(PATCH)
    assert removed == [] and added == [4, 5] and hunks == [(3, 0, 4, 2)]
    fc = fixes.FileChange("pkg/io.py", "modified", "", removed, added, hunks)
    assert fc.touched_old_lines() == [3]
    assert fixes.functions_at("pkg/io.py", OLD, [3]) == [("save", 2, 5)]
    assert fixes.FileChange("test.js", "modified").is_test and fixes.FileChange("a/b.spec.ts", "modified").is_test


def test_variant_rule_mined_from_an_inserted_guard(monkeypatch):
    removed, added, hunks = fixes.parse_patch(PATCH)
    commit = fixes.Commit("o/r", "b" * 40, "a" * 40, "fix traversal",
                          [fixes.FileChange("pkg/io.py", "modified", "", removed, added, hunks)])
    monkeypatch.setattr(fixes, "file_at", lambda repo, sha, path: OLD if sha == "a" * 40 else NEW)
    rules = variants.mine(commit, "GHSA-xxxx", ["CWE-22"])
    assert rules and any(any("is_within_directory" in g for g in r.guards) for r in rules)
    yml = rules[0].to_semgrep()
    assert "pattern-not-inside" in json.dumps(yml)


def test_bench_score_levels():
    case = {"cwes": ["CWE-22"], "class": "path-traversal", "files": {"pkg/io.py": [4]},
            "functions": {"pkg/io.py": [["save", 2, 9]]}}

    def f(line, cwe, prio):
        x = Finding(target="t", rule_id="r", tool="codemap", title="t", cwe=[cwe], severity=Severity.HIGH,
                    confidence="high", location=Location("pkg/io.py", line, line, ""))
        x.priority, x.id, x.tools = prio, f"id{line}", ["codemap"]
        return x
    best, per_tool = bench.score(case, [f(40, "CWE-22", 1), f(7, "CWE-78", 9), f(5, "CWE-22", 5)])
    assert best.level == "line" and best.same_class and best.rank == 2
    assert per_tool["codemap"]["level"] == "line"


# ------------------------------------------------------------------------------------------ fuzzing
def test_fuzz_targets_skip_field_readers_and_prefer_extracting_classes(tmp_path):
    _write(tmp_path, "arc/__init__.py", "")
    _write(tmp_path, "arc/core.py", '''
        def read_uint32(fp):
            a = fp.read(4)
            b = int.from_bytes(a, "little")
            return b
        def read_byte(fp):
            return ord(fp.read(1))
        class Archive:
            def __init__(self, file):
                self.file = file
            def namelist(self):
                return []
            def readall(self):
                return {}
            def extractall(self, path=None):
                pass
    ''')
    ts = fuzz.find_targets(tmp_path)
    names = [t.name for t in ts]
    assert names[0] == "arc.core.Archive" and ts[0].extract == "extractall"
    assert ts[0].methods == ["namelist"]               # readall would decompress again: dropped
    assert "arc.core.read_uint32" not in names and "arc.core.read_byte" not in names


def test_fuzz_classify():
    assert fuzz.classify("x", "VULNFLOW-PATH-ESCAPE symlink /tmp/vf")[1] == "CWE-59"
    assert fuzz.classify("h-timeout-abc", "")[0] == "timeout"
    assert fuzz.classify("h-crash-abc", "Traceback\nIndexError: list index out of range")[3].endswith(
        "IndexError on malformed input")


def test_harness_treats_library_errors_as_expected(tmp_path):
    t = fuzz.FuzzTarget("arc.core.Archive", "arc.core", "Archive", "class", "file", "arc/core.py", 1,
                        ["namelist"], "extractall")
    src = fuzz.write_harness(t, tmp_path).read_text()
    assert 'instrument_imports(include=["arc"])' in src or "instrument_imports(include=['arc'])" in src
    assert 'type(e).__module__ == "builtins"' in src
    compile(src, "h.py", "exec")


def test_sandbox_declared_deps(tmp_path):
    _write(tmp_path, "setup.cfg", "[options]\ninstall_requires =\n    texttable\n    pyzstd>=0.14\n")
    _write(tmp_path, "requirements.txt", "# c\nrequests==2.0\n-e .\n")
    deps = sandbox.declared_deps(tmp_path)
    assert {"texttable", "pyzstd>=0.14", "requests==2.0"} <= set(deps)


def test_codeql_detects_languages(tmp_path):
    for i in range(6):
        _write(tmp_path, f"p/m{i}.py", "x = 1\n")
    _write(tmp_path, "web/a.js", "x\n")
    assert detect_languages(tmp_path) == ["python"]


# ------------------------------------------------------------------------------------------ JavaScript
needs_ts = pytest.mark.skipif(not jsmap.available(), reason="tree-sitter not installed")


@needs_ts
def test_jsmap_express_fixture_flows():
    m = jsmap.build(JSAPP)
    got = {(f.sink["file"], f.sink["line"], f.cwe, f.confidence) for f in m.flows}
    for want in [("app.js", 10, "CWE-78", "high"), ("app.js", 16, "CWE-22", "high"), ("app.js", 27, "CWE-601", "high"),
                 ("app.js", 31, "CWE-79", "high"), ("routes/users.js", 7, "CWE-89", "high"),
                 ("lib/index.js", 4, "CWE-1321", "medium"), ("lib/index.js", 20, "CWE-94", "medium")]:
        assert want in got, want
    assert not any(f.sink["line"] == 21 for f in m.flows)                  # parseInt'ed
    assert not any(f.sink["file"] == "lib/index.js" and f.sink["line"] > 11 and f.cwe == "CWE-1321" for f in m.flows)
    assert any(e.detail == "POST /users" and e.func == "create" for e in m.entrypoints)


SET_VALUE = '''module.exports = function(obj, prop, val) {
  var keys = prop.split('.');
  var current = obj;
  for (var i = 0; i < keys.length; i++) {
    var key = keys[i];
    if (i === keys.length - 1) { current[key] = val; return obj; }
    if (!current[key]) current[key] = {};
    current = current[key];
  }
};
'''


@needs_ts
@pytest.mark.parametrize("guard,flagged", [
    ("", True),
    ("if (key === '__proto__') return;", True),                                      # constructor.prototype bypass
    ("if (key === '__proto__' || key === 'constructor' || key === 'prototype') return;", False),
])
def test_prototype_pollution_and_guards(tmp_path, guard, flagged):
    (tmp_path / "index.js").write_text(SET_VALUE.replace("var key = keys[i];", "var key = keys[i];\n    " + guard))
    m = jsmap.build(tmp_path)
    pp = [f for f in m.flows if f.cwe == "CWE-1321" and f.confidence != "low"]
    assert bool(pp) == flagged
    if guard and flagged:
        assert any("constructor.prototype" in n for f in pp for n in f.notes)


@needs_ts
def test_js_functions_for_fix_mining():
    names = [n for n, _, _ in jsmap.functions(SET_VALUE)]
    assert names == ["module.exports"]


# ------------------------------------------------------------------------------------------ reachability
def test_import_names_and_py_usage(tmp_path):
    assert "PIL" in reach.import_names("Pillow") and "yaml" in reach.import_names("PyYAML")
    _write(tmp_path, "app.py", '''
        import yaml
        from PIL import ImageMath
        def f(s):
            yaml.load(s)
            return ImageMath.eval(s)
    ''')
    imports, calls = reach.py_usage(tmp_path, {"yaml", "PIL"})
    assert {i["module"] for i in imports} == {"yaml", "PIL"}
    assert {"yaml.load", "PIL.ImageMath.eval"} <= {c["call"] for c in calls}


def test_assess_verdicts(tmp_path, monkeypatch):
    _write(tmp_path, "app.py", "import yaml\nyaml.load(open('x'))\n")
    monkeypatch.setattr(reach, "changed_functions",
                        lambda ids, import_as=None: ([{"file": "lib/yaml/__init__.py", "module": "yaml", "function": "load",
                                                       "qual": "load"}], ""))
    assert reach.assess(tmp_path, "pyyaml@5.1", ["X"], "PyPI").status == "called"
    monkeypatch.setattr(reach, "changed_functions", lambda ids, import_as=None: ([], "no fix commit"))
    assert reach.assess(tmp_path, "requests@2.0", ["X"], "PyPI").status == "not-imported"
    monkeypatch.setattr(reach, "changed_functions",
                        lambda ids, import_as=None: ([{"file": "lib/yaml/x.py", "module": "yaml.x", "function": "scan",
                                                       "qual": "Scanner.scan"}], ""))
    assert reach.assess(tmp_path, "pyyaml@5.1", ["X"], "PyPI").status == "imported"


def test_js_usage_bindings(tmp_path):
    _write(tmp_path, "index.js", "const set = require('set-value');\nimport { merge as mm } from 'lodash';\n"
                                 "set({}, a, b);\nmm({}, c);\n")
    _, calls = reach.js_usage(tmp_path, "set-value")
    assert calls == [{"file": "index.js", "line": 3, "call": "set-value"}]
    _, calls = reach.js_usage(tmp_path, "lodash")
    assert calls and calls[0]["call"] == "lodash.merge"


def test_osv_scanner_skips_the_targets_own_commit():
    raw = json.dumps({"results": [{"source": {"path": "/src/", "type": "git"}, "packages": [
        {"package": {"name": "", "version": "", "commit": "abc"}, "vulnerabilities": [{"id": "CVE-1"}]}]}]})
    assert OsvScannerAdapter().parse(raw, "t", Path("/x")) == []


def test_repo_from_npm_url():
    assert repo_from_url("git+https://github.com/jonschlinkert/set-value.git") == "jonschlinkert/set-value"
    assert repo_from_url("git@github.com:a/b.git") == "a/b"
    assert repo_from_url("github:a/b") == "a/b"


# ------------------------------------------------------------------------------------------ AI triage
def _finding(path, line, **kw):
    return Finding(target="t", rule_id="r", tool=kw.get("tool", "semgrep"), title="x", cwe=["CWE-78"],
                   severity=Severity.HIGH, confidence="high", location=Location(path, line, line, ""),
                   category=kw.get("category", "sink"))


def test_ai_request_redacts_and_never_sends_secrets(tmp_path):
    _write(tmp_path, "app.py", 'API_KEY = "sk-ant-abcdefghijklmnopqrstuvwxyz0123"\npassword = "hunter2hunter2"\n'
                               'import os\nos.system(cmd)\n')
    _write(tmp_path, ".env", "TOKEN=x\n")
    r = ai.build_request(_finding("app.py", 4), tmp_path)
    assert r.snippets and r.redactions >= 2
    assert "sk-ant-" not in r.snippets[0].text and "hunter2" not in r.snippets[0].text
    assert ai.build_request(_finding("app.py", 1, category="secret"), tmp_path).skipped
    assert ai.build_request(_finding(".env", 1), tmp_path).skipped
    assert ai.build_request(_finding("../outside.py", 1), tmp_path).skipped


class _Block:
    def __init__(self, text):
        self.type, self.text = "text", text


class _Resp:
    def __init__(self, stop, text=""):
        self.stop_reason, self.content, self.model = stop, [_Block(text)] if text else [], "claude-opus-5-5"
        self.stop_details = None
        self.usage = None


class _Client:
    def __init__(self, resp):
        self.kw = None
        outer = self

        class _M:
            def create(self, **kw):
                outer.kw = kw
                return resp

        class _B:
            messages = _M()
        self.beta = _B()


@pytest.mark.skipif(ai.available() != "", reason="anthropic SDK not installed")
def test_ai_triage_call_shape_and_refusal(tmp_path):
    _write(tmp_path, "app.py", "import os\nos.system(cmd)\n")
    f = _finding("app.py", 2)
    req = ai.build_request(f, tmp_path)
    verdict = {"verdict": "needs-review", "confidence": "low", "summary": "s", "attacker_input": "none found",
               "preconditions": [], "reasons": [], "missing_context": ["caller"], "suggested_fix": "", "cwe": "CWE-78"}
    c = _Client(_Resp("end_turn", json.dumps(verdict)))
    out = ai.triage_one(c, f, req)
    assert out["verdict"] == "needs-review"
    assert c.kw["model"] == "claude-opus-5-5" and c.kw["fallbacks"] == "default"
    assert c.kw["output_config"]["format"]["type"] == "json_schema"
    assert "os.system(cmd)" in c.kw["messages"][0]["content"]
    assert "error" in ai.triage_one(_Client(_Resp("refusal")), f, req)
    ai.apply(f, out)
    assert f.flow["ai"]["verdict"] == "needs-review" and f.notes[-1].startswith("AI triage")
