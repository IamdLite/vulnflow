"""v0.7: experiments (vulnflow/prove): planning, regex pumps, evidence, and the sandbox run itself."""
import json
import re
import subprocess
import textwrap

import pytest

from vulnflow import prove, sandbox, triage
from vulnflow.models import Finding, Location, Severity
from vulnflow.modules import Ctx
from vulnflow.prove import evidence, oracles, regex
from vulnflow.prove.oracles import Job

TOY = textwrap.dedent('''
    import os, re, pickle
    from urllib.parse import urlparse

    def safe_join(base, path):
        full = os.path.abspath(os.path.join(base, path))
        if not full.startswith(os.path.abspath(base)):
            raise ValueError("outside")
        return full

    def good_join(base, path):
        b = os.path.realpath(base)
        full = os.path.realpath(os.path.join(b, path))
        if os.path.commonpath([b, full]) != b:
            raise ValueError("outside")
        return full

    def is_safe_url(url, host):
        p = urlparse(url)
        return not p.netloc or p.netloc == host

    def is_private(host):
        return host in ("127.0.0.1", "localhost") or host.startswith("192.168.")

    def sanitize_html(text):
        return re.sub(r"<script.*?>.*?</script>", "", text)

    def run_cmd(name):
        os.system("ls " + name)

    def run_quoted(name):
        import shlex
        os.system("ls " + shlex.quote(name))

    def lookup(conn, name):
        conn.cursor().execute("select * from t where a='%s'" % name)

    def load_it(data):
        return pickle.loads(data)

    R = re.compile(r"^(a+)+$")
''')


def _f(path, line, cwe, rule="python/x"):
    return Finding(target="t", rule_id=rule, tool="modules", title="x", cwe=[cwe], severity=Severity.MEDIUM, confidence="medium",
                   location=Location(path, line, line, ""), tools=["modules"], rule_ids=[rule])


# ------------------------------------------------------------------------------------------ static part
def test_pumps_cover_nested_and_adjacent_loops():
    assert any(p == "a" for _, p, _ in regex.pumps(r"^(a+)+$"))
    assert any(p.strip() == "" and p for _, p, _ in regex.pumps(r"\s*\s*x"))
    assert regex.pumps("(") == []                                  # a broken pattern is skipped, not an error


def test_jobs_pick_the_right_experiments():
    jobs = oracles.jobs_for(Ctx("toy.py", TOY))
    got = {(j.oracle, j.qualname, j.param, j.extra.get("sink", "")) for j in jobs}
    assert ("path", "safe_join", "path", "") in got
    assert ("redirect", "is_safe_url", "url", "") in got
    assert ("ssrf", "is_private", "host", "") in got
    assert ("html", "sanitize_html", "text", "") in got
    assert ("sink", "run_cmd", "name", "command") in got
    assert ("sink", "lookup", "name", "sql") in got            # the connection is not what is tested
    assert not any(j.param == "conn" for j in jobs)
    assert any(j.oracle == "regex" and j.extra["pattern"] == "^(a+)+$" for j in jobs)


def test_evidence_is_attached_to_findings_of_the_same_function_and_class(tmp_path):
    (tmp_path / "toy.py").write_text(TOY)
    start = TOY.splitlines().index("def run_cmd(name):") + 1
    f_cmd = _f("toy.py", start + 1, "CWE-78")
    f_xss = _f("toy.py", start + 1, "CWE-79")
    res = [prove.Result(Job("sink", "toy.py", "run_cmd", start, start + 1, "name", "CWE-78", {"sink": "command"}), "reached", {"how": "reached a shell", "input": "vf; canary"}),
           prove.Result(Job("path", "toy.py", "safe_join", 5, 9, "path", "CWE-22"), "bypass", {"how": "returned a path outside", "input": "../base-other/x", "blocked": "../x"})]
    new = evidence.attach([f_cmd, f_xss], res, tmp_path, "t")
    assert "evidence reached" in f_cmd.signals and "evidence reached command" in f_cmd.signals
    assert not any(s.startswith("evidence") for s in f_xss.signals)        # another class: no evidence
    assert f_cmd.notes and "experiment" in f_cmd.notes[0]
    assert len(new) == 1 and new[0].tool == "prove" and new[0].category == "proof" and new[0].cwe == ["CWE-22"]
    assert new[0].rule_id == "prove/path" and new[0].location.snippet.startswith("def safe_join")
    ranked = triage.rank([f_cmd, f_xss, *new], tmp_path)
    assert all(f.priority for f in ranked)


def test_results_survive_a_round_trip(tmp_path):
    r = prove.Result(Job("regex", "a.py", "<module>", 3, 3, "", "CWE-1333", {"sink": ""}), "slow", {"input": ["", "a", "!"], "n": 30, "how": "3 s"})
    back = evidence.from_json(json.loads(evidence.save([r], tmp_path / "p.json").read_text()))
    assert back[0].verdict == "slow" and back[0].job.cwe == "CWE-1333" and back[0].proven


def test_harness_runs_without_vulnflow_and_with_the_standard_library_only():
    """The two files copied into the sandbox may not import the package or a third-party library."""
    for name in prove.INSIDE:
        src = (prove.Path(prove.__file__).with_name(name)).read_text()
        imports = {i.split(".")[0] for i in re.findall(r"^(?:import|from)\s+([\w.]+)", src, re.M)}       # top level: must work
        assert not any(i.startswith(("vulnflow", ".")) for i in re.findall(r"^\s*(?:import|from)\s+([\w.]+)", src, re.M))
        assert imports <= set(__import__("sys").stdlib_module_names) | {"loader"}, imports
        optional = {i.split(".")[0] for i in re.findall(r"^\s+(?:import|from)\s+([\w.]+)", src, re.M)} - set(__import__("sys").stdlib_module_names)
        assert optional <= {"requests", "jinja2", "yaml"}, optional                  # patched only when the image has them


# ------------------------------------------------------------------------------------------ in the sandbox
needs_docker = pytest.mark.skipif(not sandbox.docker_available(), reason="Docker not available")


@needs_docker
def test_experiments_in_the_sandbox(tmp_path):
    (tmp_path / "toy.py").write_text(TOY)
    tmp_path.chmod(0o755)
    out = {(r.job.oracle, r.job.qualname, r.job.extra.get("sink", "")): r for r in prove.run(tmp_path, oracles.jobs_for(Ctx("toy.py", TOY)), 200)}
    assert out["path", "safe_join", ""].verdict == "bypass"                       # /base-other passes a startswith() check
    assert out["path", "good_join", ""].verdict == "held"
    assert out["redirect", "is_safe_url", ""].verdict == "bypass"
    assert out["ssrf", "is_private", ""].verdict == "bypass"
    assert out["html", "sanitize_html", ""].verdict == "bypass"
    assert out["sink", "run_cmd", "command"].verdict == "reached"
    assert out["sink", "run_quoted", "command"].verdict == "held"
    assert out["sink", "lookup", "sql"].verdict == "reached"
    assert out["regex", "<module>", ""].verdict == "slow"
    assert out["load", "load_it", ""].verdict == "unguarded"


@needs_docker
def test_the_experiment_container_is_isolated(tmp_path):
    """No network and a read-only source tree, as for PoCs."""
    (tmp_path / "net.py").write_text(textwrap.dedent('''
        def fetch_name(path):
            import socket
            s = socket.socket()
            s.settimeout(1)
            s.connect(("1.1.1.1", 53))
            return path

        def write_src(path):
            open("/src/x.txt", "w").write("x")
            return path
    '''))
    tmp_path.chmod(0o755)
    jobs = [Job("path", "net.py", "fetch_name", 2, 6, "path", "CWE-22"), Job("path", "net.py", "write_src", 8, 10, "path", "CWE-22")]
    res = prove.run(tmp_path, jobs, 60)
    assert all(r.verdict == "inconclusive" for r in res)          # the benign call fails: no connection, no write
    assert not (tmp_path / "x.txt").exists()


def test_evidence_reaches_the_ranker_as_two_coarse_features(tmp_path):
    from vulnflow import ranker
    a, b = _f("a.py", 3, "CWE-89"), _f("b.py", 3, "CWE-22")
    a.signals = ["evidence reached", "evidence reached sql"]
    b.signals = ["evidence held"]
    ctx = ranker.Context([a, b], tmp_path)
    fa, fb = ranker.features(a, ctx), ranker.features(b, ctx)
    assert fa.get("signal evidence strong sink") == 1 and fa.get("signal evidence ran") == 1
    assert fb.get("signal evidence ran") == 1 and "signal evidence strong sink" not in fb
    assert not any(k.startswith("signal evidence reached") or k == "signal evidence held" for k in {**fa, **fb})
    assert "signal evidence strong sink" in json.loads(ranker.WEIGHTS.read_text())["weights"]
