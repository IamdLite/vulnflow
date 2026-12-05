"""v0.5: detector modules, learned ranking, console, benchmark metrics."""
import json
import random
import textwrap

import pytest

from conftest import ROOT
from vulnflow import bench, modules, normalize, ranker, triage
from vulnflow.adapters.modules import ModulesAdapter
from vulnflow.adapters.semgrep import SemgrepAdapter
from vulnflow.models import Finding, Location, Severity
from vulnflow.modules import python_dos


def _f(path="a.py", line=1, cwe="CWE-79", rule="python/xss/response", tool="modules", **kw):
    return Finding(target="t", rule_id=rule, tool=tool, title="x", cwe=[cwe], severity=Severity.MEDIUM, confidence="medium",
                   location=Location(path, line, line, ""), **kw)


# ------------------------------------------------------------------------------------------ modules
@pytest.mark.parametrize("name", sorted(modules.load_all()))
def test_every_module_passes_its_own_examples(name):
    from vulnflow import jsmap
    if name.startswith("js/") and not jsmap.available():
        pytest.skip("tree-sitter grammars are not installed (extra: js)")
    d = modules.load_all()[name]
    assert modules.selftest([d]) == []
    assert d.cwe.startswith("CWE-") and d.description and d.kind in ("sink", "guard") and d.good


def test_noisy_modules_run_only_when_asked(tmp_path):
    (tmp_path / "a.py").write_text("import zlib\ndef f(data):\n    return zlib.decompress(data)\n")
    assert not [f for f in modules.scan("t", tmp_path) if f.rule_id == "python/dos/unbounded"]
    assert [f for f in modules.scan("t", tmp_path, ["dos"]) if f.rule_id == "python/dos/unbounded"]
    assert [f for f in modules.scan("t", tmp_path, ["all"]) if f.rule_id == "python/dos/unbounded"]


def test_python2_files_are_analysed_and_keep_their_lines():
    src = "import os\ndef f(p):\n    print 'x', p\n    try:\n        os.system('rm ' + p)\n    except OSError, e:\n        raise ValueError, e\n"
    hits = modules.check_text("a.py", src, modules.select(["python/command/shell"]))
    assert [h.line for _, h in hits] == [5]
    with pytest.raises(SyntaxError):
        modules.parse("def f(:\n")


def test_a_broken_module_is_reported_and_does_not_end_the_scan(tmp_path, monkeypatch):
    user = tmp_path / "user"
    user.mkdir()
    (user / "bad.py").write_text("from vulnflow.modules import detector\n@detector('user/x/broken', 't', 'CWE-1')\ndef c(ctx):\n    raise KeyError('boom')\n    yield\n")
    monkeypatch.setattr(modules, "USER_DIR", user)
    monkeypatch.setattr(modules, "REGISTRY", dict(modules.REGISTRY))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("import os\ndef f(p):\n    os.system('rm ' + p)\n")
    a = ModulesAdapter()
    res = a.run("t", src, tmp_path)
    assert any(f.rule_id == "python/command/shell" for f in res.findings)
    assert "boom" in res.note
    modules.REGISTRY.pop("user/x/broken", None)


def test_modules_are_never_loaded_from_the_target(tmp_path):
    (tmp_path / "modules").mkdir()
    (tmp_path / "modules" / "evil.py").write_text("from vulnflow.modules import detector\nraise SystemExit('executed')\n")
    modules.scan("t", tmp_path)                 # would exit


def test_tests_and_links_are_skipped(tmp_path):
    (tmp_path / "tests").mkdir()
    code = "import os\ndef f(p):\n    os.system('rm ' + p)\n"
    (tmp_path / "tests" / "test_a.py").write_text(code)
    (tmp_path / "real.py").write_text(code)
    (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
    assert {f.location.path for f in modules.scan("t", tmp_path)} == {"real.py"}


@pytest.mark.parametrize("rx,level", [(r"^(a+)+$", "high"), (r"^(\w+|\d+)*$", "high"), (r"\s+$", None), (r"^[a-z]+$", ""), (r"^a{1,3}b$", "")])
def test_regex_analysis(rx, level):
    got = python_dos.analyse(rx)[0]
    if level is not None:
        assert got == level


def test_random_text_never_crashes_the_modules():
    rng = random.Random(5)
    tokens = "def class f ( ) : \n    return x . y [ 0 ] = + % 'a{}' f'{x}' import os subprocess . run ( x , shell = True ) lambda * ** @ d request args".split(" ")
    for _ in range(300):
        text = " ".join(rng.choice(tokens) for _ in range(40))
        errors = []
        modules.check_text("a.py", text, modules.select(["all"]), errors)
        assert errors == []


def test_modules_survive_every_file_of_this_project():
    errors = []
    modules.scan("t", ROOT, ["all"], errors)
    assert errors == []


# ------------------------------------------------------------------------------------------ analysers
def test_semgrep_is_given_rule_files_not_the_folder(monkeypatch, tmp_path):
    """A qlpack.yml below rules/ made Semgrep reject the whole configuration (v0.4 ran without Semgrep)."""
    import vulnflow.adapters.semgrep as sg
    seen = {}
    monkeypatch.setattr(sg, "run_tool", lambda cmd, *a, **k: seen.update(cmd=cmd) or '{"results": []}')
    SemgrepAdapter().execute(tmp_path, tmp_path)
    cfg = [c for c in seen["cmd"] if "rules" in str(c)]
    assert cfg and all(str(c).endswith((".yml", ".yaml")) for c in cfg)
    assert not any("qlpack" in str(c) for c in cfg)


@pytest.mark.parametrize("rule,cwe", [("B310", "CWE-918"), ("B501", "CWE-295"), ("B313", "CWE-611"), ("B701", "CWE-79")])
def test_bandit_rules_have_a_weakness_class(rule, cwe):
    got = normalize.RULE_CWE.get(rule)
    assert cwe in ([got] if isinstance(got, str) else got)


# ------------------------------------------------------------------------------------------ ranking
def test_ranking_is_the_sum_of_the_reasons_shown(tmp_path):
    (tmp_path / "a.py").write_text("def load(x):\n    return eval(x)\n\ndef other(x):\n    return eval(x)\n")
    fs = normalize.normalise(modules.scan("t", tmp_path))
    ranked = triage.rank(fs, tmp_path)
    assert ranked and ranked == sorted(ranked, key=lambda f: -f.priority)
    for f in ranked:
        assert abs(sum(p for p, _ in f.why) - f.priority) < 0.02


def test_repeats_are_pushed_down(tmp_path):
    (tmp_path / "a.py").write_text(("\n" * 30).join(f"def load{i}(x):\n    return eval(x)" for i in range(6)))
    ranked = triage.rank(normalize.normalise(modules.scan("t", tmp_path, ["python/code/eval"])), tmp_path)
    reasons = [r for f in ranked[1:] for _, r in f.why]
    assert any("rule already reported" in r for r in reasons)


def test_ranker_weights_come_from_the_tuning_cases_only():
    data = json.loads(ranker.WEIGHTS.read_text())
    tuning, held = bench.load_set("tuning"), bench.load_set("heldout3")
    assert data["cases"] == len(tuning) and 293 <= len(tuning) <= 294
    overlap = {c["repo"].lower() for c in tuning} & {c["repo"].lower() for c in held}
    assert len(overlap) == 0                 # a count: a failing test must not print held-out names


def test_every_weight_is_a_feature_that_can_occur():
    known = set(modules.load_all())
    for k in ranker.weights():
        if k.startswith("module python/") or k.startswith("module template/"):
            assert k[len("module "):] in known, k


# ------------------------------------------------------------------------------------------ benchmark
CASE = {"id": "X", "cve": "CVE-1", "class": "xss", "repo": "o/r", "cwes": ["CWE-79"], "files": {"a.py": [10]}, "functions": {"a.py": [["f", 5, 20]]}}


def test_positions_use_the_best_ranked_hit_of_each_level():
    fs = [_f("b.py", 1), _f("a.py", 18), _f("a.py", 10), _f("a.py", 90)]
    for i, f in enumerate(fs):
        f.priority = 10 - i
    p = bench.positions(CASE, fs)
    assert p["ranks"] == {"file": 2, "function": 2, "line": 3}
    assert p["class_rank"] == 2 and 0.99 < p["chance10"] <= 1


def test_positions_need_the_weakness_class():
    f = _f("a.py", 10, cwe="CWE-89")
    assert bench.positions(CASE, [f])["ranks"] == {}


def test_wilson_interval():
    lo, hi = bench.wilson(50, 100)
    assert 40 < lo < 41 and 59 < hi < 60
    assert bench.wilson(0, 0) == [0.0, 0.0] and bench.wilson(0, 10)[0] == 0


def test_changed_heldout_set_is_refused(tmp_path, monkeypatch):
    b = tmp_path / "bench"
    b.mkdir()
    (b / "heldout.json").write_text("[]")
    (b / "heldout.sha256").write_text("0" * 64)
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    with pytest.raises(ValueError):
        bench.load_set("heldout")


# ------------------------------------------------------------------------------------------ console
@pytest.fixture
def cli(tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from vulnflow.cli import app
    src = tmp_path / "proj"
    src.mkdir()
    (src / "a.py").write_text("import os\ndef f(p):\n    os.system('rm ' + p)\ndef g(x):\n    return eval(x)\n")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "scope.yml").write_text(textwrap.dedent(f"""
        researcher: "test"
        policy_accepted: vulnflow-cvd-1.0
        targets:
          - name: proj
            source: {src}
    """))
    r = CliRunner()
    return lambda *a: r.invoke(app, ["--plain", *a])


def test_module_commands(cli):
    out = cli("modules", "list")
    assert out.exit_code == 0 and "python/code/eval" in out.output
    assert "CWE-502" in cli("modules", "info", "python/deserialise/unsafe-load").output
    assert cli("modules", "test", "ssrf").exit_code == 0


def test_console_search_and_use(cli):
    out = cli("console", "-x", "search redos; use python/redos/regex; info; back; options; exit")
    assert out.exit_code == 0, out.output
    assert "python/redos/regex" in out.output and "TARGET" in out.output


def test_sweep_covers_the_scope_and_refuses_other_targets(cli):
    out = cli("sweep", "-m", "python/command/shell", "--json")
    data = json.loads(out.output[out.output.index("["):])
    assert {f["target"] for f in data} == {"proj"} and all("CWE-78" in f["cwe"] for f in data)
    bad = cli("sweep", "proj", "elsewhere")
    assert bad.exit_code != 0 and "a.py" not in bad.output
    assert cli("sweep", "--precise").exit_code == 0


def test_every_module_has_review_questions_and_the_record_is_consistent():
    from vulnflow.modules import knowledge
    for name in modules.load_all():
        assert knowledge.questions(name), name
    rec = knowledge.records()
    assert rec["cases"] == len(bench.load_set("tuning"))
    for name, (lines, projects, found) in rec["modules"].items():
        assert name in modules.load_all() and lines >= projects >= found


@pytest.mark.parametrize("src,text", [("A = 'a+'\nB = '(' + A + ')*'\nR = B\n", "(a+)*"), ("A = '[ab]+'\nR = f'({A})+$'\n", "([ab]+)+$"),
                                      ("A = 'x+'\nR = '(%s)*y' % A\n", "(x+)*y"), ("A = 'x+'\nR = '({})*y'.format(A)\n", "(x+)*y")])
def test_patterns_are_assembled_from_constants(src, text):
    ctx = modules.Ctx("a.py", src)
    assert python_dos._const_text(ctx, python_dos._module_names(ctx)["R"]) == text


def test_console_refuses_targets_out_of_scope(cli):
    out = cli("console", "-x", "set TARGET nothere; exit")
    assert "SCOPE" in out.output or out.exit_code != 0
