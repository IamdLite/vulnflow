"""Paired benchmark: false positives left in the fixed functions, pair-correct rate, findings per KLOC."""
from vulnflow import bench
from vulnflow.models import Finding, Location, Severity

FIXED = '''def helper():
    pass


def extract(name, dest):
    # the fix added a check here, which moved the lines
    if ".." in name:
        raise ValueError(name)
    return open(dest + "/" + name, "wb")
'''

CASE = {"id": "X", "cve": "CVE-0", "class": "path-traversal", "repo": "o/r", "cwes": ["CWE-22"],
        "files": {"pkg/arch.py": [4, 5]}, "functions": {"pkg/arch.py": [["Archive.extract", 3, 5]]}}


def f(line, cwe="CWE-22", path="pkg/arch.py", category="sink"):
    return Finding(target="t", rule_id="r", tool="modules", title="t", cwe=[cwe], severity=Severity.HIGH,
                   confidence="high", location=Location(path, line, line), category=category)


def test_fixed_flags_finds_the_function_again_by_name(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "arch.py").write_text(FIXED)
    assert bench.fixed_flags(CASE, tmp_path, [f(9)]) == 1                 # still flagged inside extract(): FP
    assert bench.fixed_flags(CASE, tmp_path, [f(2)]) == 0                 # another function
    assert bench.fixed_flags(CASE, tmp_path, [f(9, cwe="CWE-78")]) == 0   # another class
    assert bench.fixed_flags(CASE, tmp_path, [f(9, category="dependency")]) == 0
    assert bench.kloc(tmp_path) == 0.01


def test_summary_reports_pairs_and_density():
    def r(pair, flags, findings=100, kloc=10.0):
        return {"id": "x", "cve": "", "cls": "path-traversal", "repo": "", "findings": findings, "seconds": 1,
                "best": None, "per_tool": {}, "error": "", "ranks": {}, "kloc": kloc, "fixed_flags": flags, "pair": pair}
    s = bench.summarise([r("correct", 0), r("flagged-after-fix", 2), r("", 0), r("correct", 0, kloc=20.0)])
    assert s["paired"]["pair_correct"] == 50.0 and s["paired"]["flagged_after_fix_of_found"] == 33.3
    assert s["median_findings_per_kloc"] == 10.0
    old = bench.summarise([{k: v for k, v in r("", -1).items() if k not in ("kloc", "fixed_flags", "pair")}])
    assert "paired" not in old and old["median_findings_per_kloc"] == 0.0   # results from before 0.8 still load
