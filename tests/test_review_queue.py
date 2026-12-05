"""The review queue folds code findings the learned ranking scores below the floor; it never drops them."""
from vulnflow import bench, triage
from vulnflow.models import Finding, Location, Severity


def _f(priority, category="sink", package=None):
    f = Finding(target="t", rule_id="B602", tool="bandit", title="shell", cwe=["CWE-78"], severity=Severity.HIGH,
                confidence="high", location=Location("pkg/mod.py", 3, 3), rule_ids=["B602"], category=category)
    f.priority, f.package = priority, package
    return f


def test_low_priority_code_findings_are_folded():
    assert triage.in_queue(_f(triage.REVIEW_FLOOR + 0.5))
    assert not triage.in_queue(_f(triage.REVIEW_FLOOR - 0.5))
    assert triage.in_queue(_f(0.0, category="dependency", package="requests"))      # only code findings fold


def test_bench_reports_whether_the_fixed_function_is_in_the_queue():
    case = {"cwes": ["CWE-78"], "class": "command", "files": {"pkg/mod.py": [3]}, "functions": {}}
    pos = bench.positions(case, [_f(triage.REVIEW_FLOOR + 1), _f(triage.REVIEW_FLOOR - 1)])
    assert pos["queue"] == 1 and pos["in_queue"]
    pos = bench.positions(case, [_f(triage.REVIEW_FLOOR - 1)])
    assert pos["queue"] == 0 and not pos["in_queue"]
