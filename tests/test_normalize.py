from pathlib import Path

from vulnflow.models import Finding, Location, Severity, TriageStatus
from vulnflow.normalize import mark_known, normalise
from vulnflow.triage import rank


def F(tool, rule, cwe, line, sev=Severity.HIGH, path="pkg/m.py", **kw):
    return Finding("t", rule, tool, rule, cwe, sev, "high", Location(path, line), **kw)


def test_cross_tool_duplicates_merge_after_cwe_harmonisation():
    # Bandit labels unsafe YAML CWE-20, Semgrep CWE-502: same weakness, one finding.
    out = normalise([F("bandit", "B506", ["CWE-20"], 29), F("semgrep", "yaml-unsafe-loader", ["CWE-502"], 29)])
    assert len(out) == 1
    assert out[0].tools == ["bandit", "semgrep"] and out[0].cwe[0] == "CWE-502"


def test_different_weaknesses_or_distant_lines_stay_separate():
    out = normalise([F("bandit", "B602", ["CWE-78"], 10), F("semgrep", "x", ["CWE-78"], 40),
                     F("semgrep", "y", ["CWE-22"], 10)])
    assert len(out) == 3


def test_fingerprint_is_stable_and_ids_unique():
    a = normalise([F("bandit", "B602", ["CWE-78"], 10)])[0]
    b = normalise([F("semgrep", "s", ["CWE-78"], 11)])[0]
    assert a.id == F("x", "y", ["CWE-78"], 10).fingerprint()
    assert a.id != b.id


def test_dependency_aliases_merge_but_distinct_advisories_do_not():
    dep = dict(path="requirements.txt", package="django@4.2", status=TriageStatus.KNOWN)
    out = normalise([F("osv", "GHSA-1", [], 3, known_ids=["GHSA-1", "CVE-2024-1"], **dep),
                     F("osv", "PYSEC-9", [], 3, known_ids=["PYSEC-9", "CVE-2024-1"], **dep),
                     F("osv", "GHSA-2", [], 3, known_ids=["GHSA-2", "CVE-2024-2"], **dep)])
    assert len(out) == 2
    assert {o.id for o in out} and len({o.id for o in out}) == 2
    assert all(o.status == TriageStatus.KNOWN for o in out)


def test_published_advisory_marks_code_finding_known():
    f = normalise([F("semgrep", "x", ["CWE-22"], 5)])
    n = mark_known(f, [{"id": "GHSA-abc", "aliases": ["CVE-2025-1"], "database_specific": {"cwe_ids": ["CWE-22"]}}])
    assert n == 1 and f[0].status == TriageStatus.KNOWN and "CVE-2025-1" in f[0].known_ids


def test_ranking_prefers_agreement_and_demotes_tests_and_imports(tmp_path):
    findings = normalise([F("bandit", "B506", ["CWE-20"], 2), F("semgrep", "y", ["CWE-502"], 2),
                          F("bandit", "B602", ["CWE-78"], 2, path="tests/test_x.py"),
                          F("bandit", "B404", ["CWE-78"], 1, sev=Severity.LOW)])
    ranked = rank(findings, Path(tmp_path))
    assert ranked[0].tools == ["bandit", "semgrep"]
    assert ranked[-1].rule_id == "B404"
