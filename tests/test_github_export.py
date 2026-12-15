"""GitHub Actions output: annotations and job summary only for reported findings (vulnflow/exporters/github.py)."""
from vulnflow.exporters import github
from vulnflow.models import Finding, Location, Severity, TriageStatus


def finding(line, sev=Severity.HIGH, suppressed="", status=TriageStatus.NEW, title="shell=True with input"):
    return Finding(target="t", rule_id="B602", tool="bandit", title=title, cwe=["CWE-78"], severity=sev,
                   confidence="high", location=Location("app/views.py", line, line), message="cmd, injection: here",
                   tools=["bandit", "modules"], status=status, suppressed=suppressed, priority=4.2)


def test_only_reported_findings_are_annotated():
    fs = [finding(3), finding(5, suppressed="baseline"), finding(7, suppressed="unchanged"),
          finding(9, status=TriageStatus.FALSE_POSITIVE), finding(11, sev=Severity.MEDIUM)]
    lines = github.annotations(fs, "src")
    assert len(lines) == 2
    assert lines[0].startswith("::error file=src/app/views.py,line=3,title=VulnFlow CWE-78%3A shell=True with input::")
    assert "cmd, injection: here" in lines[0]          # message: only % and newlines are escaped
    assert lines[1].startswith("::warning file=src/app/views.py,line=11,")


def test_summary_counts_and_verdict(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_SHA", "abc")
    fs = [finding(3), finding(5, suppressed="baseline"), finding(7, suppressed="unchanged"),
          finding(8, title="a | b")]
    md = github.summary(fs, "repo", fail_on="high")
    assert "2 new finding(s) at or above `high`: the check fails" in md
    assert "1 accepted in `.vulnflow-baseline.json`; 1 in code this change did not touch" in md
    assert "(https://github.com/o/r/blob/abc/app/views.py#L3)" in md
    assert "a \\| b" in md
    ok = github.summary([finding(5, suppressed="baseline")], "repo", fail_on="high")
    assert ":white_check_mark: **no new finding at or above `high`**" in ok


def test_sarif_for_github_omits_inline_and_rates_each_result():
    from vulnflow.exporters.sarif import to_sarif
    fs = [finding(3), finding(5, sev=Severity.MEDIUM), finding(7, suppressed="inline: allow-listed"),
          finding(9, suppressed="baseline")]
    doc = to_sarif(fs, omit_suppressed=("inline",))
    run = doc["runs"][0]
    assert [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in run["results"]] == [3, 5, 9]
    sev = {r["id"]: r["properties"]["security-severity"] for r in run["tool"]["driver"]["rules"]}
    assert sev == {"CWE-78/B602/high": "7.5", "CWE-78/B602/medium": "5.0"}
    assert len(to_sarif(fs)["runs"][0]["results"]) == 4                 # by default nothing is left out
