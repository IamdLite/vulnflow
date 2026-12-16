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


def test_summary_shows_each_analyser_and_the_duplicates_merged(tmp_path):
    import json
    a = finding(3)                                                   # bandit + modules on the same line
    b = finding(5)
    b.tools = ["semgrep"]
    g = finding(7)
    g.guarded = "`name` checked on line 6"
    run = {"tools": {"bandit": {"raw": 4, "seconds": 1.2, "status": "ok"},
                     "modules": {"raw": 2, "seconds": 0.4, "status": "ok"},
                     "semgrep": {"raw": 3, "seconds": 2.0, "status": "ok"},
                     "codeql": {"raw": 0, "seconds": 0, "status": "missing"}},
           "funnel": {"raw": 9, "unique": 3}}
    (tmp_path / "runs" / "t-abc").mkdir(parents=True)
    (tmp_path / "runs" / "t-abc" / "summary.json").write_text(json.dumps(run))
    md = github.summary([a, b, g], "t", fail_on="high", run=github.last_run(tmp_path, "t"))
    assert "**4 analysers, 9 raw results → 3 findings** (6 duplicate results merged; 2 confirmed" in md
    assert "| bandit | 4 | 2 | 0 | 2 | 1.2 s |" in md
    assert "| semgrep | 3 | 1 | 1 | 0 | 2.0 s |" in md
    assert "| codeql | missing |" in md
    assert "1 behind a complete check" in md
    assert "app/views.py:7" not in md                                # guarded: not listed, not annotated
    assert not [ln for ln in github.annotations([g]) if ln]


def test_sarif_can_leave_out_guarded_findings():
    from vulnflow.exporters.sarif import to_sarif
    g = finding(7)
    g.guarded = "`p` checked on line 6"
    fs = [finding(3), g]
    assert len(to_sarif(fs, omit_suppressed=("inline", "guarded"))["runs"][0]["results"]) == 1
    kept = to_sarif(fs)["runs"][0]["results"]
    assert len(kept) == 2 and kept[1]["properties"]["guarded"] == "`p` checked on line 6"
