"""Parsers of the integrated analysers, on small recorded outputs (no tool needed)."""
import json
from pathlib import Path

from vulnflow import codemap, normalize
from vulnflow.adapters.codeql import CodeQLAdapter
from vulnflow.adapters.gitleaks import GitleaksAdapter
from vulnflow.adapters.osv_scanner import OsvScannerAdapter
from vulnflow.adapters.sonarqube import SonarQubeAdapter
from vulnflow.adapters.trivy import TrivyAdapter
from vulnflow.models import Finding, Location, Severity, TriageStatus

ROOT = Path("/src")


def test_gitleaks_masks_the_secret():
    raw = json.dumps([{"RuleID": "aws-access-token", "File": "/src/settings.py", "StartLine": 3, "EndLine": 3,
                       "Secret": "AKIAABCDEFGHIJKLMNOP", "Match": "KEY = 'AKIAABCDEFGHIJKLMNOP'",
                       "Description": "AWS", "Entropy": 3.9}])
    [f] = GitleaksAdapter().parse(raw, "t", ROOT)
    assert f.location.path == "settings.py" and f.cwe == ["CWE-798"]
    assert "AKIAABCDEFGHIJKLMNOP" not in f.location.snippet + f.message


def test_trivy_splits_dependencies_secrets_and_misconfig():
    raw = json.dumps({"Results": [
        {"Target": "requirements.txt", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2023-30861", "PkgName": "Flask", "InstalledVersion": "2.2.0", "Severity": "HIGH",
             "FixedVersion": "2.2.5", "CweIDs": ["CWE-539"], "Title": "cookie leak"}]},
        {"Target": "app/config.py", "Secrets": [{"RuleID": "github-pat", "Title": "GitHub PAT", "Severity": "CRITICAL",
                                                 "StartLine": 4, "EndLine": 4, "Match": "TOKEN = ****"}]},
        {"Target": "Dockerfile", "Misconfigurations": [
            {"AVDID": "AVD-DS-0002", "Title": "Image user should not be root", "Severity": "HIGH", "Status": "FAIL",
             "Message": "Specify USER", "Resolution": "Add USER", "CauseMetadata": {"StartLine": 1}},
            {"AVDID": "AVD-DS-0001", "Status": "PASS"}]}]})
    fs = TrivyAdapter().parse(raw, "t", ROOT)
    assert [f.category for f in fs] == ["dependency", "secret", "config"]
    dep = fs[0]
    assert dep.status == TriageStatus.KNOWN and dep.package == "flask@2.2.0" and "2.2.5" in dep.message


def test_osv_scanner_groups_aliases_into_one_finding():
    raw = json.dumps({"results": [{"source": {"path": "/src/requirements.txt"}, "packages": [{
        "package": {"name": "PyYAML", "version": "5.3"},
        "vulnerabilities": [{"id": "GHSA-8q59-q68h-6hv4", "aliases": ["CVE-2020-14343"], "summary": "RCE",
                             "database_specific": {"cwe_ids": ["CWE-20"], "severity": "CRITICAL"}},
                            {"id": "PYSEC-2021-142", "aliases": ["CVE-2020-14343"]}],
        "groups": [{"ids": ["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"], "aliases": ["CVE-2020-14343"],
                    "max_severity": "9.8"}]}]}]})
    [f] = OsvScannerAdapter().parse(raw, "t", ROOT)
    assert f.severity == Severity.CRITICAL and "CVE-2020-14343" in f.known_ids and f.package == "pyyaml@5.3"


def test_sonarqube_keeps_security_and_drops_maintainability():
    raw = json.dumps({"issues": [
        {"rule": "pythonsecurity:S2076", "type": "VULNERABILITY", "component": "p:app/views.py", "line": 12,
         "message": "Change this code to not construct the OS command from user-controlled data.",
         "impacts": [{"softwareQuality": "SECURITY", "severity": "HIGH"}]},
        {"rule": "python:S1481", "type": "CODE_SMELL", "component": "p:app/views.py", "line": 3,
         "message": "Remove the unused local variable", "impacts": [{"softwareQuality": "MAINTAINABILITY"}]}],
        "hotspots": [{"ruleKey": "python:S4507", "component": "p:settings.py", "line": 26,
                      "vulnerabilityProbability": "LOW", "securityCategory": "insecure-conf",
                      "message": "Make sure this debug feature is deactivated"}],
        "rule_cwe": {"pythonsecurity:S2076": ["CWE-78"], "python:S1481": ["CWE-563"], "python:S4507": ["CWE-489"]}})
    fs = SonarQubeAdapter().parse(raw, "t", ROOT)
    assert [(f.rule_id, f.cwe) for f in fs] == [("pythonsecurity:S2076", ["CWE-78"]), ("python:S4507", ["CWE-489"])]
    assert fs[0].severity == Severity.HIGH and fs[1].confidence == "low"


def test_codeql_code_flow_becomes_a_flow():
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [
        {"id": "py/command-line-injection", "shortDescription": {"text": "Uncontrolled command line"},
         "properties": {"tags": ["security", "external/cwe/cwe-078"], "security-severity": "9.8"}}]}},
        "results": [{"ruleId": "py/command-line-injection", "message": {"text": "depends on a user-provided value"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                                         "region": {"startLine": 9}}}],
                     "codeFlows": [{"threadFlows": [{"locations": [
                         {"location": {"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                                            "region": {"startLine": 13}},
                                       "message": {"text": "ControlFlowNode for request"}}},
                         {"location": {"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                                            "region": {"startLine": 9}},
                                       "message": {"text": "ControlFlowNode for cmd"}}}]}]}]}]}]}
    [f] = CodeQLAdapter().parse(json.dumps(sarif), "t", ROOT)
    assert f.tool == "codeql" and f.cwe == ["CWE-78"] and f.severity == Severity.CRITICAL
    assert f.flow["source"]["line"] == 13 and f.flow["sink"]["line"] == 9 and len(f.flow["path"]) == 2


def _f(tool, cwe, line, **kw):
    f = Finding("tinyarchive", f"{tool}-rule", tool, f"{tool} says", [cwe], Severity.HIGH, "high",
                Location("tinyarchive/__init__.py", line), tools=[tool], rule_ids=[f"{tool}:{tool}-rule"], **kw)
    return f


def test_tools_merge_into_one_categorised_sink_with_the_codemap_flow():
    from conftest import LAB
    cm = codemap.build(LAB / "v1.0")
    found = [_f("semgrep", "CWE-22", 15), _f("bandit", "CWE-22", 15), *normalize.flow_findings("tinyarchive", cm)]
    normalize.categorise(found, cm)
    merged = normalize.normalise(found)
    normalize.categorise(merged, cm)
    slip = [f for f in merged if f.location.start_line == 15 and f.cwe == ["CWE-22"]]
    assert len(slip) == 1
    s = slip[0]
    assert s.category == "sink" and {"semgrep", "bandit", "codemap"} <= set(s.tools)
    assert s.flow["confidence"] == "high" and s.title == "semgrep says"   # an analyser's title wins over codemap's


def test_secrets_and_dependencies_keep_their_category():
    sec = Finding("t", "r", "gitleaks", "secret", ["CWE-798"], Severity.MEDIUM, "medium", Location("a.py", 1),
                  category="secret")
    dep = Finding("t", "CVE-1", "trivy", "dep", [], Severity.HIGH, "high", Location("requirements.txt", 0),
                  package="flask@1.0")
    normalize.categorise([sec, dep], None)
    assert (sec.category, dep.category) == ("secret", "dependency")
