"""End-to-end on the lab target: scan -> advisory -> disclosure (no Docker needed)."""
import json
from datetime import date

import pytest

from conftest import needs
from vulnflow import advisory, cvss_util, disclosure
from vulnflow.cli import main
from vulnflow.exporters.sarif import to_sarif
from vulnflow.models import TriageStatus
from vulnflow.store import Store


def run(ws, *argv):
    return main(["--scope", str(ws / "scope.yml"), *argv])


@needs("semgrep")
@needs("bandit")
def test_all_seeded_weaknesses_found_and_fixed_version_clean(workspace, capsys):
    assert run(workspace, "scan", "tinyarchive", "--offline") == 0
    findings = Store(workspace / ".vulnflow" / "vulnflow.db").findings("tinyarchive")
    cwes = {f.cwe[0] for f in findings if f.priority > 0}
    assert {"CWE-22", "CWE-78", "CWE-502"} <= cwes
    assert run(workspace, "scan", "tinyarchive-fixed", "--offline") == 0
    fixed = Store(workspace / ".vulnflow" / "vulnflow.db").findings("tinyarchive-fixed")
    assert not [f for f in fixed if f.cwe and f.cwe[0] in {"CWE-22", "CWE-502"} or f.rule_id == "B602"]


def test_scan_out_of_scope_target_exits_2(workspace, capsys):
    assert run(workspace, "scan", "django") == 2
    assert "not listed" in capsys.readouterr().err


@pytest.mark.parametrize("vector,score", [("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
                                          ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
                                          ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1)])
def test_cvss_scores_match_the_specification(vector, score):
    assert cvss_util.score(vector)["base_score"] == score


def test_osv_record_validates_and_rejects_bad_ids(workspace):
    from vulnflow.models import Finding, Location, Severity
    f = Finding("tinyarchive", "r", "semgrep", "Zip slip", ["CWE-22"], Severity.HIGH, "high",
                Location("tinyarchive/__init__.py", 15), message="m", tools=["semgrep"])
    f.id = f.fingerprint()
    rec = advisory.build_osv([f], workspace / "labs/tinyarchive/v1.0", fixed="1.1", credits=["R"])
    advisory.validate(rec)
    assert rec["affected"][0]["package"]["name"] == "tinyarchive"
    assert rec["severity"][0]["score"].startswith("CVSS:3.1/")
    rec["id"] = "VULNFLOW-1"  # not a registered OSV prefix
    with pytest.raises(Exception):
        advisory.validate(rec)


def test_contact_discovery_prefers_private_channels(workspace):
    contacts = disclosure.discover_contacts(workspace / "labs/tinyarchive/v1.0")
    values = [c["value"] for c in contacts]
    assert "security@tinyarchive.example" in values
    assert contacts[0]["rank"] <= contacts[-1]["rank"]


def test_disclosure_state_machine_and_embargo():
    case = disclosure.new_case("C1", "t", "x_VULNFLOW-1", ["f"], [])
    with pytest.raises(disclosure.TransitionError):
        disclosure.transition(case, "published")
    disclosure.transition(case, "reported", on=date(2026, 11, 25))
    assert case["deadline"] == "2027-02-23"
    assert disclosure.status(case, date(2027, 2, 1))["days_left"] == 22
    assert "deadline" in disclosure.status(case, date(2027, 2, 1))["reminder"]
    disclosure.transition(case, "closed_no_fix")
    with pytest.raises(disclosure.TransitionError, match="embargo"):
        disclosure.transition(case, "published", on=date(2027, 1, 1))
    disclosure.transition(case, "published", on=date(2027, 3, 1))
    assert case["state"] == "published" and len(case["history"]) == 4


def test_cve_assignment_requires_valid_id():
    case = disclosure.new_case("C2", "t", "a", [], [])
    for s in ("reported", "acknowledged", "cve_requested"):
        disclosure.transition(case, s)
    with pytest.raises(disclosure.TransitionError):
        disclosure.transition(case, "cve_assigned", cve="CVE-12")
    disclosure.transition(case, "cve_assigned", cve="CVE-2026-12345")
    assert case["cve"] == "CVE-2026-12345"


def test_email_is_drafted_never_sent(workspace, monkeypatch):
    import smtplib
    monkeypatch.setattr(smtplib, "SMTP", lambda *a, **k: pytest.fail("must not send mail"))
    case = disclosure.new_case("C3", "tinyarchive", "a", [],
                               disclosure.discover_contacts(workspace / "labs/tinyarchive/v1.0"))
    msg = disclosure.draft_email(case, "# body", "R <r@example.org>")
    assert msg["To"] == "security@tinyarchive.example" and "[SECURITY]" in msg["Subject"]


def test_sarif_export_shape():
    from vulnflow.models import Finding, Location, Severity
    f = Finding("t", "B602", "bandit", "x", ["CWE-78"], Severity.HIGH, "high", Location("a.py", 3),
                tools=["bandit"], rule_ids=["bandit:B602"])
    f.id = f.fingerprint()
    doc = to_sarif([f])
    assert doc["version"] == "2.1.0"
    res = doc["runs"][0]["results"][0]
    assert res["level"] == "error" and res["partialFingerprints"]["vulnflow/v1"] == f.id
    assert "external/cwe/cwe-78" in doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]


def test_poc_generation_rejects_injected_module_paths(tmp_path):
    from vulnflow import verify
    from vulnflow.models import Finding, Location, Severity
    bad = tmp_path / "pkg" / 'x;__import__("os").system("id")#'
    bad.mkdir(parents=True)
    (bad / "m.py").write_text("def f(path):\n    return path\n")
    f = Finding("t", "r", "semgrep", "t", ["CWE-78"], Severity.HIGH, "high",
                Location(str((bad / "m.py").relative_to(tmp_path)), 2))
    f.id = f.fingerprint()
    with pytest.raises(LookupError, match="non-identifier"):
        verify.generate_poc(f, tmp_path, tmp_path / "out")
