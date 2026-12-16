"""SARIF 2.1.0 export: consumable by GitHub code scanning, DefectDojo, IDEs."""
from __future__ import annotations

from .. import __version__
from ..models import Finding, Severity

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note"}
_SEC = {Severity.CRITICAL: "9.5", Severity.HIGH: "7.5", Severity.MEDIUM: "5.0", Severity.LOW: "2.0",
        Severity.INFO: "0.0"}


def _suppressions(f: Finding) -> dict:
    """SARIF 2.1.0 suppressions: GitHub code scanning and DefectDojo show these results as dismissed."""
    if f.suppressed.startswith("inline"):
        return {"suppressions": [{"kind": "inSource", "justification": f.suppressed.partition(": ")[2] or "no reason given"}]}
    if f.suppressed == "baseline":
        return {"suppressions": [{"kind": "external", "justification": "accepted in .vulnflow-baseline.json"}]}
    return {}                       # "unchanged" is a scope, not a judgement: the result stays active


def to_sarif(findings: list[Finding], omit_suppressed: tuple[str, ...] = ()) -> dict:
    """SARIF 2.1.0. ``omit_suppressed``: leave out results suppressed for these reasons ("inline", "baseline").

    The rule id carries the severity (``CWE-78/B602/high``) because consumers such as GitHub code scanning read
    ``security-severity`` per rule, not per result, and VulnFlow rates each finding on its own: the same Bandit
    rule can be high on one line (input reaches it) and medium on another.
    """
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for f in findings:
        if f.suppressed and f.suppressed.partition(":")[0] in omit_suppressed:
            continue
        if f.guarded and "guarded" in omit_suppressed:     # behind a complete check: no alert, no PR comment
            continue
        rid = f"{f.cwe[0] if f.cwe else 'CWE-unknown'}/{f.rule_id}/{f.severity.value}"
        rules.setdefault(rid, {
            "id": rid, "name": f.rule_id, "shortDescription": {"text": f.title},
            # primary CWE only, in the CodeQL tag style most SARIF consumers (DefectDojo, GitHub) parse
            "properties": {"tags": ["security", *([f"external/cwe/{f.cwe[0].lower()}"] if f.cwe else [])],
                           "security-severity": _SEC[f.severity], "all-cwes": f.cwe}})
        results.append({
            "ruleId": rid, "level": _LEVEL[f.severity],
            "message": {"text": (f.message or f.title) + (f" (guarded: {f.guarded})" if f.guarded else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.location.path},
                "region": {"startLine": max(f.location.start_line, 1),
                           **({"snippet": {"text": f.location.snippet}} if f.location.snippet else {})}}}],
            "partialFingerprints": {"vulnflow/v1": f.id},
            **_suppressions(f),
            "properties": {"tools": f.tools, "rule_ids": f.rule_ids, "status": f.status.value,
                           "priority": f.priority, "known_ids": f.known_ids,
                           **({"guarded": f.guarded} if f.guarded else {})}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "VulnFlow", "version": __version__,
                                          "informationUri": "https://github.com/IamdLite/vulnflow",
                                          "rules": list(rules.values())}},
                      "results": results}]}
