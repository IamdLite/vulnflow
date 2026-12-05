"""Generic SARIF 2.1.0 importer: plugs in CodeQL, Snyk, Trivy, Gosec, ... without new code."""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Finding, Location, Severity
from .base import Adapter, norm_cwe

_LEVEL = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.INFO}
_CWE_TAG = re.compile(r"cwe[-/_]?(\d+)", re.I)


def _severity(rule: dict, result: dict) -> Severity:
    score = (rule.get("properties", {}) or {}).get("security-severity")
    if score is not None:
        s = float(score)
        return (Severity.CRITICAL if s >= 9 else Severity.HIGH if s >= 7 else
                Severity.MEDIUM if s >= 4 else Severity.LOW)
    level = result.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
    return _LEVEL.get(level, Severity.MEDIUM)


class SarifImportAdapter(Adapter):
    name = "sarif"

    def __init__(self, path: str):
        self.path = Path(path)

    def execute(self, root: Path, out_dir: Path) -> str:
        return self.path.read_text(encoding="utf-8")

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        out = []
        for run in json.loads(raw).get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            tool = driver.get("name", "sarif").lower()
            rules = {r.get("id"): r for comp in [driver, *run.get("tool", {}).get("extensions", [])]
                     for r in comp.get("rules", []) or []}           # CodeQL puts query packs in extensions
            for res in run.get("results", []):
                rule = rules.get(res.get("ruleId"), {})
                tags = (rule.get("properties", {}) or {}).get("tags", []) + \
                       (res.get("properties", {}) or {}).get("tags", [])
                cwe = norm_cwe([m.group(1) for t in tags for m in [_CWE_TAG.search(str(t))] if m])
                locs = res.get("locations") or [{}]
                phys = locs[0].get("physicalLocation", {})
                region = phys.get("region", {})
                uri = phys.get("artifactLocation", {}).get("uri", "?").removeprefix("file://")
                out.append(Finding(
                    target=target, rule_id=res.get("ruleId", "?"), tool=tool,
                    title=(rule.get("shortDescription", {}) or {}).get("text") or res.get("ruleId", "?"),
                    cwe=cwe, severity=_severity(rule, res), confidence="medium",
                    location=Location(uri, region.get("startLine", 0), region.get("endLine", 0),
                                      (region.get("snippet", {}) or {}).get("text", "")[:300]),
                    message=res.get("message", {}).get("text", ""),
                    flow=_flow(res)))
        return out


def _flow(res: dict) -> dict:
    from .codeql import flows_from_sarif
    return flows_from_sarif(res)
