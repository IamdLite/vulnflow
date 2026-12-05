"""Bandit adapter (PyCQA): Python AST security linter."""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, Location, Severity
from .base import Adapter, norm_cwe, relpath, run_tool


class BanditAdapter(Adapter):
    name = "bandit"
    binary = "bandit"

    def execute(self, root: Path, out_dir: Path) -> str:
        return run_tool(["bandit", "-r", str(root), "-f", "json", "-q",
                         "-x", ",".join(str(root / d) for d in ("tests", ".venv", "node_modules"))],
                        timeout=300)        # one pathological file can keep Bandit busy for an hour

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        data = json.loads(raw or "{}")
        out = []
        for r in data.get("results", []):
            out.append(Finding(
                target=target, rule_id=r["test_id"], tool=self.name, title=_title(r),
                cwe=norm_cwe(r.get("issue_cwe")),
                severity=Severity(r["issue_severity"].lower()) if r["issue_severity"].lower() in
                {"high", "medium", "low"} else Severity.LOW,
                confidence=r["issue_confidence"].lower(),
                location=Location(relpath(r["filename"], root), r["line_number"],
                                  (r.get("line_range") or [r["line_number"]])[-1], r.get("code", "").strip()[:300]),
                message=r["issue_text"]))
        return out


def _title(r: dict) -> str:
    """Bandit names all its call blacklists 'blacklist'; the issue text says what is wrong."""
    if r["test_name"] == "blacklist":
        return r["issue_text"].split(" - ")[0].split(".")[0][:100]
    return r["test_name"].replace("_", " ")
