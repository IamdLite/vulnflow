"""Semgrep adapter: our own rules (rules/) plus any registry/local configs."""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, Location, Severity
from .base import Adapter, norm_cwe, read_snippet, relpath, run_tool

RULES = Path(__file__).resolve().parents[1] / "data" / "rules"
_SEV = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


class SemgrepAdapter(Adapter):
    name = "semgrep"
    binary = "semgrep"

    def __init__(self, configs: list[str] | None = None):
        self.configs = []
        for c in configs or [str(RULES)]:
            # our rules folder also holds the CodeQL pack: pass the rule files, not the folder, because
            # Semgrep rejects the whole configuration when one YAML file in it is not a rule file
            self.configs += [str(p) for p in sorted(RULES.glob("*.yml"))] if Path(c) == RULES else [c]

    def execute(self, root: Path, out_dir: Path) -> str:
        cmd = ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
               "--exclude", "tests", "--exclude", ".venv", "--exclude", "node_modules"]
        for c in self.configs:
            cmd += ["--config", c]
        return run_tool(cmd + [str(root)])

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        data = json.loads(raw or "{}")
        out = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            sev = meta.get("vulnflow_severity")
            rel = relpath(r["path"], root)
            snippet = extra.get("lines", "").strip()
            if not snippet or snippet == "requires login":
                snippet = read_snippet(root, rel, r["start"]["line"], r["end"]["line"])
            out.append(Finding(
                target=target, rule_id=r["check_id"].split(".")[-1], tool=self.name,
                title=meta.get("title") or extra.get("message", "").split(".")[0][:90],
                cwe=norm_cwe(meta.get("cwe")),
                severity=Severity(sev) if sev else _SEV.get(extra.get("severity"), Severity.MEDIUM),
                confidence=str(meta.get("confidence", "medium")).lower(),
                location=Location(rel, r["start"]["line"], r["end"]["line"], snippet[:300]),
                message=extra.get("message", "")))
        return out
