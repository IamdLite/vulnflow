"""Gitleaks adapter: hard-coded secrets (category ``secret``)."""
from __future__ import annotations

import json
from pathlib import Path

from .. import tools
from ..models import Finding, Location, Severity
from .base import Adapter


class GitleaksAdapter(Adapter):
    name = "gitleaks"
    category = "secret"

    def execute(self, root: Path, out_dir: Path) -> str:
        inv = tools.Invocation(["dir", "/src", "-f", "json", "-r", "/out/gitleaks.json", "--no-banner",
                                "--exit-code", "0", "--log-level", "error"],
                               mounts=[tools.Mount(root, "/src"), tools.Mount(out_dir, "/out", False)])
        tools.run(self.spec, inv)
        return (out_dir / "gitleaks.json").read_text()

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        out = []
        for r in json.loads(raw or "[]"):
            path = tools.strip_mount(r["File"]).removeprefix(str(root.resolve()) + "/")
            secret = r.get("Secret", "")
            masked = (secret[:4] + "…" + secret[-2:]) if len(secret) > 8 else "…"
            out.append(Finding(
                target=target, rule_id=r["RuleID"], tool=self.name, title=f"Hard-coded secret ({r['RuleID']})",
                cwe=["CWE-798"], severity=Severity.HIGH if "private-key" in r["RuleID"] else Severity.MEDIUM,
                confidence="medium", location=Location(path, r["StartLine"], r["EndLine"],
                                                       r.get("Match", "").replace(secret, masked)[:200]),
                message=f"{r.get('Description', '')} (entropy {r.get('Entropy', 0):.1f}; value masked)"))
        return out
