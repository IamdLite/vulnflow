"""osv-scanner adapter (Google): known vulnerabilities in every lockfile, grouped by alias."""
from __future__ import annotations

import json
from pathlib import Path

from .. import tools
from ..models import Finding, Location, Severity, TriageStatus
from .base import Adapter

_SEV = [(9.0, Severity.CRITICAL), (7.0, Severity.HIGH), (4.0, Severity.MEDIUM), (0.1, Severity.LOW)]


def _sev(score: str | None, label: str | None) -> Severity:
    try:
        s = float(score or "")
        return next(sev for lim, sev in _SEV if s >= lim)
    except (ValueError, StopIteration):
        pass
    return {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM,
            "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get((label or "").upper(), Severity.MEDIUM)


class OsvScannerAdapter(Adapter):
    name = "osv-scanner"
    category = "dependency"

    def execute(self, root: Path, out_dir: Path) -> str:
        inv = tools.Invocation(["--format", "json", "-r", "/src"], mounts=[tools.Mount(root, "/src")],
                               network=True, ok_codes=(0, 1, 128))
        try:
            return tools.run(self.spec, inv).stdout
        except RuntimeError:          # 129+: the OSV.dev query failed (network); one retry before giving up
            return tools.run(self.spec, inv).stdout

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        data = json.loads(raw or "{}")
        out = []
        for res in data.get("results", []):
            path = tools.strip_mount(res["source"]["path"]).removeprefix(str(root.resolve()) + "/")
            for pkg in res.get("packages", []):
                p = pkg["package"]
                if not p.get("name"):     # a git source: the target's own commit, reported by `vulnflow known`
                    continue
                vulns = {v["id"]: v for v in pkg.get("vulnerabilities", [])}
                for group in pkg.get("groups", []) or [{"ids": [i]} for i in vulns]:
                    members = [vulns[i] for i in group["ids"] if i in vulns]
                    if not members:
                        continue
                    v = members[0]
                    aliases = sorted(set(group.get("aliases", [])) | {i for m in members for i in [m["id"],
                                                                                                    *m.get("aliases", [])]})
                    cwes = sorted({c for m in members for c in (m.get("database_specific") or {}).get("cwe_ids", [])})
                    label = (v.get("database_specific") or {}).get("severity")
                    out.append(Finding(
                        target=target, rule_id=v["id"], tool=self.name,
                        title=f"{p['name']} {p['version']}: {v.get('summary') or v['id']}"[:120], cwe=cwes,
                        severity=_sev(group.get("max_severity"), label), confidence="high",
                        location=Location(path, 0, 0, f"{p['name']}=={p['version']}"),
                        message=(v.get("details") or "")[:600], status=TriageStatus.KNOWN,
                        known_ids=aliases, package=f"{p['name'].lower()}@{p['version']}"))
        return out
