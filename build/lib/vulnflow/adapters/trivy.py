"""Trivy adapter (Aqua): dependencies, secrets and IaC misconfiguration in one pass."""
from __future__ import annotations

import json
import time
from pathlib import Path

from .. import tools
from ..models import Finding, Location, Severity, TriageStatus
from .base import Adapter

DB_MIRROR = "mirror.gcr.io/aquasec/trivy-db:2"     # Google mirror: much faster than ghcr.io on slow links
_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
        "UNKNOWN": Severity.INFO}


class TrivyAdapter(Adapter):
    name = "trivy"

    def execute(self, root: Path, out_dir: Path) -> str:
        cache = tools.CACHE / "trivy"
        cache.mkdir(parents=True, exist_ok=True)
        fresh = (cache / "db" / "trivy.db").is_file() and \
            time.time() - (cache / "db" / "trivy.db").stat().st_mtime < 3 * 86400
        args = ["fs", "--quiet", "--scanners", "vuln,secret,misconfig", "--format", "json", "--cache-dir", "/cache",
                "--db-repository", DB_MIRROR, "--skip-check-update", "-o", "/out/trivy.json", "/src"]
        if fresh:                       # DB cached: run fully offline
            args.insert(1, "--skip-db-update")
        inv = tools.Invocation(args, mounts=[tools.Mount(root, "/src"), tools.Mount(out_dir, "/out", False),
                                             tools.Mount(cache, "/cache", False)], network=not fresh, ok_codes=(0,), timeout=3600)
        tools.run(self.spec, inv)
        return (out_dir / "trivy.json").read_text()

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        out = []
        for res in json.loads(raw or "{}").get("Results", []) or []:
            path = tools.strip_mount(res["Target"]).removeprefix(str(root.resolve()) + "/")
            for v in res.get("Vulnerabilities") or []:
                out.append(Finding(
                    target=target, rule_id=v["VulnerabilityID"], tool=self.name,
                    title=f"{v['PkgName']} {v['InstalledVersion']}: {v.get('Title') or v['VulnerabilityID']}"[:120],
                    cwe=v.get("CweIDs") or [], severity=_SEV.get(v.get("Severity"), Severity.MEDIUM),
                    confidence="high", location=Location(path, 0, 0, f"{v['PkgName']}=={v['InstalledVersion']}"),
                    message=(v.get("Description") or "")[:600] + (f" Fixed in {v['FixedVersion']}." if v.get(
                        "FixedVersion") else ""), status=TriageStatus.KNOWN,
                    known_ids=sorted({v["VulnerabilityID"], *v.get("VendorIDs", [])}),
                    package=f"{v['PkgName'].lower()}@{v['InstalledVersion']}", category="dependency"))
            for s in res.get("Secrets") or []:
                out.append(Finding(
                    target=target, rule_id=s["RuleID"], tool=self.name, title=f"Hard-coded secret ({s['Title']})",
                    cwe=["CWE-798"], severity=_SEV.get(s.get("Severity"), Severity.HIGH), confidence="medium",
                    location=Location(path, s.get("StartLine", 0), s.get("EndLine", 0), s.get("Match", "")[:200]),
                    message=s.get("Title", ""), category="secret"))
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") == "PASS":
                    continue
                line = (m.get("CauseMetadata") or {}).get("StartLine") or 0
                out.append(Finding(
                    target=target, rule_id=m.get("AVDID") or m.get("ID", "?"), tool=self.name, title=m.get("Title", ""),
                    cwe=[], severity=_SEV.get(m.get("Severity"), Severity.LOW), confidence="high",
                    location=Location(path, line, line), message=m.get("Message", "") + " " + m.get("Resolution", ""),
                    category="config"))
        return out
