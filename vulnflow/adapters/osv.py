"""Software-composition analysis via the OSV database (osv.dev) or pip-audit.

Dependency findings are *known* vulnerabilities by definition: they help prioritise a
target and are filtered out of the "new discovery" queue by normalize.py.
Only package names and versions are sent to OSV; no source code leaves the machine.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
import re
import shutil
import tomllib
from pathlib import Path

import requests

from ..models import Finding, Location, Severity, TriageStatus
from .base import Adapter, run_tool

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
_PIN = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([A-Za-z0-9_.\-+]+)")


def pinned_dependencies(root: Path) -> list[tuple[str, str, str, int]]:
    """(name, version, file, line) for every exactly pinned dependency."""
    deps = []
    for req in sorted(root.glob("requirements*.txt")):
        for no, line in enumerate(req.read_text(errors="ignore").splitlines(), 1):
            m = _PIN.match(line.split("#")[0])
            if m:
                deps.append((m.group(1).split("[")[0].lower(), m.group(2), req.name, no))
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            spec = tomllib.loads(pyproject.read_text()).get("project", {}).get("dependencies", [])
        except tomllib.TOMLDecodeError:
            spec = []
        for item in spec:
            m = _PIN.match(item)
            if m:
                deps.append((m.group(1).split("[")[0].lower(), m.group(2), "pyproject.toml", 0))
    return deps


def _severity(vuln: dict) -> Severity:
    text = json.dumps(vuln.get("database_specific", {})).lower()
    for level in ("critical", "high", "moderate", "medium", "low"):
        if level in text:
            return Severity.MEDIUM if level == "moderate" else Severity(level)
    return Severity.MEDIUM


class OsvAdapter(Adapter):
    name = "osv"

    def __init__(self, session: requests.Session | None = None, timeout: int = 30):
        if session is None:
            from requests.adapters import HTTPAdapter, Retry
            session = requests.Session()
            session.mount("https://", HTTPAdapter(max_retries=Retry(total=4, backoff_factor=1,
                                                                    status_forcelist=(429, 500, 502, 503, 504))))
        self.http = session
        self.timeout = timeout
        self._deps: list = []

    def execute(self, root: Path, out_dir: Path) -> str:
        self._deps = pinned_dependencies(root)
        if not self._deps:
            return json.dumps({"results": [], "vulns": {}})
        queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v, _, _ in self._deps]
        resp = self.http.post(OSV_BATCH, json={"queries": queries}, timeout=self.timeout)
        resp.raise_for_status()
        results = resp.json().get("results", [])
        ids = sorted({v["id"] for r in results for v in (r.get("vulns") or [])})

        def fetch(vid):
            d = self.http.get(OSV_VULN.format(vid), timeout=self.timeout)
            return vid, (d.json() if d.ok else {"id": vid})

        with ThreadPoolExecutor(max_workers=8) as pool:
            details = dict(pool.map(fetch, ids))
        return json.dumps({"deps": self._deps, "results": results, "vulns": details})

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        data = json.loads(raw)
        out = []
        for (name, version, file, line), res in zip(data.get("deps", []), data.get("results", [])):
            for ref in res.get("vulns", []) or []:
                v = data["vulns"].get(ref["id"], {})
                aliases = sorted({ref["id"], *v.get("aliases", [])})
                cwes = (v.get("database_specific", {}) or {}).get("cwe_ids", [])
                out.append(Finding(
                    target=target, rule_id=ref["id"], tool=self.name,
                    title=f"{name} {version}: {v.get('summary', ref['id'])}"[:120], cwe=cwes,
                    severity=_severity(v), confidence="high",
                    location=Location(file, line, line, f"{name}=={version}"),
                    message=v.get("details", "")[:600], status=TriageStatus.KNOWN,
                    known_ids=aliases, package=f"{name}@{version}"))
        return out


class PipAuditAdapter(Adapter):
    """Used instead of OsvAdapter when pip-audit is installed (same data source)."""
    name = "pip-audit"
    binary = "pip-audit"

    def execute(self, root: Path, out_dir: Path) -> str:
        reqs = sorted(root.glob("requirements*.txt"))
        if not reqs:
            return json.dumps({"dependencies": []})
        return run_tool(["pip-audit", "-r", str(reqs[0]), "-f", "json", "--no-deps",
                         "--disable-pip"], ok_codes=(0, 1))

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        data = json.loads(raw)
        out = []
        for dep in data.get("dependencies", []):
            for v in dep.get("vulns", []):
                out.append(Finding(
                    target=target, rule_id=v["id"], tool=self.name,
                    title=f"{dep['name']} {dep['version']}: {v['id']}", cwe=[], severity=Severity.MEDIUM,
                    confidence="high", location=Location("requirements.txt", 0, 0, f"{dep['name']}=={dep['version']}"),
                    message=v.get("description", "")[:600], status=TriageStatus.KNOWN,
                    known_ids=sorted({v["id"], *v.get("aliases", [])}), package=f"{dep['name']}@{dep['version']}"))
        return out


def sca_adapter() -> Adapter:
    return PipAuditAdapter() if shutil.which("pip-audit") else OsvAdapter()
