"""Advisory generation: an OSV-schema JSON record plus a human-readable Markdown report.

The OSV record can be submitted to the maintainers' GitHub Security Advisory (GHSA) or
to a CNA with the CVE request; the Markdown is the body of the private report.
"""
from __future__ import annotations

import json
import tomllib
from datetime import datetime, timezone
from pathlib import Path

import jsonschema
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from . import cvss_util
from .models import Finding

SCHEMA = json.loads((Path(__file__).parent / "schemas" / "osv-schema.json").read_text())
TEMPLATES = Path(__file__).parent / "templates"


def package_info(root: Path) -> dict:
    meta = {"name": root.name, "version": "", "ecosystem": "PyPI", "urls": {}}
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        project = tomllib.loads(pyproject.read_text()).get("project", {})
        meta.update(name=project.get("name", meta["name"]), version=project.get("version", ""),
                    urls=project.get("urls", {}))
    return meta


def build_osv(findings: list[Finding], root: Path, vector: str | None = None, fixed: str | None = None,
              credits: list[str] | None = None, verification: dict | None = None,
              advisory_id: str | None = None) -> dict:
    main = findings[0]
    pkg = package_info(root)
    vector = vector or cvss_util.suggest(main.cwe)
    sc = cvss_util.score(vector)
    now = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else
                                      [{"last_affected": pkg["version"]}] if pkg["version"] else [])
    cwes = sorted({c for f in findings for c in f.cwe})
    details = [main.message.strip(), "", "Affected code:"]
    details += [f"- `{f.location.path}:{f.location.start_line}` ({', '.join(f.tools)})" for f in findings]
    if verification:
        details += ["", f"Verified in an isolated sandbox: {verification['successes']}/{verification['runs']} runs "
                        "reproduced with a harmless canary."]
    record = {
        "schema_version": "1.6.0",
        "id": advisory_id or f"x_VULNFLOW-{now[:4]}-{main.id[:8]}",  # x_ = private prefix (OSV schema),
        "modified": now, "published": now,
        "aliases": [],
        "summary": f"{main.title} in {pkg['name']}"[:120],
        "details": "\n".join(details),
        "severity": [{"type": "CVSS_V3", "score": sc["vector"]}],
        "affected": [{"package": {"ecosystem": pkg["ecosystem"], "name": pkg["name"]},
                      "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
        "references": [{"type": "WEB", "url": f"https://cwe.mitre.org/data/definitions/{c.split('-')[1]}.html"}
                       for c in cwes],
        "credits": [{"name": c, "type": "FINDER"} for c in (credits or [])],
        "database_specific": {"cwe_ids": cwes, "cvss_base_score": sc["base_score"],
                              "severity": sc["severity"].upper(), "vulnflow_findings": [f.id for f in findings]},
    }
    return record


def validate(record: dict) -> None:
    jsonschema.validate(record, SCHEMA)


def render_markdown(record: dict, findings: list[Finding], poc: str = "", verification: dict | None = None) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), undefined=StrictUndefined, trim_blocks=True,  # noqa: S701 -- Markdown, not HTML
                      lstrip_blocks=True)
    return env.get_template("advisory.md.j2").render(osv=record, findings=findings, poc=poc,
                                                    verification=verification)
