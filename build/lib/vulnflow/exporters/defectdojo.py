"""DefectDojo export through its REST API (POST /api/v2/import-scan/ with a SARIF file).

DefectDojo deduplicates on re-import, tracks SLA and remediation; VulnFlow does not
duplicate those vulnerability-management features.
"""
from __future__ import annotations

import json

import requests


# DefectDojo already has parsers for the raw output of the analysers VulnFlow wraps:
# uploading those files lets DefectDojo show one alert source per tool.
NATIVE_SCAN_TYPES = {"semgrep": "Semgrep JSON Report", "bandit": "Bandit Scan", "pip-audit": "pip-audit Scan"}


def import_scan(base_url: str, token: str, sarif: dict | str, product: str, engagement: str,
                session: requests.Session | None = None, reimport: bool = False, timeout: int = 60,
                scan_type: str = "SARIF", filename: str = "vulnflow.sarif") -> dict:
    http = session or requests.Session()
    content = sarif if isinstance(sarif, str) else json.dumps(sarif)
    endpoint = "reimport-scan" if reimport else "import-scan"
    resp = http.post(
        f"{base_url.rstrip('/')}/api/v2/{endpoint}/",
        headers={"Authorization": f"Token {token}"},
        data={"scan_type": scan_type, "product_name": product, "engagement_name": engagement,
              "product_type_name": "Open-source research",
              "auto_create_context": "true", "active": "true", "verified": "false",
              "minimum_severity": "Info", "close_old_findings": "false"},
        files={"file": (filename, content, "application/json")},
        timeout=timeout)
    if resp.status_code >= 300:
        raise RuntimeError(f"DefectDojo import failed: HTTP {resp.status_code} {resp.text[:400]}")
    return resp.json()
