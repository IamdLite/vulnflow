"""SonarQube adapter: runs sonar-scanner against a SonarQube server, then reads issues and
security hotspots through the Web API (``/api/issues/search``, ``/api/hotspots/search``).

One-time setup (``vulnflow tools setup sonarqube``) replaces the default admin password of a
fresh local server and stores a user token in ``~/.cache/vulnflow/sonarqube.json`` (mode 0600).
``SONAR_HOST_URL`` / ``SONAR_TOKEN`` override the stored values.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import time
from pathlib import Path

import requests

from .. import tools
from ..models import Finding, Location, Severity
from .base import Adapter

CONFIG = tools.CACHE / "sonarqube.json"
_ISSUE_SEV = {"BLOCKER": Severity.CRITICAL, "CRITICAL": Severity.HIGH, "MAJOR": Severity.MEDIUM,
              "MINOR": Severity.LOW, "INFO": Severity.INFO, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
              "LOW": Severity.LOW}
_CWE = re.compile(r"cwe[:\-/ ]?(\d+)", re.I)
# CWEs SonarQube attaches to maintainability rules (dead stores, unused code, ...): not security findings
QUALITY_CWES = {"CWE-563", "CWE-561", "CWE-570", "CWE-571", "CWE-398", "CWE-1164", "CWE-710", "CWE-484"}


def config() -> dict:
    cfg = json.loads(CONFIG.read_text()) if CONFIG.is_file() else {}
    cfg["url"] = os.environ.get("SONAR_HOST_URL", cfg.get("url", "http://127.0.0.1:9000")).rstrip("/")
    cfg["token"] = os.environ.get("SONAR_TOKEN", cfg.get("token", ""))
    return cfg


def server_up(url: str) -> bool:
    try:
        return requests.get(f"{url}/api/system/status", timeout=5).json().get("status") == "UP"
    except (requests.RequestException, ValueError):
        return False


def setup(url: str = "http://127.0.0.1:9000", wait: int = 300) -> dict:
    """Secure a fresh local server (admin/admin) and create a VulnFlow token."""
    deadline = time.time() + wait
    while not server_up(url):
        if time.time() > deadline:
            raise RuntimeError(f"SonarQube at {url} is not UP")
        time.sleep(5)
    http = requests.Session()
    password = os.environ.get("SONAR_ADMIN_PASSWORD", "admin")
    ok = http.post(f"{url}/api/authentication/validate", auth=("admin", password), timeout=10).json().get("valid")
    if password == "admin":  # noqa: S105 -- factory default of the local lab server
        if not ok:
            raise RuntimeError("default admin password already changed: set SONAR_ADMIN_PASSWORD")
        # SonarQube policy: >= 12 chars with upper, lower, digit and special character
        new = "Vf-9a" + secrets.token_hex(12) + "!Q"
        r = http.post(f"{url}/api/users/change_password", auth=("admin", "admin"),
                      data={"login": "admin", "previousPassword": "admin", "password": new}, timeout=10)
        if r.status_code != 204:
            raise RuntimeError(f"could not change the default admin password: HTTP {r.status_code} {r.text[:200]}")
        password = new
        _save({"url": url, "admin_password": password})       # persist before anything else can fail
    for attempt in range(6):        # a fresh password can take a moment to be accepted
        r = http.post(f"{url}/api/user_tokens/generate", auth=("admin", password),
                      data={"name": f"vulnflow-{int(time.time())}-{attempt}"}, timeout=10)
        if r.status_code != 401:
            break
        time.sleep(3)
    r.raise_for_status()
    cfg = {"url": url, "token": r.json()["token"], "admin_password": password}
    _save(cfg)
    return cfg


def _save(cfg: dict) -> None:
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.touch(mode=0o600, exist_ok=True)
    CONFIG.chmod(0o600)
    CONFIG.write_text(json.dumps(cfg))


class SonarQubeAdapter(Adapter):
    name = "sonarqube"

    def __init__(self, poll_timeout: int = 900):
        self.poll_timeout = poll_timeout
        self._key = ""
        self._rule_cwe: dict[str, list[str]] = {}

    def available(self) -> bool:
        cfg = config()
        return bool(cfg["token"]) and self.spec.mode() != "" and server_up(cfg["url"])

    def unavailable_reason(self) -> str:
        cfg = config()
        if not server_up(cfg["url"]):
            return "no SonarQube server (docker compose --profile sonarqube up -d)"
        if not cfg["token"]:
            return "no token (vulnflow tools setup sonarqube)"
        return "sonar-scanner not available"

    def _api(self, path: str, **params) -> dict:
        cfg = config()
        r = requests.get(f"{cfg['url']}{path}", params=params, auth=(cfg["token"], ""), timeout=30)
        r.raise_for_status()
        return r.json()

    def execute(self, root: Path, out_dir: Path) -> str:
        cfg = config()
        key = "vulnflow_" + re.sub(r"[^A-Za-z0-9_.:-]", "_", root.name)
        self._key = key
        requests.post(f"{cfg['url']}/api/projects/create", auth=(cfg["token"], ""),
                      data={"project": key, "name": root.name}, timeout=30)      # 400 if it exists: fine
        home = out_dir / "sonar-home"
        home.mkdir(exist_ok=True)
        inv = tools.Invocation(
            [f"-Dsonar.projectKey={key}", "-Dsonar.sources=.", "-Dsonar.working.directory=/out/scannerwork",
             "-Dsonar.scm.disabled=true", "-Dsonar.python.version=3",
             "-Dsonar.exclusions=**/node_modules/**,**/.venv/**,**/venv/**,**/*.min.js"],
            mounts=[tools.Mount(root, "/usr/src"), tools.Mount(out_dir, "/out", False)], network=True,
            ok_codes=(0,), timeout=3600, workdir="/usr/src",
            env={"SONAR_HOST_URL": cfg["url"], "SONAR_TOKEN": cfg["token"], "SONAR_USER_HOME": "/out/sonar-home"})
        tools.run(self.spec, inv)
        m = re.search(r"ceTaskId=(\S+)", (out_dir / "scannerwork" / "report-task.txt").read_text())
        if m is None:
            raise RuntimeError("the SonarQube scanner wrote no analysis task id (report-task.txt)")
        task = m.group(1)
        deadline = time.time() + self.poll_timeout
        while True:
            status = self._api("/api/ce/task", id=task)["task"]["status"]
            if status == "SUCCESS":
                break
            if status in ("FAILED", "CANCELED") or time.time() > deadline:
                raise RuntimeError(f"SonarQube analysis {status.lower()}")
            time.sleep(3)
        issues, hotspots, page = [], [], 1
        while True:
            data = self._api("/api/issues/search", components=key, ps=500, p=page, resolved="false")
            issues += data.get("issues", [])
            if page * 500 >= data.get("paging", data).get("total", 0):
                break
            page += 1
        page = 1
        while True:
            data = self._api("/api/hotspots/search", project=key, ps=500, p=page)
            hotspots += data.get("hotspots", [])
            if page * 500 >= data.get("paging", {}).get("total", 0):
                break
            page += 1
        rules = {i["rule"] for i in issues} | {h.get("ruleKey", "") for h in hotspots}
        for rule in filter(None, rules):
            try:
                self._rule_cwe[rule] = sorted({f"CWE-{m}" for m in _CWE.findall(json.dumps(
                    self._api("/api/rules/show", key=rule)))}, key=lambda c: int(c[4:]))
            except requests.RequestException:
                self._rule_cwe[rule] = []
        return json.dumps({"issues": issues, "hotspots": hotspots, "rule_cwe": self._rule_cwe})

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        data = json.loads(raw)
        rule_cwe = data.get("rule_cwe", {})
        out = []
        for i in data.get("issues", []):
            cwes = [c for c in rule_cwe.get(i["rule"], []) if c not in QUALITY_CWES]
            security = i.get("type") in ("VULNERABILITY", "SECURITY_HOTSPOT") or any(
                imp.get("softwareQuality") == "SECURITY" for imp in i.get("impacts", [])) or bool(cwes)
            if not security:
                continue                      # accessibility, maintainability: out of scope
            line = i.get("line") or (i.get("textRange") or {}).get("startLine", 0)
            sev = next((imp.get("severity") for imp in i.get("impacts", []) if imp.get("softwareQuality") == "SECURITY"),
                       i.get("severity"))
            out.append(Finding(
                target=target, rule_id=i["rule"], tool=self.name, title=i.get("message", i["rule"])[:120],
                cwe=cwes, severity=_ISSUE_SEV.get(sev, Severity.MEDIUM),
                confidence="high" if i.get("type") == "VULNERABILITY" else "medium",
                location=Location(i["component"].split(":", 1)[-1], line, line), message=i.get("message", ""),
                category=""))
        for h in data.get("hotspots", []):
            prob = h.get("vulnerabilityProbability", "MEDIUM")
            out.append(Finding(
                target=target, rule_id=h.get("ruleKey", "hotspot"), tool=self.name,
                title=f"Security hotspot: {h.get('message', '')}"[:120], cwe=rule_cwe.get(h.get("ruleKey", ""), []),
                severity=_ISSUE_SEV.get(prob, Severity.MEDIUM), confidence="low" if prob == "LOW" else "medium",
                location=Location(h["component"].split(":", 1)[-1], h.get("line", 0), h.get("line", 0)),
                message=f"{h.get('securityCategory', '')}: {h.get('message', '')}"))
        return out
