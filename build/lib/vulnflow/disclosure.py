"""Coordinated vulnerability disclosure tracker (ISO/IEC 29147 / 30111 inspired).

* Contact discovery: SECURITY.md, security.txt (RFC 9116), pyproject maintainers/authors,
  repository URL -> GitHub private vulnerability reporting.
* Case state machine (models.CASE_TRANSITIONS) with a timestamped history.
* Embargo: 90 days by default from the report date; reminders at 30/14/7 days.
* Drafts only: VulnFlow writes the message to the outbox; a human sends it.
"""
from __future__ import annotations

import re
import tomllib
from datetime import date, datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

from .models import CASE_TRANSITIONS, CaseState, utcnow

EMBARGO_DAYS = 90
REMINDERS = (30, 14, 7, 0)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
_URL = re.compile(r"https?://[^\s)>\]]+")


def discover_contacts(root: Path) -> list[dict]:
    """Return candidate private channels, most preferred first."""
    found: list[dict] = []

    def add(kind, value, source, rank):
        if value and not any(c["value"] == value for c in found):
            found.append({"kind": kind, "value": value, "source": source, "rank": rank})

    for name in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        p = root / name
        if p.is_file():
            text = p.read_text(errors="ignore")
            for m in _EMAIL.finditer(text):
                add("email", m.group(0), name, 1)
            for m in _URL.finditer(text):
                url = m.group(0).rstrip(".,")
                if "security/advisories" in url or "huntr" in url or "hackerone" in url:
                    add("url", url, name, 0)
            if re.search(r"private vulnerability reporting|security advisor", text, re.I):
                add("note", "GitHub private vulnerability reporting enabled", name, 0)
    for name in (".well-known/security.txt", "security.txt"):
        p = root / name
        if p.is_file():
            for line in p.read_text(errors="ignore").splitlines():
                if line.lower().startswith("contact:"):
                    value = line.split(":", 1)[1].strip()
                    add("email" if value.startswith("mailto:") else "url", value.removeprefix("mailto:"), name, 1)
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        project = tomllib.loads(pyproject.read_text()).get("project", {})
        for person in project.get("maintainers", []) + project.get("authors", []):
            add("email", person.get("email"), "pyproject.toml", 2)
        for _label, url in project.get("urls", {}).items():
            gh = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)", url)
            if gh:
                add("url", f"https://github.com/{gh.group(1)}/{gh.group(2).removesuffix('.git')}"
                           "/security/advisories/new", "pyproject.toml", 1)
    return sorted(found, key=lambda c: c["rank"])


class TransitionError(ValueError):
    pass


def new_case(case_id: str, target: str, advisory: str, findings: list[str], contacts: list[dict]) -> dict:
    return {"id": case_id, "target": target, "advisory": advisory, "findings": findings,
            "contacts": contacts, "state": CaseState.DRAFT.value, "reported_on": None,
            "deadline": None, "cve": None, "history": [{"at": utcnow(), "state": "draft", "note": "case opened"}]}


def transition(case: dict, to: str, note: str = "", on: date | None = None, cve: str | None = None) -> dict:
    src, dst = CaseState(case["state"]), CaseState(to)
    if dst not in CASE_TRANSITIONS[src]:
        allowed = ", ".join(sorted(s.value for s in CASE_TRANSITIONS[src])) or "none (final)"
        raise TransitionError(f"cannot go from {src.value} to {dst.value}; allowed: {allowed}")
    if dst == CaseState.CVE_ASSIGNED:
        if not cve or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            raise TransitionError("cve_assigned needs a CVE id like CVE-2026-12345")
        case["cve"] = cve
    if dst == CaseState.PUBLISHED and src == CaseState.CLOSED_NO_FIX and case.get("deadline"):
        if (on or date.today()) < date.fromisoformat(case["deadline"]):
            raise TransitionError(f"embargo until {case['deadline']}: publish only after a fix or the deadline")
    if dst == CaseState.REPORTED:
        day = on or date.today()
        case["reported_on"] = day.isoformat()
        case["deadline"] = (day + timedelta(days=EMBARGO_DAYS)).isoformat()
    case["state"] = dst.value
    case["history"].append({"at": utcnow(), "state": dst.value, "note": note})
    return case


def status(case: dict, today: date | None = None) -> dict:
    today = today or date.today()
    info = {"id": case["id"], "state": case["state"], "deadline": case.get("deadline"), "days_left": None,
            "reminder": ""}
    if case.get("deadline") and case["state"] not in ("published", "closed_no_fix"):
        left = (date.fromisoformat(case["deadline"]) - today).days
        info["days_left"] = left
        if left <= 0:
            info["reminder"] = "embargo expired: agree on publication or publish the advisory"
        elif left <= REMINDERS[0]:
            info["reminder"] = f"{left} days to disclosure deadline: check fix status with maintainers"
    elif case["state"] == "draft":
        info["reminder"] = "report not sent yet"
    return info


def draft_email(case: dict, advisory_md: str, sender: str) -> EmailMessage:
    """RFC 5322 draft written to the outbox; VulnFlow never sends it."""
    contact = next((c for c in case["contacts"] if c["kind"] == "email"), None)
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = contact["value"] if contact else "UNKNOWN -- see contacts"
    msg["Subject"] = f"[SECURITY] Private vulnerability report for {case['target']} ({case['id']})"
    msg["Date"] = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    body = (f"Hello {case['target']} maintainers,\n\n"
            "We found a security issue and are reporting it privately according to your security policy.\n"
            f"We propose a disclosure date {EMBARGO_DAYS} days after this report, or earlier if a fix is released;\n"
            "please tell us if you need more time. Details follow.\n\n" + advisory_md)
    msg.set_content(body)
    return msg
