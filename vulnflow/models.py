"""Core data model shared by every pipeline stage.

A *Finding* is one weakness reported by one or more analysers at one code location.
Raw tool results are normalised into Findings (see normalize.py); a Finding can be
verified by a proof of concept (Verification) and grouped into an Advisory that is
tracked through coordinated disclosure (Case).
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


class TriageStatus(str, Enum):
    NEW = "new"                    # produced by analysers, not yet reviewed
    CONFIRMED = "confirmed"        # a human believes it is real
    FALSE_POSITIVE = "false_positive"
    KNOWN = "known"                # already public (known CVE / advisory) -> not a new discovery
    VERIFIED = "verified"          # a proof of concept reproduced it in the sandbox
    NOT_REPRODUCED = "not_reproduced"


@dataclass
class Target:
    name: str
    source: str                    # local path or git URL of the *source code*
    commit: str = ""               # pinned revision analysed
    language: str = "python"
    score: float = 0.0             # target-selection score (targets.py)
    meta: dict = field(default_factory=dict)


@dataclass
class Location:
    path: str                      # path relative to the target root
    start_line: int
    end_line: int = 0
    snippet: str = ""


@dataclass
class Finding:
    target: str
    rule_id: str                   # tool rule identifier (e.g. B602, semgrep id)
    tool: str                      # analyser that produced it
    title: str
    cwe: list[str]                 # e.g. ["CWE-78"]
    severity: Severity
    confidence: str                # high | medium | low
    location: Location
    message: str = ""
    tools: list[str] = field(default_factory=list)       # all analysers that agree (after dedup)
    rule_ids: list[str] = field(default_factory=list)
    status: TriageStatus = TriageStatus.NEW
    priority: float = 0.0
    known_ids: list[str] = field(default_factory=list)   # CVE/GHSA/PYSEC ids if already public
    package: str = ""                                     # for dependency (SCA) findings
    id: str = ""
    # --- attack-surface context (codemap.py / normalize.categorise) ---
    category: str = ""             # sink | source | entrypoint | dependency | secret | config | weakness
    flow: dict = field(default_factory=dict)              # entrypoint -> path -> source -> sink (see codemap.Flow)
    hot: bool = False              # file was touched by a past security fix of the target
    notes: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)      # facts a detector module attached (used by the ranking)
    why: list = field(default_factory=list)               # ranking: [points, reason] pairs
    suppressed: str = ""           # why it is not reported: baseline | inline[: reason] | unchanged (baseline.py)
    guarded: str = ""              # the check that already rejects the attack input (validated.py)

    def fingerprint(self) -> str:
        """Location + weakness class: two tools flagging the same CWE on the same line agree."""
        cwe = self.cwe[0] if self.cwe else "CWE-unknown"
        key = f"{self.target}|{self.location.path}|{self.location.start_line}|{cwe}|{self.package}"
        if self.package:  # dependency finding: identity is the advisory, not the line
            ids = self.known_ids or [self.rule_id]
            primary = min(ids, key=lambda i: (not i.startswith("CVE-"), i))
            key = f"{self.target}|{self.package}|{primary}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["status"] = self.status.value
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        known = cls.__dataclass_fields__
        data = {k: v for k, v in data.items() if k in known}   # tolerate older/newer stores
        data["severity"] = Severity(data["severity"])
        data["status"] = TriageStatus(data["status"])
        data["location"] = Location(**data["location"])
        return cls(**data)


@dataclass
class Verification:
    finding_id: str
    poc: str                       # path of the PoC script that was run
    image: str
    reproduced: bool
    runs: int
    successes: int
    exit_codes: list[int]
    evidence: str                  # captured stdout/stderr (truncated)
    sandbox: dict                  # the isolation settings actually applied
    poc_sha256: str
    at: str = field(default_factory=utcnow)


class CaseState(str, Enum):
    DRAFT = "draft"
    REPORTED = "reported"
    ACKNOWLEDGED = "acknowledged"
    FIX_RELEASED = "fix_released"
    CVE_REQUESTED = "cve_requested"
    CVE_ASSIGNED = "cve_assigned"
    PUBLISHED = "published"
    CLOSED_NO_FIX = "closed_no_fix"


# Allowed disclosure transitions (state machine enforced by disclosure.py)
CASE_TRANSITIONS: dict[CaseState, set[CaseState]] = {
    CaseState.DRAFT: {CaseState.REPORTED},
    CaseState.REPORTED: {CaseState.ACKNOWLEDGED, CaseState.CLOSED_NO_FIX, CaseState.FIX_RELEASED},
    CaseState.ACKNOWLEDGED: {CaseState.FIX_RELEASED, CaseState.CVE_REQUESTED, CaseState.CLOSED_NO_FIX},
    CaseState.FIX_RELEASED: {CaseState.CVE_REQUESTED, CaseState.PUBLISHED},
    CaseState.CVE_REQUESTED: {CaseState.CVE_ASSIGNED},
    CaseState.CVE_ASSIGNED: {CaseState.PUBLISHED},
    CaseState.PUBLISHED: set(),
    CaseState.CLOSED_NO_FIX: {CaseState.PUBLISHED},
}
