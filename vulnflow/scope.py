"""Scope guard: the ethical and legal boundary of every VulnFlow run.

VulnFlow analyses *source code* that the researcher is allowed to analyse. A run is
refused unless `scope.yml` (1) accepts the coordinated-disclosure policy, (2) lists
the target explicitly, and (3) the target is source code rather than a running
service. Every decision is appended to the audit log.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import utcnow

POLICY_ID = "vulnflow-cvd-1.0"
# Anything that looks like a live service endpoint rather than a code repository.
_SERVICE = re.compile(r"^(https?://(?!github\.com/|gitlab\.com/|codeberg\.org/|bitbucket\.org/)"
                      r"|tcp://|udp://|ssh://(?!git@)|\d{1,3}(\.\d{1,3}){3}(:\d+)?$)", re.I)
_REPO = re.compile(r"^(https://(github\.com|gitlab\.com|codeberg\.org|bitbucket\.org)/[\w.-]+/[\w.-]+?(\.git)?/?$"
                   r"|git@[\w.-]+:[\w./-]+\.git)$")


class ScopeError(PermissionError):
    """Raised when an action is outside the authorised scope."""


@dataclass
class ScopeEntry:
    name: str
    source: str
    commit: str = ""
    notes: str = ""


@dataclass
class Scope:
    researcher: str
    policy_accepted: str
    targets: dict[str, ScopeEntry] = field(default_factory=dict)
    sandbox_network: bool = False
    audit_log: Path = Path(".vulnflow/audit.log")

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        path = Path(path)
        if not path.is_file():
            raise ScopeError(f"no scope file at {path}; create one with `vulnflow init`")
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if raw.get("policy_accepted") != POLICY_ID:
            raise ScopeError(f"scope file must contain `policy_accepted: {POLICY_ID}` "
                             "(read ETHICS.md: source-code only, sandboxed proofs, coordinated disclosure)")
        if not raw.get("researcher"):
            raise ScopeError("scope file must name the responsible researcher")
        targets = {}
        base = path.parent
        for item in raw.get("targets", []):
            entry = ScopeEntry(**item)
            if _SERVICE.match(entry.source):
                raise ScopeError(f"target {entry.name!r} looks like a running service ({entry.source}); "
                                 "VulnFlow only analyses source code")
            if not _REPO.match(entry.source):
                local = (base / entry.source).resolve()
                if not local.is_dir():
                    raise ScopeError(f"target {entry.name!r}: {entry.source} is neither a local directory "
                                     "nor a public git repository URL")
                entry.source = str(local)
            targets[entry.name] = entry
        if raw.get("sandbox", {}).get("network", False):
            raise ScopeError("sandbox.network must be false: proofs of concept never get network access")
        audit = Path(raw.get("audit_log", base / ".vulnflow" / "audit.log"))
        return cls(raw["researcher"], raw["policy_accepted"], targets, False, audit)

    def require(self, target: str, action: str) -> ScopeEntry:
        """Return the scope entry for `target` or raise ScopeError; always audited."""
        entry = self.targets.get(target)
        self.audit(action, target, allowed=entry is not None)
        if entry is None:
            raise ScopeError(f"target {target!r} is not listed in the scope file; refusing to {action}")
        return entry

    def audit(self, action: str, target: str, allowed: bool = True, **details) -> None:
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        record = {"at": utcnow(), "researcher": self.researcher, "action": action,
                  "target": target, "allowed": allowed, **details}
        with open(self.audit_log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


SCOPE_TEMPLATE = f"""# VulnFlow scope file -- read ETHICS.md before editing.
researcher: "Your Name <you@example.org>"
# By setting this value you confirm: you only analyse source code you may analyse,
# you never attack running third-party services, proofs of concept stay in the
# sandbox, and you follow coordinated disclosure with the maintainers.
policy_accepted: {POLICY_ID}
sandbox:
  network: false
targets:
  - name: tinyarchive
    source: labs/tinyarchive/v1.0
    notes: intentionally vulnerable lab target
"""
_LAB = "labs/tinyarchive/v1.0"


def scope_template(folder: Path) -> str:
    """The scope file `init` writes: the lab target only where it exists (a checkout of the repository); after a
    pip install it would make every command fail, so the target list starts with a commented example instead."""
    if (folder / _LAB).is_dir():
        return SCOPE_TEMPLATE
    head = SCOPE_TEMPLATE[:SCOPE_TEMPLATE.index("targets:\n")]
    return head + ("targets: []\n"
                   "# add the code you may analyse, for example:\n"
                   "# targets:\n"
                   "#   - {name: myapp, source: ./myapp}                       # a local directory\n"
                   "#   - {name: lib, source: https://github.com/owner/lib}   # a public git repository\n")
