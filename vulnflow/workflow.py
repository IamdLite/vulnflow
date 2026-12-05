"""The investigation workflow behind both the CLI and the explorer:

    triage -> PoC (canary, reviewed by a human) -> sandboxed verification -> advisory -> disclosure case

Every step re-checks the scope file and is written to the audit log; the explorer and the
plain commands call exactly the same functions, so the guard rails cannot be bypassed by the UI.
"""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

from . import advisory, cvss_util, disclosure, sandbox, triage, verify
from .models import Finding, TriageStatus, Verification
from .scope import Scope
from .store import Store


class Workspace:
    """Scope file + project store (``.vulnflow/`` next to the scope file)."""

    def __init__(self, scope_path: str | Path = "scope.yml"):
        self.scope_path = Path(scope_path).resolve()
        self.home = self.scope_path.parent / ".vulnflow"
        self._scope: Scope | None = None
        self._store: Store | None = None

    @property
    def scope(self) -> Scope:
        if self._scope is None:
            self._scope = Scope.load(self.scope_path)
            self._scope.audit_log = self.home / "audit.log"
        return self._scope

    def reload_scope(self) -> Scope:
        self._scope = None
        return self.scope

    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = Store(self.home / "vulnflow.db")
        return self._store

    def root(self, target: str, action: str) -> Path:
        return Path(self.scope.require(target, action).source)

    # ------------------------------------------------------------------ steps
    def set_status(self, f: Finding, status: str) -> Finding:
        self.scope.require(f.target, "triage")
        self.store.save(triage.set_status(f, status))
        self.scope.audit("triage", f.target, finding=f.id, status=status)
        return f

    def note(self, f: Finding, text: str) -> Finding:
        self.scope.require(f.target, "note")
        f.notes.append(text)
        self.store.save(f)
        return f

    def poc_path(self, f: Finding) -> Path:
        return self.home / "pocs" / f"poc_{f.id}.py"

    def poc(self, f: Finding) -> Path:
        return verify.generate_poc(f, self.root(f.target, "generate-poc"), self.home / "pocs")

    def image(self, target: str, source: Path) -> str:
        if not sandbox.docker_available():
            raise RuntimeError("docker is required for sandboxed verification")
        tag = sandbox.build_image(target, source)
        self.scope.audit("sandbox-image", target, image=tag)
        return tag

    def verify(self, f: Finding, poc: Path | None = None, runs: int = 3, against: str = "") -> tuple[Verification, str]:
        source = self.root(f.target, "verify")
        if against:
            source = self.root(against, "verify-against")
        poc = poc or self.poc_path(f)
        if not poc.is_file():
            raise LookupError(f"no PoC at {poc}; generate and review one first")
        image = self.image(against or f.target, source)
        v = verify.verify(f, poc, image, runs=runs)
        self.scope.audit("verify", f.target, finding=f.id, image=image, reproduced=v.reproduced,
                         successes=v.successes, runs=v.runs, against=against or f.target)
        self.store.add_verification(v)
        if not against:
            self.store.save(verify.apply(f, v))
        return v, image

    def recheck_known(self, findings: list[Finding], root: Path) -> list[str]:
        """Last check before an advisory: is the bug already published? Fresh OSV.dev + GitHub lookup.

        Refuses (PermissionError) on a "known" match, returns warnings for variants/related CVEs and
        when the lookup is impossible (offline): the researcher must then check by hand.
        """
        from . import known as kn
        target = findings[0].target
        if os.environ.get("VULNFLOW_OFFLINE", "").lower() in ("1", "true", "yes"):
            self.scope.audit("advisory-recheck", target, done=False, reason="offline")
            return ["offline: published advisories NOT re-checked; search OSV.dev/GitHub by hand before disclosing"]
        try:
            rep = kn.lookup(target, root, fresh=True)
        except Exception as exc:  # network trouble must not hide that the check did not happen
            self.scope.audit("advisory-recheck", target, done=False, reason=type(exc).__name__)
            return [f"published advisories NOT re-checked ({type(exc).__name__}); check OSV.dev/GitHub by hand"]
        kn.save(rep, self.home)
        matches = kn.match(findings, rep, root)
        self.scope.audit("advisory-recheck", target, done=True, advisories=len(rep.advisories),
                         matches=[f"{m.finding[:10]}:{m.verdict}:{m.advisory}" for m in matches])
        known = [m for m in matches if m.verdict == "known"]
        if known:
            kn.apply(findings, matches, rep)
            for f in findings:
                self.store.save(f)
            m = known[0]
            raise PermissionError(f"refusing: finding {m.finding[:10]} is already published as {m.advisory} "
                                  f"({'; '.join(m.reasons)}). Marked KNOWN.")
        warn = [f"{m.verdict}: {m.finding[:10]} vs {m.advisory}: {'; '.join(m.reasons)}" for m in matches]
        warn += [f"lookup: {e}" for e in rep.errors]
        return warn

    def advisory(self, findings: list[Finding], vector: str | None = None, fixed: str | None = None,
                 unverified: bool = False) -> dict:
        root = self.root(findings[0].target, "advisory")
        if any(f.status == TriageStatus.KNOWN for f in findings):
            raise PermissionError("refusing: at least one finding is already public (KNOWN)")
        if not unverified and any(f.status != TriageStatus.VERIFIED for f in findings):
            raise PermissionError("refusing: findings must be verified first (or pass --unverified)")
        warnings = self.recheck_known(findings, root)
        vs = self.store.verifications(findings[0].id)
        ver = next((v for v in reversed(vs) if v["reproduced"]), None)
        record = advisory.build_osv(findings, root, vector=vector, fixed=fixed,
                                    credits=[self.scope.researcher], verification=ver)
        advisory.validate(record)
        poc = Path(ver["poc"]).read_text() if ver and Path(ver["poc"]).is_file() else ""
        md = advisory.render_markdown(record, findings, poc, ver)
        out = self.home / "advisories"
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{record['id']}.json").write_text(json.dumps(record, indent=2))
        (out / f"{record['id']}.md").write_text(md)
        self.scope.audit("advisory", findings[0].target, advisory=record["id"])
        sc = cvss_util.score(record["severity"][0]["score"])
        return {"id": record["id"], "cvss": sc, "json": out / f"{record['id']}.json", "md": out / f"{record['id']}.md",
                "warnings": warnings}

    def open_case(self, advisory_id: str) -> dict:
        adv = json.loads((self.home / "advisories" / f"{advisory_id}.json").read_text())
        fid = adv["database_specific"]["vulnflow_findings"]
        target = self.store.get(fid[0]).target
        contacts = disclosure.discover_contacts(self.root(target, "case-open"))
        case = disclosure.new_case(f"CASE-{adv['id']}", target, adv["id"], fid, contacts)
        self.store.put_case(case["id"], case)
        return case

    def move_case(self, case_id: str, state: str, note: str = "", on: date | None = None, cve: str | None = None) -> dict:
        case = self.store.get_case(case_id)
        try:
            disclosure.transition(case, state, note, on=on, cve=cve)
        except disclosure.TransitionError as exc:
            self.scope.audit("case-transition", case["target"], allowed=False, case=case["id"], state=state,
                             reason=str(exc))
            raise
        self.store.put_case(case["id"], case)
        self.scope.audit("case-transition", case["target"], case=case["id"], state=state)
        return case

    def draft(self, case_id: str) -> tuple[Path, str]:
        case = self.store.get_case(case_id)
        md = (self.home / "advisories" / f"{case['advisory']}.md").read_text()
        msg = disclosure.draft_email(case, md, self.scope.researcher)
        outbox = self.home / "outbox"
        outbox.mkdir(parents=True, exist_ok=True)
        path = outbox / f"{case['id']}.eml"
        path.write_bytes(bytes(msg))
        self.scope.audit("case-draft", case["target"], case=case["id"])
        return path, msg["To"]

    def next_step(self, f: Finding) -> str:
        """What the researcher should do next with this finding."""
        if f.status == TriageStatus.KNOWN:
            return "already public: upgrade advice only, not a new CVE"
        if f.status == TriageStatus.FALSE_POSITIVE:
            return "marked false positive"
        if f.status == TriageStatus.NEW:
            return f"read the flow and the code, then `vulnflow triage {f.id[:10]} confirmed` (or false_positive)  [explorer: c / x]"
        if f.status == TriageStatus.CONFIRMED:
            return (f"review {self.poc_path(f).name}, then `vulnflow verify {f.id[:10]}`  [explorer: v]"
                    if self.poc_path(f).is_file() else f"`vulnflow poc {f.id[:10]}` for a canary PoC  [explorer: p]")
        if f.status == TriageStatus.NOT_REPRODUCED:
            return "PoC did not reproduce: adjust it or mark false positive"
        if f.status == TriageStatus.VERIFIED:
            adv = self.home / "advisories"
            if adv.is_dir() and any(f.id in p.read_text() for p in adv.glob("*.json")):
                return "advisory written: open a disclosure case (vulnflow case open <advisory>)"
            return f"`vulnflow advisory {f.id[:10]}`  [explorer: a]"
        return ""


def gh_token_present() -> bool:
    return bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
