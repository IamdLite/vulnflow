"""Certain mode: findings that come with an input that reaches the sink past every check on the path.

``vulnflow hunt -t certain`` (or ``vulnflow certain``) runs an under-approximate symbolic execution of the
target's Python code (engine.py) with Z3. Unlike the other analysers it does not report what *might* be
dangerous: each finding carries a witness -- concrete values for the attacker-controlled inputs that satisfy
every condition on the path (validators, regular expressions, replace() sanitisers, prefix checks) and still
reach the sink in a dangerous form. Code it cannot model makes it silent, never noisy.

The target's code is parsed, never imported or run. Z3 (``pip install vulnflow[certain]``) is required.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from ..models import Finding, Location, Severity


def available() -> bool:
    try:
        import z3  # noqa: F401
    except ImportError:
        return False
    return True


def _confidence(srcs: list[str]) -> str:
    if any(s.startswith(("request:", "archive:", "decoded(request", "decoded(archive")) for s in srcs):
        return "high"
    return "medium"


def scan(target: str, root: Path, budget_s: float = 4.0, stats: dict | None = None, total_s: float = 300.0,
         focus: dict[str, set[str]] | None = None) -> list[Finding]:
    """Certain findings for the Python code under root. ``focus`` (rel -> function names) limits the analysis to
    those functions and their direct callers (patch verification)."""
    from .engine import Engine, Project
    t0 = time.perf_counter()
    eng = Engine(Project(root), budget_s=budget_s, focus=focus)
    reports = eng.run(total_s)
    lines_cache: dict[str, list[str]] = {}
    out = []
    for r in reports:
        if r.rel not in lines_cache:
            try:
                lines_cache[r.rel] = (root / r.rel).read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                lines_cache[r.rel] = []
        lines = lines_cache[r.rel]
        snippet = lines[r.line - 1].strip()[:300] if 0 < r.line <= len(lines) else ""
        wit = ", ".join(f"{k.split(':', 1)[-1]} = {v!r}" for k, v in r.witness.items()) or "any value"
        guard = f"past {r.checks} check{'s' if r.checks != 1 else ''} on the input" if r.checks else "with no check on the path"
        via = f" (entered through {r.entry})" if r.entry and r.entry.split(".")[-1] != r.func else ""
        msg = (f"Proven reachable{via}: {r.detail} receives attacker data {guard}. Witness: {wit}."
               + (f" Assumes: {'; '.join(r.assume[:3])}." if r.assume else ""))
        out.append(Finding(
            target=target, rule_id=f"certain/{r.sink.cls}", tool="certain", title=r.sink.title, cwe=[r.sink.cwe],
            severity=Severity(r.sink.severity), confidence=_confidence(r.sources),
            location=Location(r.rel, r.line, r.line, snippet), message=msg, category="sink",
            signals=["certain", f"certain-source:{(r.sources[0].split(':')[0] if r.sources else 'param')}"]
            + (["certain-guarded"] if r.checks else []),
            flow={"confidence": "high", "kind": "certain", "entry": r.entry, "entry_rel": r.entry_rel,
                  "entry_lines": list(r.entry_lines), "function": r.func, "sources": r.sources,
                  "witness": r.witness, "environment": r.env, "assumptions": r.assume, "checks": r.checks,
                  "trace": r.trace}))
    if stats is not None:
        stats.update(eng.stats)
        stats["stops"] = eng.stops
        stats["seconds"] = round(time.perf_counter() - t0, 1)
    return out


class CertainAdapter:
    """hunt adapter (kept import-light: z3 is loaded only when the tool runs)."""
    name = "certain"
    category = "sink"

    def __new__(cls, *a, **kw):
        from ..adapters.base import Adapter, AdapterResult

        class _Certain(Adapter):
            name = "certain"
            category = "sink"

            def available(self) -> bool:
                return available()

            def unavailable_reason(self) -> str:
                return "z3-solver is not installed (pip install 'vulnflow[certain]')"

            def execute(self, root: Path, out_dir: Path) -> str:
                self.stats: dict = {}
                return json.dumps([f.to_dict() for f in scan("", root, stats=self.stats)])

            def run(self, target: str, root: Path, out_dir: Path) -> AdapterResult:
                res = super().run(target, root, out_dir)
                st = getattr(self, "stats", {})
                if st:
                    res.note = (f"{st.get('functions', 0)} functions, {st.get('solver_calls', 0)} solver calls, "
                                f"{st.get('stopped', 0)} paths stopped at unmodelled checks")
                return res

            def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
                out = []
                for d in json.loads(raw or "[]"):
                    f = Finding.from_dict(d)
                    f.target = target
                    out.append(f)
                return out
        return _Certain()
