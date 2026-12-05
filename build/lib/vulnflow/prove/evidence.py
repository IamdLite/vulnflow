"""What the experiments mean for the findings: evidence attached to existing findings, new findings for proofs
that no analyser reported, and the plan that decides which functions are worth an experiment."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .. import ranker
from ..models import Finding, Location
from . import PROVEN, SEVERITY, Result, collect
from .oracles import Job

ORDER = {"bypass": 5, "unguarded": 4, "reached": 3, "slow": 3, "weak": 1, "held": 0}
TITLE = {"path": "Path check bypassed or missing (experiment)", "archive": "Archive extraction writes outside its directory (experiment)",
         "redirect": "Redirect check bypassed (experiment)", "ssrf": "Internal-address check bypassed (experiment)",
         "html": "HTML sanitiser bypassed (experiment)", "quote": "Quoting function can be escaped (experiment)", "eval": "Expression evaluator reaches Python internals (experiment)",
         "load": "Untrusted data is deserialised (experiment)", "slow": "Super-linear running time (experiment)", "regex": "Regular expression with measured super-linear time (experiment)"}
SINK_TITLE = {"command": "Input reaches a shell command (experiment)", "sql": "Input reaches SQL text (experiment)", "net": "Input URL reaches an HTTP client (experiment)",
              "redirect": "Input becomes a redirect target (experiment)", "html": "Input reaches HTML unescaped (experiment)", "template": "Input becomes template source (experiment)",
              "code": "Input becomes code (experiment)", "path": "Input path leaves the base directory (experiment)", "load": "Input file is deserialised (experiment)"}


def plan(root: Path, findings: list[Finding], top: int = 150, limits: dict | None = None) -> list[Job]:
    """Experiments for the functions of the `top` best-ranked code findings, plus security checks, regexes and parsers."""
    code = sorted((f for f in findings if not f.package and f.category not in ("dependency", "secret", "config")), key=lambda f: -f.priority)[:top]
    lim = {"slow": 50, "regex": 100, "path": 50, "archive": 15, "redirect": 25, "ssrf": 15, "html": 30, "quote": 15, "eval": 12, "load": 20, "sink": 110}
    return collect(root, code, limits={**lim, **(limits or {})})


def to_json(results: list[Result]) -> list[dict]:
    return [{"oracle": r.job.oracle, "rel": r.job.rel, "qualname": r.job.qualname, "line": r.job.line, "end": r.job.end, "param": r.job.param, "cwe": r.job.cwe,
             "sink": r.job.extra.get("sink", ""), "verdict": r.verdict, "detail": r.detail} for r in results]


def from_json(data: list[dict]) -> list[Result]:
    return [Result(Job(d["oracle"], d["rel"], d["qualname"], d["line"], d["end"], d["param"], d["cwe"], {"sink": d.get("sink", "")}), d["verdict"], d["detail"]) for d in data]


def save(results: list[Result], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_json(results)))
    return path


def describe(r: Result) -> str:
    d = r.detail
    inp = d.get("input")
    if isinstance(inp, list):
        inp = f"{inp[0]!r} + {inp[1]!r} x {d.get('n', '?')} + {inp[2]!r}"
    what = f"{r.verdict}: {d.get('how', '')}"
    if inp:
        what += f" -- input {inp!r}"[:220] if not isinstance(inp, str) else f" -- input {inp[:120]!r}"
    if d.get("blocked"):
        what += f" (while {d['blocked'][:60]!r} is refused)"
    if r.job.param:
        what += f" [parameter {r.job.param}]"
    if d.get("mocked") or r.job.oracle == "sink":
        what += " (other values mocked)"
    return what


def _group(r: Result) -> str:
    return ranker.group([r.job.cwe])


def attach(findings: list[Finding], results: list[Result], root: Path, target: str = "", new: bool = True) -> list[Finding]:
    """Add evidence signals to findings in the same function and class; returns new findings for unmatched proofs."""
    by_fn: dict[tuple, list[Result]] = defaultdict(list)
    for r in results:
        if r.verdict in ORDER:
            by_fn[r.job.rel].append(r)
    used = set()
    for f in findings:
        if f.package or f.category in ("dependency", "secret", "config"):
            continue
        rs = by_fn.get(f.location.path)
        if not rs:
            continue
        g = ranker.group(f.cwe)
        line = f.location.start_line
        name, start, end = ranker.enclosing(root, f)
        mine = [r for r in rs if _group(r) == g and ((start and r.job.line == start) or (r.job.oracle == "regex" and abs(r.job.line - line) <= 2)
                                                    or (not start and r.job.line <= line <= r.job.end))]
        if not mine:
            continue
        best = max(mine, key=lambda r: ORDER[r.verdict])
        sig = f"evidence {best.verdict}" if best.verdict in PROVEN else "evidence held"
        if best.verdict in PROVEN:
            sig2 = f"evidence {best.verdict} {best.job.oracle if best.job.oracle != 'sink' else best.job.extra.get('sink', '')}"
            f.signals = sorted(set(f.signals) | {sig, sig2})
            note = "experiment: " + describe(best)
            if note not in f.notes:
                f.notes.append(note)
            used.update(id(r) for r in mine if r.verdict in PROVEN)
        else:
            f.signals = sorted(set(f.signals) | {sig})
    out = []
    if new:
        seen = set()
        for r in results:
            if not r.proven or id(r) in used:
                continue
            key = (r.job.rel, r.job.line, _group(r))
            if key in seen:
                continue
            seen.add(key)
            sink = r.job.extra.get("sink", "")
            f = Finding(target=target, rule_id=f"prove/{r.job.oracle}" + (f"/{sink}" if sink else ""), tool="prove",
                        title=SINK_TITLE.get(sink, "") if r.job.oracle == "sink" else TITLE.get(r.job.oracle, "Experiment"), cwe=[r.job.cwe],
                        severity=SEVERITY.get(r.verdict, SEVERITY["weak"]), confidence="high" if r.verdict in ("bypass", "unguarded") else "medium",
                        location=Location(r.job.rel, r.job.line, r.job.end, ""), message=describe(r), tools=["prove"],
                        rule_ids=[f"prove/{r.job.oracle}" + (f"/{sink}" if sink else "")], category="proof",
                        signals=[f"evidence {r.verdict}", f"evidence {r.verdict} {sink or r.job.oracle}"], notes=["experiment: " + describe(r)])
            try:
                lines = (Path(root) / r.job.rel).read_text(encoding="utf-8", errors="ignore").splitlines()
                f.location.snippet = lines[r.job.line - 1].strip()[:300]
            except (OSError, IndexError):
                pass
            f.id = f.fingerprint()
            out.append(f)
    return out


def prove_findings(target: str, root: Path, findings: list[Finding], seconds: int = 150, top: int = 150,
                   only: set[str] | None = None) -> tuple[list[Result], list[Finding]]:
    """The whole stage: plan, run in the sandbox, attach. Returns (results, findings incl. new ones, ranked)."""
    from .. import triage
    from . import run
    jobs = plan(root, findings, top)
    if only:
        jobs = [j for j in jobs if j.oracle in only or j.extra.get("sink") in only]
    results = run(root, jobs, seconds)
    new = attach(findings, results, root, target)
    return results, triage.rank(findings + new, root)
