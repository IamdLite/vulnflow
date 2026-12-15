"""Hunt engine: analysers in parallel -> code map -> categorise -> deduplicate -> rank -> store.

UI-agnostic: progress is reported through an ``Events`` object, so the same engine drives the
animated terminal board, the plain CI output and the tests.
"""
from __future__ import annotations

import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from . import codemap as cm
from . import normalize, triage
from .adapters import (BanditAdapter, OsvAdapter, SarifImportAdapter, SemgrepAdapter)
from .adapters.base import Adapter, AdapterResult
from .adapters.codeql import CodeQLAdapter
from .adapters.gitleaks import GitleaksAdapter
from .adapters.osv_scanner import OsvScannerAdapter
from .adapters.semgrep import RULES
from .adapters.sonarqube import SonarQubeAdapter
from .adapters.trivy import TrivyAdapter
from typing import TYPE_CHECKING

from .models import Finding, TriageStatus

if TYPE_CHECKING:
    from . import known as known_mod

DEFAULT_TOOLS = ["modules", "semgrep", "bandit", "codeql", "sonarqube", "osv-scanner", "trivy", "gitleaks", "variants"]


def default_tools() -> list[str]:
    """Built-in analysers plus every plugin tool marked `default: true`."""
    from . import plugins, tools
    return DEFAULT_TOOLS + [n for n in list(plugins.PLUGINS) + list(plugins.ENTRY_POINTS)
                            if tools.TOOLS.get(n) and tools.TOOLS[n].default]


class Events:
    """Override what you need; every method is optional."""
    def tool_start(self, tool: str) -> None: ...
    def tool_done(self, tool: str, result: AdapterResult) -> None: ...
    def tool_failed(self, tool: str, error: str) -> None: ...
    def stage(self, name: str, detail: str = "") -> None: ...


@dataclass
class HuntResult:
    run_id: str
    target: str
    tools: dict[str, dict] = field(default_factory=dict)      # name -> {raw, seconds, status, detail}
    codemap: cm.CodeMap | None = None
    findings: list[Finding] = field(default_factory=list)
    funnel: dict[str, int] = field(default_factory=dict)
    seconds: float = 0.0
    known: "known_mod.KnownReport | None" = None                                    # known.KnownReport of the target
    matches: list = field(default_factory=list)                # known.Match for findings already published


def make_adapters(names: list[str], semgrep_configs: list[str] | None = None,
                  sarif: list[str] | None = None) -> list[Adapter]:
    out: list[Adapter] = []
    for n in names:
        if n == "modules" or n.startswith("modules:"):      # modules:ssrf,python/xxe/* runs a selection
            from .adapters.modules import ModulesAdapter
            out.append(ModulesAdapter(n.partition(":")[2].split("+") if ":" in n else None))
        elif n == "semgrep":
            out.append(SemgrepAdapter([str(RULES), *(semgrep_configs or [])]))
        elif n == "bandit":
            out.append(BanditAdapter())
        elif n == "codeql":
            out.append(CodeQLAdapter())
        elif n == "sonarqube":
            out.append(SonarQubeAdapter())
        elif n in ("osv-scanner", "sca"):
            a = OsvScannerAdapter()
            out.append(a if a.available() else OsvAdapter())
        elif n == "trivy":
            out.append(TrivyAdapter())
        elif n == "gitleaks":
            out.append(GitleaksAdapter())
        elif n == "pysa":
            from .adapters.pysa import PysaAdapter
            out.append(PysaAdapter())
        elif n == "certain":
            from typing import cast
            from .certain import CertainAdapter
            out.append(cast(Adapter, CertainAdapter()))     # built lazily: z3 is imported only when it runs
        elif n == "variants":
            from .variants import VariantsAdapter
            out.append(VariantsAdapter())
        elif n not in ("codemap", "prove"):
            from . import plugins
            plug = plugins.adapter(n)
            if plug is None:
                raise ValueError(f"unknown tool {n!r} (built-in: {', '.join(DEFAULT_TOOLS)}; "
                                 f"plugins: {', '.join(list(plugins.PLUGINS) + list(plugins.ENTRY_POINTS)) or 'none'}"
                                 f" -- see `vulnflow tools add` and `man vulnflow-tools`)")
            out.append(plug)
    out += [SarifImportAdapter(p) for p in sarif or []]
    return out


def hot_files_for(home: Path, target: str) -> set[str]:
    brief = home / "briefs" / f"{target}.json"
    if brief.is_file():
        return set(json.loads(brief.read_text()).get("hot_files", []))
    return set()


def _prove(target, root, ranked, out, res, ev):
    """Experiments in the sandbox on the functions behind the best-ranked findings (prove/)."""
    from . import sandbox
    from .prove import evidence
    if not sandbox.docker_available():
        res.tools["prove"] = {"raw": 0, "seconds": 0, "status": "skipped", "detail": "Docker is not available"}
        ev.stage("prove-skipped", "Docker is not available")
        return ranked
    ev.stage("prove", "experiments in the sandbox")
    t0 = time.perf_counter()
    try:
        results, ranked = evidence.prove_findings(target, root, ranked)
    except Exception as exc:          # the static results stay valid
        res.tools["prove"] = {"raw": 0, "seconds": round(time.perf_counter() - t0, 1), "status": "failed", "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}
        ev.stage("prove-failed", str(exc)[:120])
        return ranked
    evidence.save(results, out / "prove.json")
    n = sum(r.proven for r in results)
    res.tools["prove"] = {"raw": n, "seconds": round(time.perf_counter() - t0, 1), "status": "ok",
                          "detail": f"{n} proven, {sum(r.verdict == 'held' for r in results)} held, {len(results)} experiments"}
    ev.stage("prove-done", res.tools["prove"]["detail"])
    return ranked


def run(target: str, root: Path, home: Path, store, tools: list[str] | None = None, events: Events | None = None,
        semgrep_configs: list[str] | None = None, sarif: list[str] | None = None, published: list[dict] | None = None,
        workers: int = 4, known_check: bool = True) -> HuntResult:
    ev = events or Events()
    started = time.perf_counter()
    run_id = uuid.uuid4().hex[:8]
    out = home / "runs" / f"{target}-{run_id}"
    out.mkdir(parents=True, exist_ok=True)
    res = HuntResult(run_id, target)
    adapters = make_adapters(tools or default_tools(), semgrep_configs, sarif)
    ev.stage("plan", ",".join(a.name for a in adapters))
    raw: list[Finding] = []

    def one(a: Adapter):
        tool_dir = out / a.name
        tool_dir.mkdir(exist_ok=True)
        ev.tool_start(a.name)
        return a, a.run(target, root, tool_dir)

    from . import known as kn
    kpool = ThreadPoolExecutor(max_workers=1)
    kfut = None
    if known_check:                 # what is already public about the target, fetched while the tools run
        ev.stage("known-start", "OSV.dev + GitHub advisories of the target")
        kfut = kpool.submit(kn.lookup, target, root)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(one, a): a for a in adapters}
        # the code map is cheap and runs while the analysers work
        ev.stage("codemap", "mapping entry points, sources and sinks")
        cmap = cm.build(root)
        res.codemap = cmap
        ev.stage("codemap-done", f"{len(cmap.entrypoints)} entry points, {len(cmap.sources)} sources, "
                                 f"{len(cmap.sinks)} sinks, {len(cmap.flows)} flows")
        for fut in as_completed(futures):
            a = futures[fut]
            try:
                _, r = fut.result()
            except Exception as exc:  # one broken tool must not lose the others' results
                msg = f"{type(exc).__name__}: {str(exc)[:200]}"
                res.tools[a.name] = {"raw": 0, "seconds": 0, "status": "failed", "detail": msg}
                ev.tool_failed(a.name, msg)
                continue
            if r.skipped:
                res.tools[a.name] = {"raw": 0, "seconds": 0, "status": "skipped", "detail": r.skipped}
            else:
                res.tools[r.tool] = {"raw": len(r.findings), "seconds": round(r.seconds, 1), "status": "ok",
                                     "detail": r.note}
                store.log_run(run_id, target, r.tool, len(r.findings), r.seconds)
                raw += r.findings
            ev.tool_done(a.name, r)

    rep = None
    if kfut is not None:
        try:
            rep = kfut.result()
            ev.stage("known-done", f"{len(rep.advisories)}|{len(rep.affecting)}")
        except Exception as exc:  # offline, rate-limited, ...
            ev.stage("known-failed", f"{type(exc).__name__}: {str(exc)[:120]}")
    kpool.shutdown(wait=False)

    ev.stage("merge", "categorising and deduplicating")
    for f in raw:                     # a proof that starts at a route/view/CLI entry point the code map knows
        if f.tool == "certain" and f.flow and not f.flow.get("entrypoint") and f.flow.get("entry_lines"):
            ep = cmap.entry_at(f.flow.get("entry_rel", ""), f.flow["entry_lines"][0], window=4)
            if ep is not None:
                f.flow["entrypoint"] = {"kind": ep.kind, "name": ep.text, "detail": ep.detail, "file": ep.file, "line": ep.line}
    flow_found = normalize.flow_findings(target, cmap)
    res.tools["codemap"] = {"raw": len(flow_found), "seconds": 0, "status": "ok", "detail": "flows"}
    ev.stage("codemap-findings", str(len(flow_found)))
    hot = hot_files_for(home, target)
    everything = raw + flow_found
    normalize.categorise(everything, cmap)
    for f in everything:
        f.hot = f.hot or f.location.path in hot      # variants arrive already hot
    merged = normalize.normalise(everything, published)
    normalize.categorise(merged, cmap)
    deps = [f for f in merged if f.category == "dependency" and f.package]
    if deps and known_check:          # online: does the target call what the dependency fixes changed?
        from . import reach
        ev.stage("reach", f"dependency reachability for {min(len(deps), 30)} advisories")
        try:
            verdicts = reach.annotate(merged, root)
            c = {k: sum(r.status == k for r in verdicts.values()) for k in ("called", "imported", "not-imported")}
            ev.stage("reach-done", f"{c['called']}|{c['imported']}|{c['not-imported']}")
        except Exception as exc:
            ev.stage("reach-failed", f"{type(exc).__name__}: {str(exc)[:120]}")
    try:                                  # checks that past fixes added, already present around a finding
        from . import guards
        guards.annotate(merged, root)
    except Exception as exc:  # noqa: BLE001 -- an annotation must never stop a hunt
        ev.stage("guards-failed", f"{type(exc).__name__}: {str(exc)[:120]}")
    try:                                  # a complete check before the sink already rejects the attack input
        from . import validated
        n = validated.apply(merged, root)
        if n:
            ev.stage("guarded", f"{n} findings behind a complete check (info, below the review floor)")
    except Exception as exc:  # noqa: BLE001
        ev.stage("guarded-failed", f"{type(exc).__name__}: {str(exc)[:120]}")
    ranked = triage.rank(merged, root)
    if "prove" in (tools or []):
        ranked = _prove(target, root, ranked, out, res, ev)
        if "certain" in (tools or []):       # replay the solver's witnesses in the same sandbox
            from .certain import replay
            ev.stage("replay", "replaying certain-mode witnesses in the sandbox")
            try:
                c = replay.confirm(root, ranked)
                res.tools.setdefault("certain", {})["detail"] = (res.tools.get("certain", {}).get("detail", "") +
                                                                 f"; witnesses confirmed {c['confirmed']}, held {c['held']}").lstrip("; ")
                ranked = triage.rank(ranked, root)
            except Exception as exc:        # the static proofs stay valid
                ev.stage("replay-failed", str(exc)[:120])
    counts = {"known": 0, "variant": 0, "related": 0}
    if known_check:
        # final check: re-query (no cache) so an advisory published during the analysis is caught too
        ev.stage("recheck", "re-checking every finding against published advisories")
        try:
            rep = kn.lookup(target, root, fresh=True)
        except Exception as exc:
            ev.stage("known-failed", f"re-check failed ({type(exc).__name__}); using the first lookup")
        if rep is not None:
            res.known = rep
            res.matches = kn.match(ranked, rep, root)
            counts = kn.apply(ranked, res.matches, rep)
            kn.save(rep, home)
            ranked = triage.rank(ranked, root)
            ev.stage("recheck-done", f"{counts['known']}|{counts['variant']}|{counts['related']}")
    store.upsert_findings(ranked)
    store.put_codemap(target, cmap.to_dict())
    # this run's findings (with the stored triage status): findings of earlier hunts whose code has changed or
    # been fixed stay in the store for history, but must not be reported or fail --fail-on again
    current = {f.id for f in ranked}
    res.findings = [f for f in store.findings(target) if f.id in current]
    code = [f for f in res.findings if f.category not in ("dependency",)]
    res.funnel = {
        "raw": len(everything), "unique": len(merged),
        "known": sum(f.status == TriageStatus.KNOWN for f in merged),
        "sinks": sum(f.category == "sink" for f in code),
        "with_flow": sum(bool(f.flow) for f in code),
        "high_flows": sum(bool(f.flow) and f.flow.get("confidence") == "high" for f in code),
        "multi_tool": sum(len(set(f.tools)) > 1 for f in code),
        "guarded": sum(bool(f.guarded) for f in code),
        "published": len(res.known.advisories) if res.known else 0,
        "published_affecting": len(res.known.affecting) if res.known else 0,
        "matched_known": counts["known"], "variants": counts["variant"], "related": counts["related"],
    }
    res.seconds = round(time.perf_counter() - started, 1)
    (out / "summary.json").write_text(json.dumps({"tools": res.tools, "funnel": res.funnel,
                                                  "seconds": res.seconds}, indent=2))
    ev.stage("done", f"{res.seconds}s")
    return res
