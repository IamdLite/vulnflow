"""Normalisation: one weakness at one place = one Finding, whichever tools reported it.

1. CWE harmonisation -- tools disagree on CWE ids (Bandit maps unsafe YAML to CWE-20,
   Semgrep to CWE-502). A small rule->CWE table fixes the known disagreements.
2. Cross-tool deduplication -- findings with the same target, file, CWE and a start line
   within ``LINE_WINDOW`` lines are merged; the merged finding keeps every tool and rule id.
3. Known-vulnerability filter -- dependency findings and findings matching an already
   published advisory of the target itself are marked KNOWN (not a new discovery).
"""
from __future__ import annotations

from collections import defaultdict

from .models import Finding, Location, Severity, TriageStatus

LINE_WINDOW = 2

# rule id -> the CWE that best describes it (overrides the tool's own mapping)
RULE_CWE = {
    "B506": "CWE-502", "B301": "CWE-502", "B302": "CWE-502", "B403": "CWE-502",
    "B602": "CWE-78", "B605": "CWE-78", "B604": "CWE-78", "B607": "CWE-78", "B404": "CWE-78",
    "B202": "CWE-22", "B307": "CWE-95", "B102": "CWE-95", "B608": "CWE-89",
    "B105": "CWE-259", "B106": "CWE-259", "B107": "CWE-259", "B324": "CWE-327", "B303": "CWE-327",
    "B201": "CWE-489", "debug-enabled": "CWE-489",            # Flask debug=True: active debug code
    "B104": "CWE-605", "avoid_app_run_with_bad_host": "CWE-605",  # bind to 0.0.0.0
    "B310": "CWE-918", "B501": "CWE-295", "B113": "CWE-400",
    "B313": "CWE-611", "B314": "CWE-611", "B315": "CWE-611", "B316": "CWE-611", "B317": "CWE-611", "B318": "CWE-611",
    "B319": "CWE-611", "B320": "CWE-611", "B701": "CWE-79", "B702": "CWE-79", "B703": "CWE-79", "B308": "CWE-79",
    "B603": "CWE-88", "B606": "CWE-88", "B609": "CWE-88", "B614": "CWE-502", "B615": "CWE-494",
}
# informational rules that flag an import, not a weakness
INFORMATIONAL = {"B404", "B403", "B401", "B405", "B408", "B410"}
_CONF = {"high": 3, "medium": 2, "low": 1}


def harmonise(f: Finding) -> Finding:
    if f.rule_id in RULE_CWE:
        f.cwe = [RULE_CWE[f.rule_id]] + [c for c in f.cwe if c != RULE_CWE[f.rule_id]]
    if not f.tools:
        f.tools = [f.tool]
    if not f.rule_ids:
        f.rule_ids = [f"{f.tool}:{f.rule_id}"]
    return f


def _dedup_dependencies(findings: list[Finding]) -> list[Finding]:
    """Same package and overlapping alias sets (GHSA / PYSEC / CVE ids of one issue)."""
    out: list[Finding] = []
    by_pkg: dict[tuple, list[list[Finding]]] = defaultdict(list)
    for f in findings:
        ids = set(f.known_ids) | {f.rule_id}
        clusters = by_pkg[(f.target, f.package)]
        hit = [c for c in clusters if ids & {i for g in c for i in (*g.known_ids, g.rule_id)}]
        merged = [f] + [g for c in hit for g in c]
        clusters[:] = [c for c in clusters if c not in hit] + [merged]
    for clusters in by_pkg.values():
        out += [_merge(c) for c in clusters]
    return out


def deduplicate(findings: list[Finding]) -> list[Finding]:
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    deps = [f for f in findings if f.package]
    for f in (f for f in findings if not f.package):
        cwe = f.cwe[0] if f.cwe else "CWE-unknown"
        groups[(f.target, f.location.path, cwe, f.package)].append(f)
    merged: list[Finding] = []
    for items in groups.values():
        items.sort(key=lambda x: x.location.start_line)
        cluster: list[Finding] = []
        for f in items:
            if cluster and f.location.start_line - cluster[-1].location.start_line > LINE_WINDOW:
                merged.append(_merge(cluster))
                cluster = []
            cluster.append(f)
        if cluster:
            merged.append(_merge(cluster))
    return merged + _dedup_dependencies(deps)


def _merge(cluster: list[Finding]) -> Finding:
    # keep the most severe / most confident report as the representative
    best = max(cluster, key=lambda f: (f.severity.rank, _CONF.get(f.confidence, 0), len(f.message)))
    best.tools = sorted({t for f in cluster for t in f.tools})
    best.rule_ids = sorted({r for f in cluster for r in f.rule_ids})
    best.known_ids = sorted({k for f in cluster for k in f.known_ids})
    best.cwe = list(dict.fromkeys(c for f in [best, *cluster] for c in f.cwe))
    rank = {"high": 0, "medium": 1, "low": 2}
    flows = sorted((f.flow for f in cluster if f.flow),
                   key=lambda fl: (fl.get("kind") != "certain", rank.get(fl.get("confidence") or "", 3)))
    if flows:
        best.flow = dict(flows[0])
        if not best.flow.get("entrypoint"):  # a proof keeps the entry point the code map found for the same sink
            best.flow["entrypoint"] = next((fl["entrypoint"] for fl in flows if fl.get("entrypoint")), None)
    for f in cluster:                       # a proof with its witness is worth keeping next to any other wording
        if f.tool == "certain" and f is not best and f.message not in best.notes:
            best.notes = [*best.notes, f.message]
    cats = [f.category for f in cluster if f.category]
    for pref in ("sink", "guard", "secret", "dependency", "source", "entrypoint", "config", "weakness"):
        if pref in cats:
            best.category = pref
            break
    best.hot = any(f.hot for f in cluster)
    best.signals = sorted({s for f in cluster for s in f.signals})
    # the most descriptive title: rule-based analysers first, the code map's generic one last
    order = {"semgrep": 0, "codeql": 1, "sonarqube": 2, "bandit": 3}
    titled = min(cluster, key=lambda f: (order.get(f.tool, 5) if f.tool != "codemap" else 9))
    if titled is not best:
        best.title, best.rule_id, best.tool = titled.title, titled.rule_id, titled.tool
    if any(f.status == TriageStatus.KNOWN for f in cluster):
        best.status = TriageStatus.KNOWN
    best.id = best.fingerprint()
    return best


def mark_known(findings: list[Finding], published: list[dict]) -> int:
    """Mark findings already covered by a published advisory (OSV records of the target).

    An advisory covers a finding when it affects the analysed version and shares a CWE.
    """
    count = 0
    for f in findings:
        if f.status == TriageStatus.KNOWN:
            continue
        for adv in published:
            cwes = set((adv.get("database_specific") or {}).get("cwe_ids", []))
            if cwes & set(f.cwe):
                f.status = TriageStatus.KNOWN
                f.known_ids = sorted({*f.known_ids, adv["id"], *adv.get("aliases", [])})
                count += 1
                break
    return count


def normalise(findings: list[Finding], published: list[dict] | None = None) -> list[Finding]:
    result = deduplicate([harmonise(f) for f in findings])
    mark_known(result, published or [])
    return result


# --------------------------------------------------------------------------- attack-surface context
SINK_CWES = {"CWE-78", "CWE-77", "CWE-88", "CWE-89", "CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-502", "CWE-94",
             "CWE-95", "CWE-918", "CWE-611", "CWE-1336", "CWE-79", "CWE-601", "CWE-90", "CWE-643", "CWE-117",
             "CWE-434", "CWE-20", "CWE-1333", "CWE-400", "CWE-915", "CWE-306", "CWE-59", "CWE-776", "CWE-184"}
SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-522"}
CWE_SEVERITY = {"CWE-78": Severity.CRITICAL, "CWE-95": Severity.CRITICAL, "CWE-502": Severity.CRITICAL,
                "CWE-1336": Severity.CRITICAL, "CWE-89": Severity.HIGH, "CWE-22": Severity.HIGH,
                "CWE-918": Severity.HIGH, "CWE-611": Severity.HIGH, "CWE-88": Severity.MEDIUM,
                "CWE-601": Severity.MEDIUM, "CWE-79": Severity.MEDIUM, "CWE-377": Severity.LOW}
_CONF_RANK = {"high": 0, "medium": 1, "low": 2}


def categorise(findings: list[Finding], cmap=None) -> None:
    """Give every finding an attack-surface role and, for sinks, the best flow reaching it."""
    for f in findings:
        if f.package:
            f.category = "dependency"
            continue
        if f.category in ("secret", "config", "dependency"):
            continue
        cwes = set(f.cwe)
        if cmap is not None and f.location.path.endswith(".py"):
            flows = cmap.flows_at(f.location.path, f.location.start_line)
            if flows and (not f.flow or _CONF_RANK[flows[0].confidence] <= _CONF_RANK.get(f.flow.get("confidence") or "", 2)):
                f.flow = flow_dict(flows[0], extra=len(flows) - 1)
            if flows or cmap.sink_at(f.location.path, f.location.start_line):
                f.category = "sink"
                continue
            if cmap.source_at(f.location.path, f.location.start_line):
                f.category = "source"
                continue
            if cmap.entry_at(f.location.path, f.location.start_line):
                f.category = "entrypoint"
                continue
        if f.flow:
            f.category = "sink"
        elif f.category == "guard":
            pass                    # a security check under review: no dangerous call at this line
        elif cwes & SECRET_CWES:
            f.category = "secret"
        elif cwes & SINK_CWES:
            f.category = "sink"
        else:
            f.category = f.category or "weakness"
        if f.flow and not f.flow.get("sink", {}).get("cwe"):
            f.flow.setdefault("sink", {})["cwe"] = (f.cwe or [""])[0]


def flow_dict(flow, extra: int = 0) -> dict:
    from dataclasses import asdict
    d = asdict(flow)
    if extra:
        d["notes"] = list(d.get("notes", [])) + [f"{extra} more flow(s) reach this sink"]
    return d


def flow_findings(target: str, cmap) -> list[Finding]:
    """Code-map flows become findings of their own (tool 'codemap'), so flows no analyser
    reported are not lost; deduplication merges them with analyser findings at the same sink."""
    out, seen = [], set()
    for fl in cmap.flows:
        if fl.confidence == "low":      # guarded / API-contract flows: context for tool findings, not findings
            continue
        key = (fl.sink["file"], fl.sink["line"], fl.cwe)
        if key in seen:
            continue
        seen.add(key)
        sev = CWE_SEVERITY.get(fl.cwe, Severity.MEDIUM)
        if fl.confidence == "low":
            sev = Severity.LOW
        src = fl.source["label"]
        ep = fl.entrypoint
        title = f"{fl.sink['kind'].capitalize()} reached by {fl.source['kind']}"
        msg = (f"{src} flows into `{fl.sink['call']}`" + (f" from {ep['kind']} {ep['detail'] or ep['name']}" if ep else "")
               + (" via " + " -> ".join(p["func"].split(":")[-1] for p in fl.path) if fl.path else "") + ".")
        out.append(Finding(target=target, rule_id=f"flow:{fl.sink['kind'].replace(' ', '-')}", tool="codemap",
                           title=title, cwe=[fl.cwe], severity=sev, confidence=fl.confidence,
                           location=Location(fl.sink["file"], fl.sink["line"], fl.sink["line"], fl.sink["text"]),
                           message=msg, category="sink", flow=flow_dict(fl)))
    return out
