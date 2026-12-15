"""Triage ranking: put the findings most likely to be real, severe and new on top.

Code findings are scored by :mod:`vulnflow.ranker` (an additive model learned from historical CVEs);
dependency, secret and configuration findings by fixed points. Two kinds of adjustment follow:

* what a human or the known-CVE check decided (known / false positive sink to the bottom);
* diversity: the second finding of the same weakness class in the same function, and the n-th report
  of the same rule, are worth less than something new to look at.

Every adjustment is a (points, reason) pair, shown by ``vulnflow show``.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from . import ranker
from .models import Finding, TriageStatus
from .normalize import INFORMATIONAL

_CONF = {"high": 1.0, "medium": 0.5, "low": 0.0}
FLOW_BONUS = {"high": 4.0, "medium": 2.0, "low": -1.0}
REACH_BONUS = {"called": 2.0, "not-imported": -2.0}       # dependency reachability (reach.py)
CATEGORY_BONUS = {"sink": 0.0, "guard": 0.0, "secret": -1.0, "source": -2.0, "entrypoint": -2.0, "config": -3.0,
                  "weakness": -2.0, "dependency": 0.0, "": 0.0}
BASE = 8.0                       # code findings: puts the learned score on the 0-15 scale of the other categories
SAME_FUNCTION = -2.5             # diversity
SAME_RULE = -0.35
SAME_RULE_MAX = 8
SAME_FILE_CLASS = -0.5
# Review queue: code findings below this priority are folded by default. Chosen on the tuning set (294 CVEs) with
# repository-level cross-validation: it folds 71 % of the findings (mean 199 -> 58 per project) and none of the
# 191 CVEs that were found falls below it. Nothing is deleted; `findings --all` and the JSON/SARIF output keep them.
REVIEW_FLOOR = 3.0


def enclosing_function(root: Path, f: Finding) -> str:
    """Innermost function containing the finding (used for reachability and PoC generation)."""
    return ranker.enclosing(root, f)[0]


def is_code(f: Finding) -> bool:
    return not f.package and f.category not in ("dependency", "secret", "config")


def _fixed(f: Finding, root: Path) -> list[tuple[float, str]]:
    out: list[tuple[float, str]] = [(2.0 * f.severity.rank, f"severity {f.severity.value}")]
    if _CONF.get(f.confidence, 0):
        out.append((_CONF[f.confidence], f"{f.confidence} tool confidence"))
    n = len(set(f.tools))
    if n > 1:
        out.append((1.5 * (n - 1), f"{n} tools agree ({', '.join(sorted(set(f.tools)))})"))
    if f.flow and f.flow.get("confidence"):
        c = f.flow.get("confidence") or ""
        out.append((FLOW_BONUS.get(c, 0.0), f"{c}-confidence source-to-sink flow"))
        if f.flow.get("entrypoint"):
            out.append((1.0, "reachable from an entry point"))
    if CATEGORY_BONUS.get(f.category, 0):
        out.append((CATEGORY_BONUS[f.category], f"category {f.category}"))
    if f.hot:
        out.append((1.5, "file was patched by a past security fix (hot file)"))
    parts = Path(f.location.path).parts
    if any(p.lower().startswith(("test", "example", "docs", "migrations")) for p in parts):
        out.append((-3.0, "test/example/docs code"))
    func = enclosing_function(root, f) if f.location.path.endswith(".py") else ""
    if func and not func.startswith("_"):
        out.append((1.0, f"in public function {func}()"))
    return out


def _points(f: Finding, root: Path, ctx: ranker.Context) -> list[tuple[float, str]]:
    if is_code(f) and ranker.weights():
        out = [(BASE, "base"), *ranker.points(f, ctx)]
        if f.hot:
            out.append((1.5, "file was patched by a past security fix (hot file)"))
    else:
        out = _fixed(f, root)
    reach = (f.flow or {}).get("reach")
    if reach and REACH_BONUS.get(reach.get("status"), 0):
        out.append((REACH_BONUS[reach["status"]], {"called": "the target calls a function this advisory's fix changed",
                                                   "not-imported": "the target's code never imports the package"}
                    [reach["status"]]))
    if any(r.split(":")[-1] in INFORMATIONAL for r in f.rule_ids) and len(f.rule_ids) == 1:
        out.append((-4.0, "informational rule only"))
    if f.guarded:
        out.append((-8.0, f"guarded: {f.guarded}"))
    if f.status in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE):
        out.append((-20.0, "already public" if f.status == TriageStatus.KNOWN else "false positive"))
    return out


def explain(f: Finding, root: Path) -> list[tuple[float, str]]:
    """The priority as a list of (points, reason): shown to the user next to every finding."""
    if f.why:
        return [(p, r) for p, r in f.why]
    return _points(f, root, ranker.Context([f], root))


def score(f: Finding, root: Path) -> float:
    return round(sum(p for p, _ in explain(f, root)), 2)


def rank(findings: list[Finding], root: Path) -> list[Finding]:
    root = Path(root)
    ctx = ranker.Context(findings, root)
    for f in findings:
        pts = _points(f, root, ctx)
        f.why = [[p, r] for p, r in sorted(pts, key=lambda x: -abs(x[0]))]
        f.priority = round(sum(p for p, _ in pts), 2)
    order = sorted(findings, key=lambda f: (-f.priority, f.location.path, f.location.start_line))
    if not ranker.weights():
        return order
    seen_fn: Counter = Counter()
    seen_rule: Counter = Counter()
    seen_file: Counter = Counter()
    for f in order:
        if not is_code(f):
            continue
        g = ranker.group(f.cwe)
        name, start, _ = ranker.enclosing(root, f)
        fn = (f.location.path, name, start, g)
        rule = min(f.rule_ids or [f.rule_id], key=lambda r: (seen_rule[r], r))
        extra = []
        if name and seen_fn[fn]:
            extra.append((SAME_FUNCTION, "another finding of this class in the same function ranks higher"))
        if seen_rule[rule]:
            extra.append((round(SAME_RULE * min(seen_rule[rule], SAME_RULE_MAX), 2), f"rule already reported {seen_rule[rule]}x above"))
        if seen_file[fn[0], g]:
            extra.append((round(SAME_FILE_CLASS * min(seen_file[fn[0], g], 3), 2), "same class in this file ranks higher"))
        seen_fn[fn] += 1
        seen_rule[rule] += 1
        seen_file[fn[0], g] += 1
        if extra:
            f.why += [[p, r] for p, r in extra]
            f.priority = round(f.priority + sum(p for p, _ in extra), 2)
    return sorted(findings, key=lambda f: (-f.priority, f.location.path, f.location.start_line))


def in_queue(f: Finding) -> bool:
    """False for a code finding the learned ranking puts below the review floor (folded, not deleted)."""
    return not (is_code(f) and ranker.weights() and f.priority < REVIEW_FLOOR)


def set_status(f: Finding, status: str) -> Finding:
    allowed = {TriageStatus.CONFIRMED, TriageStatus.FALSE_POSITIVE, TriageStatus.NEW}
    new = TriageStatus(status)
    if new not in allowed:
        raise ValueError("verified/not_reproduced are set only by `vulnflow verify`")
    f.status = new
    return f
