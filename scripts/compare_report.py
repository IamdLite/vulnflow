"""Summarise bench/results/compare-<set>.jsonl (written by compare_tools.py): one row per tool.

    python scripts/compare_report.py heldout4 [--latex]

Only cases that every listed tool completed are compared, so all tools are scored on the same projects.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vulnflow.bench import wilson  # noqa: E402

NAMES = {"bandit": "Bandit (default rules)", "semgrep": "Semgrep CE, p/python", "codeql": "CodeQL security-extended",
         "vulnflow": "VulnFlow (modules + Semgrep + Bandit)"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("set")
    ap.add_argument("--tools", default="bandit,semgrep,codeql,vulnflow")
    ap.add_argument("--latex", action="store_true")
    a = ap.parse_args()
    rows = [json.loads(x) for x in (ROOT / "bench" / "results" / f"compare-{a.set}.jsonl").read_text().splitlines() if x]
    tools = [t for t in a.tools.split(",") if any(r["tool"] == t for r in rows)]
    by: dict = defaultdict(dict)
    for r in rows:
        by[r["case"]][r["tool"]] = r
    cases = [c for c, d in by.items() if all(t in d and "error" not in d[t] for t in tools)]
    errors = {t: sum(1 for d in by.values() if t in d and "error" in d[t]) for t in tools}
    out = []
    for t in tools:
        rs = [by[c][t] for c in cases]
        n = len(rs)

        def hit(r, levels=("line", "function")):
            b = r.get("best")
            return bool(b) and b["same_class"] and b["level"] in levels
        func = sum(hit(r) for r in rs)
        line = sum(hit(r, ("line",)) for r in rs)
        top10 = sum(0 < (r.get("ranks") or {}).get("function", 0) <= 10 for r in rs)
        found = [r for r in rs if hit(r) and "fixed_flags" in r]
        after = sum(r["fixed_flags"] > 0 for r in found)
        out.append({"tool": t, "name": NAMES.get(t, t), "cases": n, "function": func, "line": line, "top10": top10,
                    "function_pct": round(100 * func / n, 1) if n else 0, "ci": wilson(func, n),
                    "line_pct": round(100 * line / n, 1) if n else 0,
                    "top10_pct": round(100 * top10 / n, 1) if n else 0,
                    "median_findings": statistics.median(r["findings"] for r in rs) if rs else 0,
                    "median_queue": statistics.median(r["queue"] for r in rs) if rs else 0,
                    "flagged_after_fix": f"{after}/{len(found)}",
                    "correct_pairs": sum(1 for r in found if r["fixed_flags"] == 0),
                    "median_seconds": statistics.median(r["seconds"] for r in rs) if rs else 0,
                    "errors": errors[t]})
    # cases only one tool finds
    for o in out:
        t = o["tool"]
        o["only"] = sum(1 for c in cases if (lambda d: (lambda b: bool(b) and b["same_class"] and b["level"] in
                        ("line", "function"))(d[t].get("best")) and not any(
                            (lambda b: bool(b) and b["same_class"] and b["level"] in ("line", "function"))(
                                d[u].get("best")) for u in tools if u != t))(by[c]))
    if a.latex:
        for o in out:
            print(f"{o['name']} & {o['function_pct']:.1f}\\,\\% & {o['line_pct']:.1f}\\,\\% & {o['top10_pct']:.1f}\\,\\% "
                  f"& {o['median_findings']:g} & {o['flagged_after_fix']} & {o['only']} & {o['median_seconds']:.0f}\\,s \\\\")
    else:
        print(f"{len(cases)} cases completed by {', '.join(tools)}; errors: {errors}")
        for o in out:
            print(json.dumps(o))


if __name__ == "__main__":
    main()
