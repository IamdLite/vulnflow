"""Measure certain mode on benchmark cases whose vulnerable checkout is cached (no network, no hunt).

    python scripts/certain_eval.py --set tuning [--limit N] [--out file.json]

Per case: certain findings, whether one is in a fixed function and of the right class (recall), how many
certain findings land in fixed functions (precision against the fix), and the engine's statistics.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnflow import bench, certain  # noqa: E402


def in_fix(case: dict, f) -> tuple[bool, bool]:
    """(in a fixed function or within 3 lines of a fixed line, same class)."""
    p = bench._match_path(f.location.path, case["files"])
    if not p:
        return False, False
    line = f.location.start_line
    near = any(abs(line - x) <= 3 for x in case["files"][p])
    func = near or any(s <= line <= e for _, s, e in case["functions"].get(p, []))
    fam = bench.family(case["cwes"]) | bench.CLASSES.get(case["class"], set())
    return func, bool(fam & set(f.cwe))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="tuning")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--src", default=str(Path.home() / ".cache/vulnflow/bench-dev/src"))
    ap.add_argument("--budget", type=float, default=3.0)
    ap.add_argument("--total", type=float, default=150.0)
    ap.add_argument("--case", action="append", default=[])
    ap.add_argument("--cls", action="append", default=[], help="only these bug classes")
    ap.add_argument("--out", default="")
    a = ap.parse_args(argv)
    cases = bench.load_set(a.set)
    if a.cls:
        cases = [c for c in cases if c["class"] in a.cls]
    if a.case:
        cases = [c for c in cases if c["id"] in a.case or c["cve"] in a.case]
    rows = []
    for c in cases:
        root = Path(a.src) / c["id"]
        if not (root / ".vulnflow-ok").is_file():
            continue
        if a.limit and len(rows) >= a.limit:
            break
        st: dict = {}
        t0 = time.perf_counter()
        try:
            fs = certain.scan(c["id"], root, budget_s=a.budget, stats=st, total_s=a.total)
            fixed = [(rel, ln, why) for rel, ln, why in st.pop("stops", [])
                     if (p := bench._match_path(rel, c["files"])) and any(s0 <= ln <= e for _, s0, e in c["functions"].get(p, []))]
        except Exception as exc:          # noqa: BLE001 -- one broken case must not stop the measurement
            print(f"{c['id']}: {type(exc).__name__}: {exc}", flush=True)
            continue
        import pickle
        dump = Path.home() / ".cache/vulnflow/bench-dev/certain"
        dump.mkdir(parents=True, exist_ok=True)
        (dump / f"{c['id']}.pkl").write_bytes(pickle.dumps(fs))      # read by scripts/tune.py --certain
        flags = [in_fix(c, f) for f in fs]
        found = any(fn and same for fn, same in flags)
        row = {"id": c["id"], "class": c["class"], "findings": len(fs), "found": found,
               "in_fix": sum(fn for fn, _ in flags), "in_fix_same": sum(fn and same for fn, same in flags),
               "seconds": round(time.perf_counter() - t0, 1), "stats": st, "stops_in_fix": sorted(set(fixed))[:20],
               "hits": [f"{f.location.path}:{f.location.start_line} {f.cwe[0]} {f.message[f.message.find('Witness'):][:90]}"
                        for f, (fn, same) in zip(fs, flags) if fn]}
        rows.append(row)
        print(f"{len(rows):3} {c['id']:22} {c['class']:18} findings {len(fs):3}  found {'Y' if found else '-'}  "
              f"in-fix {row['in_fix']:2}  {row['seconds']:6}s", flush=True)
    n = len(rows)
    tot = sum(r["findings"] for r in rows)
    summary = {"cases": n, "found": sum(r["found"] for r in rows), "findings": tot,
               "in_fix": sum(r["in_fix"] for r in rows), "in_fix_same": sum(r["in_fix_same"] for r in rows),
               "cases_with_findings": sum(1 for r in rows if r["findings"]),
               "seconds": round(sum(r["seconds"] for r in rows))}
    print(json.dumps(summary))
    if a.out:
        Path(a.out).write_text(json.dumps({"summary": summary, "rows": rows}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
