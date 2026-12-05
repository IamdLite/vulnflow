"""Patch verification on the benchmark's fix commits: how often is the bug proven before the fix, does the fix
hold, and is any fix flagged as bypassed?

    python scripts/fixcheck_eval.py [--set tuning] [--cls path-traversal] [--limit N] [--out results.json]

Every bypass is listed with its witness: each is either a false positive (to fix in the engine) or an
incomplete fix (to check by hand and, if real, report privately).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnflow import bench, fixcheck  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="tuning")
    ap.add_argument("--cls", action="append")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--total", type=float, default=90.0)
    ap.add_argument("--out", default="")
    a = ap.parse_args(argv)
    cases = [c for c in bench.load_set(a.set) if not a.cls or c["class"] in a.cls]
    cases = [c for c in cases if any(r.endswith(".py") for r in c.get("functions", {}))]
    if a.limit:
        cases = cases[:a.limit]
    rows, tally = [], Counter()
    for i, c in enumerate(cases, 1):
        url = f"https://github.com/{c['repo']}/commit/{c['fix']}"
        v = fixcheck.check(url, c.get("cwes", []), c["id"], total_s=a.total)
        key = v.status + ("+before" if v.before else "")
        tally[key] += 1
        rows.append({"id": c["id"], "class": c["class"], **v.to_dict()})
        print(f"{i:4} {c['id']:22} {c['class']:18} {key:18} {v.seconds:6.1f}s  {v.note[:60]}", flush=True)
        if v.status == "bypass":
            for s in v.after[:2]:
                print(f"       ↳ {s['file']}:{s['line']} {s['function']} {s['witness']}", flush=True)
    print(json.dumps(dict(tally)))
    if a.out:
        Path(a.out).write_text(json.dumps({"tally": dict(tally), "rows": rows}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
