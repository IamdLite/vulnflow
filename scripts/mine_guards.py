"""Mine the checks that real security fixes added: a guard library learned from the tuning cases.

    python scripts/mine_guards.py [--set tuning] [--out vulnflow/data/fix_guards.json]

For every case, the fixed version of each changed file is fetched once (raw file from GitHub, cached in
~/.cache/vulnflow/bench-dev/fixed) and compared, function by function, with the vulnerable checkout. What the
fix *added* inside the fixed functions -- calls, keyword arguments with literal values, string constants in
comparisons, raised exceptions -- is counted per bug class. An element added by fixes of at least two
different projects becomes a learned guard (vulnflow/guards.py uses them).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnflow import bench, guards  # noqa: E402

CACHE = Path.home() / ".cache/vulnflow/bench-dev/fixed"
SRC = Path.home() / ".cache/vulnflow/bench-dev/src"


def fetch_fixed(case: dict, rel: str) -> str | None:
    dest = CACHE / case["id"] / rel
    if dest.is_file():
        return dest.read_text(encoding="utf-8", errors="ignore")
    miss = dest.with_name(dest.name + ".missing")
    if miss.is_file():
        return None
    url = f"https://raw.githubusercontent.com/{case['repo']}/{case['fix']}/{rel}"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:           # noqa: S310 -- fixed https host
            data = r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:                  # file removed or renamed by the fix
            miss.parent.mkdir(parents=True, exist_ok=True)
            miss.write_text("404")
        return None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    time.sleep(0.2)
    return data.decode("utf-8", errors="ignore")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="tuning")
    ap.add_argument("--out", default=str(Path(guards.__file__).parent / "data" / "fix_guards.json"))
    ap.add_argument("--min-projects", type=int, default=2)
    a = ap.parse_args(argv)
    per_class: dict[str, Counter] = defaultdict(Counter)
    projects: dict[tuple, set] = defaultdict(set)
    cases_of: dict[tuple, list] = defaultdict(list)
    n_cases = n_used = 0
    for c in bench.load_set(a.set):
        root = SRC / c["id"]
        if not (root / ".vulnflow-ok").is_file():
            continue
        n_cases += 1
        used = False
        for rel, funcs in c["functions"].items():
            if not rel.endswith(".py"):
                continue
            try:
                before = (root / rel).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            after = fetch_fixed(c, rel)
            if after is None:
                continue
            added = guards.added_by_fix(before, after, [name for name, _, _ in funcs])
            for el in added:
                key = (c["class"], el)
                per_class[c["class"]][el] += 1
                projects[key].add(c["repo"].lower())
                cases_of[key].append(c["id"])
                used = True
        n_used += used
        print(f"{n_cases:4} {c['id']:22} {c['class']:18} {'mined' if used else '-'}", flush=True)
    lib: dict[str, list] = {}
    for cls, counts in per_class.items():
        rows = [{"element": el, "fixes": n, "projects": len(projects[(cls, el)]), "repos": sorted(projects[(cls, el)]),
                 "cases": sorted(set(cases_of[(cls, el)]))}
                for el, n in counts.most_common() if len(projects[(cls, el)]) >= a.min_projects]
        if rows:
            lib[cls] = rows
    doc = {"schema": "vulnflow-fix-guards/1", "set": a.set, "cases": n_cases, "cases_with_a_diff": n_used,
           "min_projects": a.min_projects, "classes": lib}
    Path(a.out).write_text(json.dumps(doc, indent=1) + "\n")
    print(json.dumps({k: len(v) for k, v in lib.items()}), f"cases {n_cases}, with a diff {n_used}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
