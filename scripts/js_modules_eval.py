"""The JavaScript / TypeScript detector modules on real npm fixes (no clones: only the files each fix changed).

    python scripts/js_modules_eval.py [--per-class 40] [--out results.json]

For GitHub-reviewed npm advisories of the classes the modules cover, with one fix commit that changes at most six
JS/TS files, the changed files are read at the parent and at the fix. Reported per class:

    recall        a module reports inside a function the fix changed (vulnerable side)
    pair-correct  ... and is silent in the same functions after the fix
    findings      all module findings in the changed files (vulnerable side): a noise proxy

The sample is fixed by its seed and written to bench/npm-modules.json the first time, so later runs use the same
cases. The modules were written before the set was drawn (first run: recall 30/160, pair-correct 20, 92 findings).
Since then they are tuned on the even-numbered cases ("dev") only; the odd-numbered ones ("test") are reported apart.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnflow import discover, fixes, modules  # noqa: E402

JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
CLASSES = ["prototype-pollution", "path-traversal", "command-injection", "redos"]
SET = Path(__file__).resolve().parents[1] / "bench" / "npm-modules.json"


def build(per_class: int, seed: int = 11) -> list[dict]:
    index = discover.npm_advisory_index(CLASSES, pages=20)
    pool: dict[str, list] = defaultdict(list)
    seen = set()
    for pkg, recs in index.items():
        for r in recs:
            commits = sorted({u.split("#")[0] for u in r["fixes"] if fixes.COMMIT_RX.search(u)})
            cls = [c for c in r["classes"] if c in CLASSES]
            if not cls or len(commits) != 1 or r["id"] in seen:
                continue
            seen.add(r["id"])
            pool[cls[0]].append((pkg, r, commits[0]))
    rng = random.Random(seed)
    cases = []
    for cls in CLASSES:
        rng.shuffle(pool[cls])
        n = 0
        for pkg, r, url in pool[cls]:
            if n >= per_class:
                break
            c = fixes.commit_from_url(url)
            if not c or not c.parent:
                continue
            js = [f for f in c.code_files() if f.path.endswith(JS) and not f.path.endswith(".min.js")]
            if not js or len(js) > 6:
                continue
            funcs = {}
            for f in js:
                old = fixes.file_at(c.repo, c.parent, f.old_path or f.path)
                if old and len(old) < 400_000:
                    fn = fixes.functions_at(f.path, old, f.touched_old_lines())
                    if fn:
                        funcs[f.old_path or f.path] = [list(x) for x in fn]
            if not funcs:
                continue
            n += 1
            cases.append({"id": r["id"], "cve": r["cve"], "package": pkg, "repo": c.repo, "fix": c.sha, "parent": c.parent,
                          "class": cls, "cwes": r["cwes"], "published": r["published"], "functions": funcs,
                          "new_paths": {f.old_path or f.path: f.path for f in js}})
            print(f"{len(cases):3} {cls:20} {r['id']} {c.repo}", flush=True)
    return cases


def in_funcs(line: int, funcs: list) -> bool:
    return any(s <= line <= e for _, s, e in funcs)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=40)
    ap.add_argument("--out", default="")
    a = ap.parse_args(argv)
    if SET.is_file():
        cases = json.loads(SET.read_text())
    else:
        cases = build(a.per_class)
        SET.write_text(json.dumps(cases, indent=1) + "\n")
    dets = modules.select(["js/*"])
    tally: dict[str, Counter] = defaultdict(Counter)
    for i, c in enumerate(cases):
        half = "dev" if i % 2 == 0 else "test"         # tune on the even cases only; report the odd ones apart
        t = tally[c["class"]]
        th = tally[half]
        t["cases"] += 1
        th["cases"] += 1
        found = silent_after = False
        for rel, funcs in c["functions"].items():
            old = fixes.file_at(c["repo"], c["parent"], rel)
            new_rel = c["new_paths"].get(rel, rel)
            new = fixes.file_at(c["repo"], c["fix"], new_rel)
            if old is None:
                continue
            hits = modules.check_text(rel, old, dets, [])
            t["findings"] += len(hits)
            here = [(d.name, h.line) for d, h in hits if in_funcs(h.line, funcs)]
            if here:
                found = True
                t["rules:" + ",".join(sorted({n.split("/")[-1] for n, _ in here}))] += 1
                if new is not None:
                    names = {f[0] for f in funcs}
                    new_funcs = [list(x) for x in fixes.js_functions(new, new_rel) if x[0] in names]
                    after = [h for d, h in modules.check_text(new_rel, new, dets, []) if in_funcs(h.line, new_funcs)]
                    silent_after = silent_after or not after
        t["recall"] += found
        t["pair_correct"] += found and silent_after
        th["recall"] += found
        th["pair_correct"] += found and silent_after
        print(f"{c['id']:22} {c['class']:20} {'FOUND' if found else '-':5} {'pair' if found and silent_after else ''}", flush=True)
    total: Counter = Counter()
    for cls, t in sorted(tally.items()):
        if cls not in ("dev", "test"):
            total.update({k: v for k, v in t.items() if not k.startswith("rules:")})
        print(f"{cls:20} cases {t['cases']:3}  recall {t['recall']:3}  pair-correct {t['pair_correct']:3}  findings {t['findings']}")
    print(f"{'all':20} cases {total['cases']:3}  recall {total['recall']:3}  pair-correct {total['pair_correct']:3}  "
          f"findings {total['findings']}")
    if a.out:
        Path(a.out).write_text(json.dumps({k: dict(v) for k, v in tally.items()}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
