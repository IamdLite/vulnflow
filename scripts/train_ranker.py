"""Fit the ranking weights on the TUNING cases (bench/cases.json + bench/dev.json), never on bench/heldout.json.

For every case the finding(s) in the code the fix changed (same weakness class) should score above the
other findings of the project: a pairwise logistic model with L2 regularisation, each case weighted equally.
Cross-validation by repository is printed so over-fitting is visible.
"""
import json, pickle, sys, time
from collections import defaultdict
from pathlib import Path
import numpy as np
from vulnflow import bench, ranker, triage

L2 = float(sys.argv[2]) if len(sys.argv) > 2 else 0.02


def load(feature_file):
    return pickle.loads(Path(feature_file).read_bytes())      # [{id, repo, rows:[{feature:val}], y:[0/1], fn:[key], rule:[..]}]


def fit(cases, names, l2=L2, epochs=400, lr=0.15):
    idx = {n: i for i, n in enumerate(names)}
    data = []
    rng = np.random.default_rng(0)
    for c in cases:
        y = np.array(c["y"], bool)
        if not y.any() or y.all():
            continue
        X = np.zeros((len(y), len(names)))
        for r, row in enumerate(c["rows"]):
            for k, v in row.items():
                if k in idx:
                    X[r, idx[k]] = v
        data.append((X[y], X[~y][rng.permutation((~y).sum())[:400]]))
    w = np.zeros(len(names)); m = np.zeros_like(w); v = np.zeros_like(w)
    for t in range(1, epochs + 1):
        g = l2 * w
        for P, N in data:
            s = N @ w
            sm = np.exp(s - s.max()); Z = sm.sum(); pn = sm / Z; lse = np.log(Z) + s.max()
            # best positive should beat the soft maximum of the negatives
            sp = P @ w; q = np.exp(sp - sp.max()); q /= q.sum()
            best = np.log(np.exp(sp - sp.max()).sum()) + sp.max()
            p = 1 / (1 + np.exp(np.clip(best - lse, -30, 30)))
            g += p * (pn @ N - q @ P) / len(data)
        m = .9 * m + .1 * g; v = .999 * v + .001 * g * g
        w -= lr * (m / (1 - .9 ** t)) / (np.sqrt(v / (1 - .999 ** t)) + 1e-8) * (0.3 if t > 250 else 1)
    return w


def diversify(c, s):
    """The same penalties as vulnflow.triage.rank."""
    if "meta" not in c:
        return s
    s = s.copy(); fn_seen, rule_seen, file_seen = defaultdict(int), defaultdict(int), defaultdict(int)
    for j in np.argsort(-s, kind="stable"):
        fn, rules, g, named = c["meta"][j]
        rule = min(rules, key=lambda r: (rule_seen[r], r))
        if named and fn_seen[fn]:
            s[j] += triage.SAME_FUNCTION
        s[j] += triage.SAME_RULE * min(rule_seen[rule], triage.SAME_RULE_MAX) + triage.SAME_FILE_CLASS * min(file_seen[fn[0], g], 3)
        fn_seen[fn] += 1; rule_seen[rule] += 1; file_seen[fn[0], g] += 1
    return s


def rank_of(c, w, names):
    idx = {n: i for i, n in enumerate(names)}
    s = np.array([sum(w[idx[k]] * v for k, v in row.items() if k in idx) for row in c["rows"]])
    s = diversify(c, s)
    order = np.argsort(-s, kind="stable")
    return next((i + 1 for i, j in enumerate(order) if c["y"][j]), None)


def main():
    cases = load(sys.argv[1])
    freq = defaultdict(int)
    for c in cases:
        for k in {k for row in c["rows"] for k in row}:
            freq[k] += 1
    names = sorted(k for k, n in freq.items() if n >= 4)
    usable = [c for c in cases if any(c["y"])]
    repos = sorted({c["repo"] for c in cases}); rng = np.random.default_rng(1); rng.shuffle(repos)
    ranks = []
    for k in range(5):
        hold = set(repos[k::5])
        w = fit([c for c in cases if c["repo"] not in hold], names)
        ranks += [rank_of(c, w, names) for c in usable if c["repo"] in hold]
    n = len(cases)
    print(f"cases {n}, with a hit {len(usable)}; CV: top-5 {100*sum(r<=5 for r in ranks)/n:.1f}%  "
          f"top-10 {100*sum(r<=10 for r in ranks)/n:.1f}%  top-25 {100*sum(r<=25 for r in ranks)/n:.1f}%  MRR {sum(1/r for r in ranks)/n:.3f}")
    w = fit(cases, names)
    out = {"trained": time.strftime("%Y-%m-%d"), "cases": len(cases), "l2": L2,
           "weights": {k: round(float(x), 3) for k, x in zip(names, w) if abs(x) >= 0.01}}
    ranker.WEIGHTS.parent.mkdir(exist_ok=True)
    record = defaultdict(lambda: [0, 0, 0])               # module: [reports, projects with a report, CVEs found]
    for c in cases:
        seen, found = set(), set()
        for row, y in zip(c["rows"], c["y"]):
            for k in row:
                if k.startswith("module ") and "/" in k:
                    record[k[7:]][0] += 1
                    seen.add(k[7:])
                    if y:
                        found.add(k[7:])
        for k in seen:
            record[k][1] += 1
        for k in found:
            record[k][2] += 1
    if "--dry" not in sys.argv:
        (ranker.WEIGHTS.parent / "track_record.json").write_text(json.dumps({"cases": len(cases), "modules": dict(sorted(record.items()))}, indent=0))
    if "--dry" not in sys.argv:
        ranker.WEIGHTS.write_text(json.dumps(out, indent=0, sort_keys=True))
    for k, x in sorted(out["weights"].items(), key=lambda kv: -abs(kv[1]))[:25]:
        print(f"  {x:+.2f}  {k}")


main()
