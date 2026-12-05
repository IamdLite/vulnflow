"""Fourth sealed set (drawn 2026-12-05, before any 0.8 measurement): repositories in no other set, up to 400 MB, at most CAP cases per class. Only counts are printed.

usage: python scripts/build_heldout4.py [CAP]
"""
import hashlib, sys
from collections import Counter
from vulnflow import bench
CAP = int(sys.argv[1]) if len(sys.argv) > 1 else 16
B = bench.ROOT / "bench"
old = {c["repo"] for f in ("cases", "dev", "heldout", "heldout2", "heldout3") for c in bench.load_dataset(B / f"{f}.json")}
seen, out = {r.lower() for r in old}, []
classes = sorted(bench.CLASSES)
for cls in classes:                          # rare classes are sampled like common ones
    got = bench.build(CAP, [cls], seed=40417, since="2015-01-01", per_repo=1, max_repo_mb=400, exclude=set(old) | seen,
                      progress=lambda m: print(".", end="", flush=True))
    for c in got:
        r = c["repo"].lower()
        if r not in seen:
            seen.add(r); out.append(c)
p = bench.save_dataset(out, B / "heldout4.json")
(B / "heldout4.sha256").write_text(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  bench/heldout4.json\n")
print("\nheldout4", len(out), Counter(c["class"] for c in out))
