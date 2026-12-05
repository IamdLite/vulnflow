"""Third sealed set: repositories in no other set, up to 120 MB, at most CAP cases per class. Only counts are printed.

usage: python scripts/build_heldout3.py [CAP]
"""
import hashlib, sys
from collections import Counter, defaultdict
from vulnflow import bench
CAP = int(sys.argv[1]) if len(sys.argv) > 1 else 16
B = bench.ROOT / "bench"
old = {c["repo"] for f in ("cases", "dev", "heldout", "heldout2") for c in bench.load_dataset(B / f"{f}.json")}
seen, out = {r.lower() for r in old}, []
classes = sorted(bench.CLASSES)
for cls in classes:                          # rare classes are sampled like common ones
    got = bench.build(CAP, [cls], seed=9173, since="2015-01-01", per_repo=1, max_repo_mb=120, exclude=set(old) | seen,
                      progress=lambda m: print(".", end="", flush=True))
    for c in got:
        r = c["repo"].lower()
        if r not in seen:
            seen.add(r); out.append(c)
p = bench.save_dataset(out, B / "heldout3.json")
(B / "heldout3.sha256").write_text(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  bench/heldout3.json\n")
print("\nheldout3", len(out), Counter(c["class"] for c in out))
