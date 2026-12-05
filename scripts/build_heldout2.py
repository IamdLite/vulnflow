"""Second sealed set: repositories that occur in no other set. Only counts are printed."""
import hashlib, sys
from collections import Counter
from vulnflow import bench
B = bench.ROOT / "bench"
old = {c["repo"] for f in ("cases", "dev", "heldout") for c in bench.load_dataset(B / f"{f}.json")}
low = {r.lower() for r in old}
cases = bench.build(int(sys.argv[1]), seed=4051, per_repo=1, max_repo_mb=40, exclude=old, progress=lambda m: print(".", end="", flush=True))
seen, out = set(), []
for c in cases:
    r = c["repo"].lower()
    if r not in low and r not in seen:
        seen.add(r); out.append(c)
p = bench.save_dataset(out, B / "heldout2.json")
(B / "heldout2.sha256").write_text(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  bench/heldout2.json\n")
print("\nheldout2", len(out), Counter(c["class"] for c in out))
