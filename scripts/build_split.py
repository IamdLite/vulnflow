"""Build the tuning (dev) and held-out benchmark sets: disjoint repositories, classes kept balanced.

Only counts are printed: nobody should read the held-out cases while tuning.
"""
import json, sys
from collections import Counter, defaultdict
from vulnflow import bench

n = int(sys.argv[1]) if len(sys.argv) > 1 else 160
old = bench.load_dataset()
done = []
cases = bench.build(n, seed=2027, per_repo=1, max_repo_mb=40, exclude={c["repo"] for c in old},
                    progress=lambda m: print(".", end="", flush=True))
by = defaultdict(list)
for c in cases:
    by[c["class"]].append(c)
dev, held = [], []
for cls, cs in sorted(by.items()):
    for i, c in enumerate(cs):
        (dev if i % 2 else held).append(c)
bench.save_dataset(dev, bench.ROOT / "bench" / "dev.json")
bench.save_dataset(held, bench.ROOT / "bench" / "heldout.json")
print("\ndev", len(dev), Counter(c["class"] for c in dev), "\nheldout", len(held), Counter(c["class"] for c in held))
