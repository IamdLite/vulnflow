"""Run `prove` on whole benchmark projects the way `hunt --prove` does (the functions of the 150 best-ranked findings,
plus checks, regexes and parsers) and cache the results for scripts/tune.py --prove.

usage: python scripts/prove_cache.py SET [--jobs=4] [--seconds=150] [--redo]
Tuning sets only while developing; a sealed set is run once, with frozen code, by `bench run --set ... --tools ...,prove`."""
import sys, json, time, concurrent.futures as cf
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import tune                                              # noqa: E402
from vulnflow import bench, triage, prove                # noqa: E402
from vulnflow.prove import evidence                      # noqa: E402
opt = dict(a[2:].partition('=')[::2] for a in sys.argv if a.startswith('--'))
SECONDS = int(opt.get('seconds', 150))
OUT = tune.W / 'prove'


def one(case):
    p = OUT / (case['id'] + '.json')
    if p.exists() and 'redo' not in opt:
        return case['id'], 'cached', 0
    t0 = time.time()
    try:
        m, root = tune.merged(case)
        ranked = triage.rank(m, root)
        res = prove.run(root, evidence.plan(root, ranked), SECONDS)
        evidence.save(res, p)
        return case['id'], f"{sum(r.proven for r in res)} proven of {len(res)}", time.time() - t0
    except Exception as e:
        return case['id'], f"ERROR {type(e).__name__}: {str(e)[:200]}", time.time() - t0


if __name__ == '__main__':
    cases = bench.load_set([a for a in sys.argv[1:] if not a.startswith('--')][0])
    prove.ensure_image()
    with cf.ThreadPoolExecutor(int(opt.get('jobs', 4))) as ex:
        for i, (cid, msg, s) in enumerate(ex.map(one, cases), 1):
            print(i, cid, msg, f"{s:.0f}s", flush=True)
