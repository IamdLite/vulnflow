"""Evidence benchmark: run `prove` on the code before and after the fix of published CVEs.

usage: python scripts/prove_bench.py SET OUT.json [--full] [--seconds=N] [--jobs=N] [--only=oracle,..] [--limit=N]
Default: only the files the fix changed (cheap; measures what the experiments can show). --full: the whole project
(measures noise). A proof counts for a case when it is in a function the fix changed and of the same class; it is
*confirmed by the control* when the same experiment no longer succeeds on the fixed file."""
import sys, json, time, concurrent.futures as cf
from pathlib import Path
from vulnflow import bench, fixes, modules, prove
W = Path.home() / '.cache/vulnflow/bench-dev'
opt = dict(a[2:].partition('=')[::2] for a in sys.argv if a.startswith('--'))
FULL, SECONDS, ONLY = 'full' in opt, int(opt.get('seconds', 240)), set(filter(None, opt.get('only', '').split(',')))


def hit(case, r):
    p = bench._match_path(r.job.rel, case['files'])
    if not p:
        return False, False
    fam = bench.family(case['cwes']) | bench.CLASSES.get(case['class'], set())
    fn = any(a <= r.job.end and r.job.line <= b for _, a, b in case['functions'].get(p, [])) or any(r.job.line - 3 <= l <= r.job.end + 3 for l in case['files'][p])
    return fn, r.job.cwe in fam


def one(case):
    t0 = time.time()
    try:
        root = bench.checkout(case, W)
        found = modules.scan('t', root) if FULL else []
        where = None if FULL else lambda rel: bench._match_path(rel, case['files']) is not None
        jobs = prove.collect(root, found, ONLY or None, where)
        res = prove.run(root, jobs, SECONDS)
        overlay = {}
        for p in case['files']:
            rel = next((x for x in (p,) if (root / x).is_file()), None)
            text = fixes.file_at(case['repo'], case['fix'], p)
            if rel and text is not None:
                overlay[rel] = text
        proven = [r for r in res if r.proven]
        again = [r for r in proven if r.job.rel in overlay]
        # the same experiments on the fixed files (functions are matched by name; a regex by its file and function)
        after = {}
        if again:
            j2 = prove.collect(root, [], {r.job.oracle for r in again}, lambda rel: rel in {r.job.rel for r in again}, overlay, {k: 10**6 for k in prove.LIMITS})
            want = {(r.job.oracle, r.job.rel, r.job.qualname, r.job.param) for r in again}
            j2 = [j for j in j2 if (j.oracle, j.rel, j.qualname, j.param) in want]
            for r in prove.run(root, j2, SECONDS, overlay):
                k = (r.job.oracle, r.job.rel, r.job.qualname, r.job.param, r.job.extra.get('pattern', ''))
                after[k] = (r.verdict, r.detail)
        out = []
        for r in proven:
            k = (r.job.oracle, r.job.rel, r.job.qualname, r.job.param, r.job.extra.get('pattern', ''))
            fn, same = hit(case, r)
            ctl = ''
            if r.job.rel in overlay:
                a = after.get(k)
                ctl = 'removed' if a is None else a[0]
                if a and a[0] == r.verdict and a[1].get('input') != r.detail.get('input'):
                    ctl = 'other input'
                if a and a[0] == r.verdict and r.job.oracle in ('slow', 'regex') and a[1].get('chars', 0) > 5 * r.detail.get('chars', 10**9):
                    ctl = 'faster'
            out.append({'oracle': r.job.oracle, 'verdict': r.verdict, 'rel': r.job.rel, 'fn': r.job.qualname, 'line': r.job.line, 'param': r.job.param, 'detail': r.detail, 'hit': fn, 'same': same, 'control': ctl,
                        'pattern': r.job.extra.get('pattern', '')[:300]})
        c = {}
        for r in res:
            c.setdefault(r.job.oracle, {}).setdefault(r.verdict, 0)
            c[r.job.oracle][r.verdict] += 1
        why = [(r.job.oracle, r.job.qualname, r.detail.get('why', '')) for r in res if r.verdict == 'inconclusive' and hit(case, r)[0]]
        return {'id': case['id'], 'cve': case['cve'], 'class': case['class'], 'repo': case['repo'], 'proofs': out, 'counts': c, 'why': why, 'seconds': time.time() - t0}
    except Exception as e:
        return {'id': case['id'], 'cve': case['cve'], 'class': case['class'], 'repo': case['repo'], 'proofs': [], 'counts': {}, 'why': [], 'error': f'{type(e).__name__}: {e}'[:300], 'seconds': time.time() - t0}


if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    cases = bench.load_set(args[0])
    if 'limit' in opt:
        import random
        cases = random.Random(3).sample(cases, int(opt['limit']))
    prove.ensure_image()
    out = []
    with cf.ThreadPoolExecutor(int(opt.get('jobs', 4))) as ex:
        for i, r in enumerate(ex.map(one, cases), 1):
            out.append(r)
            good = [p for p in r['proofs'] if p['hit'] and p['same']]
            print(i, r['class'], r['cve'], r['repo'], f"{r['seconds']:.0f}s", r.get('error', ''), len(r['proofs']), [(p['oracle'], p['verdict'], p['fn'], p['control']) for p in good][:4], flush=True)
            Path(args[1]).write_text(json.dumps(out, indent=1))
    ok = [r for r in out if not r.get('error')]
    def n(f): return sum(any(f(p) for p in r['proofs']) for r in ok)
    print('cases', len(ok), 'proof in the changed function', n(lambda p: p['hit']), 'same class', n(lambda p: p['hit'] and p['same']),
          'control holds', n(lambda p: p['hit'] and p['same'] and p['control'] in ('held', 'removed', 'faster', 'inconclusive')), 'strict', n(lambda p: p['hit'] and p['same'] and p['control'] in ('held', 'faster')),
          'proofs', sum(len(r['proofs']) for r in ok))
