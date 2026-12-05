"""Fast tuning loop: external analysers are cached per case; modules + codemap + merge + rank are re-run.

usage: python scripts/tune.py [--v] [--dump] [--prove] [--certain] [--guards] [--tools=bandit,semgrep,modules,codemap]
Tuning cases only. --dump writes features.pkl for scripts/train_ranker.py. --prove attaches cached experiment results (scripts/prove_cache.py). Never point it at a sealed set."""
import sys,json,pickle,time,concurrent.futures as cf
from pathlib import Path
from vulnflow import bench, normalize, triage, codemap as cm, modules
from vulnflow.adapters import BanditAdapter, SemgrepAdapter
import tempfile
DUMP='--dump' in sys.argv; DUMPD=Path.home()/'.cache/vulnflow/bench-dev/feat'; DUMPD.mkdir(exist_ok=True,parents=True)
W=Path.home()/'.cache/vulnflow/bench-dev'; C=W/'raw'; C.mkdir(exist_ok=True,parents=True)
def ext(case):
    p=C/(case['id']+'.pkl')
    if p.exists():
        o=pickle.loads(p.read_bytes())
        for fs in o.values():
            for f in fs:
                for k in ('signals','why'):
                    if k not in f.__dict__: setattr(f,k,[])
        return o
    root=bench.checkout(case,W); out={}
    for a in (BanditAdapter(),SemgrepAdapter()):
        with tempfile.TemporaryDirectory() as d:
            try: out[a.name]=a.run('t',root,Path(d)).findings
            except Exception as e: out[a.name]=[]; print(case['id'],a.name,type(e).__name__,str(e)[:120],file=sys.stderr)
    p.write_bytes(pickle.dumps(out)); return out
PROVE='--prove' in sys.argv; PD=W/'prove'
CERTAIN='--certain' in sys.argv; GUARDS='--guards' in sys.argv
def merged(case, tools=('bandit','semgrep','modules','codemap')):
    """Findings of one case after merging, before ranking (the hunt pipeline without the external services)."""
    root=W/'src'/case['id']; raw=ext(case); every=[]
    for t in ('bandit','semgrep'):
        if t in tools: every+=raw[t]
    if 'modules' in tools: every+=modules.scan('t',root)
    if CERTAIN and (W/'certain'/(case['id']+'.pkl')).exists():      # scripts/certain_eval.py caches them
        for f in pickle.loads((W/'certain'/(case['id']+'.pkl')).read_bytes()):
            f.target='t'; every.append(f)
    cmap=cm.build(root) if 'codemap' in tools else None
    if cmap: every+=normalize.flow_findings('t',cmap)
    if cmap: normalize.categorise(every,cmap)
    m=normalize.normalise(every)
    normalize.categorise(m,cmap)
    if GUARDS:
        from vulnflow import guards
        lib=guards.library_without(case['repo'])     # this project's own fix must not count as evidence
        for f in m:
            got=guards.present(f,root,lib)
            if got: f.signals=sorted({*f.signals,'learned guard present'})
    return m, root
def one(case, tools=('bandit','semgrep','modules','codemap')):
    t0=time.time(); m,root=merged(case,tools)
    if PROVE and (PD/(case['id']+'.json')).exists():
        from vulnflow.prove import evidence
        ev=evidence.from_json(json.loads((PD/(case['id']+'.json')).read_text()))
        m+=evidence.attach(m,ev,root,'t')
    if DUMP:
        from vulnflow import ranker
        ctx=ranker.Context(m,root); code=[f for f in m if triage.is_code(f)]
        fam=bench.family(case['cwes'])|bench.CLASSES.get(case['class'],set())
        rows=[];y=[];meta=[]
        for f in code:
            pth=bench._match_path(f.location.path,case['files']); ln=f.location.start_line
            ok=bool(pth) and bool(fam&set(f.cwe)) and (any(abs(ln-l)<=3 for l in case['files'][pth]) or any(a<=ln<=b for _,a,b in case['functions'].get(pth,[])))
            g=ranker.group(f.cwe); nm,st,_=ranker.enclosing(root,f); meta.append(((f.location.path,nm,st,g),f.rule_ids or [f.rule_id],g,bool(nm)))
            rows.append(ranker.features(f,ctx)); y.append(int(ok))
        (DUMPD/(case['id']+'.pkl')).write_bytes(pickle.dumps({'id':case['id'],'repo':case['repo'],'rows':rows,'meta':meta,'y':y}))
    r=triage.rank(m,root)
    best,per=bench.score(case,r)
    n=sum(1 for f in r if f.category not in ('dependency','secret','config') and not f.package)
    R=bench.CaseResult(case['id'],case['cve'],case['class'],case['repo'],n,time.time()-t0,best,per); P=bench.positions(case,r); R.ranks,R.chance10,R.class_rank,R.queue,R.in_queue=P['ranks'],P['chance10'],P['class_rank'],P['queue'],P['in_queue']
    return R
if __name__=='__main__':
    args=[a for a in sys.argv[1:] if not a.startswith('--')]
    tools=next((a[8:].split(',') for a in sys.argv if a.startswith('--tools=')),('bandit','semgrep','modules','codemap'))
    cases=[c for f in args for c in bench.load_dataset(Path(f))] if args else bench.load_set('tuning')
    with cf.ProcessPoolExecutor(3) as ex: rs=list(ex.map(one,cases,[tools]*len(cases)))
    if '--v' in sys.argv:
        for r in rs:
            b=r.best; print(f"{r.cls:18}{r.cve:18}{r.repo:45}{r.findings:5} {r.seconds:4.0f}s ", r.ranks,(b.level,b.same_class,b.tools,b.location) if b else 'MISS')
    if DUMP: Path('features.pkl').write_bytes(pickle.dumps([pickle.loads((DUMPD/(c['id']+'.pkl')).read_bytes()) for c in cases]))
    s=bench.summarise(rs); print({k:v for k,v in s.items() if k not in('by_class','by_tool')})
    print(s['by_class']); print(s['by_tool'])
