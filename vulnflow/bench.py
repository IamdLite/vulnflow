"""Benchmark: does VulnFlow find bugs that are known to exist?

Ground truth comes from published advisories with exactly one fix commit on GitHub. For each
case VulnFlow checks out the commit *before* the fix (the vulnerable code), runs `hunt` on it,
and asks whether a finding lands where the fix changed the code:

    line      within 3 lines of a line the fix removed/changed
    function  in a function the fix changed
    file      in a file the fix changed

A hit counts when the finding's CWE is in the advisory's bug class ("same class"). Recall is
reported per level, per bug class and per analyser, together with the rank of the hit among all
code findings (a hit ranked 300th is not much help) and the number of findings (noise).

Only public source code is analysed, in a separate workspace with its own scope file and audit
log; nothing is executed and no service is contacted except GitHub to download the code.
"""
from __future__ import annotations

import hashlib
import json
import random
import shutil
import subprocess
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import fixes, tools
from .discover import CLASSES, advisory_index, github_token

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "bench" / "cases.json"
# heldout (set 1) and heldout2 were each measured once and then joined the tuning data; heldout3 is the sealed set
SETS = {"tuning": ("cases.json", "dev.json", "heldout.json", "heldout2.json"), "cases": ("cases.json",), "dev": ("dev.json",),
        "heldout": ("heldout.json",), "heldout2": ("heldout2.json",), "heldout3": ("heldout3.json",), "heldout4": ("heldout4.json",)}
RESULTS = ROOT / "bench" / "results"
WORK = tools.CACHE / "bench"
LEVELS = ("line", "function", "file")
EXCLUDED_TOOLS = {"variants"}       # rules mined from fixes would see the answer; benchmarked separately


def family(cwes) -> set[str]:
    out = set(cwes)
    for members in CLASSES.values():
        if members & out:
            out |= members
    return out


# ------------------------------------------------------------------------------------------ dataset
def build(n: int = 40, classes: list[str] | None = None, seed: int = 7, since: str = "2019-01-01",
          max_repo_mb: int = 80, per_repo: int = 2, exclude: set[str] | None = None,
          progress: Callable[[str], None] = print) -> list[dict]:
    """Sample `n` advisories (round-robin over bug classes) whose single fix commit changed Python code.

    `exclude`: repositories (lower case) that must not be sampled -- keeps a held-out set apart from the tuning set."""
    exclude = {x.lower() for x in exclude or set()}
    index = advisory_index()
    pool: dict[str, list] = defaultdict(list)
    seen = set()
    for pkg, recs in index.items():
        for r in recs:
            cls = [c for c in r["classes"] if not classes or c in classes]
            commits = sorted({u for u in r["fixes"] if fixes.COMMIT_RX.search(u)})
            if not cls or r["published"] < since or len(commits) != 1 or r["id"] in seen:
                continue
            seen.add(r["id"])
            pool[cls[0]].append((pkg, r, commits[0]))
    rng = random.Random(seed)
    for v in pool.values():
        rng.shuffle(v)
    order = []
    while any(pool.values()):
        for c in sorted(pool):
            if pool[c]:
                order.append(pool[c].pop())
    token = github_token()
    cases: list[dict] = []
    per: Counter = Counter()
    sizes: dict[str, int] = {}
    for pkg, r, url in order:
        if len(cases) >= n:
            break
        guess = fixes.COMMIT_RX.search(url).group(1)        # cheap check first: no request for a repository already used
        if per[guess] >= per_repo or guess.lower() in exclude or sizes.get(guess, 0) > max_repo_mb * 1024:
            continue
        c = fixes.commit_from_url(url, token)
        if not c or not c.parent or per[c.repo] >= per_repo or c.repo.lower() in exclude:
            continue
        py = [f for f in c.code_files() if f.path.endswith(".py")]
        if not py or len(py) > 6 or not any(f.touched_old_lines() for f in py):
            continue
        if c.repo not in sizes:
            try:
                meta = fixes._cached(f"repo-{c.repo.replace('/', '__')}",
                                     lambda: {"size": (fixes._gh(f"{fixes.GH}/repos/{c.repo}", token) or {}).get("size", 10**9)}) or {}
            except Exception:
                meta = {}
            sizes[c.repo] = int(meta.get("size", 10**9))
        if sizes[c.repo] > max_repo_mb * 1024:
            continue
        files, funcs = {}, {}
        for f in py:
            old = fixes.file_at(c.repo, c.parent, f.old_path or f.path)
            if old is None:
                continue
            lines = f.touched_old_lines()
            files[f.path] = lines
            funcs[f.path] = [list(x) for x in fixes.functions_at(f.path, old, lines)]
        if not files:
            continue
        per[c.repo] += 1
        case = {"id": r["id"], "cve": r["cve"], "package": pkg, "repo": c.repo, "fix": c.sha, "parent": c.parent,
                "cwes": r["cwes"], "class": [x for x in r["classes"] if not classes or x in classes][0],
                "published": r["published"], "summary": r["summary"], "files": files, "functions": funcs}
        cases.append(case)
        progress(f"{len(cases):3}/{n} {case['class']:18} {case['cve'] or case['id']:20} {c.repo}")
    return cases


def save_dataset(cases: list[dict], path: Path = DATASET) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "built": time.strftime("%Y-%m-%d"), "cases": cases}, indent=1))
    return path


def load_dataset(path: Path = DATASET) -> list[dict]:
    return json.loads(path.read_text())["cases"]


# ------------------------------------------------------------------------------------------ running
def load_set(name: str) -> list[dict]:
    """A named set. ``tuning`` was used to write modules and fit the ranking; ``heldout3`` never was."""
    folder = ROOT / "bench"
    if name.startswith("heldout"):
        want = (folder / f"{name}.sha256").read_text().split()[0]
        if hashlib.sha256((folder / f"{name}.json").read_bytes()).hexdigest() != want:
            raise ValueError(f"bench/{name}.json differs from bench/{name}.sha256: the sealed set was changed")
    cases = [c for f in SETS[name] for c in load_dataset(folder / f)]
    if name == "heldout":             # one repository was sampled for both sets: it counts as tuning only
        seen = {c["repo"].lower() for f in ("cases.json", "dev.json") for c in load_dataset(folder / f)}
        cases = [c for c in cases if c["repo"].lower() not in seen]
    return cases


def checkout(case: dict, work: Path = WORK, rev: str = "parent") -> Path:
    """The vulnerable revision (parent of the fix), or with ``rev="fix"`` the fixed one; fetched with depth 1."""
    if rev == "fix":
        return _checkout_fix(case, work)
    dest = work / "src" / case["id"]
    if (dest / ".vulnflow-ok").is_file():
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    git = ["git", "-C", str(dest)]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["remote", "add", "origin", f"https://github.com/{case['repo']}.git"], check=True)
    r = subprocess.run(git + ["fetch", "-q", "--depth", "1", "origin", case["parent"]], timeout=900,
                       capture_output=True)
    if r.returncode == 0:
        subprocess.run(git + ["checkout", "-q", "FETCH_HEAD"], check=True, capture_output=True)
    else:       # some servers refuse a bare parent sha: fetch the fix with one parent and step back
        subprocess.run(git + ["fetch", "-q", "--depth", "2", "origin", case["fix"]], check=True, timeout=900,
                       capture_output=True)
        subprocess.run(git + ["checkout", "-q", "FETCH_HEAD~1"], check=True, capture_output=True)
    (dest / ".vulnflow-ok").write_text(case["parent"])
    return dest


def _checkout_fix(case: dict, work: Path) -> Path:
    dest = work / "src" / f"{case['id']}-fixed"
    if (dest / ".vulnflow-ok").is_file():
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    git = ["git", "-C", str(dest)]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["remote", "add", "origin", f"https://github.com/{case['repo']}.git"], check=True)
    subprocess.run(git + ["fetch", "-q", "--depth", "1", "origin", case["fix"]], check=True, timeout=900, capture_output=True)
    subprocess.run(git + ["checkout", "-q", "FETCH_HEAD"], check=True, capture_output=True)
    (dest / ".vulnflow-ok").write_text(case["fix"])
    return dest


def kloc(root: Path) -> float:
    """Thousands of lines of Python/JS/TS source in a checkout (the denominator of findings per KLOC)."""
    n = 0
    for p in root.rglob("*"):
        if p.suffix in (".py", ".js", ".mjs", ".cjs", ".ts") and ".git" not in p.parts and p.is_file():
            try:
                with p.open("rb") as fh:
                    n += sum(1 for _ in fh)
            except OSError:
                continue
    return round(n / 1000, 2)


def fixed_flags(case: dict, root: Path, findings) -> int:
    """Same-class findings still inside the fixed functions of the *fixed* revision.

    The fix removed the weakness there, so each one is a false positive on that code: the tool cannot tell the
    fixed function from the vulnerable one. Functions are found again by name (the fix moves lines); files
    without a changed function fall back to the changed lines, +-3.
    """
    from .ranker import _functions
    fam = family(case["cwes"]) | CLASSES.get(case["class"], set())
    spans: dict[str, list[tuple[int, int]]] = {}
    for p, lines in case["files"].items():
        names = {q.rsplit(".", 1)[-1] for q, *_ in case["functions"].get(p, [])}
        if names:
            spans[p] = [(s, e) for n, s, e in _functions(str(root / p)) if n in names]
        else:
            spans[p] = [(max(ln - 3, 1), ln + 3) for ln in lines]
    n = 0
    for f in findings:
        if f.category in ("dependency", "secret", "config") or f.package or not fam & set(f.cwe):
            continue
        p = _match_path(f.location.path, spans)
        if p and any(s <= f.location.start_line <= e for s, e in spans[p]):
            n += 1
    return n


def _scope(cases: list[dict], work: Path) -> Path:
    path = work / "scope.yml"
    lines = ["researcher: VulnFlow benchmark (historical, already fixed advisories)",
             "policy_accepted: vulnflow-cvd-1.0", "sandbox: {network: false}", "targets:"]
    for c in cases:
        lines.append(f"  - name: {target_name(c)}\n    source: src/{c['id']}\n"
                     f"    notes: {json.dumps(c['repo'] + ' @ ' + c['parent'][:12] + ' (before fix of ' + c['id'] + ')')}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")
    return path


def target_name(case: dict) -> str:
    return "bench-" + case["id"].lower()


@dataclass
class Hit:
    level: str
    same_class: bool
    rank: int
    tools: list[str]
    finding: str
    location: str
    cwe: list[str]


@dataclass
class CaseResult:
    id: str
    cve: str
    cls: str
    repo: str
    findings: int
    seconds: float
    best: Hit | None = None
    per_tool: dict = field(default_factory=dict)        # tool -> best Hit (same class) or None
    error: str = ""
    ranks: dict = field(default_factory=dict)           # level -> best rank of a same-class finding at that level or closer
    chance10: float = 0.0                               # probability that a random order puts a function-level hit in the top 10
    class_rank: int = 0                                 # rank among findings of the same bug class (a class-focused hunt)
    failed_tools: dict = field(default_factory=dict)     # analyser -> error: a silent failure would look like a miss
    note: str = ""
    kloc: float = 0.0                                   # size of the checkout (findings per KLOC = findings / kloc)
    fixed_flags: int = -1                               # --paired: same-class findings left in the fixed functions after the fix
    pair: str = ""                                      # --paired: correct (found, silent after fix) | flagged-after-fix | "" (not found)
    queue: int = -1                                     # code findings at or above the review floor (shown by default)
    in_queue: bool = False                              # a function-level hit is in that queue


def _match_path(fpath: str, files: dict) -> str | None:
    for p in files:
        if fpath == p or p.endswith("/" + fpath) or fpath.endswith("/" + p):
            return p
    return None


def positions(case: dict, findings) -> dict:
    """Ranks of the true location: overall, within its bug class, and the chance level for this list length."""
    code = sorted((f for f in findings if f.category not in ("dependency", "secret", "config") and not f.package),
                  key=lambda f: -f.priority)
    fam = family(case["cwes"]) | CLASSES.get(case["class"], set())
    out, hits, in_class, class_rank = {}, 0, 0, 0
    for i, f in enumerate(code, 1):
        same = bool(fam & set(f.cwe))
        in_class += same
        p = _match_path(f.location.path, case["files"])
        if not p or not same:
            continue
        line = f.location.start_line
        near = any(abs(line - l) <= 3 for l in case["files"][p])
        func = near or any(s <= line <= e for _, s, e in case["functions"].get(p, []))
        for lvl, ok in (("line", near), ("function", func), ("file", True)):
            if ok:
                out.setdefault(lvl, i)
        if func:
            hits += 1
            class_rank = class_rank or in_class
    from .triage import REVIEW_FLOOR
    queue = sum(1 for f in code if f.priority >= REVIEW_FLOOR)
    n, miss = len(code), 1.0
    for k in range(min(10, n)):
        miss *= max(n - hits - k, 0) / (n - k)
    return {"ranks": out, "chance10": round(1 - miss, 4) if hits else 0.0, "class_rank": class_rank,
            "queue": queue, "in_queue": "function" in out and out["function"] <= queue}


def score(case: dict, findings) -> tuple[Hit | None, dict]:
    code = [f for f in findings if f.category not in ("dependency", "secret", "config") and not f.package]
    ranked = sorted(code, key=lambda f: -f.priority)
    rank_of = {f.id: i + 1 for i, f in enumerate(ranked)}
    fam = family(case["cwes"]) | CLASSES.get(case["class"], set())
    hits: list[Hit] = []
    for f in code:
        p = _match_path(f.location.path, case["files"])
        if not p:
            continue
        line = f.location.start_line
        if any(abs(line - l) <= 3 for l in case["files"][p]):
            level = "line"
        elif any(s <= line <= e for _, s, e in case["functions"].get(p, [])):
            level = "function"
        else:
            level = "file"
        hits.append(Hit(level, bool(fam & set(f.cwe)), rank_of[f.id], sorted(set(f.tools)), f.id,
                        f"{f.location.path}:{line}", f.cwe))

    def best(hs: list[Hit]) -> Hit | None:
        return min(hs, key=lambda h: (not h.same_class, LEVELS.index(h.level), h.rank)) if hs else None
    per_tool = {}
    for t in {t for h in hits for t in h.tools}:
        b = best([h for h in hits if t in h.tools and h.same_class])
        per_tool[t] = b.__dict__ if b else None
    return best(hits), per_tool


def run(cases: list[dict], tool_names: list[str], work: Path = WORK, keep: bool = False,
        progress: Callable[[str], None] = print, paired: bool = False) -> list[CaseResult]:
    from . import hunt as hunt_engine
    from .hunt import Events
    from .store import Store
    from .scope import Scope
    tool_names = [t for t in tool_names if t not in EXCLUDED_TOOLS]
    work.mkdir(parents=True, exist_ok=True)
    home = work / ".vulnflow"
    out = []
    for i, case in enumerate(cases, 1):
        t0 = time.time()
        try:
            checkout(case, work)
            scope = Scope.load(_scope([case], work))           # the scope lists exactly the checked-out case
            scope.audit_log = home / "audit.log"
            store = Store(home / f"bench-{int(t0)}-{i}.db")         # fresh store: no triage state carried over
            entry = scope.require(target_name(case), "benchmark")
            res = hunt_engine.run(target_name(case), Path(entry.source), home, store, tool_names, Events(),
                                  known_check=False)
            best, per_tool = score(case, res.findings)
            n = sum(1 for f in res.findings if f.category not in ("dependency", "secret", "config") and not f.package)
            r = CaseResult(case["id"], case["cve"], case["class"], case["repo"], n, time.time() - t0, best, per_tool)
            pos = positions(case, res.findings)
            r.ranks, r.chance10, r.class_rank = pos["ranks"], pos["chance10"], pos["class_rank"]
            r.queue, r.in_queue = pos["queue"], pos["in_queue"]
            r.failed_tools = {k: v["detail"] for k, v in res.tools.items() if v["status"] in ("failed", "skipped")}
            r.kloc = kloc(Path(entry.source))
            store.db.close()
            (home / f"bench-{int(t0)}-{i}.db").unlink(missing_ok=True)
            if paired:
                r.fixed_flags, r.pair = _paired(case, work, home, tool_names, r, i, t0)
        except Exception as exc:          # a broken checkout or tool must not stop the benchmark
            r = CaseResult(case["id"], case["cve"], case["class"], case["repo"], 0, time.time() - t0,
                           error=f"{type(exc).__name__}: {str(exc)[:200]}")
        if not keep:
            shutil.rmtree(work / "src" / case["id"], ignore_errors=True)
            shutil.rmtree(work / "src" / f"{case['id']}-fixed", ignore_errors=True)
        out.append(r)
        b = r.best
        if r.failed_tools:
            progress(f"    ! no result from {', '.join(f'{k} ({v[:60]})' for k, v in r.failed_tools.items())}")
        progress(f"{i:3}/{len(cases)} {case['class']:18} {(case['cve'] or case['id']):20} "
                 + (f"ERROR {r.error}" if r.error else
                    f"{(b.level + (' same-class' if b.same_class else ' other-class') + f' rank {b.rank}') if b else 'miss':32}"
                    f" {r.findings:4} findings {r.seconds:5.0f}s"))
    return out


def _paired(case: dict, work: Path, home: Path, tool_names: list[str], r: CaseResult, i: int, t0: float) -> tuple[int, str]:
    """Hunt the fixed revision the same way and count what is left in the fixed functions."""
    from . import hunt as hunt_engine
    from .hunt import Events
    from .store import Store
    root = checkout(case, work, "fix")
    db = home / f"bench-{int(t0)}-{i}-fixed.db"
    store = Store(db)
    try:
        res = hunt_engine.run(target_name(case), root, home, store, tool_names, Events(), known_check=False)
        flags = fixed_flags(case, root, res.findings)
    finally:
        store.db.close()
        db.unlink(missing_ok=True)
    found = bool(r.best) and r.best.same_class and r.best.level in ("line", "function")
    return flags, ("" if not found else "correct" if flags == 0 else "flagged-after-fix")


# ------------------------------------------------------------------------------------------ summary
def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    """95% confidence interval of a proportion, in percent: small benchmarks are uncertain."""
    if not n:
        return [0.0, 0.0]
    p, d = k / n, 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return [round(100 * max(c - h, 0), 1), round(100 * min(c + h, 1), 1)]


def summarise(results: list[CaseResult | dict], top: int = 10) -> dict:
    rs = [r if isinstance(r, dict) else _as_dict(r) for r in results]
    ok = [r for r in rs if not r.get("error")]

    def recall(pred) -> float:
        return round(100 * sum(1 for r in ok if pred(r)) / len(ok), 1) if ok else 0.0

    def at(level: str, need_class=True, k: int | None = None):
        def pred(r):
            b = r.get("best")
            return bool(b) and (b["same_class"] or not need_class) and LEVELS.index(b["level"]) <= LEVELS.index(level) \
                and (k is None or b["rank"] <= k)
        return pred
    def top_k(k: int, level: str = "function") -> float:
        return recall(lambda r: 0 < (r.get("ranks") or {}).get(level, 0) <= k)
    func = [(r.get("ranks") or {}).get("function", 0) for r in ok]
    s = {"cases": len(rs), "errors": len(rs) - len(ok),
         "top": {str(k): top_k(k) for k in (1, 5, 10, 25, 50)}, "top_file": {str(k): top_k(k, "file") for k in (5, 10, 25)},
         "mrr": round(sum(1 / x for x in func if x) / len(ok), 3) if ok else 0.0,
         "class_top": {str(k): recall(lambda r: 0 < r.get("class_rank", 0) <= k) for k in (5, 10)},
         "chance_top10": round(100 * sum(r.get("chance10", 0) for r in ok) / len(ok), 1) if ok else 0.0,
         "failed_tools": dict(Counter(t for r in rs for t in (r.get("failed_tools") or {}))),
         "ci_function": wilson(sum(1 for x in func if x), len(ok)), "ci_top10": wilson(sum(1 for x in func if 0 < x <= 10), len(ok)),
         "recall": {lvl: recall(at(lvl)) for lvl in LEVELS},
         "recall_any_class": {lvl: recall(at(lvl, False)) for lvl in LEVELS},
         f"recall_function_top{top}": recall(at("function", True, top)),
         "median_findings": sorted(r["findings"] for r in ok)[len(ok) // 2] if ok else 0,
         "median_findings_per_kloc": _median([r["findings"] / r["kloc"] for r in ok if r.get("kloc")]),
         "seconds": round(sum(r["seconds"] for r in rs)),
         "by_class": {}, "by_tool": {}}
    for cls in sorted({r["cls"] for r in ok}):
        sub = [r for r in ok if r["cls"] == cls]
        s["by_class"][cls] = {"cases": len(sub), "function": round(100 * sum(at("function")(r) for r in sub) / len(sub)),
                              "file": round(100 * sum(at("file")(r) for r in sub) / len(sub))}
    queued = [r for r in ok if r.get("queue", -1) >= 0]
    if queued:      # the review queue: findings shown by default (priority >= triage.REVIEW_FLOOR)
        s["review_queue"] = {"median": _median([r["queue"] for r in queued]),
                             "mean": round(sum(r["queue"] for r in queued) / len(queued), 1),
                             "mean_all": round(sum(r["findings"] for r in queued) / len(queued), 1),
                             "function_in_queue": round(100 * sum(1 for r in queued if r.get("in_queue")) / len(queued), 1),
                             "function_found": round(100 * sum(1 for r in queued if (r.get("ranks") or {}).get("function"))
                                                     / len(queued), 1)}
    paired = [r for r in ok if r.get("fixed_flags", -1) >= 0]
    if paired:
        found = [r for r in paired if r.get("pair")]
        s["paired"] = {"cases": len(paired),
                       "pair_correct": round(100 * sum(r["pair"] == "correct" for r in paired) / len(paired), 1),
                       "flagged_after_fix_of_found": round(100 * sum(r["pair"] == "flagged-after-fix" for r in found)
                                                           / len(found), 1) if found else 0.0,
                       "ci_pair_correct": wilson(sum(r["pair"] == "correct" for r in paired), len(paired))}
    tools_seen = sorted({t for r in ok for t in (r.get("per_tool") or {})})
    for t in tools_seen:
        hits = [(r.get("per_tool") or {}).get(t) for r in ok]
        s["by_tool"][t] = {"function": round(100 * sum(1 for h in hits if h and h["level"] in ("line", "function"))
                                             / len(ok), 1),
                           "file": round(100 * sum(1 for h in hits if h) / len(ok), 1)}
    return s


def _median(xs: list[float]) -> float:
    xs = sorted(xs)
    return round(xs[len(xs) // 2], 1) if xs else 0.0


def _as_dict(r: CaseResult) -> dict:
    d = dict(r.__dict__)
    d["best"] = r.best.__dict__ if r.best else None
    return d


def save_results(results: list[CaseResult], label: str, tool_names: list[str], extra: dict | None = None) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{time.strftime('%Y%m%d-%H%M')}-{label}.json"
    data = {"label": label, "tools": tool_names, "date": time.strftime("%Y-%m-%d %H:%M"), **(extra or {}),
            "summary": summarise(results), "cases": [_as_dict(r) for r in results]}
    path.write_text(json.dumps(data, indent=1))
    return path


def load_results(path: Path) -> dict:
    return json.loads(path.read_text())
