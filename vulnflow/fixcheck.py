"""Patch verification: does a published security fix really close the bug, or does an input still get through?

For one fix commit VulnFlow rebuilds the code just before and just after the fix -- the files the fix changed
plus the project modules they import (two levels, read from GitHub at both commits) -- and runs certain mode
(vulnflow/certain) on the functions the fix changed and their callers in those files:

    bypass      a witness from request, archive or network data reaches the sink in the *fixed* code: the
                solver found an input that gets past the checks the fix added. Strongest when the same bug was also
                proven in the code before the fix (the engine models it), shown as ``bug proven before the fix``.
    bypass-param the same, but the witness enters as a function parameter: real only if a caller passes attacker
                data unchanged (often it does not: callers split URLs on "/" or sanitise names first).
    holds       the bug is proven before the fix and no witness exists after it, within the model: the fix
                closes the path the engine can see (not a proof of safety: unmodelled code makes it silent).
    unmodelled  no witness either side: the engine cannot model this bug (the fix may still be fine or not).

The code is parsed, never imported or run, and nothing is sent anywhere: the project is read from public
GitHub only. A bypass is a lead for private disclosure through the project's security policy, never a public
report.
"""
from __future__ import annotations

import ast
import json
import re
import tempfile
import warnings
from dataclasses import asdict, dataclass, field
from pathlib import Path

import requests

from . import fixes, guards
from .models import Finding

MAX_EXTRA_FILES = 40
IMPORT_DEPTH = 2


@dataclass
class Verdict:
    url: str
    repo: str
    sha: str
    advisory: str = ""
    cwes: list[str] = field(default_factory=list)
    status: str = "unmodelled"           # bypass | bypass-param | holds | unmodelled | no-python | unreadable
    functions: list[str] = field(default_factory=list)       # file:function the fix changed
    before: list[dict] = field(default_factory=list)         # certain findings before the fix (summaries)
    after: list[dict] = field(default_factory=list)          # ... and after it
    guards_added: list[str] = field(default_factory=list)    # checks the fix added (guards.added_by_fix)
    learned: list[str] = field(default_factory=list)         # ... that past fixes of this class also added
    files: int = 0
    seconds: float = 0.0
    note: str = ""

    @property
    def proven_before(self) -> bool:
        return bool(self.before)

    def to_dict(self) -> dict:
        return asdict(self)


def _summary(f: Finding) -> dict:
    fl = f.flow or {}
    return {"rule": f.rule_id, "cwe": f.cwe, "file": f.location.path, "line": f.location.start_line,
            "entry": fl.get("entry", ""), "function": fl.get("function", ""), "witness": fl.get("witness", {}),
            "assumptions": fl.get("assumptions", []), "checks": fl.get("checks", 0), "snippet": f.location.snippet,
            "message": f.message}


# ------------------------------------------------------------------------------------------ rebuilding the code
def tree_paths(repo: str, sha: str, token: str | None = None) -> list[str]:
    """Every .py path of the repository at a commit (one GitHub API call, cached)."""
    def fetch():
        try:
            d = fixes._gh(f"{fixes.GH}/repos/{repo}/git/trees/{sha}?recursive=1", token)
        except requests.RequestException:
            return None
        if not d:
            return None
        return {"paths": [t["path"] for t in d.get("tree", []) if t.get("type") == "blob" and t["path"].endswith(".py")]}
    d = fixes._cached(f"tree-{repo.replace('/', '__')}-{sha}", fetch)
    return d["paths"] if d else []


def _module_files(mod: str, names: list[str], paths: list[str]) -> list[str]:
    """Repository files a dotted module (and `from mod import name` submodules) can be."""
    base = mod.replace(".", "/").strip("/")
    want = [f"{base}.py", f"{base}/__init__.py"] if base else []
    want += [f"{base}/{n}.py" if base else f"{n}.py" for n in names]
    out = []
    for w in want:
        for p in paths:
            if p == w or p.endswith("/" + w):
                out.append(p)
    return out


def imports_of(rel: str, text: str, paths: list[str]) -> list[str]:
    """Project files the module imports (absolute and relative imports that resolve inside the repository)."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    here = rel.rsplit("/", 1)[0] if "/" in rel else ""
    out: list[str] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out += _module_files(a.name, [], paths)
        elif isinstance(n, ast.ImportFrom):
            names = [a.name for a in n.names if a.name != "*"]
            if n.level:
                d = here
                for _ in range(n.level - 1):
                    d = d.rsplit("/", 1)[0] if "/" in d else ""
                mod = ((d + "/") if d else "") + (n.module or "").replace(".", "/")
                want = [f"{mod}.py", f"{mod}/__init__.py"] + [f"{mod}/{x}.py".lstrip("/") for x in names]
                out += [p for p in want if p in paths]
            elif n.module:
                out += _module_files(n.module, names, paths)
    return list(dict.fromkeys(p for p in out if p != rel))


def materialise(repo: str, sha: str, changed: list[str], paths: list[str], dest: Path,
                extra: list[str] | None = None) -> list[str]:
    """Write the changed files and the project modules they import (IMPORT_DEPTH levels) under dest.
    ``extra``: files to fetch as well (the same set as the other side of the fix). Returns the files written."""
    written: list[str] = []
    todo = [(p, 0) for p in dict.fromkeys([*changed, *(extra or [])])]
    seen = set()
    while todo:
        rel, depth = todo.pop(0)
        if rel in seen or (depth and len(written) >= len(changed) + MAX_EXTRA_FILES):
            continue
        seen.add(rel)
        text = fixes.file_at(repo, sha, rel)
        if text is None:
            continue
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        written.append(rel)
        if depth < IMPORT_DEPTH and extra is None:
            todo += [(p, depth + 1) for p in imports_of(rel, text, paths) if p not in seen]
    return written


# ------------------------------------------------------------------------------------------ the check
def _focus(commit: fixes.Commit, side: str, texts: dict[str, str]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for fc in commit.code_files():
        if not fc.path.endswith(".py"):
            continue
        rel = fc.path if side == "after" else (fc.old_path or fc.path)
        text = texts.get(rel)
        if text is None:
            continue
        lines = fc.added if side == "after" else fc.touched_old_lines()
        if side == "after" and not lines:            # a fix that only deleted lines: the hunks' new side
            lines = [ln for _, _, ns, nl in fc.hunks for ln in range(ns, ns + max(nl, 1))]
        for name, _, _ in fixes.functions_at(rel, text, lines):
            parts = name.split(".")
            # nested functions are analysed through their enclosing function; keep "f" or "Cls.f"
            out.setdefault(rel, set()).update({parts[0], ".".join(parts[:2])})
    return out


def _attacker(f: Finding) -> bool:
    return any(k.split(":", 1)[0].startswith(("request", "archive", "network", "decoded"))
               for k in (f.flow or {}).get("witness", {}))


def _same_class(f: Finding, cls: str) -> bool:
    return not cls or guards.class_of(f.cwe) == cls


def check(url: str, cwes: list[str] | None = None, advisory: str = "", token: str | None = None,
          budget_s: float = 6.0, total_s: float = 120.0) -> Verdict:
    """Verify one fix commit (a GitHub commit URL)."""
    import time
    from . import certain
    t0 = time.perf_counter()
    cwes = list(cwes or [])
    c = fixes.commit_from_url(url, token)
    m = fixes.COMMIT_RX.search(url)
    v = Verdict(url, m.group(1) if m else "", m.group(2) if m else "", advisory, cwes)
    if c is None or not c.parent:
        v.status, v.note = "unreadable", "the commit could not be read from GitHub"
        return v
    v.repo, v.sha = c.repo, c.sha
    py = [fc for fc in c.code_files() if fc.path.endswith(".py")]
    if not py:
        v.status, v.note = "no-python", "the fix changes no Python file"
        return v
    if not certain.available():
        v.note = "z3-solver is not installed (pip install 'vulnflow[certain]')"
        return v
    paths = tree_paths(c.repo, c.sha, token)
    cls = guards.class_of(cwes)
    with tempfile.TemporaryDirectory(prefix="vf-fixcheck-") as tmp:
        after_dir, before_dir = Path(tmp) / "after", Path(tmp) / "before"
        wrote = materialise(c.repo, c.sha, [fc.path for fc in py], paths, after_dir)
        old_changed = [fc.old_path or fc.path for fc in py]
        materialise(c.repo, c.parent, old_changed, paths, before_dir,
                    extra=[p for p in wrote if p not in {fc.path for fc in py}])
        v.files = len(wrote)
        texts_after = {p: (after_dir / p).read_text(encoding="utf-8") for p in wrote}
        texts_before = {p: (before_dir / p).read_text(encoding="utf-8") for p in old_changed if (before_dir / p).is_file()}
        fa, fb = _focus(c, "after", texts_after), _focus(c, "before", texts_before)
        v.functions = sorted(f"{rel}:{n}" for rel, ns in fa.items() for n in ns if "." not in n or n.count(".") == 1)
        after = [f for f in certain.scan(c.repo, after_dir, budget_s, total_s=total_s / 2, focus=fa) if _same_class(f, cls)]
        before = [f for f in certain.scan(c.repo, before_dir, budget_s, total_s=total_s / 2, focus=fb) if _same_class(f, cls)]
        for fc in py:
            old, new = texts_before.get(fc.old_path or fc.path), texts_after.get(fc.path)
            if old is not None and new is not None:
                names = [n.split(".")[-1] for n in fa.get(fc.path, set())]
                v.guards_added += [g for g in guards.added_by_fix(old, new, names) if g not in v.guards_added]
    lib = guards.library().get(cls, set()) if cls else set().union(*guards.library().values()) if guards.library() else set()
    v.learned = sorted(set(v.guards_added) & lib)
    v.before, v.after = [_summary(f) for f in before], [_summary(f) for f in after]
    strong = [f for f in after if _attacker(f)]
    if strong:
        v.status = "bypass"
        v.note = ("bug proven before the fix; a witness from request/archive/network data still reaches the sink after it"
                  if before else "a witness from request/archive/network data reaches the sink in the fixed code")
        v.after = [_summary(f) for f in strong] + [_summary(f) for f in after if f not in strong]
    elif after:
        # the witness enters as a function parameter: a bypass only if some caller passes attacker data unchanged,
        # which the engine has not shown (callers often validate: a URL split on "/", a sanitised name)
        v.status = "bypass-param"
        v.note = "a witness passes the fixed function's checks, entering as a parameter: check that callers pass attacker data"
    elif before:
        v.status, v.note = "holds", "bug proven before the fix; no witness after it (within the model)"
    else:
        v.status, v.note = "unmodelled", "no witness on either side of the fix"
    v.seconds = round(time.perf_counter() - t0, 1)
    return v


# ------------------------------------------------------------------------------------------ advisory feeds
def feed(since: str, ecosystem: str = "pip", token: str | None = None, pages: int = 5,
         cwes: set[str] | None = None) -> list[dict]:
    """GitHub-reviewed advisories published since an ISO date, with their fix commit URLs."""
    from .discover import UA, github_token
    token = github_token() if token is None else token
    hdr = {**UA, "Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})}
    url = f"{fixes.GH}/advisories?type=reviewed&ecosystem={ecosystem}&published=>={since}&per_page=100&sort=published"
    out: list[dict] = []
    for _ in range(pages):
        try:
            r = requests.get(url, headers=hdr, timeout=40)
        except requests.RequestException:
            break
        if not r.ok:
            break
        for a in r.json():
            ids = [c["cwe_id"] for c in a.get("cwes") or []]
            if cwes and not set(ids) & cwes:
                continue
            refs = [x for x in a.get("references") or [] if isinstance(x, str)]
            commits = sorted({mm.group(0).split("#")[0] for x in refs for mm in [fixes.COMMIT_RX.search(x)] if mm})
            out.append({"id": a["ghsa_id"], "cve": a.get("cve_id") or "", "summary": (a.get("summary") or "")[:200],
                        "published": (a.get("published_at") or "")[:10], "cwes": ids, "severity": a.get("severity", ""),
                        "packages": sorted({(v.get("package") or {}).get("name", "") for v in a.get("vulnerabilities") or []} - {""}),
                        "fixes": ["https://" + x if not x.startswith("http") else x for x in commits]})
        nxt = re.search(r'<([^>]+)>;\s*rel="next"', r.headers.get("Link", ""))
        if not nxt:
            break
        url = nxt.group(1)
    return out


def load_seen(path: Path) -> set[str]:
    try:
        return set(json.loads(path.read_text()))
    except (OSError, ValueError):
        return set()


def save_seen(path: Path, seen: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sorted(seen)))
