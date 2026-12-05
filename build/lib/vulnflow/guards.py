"""Guards learned from real fixes: the checks that security patches added, and whether a finding already has one.

scripts/mine_guards.py compares, for each tuning case, the fixed functions before and after the patch and
counts what the patch *added*: calls (``call:os.path.realpath``), keyword arguments with literal values
(``kw:resolve_entities=False``), string constants that code compares against (``const:..``), method checks
(``method:startswith``) and raised exceptions (``raise:ValueError``). Elements added by the fixes of at least two
different projects form ``data/fix_guards.json``.

At hunt time, a finding whose enclosing function already contains learned guards of its bug class gets the
signal ``learned guard present`` (and the names of the guards in ``Finding.notes``): code that looks like a fix
is less likely to be the bug. The ranker learns how much that is worth; the paired benchmark measures whether
fewer findings remain on fixed code.
"""
from __future__ import annotations

import ast
import json
from collections import Counter
from functools import lru_cache
from pathlib import Path

from .discover import CLASSES
from .models import Finding

LIBRARY = Path(__file__).parent / "data" / "fix_guards.json"
FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
# string constants worth keeping: separators, traversal, schemes, markup and quoting characters
CONST_KEEP = ("..", "/", "\\", ":", "://", "http", "https", "file", "<", ">", "&", "'", '"', ";", "|", "`", "$", "%", "\x00",
              "@", "#", "?", "~", "*", "{", "}")
GENERIC_CALLS = {"len", "str", "isinstance", "print", "format", "join", "append", "get", "list", "dict", "set", "tuple", "int",
                 "range", "enumerate", "sorted", "super", "repr", "type", "getattr", "hasattr", "setattr", "open", "min", "max",
                 "any", "all", "map", "filter", "zip", "bool", "float", "iter", "next", "vars", "id", "hash", "callable"}


def _ctx(text: str, rel: str = "x.py"):
    from . import modules
    return modules.Ctx(rel, text)


def elements(ctx, fn) -> Counter:
    """Normalised guard elements in one function."""
    out: Counter = Counter()
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            name = ctx.name(n.func)
            last = name.rsplit(".", 1)[-1]
            if isinstance(n.func, ast.Attribute) and not ctx.imports(name.split(".")[0]) and "." in name:
                if last not in GENERIC_CALLS:
                    out[f"method:{last}"] += 1
            elif name and last not in GENERIC_CALLS and not last.endswith(("Error", "Exception", "Warning")):
                out[f"call:{name}"] += 1
            for k in n.keywords:
                if k.arg and isinstance(k.value, ast.Constant) and isinstance(k.value.value, (bool, int, str, type(None))) \
                        and len(repr(k.value.value)) <= 40:
                    out[f"kw:{k.arg}={k.value.value!r}"] += 1
            if last in ("startswith", "endswith", "replace", "split", "strip", "lstrip", "rstrip", "find", "index", "count"):
                for a in n.args:
                    if isinstance(a, ast.Constant) and isinstance(a.value, str) and _keep(a.value):
                        out[f"const:{a.value}"] += 1
        elif isinstance(n, ast.Compare):
            for c in [n.left, *n.comparators]:
                if isinstance(c, ast.Constant) and isinstance(c.value, str) and _keep(c.value):
                    out[f"const:{c.value}"] += 1
        elif isinstance(n, ast.Raise) and n.exc is not None:
            exc = n.exc.func if isinstance(n.exc, ast.Call) else n.exc
            nm = ctx.name(exc).rsplit(".", 1)[-1]
            if nm:
                out[f"raise:{nm}"] += 1
    return out


def _keep(s: str) -> bool:
    return 0 < len(s) <= 12 and any(k in s for k in CONST_KEEP)


def _functions(ctx) -> dict[str, list]:
    out: dict[str, list] = {}
    for n in ast.walk(ctx.tree) if ctx.tree is not None else ():
        if isinstance(n, FUNC):
            out.setdefault(n.name, []).append(n)
    return out


def added_by_fix(before: str, after: str, names: list[str]) -> list[str]:
    """Elements the fix added inside the named functions (and inside helpers the fix added and calls from them)."""
    try:
        cb, ca = _ctx(before), _ctx(after)
    except (SyntaxError, ValueError, RecursionError):
        return []
    fb, fa = _functions(cb), _functions(ca)
    added: Counter = Counter()
    for name in set(names):
        if name not in fb or name not in fa:
            continue
        old = sum((elements(cb, f) for f in fb[name]), Counter())
        new = sum((elements(ca, f) for f in fa[name]), Counter())
        diff = new - old
        # a helper introduced by the fix and called here: its checks count as the fix's checks
        for el in list(diff):
            if el.startswith("call:"):
                helper = el[5:].rsplit(".", 1)[-1]
                if helper in fa and helper not in fb:
                    diff += sum((elements(ca, f) for f in fa[helper]), Counter())
        added += diff
    return sorted(el for el, n in added.items() if n > 0)


# --------------------------------------------------------------------------- runtime
def class_of(cwes) -> str:
    for cls, members in CLASSES.items():
        if set(cwes[:1]) & members:
            return cls
    for cls, members in CLASSES.items():
        if set(cwes) & members:
            return cls
    return ""


@lru_cache(maxsize=1)
def library() -> dict[str, set[str]]:
    if not LIBRARY.is_file():
        return {}
    doc = json.loads(LIBRARY.read_text())
    return {cls: {r["element"] for r in rows} for cls, rows in doc.get("classes", {}).items()}


def library_without(repo: str, min_projects: int = 2) -> dict[str, set[str]]:
    """The library as if this repository's fixes had not been mined (for honest measurement on tuning cases)."""
    if not LIBRARY.is_file():
        return {}
    doc = json.loads(LIBRARY.read_text())
    repo = repo.lower()
    out: dict[str, set[str]] = {}
    for cls, rows in doc.get("classes", {}).items():
        keep = {r["element"] for r in rows if len(set(r.get("repos", [])) - {repo}) >= min_projects}
        if keep:
            out[cls] = keep
    return out


@lru_cache(maxsize=2048)
def _file_elements(path: str, mtime: float) -> list[tuple[int, int, frozenset]]:
    try:
        ctx = _ctx(Path(path).read_text(encoding="utf-8", errors="ignore"), path)
    except (SyntaxError, ValueError, RecursionError, OSError):
        return []
    spans = []
    for fns in _functions(ctx).values():
        for f in fns:
            spans.append((f.lineno, getattr(f, "end_lineno", f.lineno) or f.lineno, frozenset(elements(ctx, f))))
    return spans


def present(f: Finding, root: Path, lib: dict[str, set[str]] | None = None) -> list[str]:
    """Learned guards of the finding's class inside its innermost enclosing function."""
    lib = library() if lib is None else lib
    cls = class_of(f.cwe)
    if not cls or cls not in lib or f.package or not f.location.path.endswith(".py"):
        return []
    from .adapters.base import inside
    p = inside(root, f.location.path)
    if p is None or not p.is_file():
        return []
    line = f.location.start_line
    best = None
    for s, e, els in _file_elements(str(p), p.stat().st_mtime):
        if s <= line <= e and (best is None or e - s < best[1] - best[0]):
            best = (s, e, els)
    if best is None:
        return []
    return sorted(best[2] & lib[cls])


def annotate(findings: list[Finding], root: Path) -> int:
    """Add the signal and a note to findings whose function already holds learned guards; returns how many."""
    lib = library()
    if not lib:
        return 0
    n = 0
    for f in findings:
        got = present(f, root, lib)
        if got:
            n += 1
            if "learned guard present" not in f.signals:
                f.signals = [*f.signals, "learned guard present"]
            note = "checks that past fixes of this bug class added are present here: " + ", ".join(got[:6])
            if note not in f.notes:
                f.notes = [*f.notes, note]
    return n
