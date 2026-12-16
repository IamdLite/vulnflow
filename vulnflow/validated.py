"""Findings behind a check that already rejects the attack input ("guarded").

Every analyser reports the *sink*: ``open(path)``, ``subprocess.run(...)``. None of them looks at what the function
did to the value before. A finding is **guarded** when, in the same function and before the sink, a check that is
known to be complete validated every non-constant value the sink statement uses, and the code leaves the function
(``raise``, ``return``, ``abort()``, ``continue``) when the check fails -- or the sink sits inside the branch where
the check passed. Accepted checks:

=============  ==========================================================  ======================
check          example                                                     weakness classes
=============  ==========================================================  ======================
allow-list     ``if name not in LOGS: raise``  (a literal collection,      every injection class
               or a module-level name bound to one)
containment    ``if os.path.commonpath([p, base]) != base: raise``,        path traversal
               ``not p.is_relative_to(base)``, ``not p.startswith(base
               + os.sep)`` -- with ``p`` resolved by ``realpath`` /
               ``Path.resolve()`` first
=============  ==========================================================  ======================

Values derived from validated values and constants (``path = realpath(join(LOG_DIR, name))``) are validated too.
Checks that look like a guard but are not complete -- ``startswith(base)`` without a separator, a containment test
on an unresolved path, a deny-list -- are *not* accepted: those are the bugs the guard modules report.

A guarded finding is kept (``vulnflow findings --all``, SARIF) with the reason, but its severity becomes ``info`` and
it drops below the review floor, so it never fails a CI gate. This applies to the merged finding, i.e. to every
analyser that reported the line.
"""
from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path

from .models import Finding, Severity

PATH = {"CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-73", "CWE-59"}
INJECTION = PATH | {"CWE-78", "CWE-77", "CWE-88", "CWE-89", "CWE-79", "CWE-94", "CWE-95", "CWE-918", "CWE-601",
                    "CWE-611", "CWE-1336", "CWE-643", "CWE-90"}
EXITS = {"abort", "flask.abort", "sys.exit", "exit", "os._exit"}
RESOLVE = {"realpath", "resolve", "abspath"}          # abspath removes '..' (enough for traversal, not for links)
FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
# attacker-controlled whatever the imports say: never a constant
SOURCE = re.compile(r"(^|\.)(request|req)(\.|$)|^sys\.argv|environ|^sys\.stdin|get_argument|query_params")
UNSAFE = "<source>"


def _dotted(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        base = _dotted(n.value)
        return f"{base}.{n.attr}" if base else n.attr
    return ""


class _File:
    def __init__(self, text: str):
        self.tree = ast.parse(text)
        self.parent: dict[ast.AST, ast.AST] = {}
        for p in ast.walk(self.tree):
            for c in ast.iter_child_nodes(p):
                self.parent[c] = p
        self.literal_names: set[str] = set()      # module-level names bound to literal collections
        self.constants: set[str] = set()          # module-level names bound to anything (constants, paths, regexes)
        self.imported: set[str] = set()
        for s in self.tree.body:
            targets = s.targets if isinstance(s, ast.Assign) else [s.target] if isinstance(s, ast.AnnAssign) else []
            value = getattr(s, "value", None)
            for t in targets:
                if isinstance(t, ast.Name):
                    self.constants.add(t.id)
                    if value is not None and _literal_collection(value):
                        self.literal_names.add(t.id)
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                self.imported |= {(a.asname or a.name).split(".")[0] for a in s.names}
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.constants.add(s.name)


def _literal_collection(n: ast.AST) -> bool:
    if isinstance(n, (ast.Set, ast.List, ast.Tuple)):
        return bool(n.elts) and all(isinstance(e, ast.Constant) for e in n.elts)
    if isinstance(n, ast.Dict):
        return bool(n.keys) and all(isinstance(k, ast.Constant) for k in n.keys)
    if isinstance(n, ast.Call) and _dotted(n.func) in ("frozenset", "set", "tuple") and len(n.args) == 1:
        return _literal_collection(n.args[0])
    return False


@lru_cache(maxsize=256)
def _load(path: str, mtime: float) -> _File | None:
    try:
        return _File(Path(path).read_text(errors="replace"))
    except (SyntaxError, ValueError, OSError):
        return None


def _exits(body: list[ast.stmt]) -> bool:
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.Raise, ast.Return, ast.Continue, ast.Break)):
        return True
    return isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and _dotted(last.value.func) in EXITS


def _names(expr: ast.AST) -> set[str]:
    """Variables whose *value* reaches the result of an expression (not called functions, not conditions)."""
    out: set[str] = set()
    stack = [expr]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Compare) and n is not expr:
            continue                                        # a comparison yields a boolean
        if isinstance(n, ast.IfExp):
            stack += [n.body, n.orelse]
            continue
        if isinstance(n, ast.Call):
            stack += list(n.args) + [k.value for k in n.keywords]
            if isinstance(n.func, ast.Attribute):          # method on a value: x.strip() carries x
                stack.append(n.func.value)
            elif isinstance(n.func, ast.Name) and n.func.id in ("input", "raw_input"):
                out.add(UNSAFE)
            continue
        if isinstance(n, ast.Attribute):
            if SOURCE.search(_dotted(n)):
                out.add(UNSAFE)
                continue
            root: ast.AST = n
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                out.add(root.id)
            else:
                stack.append(root)
            continue
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            out.add(UNSAFE if n.id in ("request", "req") else n.id)
            continue
        stack.extend(ast.iter_child_nodes(n))
    return out


class _Check:
    """What one ``if`` test establishes when it is true (``positive``) or false."""

    def __init__(self, fi: _File, fn: ast.AST, cwes: set[str]):
        self.fi, self.fn, self.path = fi, fn, bool(cwes & PATH)

    def _allowed_in(self, coll: ast.AST) -> bool:
        return _literal_collection(coll) or (isinstance(coll, ast.Name) and coll.id in self.fi.literal_names)

    def _resolved(self, e: ast.AST, before: int) -> str:
        """The variable checked, if the expression is a resolved path (or a variable assigned one)."""
        if isinstance(e, ast.Call):
            last = _dotted(e.func).rsplit(".", 1)[-1]
            if last in RESOLVE and (e.args or isinstance(e.func, ast.Attribute)):
                inner = e.args[0] if e.args else getattr(e.func, "value", None)
                return inner.id if isinstance(inner, ast.Name) else ""
            return ""
        if isinstance(e, ast.Name):
            for a in _assignments(self.fn, e.id, before):
                if isinstance(a, ast.Call) and _dotted(a.func).rsplit(".", 1)[-1] in RESOLVE:
                    return e.id
            return ""
        if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Call):     # Path(p).resolve().as_posix()
            return self._resolved(e.value, before)
        return ""

    def validated_when(self, test: ast.AST, truth: bool, line: int) -> set[str]:
        """Variables validated when ``test`` evaluates to ``truth``."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.validated_when(test.operand, not truth, line)
        if isinstance(test, ast.BoolOp):
            parts = [self.validated_when(v, truth, line) for v in test.values]
            if isinstance(test.op, ast.And) == truth:          # all of them hold
                return set().union(*parts)
            return set.intersection(*parts) if parts else set()
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, left, right = test.ops[0], test.left, test.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, ast.Name) and self._allowed_in(right):
                return {left.id} if isinstance(op, ast.In) == truth else set()
            if self.path and isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(op, ast.Eq) == truth:
                call, base = (left, right) if isinstance(left, ast.Call) else (right, left)
                if isinstance(call, ast.Call) and _dotted(call.func).endswith("commonpath") and call.args \
                        and isinstance(call.args[0], (ast.List, ast.Tuple)):
                    elts = call.args[0].elts
                    got = {self._resolved(e, line) for e in elts} - {""}
                    base_d = ast.dump(base)
                    if got and any(ast.dump(e) == base_d for e in elts):
                        return got
            return set()
        if self.path and truth and isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            meth, recv = test.func.attr, test.func.value
            if meth == "is_relative_to":
                v = self._resolved(recv, line)
                return {v} if v else set()
            if meth == "startswith" and test.args:
                arg = test.args[0]
                sep = (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add) and (
                    _dotted(arg.right) in ("os.sep", "os.path.sep") or
                    (isinstance(arg.right, ast.Constant) and arg.right.value in ("/", "\\"))))
                v = self._resolved(recv, line)
                return {v} if v and sep else set()
        return set()


def _assignments(fn: ast.AST, name: str, before: int) -> list[ast.AST]:
    out: list[ast.AST] = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and n.lineno < before and any(
                isinstance(t, ast.Name) and t.id == name for t in n.targets):
            out.append(n.value)
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and getattr(n, "lineno", 0) < before \
                and isinstance(n.target, ast.Name) and n.target.id == name and n.value is not None:
            out.append(n.value)
    return out


def _stmt_at(fn: ast.AST, line: int) -> ast.stmt | None:
    best = None
    for n in ast.walk(fn):
        if isinstance(n, ast.stmt) and not isinstance(n, FUNC) and n is not fn \
                and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or (n.end_lineno or n.lineno) - n.lineno <= (best.end_lineno or best.lineno) - best.lineno:
                best = n
    return best


def _function_at(fi: _File, line: int) -> ast.AST | None:
    best = None
    for n in ast.walk(fi.tree):
        if isinstance(n, FUNC) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or n.lineno >= best.lineno:
                best = n
    return best


def _validated_at(fi: _File, fn: ast.AST, stmt: ast.stmt, cwes: set[str]) -> dict[str, int]:
    """Variables validated before ``stmt`` (name -> line of the check), walking up the enclosing blocks."""
    check = _Check(fi, fn, cwes)
    out: dict[str, int] = {}
    node: ast.AST = stmt
    while node is not fn:
        parent = fi.parent.get(node)
        if parent is None:
            break
        for field in ("body", "orelse", "finalbody", "handlers"):
            block = getattr(parent, field, None)
            if not isinstance(block, list) or node not in block:
                continue
            if isinstance(parent, ast.If):                  # inside the branch where the test holds / fails
                for v in check.validated_when(parent.test, field == "body", stmt.lineno):
                    out.setdefault(v, parent.lineno)
            for prev in block[:block.index(node)]:
                if isinstance(prev, ast.If) and _exits(prev.body) and not prev.orelse:
                    for v in check.validated_when(prev.test, False, stmt.lineno):
                        out.setdefault(v, prev.lineno)
        node = parent
    return out


def _expr_of(stmt: ast.stmt) -> ast.AST:
    if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and stmt.value is not None:
        return stmt.value
    if isinstance(stmt, (ast.Return, ast.Expr)) and stmt.value is not None:
        return stmt.value
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return ast.Tuple(elts=[i.context_expr for i in stmt.items], ctx=ast.Load())
    if isinstance(stmt, ast.If):
        return stmt.test
    return stmt


def guard_for(fi: _File, line: int, cwes: set[str]) -> str:
    """Why the sink on ``line`` is guarded, or '' if it is not."""
    fn = _function_at(fi, line)
    if fn is None:
        return ""
    stmt = _stmt_at(fn, line)
    if stmt is None:
        return ""

    def params(f: ast.AST) -> set[str]:
        a = f.args  # type: ignore[attr-defined]
        return {x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]}

    def from_callers(f: ast.AST, v: str, depth: int, seen: set[str]) -> list[str] | None:
        """A parameter is checked when every call of its function in this file passes a checked value."""
        name = getattr(f, "name", "")
        if not isinstance(fi.parent.get(f), ast.Module):
            return None                                    # methods and nested functions: callers unknown
        calls, other_uses = [], 0
        for n in ast.walk(fi.tree):
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load):
                par = fi.parent.get(n)
                if isinstance(par, ast.Call) and par.func is n:
                    calls.append(par)
                else:
                    other_uses += 1                        # passed as a callback: callers unknown
        if not calls or other_uses:
            return None
        a = f.args  # type: ignore[attr-defined]
        pos = [x.arg for x in [*a.posonlyargs, *a.args]]
        defaults = dict(zip(pos[len(pos) - len(a.defaults):], a.defaults))
        defaults.update({k.arg: d for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        out: list[str] = []
        for c in calls:
            if any(isinstance(x, ast.Starred) for x in c.args) or any(k.arg is None for k in c.keywords):
                return None
            i = pos.index(v) if v in pos else -1
            arg = c.args[i] if 0 <= i < len(c.args) else next((k.value for k in c.keywords if k.arg == v), None)
            if arg is None:
                if isinstance(defaults.get(v), ast.Constant):
                    continue
                return None
            caller = _function_at(fi, c.lineno)
            at = _stmt_at(caller, c.lineno) if caller is not None else None
            if caller is None or at is None:
                return None
            sub = ok(caller, arg, at, depth + 1, seen)
            if sub is None:
                return None
            out += [f"{r} in the caller" if "in the caller" not in r else r for r in sub]
        return out

    def ok(f: ast.AST, expr: ast.AST, at: ast.stmt, depth: int, seen: set[str]) -> list[str] | None:
        """The checks that make every value in ``expr`` safe at ``at`` (inside function ``f``), or None."""
        valid = _validated_at(fi, f, at, cwes)
        ps = params(f)
        reasons: list[str] = []
        for v in _names(expr):
            key = f"{getattr(f, 'name', '')}.{v}"
            if v in valid:
                reasons.append(f"`{v}` checked on line {valid[v]}")
                continue
            if v == UNSAFE:
                return None
            if v in ("self", "cls") or (v in fi.constants and v not in ps) or v in fi.imported:
                continue
            if depth >= 4 or key in seen:
                return None
            if v in ps:
                sub = from_callers(f, v, depth, seen | {key})
                if sub is None:
                    return None
                reasons += sub
                continue
            defs = [a for a in ast.walk(f) if isinstance(a, (ast.Assign, ast.AnnAssign)) and a.lineno < at.lineno and any(
                isinstance(t, ast.Name) and t.id == v for t in (a.targets if isinstance(a, ast.Assign) else [a.target]))]
            if not defs:
                if v in {"True", "False", "None"} or v in dir(__builtins__):
                    continue
                return None
            last = max(defs, key=lambda a: a.lineno)
            if last.value is None:
                return None
            sub = ok(f, last.value, last, depth + 1, seen | {key})
            if sub is None:
                return None
            reasons += sub
        return reasons

    if cwes & {"CWE-88"}:           # argument list with "--" before every variable: nothing can become an option
        for call in ast.walk(stmt):
            if isinstance(call, ast.Call) and call.args and isinstance(call.args[0], (ast.List, ast.Tuple)) \
                    and _dotted(call.func).startswith(("subprocess", "run", "check_output", "check_call", "Popen")):
                elts = call.args[0].elts
                cut = next((i for i, e in enumerate(elts) if isinstance(e, ast.Constant) and e.value == "--"), None)
                if cut is not None and all(isinstance(e, ast.Constant) for e in elts[:cut]) and not any(
                        k.arg == "shell" for k in call.keywords):
                    return f"argument list ends options with `--` (line {call.lineno})"
    r = ok(fn, _expr_of(stmt), stmt, 0, set())
    if not r:                     # nothing checked: a constant sink is the analysers' business, not a guard
        return ""
    return "; ".join(dict.fromkeys(r))


def apply(findings: list[Finding], root: Path) -> int:
    """Mark guarded findings (severity info, reason in ``guarded``). Returns how many."""
    n = 0
    for f in findings:
        cwes = set(f.cwe)
        if f.package or f.category in ("dependency", "secret", "config") or not cwes & INJECTION \
                or not f.location.path.endswith(".py"):
            continue
        p = Path(root) / f.location.path
        try:
            fi = _load(str(p), p.stat().st_mtime)
        except OSError:
            continue
        if fi is None:
            continue
        why = guard_for(fi, f.location.start_line, cwes)
        if why:
            f.guarded = why
            f.severity = Severity.INFO
            n += 1
    return n
