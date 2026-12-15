"""Detector modules: small, documented, self-testing checks for one weakness each.

A module is a function registered under a path-like name (``python/xxe/lxml-parser``) with a
CWE, a severity, references and code examples: `bad` examples must be reported, `good` ones must
not (``vulnflow modules test``). Modules read source code only. They never run the target, and
they carry no payloads: proving a finding stays in the guarded `poc`/`verify` workflow.

Two kinds of module:

* **sink** modules report an operation that is dangerous with attacker data (a parser, a shell, ...);
* **guard** modules report code whose *job* is security -- a validator, sanitiser, deny-list or
  containment check -- written in a way that past CVEs show is easy to bypass. Such bugs have no
  dangerous call to find; they are the code that failed to stop one.

User modules: Python files in ``~/.config/vulnflow/modules`` (never from the analysed project, whose
code must not run).
"""
from __future__ import annotations

import ast
import importlib.util
import re
import warnings
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from ..models import Finding, Location, Severity

USER_DIR = Path.home() / ".config" / "vulnflow" / "modules"
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "site-packages", "__pycache__", ".tox", ".eggs", "build", "dist",
             ".vulnflow"}
TEST_RE = re.compile(r"(^|/)(tests?|testing|testsuite|unittests?)(/|$)|(^|/)test_[^/]*\.py$|_tests?\.py$|(^|/)conftest\.py$", re.I)
MAX_BYTES = 1_500_000
FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class Detector:
    name: str
    title: str
    cwe: str
    severity: Severity
    confidence: str
    check: Callable
    kind: str = "sink"                     # sink | guard
    suffixes: tuple = (".py",)
    description: str = ""
    refs: tuple = ()
    bad: tuple = ()
    good: tuple = ()
    origin: str = "built in"
    default: bool = True                   # False: noisy, runs only when it is named or with the pattern "all"

    @property
    def family(self) -> str:
        return self.name.split("/")[1] if "/" in self.name else self.name


@dataclass
class Hit:
    line: int
    message: str = ""
    confidence: str = ""
    cwe: str = ""
    severity: Severity | None = None
    signals: list[str] = field(default_factory=list)


REGISTRY: dict[str, Detector] = {}


def detector(name: str, title: str, cwe: str, severity: str = "high", confidence: str = "medium", kind: str = "sink",
             suffixes: tuple = (".py",), refs: tuple = (), bad: tuple = (), good: tuple = (), default: bool = True):
    """Register a check: a generator over :class:`Ctx` that yields :class:`Hit`."""
    def wrap(fn):
        REGISTRY[name] = Detector(name, title, cwe, Severity(severity), confidence, fn, kind, tuple(suffixes),
                                  (fn.__doc__ or "").strip(), tuple(refs), tuple(bad), tuple(good), default=default)
        return fn
    return wrap


# --------------------------------------------------------------------------- analysis context of one file
def dotted(node: ast.AST | None) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        inner = dotted(node.func)
        parts.append((inner or "") + "()")
    elif isinstance(node, (ast.Subscript,)):
        parts.append(dotted(node.value) + "[]")
    else:
        parts.append("")
    return ".".join(reversed(parts)).strip(".")


PY2 = ((re.compile(r"^(\s*)print\s*>>\s*([\w.]+)\s*,\s*(.+?)\s*(\\s#.*)?$"), r"\1print(\3, file=\2)"),
       (re.compile(r"^(\s*)print[ \t]+(?![=(])([^#\n]+?),?\s*$"), r"\1print(\2)"), (re.compile(r"^(\s*)print\s*$"), r"\1print()"),
       (re.compile(r"^((?:.*:)?\s*)print[ \t]+(\(.*\)\s*%.*|['\"].*)$"), r"\1print(\2)"),
       (re.compile(r"^(\s*except\s+[\w.]+)\s*,\s*(\w+)\s*:"), r"\1 as \2:"), (re.compile(r"^(\s*except\s*\([^)]*\))\s*,\s*(\w+)\s*:"), r"\1 as \2:"),
       (re.compile(r"^(\s*)raise\s+([\w.]+)\s*,\s*(.+?)\s*$"), r"\1raise \2(\3)"), (re.compile(r"^(\s*)exec\s+(.+?)\s+in\s+(.+?)\s*$"), r"\1exec(\2, \3)"),
       (re.compile(r"^(\s*)exec\s+([^(].*?)\s*$"), r"\1exec(\2)"), (re.compile(r"(?<![\w.])0([0-7]{2,})\b(?!['\"])"), r"0o\1"),
       (re.compile(r"\b[uU][rR](?=['\"])"), "r"), (re.compile(r"(?<=\d)[lL]\b"), ""), (re.compile(r"`([^`\n]+)`"), r"repr(\1)"), (re.compile(r"<>"), "!="))


def parse(text: str) -> ast.Module:
    """``ast.parse`` that also reads most Python 2 files. Every rewrite keeps the line numbers."""
    try:
        return ast.parse(text)
    except SyntaxError as e:
        out = []
        for line in text.expandtabs(8).splitlines():
            for rx, to in PY2:
                line = rx.sub(to, line)
            out.append(line)
        for _ in range(40):                         # blank the few statements no rule understands
            try:
                return ast.parse("\n".join(out) + "\n")
            except SyntaxError as e2:
                i = (e2.lineno or 0) - 1
                if not 0 <= i < len(out) or out[i].strip() == "pass":
                    break
                line = out[i]
                if re.match(r"\s*(def|class|if|for|while|try|else|elif|except|with|finally)\b", line) or "unexpected indent" in str(e2):
                    break
                out[i] = line[: len(line) - len(line.lstrip())] + "pass"
        raise e


class Ctx:
    """One source file, parsed once and shared by every module."""

    def __init__(self, rel: str, text: str):
        self.rel, self.text = rel, text
        self.lines = text.splitlines()
        self.low = text.lower()
        self.tree: ast.Module | None = None
        self.calls: list[ast.Call] = []
        self.funcs: list[ast.AST] = []
        self.classes: list[ast.ClassDef] = []
        self.nodes: dict[type, list] = defaultdict(list)
        self.aliases: dict[str, str] = {}
        self.parent: dict[ast.AST, ast.AST] = {}
        self._dyn: dict = {}
        self._names: dict = {}
        self._consts: dict | None = None
        if rel.endswith(".py"):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")       # the target's own SyntaxWarnings
                self.tree = parse(text)
            stack = [self.tree]
            while stack:
                n = stack.pop()
                self.nodes[type(n)].append(n)
                for c in ast.iter_child_nodes(n):
                    self.parent[c] = n
                    stack.append(c)
            for k in self.nodes:
                self.nodes[k].sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
            self.calls = self.nodes[ast.Call]
            self.funcs = sorted(self.nodes[ast.FunctionDef] + self.nodes[ast.AsyncFunctionDef], key=lambda n: n.lineno)
            self.classes = self.nodes[ast.ClassDef]
            for n in self.nodes[ast.Import]:
                for a in n.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            for n in self.nodes[ast.ImportFrom]:
                for a in n.names:
                    self.aliases[a.asname or a.name] = f"{n.module}.{a.name}" if n.module else a.name

    # -- names -------------------------------------------------------------------------------------
    def name(self, node: ast.AST | None) -> str:
        """Canonical dotted name: `from lxml import etree as e; e.parse` -> lxml.etree.parse."""
        raw = dotted(node)
        head, _, rest = raw.partition(".")
        base = self.aliases.get(head, head)
        return f"{base}.{rest}" if rest else base

    def imports(self, *mods: str) -> bool:
        return any(v == m or v.startswith(m + ".") for v in self.aliases.values() for m in mods)

    def func_of(self, node: ast.AST) -> ast.AST | None:
        n = self.parent.get(node)
        while n is not None and not isinstance(n, FUNC):
            n = self.parent.get(n)
        return n

    def class_of(self, node: ast.AST) -> ast.ClassDef | None:
        n = self.parent.get(node)
        while n is not None and not isinstance(n, ast.ClassDef):
            n = self.parent.get(n)
        return n

    def kw(self, call: ast.Call, name: str) -> ast.AST | None:
        return next((k.value for k in call.keywords if k.arg == name), None)

    def arg(self, call: ast.Call, i: int, kw: str = "") -> ast.AST | None:
        if i < len(call.args):
            return call.args[i]
        return self.kw(call, kw) if kw else None

    def is_true(self, node) -> bool:
        return isinstance(node, ast.Constant) and node.value is True

    def is_false(self, node) -> bool:
        return isinstance(node, ast.Constant) and node.value is False

    def names_in(self, node: ast.AST | None) -> set[str]:
        return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} if node is not None else set()

    # -- values ------------------------------------------------------------------------------------
    @property
    def consts(self) -> dict[str, ast.AST]:
        """Module-level names assigned exactly once from a literal."""
        if self._consts is None:
            seen: dict[str, list] = defaultdict(list)
            for n in self.nodes[ast.Assign]:
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        seen[t.id].append((n, self.func_of(n)))
            self._consts = {k: v[0][0].value for k, v in seen.items()
                            if len(v) == 1 and v[0][1] is None and self._literal(v[0][0].value)}
        return self._consts

    def _literal(self, node) -> bool:
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(self._literal(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(self._literal(e) for e in node.values)
        if isinstance(node, ast.BinOp):
            return self._literal(node.left) and self._literal(node.right)
        if isinstance(node, ast.UnaryOp):
            return self._literal(node.operand)
        return False

    def dynamic(self, node: ast.AST | None, func: ast.AST | None = None) -> bool:
        """Can the value differ from run to run? (not a literal or a name bound only to literals)"""
        if node is None or isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Name):
            if node.id in self.consts or (node.id.isupper() and node.id not in self._params(func)):
                return False
            vals = self._assigned(func).get(node.id)
            if vals is not None and node.id not in self._params(func):
                return any(v is None or self._nonlit(v) for v in vals)
            return True
        return self._nonlit(node)

    def _nonlit(self, node) -> bool:
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Name):
            return node.id not in self.consts and not node.id.isupper()
        if isinstance(node, ast.JoinedStr):
            return any(self._nonlit(v.value) for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._nonlit(e) for e in node.elts)
        if isinstance(node, ast.BinOp):
            return self._nonlit(node.left) or self._nonlit(node.right)
        if isinstance(node, ast.IfExp):
            return self._nonlit(node.body) or self._nonlit(node.orelse)
        return True

    def _params(self, func) -> set[str]:
        if func is None:
            return set()
        if func not in self._names:
            a = func.args
            self._names[func] = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs} | \
                {x.arg for x in (a.vararg, a.kwarg) if x}
        return self._names[func]

    def params(self, func) -> set[str]:
        return self._params(func) - {"self", "cls"}

    def _assigned(self, func) -> dict[str, list]:
        key = ("assigned", func)
        if key not in self._dyn:
            out: dict[str, list] = defaultdict(list)
            for n in ast.walk(func if func is not None else self.tree):
                if isinstance(n, ast.Assign):
                    for t in n.targets:
                        for x in ast.walk(t):
                            if isinstance(x, ast.Name):
                                out[x.id].append(n.value if t is x else None)
                elif isinstance(n, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr)) and isinstance(n.target, ast.Name):
                    out[n.target.id].append(n.value)
                elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                    for x in ast.walk(n.target):
                        if isinstance(x, ast.Name):
                            out[x.id].append(None)
                elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                    for x in ast.walk(n.optional_vars):
                        if isinstance(x, ast.Name):
                            out[x.id].append(None)
            self._dyn[key] = out
        return self._dyn[key]

    def values_of(self, name: str, func) -> list[ast.AST]:
        return [v for v in self._assigned(func).get(name, []) if v is not None]

    def tainted_names(self, func) -> dict[str, str]:
        """Names in `func` derived from its parameters (-> 'param'), request data ('request') or self ('self')."""
        key = ("taint", func)
        if key in self._dyn:
            return self._dyn[key]
        out = {p: "param" for p in self.params(func)} if func is not None else {}
        assigned = self._assigned(func)
        pairs = [(k, v) for k, vs in assigned.items() for v in vs if v is not None]
        for n in ast.walk(func) if func is not None else ():
            if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                pairs += [(x.id, n.iter) for x in ast.walk(n.target) if isinstance(x, ast.Name)]
            elif isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name):
                pairs.append((n.optional_vars.id, n.context_expr))
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, (ast.Tuple, ast.List)):
                        pairs += [(x.id, n.value) for x in t.elts if isinstance(x, ast.Name)]
        order = {"request": 3, "param": 2, "self": 1, "": 0}
        for _ in range(6):
            changed = False
            for k, v in pairs:
                o = self._origin_expr(v, out)
                if order[o] > order[out.get(k, "")]:
                    out[k] = o
                    changed = True
            if not changed:
                break
        self._dyn[key] = out
        return out

    REQ = re.compile(r"(^|\.)(request|req)(\.|$|\[)|get_argument|get_query_argument|get_body_argument|get_json|query_params|"
                     r"\.GET|\.POST|\.FILES|\.cookies|sys\.argv|environ\[\]\.QUERY")

    def _origin_expr(self, node, env: dict[str, str]) -> str:
        best = ""
        order = {"request": 3, "param": 2, "self": 1, "": 0}
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, ast.Compare) and n is not node:
                continue                    # a comparison yields a boolean, not the compared data
            if isinstance(n, ast.IfExp):
                stack += [n.body, n.orelse]  # the condition chooses between the branches; it is not the value
                continue
            stack.extend(ast.iter_child_nodes(n))
            o = ""
            if isinstance(n, (ast.Attribute, ast.Call)):
                d = dotted(n if isinstance(n, ast.Attribute) else n.func)
                if self.REQ.search(d):
                    o = "request"
                elif d.startswith("self.") and isinstance(n, ast.Attribute):
                    o = "self"
            elif isinstance(n, ast.Name):
                o = env.get(n.id, "")
            if order[o] > order[best]:
                best = o
        return best

    def origin(self, node: ast.AST | None, at: ast.AST) -> str:
        """Where a value comes from inside its function: request | param | self | '' (unknown/local)."""
        if node is None:
            return ""
        func = self.func_of(at)
        return self._origin_expr(node, self.tainted_names(func) if func is not None else {})

    def built_string(self, node: ast.AST | None, func=None, depth: int = 0) -> ast.AST | None:
        """The expression if it builds a string from variables (f-string, +, %, .format, join)."""
        if node is None or depth > 3:
            return None
        if isinstance(node, ast.JoinedStr):
            return node if any(isinstance(v, ast.FormattedValue) and self._nonlit(v.value) for v in node.values) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            lit = self.literal_text(node)
            return node if lit and (self._nonlit(node.left) or self._nonlit(node.right)) else None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" \
                and (node.args or node.keywords):
            return node
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join" \
                and isinstance(node.func.value, ast.Constant):
            return node
        if isinstance(node, ast.Name) and func is not None:
            for v in self.values_of(node.id, func):
                b = self.built_string(v, func, depth + 1)
                if b is not None:
                    return b
        return None

    def literal_text(self, node: ast.AST) -> str:
        """All literal text inside an expression."""
        return " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))

    def func_calls(self, func) -> set[str]:
        key = ("calls", func)
        if key not in self._dyn:
            self._dyn[key] = {self.name(n.func) for n in ast.walk(func) if isinstance(n, ast.Call)} if func is not None else set()
        return self._dyn[key]

    def func_text(self, func) -> str:
        key = ("text", func)
        if key not in self._dyn:
            self._dyn[key] = "\n".join(self.lines[func.lineno - 1:func.end_lineno])
        return self._dyn[key]

    def body_lines(self, func) -> int:
        return (func.end_lineno or func.lineno) - func.lineno + 1


def hit(node_or_line, message: str = "", confidence: str = "", cwe: str = "", severity: str = "", signals=()) -> Hit:
    line = node_or_line if isinstance(node_or_line, int) else getattr(node_or_line, "lineno", 1)
    return Hit(line, message, confidence, cwe, Severity(severity) if severity else None, list(signals))


# --------------------------------------------------------------------------- running
def load_all(user_dir: Path | None = None) -> dict[str, Detector]:
    from . import python_sinks, python_guards, python_dos, python_logic, python_paths, templates, js  # noqa: F401  (registration)
    d = user_dir if user_dir is not None else USER_DIR
    if d.is_dir():
        for p in sorted(d.glob("*.py")):
            before = set(REGISTRY)
            spec = importlib.util.spec_from_file_location(f"vulnflow_user_{p.stem}", p)
            try:
                m = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(m)
            except Exception as exc:      # a broken user module must not stop a hunt
                LOAD_ERRORS[str(p)] = f"{type(exc).__name__}: {exc}"
                continue
            for n in set(REGISTRY) - before:
                REGISTRY[n].origin = str(p)
    return REGISTRY


LOAD_ERRORS: dict[str, str] = {}


def select(patterns: Iterable[str] | None = None) -> list[Detector]:
    import fnmatch
    regs = load_all()
    pats = list(patterns or [])
    return [d for n, d in sorted(regs.items())
            if not pats or "all" in pats or any(fnmatch.fnmatch(n, p) or p in n.split("/") or d.cwe == p.upper() for p in pats)]


def files(root: Path, suffixes: set[str], include_tests: bool = False) -> Iterator[tuple[Path, str]]:
    for path in sorted(root.rglob("*")):
        if path.suffix not in suffixes or not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if SKIP_DIRS.intersection(Path(rel).parts[:-1]) or (not include_tests and TEST_RE.search(rel)):
            continue
        if path.stat().st_size <= MAX_BYTES:
            yield path, rel


def check_text(rel: str, text: str, detectors: Iterable[Detector], errors: list | None = None) -> list[tuple[Detector, Hit]]:
    suffix = Path(rel).suffix
    active = [d for d in detectors if suffix in d.suffixes]
    if not active:
        return []
    try:
        ctx = Ctx(rel, text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    out = []
    for d in active:
        seen = set()
        try:
            for h in d.check(ctx) or ():
                if h.line not in seen:
                    seen.add(h.line)
                    out.append((d, h))
        except Exception as e:                     # one broken module (or one odd file) must not end the scan
            if errors is None:
                raise
            errors.append(f"{d.name}: {rel}: {type(e).__name__}: {e}")
    return out


def scan(target: str, root: Path, patterns: Iterable[str] | None = None, errors: list | None = None) -> list[Finding]:
    errors = [] if errors is None else errors
    dets = select(patterns) if patterns else [d for d in select() if d.default]
    suffixes = {s for d in dets for s in d.suffixes}
    out: list[Finding] = []
    for path, rel in files(root, suffixes):
        text = path.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        for d, h in check_text(rel, text, dets, errors):
            snippet = lines[h.line - 1].strip()[:300] if 0 < h.line <= len(lines) else ""
            out.append(Finding(target=target, rule_id=d.name, tool="modules", title=d.title, cwe=[h.cwe or d.cwe],
                               severity=h.severity or d.severity, confidence=h.confidence or d.confidence,
                               location=Location(rel, h.line, h.line, snippet), message=h.message or d.description,
                               category="guard" if d.kind == "guard" else "", signals=list(h.signals)))
    return out


def selftest(detectors: Iterable[Detector] | None = None) -> list[tuple[str, str]]:
    """Run every module on its own examples; returns (module, problem)."""
    problems = []
    for d in detectors or select():
        if not d.bad:
            problems.append((d.name, "no `bad` example"))
        sfx = d.suffixes[0]
        for i, code in enumerate(d.bad):
            if not check_text("example" + sfx, code, [d]):
                problems.append((d.name, f"bad example {i + 1} is not reported"))
        for i, code in enumerate(d.good):
            if check_text("example" + sfx, code, [d]):
                problems.append((d.name, f"good example {i + 1} is reported"))
    return problems
