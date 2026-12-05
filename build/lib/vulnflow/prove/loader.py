"""Runs INSIDE the sandbox. Loads single functions of a project lazily: a top-level statement is executed the first
time something needs its name, so a function runs without importing its project. Other project files are followed the
same way, the standard library is real, and everything else is a stub (see harness.py)."""
import ast
import builtins
import copy
import importlib
import os
import re
import sys
import types
import warnings

FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
SKIP = {".git", ".venv", "venv", "node_modules", "site-packages", "__pycache__", ".tox", ".eggs", "build", "dist", ".vulnflow"}
STDLIB = set(sys.stdlib_module_names) - {"antigravity", "this", "idlelib", "turtledemo", "lib2to3"}
KEEP = {"staticmethod", "classmethod", "property", "contextmanager", "contextlib.contextmanager", "lru_cache", "functools.lru_cache", "functools.wraps", "wraps", "cached_property",
        "functools.cached_property", "dataclass", "dataclasses.dataclass", "asynccontextmanager", "contextlib.asynccontextmanager"}
PARSE = ast.parse            # replaced by the Python 2 tolerant parser of vulnflow.modules (see harness.main)


def bound(s):
    if isinstance(s, (*FUNC, ast.ClassDef)):
        return {s.name}
    if isinstance(s, (ast.Import, ast.ImportFrom)):
        return {a.asname or a.name.split(".")[0] for a in s.names}
    out = set()
    stack = [s]
    while stack:
        n = stack.pop()
        if isinstance(n, (*FUNC, ast.ClassDef)):
            out.add(n.name)
            continue
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            out |= {a.asname or a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            out.add(n.id)
        stack.extend(ast.iter_child_nodes(n))
    return out


def class_loads(s):
    """Names that class bodies inside a statement read while the class is being created."""
    out, stack = set(), [(s, False)]
    while stack:
        n, inside = stack.pop()
        if isinstance(n, ast.ClassDef):
            inside = True
        elif isinstance(n, FUNC):
            for d in [*n.args.defaults, *n.args.kw_defaults, *n.decorator_list]:
                if d is not None and inside:
                    out |= {x.id for x in ast.walk(d) if isinstance(x, ast.Name)}
            continue
        elif inside and isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            out.add(n.id)
        stack.extend((c, inside) for c in ast.iter_child_nodes(n))
    return out


def root_name(n):
    while isinstance(n, (ast.Attribute, ast.Subscript, ast.Call)):
        n = n.func if isinstance(n, ast.Call) else n.value
    return n.id if isinstance(n, ast.Name) else ""


def modified(s):
    """Names whose objects a statement changes: ``X.update(...)``, ``X['a'] = 1``, ``X += [1]``."""
    if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute):
        return {root_name(s.value.func)} - {""}
    if isinstance(s, ast.Assign):
        return {root_name(t) for t in s.targets if isinstance(t, (ast.Attribute, ast.Subscript))} - {""}
    return set()


def dec_name(d):
    d = d.func if isinstance(d, ast.Call) else d
    try:
        return ast.unparse(d)
    except Exception:
        return ""


class Clean(ast.NodeTransformer):
    """Remove framework decorators (routes, login checks, commands), route imports through the lazy loader."""

    def __init__(self, rel):
        self.rel = rel

    def _func(self, n):
        n.decorator_list = [d for d in n.decorator_list if dec_name(d) in KEEP or dec_name(d).endswith((".setter", ".getter"))]
        n.returns = None
        for a in [*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs, n.args.vararg, n.args.kwarg]:
            if a is not None:
                a.annotation = None
        self.generic_visit(n)
        return n
    visit_FunctionDef = visit_AsyncFunctionDef = _func

    def visit_ClassDef(self, n):
        n.decorator_list = [d for d in n.decorator_list if dec_name(d) in KEEP]
        n.keywords = [k for k in n.keywords if k.arg != "metaclass" or "ABC" in ast.unparse(k.value)]
        self.generic_visit(n)
        return n

    def visit_Call(self, n):
        self.generic_visit(n)
        if isinstance(n.func, ast.Name) and n.func.id == "super":
            return ast.copy_location(ast.Call(ast.Name("__vf_super__", ast.Load()), [n], []), n)
        return n

    def visit_Import(self, n):
        out = []
        for a in n.names:
            local = a.asname or a.name.split(".")[0]
            out += ast.parse("%s = __vf_import__(%r, 0, %r, None, %r)" % (local, self.rel, a.name, bool(a.asname))).body
        return [ast.copy_location(x, n) for x in out]

    def visit_ImportFrom(self, n):
        if n.module == "__future__" or any(a.name == "*" for a in n.names):
            return ast.Pass()
        out = []
        for a in n.names:
            out += ast.parse("%s = __vf_import__(%r, %d, %r, %r, True)" % (a.asname or a.name, self.rel, n.level, n.module or "", a.name)).body
        return [ast.copy_location(x, n) for x in out]


class Project:
    def __init__(self, root, overlay=None):
        self.root, self.overlay = root, overlay or {}
        self.tails = {}
        self.files = {}
        self.spaces = {}
        self.stub = None
        self.mock = lambda: False          # sink experiments: unknown names become mocks instead of NameError
        for d, ds, fs in os.walk(root):
            ds[:] = [x for x in ds if x not in SKIP and not x.startswith(".")]
            for f in fs:
                if f.endswith(".py"):
                    rel = os.path.relpath(os.path.join(d, f), root)
                    parts = rel[:-3].split(os.sep)
                    if parts[-1] == "__init__":
                        parts.pop()
                    for i in range(len(parts)):
                        self.tails.setdefault(".".join(parts[i:]), []).append(rel)

    def text(self, rel):
        if rel in self.overlay:
            return self.overlay[rel]
        with open(os.path.join(self.root, rel), encoding="utf-8", errors="ignore") as f:
            return f.read()

    def file(self, rel):
        """(statements, name -> indexes, name -> modifying indexes, star imports)"""
        if rel not in self.files:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = PARSE(self.text(rel))
            except (SyntaxError, ValueError, RecursionError, OSError):
                self.files[rel] = None
                return None
            top, mod, star = {}, {}, []
            for i, s in enumerate(tree.body):
                for n in bound(s):
                    top.setdefault(n, []).append(i)
                for n in modified(s):
                    mod.setdefault(n, []).append(i)
                for q in ast.walk(s) if isinstance(s, (ast.ImportFrom, ast.Try, ast.If)) else ():
                    if isinstance(q, ast.ImportFrom) and any(a.name == "*" for a in q.names):
                        star.append((q.level, q.module or ""))
            self.files[rel] = (tree.body, top, mod, star)
        return self.files[rel]

    def find(self, dotted, near=""):
        c = self.tails.get(dotted)
        if not c:
            return None
        head = near.split("/")[0]
        return min(c, key=lambda r: (r.split("/")[0] != head, r.count("/"), len(r)))

    def relative(self, rel, level, name):
        base = os.path.dirname(rel)
        for _ in range(level - 1):
            base = os.path.dirname(base)
        tail = os.path.join(base, *name.split(".")) if name else base
        for c in ([tail + ".py"] if name else []) + [os.path.join(tail, "__init__.py")]:
            if os.path.isfile(os.path.join(self.root, c)):
                return os.path.normpath(c)
        return None

    def space(self, rel):
        if rel not in self.spaces:
            self.spaces[rel] = Space(self, rel)
        return self.spaces[rel]

    # -- imports ----------------------------------------------------------------------------------
    def imp(self, rel, level, mod, name, whole):
        if name is None:                                   # import a.b [as c]
            f = self.find(mod, rel)
            head = mod.split(".")[0]
            if head in STDLIB and not (f and "." in mod):
                try:
                    m = importlib.import_module(mod)
                    return m if whole else sys.modules[head]
                except ImportError:
                    return self.stub(mod)
            if whole or "." not in mod:
                return self.space(f).proxy if f else self.stub(mod)
            return Package(self, rel, head)
        if level == 0 and mod.split(".")[0] in STDLIB and not self.local(mod, rel):
            try:
                m = importlib.import_module(mod)
                return getattr(m, name) if hasattr(m, name) else importlib.import_module(mod + "." + name)
            except (ImportError, AttributeError):
                return self.stub(mod + "." + name)
        f = self.relative(rel, level, mod) if level else self.find(mod, rel)
        if f:
            sp = self.space(f)
            if sp.has(name):
                return sp[name]
        sub = (mod + "." + name).strip(".")
        s = self.relative(rel, level, sub) if level else self.find(sub, rel)
        if s:
            return self.space(s).proxy
        if f and self.space(f).has("__getattr__"):
            return self.stub(sub)
        return self.stub(sub)

    def local(self, mod, rel):
        """A project file that hides a standard module only counts next to the importing file in very old code."""
        return False


class Package:
    """``import a.b.c`` binds ``a``: attribute access walks down to the module."""

    def __init__(self, project, rel, dotted):
        self.__dict__.update(_p=project, _rel=rel, _d=dotted)

    def __getattr__(self, k):
        if k.startswith("__"):
            raise AttributeError(k)
        d = self._d + "." + k
        f = self._p.find(d, self._rel)
        mine = self._p.find(self._d, self._rel)
        if mine and self._p.space(mine).has(k):
            return self._p.space(mine)[k]
        if f:
            return self._p.space(f).proxy if f.endswith("__init__.py") is False else Package(self._p, self._rel, d)
        return self._p.stub(d)


class Proxy(types.ModuleType):
    def __getattr__(self, k):
        if k.startswith("__") and k != "__version__":
            raise AttributeError(k)
        try:
            return self.__dict__["_space"][k]
        except KeyError:
            raise AttributeError("module %s has no attribute %s" % (self.__name__, k)) from None

    def __setattr__(self, k, v):
        self.__dict__["_space"][k] = v


class Space(dict):
    """The global namespace of one project file, filled on demand."""

    def __init__(self, project, rel):
        super().__init__()
        self.p, self.rel = project, rel
        self.name = "vf_" + re.sub(r"\W", "_", rel[:-3])
        self.update(__name__=self.name, __file__="/tmp/v/" + os.path.basename(rel), __builtins__=builtins, __doc__=None, __package__="", __spec__=None, __path__=[],
                    __vf_import__=project.imp)
        self.proxy = Proxy(self.name)
        self.proxy.__dict__["_space"] = self
        self.proxy.__dict__["__file__"] = self["__file__"]
        self.info = project.file(rel)
        self.done, self.busy = set(), set()
        self.failed = {}
        sys.modules.setdefault(self.name, self.proxy)

    def has(self, k):
        return bool(dict.__contains__(self, k) or (self.info and (k in self.info[1] or self._star(k))))

    def _star(self, k):
        for level, mod in (self.info[3] if self.info else ()):
            f = self.p.relative(self.rel, level, mod) if level else self.p.find(mod, self.rel)
            if f and f != self.rel and not k.startswith("__"):
                info = self.p.file(f)
                if info and (k in info[1] or any(True for x in info[3]) and self.p.space(f).has(k)):
                    return f
        return None

    def __missing__(self, k):
        if self.info is None:
            raise KeyError(k)
        top = self.info[1].get(k)
        if top is None:
            f = self._star(k) if not hasattr(builtins, k) else None
            if f:
                v = self.p.space(f)[k]
                dict.__setitem__(self, k, v)
                return v
            for level, mod in self.info[3]:
                if level == 0 and mod.split(".")[0] in STDLIB and not hasattr(builtins, k):
                    try:
                        v = getattr(importlib.import_module(mod), k)
                        dict.__setitem__(self, k, v)
                        return v
                    except (ImportError, AttributeError):
                        pass
            if (self.info[3] or self.p.mock()) and not hasattr(builtins, k) and not k.startswith("__"):
                return self.p.stub(k)
            raise KeyError(k)
        if k in self.busy:
            raise KeyError(k)
        self.busy.add(k)
        try:
            for i in top:
                self._exec(i, k)
            for i in self.info[2].get(k, ())[:60]:
                if i not in top:
                    self._exec(i, k)
        finally:
            self.busy.discard(k)
        if not dict.__contains__(self, k):
            dict.__setitem__(self, k, self.p.stub("%s (%s)" % (k, self.failed.get(k, "not set"))))
        return dict.__getitem__(self, k)

    def _exec(self, i, k):
        if i in self.done:
            return
        self.done.add(i)
        s = Clean(self.rel).visit(copy.deepcopy(self.info[0][i]))
        body = s if isinstance(s, list) else [s]
        for c in body:
            for n in class_loads(c) if c is not None else ():       # class bodies look names up without __missing__
                if n not in self.busy and n != k and not hasattr(builtins, n):
                    try:
                        self[n]
                    except KeyError:
                        pass
        m = ast.Module([ast.parse("from __future__ import annotations").body[0]] + [x for x in body if x is not None], [])
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                exec(compile(ast.fix_missing_locations(m), self.rel, "exec", dont_inherit=True), self)
        except Exception as e:
            self.failed[k] = "%s: %s" % (type(e).__name__, str(e)[:80])
