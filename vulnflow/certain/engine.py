"""Under-approximate symbolic execution of Python functions, over the AST: the target's code never runs.

For every function that can reach a dangerous call, the engine walks its paths with attacker-controlled
parameters (and request data, archive member names ...) as Z3 strings. Branch conditions on attacker data
become constraints; calls into the project are inlined (summaries are the disjunction of their return paths);
library functions are modelled precisely or, when a model would have to guess, by an *assumption that narrows
the inputs* (``lower()`` is the identity on text without capitals). At a sink, the solver is asked for an input
that satisfies every check on the path *and* breaks out (path leaves its directory, quote closed in SQL, ...).
A model is a witness: a concrete input that gets past every check on the path.

What cannot be modelled is never guessed: a tainted value that goes through an unknown function is dropped,
and a check on attacker data that cannot be modelled ends the path. That is the incorrectness-logic trade:
fewer findings, but each comes with an input that gets past every check on the path.
"""
from __future__ import annotations

import ast
import time
from dataclasses import dataclass, field
from pathlib import Path

import z3

from .. import modules as M
from . import regex as rx
from .symbolic import (DIGIT, LOWER, UPPER, WORD, WS, Val, any_data, chars, concat, conc, feasible, fresh_env,
                       host_control, injection, no_char, only, redirect_away, replace_all, solve, source, sym_str,
                       unknown, zint, zstr)

MAX_STATES = 48
MAX_DEPTH = 3
FUNC_BUDGET_S = 4.0
LOOP_UNROLL = 3


class Budget(Exception):
    pass


class Stop(Exception):
    """The path cannot continue as a certain path (an unmodelled check on attacker data)."""


# --------------------------------------------------------------------------- project index
@dataclass
class Module:
    rel: str
    dotted: str
    ctx: M.Ctx
    funcs: dict = field(default_factory=dict)            # name -> FunctionDef (module level)
    classes: dict = field(default_factory=dict)          # name -> {method: FunctionDef}
    class_nodes: dict = field(default_factory=dict)
    regexes: dict = field(default_factory=dict)          # name -> (pattern, flags) of module-level re.compile


def _dotted_of(rel: str) -> list[str]:
    p = rel[:-3] if rel.endswith(".py") else rel
    parts = p.split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    names = [".".join(parts)]
    if parts and parts[0] in ("src", "lib", "python"):
        names.append(".".join(parts[1:]))
    return [n for n in names if n]


class Project:
    def __init__(self, root: Path, max_files: int = 4000):
        self.root = root
        self.mods: dict[str, Module] = {}
        self.by_rel: dict[str, Module] = {}
        for path, rel in M.files(root, {".py"}):
            if len(self.by_rel) >= max_files:
                break
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
                if len(text) > M.MAX_BYTES:
                    continue
                ctx = M.Ctx(rel, text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            mod = Module(rel, _dotted_of(rel)[0], ctx)
            for n in ctx.tree.body if ctx.tree else []:
                if isinstance(n, M.FUNC):
                    mod.funcs[n.name] = n
                elif isinstance(n, ast.ClassDef):
                    mod.classes[n.name] = {b.name: b for b in n.body if isinstance(b, M.FUNC)}
                    mod.class_nodes[n.name] = n
                elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                        and isinstance(n.value, ast.Call) and ctx.name(n.value.func) in ("re.compile", "regex.compile"):
                    pat = n.value.args[0] if n.value.args else None
                    flags = _flags(ctx, n.value.args[1] if len(n.value.args) > 1 else ctx.kw(n.value, "flags"))
                    if isinstance(pat, ast.Constant) and isinstance(pat.value, (str, bytes)) and flags is not None:
                        mod.regexes[n.targets[0].id] = (pat.value, flags)
            self.by_rel[rel] = mod
            for d in _dotted_of(rel):
                self.mods.setdefault(d, mod)

    def resolve(self, here: Module, dotted: str):
        """A project function or class for a canonical dotted name: (module, kind, name)."""
        if not dotted:
            return None
        head, _, last = dotted.rpartition(".")
        if not head:
            if last in here.funcs:
                return here, "func", last
            if last in here.classes:
                return here, "class", last
            return None
        cands = [m for d, m in self.mods.items() if d == head or d.endswith("." + head)]
        pkg = here.dotted.rpartition(".")[0]
        cands.sort(key=lambda m: (not m.dotted.startswith(pkg), len(m.dotted)))
        for m in cands:
            if last in m.funcs:
                return m, "func", last
            if last in m.classes:
                return m, "class", last
        return None


def _flags(ctx: M.Ctx, node) -> int | None:
    if node is None:
        return 0
    total = 0
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and ctx.name(n).startswith("re."):
            total |= int(getattr(__import__("re"), n.attr, 0))
        elif isinstance(n, ast.Constant) and isinstance(n.value, int):
            total |= n.value
    return total


# --------------------------------------------------------------------------- sinks
@dataclass(frozen=True)
class Sink:
    cls: str            # path | shell | argument | sql | code | template | redirect | ssrf | deserialise | xss
    cwe: str
    severity: str
    title: str


SINKS = {
    "path": Sink("path", "CWE-22", "high", "File path leaves its directory"),
    "shell": Sink("shell", "CWE-78", "critical", "Shell command injection"),
    "argument": Sink("argument", "CWE-88", "medium", "Option injected into a command's arguments"),
    "sql": Sink("sql", "CWE-89", "high", "SQL injection"),
    "code": Sink("code", "CWE-94", "critical", "Code injection"),
    "template": Sink("template", "CWE-1336", "high", "Template injection"),
    "redirect": Sink("redirect", "CWE-601", "medium", "Open redirect"),
    "ssrf": Sink("ssrf", "CWE-918", "high", "Request to an attacker-chosen host"),
    "deserialise": Sink("deserialise", "CWE-502", "critical", "Attacker data deserialised"),
    "xss": Sink("xss", "CWE-79", "medium", "Attacker markup in HTML output"),
}

PATH_FUNCS = {   # canonical name -> indices of path arguments
    "open": (0,), "io.open": (0,), "codecs.open": (0,), "os.open": (0,), "os.remove": (0,), "os.unlink": (0,),
    "os.rmdir": (0,), "os.removedirs": (0,), "os.makedirs": (0,), "os.mkdir": (0,), "os.rename": (0, 1),
    "os.replace": (0, 1), "os.chmod": (0,), "os.chown": (0,), "os.symlink": (0, 1), "os.link": (0, 1),
    "os.truncate": (0,), "os.listdir": (0,), "os.scandir": (0,), "os.walk": (0,),
    "shutil.rmtree": (0,), "shutil.copy": (0, 1), "shutil.copy2": (0, 1), "shutil.copyfile": (0, 1),
    "shutil.copytree": (0, 1), "shutil.move": (0, 1), "shutil.copyfileobj": (),
    "flask.send_file": (0,), "flask.helpers.send_file": (0,), "starlette.responses.FileResponse": (0,),
    "fastapi.responses.FileResponse": (0,), "django.http.FileResponse": (), "aiofiles.open": (0,),
    "builtins.open": (0,),
}
PATH_METHODS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "mkdir", "rmdir", "touch",
                "rename", "replace", "symlink_to", "hardlink_to", "chmod", "iterdir", "glob", "rglob"}
SHELL_FUNCS = {"os.system": 0, "os.popen": 0, "commands.getoutput": 0, "commands.getstatusoutput": 0,
               "subprocess.getoutput": 0, "subprocess.getstatusoutput": 0, "asyncio.create_subprocess_shell": 0,
               "os.popen2": 0, "os.popen3": 0, "pty.spawn": 0}
PROCESS_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
                 "subprocess.Popen", "asyncio.create_subprocess_exec", "os.execv", "os.execvp", "os.spawnv"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "execute_sql", "exec_driver_sql", "mogrify"}
SQL_FUNCS = {"sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text", "django.db.models.expressions.RawSQL"}
CODE_FUNCS = {"eval": 0, "exec": 0, "compile": 0, "builtins.eval": 0, "builtins.exec": 0}
TEMPLATE_FUNCS = {"jinja2.Template": 0, "flask.render_template_string": 0, "mako.template.Template": 0,
                  "jinja2.Environment.from_string": 0, "django.template.Template": 0}
REDIRECT_FUNCS = {"flask.redirect": 0, "django.shortcuts.redirect": 0, "django.http.HttpResponseRedirect": 0,
                  "django.http.HttpResponsePermanentRedirect": 0, "starlette.responses.RedirectResponse": 0,
                  "fastapi.responses.RedirectResponse": 0, "werkzeug.utils.redirect": 0, "bottle.redirect": 0,
                  "aiohttp.web.HTTPFound": 0, "tornado.web.RequestHandler.redirect": 0}
SSRF_FUNCS = {f"{m}.{v}": 0 for m in ("requests", "httpx", "requests.api") for v in ("get", "post", "put", "patch", "delete", "head", "options", "stream")}
SSRF_FUNCS.update({"requests.request": 1, "httpx.request": 1, "urllib.request.urlopen": 0, "urllib.request.Request": 0,
                   "urllib.urlopen": 0, "urllib2.urlopen": 0, "urllib2.Request": 0, "aiohttp.request": 1,
                   "httpx.stream": 1, "urllib.request.urlretrieve": 0})
SSRF_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "urlopen", "fetch", "stream"}
DESER_FUNCS = {"pickle.loads": 0, "cPickle.loads": 0, "_pickle.loads": 0, "dill.loads": 0, "cloudpickle.loads": 0,
               "marshal.loads": 0, "jsonpickle.decode": 0, "jsonpickle.loads": 0, "yaml.unsafe_load": 0,
               "yaml.full_load": 0, "pandas.read_pickle": 0, "shelve.open": None, "joblib.load": 0}
XSS_FUNCS = {"markupsafe.Markup": 0, "flask.Markup": 0, "jinja2.Markup": 0, "django.utils.safestring.mark_safe": 0,
             "django.http.HttpResponse": 0, "flask.make_response": 0, "flask.Response": 0, "werkzeug.wrappers.Response": 0,
             "starlette.responses.HTMLResponse": 0, "fastapi.responses.HTMLResponse": 0, "aiohttp.web.Response": None}
SINK_NAMES = (set(PATH_FUNCS) | set(SHELL_FUNCS) | PROCESS_FUNCS | SQL_FUNCS | set(CODE_FUNCS) | set(TEMPLATE_FUNCS)
              | set(REDIRECT_FUNCS) | set(SSRF_FUNCS) | set(DESER_FUNCS) | set(XSS_FUNCS) | {"yaml.load", "yaml.load_all"})
SINK_LAST = {n.rsplit(".", 1)[-1] for n in SINK_NAMES} | SQL_METHODS | PATH_METHODS | {"extract", "redirect"}

HTTP_RECV = __import__("re").compile(r"(session|client|http|requests|urllib3|pool|aiohttp|browser|fetcher)", __import__("re").I)
SQL_TEXT = __import__("re").compile(r"\b(select|insert|update|delete|where|from|values|create|drop|alter|pragma|order by|limit|set)\b", __import__("re").I)
CONTEXT_NEEDED = {"shell", "sql", "code", "template", "ssrf", "xss", "redirect"}


NON_PRODUCT = __import__("re").compile(
    r"(^|/)(setup|setupbase|conftest|noxfile|fabfile|pavement|manage)\.py$|(^|/)(scripts?|tools?|maint|examples?|docs?|"
    r"benchmarks?|demos?|contrib/.*/tests?|ci|\.github|bin)/", __import__("re").I)


def source_rank(taint) -> int:
    """2: request or archive data; 1: a parameter."""
    return 2 if any(t.startswith(("request:", "archive:", "network:", "decoded(request", "decoded(archive", "decoded(network"))
                    for t in taint) else 1


def is_param(v: Val) -> bool:
    """An untyped parameter, used as an object rather than as text."""
    return v.kind == "str" and v.name.startswith("param:") and v.parts is not None and len(v.parts) == 1


def literal_text(v: Val) -> str:
    return "".join(x for k, x in (v.parts or ()) if k == "c")


def contextual(v: Val) -> bool:
    """The attacker part sits inside literal text, or it comes from a request or an archive (not a bare parameter)."""
    if any(not t.startswith("param:") and not t.startswith("decoded(param:") for t in v.taint if ":" in t):
        return True
    return bool(literal_text(v).strip())


# functions whose output is the attacker's input re-encoded: any output can be produced, so it stays attacker data
SURJECTIVE = {"base64.b64decode", "base64.urlsafe_b64decode", "base64.standard_b64decode", "base64.b32decode",
              "base64.b16decode", "base64.decodebytes", "binascii.unhexlify", "binascii.a2b_base64", "bytes.fromhex",
              "zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress", "codecs.decode"}
# predicates about what a file *is* (type, existence): facts of the environment, not checks
ENVISH = __import__("re").compile(r"^(is_?|has_?)?(zip|tar|gz|bz2|7z|rar|archive|zipfile|tarfile|image|pdf|json|xml|yaml|binary|text|"
                                  r"file|dir|directory|link|symlink|mount|exists?|readable|writable|executable|empty|open|"
                                  r"cached|installed|available|enabled|remote|local|url|dataset|package|module)$", __import__("re").I)
GUARDISH = __import__("re").compile(r"safe|valid|allow|check|verif|sanit|clean|trust|permit|auth|secur|within|inside|contain|"
                                    r"relative|forbid|deny|block|match|escape|normal|reject|accept|whitelist|blacklist|bad|evil|"
                                    r"malicious|traversal|abs", __import__("re").I)
# environment predicates: their answer depends on the deployment, not on a check (both outcomes are possible)
ENV_PRED = {"os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.lexists", "os.access",
            "os.path.getsize", "os.path.ismount"}
ENV_METHODS = {"exists", "is_file", "is_dir", "is_symlink", "isfile", "isdir", "has_key", "is_cached", "is_open"}


# --------------------------------------------------------------------------- execution state
@dataclass
class State:
    env: dict
    cons: list
    assume: list
    trace: list
    ret: Val | None = None
    done: bool = False
    raised: bool = False
    brk: bool = False
    cont: bool = False

    def fork(self) -> "State":
        return State(dict(self.env), list(self.cons), list(self.assume), list(self.trace))


@dataclass
class Frame:
    mod: Module
    func: ast.AST
    cls: str | None
    depth: int
    stack: tuple


@dataclass
class Report:
    sink: Sink
    rel: str
    line: int
    func: str
    entry: str
    sources: list
    witness: dict
    env: dict
    assume: list
    checks: int
    trace: list
    detail: str
    entry_rel: str = ""
    entry_lines: tuple = (0, 0)


HTML_FN = __import__("re").compile(r"(html|render|markup|widget|_tag$|^tag_|attrs?_str|to_html|as_html|snippet|badge|"
                                  r"link_to|format_(link|cell|value|html)|block_|inline_)", __import__("re").I)
HTML_MOD = __import__("re").compile(r"(templatetags|renderers?|widgets?|markdown|html)[^/]*\.py$|/(templatetags|renderers?|widgets)/",
                                   __import__("re").I)
HTML_TEXT = __import__("re").compile(r"<[a-zA-Z!/]|=[\"']|[\"']\s*/?>")
MAX_OPAQUE_FORKS = 3        # input-dependent conditions explored both ways on one path; more ends the path
WEB_DECOS = {"route", "get", "post", "put", "patch", "delete", "api_view", "websocket", "view_config", "expose",
             "api_route", "head", "options"}


class Engine:
    def __init__(self, project: Project, budget_s: float = FUNC_BUDGET_S, focus: dict[str, set[str]] | None = None):
        self.p = project
        self.focus = focus          # rel -> function names ("f" or "Cls.f"): analyse these and their direct callers
        self.budget_s = budget_s
        self.reports: dict[tuple, Report] = {}
        self.deadline = 0.0
        self.stats = {"functions": 0, "stopped": 0, "budget": 0, "sinks_checked": 0, "solver_calls": 0}
        self._entry = ""
        self._entry_rel = ""
        self._entry_lines = (0, 0)
        self.stops: list[tuple[str, int, str]] = []

    # ----------------------------------------------------------------------- entry points
    def candidates(self) -> list[tuple[Module, ast.AST, str | None]]:
        """Functions that can reach a sink call within MAX_DEPTH project calls."""
        direct: dict[int, bool] = {}
        calls: dict[int, list] = {}
        allf: list[tuple[Module, ast.AST, str | None]] = []
        for mod in self.p.by_rel.values():
            if M.TEST_RE.search(mod.rel) or NON_PRODUCT.search(mod.rel):
                continue
            for fn in mod.funcs.values():
                allf.append((mod, fn, None))
            for cname, meths in mod.classes.items():
                for fn in meths.values():
                    allf.append((mod, fn, cname))
        for mod, fn, cls in allf:
            sinkish, callees = False, []
            for n in ast.walk(fn):
                if isinstance(n, ast.Call):
                    name = mod.ctx.name(n.func)
                    last = name.rsplit(".", 1)[-1]
                    if name in SINK_NAMES or last in SINK_LAST:
                        sinkish = True
                    callees.append((name, cls))
            if not sinkish and (HTML_FN.search(fn.name) or HTML_MOD.search(mod.rel)):
                # a renderer whose return value is markup (the returned-HTML sink in analyse())
                sinkish = any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(fn)) and any(
                    isinstance(n, ast.Constant) and isinstance(n.value, str) and HTML_TEXT.search(n.value)
                    for n in ast.walk(fn))
            direct[id(fn)] = sinkish
            calls[id(fn)] = [(mod, c) for c in callees]
        reach = dict(direct)
        fnmap = {id(fn): (mod, fn, cls) for mod, fn, cls in allf}
        for _ in range(MAX_DEPTH):
            changed = False
            for _mod, fn, _cls in allf:
                if reach[id(fn)]:
                    continue
                for m, (name, c) in calls[id(fn)]:
                    tgt = self._static_target(m, name, c)
                    if tgt is not None and reach.get(id(tgt)):
                        reach[id(fn)] = changed = True
                        break
            if not changed:
                break
        out = [fnmap[k] for k, v in reach.items() if v]
        if self.focus is not None:
            def named(mod, fn, cls):
                names = self.focus.get(mod.rel, set())
                return fn.name in names or (cls is not None and f"{cls}.{fn.name}" in names)
            focused = {id(fn) for mod, fn, cls in allf if named(mod, fn, cls)}
            callers = {id(fn) for mod, fn, cls in allf
                       if any(id(t) in focused for m, (name, c) in calls[id(fn)]
                              if (t := self._static_target(m, name, c)) is not None)}
            out = [x for x in out if id(x[1]) in focused or id(x[1]) in callers]
        return out

    def _static_target(self, mod: Module, name: str, cls: str | None):
        if name.startswith("self.") and cls and name.count(".") == 1:
            return mod.classes.get(cls, {}).get(name[5:])
        r = self.p.resolve(mod, name)
        if r is None:
            return None
        m, kind, last = r
        if kind == "func":
            return m.funcs[last]
        return m.classes[last].get("__init__")

    def run(self, total_s: float = 300.0) -> list[Report]:
        """Analyse every candidate function; functions closest to a sink first, within a total time budget."""
        cands = self.candidates()
        self.stats["candidates"] = len(cands)
        end = time.monotonic() + total_s
        for mod, fn, cls in cands:
            if time.monotonic() > end:
                self.stats["out_of_time"] = self.stats.get("out_of_time", 0) + 1
                continue
            self.analyse(mod, fn, cls)
        return list(self.reports.values())

    def init_attrs(self, mod: Module, cls: str) -> dict:
        """self.X = <parameter of __init__> (unchanged): the attribute carries that parameter's data."""
        init = self._method(mod, cls, "__init__")
        if init is None:
            return {}
        names = {a.arg for a in init.args.posonlyargs + init.args.args + init.args.kwonlyargs} - {"self", "cls"}
        out: dict = {}
        for n in ast.walk(init):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Name) and n.value.id in names:
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                        ann = next((a.annotation for a in init.args.args if a.arg == n.value.id), None)
                        if ann is not None and M.dotted(ann) in ("int", "float", "bool"):
                            continue
                        out[t.attr] = source(f"param:{n.value.id}")
        return out

    def is_web(self, fn) -> bool:
        for d in fn.decorator_list:
            n = d.func if isinstance(d, ast.Call) else d
            last = M.dotted(n).rsplit(".", 1)[-1]
            if last in WEB_DECOS:
                return True
        return False

    def analyse(self, mod: Module, fn, cls: str | None) -> None:
        self.stats["functions"] += 1
        self.deadline = time.monotonic() + self.budget_s
        a = fn.args
        first = [p.arg for p in (a.posonlyargs + a.args)[:2] if p.arg not in ("self", "cls")][:1]
        web = self.is_web(fn) or first == ["request"]      # decorated route, or a Django-style view
        env: dict = {}
        params = a.posonlyargs + a.args + a.kwonlyargs
        qual = f"{cls}.{fn.name}" if cls else fn.name
        self._entry = qual
        self._entry_rel = mod.rel
        self._entry_lines = (fn.lineno, getattr(fn, "end_lineno", fn.lineno) or fn.lineno)
        for i, p in enumerate(params):
            if i == 0 and cls and p.arg in ("self", "cls"):
                env[p.arg] = Val("obj", name=f"self:{cls}", attrs=self.init_attrs(mod, cls) if fn.name != "__init__" else {})
                continue
            if p.arg == "request" or (web and i == 0 and p.arg in ("req", "r")):
                env[p.arg] = Val("obj", name="request")
                continue
            ann = M.dotted(p.annotation) if p.annotation is not None else ""
            if ann in ("int", "float", "bool"):
                env[p.arg] = Val("int", z=z3.Int(f"in:{p.arg}"))
                continue
            env[p.arg] = source(("request:" if web else "param:") + p.arg)
        for extra in (a.vararg, a.kwarg):
            if extra is not None:
                env[extra.arg] = unknown(frozenset({"param:" + extra.arg}))
        st = State(env, [], [], [])
        frame = Frame(mod, fn, cls, 0, (id(fn),))
        try:
            outs = self.block(fn.body, [st], frame)
        except Budget:
            self.stats["budget"] += 1
            return
        except (RecursionError, z3.Z3Exception):
            return
        try:
            self._returned_markup(mod, fn, frame, outs, web)
        except (Budget, Stop, RecursionError, z3.Z3Exception):
            return

    def _returned_markup(self, mod, fn, frame, outs, web: bool) -> None:
        if web:
            for s in outs:
                if s.ret is not None and s.ret.kind == "str" and s.ret.tainted:
                    self.check(SINKS["xss"], injection(s.ret, "html"), s, frame, fn.body[-1] if fn.body else fn, s.ret,
                               "returned as the response body")
        elif HTML_FN.search(fn.name) or HTML_MOD.search(mod.rel):
            # a renderer / widget / template tag: its return value is markup that callers insert into pages as it is
            for s in outs:
                r = s.ret
                if r is not None and r.kind == "str" and r.tainted and HTML_TEXT.search(literal_text(r)):
                    self.check(SINKS["xss"], injection(r, "html"), s, frame, fn.body[-1] if fn.body else fn, r,
                               f"returned as HTML markup by {fn.name}()")

    # ----------------------------------------------------------------------- statements
    def tick(self):
        if time.monotonic() > self.deadline:
            raise Budget()

    def block(self, stmts, states: list[State], fr: Frame) -> list[State]:
        """Run statements; returns every state that finished (returned, fell through or broke out)."""
        live = [s for s in states if not s.done]
        finished = [s for s in states if s.done]
        for stmt in stmts:
            nxt = []
            for s in live:
                if s.done or s.brk or s.cont:
                    finished.append(s)
                    continue
                self.tick()
                try:
                    res = self.stmt(stmt, s, fr)
                except Stop as e:
                    self.stats["stopped"] += 1
                    why = e.args[0] if e.args else type(stmt).__name__
                    self.stops.append((fr.mod.rel, getattr(stmt, "lineno", 0), str(why)[:100]))
                    continue
                for r in res:
                    (finished if (r.done or r.brk or r.cont) else nxt).append(r)
            live = nxt[:MAX_STATES]
            if not live:
                break
        return [s for s in finished if not s.raised] + live

    def stmt(self, n, s: State, fr: Frame) -> list[State]:
        if isinstance(n, ast.Expr):
            self.ev(n.value, s, fr)
            return [s]
        if isinstance(n, ast.Assign):
            v = self.ev(n.value, s, fr)
            for t in n.targets:
                self.assign(t, v, s, fr)
            return [s]
        if isinstance(n, ast.AnnAssign):
            if n.value is not None:
                self.assign(n.target, self.ev(n.value, s, fr), s, fr)
            return [s]
        if isinstance(n, ast.AugAssign):
            cur = self.ev(n.target, s, fr) if isinstance(n.target, (ast.Name, ast.Attribute)) else unknown()
            v = self.binop(n.op, cur, self.ev(n.value, s, fr), s)
            self.assign(n.target, v, s, fr)
            return [s]
        if isinstance(n, ast.Return):
            s.ret = self.ev(n.value, s, fr) if n.value is not None else conc(None)
            s.done = True
            return [s]
        if isinstance(n, ast.Raise):
            s.done = s.raised = True
            return [s]
        if isinstance(n, ast.If):
            return self.branch(n.test, n.body, n.orelse, s, fr)
        if isinstance(n, (ast.For, ast.AsyncFor)):
            return self.loop_for(n, s, fr)
        if isinstance(n, ast.While):
            return self.loop_while(n, s, fr)
        if isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                v = self.ev(item.context_expr, s, fr)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, v if v.kind in ("obj", "str") else unknown(v.taint), s, fr)
            return self.block(n.body, [s], fr)
        if isinstance(n, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            outs = self.block(n.body, [s], fr)
            if n.orelse:
                outs = self.block(n.orelse, [o for o in outs if not o.done], fr) + [o for o in outs if o.done]
            if n.finalbody:
                outs = [o for o in outs if o.done] + self.block(n.finalbody, [o for o in outs if not o.done], fr)
            return outs
        if isinstance(n, ast.Assert):
            c = self.cond(n.test, s, fr)
            if c is True:
                return [s]
            if c is False:
                return []
            if c is None:
                raise Stop("assert not modelled: " + ast.unparse(n.test)[:80])
            if isinstance(c, str):
                s.assume.append(f"line {n.lineno}: {c} holds")
                return [s]
            s.cons.append(c)
            return [s]
        if isinstance(n, ast.Break):
            s.brk = True
            return [s]
        if isinstance(n, ast.Continue):
            s.cont = True
            return [s]
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            s.env[n.name] = Val("func", name=n.name, ref=(fr.mod, n, fr.cls))
            return [s]
        if isinstance(n, ast.Delete):
            return [s]
        if isinstance(n, (ast.Pass, ast.Global, ast.Nonlocal, ast.Import, ast.ImportFrom, ast.ClassDef)):
            return [s]
        if isinstance(n, getattr(ast, "Match", ())):
            raise Stop("match statement")
        return [s]

    def assign(self, t, v: Val, s: State, fr: Frame) -> None:
        if isinstance(t, ast.Name):
            s.env[t.id] = v
        elif isinstance(t, (ast.Tuple, ast.List)):
            elts = t.elts
            if v.kind == "list" and v.items is not None and len(v.items) == len(elts):
                for e, x in zip(elts, v.items):
                    self.assign(e, x, s, fr)
            else:
                for e in elts:
                    self.assign(e, v.elem if v.elem is not None else unknown(v.taint), s, fr)
        elif isinstance(t, ast.Attribute):
            base = self.ev(t.value, s, fr)
            if base.kind == "obj":
                base.attrs[t.attr] = v
                if base.name in ("tar", "zip") and self._may_guard(t, fr):
                    # extraction customised (tar._extract_member = guarded, tar.extraction_filter = ...)
                    base.attrs["__patched__"] = conc(t.attr)
            key = M.dotted(t)
            if key:
                s.env[key] = v
        elif isinstance(t, ast.Subscript):
            base = self.ev(t.value, s, fr)
            k = self.ev(t.slice, s, fr)
            if base.kind == "dict" and k.conc is not None and k.z is None:
                base.attrs[k.conc] = v
        elif isinstance(t, ast.Starred):
            self.assign(t.value, unknown(v.taint), s, fr)

    def _members_checked(self, call, fr: Frame) -> bool:
        """A loop over the archive's members that raises on a bad one, before this extractall(): every member
        that reaches extractall() passed the loop's checks (which the engine does not relate to it)."""
        recv = call.func.value if isinstance(call.func, ast.Attribute) else None
        name = M.dotted(recv) if recv is not None else ""
        member_vars = {t.id for n in ast.walk(fr.func) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                       and isinstance(n.value.func, ast.Attribute) and n.value.func.attr in ("getmembers", "infolist", "namelist")
                       and M.dotted(n.value.func.value) == name for t in n.targets if isinstance(t, ast.Name)}
        for n in ast.walk(fr.func):
            if not isinstance(n, ast.For) or getattr(n, "lineno", 0) >= call.lineno:
                continue
            it = n.iter
            over = (isinstance(it, ast.Name) and it.id in member_vars) or (
                isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute)
                and it.func.attr in ("getmembers", "infolist", "namelist") and M.dotted(it.func.value) == name)
            if over and any(isinstance(b, ast.Raise) for b in ast.walk(n)):
                return True
        return False

    def _may_guard(self, target, fr: Frame) -> bool:
        """Does the value assigned to an archive object's attribute contain a check? A wrapper defined in this
        function (or in a module function it calls) with no condition, raise or try only passes calls through."""
        stmt = next((n for n in ast.walk(fr.func) if isinstance(n, ast.Assign) and target in n.targets), None)
        if stmt is None:
            return True
        defs = {n.name: n for n in ast.walk(fr.func) if isinstance(n, M.FUNC) and n is not fr.func}
        defs.update({k: v for k, v in fr.mod.funcs.items() if k not in defs})
        used = [n.id for n in ast.walk(stmt.value) if isinstance(n, ast.Name)]
        if isinstance(stmt.value, ast.Lambda):
            return any(isinstance(n, (ast.IfExp, ast.Compare, ast.BoolOp)) for n in ast.walk(stmt.value))
        bodies = [defs[u] for u in used if u in defs]
        if not bodies:
            return True                      # an object we cannot see: assume it may check
        return any(isinstance(n, (ast.If, ast.IfExp, ast.Raise, ast.Assert, ast.Try, ast.While))
                   for b in bodies for n in ast.walk(b))

    def branch(self, test, body, orelse, s: State, fr: Frame) -> list[State]:
        c = self.cond(test, s, fr)
        if c is True:
            return self.block(body, [s], fr)
        if c is False:
            return self.block(orelse, [s], fr) if orelse else [s]
        if c is None:
            raise Stop("check not modelled: " + ast.unparse(test)[:80])
        line = getattr(test, "lineno", 0)
        if isinstance(c, str) and c.startswith("(input-dependent)") \
                and sum(x.startswith("line ") and "(input-dependent)" in x for x in s.assume) >= MAX_OPAQUE_FORKS:
            raise Stop("check not modelled (too many input-dependent conditions): " + c[18:80])
        if isinstance(c, str):        # environment condition: both outcomes are possible
            a, b = s, s.fork()
            a.assume.append(f"line {line}: {c} is true")
            b.assume.append(f"line {line}: {c} is false")
            return self.block(body, [a], fr) + (self.block(orelse, [b], fr) if orelse else [b])
        out = []
        a, b = s, s.fork()
        a.cons.append(c)
        a.trace.append(line)
        b.cons.append(z3.Not(c))
        b.trace.append(line)
        if feasible(a.cons):
            out += self.block(body, [a], fr)
        if feasible(b.cons):
            out += self.block(orelse, [b], fr) if orelse else [b]
        return out

    def loop_for(self, n, s: State, fr: Frame) -> list[State]:
        it = self.ev(n.iter, s, fr)
        if it.kind == "list" and it.items is not None:
            states = [s]
            for x in it.items[:LOOP_UNROLL]:
                nxt = []
                for st in states:
                    if st.done or st.brk:
                        nxt.append(st)
                        continue
                    self.assign(n.target, x, st, fr)
                    for r in self.block(n.body, [st], fr):
                        r.cont = False
                        nxt.append(r)
                states = nxt
            for st in states:
                st.brk = False
            return states
        # unknown length: zero iterations, or one with a symbolic element
        elem = it.elem if it.elem is not None else (
            it if it.kind == "str" and it.tainted else unknown(it.taint))
        skip = s.fork()
        self.assign(n.target, elem, s, fr)
        once = []
        for r in self.block(n.body, [s], fr):
            r.brk = r.cont = False
            once.append(r)
        return [skip] + once

    def loop_while(self, n, s: State, fr: Frame) -> list[State]:
        states, done = [s], []
        for _ in range(2):
            nxt = []
            for st in states:
                c = self.cond(n.test, st, fr)
                if c is False:
                    done.append(st)
                    continue
                if c is None:
                    raise Stop("while condition not modelled: " + ast.unparse(n.test)[:60])
                if c is not True and not isinstance(c, str):
                    exit_ = st.fork()
                    exit_.cons.append(z3.Not(c))
                    st.cons.append(c)
                    if feasible(exit_.cons):
                        done.append(exit_)
                elif isinstance(c, str):
                    done.append(st.fork())
                for r in self.block(n.body, [st], fr):
                    if r.brk:
                        r.brk = False
                        done.append(r)
                    else:
                        r.cont = False
                        nxt.append(r)
            states = nxt
        return done + [st for st in states if st.done]

    # ----------------------------------------------------------------------- conditions
    def cond(self, test, s: State, fr: Frame):
        """True/False (decided), a Z3 Bool (on attacker data), a str (environment condition) or None (unmodelled)."""
        v = self.ev(test, s, fr)
        return self.truth(v, test)

    def truth(self, v: Val, test=None):
        if v.kind == "bool":
            if v.z is not None:
                return v.z
            return bool(v.conc)
        if v.kind == "none":
            return False
        if v.kind == "str":
            if v.opaque:
                return None if v.tainted else "a value"
            z = zstr(v)
            if v.z is None:
                return bool(v.conc)
            if v.tainted:
                return z3.Length(z) > 0
            return ast.unparse(test)[:60] if test is not None else "a value"
        if v.kind == "int":
            if v.z is None:
                return bool(v.conc)
            return v.z != 0
        if v.kind == "list":
            if v.items is not None:
                return bool(v.items)
            return "a collection is not empty"
        if v.kind in ("obj", "func", "module", "dict"):
            return True
        if v.kind == "unknown":
            if v.tainted:
                # derived from attacker data through code the engine does not model (getattr, a parser, ...): which
                # way it goes is not proven, so both ways are explored and the outcome is stated as an assumption
                return ("(input-dependent) " + ast.unparse(test)[:60]) if test is not None else None
            return (ast.unparse(test)[:60] if test is not None else "a condition")
        return None

    # ----------------------------------------------------------------------- expressions
    def ev(self, n, s: State, fr: Frame) -> Val:
        self.tick()
        if n is None:
            return conc(None)
        if isinstance(n, ast.Constant):
            return conc(n.value)
        if isinstance(n, ast.Name):
            return self.name(n.id, s, fr)
        if isinstance(n, ast.Attribute):
            return self.attr(self.ev(n.value, s, fr), n.attr, n, s, fr)
        if isinstance(n, ast.JoinedStr):
            out = conc("")
            for part in n.values:
                if isinstance(part, ast.Constant):
                    out = concat(out, conc(str(part.value)))
                elif isinstance(part, ast.FormattedValue):
                    v = self.ev(part.value, s, fr)
                    if part.conversion not in (-1, ord("s")) or part.format_spec is not None:
                        v = self.to_str(v, s, plain=False)
                    out = concat(out, self.to_str(v, s))
            return out
        if isinstance(n, ast.BinOp):
            return self.binop(n.op, self.ev(n.left, s, fr), self.ev(n.right, s, fr), s)
        if isinstance(n, ast.BoolOp):
            return self.boolop(n, s, fr)
        if isinstance(n, ast.UnaryOp):
            v = self.ev(n.operand, s, fr)
            if isinstance(n.op, ast.Not):
                t = self.truth(v, n.operand)
                if t is None:
                    return unknown(v.taint)
                if isinstance(t, str):
                    return unknown()
                if isinstance(t, bool):
                    return conc(not t)
                return Val("bool", z=z3.Not(t), taint=v.taint)
            if isinstance(n.op, ast.USub) and v.kind == "int":
                return Val("int", z=-zint(v), taint=v.taint) if v.z is not None else conc(-v.conc)
            return unknown(v.taint)
        if isinstance(n, ast.Compare):
            return self.compare(n, s, fr)
        if isinstance(n, ast.IfExp):
            c = self.cond(n.test, s, fr)
            if c is True:
                return self.ev(n.body, s, fr)
            if c is False:
                return self.ev(n.orelse, s, fr)
            a, b = self.ev(n.body, s, fr), self.ev(n.orelse, s, fr)
            if c is None or isinstance(c, str):
                # environment choice: under-approximate by taking the attacker-relevant side
                if c is None:
                    raise Stop("conditional expression not modelled: " + ast.unparse(n.test)[:60])
                pick = a if a.tainted else b
                s.assume.append(f"line {n.lineno}: {c} chooses the branch carrying the input")
                return pick
            return self.merge([(c, a), (z3.Not(c), b)])
        if isinstance(n, ast.Call):
            return self.call(n, s, fr)
        if isinstance(n, ast.Subscript):
            return self.subscript(self.ev(n.value, s, fr), n.slice, s, fr)
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            items = []
            for e in n.elts:
                if isinstance(e, ast.Starred):
                    v = self.ev(e.value, s, fr)
                    if v.kind == "list" and v.items is not None:
                        items += v.items
                        continue
                    return Val("list", elem=unknown(v.taint), taint=v.taint)
                items.append(self.ev(e, s, fr))
            return Val("list", items=items, taint=frozenset().union(*[i.taint for i in items]) if items else frozenset())
        if isinstance(n, ast.Dict):
            d = Val("dict", attrs={})
            for k, v in zip(n.keys, n.values):
                kv = self.ev(k, s, fr) if k is not None else conc(None)
                if kv.conc is not None and kv.z is None and isinstance(kv.conc, (str, int)):
                    d.attrs[kv.conc] = self.ev(v, s, fr)
            return d
        if isinstance(n, ast.NamedExpr):
            v = self.ev(n.value, s, fr)
            self.assign(n.target, v, s, fr)
            return v
        if isinstance(n, ast.Await):
            return self.ev(n.value, s, fr)
        if isinstance(n, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            taint = frozenset()
            for g in n.generators:
                taint |= self.ev(g.iter, s, fr).taint
            return Val("list", elem=unknown(taint), taint=taint)
        if isinstance(n, ast.Starred):
            return self.ev(n.value, s, fr)
        return unknown()

    def name(self, ident: str, s: State, fr: Frame) -> Val:
        if ident in s.env:
            return s.env[ident]
        ctx = fr.mod.ctx
        if ident in ctx.consts:
            try:
                return conc(ast.literal_eval(ctx.consts[ident]))
            except (ValueError, SyntaxError, TypeError):
                return unknown()
        if ident in fr.mod.funcs:
            return Val("func", name=ident, ref=(fr.mod, fr.mod.funcs[ident], None))
        if ident in fr.mod.classes:
            return Val("module", name=f"class:{ident}", ref=(fr.mod, ident))
        if ident in ctx.aliases:
            full = ctx.aliases[ident]
            if full in ("flask.request", "quart.request", "bottle.request"):
                return Val("obj", name="request")
            return Val("module", name=full)
        if ident in ("True", "False", "None"):
            return conc({"True": True, "False": False, "None": None}[ident])
        return Val("module", name=ident)       # builtins and globals by name

    def attr(self, base: Val, attr: str, node, s: State, fr: Frame) -> Val:
        if base.kind == "module":
            return Val("module", name=f"{base.name}.{attr}", ref=base.ref)
        if base.kind == "obj":
            if attr in base.attrs:
                return base.attrs[attr]
            key = M.dotted(node)
            if key in s.env:
                return s.env[key]
            if base.name == "request":
                if attr in ("args", "form", "values", "cookies", "headers", "files", "json", "GET", "POST", "COOKIES",
                            "META", "FILES", "query_params", "path_params", "match_info", "query", "params", "data",
                            "body", "path", "full_path", "url", "query_string", "content", "text"):
                    if attr in ("data", "body", "path", "full_path", "url", "query_string", "content", "text"):
                        return source(f"request:{attr}")
                    return Val("obj", name=f"tdict:request:{attr}")
                return unknown()
            if base.name.startswith("tdict:"):
                return unknown(frozenset({base.name[6:]}))
            if base.name == "httpresp":
                if attr in ("text", "content", "body", "data", "raw"):
                    return source("network:body")
                if attr in ("headers",):
                    return Val("obj", name="tdict:network:headers")
                if attr in ("url",):
                    return source("network:url")
                if attr in ("status_code", "status", "code"):
                    return Val("int", z=z3.Int(f"env:status:{getattr(node, 'lineno', 0)}"))
                if attr in ("ok",):
                    return Val("bool", z=z3.Bool(f"env:ok:{getattr(node, 'lineno', 0)}"))
                return unknown()
            if base.name in ("tarmember", "zipinfo"):
                if attr in ("name", "path", "linkname", "filename", "orig_filename"):
                    return source(f"archive:{base.name}.{attr}")
                return unknown()
            if base.name.startswith("self:"):
                return unknown()                  # configuration of the object: the deployment's
            return unknown(base.taint)
        if base.kind == "str" and base.tainted:
            if attr in ("name", "filename", "path", "stem") and not base.pathlike:
                # an untyped parameter used as an object: its attributes are attacker data too
                return source(f"{base.name or 'input'}.{attr}") if base.name else unknown(base.taint)
            if base.pathlike and attr == "name":
                return self.basename(base, s)
            if attr in ("parent",):
                return unknown(base.taint)
            return unknown(base.taint)
        if base.kind == "dict":
            return unknown()
        return unknown(base.taint)

    def subscript(self, base: Val, sl, s: State, fr: Frame) -> Val:
        if isinstance(sl, ast.Slice):
            if base.kind == "str" and zstr(base) is not None:
                lo = self.ev(sl.lower, s, fr) if sl.lower is not None else conc(0)
                hi = self.ev(sl.upper, s, fr) if sl.upper is not None else None
                if sl.step is None and lo.kind == "int" and lo.z is None and lo.conc >= 0 and (
                        hi is None or (hi.kind == "int" and hi.z is None and hi.conc >= 0)):
                    z = zstr(base)
                    start = z3.IntVal(lo.conc)
                    ln = z3.Length(z) - start if hi is None else z3.IntVal(hi.conc) - start
                    return sym_str(z3.SubString(z, start, ln), base.taint, parts=None if base.tainted else None)
            return unknown(base.taint)
        k = self.ev(sl, s, fr)
        if base.kind == "obj" and base.name.startswith("tdict:"):
            if k.conc is not None and k.z is None:
                return source(f"{base.name[6:]}.{k.conc}")
            return unknown(frozenset({base.name[6:]}))
        if base.kind == "obj" and base.name == "request":
            return unknown()
        if base.kind == "dict":
            if k.z is None and k.conc in base.attrs:
                return base.attrs[k.conc]
            return unknown()
        if base.kind == "list" and base.items is not None and k.kind == "int" and k.z is None:
            try:
                return base.items[k.conc]
            except IndexError:
                raise Stop("index out of range") from None
        if base.kind == "list" and base.elem is not None:
            return base.elem
        if base.kind == "str" and base.tainted and k.kind == "int" and k.z is None and zstr(base) is not None:
            return sym_str(z3.SubString(zstr(base), z3.IntVal(k.conc), z3.IntVal(1)), base.taint)
        return unknown(base.taint)

    def to_str(self, v: Val, s: State, plain: bool = True) -> Val:
        if v.kind == "str":
            return v if plain else (v if not v.tainted else unknown(v.taint))
        if v.kind == "int":
            if v.z is None:
                return conc(str(v.conc))
            return sym_str(z3.IntToStr(v.z), v.taint)
        if v.kind == "bool" and v.z is None:
            return conc(str(v.conc))
        if v.kind == "none":
            return conc("None")
        return unknown(v.taint)

    def binop(self, op, a: Val, b: Val, s: State) -> Val:
        if isinstance(op, ast.Add):
            if a.kind == "str" and b.kind in ("str", "unknown") or b.kind == "str" and a.kind == "unknown":
                return concat(a, b)
            if a.kind == "int" and b.kind == "int":
                za, zb = zint(a), zint(b)
                if a.z is None and b.z is None:
                    return conc(a.conc + b.conc)
                return Val("int", z=za + zb, taint=a.taint | b.taint)
            if a.kind == "list" and b.kind == "list" and a.items is not None and b.items is not None:
                return Val("list", items=a.items + b.items, taint=a.taint | b.taint)
        if isinstance(op, ast.Mod) and a.kind == "str" and a.z is None and isinstance(a.conc, str):
            return self.percent(a.conc, b, s)
        if isinstance(op, ast.Div) and a.kind == "str" and a.pathlike:
            return self.join([a, b], s, pathlike=True)
        if isinstance(op, ast.Mult) and a.kind == "str" and a.z is None and b.kind == "int" and b.z is None:
            return conc(a.conc * b.conc)
        if a.kind == "int" and b.kind == "int" and isinstance(op, (ast.Sub, ast.Mult)):
            za, zb = zint(a), zint(b)
            if za is not None and zb is not None:
                if a.z is None and b.z is None:
                    return conc(a.conc - b.conc if isinstance(op, ast.Sub) else a.conc * b.conc)
                return Val("int", z=(za - zb) if isinstance(op, ast.Sub) else (za * zb), taint=a.taint | b.taint)
        return unknown(a.taint | b.taint)

    def percent(self, fmt: str, args: Val, s: State) -> Val:
        vals = args.items if args.kind == "list" and args.items is not None else [args]
        out, i, k = conc(""), 0, 0
        while i < len(fmt):
            j = fmt.find("%", i)
            if j < 0:
                out = concat(out, conc(fmt[i:]))
                break
            out = concat(out, conc(fmt[i:j]))
            if j + 1 < len(fmt) and fmt[j + 1] == "%":
                out = concat(out, conc("%"))
                i = j + 2
                continue
            m = j + 1
            while m < len(fmt) and fmt[m] not in "sdirfxXoeEgGc":
                m += 1
            if m >= len(fmt) or k >= len(vals):
                return unknown(args.taint)
            conv = fmt[m]
            v = vals[k]
            k += 1
            out = concat(out, self.to_str(v, s) if conv == "s" else (
                self.to_str(v, s) if v.kind == "int" else unknown(v.taint)))
            i = m + 1
        return out

    def boolop(self, n, s: State, fr: Frame) -> Val:
        vals = [self.ev(v, s, fr) for v in n.values]
        # value form `x or default` on strings
        if isinstance(n.op, ast.Or) and len(vals) == 2 and vals[0].kind == "str" and vals[1].kind == "str":
            za, zb = zstr(vals[0]), zstr(vals[1])
            if za is not None and zb is not None:
                if vals[0].z is None:
                    return vals[0] if vals[0].conc else vals[1]
                return self.merge([(z3.Length(za) > 0, vals[0]), (z3.Length(za) == 0, vals[1])])
        ts = [self.truth(v, e) for v, e in zip(vals, n.values)]
        if any(t is None for t in ts):
            return unknown(frozenset().union(*[v.taint for v in vals]))
        zs = []
        for t in ts:
            if isinstance(t, bool):
                if isinstance(n.op, ast.And) and not t:
                    return conc(False)
                if isinstance(n.op, ast.Or) and t:
                    return conc(True)
                continue
            if isinstance(t, str):
                return unknown()
            zs.append(t)
        if not zs:
            return conc(isinstance(n.op, ast.And))
        return Val("bool", z=z3.And(*zs) if isinstance(n.op, ast.And) else z3.Or(*zs),
                   taint=frozenset().union(*[v.taint for v in vals]))

    def compare(self, n, s: State, fr: Frame) -> Val:
        left = self.ev(n.left, s, fr)
        parts = []
        taint = left.taint
        for op, right_n in zip(n.ops, n.comparators):
            right = self.ev(right_n, s, fr)
            taint |= right.taint
            r = self.cmp1(op, left, right)
            if r is None:
                return unknown(taint)
            if isinstance(r, str):
                return unknown()
            parts.append(r)
            left = right
        if all(isinstance(p, bool) for p in parts):
            return conc(all(parts))
        zs = [p for p in parts if not isinstance(p, bool)]
        if any(p is False for p in parts):
            return conc(False)
        return Val("bool", z=z3.And(*zs) if len(zs) > 1 else zs[0], taint=taint)

    def cmp1(self, op, a: Val, b: Val):
        for x, y in ((a, b), (b, a)):
            if x.kind == "obj" and x.name in ("commonprefix", "commonpath") and isinstance(op, (ast.Eq, ast.NotEq)) and y.kind == "str":
                p, q = x.items
                zp, zq, zy = zstr(p), zstr(q), zstr(y)
                if zy is None:
                    return None
                if x.name == "commonprefix":
                    r = z3.Or(z3.And(zy == zp, z3.PrefixOf(zp, zq)), z3.And(zy == zq, z3.PrefixOf(zq, zp)))
                else:                       # commonpath compares whole components
                    r = z3.Or(z3.And(zy == zp, z3.Or(zq == zp, z3.PrefixOf(z3.Concat(zp, z3.StringVal("/")), zq))),
                              z3.And(zy == zq, z3.Or(zp == zq, z3.PrefixOf(z3.Concat(zq, z3.StringVal("/")), zp))))
                return r if isinstance(op, ast.Eq) else z3.Not(r)
        if isinstance(op, (ast.Is, ast.IsNot)):
            if b.kind == "none" or a.kind == "none":
                other = a if b.kind == "none" else b
                if other.kind == "none":
                    r = True
                elif other.kind in ("str", "int", "list", "obj", "dict", "func"):
                    r = False                      # attacker text is never None (the witness is a string)
                else:          # an opaque value (attacker-derived or not) may or may not be None: an assumption
                    return "env"
                return r if isinstance(op, ast.Is) else not r
            return "env"
        if isinstance(op, (ast.In, ast.NotIn)):
            r = self.contains(b, a)
            if r is None or isinstance(r, str):
                return r
            if isinstance(r, bool):
                return r if isinstance(op, ast.In) else not r
            return r if isinstance(op, ast.In) else z3.Not(r)
        if a.kind == "str" and b.kind == "str":
            za, zb = zstr(a), zstr(b)
            if za is None or zb is None:
                return None if (a.tainted or b.tainted) else "env"
            if a.z is None and b.z is None:
                r = a.conc == b.conc
                return r if isinstance(op, ast.Eq) else (not r if isinstance(op, ast.NotEq) else None)
            if not (a.tainted or b.tainted):
                return "env"
            if isinstance(op, ast.Eq):
                return za == zb
            if isinstance(op, ast.NotEq):
                return za != zb
            return None
        if a.kind in ("int", "bool") and b.kind in ("int", "bool"):
            za, zb = zint(a), zint(b)
            if za is None or zb is None:
                return None
            if a.z is None and b.z is None:
                x, y = a.conc, b.conc
                return {ast.Eq: x == y, ast.NotEq: x != y, ast.Lt: x < y, ast.LtE: x <= y, ast.Gt: x > y,
                        ast.GtE: x >= y}.get(type(op))
            if not (a.tainted or b.tainted) and a.z is not None and str(a.z).startswith("in:") is False:
                pass
            return {ast.Eq: za == zb, ast.NotEq: za != zb, ast.Lt: za < zb, ast.LtE: za <= zb, ast.Gt: za > zb,
                    ast.GtE: za >= zb}.get(type(op))
        if a.kind == "str" and b.kind in ("none", "int") or b.kind == "str" and a.kind in ("none", "int"):
            return isinstance(op, ast.NotEq)
        if a.tainted or b.tainted:
            return None
        return "env"

    def contains(self, container: Val, item: Val):
        """`item in container` as bool / Z3 / 'env' / None."""
        if container.kind == "str":
            zc, zi = zstr(container), zstr(item)
            if zc is None or zi is None:
                return None if (container.tainted or item.tainted) else "env"
            if container.z is None and item.z is None:
                return item.conc in container.conc
            if not (container.tainted or item.tainted):
                return "env"
            return z3.Contains(zc, zi)
        if container.kind == "list" and container.items is not None:
            if item.kind == "str" and zstr(item) is not None:
                zi = zstr(item)
                alts = []
                for x in container.items:
                    zx = zstr(x)
                    if zx is None:
                        return None if item.tainted else "env"
                    alts.append(zi == zx)
                if item.z is None and all(x.z is None for x in container.items):
                    return item.conc in [x.conc for x in container.items]
                return z3.Or(*alts) if alts else False
            return None if item.tainted else "env"
        if container.kind == "dict":
            if item.z is None and item.conc is not None:
                return item.conc in container.attrs
            return None if item.tainted else "env"
        if item.tainted:
            return None
        return "env"

    def merge(self, outs: list[tuple]) -> Val:
        """One value from (condition, value) alternatives (If chains for strings)."""
        vals = [v for _, v in outs]
        taint = frozenset().union(*[v.taint for v in vals])
        if all(v.kind == "str" and zstr(v) is not None for v in vals):
            z = zstr(vals[-1])
            esc = vals[-1].esc if vals[-1].esc is not None else z3.BoolVal(False)
            for c, v in reversed(outs[:-1]):
                z = z3.If(c, zstr(v), z)
                esc = z3.If(c, v.esc if v.esc is not None else z3.BoolVal(False), esc)
            same_parts = all(v.parts == vals[0].parts for v in vals)
            return sym_str(z, taint, parts=vals[0].parts if same_parts else None, esc=esc,
                           pathlike=any(v.pathlike for v in vals))
        if all(v.kind == "int" and zint(v) is not None for v in vals):
            z = zint(vals[-1])
            for c, v in reversed(outs[:-1]):
                z = z3.If(c, zint(v), z)
            return Val("int", z=z, taint=taint)
        if all(v.kind == "bool" for v in vals):
            zs = [v.z if v.z is not None else z3.BoolVal(bool(v.conc)) for v in vals]
            z = zs[-1]
            for (c, _), zv in reversed(list(zip(outs[:-1], zs[:-1]))):
                z = z3.If(c, zv, z)
            return Val("bool", z=z, taint=taint)
        for v in vals:
            if v.kind in ("obj", "list", "dict"):
                return v
        return unknown(taint)

    # ----------------------------------------------------------------------- calls
    def args(self, n: ast.Call, s: State, fr: Frame):
        pos = []
        for a in n.args:
            if isinstance(a, ast.Starred):
                v = self.ev(a.value, s, fr)
                if v.kind == "list" and v.items is not None:
                    pos += v.items
                else:
                    pos.append(unknown(v.taint))
            else:
                pos.append(self.ev(a, s, fr))
        kw = {k.arg: self.ev(k.value, s, fr) for k in n.keywords if k.arg}
        return pos, kw

    def call(self, n: ast.Call, s: State, fr: Frame) -> Val:
        f = n.func
        recv = None
        if isinstance(f, ast.Attribute):
            recv = self.ev(f.value, s, fr)
            meth = f.attr
        else:
            meth = ""
        fv = self.attr(recv, meth, f, s, fr) if recv is not None else self.ev(f, s, fr)
        pos, kw = self.args(n, s, fr)
        canon = fv.name if fv.kind == "module" else ""
        if canon.startswith("builtins."):
            canon = canon[9:]
        # 1. methods on strings and paths
        if recv is not None and recv.kind == "str":
            r = self.str_method(recv, meth, pos, kw, s, n, fr)
            if r is not None:
                return r
        # 2. sinks
        self.sinks(canon, meth, recv, pos, kw, s, fr, n)
        # 3. objects with known behaviour (request, archives, HTTP responses)
        if recv is not None and recv.kind == "obj":
            r = self.obj_method(recv, meth, pos, kw, s, n, fr)
            if r is not None:
                return r
        # 4. library models
        if canon:
            r = self.library(canon, pos, kw, s, n, fr)
            if r is not None:
                return r
        # 5. project code
        if fv.kind == "func" and fv.ref is not None:
            mod, node, cls = fv.ref
            return self.inline(mod, node, cls, pos, kw, s, fr, n, bound=None)
        if canon:
            r = self.project_call(canon, pos, kw, s, fr, n)
            if r is not None:
                return r
        if recv is not None and recv.kind == "obj" and recv.name.startswith("self:") and fr.cls:
            cls = recv.name[5:]
            node = self._method(fr.mod, cls, meth)
            if node is not None:
                return self.inline(fr.mod, node, cls, pos, kw, s, fr, n, bound=recv)
        if recv is not None and recv.kind == "obj" and recv.name.startswith("inst:"):
            mod, cls = recv.ref
            node = self._method(mod, cls, meth)
            if node is not None:
                return self.inline(mod, node, cls, pos, kw, s, fr, n, bound=recv)
        # 6. unknown: attacker data that goes through it is no longer modelled
        taint = frozenset().union(*[v.taint for v in pos + list(kw.values())]) if (pos or kw) else frozenset()
        if recv is not None:
            taint |= recv.taint
        last = meth or canon.rsplit(".", 1)[-1]
        if meth in ENV_METHODS or canon in ENV_PRED or (ENVISH.match(last) and not GUARDISH.search(last)):
            return Val("bool", z=z3.Bool(f"env:{last}:{n.lineno}:{n.col_offset}"))
        return unknown(taint)

    def _method(self, mod: Module, cls: str, meth: str):
        seen = set()
        while cls and cls not in seen:
            seen.add(cls)
            meths = mod.classes.get(cls)
            if meths is None:
                return None
            if meth in meths:
                return meths[meth]
            node = mod.class_nodes.get(cls)
            bases = [M.dotted(b) for b in node.bases] if node is not None else []
            cls = next((b for b in bases if b in mod.classes), "")
        return None

    def project_call(self, canon: str, pos, kw, s: State, fr: Frame, n) -> Val | None:
        if canon.startswith("class:"):
            mod, cls = fr.mod, canon[6:]
        else:
            r = self.p.resolve(fr.mod, canon)
            if r is None:
                return None
            mod, kind, last = r
            if kind == "func":
                return self.inline(mod, mod.funcs[last], None, pos, kw, s, fr, n, bound=None)
            cls = last
        inst = Val("obj", name=f"inst:{cls}", attrs={}, ref=(mod, cls))
        init = self._method(mod, cls, "__init__")
        if init is not None:
            self.inline(mod, init, cls, pos, kw, s, fr, n, bound=inst)
        return inst

    def inline(self, mod: Module, node, cls, pos, kw, s: State, fr: Frame, call, bound) -> Val:
        if fr.depth >= MAX_DEPTH or id(node) in fr.stack or isinstance(node, ast.Lambda):
            taint = frozenset().union(*[v.taint for v in pos + list(kw.values())]) if (pos or kw) else frozenset()
            return unknown(taint)
        a = node.args
        params = a.posonlyargs + a.args
        env: dict = {}
        start = 0
        if bound is not None and params:
            env[params[0].arg] = bound
            start = 1
        elif cls and params and params[0].arg in ("self", "cls") and not isinstance(node, ast.Lambda):
            env[params[0].arg] = Val("obj", name=f"self:{cls}", attrs={})
            start = 1
        rest = list(pos)
        for p in params[start:]:
            if rest:
                env[p.arg] = rest.pop(0)
            elif p.arg in kw:
                env[p.arg] = kw.pop(p.arg)
        defaults = a.defaults
        for p, d in zip(params[len(params) - len(defaults):], defaults):
            if p.arg not in env:
                env[p.arg] = self.ev(d, State({}, [], [], []), Frame(mod, node, cls, fr.depth + 1, fr.stack))
        for p, d in zip(a.kwonlyargs, a.kw_defaults):
            if p.arg in kw:
                env[p.arg] = kw.pop(p.arg)
            elif d is not None:
                env[p.arg] = self.ev(d, State({}, [], [], []), Frame(mod, node, cls, fr.depth + 1, fr.stack))
        for p in params + a.kwonlyargs:
            env.setdefault(p.arg, conc(None))
        if a.vararg is not None:
            env[a.vararg.arg] = Val("list", items=rest)
        if a.kwarg is not None:
            env[a.kwarg.arg] = Val("dict", attrs=dict(kw))
        base = len(s.cons)
        sub = State(env, list(s.cons), list(s.assume), s.trace + [getattr(call, "lineno", 0)])
        frame = Frame(mod, node, cls, fr.depth + 1, fr.stack + (id(node),))
        outs = self.block(node.body, [sub], frame)
        if not outs:
            raise Stop("call to " + getattr(node, "name", "?") + ": " + (self.stops[-1][2] if self.stops else "every path raises"))                    # every path raises: the call never returns to the caller
        alts = []
        for o in outs:
            extra = o.cons[base:]
            c = z3.And(*extra) if extra else z3.BoolVal(True)
            alts.append((c, o.ret if o.ret is not None else conc(None), o))
        mergeable = [x for x in alts if x[1].kind in ("str", "int", "bool")] or alts
        if len(mergeable) == 1:
            c, v, o = mergeable[0]
            s.cons[:] = o.cons
            s.assume[:] = o.assume
            return v
        s.cons.append(z3.Or(*[c for c, _, _ in mergeable]))
        for _, _, o in mergeable:
            for a_ in o.assume:
                if a_ not in s.assume:
                    s.assume.append(a_)
        return self.merge([(c, v) for c, v, _ in mergeable])

    # ----------------------------------------------------------------------- models: strings and paths
    def str_method(self, v: Val, m: str, pos, kw, s: State, n, fr) -> Val | None:
        z = zstr(v)
        arg0 = pos[0] if pos else None
        if v.pathlike and m in ("resolve", "absolute", "expanduser"):
            r = self.library("os.path.realpath", [v], {}, s, n, fr)
            if r is not None and r.kind == "str":
                r.pathlike = True
                return r
            return Val("str", taint=v.taint, opaque=True, esc=v.esc, pathlike=True)
        if m in ENV_METHODS:
            return Val("bool", z=z3.Bool(f"env:{m}:{n.lineno}:{n.col_offset}"))
        if v.pathlike and m == "joinpath":
            return self.join([v] + pos, s, pathlike=True)
        if v.pathlike and m in ("is_relative_to", "relative_to", "samefile"):
            if v.tainted:
                raise Stop(f"Path.{m}() on attacker data")
            return unknown()
        if m in PATH_METHODS and v.pathlike:
            self.check_path(v, s, fr, n, f"Path.{m}()")
            return unknown(v.taint)
        if z is None:
            if v.opaque and m in ("startswith", "endswith", "find", "index", "count"):
                if v.tainted:
                    raise Stop(f"{m}() on a resolved path")
            return unknown(v.taint) if v.tainted else None
        t = v.taint

        def cz(x):
            return zstr(x) if x is not None and x.kind == "str" else None
        if m in ("startswith", "endswith"):
            if arg0 is None:
                return None
            fn = z3.PrefixOf if m == "startswith" else z3.SuffixOf
            alts = arg0.items if arg0.kind == "list" and arg0.items is not None else [arg0]
            zs = [cz(a) for a in alts]
            if any(x is None for x in zs) or len(pos) > 1:
                if v.tainted:
                    raise Stop(f"{m}() with an argument that is not modelled")
                return unknown()
            if v.z is None and all(a.z is None for a in alts):
                return conc(any((v.conc.startswith if m == "startswith" else v.conc.endswith)(a.conc) for a in alts))
            return Val("bool", z=z3.Or(*[fn(x, z) for x in zs]), taint=t | arg0.taint)
        if m in ("find", "index", "rfind", "rindex"):
            za = cz(arg0)
            if za is None or len(pos) > 1:
                if v.tainted:
                    raise Stop(f"{m}() with an argument that is not modelled")
                return unknown()
            if m.startswith("r"):
                return Val("int", z=z3.LastIndexOf(z, za), taint=t)
            idx = z3.IndexOf(z, za, 0)
            if m == "index":
                s.cons.append(idx >= 0)
            return Val("int", z=idx, taint=t)
        if m in ("lower", "upper", "casefold"):
            if v.z is None:
                return conc(getattr(v.conc, m)())
            other = UPPER if m in ("lower", "casefold") else LOWER
            s.cons.append(z3.Not(z3.InRe(z, z3.Concat(z3.Star(z3.AllChar(z3.ReSort(z3.StringSort()))), other,
                                                      z3.Star(z3.AllChar(z3.ReSort(z3.StringSort())))))))
            return v
        if m in ("strip", "lstrip", "rstrip"):
            if v.z is None:
                return conc(getattr(v.conc, m)(*(a.conc for a in pos)))
            cs = WS if not pos or pos[0].kind == "none" else (pos[0].conc if pos[0].z is None and isinstance(pos[0].conc, str) else None)
            if cs is None:
                if v.tainted:
                    raise Stop(f"{m}() with characters that are not modelled")
                return unknown()
            for ch in cs:
                if m in ("strip", "lstrip"):
                    s.cons.append(z3.Not(z3.PrefixOf(z3.StringVal(ch), z)))
                if m in ("strip", "rstrip"):
                    s.cons.append(z3.Not(z3.SuffixOf(z3.StringVal(ch), z)))
            return v
        if m == "replace":
            if len(pos) < 2 or cz(pos[0]) is None or cz(pos[1]) is None:
                return unknown(t)
            if v.z is None and pos[0].z is None and pos[1].z is None:
                return conc(v.conc.replace(pos[0].conc, pos[1].conc))
            if len(pos) > 2:
                if pos[2].kind == "int" and pos[2].z is None and pos[2].conc == 1:
                    return sym_str(z3.Replace(z, cz(pos[0]), cz(pos[1])), t | pos[1].taint)
                return unknown(t)
            if pos[0].z is None and pos[0].conc == "":
                return unknown(t)
            return sym_str(replace_all(z, cz(pos[0]), cz(pos[1])), t | pos[1].taint,
                           parts=(("t", None),) if v.tainted else None)
        if m in ("removeprefix", "removesuffix"):
            za = cz(arg0)
            if za is None:
                return unknown(t)
            ln = z3.Length(za)
            if m == "removeprefix":
                r = z3.If(z3.PrefixOf(za, z), z3.SubString(z, ln, z3.Length(z) - ln), z)
            else:
                r = z3.If(z3.SuffixOf(za, z), z3.SubString(z, 0, z3.Length(z) - ln), z)
            return sym_str(r, t)
        if m in ("split", "rsplit", "partition", "rpartition", "splitlines"):
            sep = pos[0] if pos else None
            if m == "splitlines":
                if v.tainted:
                    s.cons.append(no_char(z, "\n\r"))
                return Val("list", items=[v], taint=t)
            if sep is None or sep.kind == "none":
                if v.tainted:
                    s.cons.append(no_char(z, WS))
                return Val("list", items=[v], taint=t)
            zsep = cz(sep)
            if zsep is None:
                return unknown(t)
            if v.z is None and sep.z is None:
                parts = getattr(v.conc, m)(sep.conc)
                return conc(list(parts))
            # under-approximation: the separator does not occur, so the text is one piece
            s.cons.append(z3.Not(z3.Contains(z, zsep)))
            if m == "partition":
                return Val("list", items=[v, conc(""), conc("")], taint=t)
            if m == "rpartition":
                return Val("list", items=[conc(""), conc(""), v], taint=t)
            return Val("list", items=[v], taint=t)
        if m in ("isdigit", "isnumeric", "isdecimal"):
            return Val("bool", z=z3.InRe(z, z3.Plus(DIGIT)), taint=t)
        if m == "isalnum":
            return Val("bool", z=z3.InRe(z, z3.Plus(z3.Union(LOWER, UPPER, DIGIT))), taint=t)
        if m == "isalpha":
            return Val("bool", z=z3.InRe(z, z3.Plus(z3.Union(LOWER, UPPER))), taint=t)
        if m == "isidentifier":
            return Val("bool", z=z3.InRe(z, z3.Concat(z3.Union(LOWER, UPPER, z3.Re("_")), z3.Star(WORD))), taint=t)
        if m == "isascii":
            return conc(True)
        if m in ("islower", "isupper", "isspace", "istitle", "isprintable"):
            if v.tainted:
                raise Stop(f"str.{m}() on attacker data")
            return unknown()
        if m in ("encode", "decode"):
            return v
        if m == "format":
            if v.z is not None:
                return unknown(t)
            return self.format(v.conc, pos, kw, s)
        if m == "join":
            items = arg0.items if arg0 is not None and arg0.kind == "list" and arg0.items is not None else None
            if items is None:
                return unknown(t | (arg0.taint if arg0 is not None else frozenset()))
            out = conc("")
            for i, x in enumerate(items):
                if i:
                    out = concat(out, v)
                out = concat(out, self.to_str(x, s))
            return out
        if m in ("count",):
            if v.tainted:
                raise Stop("str.count() on attacker data")
            return unknown()
        if m in ("zfill", "ljust", "rjust", "center", "expandtabs", "swapcase", "title", "capitalize", "translate"):
            return unknown(t)
        return None

    def format(self, fmt: str, pos, kw, s: State) -> Val:
        import string
        out = conc("")
        auto = 0
        try:
            parsed = list(string.Formatter().parse(fmt))
        except ValueError:
            return unknown(frozenset().union(*[p.taint for p in pos]) if pos else frozenset())
        for lit, field_name, spec, convs in parsed:
            if lit:
                out = concat(out, conc(lit))
            if field_name is None:
                continue
            if field_name == "":
                key: int | str = auto
                auto += 1
            elif field_name.isdigit():
                key = int(field_name)
            else:
                key = field_name
            if isinstance(key, int):
                v = pos[key] if key < len(pos) else unknown()
            elif "." in key or "[" in key:
                v = unknown(frozenset().union(*[x.taint for x in list(kw.values()) + pos]) if (kw or pos) else frozenset())
            else:
                v = kw.get(key, unknown())
            if spec or convs not in (None, "s"):
                v = unknown(v.taint) if v.kind == "str" and v.tainted else v
            out = concat(out, self.to_str(v, s))
        return out

    def basename(self, v: Val, s: State) -> Val:
        z = zstr(v)
        if z is None:
            return unknown(v.taint)
        if v.z is None:
            return conc(v.conc.rsplit("/", 1)[-1])
        s.cons.append(z3.Not(z3.Contains(z, z3.StringVal("/"))))     # under-approximation: already a bare name
        return sym_str(z, v.taint, parts=v.parts)

    def join(self, items: list[Val], s: State, pathlike: bool = False) -> Val:
        if not items:
            return unknown()
        acc = items[0] if items[0].kind == "str" else (fresh_env("base") if not items[0].tainted else unknown(items[0].taint))
        if acc.kind != "str":
            return acc
        for b in items[1:]:
            if b.kind != "str":
                if b.tainted:
                    return unknown(acc.taint | b.taint)
                b = fresh_env("part")
            za, zb = zstr(acc), zstr(b)
            if za is None or zb is None:
                if acc.opaque and not b.tainted:
                    continue
                return unknown(acc.taint | b.taint)
            if acc.z is None and b.z is None:
                import posixpath
                acc = conc(posixpath.join(acc.conc, b.conc))
                continue
            slash = z3.StringVal("/")
            joined = z3.If(z3.PrefixOf(slash, zb), zb,
                           z3.If(z3.Length(za) == 0, zb, z3.If(z3.SuffixOf(slash, za), z3.Concat(za, zb),
                                                               z3.Concat(za, slash, zb))))
            esc = acc.esc if acc.esc is not None else z3.BoolVal(False)
            if b.tainted and not acc.tainted:
                # an absolute name replaces the base: outside unless it happens to point into the base itself
                outside = z3.And(z3.PrefixOf(slash, zb), z3.Not(z3.PrefixOf(z3.Concat(za, slash), zb)), zb != za)
                esc = z3.Or(esc, outside, z3.PrefixOf(z3.StringVal("../"), zb))
            elif b.tainted:
                esc = z3.Or(esc, z3.PrefixOf(z3.StringVal("../"), zb))
            parts = (acc.parts or (("e", None),)) + (("c", "/"),) + (b.parts or (("e", None),))
            acc = sym_str(joined, acc.taint | b.taint, parts=parts, esc=esc, pathlike=pathlike)
        if pathlike:
            acc.pathlike = True
        return acc

    def check_path(self, v: Val, s: State, fr: Frame, n, how: str) -> None:
        if not v.tainted or v.esc is None:
            return
        self.check(SINKS["path"], v.esc, s, fr, n, v, how)

    def obj_method(self, o: Val, m: str, pos, kw, s: State, n, fr) -> Val | None:
        if o.name.startswith("tdict:"):
            label = o.name[6:]
            if m in ("get", "getlist", "getone", "get_all", "pop", "getfirst", "getvalue"):
                k = pos[0] if pos else None
                if k is not None and k.z is None and k.conc is not None:
                    v = source(f"{label}.{k.conc}")
                    return Val("list", elem=v, taint=v.taint) if m in ("getlist", "get_all") else v
                return unknown(frozenset({label}))
            if m in ("items", "values", "keys", "to_dict", "dict", "copy"):
                return Val("list", elem=source(f"{label}.*"), taint=frozenset({label}))
            return unknown(frozenset({label}))
        if o.name == "request":
            if m in ("get_json", "json", "form", "post", "body", "get_data", "read", "text"):
                if m in ("get_data", "read", "body", "text"):
                    return source(f"request:{m}")
                return Val("obj", name=f"tdict:request:{m}")
            if m in ("get_argument", "get_query_argument", "get_body_argument", "get_cookie", "get_header"):
                k = pos[0] if pos else None
                return source(f"request:{m}.{k.conc if k is not None and k.z is None else '?'}")
            return None
        if o.name in ("tar", "zip") and m.startswith("extract") and "__patched__" in o.attrs:
            raise Stop(f"archive extraction customised: {o.attrs['__patched__'].conc} replaced on the archive object")
        if o.name == "tar":
            if m in ("getmembers",):
                return Val("list", elem=Val("obj", name="tarmember"), taint=frozenset({"archive"}))
            if m in ("getnames",):
                return Val("list", elem=source("archive:tarmember.name"), taint=frozenset({"archive"}))
            if m == "extractall":
                if "filter" not in kw and "members" not in kw and len(pos) < 2 and self._members_checked(n, fr):
                    raise Stop("archive members checked one by one (raise on a bad one) before extractall()")
                dest = pos[0] if pos else kw.get("path", conc("."))
                if dest is not None and dest.kind == "str":
                    self.check_path(dest, s, fr, n, "TarFile.extractall(path=...)")
                if "filter" not in kw and "members" not in kw and len(pos) < 2:
                    # no filter: member names are used as they are (the default before Python 3.14)
                    member = source("archive:tarmember.name")
                    self.check_path(self.join([dest if dest is not None and dest.kind == "str" and not dest.tainted
                                               else fresh_env("dest"), member], s), s, fr, n, "TarFile.extractall() without a filter")
                return unknown()
            if m == "extract":
                mem = pos[0] if pos else kw.get("member")
                dest = pos[1] if len(pos) > 1 else kw.get("path", conc(""))
                if dest.kind == "str":
                    self.check_path(dest, s, fr, n, "TarFile.extract(path=...)")
                if "filter" in kw:
                    return unknown()
                name = mem if mem is not None and mem.kind == "str" else (
                    self.attr(mem, "name", n, s, fr) if mem is not None and mem.kind == "obj" else None)
                if name is not None and name.kind == "str":
                    self.check_path(self.join([dest if dest.kind == "str" else fresh_env("dest"), name], s), s, fr, n,
                                    "TarFile.extract()")
                return unknown()
            return unknown()
        if o.name == "zip":
            if m == "namelist":
                return Val("list", elem=source("archive:zipinfo.filename"), taint=frozenset({"archive"}))
            if m == "infolist":
                return Val("list", elem=Val("obj", name="zipinfo"), taint=frozenset({"archive"}))
            if m in ("extract", "extractall"):
                # ZipFile.extract() cleans the member name, but not the directory it is given
                dest = (pos[1] if len(pos) > 1 else kw.get("path")) if m == "extract" else (pos[0] if pos else kw.get("path"))
                if dest is not None and dest.kind == "str":
                    self.check_path(dest, s, fr, n, f"ZipFile.{m}(path=...)")
            return unknown()
        if o.name == "httpclient":
            if m in SSRF_METHODS:
                return Val("obj", name="httpresp")
            return unknown()
        if o.name == "httpresp":
            if m in ("json",):
                return Val("obj", name="tdict:network:json")
            if m in ("read", "iter_content", "iter_lines", "text", "decode", "getvalue"):
                return source("network:body")
            if m in ("raise_for_status", "close", "release_conn"):
                return conc(None)
            if m in ("getheader", "get"):
                return source("network:header")
            return unknown()
        if o.name in ("tarmember", "zipinfo"):
            if m in ("isfile", "isdir", "issym", "islnk", "is_dir", "isreg"):
                return Val("bool", z=z3.Bool(f"env:{m}:{n.lineno}"))
            return unknown()
        return None

    # ----------------------------------------------------------------------- models: library functions
    def library(self, canon: str, pos, kw, s: State, n, fr) -> Val | None:
        a0 = pos[0] if pos else None
        if canon in ("os.path.join", "posixpath.join", "ntpath.join", "werkzeug.utils.safe_join_unsafe"):
            return self.join(pos, s)
        if canon in ("pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "Path", "pathlib.PurePosixPath"):
            if not pos:
                return conc(".")
            return self.join(pos, s, pathlike=True) if len(pos) > 1 else self._as_path(a0)
        if canon in ("os.path.basename", "posixpath.basename"):
            return self.basename(a0, s) if a0 is not None and a0.kind == "str" else unknown()
        if canon in ("os.path.normpath", "os.path.abspath", "os.path.realpath", "posixpath.normpath",
                     "os.path.expanduser", "os.fspath", "os.path.normcase"):
            if a0 is None or a0.kind != "str":
                return unknown()
            if not a0.tainted:
                return a0 if canon in ("os.fspath", "os.path.normcase") else fresh_env("resolved")
            if canon in ("os.fspath", "os.path.normcase"):
                return a0
            z = zstr(a0)
            if z is None:
                return Val("str", taint=a0.taint, opaque=True, esc=a0.esc)
            # under-approximation: the path is already normal (no //, /./, /../, no trailing slash), so it is unchanged
            norm = [z3.Not(z3.Contains(z, z3.StringVal(x))) for x in ("//", "/./", "/../")] + [
                z3.Not(z3.SuffixOf(z3.StringVal(x), z)) for x in ("/", "/.", "/..")] + [
                z3.Not(z3.PrefixOf(z3.StringVal(x), z)) for x in ("./", "../")] + [z != z3.StringVal(".."), z != z3.StringVal(".")]
            if canon != "os.path.normpath" and canon != "posixpath.normpath":
                norm.append(z3.PrefixOf(z3.StringVal("/"), z))
            s.cons.extend(norm)
            out = Val(**{**a0.__dict__})
            if out.esc is not None:          # with no ../ left, only an absolute name can leave the base
                out.esc = z3.And(out.esc, z3.Not(z3.Contains(z, z3.StringVal(".."))))
            return out
        if canon in ("os.path.isabs", "posixpath.isabs") and a0 is not None and a0.kind == "str" and zstr(a0) is not None:
            if a0.z is None:
                return conc(a0.conc.startswith("/"))
            return Val("bool", z=z3.PrefixOf(z3.StringVal("/"), zstr(a0)), taint=a0.taint)
        if canon in ("os.path.commonprefix",) and a0 is not None and a0.kind == "list" and a0.items is not None \
                and len(a0.items) == 2 and all(zstr(x) is not None for x in a0.items):
            return Val("obj", name="commonprefix", items=a0.items, taint=a0.items[0].taint | a0.items[1].taint)
        if canon in ("os.path.commonpath",) and a0 is not None and a0.kind == "list" and a0.items is not None \
                and len(a0.items) == 2 and all(zstr(x) is not None for x in a0.items):
            return Val("obj", name="commonpath", items=a0.items, taint=a0.items[0].taint | a0.items[1].taint)
        if canon in ("os.path.dirname", "posixpath.dirname"):
            return unknown(a0.taint if a0 is not None else frozenset()) if a0 is not None and a0.tainted else fresh_env("dir")
        if canon in ("os.path.splitext",):
            if a0 is not None and a0.kind == "str" and a0.tainted and zstr(a0) is not None:
                s.cons.append(z3.Not(z3.Contains(zstr(a0), z3.StringVal("."))))
                return Val("list", items=[a0, conc("")], taint=a0.taint)
            return unknown(a0.taint if a0 is not None else frozenset())
        if canon in ("str", "unicode"):
            return self.to_str(a0, s) if a0 is not None else conc("")
        if canon in ("bytes", "bytearray"):
            return a0 if a0 is not None and a0.kind == "str" else unknown(a0.taint if a0 is not None else frozenset())
        if canon in ("int", "float"):
            if a0 is not None and a0.kind == "str" and a0.tainted and zstr(a0) is not None and canon == "int" and len(pos) == 1:
                s.cons.append(z3.InRe(zstr(a0), z3.Plus(DIGIT)))
                return Val("int", z=z3.StrToInt(zstr(a0)))
            if a0 is not None and a0.kind == "int":
                return a0
            return unknown()
        if canon == "len":
            if a0 is not None and a0.kind == "str" and zstr(a0) is not None:
                return Val("int", z=z3.Length(zstr(a0)), taint=a0.taint) if a0.z is not None else conc(len(a0.conc))
            if a0 is not None and a0.kind == "list" and a0.items is not None:
                return conc(len(a0.items))
            return unknown(a0.taint if a0 is not None else frozenset())
        if canon == "isinstance":
            if a0 is not None and len(pos) > 1:
                names = {M.dotted(e) for e in (n.args[1].elts if isinstance(n.args[1], ast.Tuple) else [n.args[1]])}
                if a0.kind == "str":
                    return conc(bool(names & {"str", "bytes", "basestring", "unicode", "os.PathLike", "PathLike"}))
                if a0.kind == "int":
                    return conc(bool(names & {"int", "float", "numbers.Number"}))
            return unknown()
        if canon in ("repr", "json.dumps", "shlex.join"):
            return unknown()
        if canon in ("shlex.quote", "pipes.quote"):
            return self._identity_if(a0, s, z3.Union(LOWER, UPPER, DIGIT, chars("@%+=:,./_-")), nonempty=True)
        if canon in ("html.escape", "cgi.escape", "markupsafe.escape", "flask.escape", "django.utils.html.escape",
                     "jinja2.escape", "xml.sax.saxutils.escape", "bleach.clean", "django.utils.html.conditional_escape"):
            return self._identity_if(a0, s, None, forbid="<>&\"'")
        if canon in ("werkzeug.utils.secure_filename", "werkzeug.secure_filename", "django.utils.text.get_valid_filename"):
            if a0 is None or a0.kind != "str" or zstr(a0) is None:
                return unknown()
            if a0.tainted:
                z = zstr(a0)
                s.cons.append(z3.InRe(z, z3.Concat(z3.Union(LOWER, UPPER, DIGIT, z3.Re("_"), z3.Re("-")),
                                                   z3.Star(z3.Union(LOWER, UPPER, DIGIT, chars("_.-"))))))
            return a0
        if canon in ("werkzeug.utils.safe_join", "werkzeug.security.safe_join", "flask.safe_join", "flask.helpers.safe_join"):
            if len(pos) < 2:
                return unknown()
            for p in pos[1:]:
                z = zstr(p) if p.kind == "str" else None
                if p.tainted:
                    if z is None:
                        return unknown(p.taint)
                    s.cons.append(z3.Not(z3.Contains(z, z3.StringVal(".."))))
                    s.cons.append(z3.Not(z3.PrefixOf(z3.StringVal("/"), z)))
            j = self.join(pos, s)
            if j.kind == "str":
                j.esc = z3.BoolVal(False)
            return j
        if canon in ("urllib.parse.quote", "urllib.quote", "urllib.parse.quote_plus"):
            safe = "/" if canon != "urllib.parse.quote_plus" else ""
            if "safe" in kw and kw["safe"].z is None and isinstance(kw["safe"].conc, str):
                safe = kw["safe"].conc
            elif len(pos) > 1 and pos[1].z is None and isinstance(pos[1].conc, str):
                safe = pos[1].conc
            return self._identity_if(a0, s, z3.Union(LOWER, UPPER, DIGIT, chars("_.-~" + safe)))
        if canon in ("urllib.parse.unquote", "urllib.unquote", "urllib.parse.unquote_plus", "html.unescape"):
            if a0 is not None and a0.kind == "str" and a0.tainted:
                return self._decoded(a0)
            return a0 if a0 is not None else unknown()
        if canon in SURJECTIVE:
            if a0 is not None and a0.tainted and a0.kind == "str":
                return self._decoded(a0)
            return unknown(a0.taint if a0 is not None else frozenset())
        if canon in SSRF_FUNCS:
            return Val("obj", name="httpresp")
        if canon in ("requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "urllib3.PoolManager",
                     "aiohttp.ClientSession", "requests.sessions.Session"):
            return Val("obj", name="httpclient")
        if canon in ("shutil.unpack_archive",) and "filter" not in kw:
            dest = pos[1] if len(pos) > 1 else kw.get("extract_dir", conc("."))
            member = source("archive:tarmember.name")
            self.check_path(self.join([dest if dest.kind == "str" and not dest.tainted else fresh_env("dest"), member], s),
                            s, fr, n, "shutil.unpack_archive() without a filter")
            return unknown()
        if canon in ("tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open"):
            return Val("obj", name="tar", taint=frozenset({"archive"}))
        if canon in ("zipfile.ZipFile",):
            return Val("obj", name="zip", taint=frozenset({"archive"}))
        if canon in ("re.match", "re.fullmatch", "re.search", "regex.match", "regex.fullmatch", "regex.search"):
            if len(pos) >= 2 and pos[0].kind == "str" and pos[0].z is None:
                flags = _flags(fr.mod.ctx, n.args[2] if len(n.args) > 2 else fr.mod.ctx.kw(n, "flags"))
                return self._re(pos[0].conc, flags or 0, canon.rsplit(".", 1)[-1], pos[1])
            if len(pos) >= 2 and pos[1].tainted:
                raise Stop("regular expression that is not a literal")
            return unknown()
        if canon in ("re.sub", "regex.sub"):
            if len(pos) >= 3 and pos[2].tainted:
                pat, rep, target = pos[0], pos[1], pos[2]
                removes = rx.sub_removes(pat.conc, 0) if pat.z is None and isinstance(pat.conc, str) else None
                if removes is not None and rep.z is None and rep.conc == "" and zstr(target) is not None:
                    s.cons.append(z3.Not(z3.InRe(zstr(target), z3.Concat(z3.Star(z3.AllChar(z3.ReSort(z3.StringSort()))),
                                                                        removes, z3.Star(z3.AllChar(z3.ReSort(z3.StringSort())))))))
                    return target          # under-approximation: nothing to remove
                return unknown(target.taint)
            return unknown()
        if canon in ("getattr",) and len(pos) >= 2:
            return unknown(pos[0].taint)
        if canon == "dict":
            return Val("dict", attrs=dict(kw))
        if canon in ("list", "tuple", "sorted", "set", "frozenset"):
            if a0 is not None and a0.kind == "list":
                return a0
            if a0 is not None and a0.kind == "obj" and a0.name in ("tar",):
                return self.obj_method(a0, "getmembers", [], {}, s, n, fr)
            return Val("list", elem=unknown(a0.taint if a0 else frozenset()), taint=a0.taint if a0 else frozenset())
        if canon in ("os.getcwd", "tempfile.mkdtemp", "tempfile.gettempdir", "os.path.expanduser", "os.getenv",
                     "os.environ.get", "uuid.uuid4", "time.time"):
            return fresh_env(canon.rsplit(".", 1)[-1])
        return None

    def _as_path(self, v: Val | None) -> Val:
        if v is None:
            return conc(".")
        if v.kind == "str":
            return Val(**{**v.__dict__, "pathlike": True})
        return unknown(v.taint)

    def _identity_if(self, v: Val | None, s: State, allowed, forbid: str = "", nonempty: bool = False) -> Val:
        """Model an escaping function as the identity on inputs it leaves unchanged (an under-approximation)."""
        if v is None or v.kind != "str":
            return unknown()
        z = zstr(v)
        if z is None:
            return unknown()
        if not v.tainted:
            return v
        if allowed is not None:
            s.cons.append(only(z, allowed))
            if nonempty:
                s.cons.append(z3.Length(z) > 0)
        if forbid:
            s.cons.append(no_char(z, forbid))
        return v

    def _decoded(self, v: Val) -> Val:
        label = f"decoded({sorted(v.taint)[0]})"
        out = source(label)
        out.taint = v.taint | {label}
        return out

    def _re(self, pattern: str, flags: int, how: str, target: Val) -> Val:
        z = zstr(target) if target.kind == "str" else None
        if z is None:
            if target.tainted:
                raise Stop("regular expression on an unmodelled value")
            return unknown()
        if target.z is None:
            import re
            try:
                return conc(bool(getattr(re, how)(pattern, target.conc, flags)))
            except re.error:
                return unknown()
        b = rx.matches(z, pattern, flags, how)
        if b is None:
            if target.tainted:
                raise Stop("regular expression syntax that is not modelled")
            return unknown()
        return Val("bool", z=b, taint=target.taint)

    # ----------------------------------------------------------------------- sinks
    def sinks(self, canon: str, meth: str, recv: Val | None, pos, kw, s: State, fr: Frame, n) -> None:
        def arg(i, name=""):
            if i is not None and i < len(pos):
                return pos[i]
            return kw.get(name) if name else None
        if canon in PATH_FUNCS:
            for i in PATH_FUNCS[canon]:
                v = arg(i, "file" if i == 0 else "dst")
                if v is not None and v.kind == "str":
                    self.check_path(v, s, fr, n, f"{canon}()")
            return
        if canon in SHELL_FUNCS:
            v = arg(SHELL_FUNCS[canon], "cmd")
            if v is not None and v.kind == "str":
                self.check(SINKS["shell"], injection(v, "sh"), s, fr, n, v, f"{canon}()")
            return
        if canon in PROCESS_FUNCS:
            v = arg(0, "args")
            shell = kw.get("shell")
            if shell is not None and shell.kind == "bool" and shell.z is None and shell.conc:
                if v is not None and v.kind == "str":
                    self.check(SINKS["shell"], injection(v, "sh"), s, fr, n, v, f"{canon}(shell=True)")
                return
            if v is not None and v.kind == "list" and v.items:
                seen_dashdash = False
                for i, item in enumerate(v.items):
                    if item.kind == "str" and item.z is None and item.conc == "--":
                        seen_dashdash = True
                    if i > 0 and not seen_dashdash and item.kind == "str" and item.tainted and zstr(item) is not None \
                            and (not item.parts or item.parts[0][0] == "t"):
                        self.check(SINKS["argument"], z3.PrefixOf(z3.StringVal("-"), zstr(item)), s, fr, n, item,
                                   f"argument {i} of {canon}()")
            return
        if canon in SQL_FUNCS or (meth in SQL_METHODS and recv is not None and recv.kind not in ("list", "dict")
                                  and not (recv.kind == "str" and not is_param(recv))):
            v = arg(0, "sql") or arg(0, "query") or arg(0, "statement")
            if v is not None and v.kind == "str" and (canon in SQL_FUNCS or SQL_TEXT.search(literal_text(v))):
                self.check(SINKS["sql"], injection(v, "sql"), s, fr, n, v, f"{canon or meth}()")
            return
        if canon in CODE_FUNCS:
            v = arg(0, "source")
            if v is not None and v.kind == "str":
                self.check(SINKS["code"], injection(v, "py"), s, fr, n, v, f"{canon}()")
            return
        if canon in TEMPLATE_FUNCS or (meth == "from_string" and recv is not None):
            v = arg(0, "source")
            if v is not None and v.kind == "str":
                self.check(SINKS["template"], injection(v, "tmpl"), s, fr, n, v, f"{canon or meth}()")
            return
        if canon in REDIRECT_FUNCS or (meth == "redirect" and recv is not None and recv.kind == "obj"
                                       and recv.name.startswith("self:")):
            v = arg(0, "location") or arg(0, "url")
            if v is not None and v.kind == "str":
                self.check(SINKS["redirect"], redirect_away(v), s, fr, n, v, f"{canon or meth}()")
            return
        if canon in SSRF_FUNCS:
            v = arg(SSRF_FUNCS[canon], "url")
            if v is not None and v.kind == "str":
                self.check(SINKS["ssrf"], host_control(v), s, fr, n, v, f"{canon}()")
            return
        if meth in SSRF_METHODS and recv is not None and (recv.kind == "obj" and recv.name == "httpclient" or (
                (recv.kind == "module" or is_param(recv)) and HTTP_RECV.search(recv.name or ""))):
            i = 1 if meth == "request" else 0
            v = arg(i, "url")
            if v is not None and v.kind == "str" and v.tainted and (not v.parts or v.parts[0][0] != "c"
                                                                   or v.parts[0][1].startswith(("http", "//"))):
                self.check(SINKS["ssrf"], host_control(v), s, fr, n, v, f".{meth}()")
            return
        if canon in DESER_FUNCS and DESER_FUNCS[canon] is not None:
            v = arg(DESER_FUNCS[canon], "data")
            if v is not None:
                self.check(SINKS["deserialise"], any_data(v), s, fr, n, v, f"{canon}()")
            return
        if canon in ("yaml.load", "yaml.load_all"):
            loader = kw.get("Loader") or (pos[1] if len(pos) > 1 else None)
            lname = loader.name if loader is not None and loader.kind == "module" else ""
            if loader is None or lname.rsplit(".", 1)[-1] in ("Loader", "UnsafeLoader", "FullLoader"):
                v = arg(0, "stream")
                if v is not None:
                    self.check(SINKS["deserialise"], any_data(v), s, fr, n, v, f"{canon}()")
            return
        if canon in XSS_FUNCS and XSS_FUNCS[canon] is not None:
            v = arg(XSS_FUNCS[canon], "content")
            if v is not None and v.kind == "str":
                self.check(SINKS["xss"], injection(v, "html"), s, fr, n, v, f"{canon}()")
            return

    def check(self, sink: Sink, prop, s: State, fr: Frame, node, v: Val, how: str) -> None:
        if prop is None or not v.tainted:
            return
        self.stats["sinks_checked"] += 1
        line = getattr(node, "lineno", 0)
        key = (fr.mod.rel, line, sink.cwe)
        old = self.reports.get(key)
        if old is not None and (source_rank(old.sources), -len(old.trace)) >= (source_rank(v.taint), -len(s.trace)):
            return
        model = None
        for alt in _disjuncts(prop):        # one way of escaping at a time: smaller formulas, fewer timeouts
            self.stats["solver_calls"] += 1
            model = solve(s.cons + [alt])
            if model is not None:
                break
        if model is None:
            return
        srcs = sorted(x for x in v.taint if ":" in x)
        if sink.cls in CONTEXT_NEEDED and not contextual(v):
            return                          # a parameter passed on unchanged: the function's purpose, not a flaw
        witness = dict(sorted(model.values.items()))
        checks = sum(1 for c in s.cons if any(str(d).startswith("in:") for d in _decls(c)))
        func = getattr(fr.func, "name", "?")
        self.reports[key] = Report(sink, fr.mod.rel, line, func, self._entry, srcs, witness, model.env,
                                   list(s.assume), checks, list(s.trace), how, self._entry_rel, self._entry_lines)


def _disjuncts(e) -> list:
    """The alternatives of a top-level Or (flattened, False dropped); [e] otherwise."""
    if z3.is_or(e):
        out = []
        for c in e.children():
            out += _disjuncts(c)
        return [c for c in out if not z3.is_false(c)] or [e]
    return [e]


def _decls(e):
    out, stack, seen = [], [e], set()
    while stack:
        x = stack.pop()
        if x.get_id() in seen:
            continue
        seen.add(x.get_id())
        if z3.is_const(x) and x.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            out.append(x.decl().name())
        stack.extend(x.children())
    return out
