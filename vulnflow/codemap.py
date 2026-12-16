"""Code map: the attack surface of a Python code base and the taint flows across it.

Vocabulary (as used by taint-analysis tools such as CodeQL, Semgrep and Pysa):

* **entry point** -- where an attacker's input enters the program: a web route handler, a CLI
  command, a ``__main__`` block, or -- for a *library* -- a public API function whose arguments
  come from the application that embeds it (the usual threat model of library CVEs);
* **source** -- an expression that yields attacker-controlled data (``request.args``,
  ``sys.argv``, archive member names, a route parameter, ...);
* **sink** -- an operation that is dangerous with attacker data (``os.system``, ``pickle.loads``,
  ``open(path, "w")``, ``cursor.execute(query)``, ``requests.get(url)``, ...);
* **flow** -- a path entry point -> call chain -> sink along which a source's data reaches the
  sink's dangerous argument.

The analysis is intentionally light: AST based, intra-procedural def-use tracking plus function
summaries propagated over a name-resolved call graph to a fixed point. It is not sound, but it
is fast, explainable and good at ranking the findings produced by the real analysers.
"""
from __future__ import annotations

import ast
import os
import re
import tomllib
import warnings
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

def legacy() -> bool:
    """VULNFLOW_CODEMAP_LEGACY=1: the 0.3 code map (no library heuristics) -- for before/after benchmarks."""
    return os.environ.get("VULNFLOW_CODEMAP_LEGACY", "") == "1"


NEW_SINKS = {"os.makedirs", "os.mkdir", "os.rename", "os.replace", "os.symlink", "os.link", "os.chmod",
             "shutil.copy2", "shutil.copytree", "self.redirect", "self.write", "self.finish",
             "django.http.HttpResponseRedirect", "django.http.HttpResponsePermanentRedirect",
             "django.http.response.HttpResponseRedirect", "starlette.responses.RedirectResponse",
             "fastapi.responses.RedirectResponse", "starlette.responses.HTMLResponse", "fastapi.responses.HTMLResponse",
             "aiohttp.web.HTTPFound", "aiohttp.web.HTTPSeeOther", "werkzeug.utils.redirect", "werkzeug.redirect",
             "django.http.HttpResponse", "pyramid.httpexceptions.HTTPFound", "bottle.redirect", "sanic.response.redirect",
             "quart.redirect"}
# methods of request-handler classes (Tornado, Django class-based views, Starlette endpoints) that serve HTTP
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}
HANDLER_BASE = re.compile(r"(RequestHandler|Handler|View|APIView|ViewSet|MethodView|HTTPEndpoint|Resource|Endpoint)$")
# Tornado: self.get_argument(...) etc. return request data
TORNADO_SOURCE_METHODS = {"get_argument", "get_arguments", "get_query_argument", "get_query_arguments",
                          "get_body_argument", "get_body_arguments", "get_cookie", "get_secure_cookie",
                          "get_json_body", "decode_argument"}
REQUEST_ATTRS = {"arguments", "query_arguments", "body_arguments", "body", "headers", "uri", "path", "query",
                 "files", "cookies", "args", "form", "json", "data", "values", "GET", "POST", "FILES", "COOKIES", "META",
                 "query_params", "path_params", "full_path", "url"}

SKIP_DIRS = {".git", ".venv", "venv", "env", "node_modules", "site-packages", "__pycache__", "build", "dist",
             "migrations", ".tox", ".eggs", "docs", "doc", "examples", "example", "benchmarks"}
TEST_RE = re.compile(r"(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|conftest\.py$")

# --------------------------------------------------------------------------- catalogs
# canonical call name -> (kind, CWE, indexes of dangerous positional args ('*' = any), dangerous kwargs)
SINKS: dict[str, tuple[str, str, tuple, tuple]] = {
    "os.system": ("command execution", "CWE-78", (0,), ()),
    "os.popen": ("command execution", "CWE-78", (0,), ()),
    "commands.getoutput": ("command execution", "CWE-78", (0,), ()),
    "eval": ("code evaluation", "CWE-95", (0,), ()),
    "exec": ("code evaluation", "CWE-95", (0,), ()),
    "compile": ("code evaluation", "CWE-95", (0,), ()),
    "pickle.loads": ("deserialisation", "CWE-502", (0,), ()),
    "pickle.load": ("deserialisation", "CWE-502", (0,), ()),
    "cPickle.loads": ("deserialisation", "CWE-502", (0,), ()),
    "_pickle.loads": ("deserialisation", "CWE-502", (0,), ()),
    "marshal.loads": ("deserialisation", "CWE-502", (0,), ()),
    "dill.loads": ("deserialisation", "CWE-502", (0,), ()),
    "dill.load": ("deserialisation", "CWE-502", (0,), ()),
    "jsonpickle.decode": ("deserialisation", "CWE-502", (0,), ()),
    "joblib.load": ("deserialisation", "CWE-502", (0,), ()),
    "torch.load": ("deserialisation", "CWE-502", (0,), ()),
    "shelve.open": ("deserialisation", "CWE-502", (0,), ()),
    "yaml.unsafe_load": ("deserialisation", "CWE-502", (0,), ()),
    "yaml.full_load": ("deserialisation", "CWE-502", (0,), ()),
    "os.remove": ("file deletion", "CWE-22", (0,), ()),
    "os.makedirs": ("directory creation", "CWE-22", (0,), ()),
    "os.mkdir": ("directory creation", "CWE-22", (0,), ()),
    "os.rename": ("file write", "CWE-22", (1,), ()),
    "os.replace": ("file write", "CWE-22", (1,), ()),
    "os.symlink": ("link creation", "CWE-59", (1,), ()),
    "os.link": ("link creation", "CWE-59", (1,), ()),
    "os.chmod": ("permission change", "CWE-22", (0,), ()),
    "shutil.copy2": ("file write", "CWE-22", (1,), ()),
    "shutil.copytree": ("file write", "CWE-22", (1,), ()),
    "os.unlink": ("file deletion", "CWE-22", (0,), ()),
    "shutil.rmtree": ("file deletion", "CWE-22", (0,), ()),
    "shutil.move": ("file write", "CWE-22", (0, 1), ()),
    "shutil.copy": ("file write", "CWE-22", (1,), ()),
    "shutil.copyfile": ("file write", "CWE-22", (1,), ()),
    "flask.send_file": ("file read", "CWE-22", (0,), ()),
    "flask.send_from_directory": ("file read", "CWE-22", (1,), ("path", "filename")),
    "requests.get": ("outbound request", "CWE-918", (0,), ("url",)),
    "requests.post": ("outbound request", "CWE-918", (0,), ("url",)),
    "requests.put": ("outbound request", "CWE-918", (0,), ("url",)),
    "requests.request": ("outbound request", "CWE-918", (1,), ("url",)),
    "urllib.request.urlopen": ("outbound request", "CWE-918", (0,), ("url",)),
    "urllib.request.urlretrieve": ("outbound request", "CWE-918", (0,), ("url",)),
    "httpx.get": ("outbound request", "CWE-918", (0,), ("url",)),
    "httpx.post": ("outbound request", "CWE-918", (0,), ("url",)),
    "jinja2.Template": ("template injection", "CWE-1336", (0,), ("source",)),
    "flask.render_template_string": ("template injection", "CWE-1336", (0,), ("source",)),
    "markupsafe.Markup": ("unescaped markup", "CWE-79", (0,), ()),
    "django.utils.safestring.mark_safe": ("unescaped markup", "CWE-79", (0,), ()),
    "flask.redirect": ("redirect", "CWE-601", (0,), ("location",)),
    "self.redirect": ("redirect", "CWE-601", (0,), ("url",)),
    "werkzeug.utils.redirect": ("redirect", "CWE-601", (0,), ("location",)),
    "werkzeug.redirect": ("redirect", "CWE-601", (0,), ("location",)),
    "quart.redirect": ("redirect", "CWE-601", (0,), ("location",)),
    "bottle.redirect": ("redirect", "CWE-601", (0,), ("url",)),
    "sanic.response.redirect": ("redirect", "CWE-601", (0,), ("to",)),
    "pyramid.httpexceptions.HTTPFound": ("redirect", "CWE-601", (0,), ("location",)),
    "django.http.HttpResponseRedirect": ("redirect", "CWE-601", (0,), ("redirect_to",)),
    "django.http.HttpResponsePermanentRedirect": ("redirect", "CWE-601", (0,), ("redirect_to",)),
    "django.http.response.HttpResponseRedirect": ("redirect", "CWE-601", (0,), ("redirect_to",)),
    "starlette.responses.RedirectResponse": ("redirect", "CWE-601", (0,), ("url",)),
    "fastapi.responses.RedirectResponse": ("redirect", "CWE-601", (0,), ("url",)),
    "aiohttp.web.HTTPFound": ("redirect", "CWE-601", (0,), ("location",)),
    "aiohttp.web.HTTPSeeOther": ("redirect", "CWE-601", (0,), ("location",)),
    "self.write": ("unescaped markup", "CWE-79", (0,), ("chunk",)),
    "self.finish": ("unescaped markup", "CWE-79", (0,), ("chunk",)),
    "django.http.HttpResponse": ("unescaped markup", "CWE-79", (0,), ("content",)),
    "starlette.responses.HTMLResponse": ("unescaped markup", "CWE-79", (0,), ("content",)),
    "fastapi.responses.HTMLResponse": ("unescaped markup", "CWE-79", (0,), ("content",)),
    "django.shortcuts.redirect": ("redirect", "CWE-601", (0,), ("to",)),
    "lxml.etree.fromstring": ("XML parsing", "CWE-611", (0,), ()),
    "lxml.etree.parse": ("XML parsing", "CWE-611", (0,), ()),
    "xml.dom.pulldom.parseString": ("XML parsing", "CWE-611", (0,), ()),
    "tempfile.mktemp": ("insecure temp file", "CWE-377", (), ()),
}
SUBPROCESS = {"subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output",
              "subprocess.check_call", "subprocess.getoutput", "subprocess.getstatusoutput"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra", "mogrify"}
ARCHIVE_METHODS = {"extractall", "extract"}
OPEN_WRITE = re.compile(r"[wax+]")

# canonical expression prefix -> (source kind, trust); trust: high = attacker controlled
SOURCES: dict[str, tuple[str, str]] = {
    "flask.request": ("HTTP request", "high"),
    "request.args": ("HTTP request", "high"), "request.form": ("HTTP request", "high"),
    "request.values": ("HTTP request", "high"), "request.json": ("HTTP request", "high"),
    "request.data": ("HTTP request", "high"), "request.files": ("HTTP request", "high"),
    "request.cookies": ("HTTP request", "high"), "request.headers": ("HTTP request", "high"),
    "request.get_json": ("HTTP request", "high"), "request.GET": ("HTTP request", "high"),
    "request.POST": ("HTTP request", "high"), "request.FILES": ("HTTP request", "high"),
    "request.body": ("HTTP request", "high"), "request.COOKIES": ("HTTP request", "high"),
    "request.META": ("HTTP request", "high"), "request.query_params": ("HTTP request", "high"),
    "request.path_params": ("HTTP request", "high"),
    "sys.argv": ("command line", "high"), "input": ("stdin", "high"), "sys.stdin": ("stdin", "high"),
    "os.environ": ("environment", "low"), "os.getenv": ("environment", "low"),
    "socket.recv": ("network", "high"),
}
ARCHIVE_SOURCES = {"namelist", "infolist", "getmembers", "getnames"}
# collections of entries a hand-written archive parser exposes (py7zr: self.files, rarfile: infolist(), ...)
ARCHIVE_COLLECTIONS = {"files", "members", "entries", "filelist", "file_list", "infolist", "namelist", "getmembers",
                       "getnames", "list_files", "headers", "items_list"}
ARCHIVE_HINT = re.compile(r"(zip|tar|7z|sevenz|archive|rar|cab|lzh|arj|unpack|extract|squash|cpio|iso|wheel|egg)", re.I)
# pathlib methods: the *receiver* is the dangerous path
PATH_METHODS: dict[str, tuple[str, str]] = {
    "mkdir": ("directory creation", "CWE-22"), "write_text": ("file write", "CWE-22"),
    "write_bytes": ("file write", "CWE-22"), "touch": ("file write", "CWE-22"),
    "unlink": ("file deletion", "CWE-22"), "rmdir": ("file deletion", "CWE-22"),
    "rename": ("file write", "CWE-22"), "replace": ("file write", "CWE-22"),
    "symlink_to": ("link creation", "CWE-59"), "hardlink_to": ("link creation", "CWE-59"),
    "link_to": ("link creation", "CWE-59"), "chmod": ("permission change", "CWE-22"),
}
# methods that put a value into a container: the container then carries the value's origins
CONTAINER_ADD = {"append", "add", "extend", "insert", "update", "put", "put_nowait", "appendleft", "setdefault"}
# containment checks that compare text only: '..' segments and symlinks pass them unless the path is resolved first
LEXICAL_CHECKS = {"relative_to", "startswith", "commonprefix"}
RESOLVERS = {"resolve", "realpath", "abspath", "normpath", "is_relative_to"}

# calls whose result is no longer attacker-controlled for the given CWE classes ("*" = all)
SANITISERS: dict[str, set[str]] = {
    "os.path.basename": {"CWE-22"}, "werkzeug.utils.secure_filename": {"CWE-22"}, "secure_filename": {"CWE-22"},
    "shlex.quote": {"CWE-78"}, "pipes.quote": {"CWE-78"}, "int": {"*"}, "float": {"*"}, "bool": {"*"},
    "len": {"*"}, "uuid.UUID": {"*"}, "html.escape": {"CWE-79", "CWE-1336"},
    "markupsafe.escape": {"CWE-79", "CWE-1336"}, "urllib.parse.quote": {"CWE-78", "CWE-601"},
}
# calls that indicate a containment / allow-list check in the same function
GUARDS: dict[str, str] = {"os.path.commonpath": "CWE-22", "os.path.commonprefix": "CWE-22",
                          "is_relative_to": "CWE-22", "safe_join": "CWE-22", "url_has_allowed_host_and_scheme": "CWE-601",
                          "is_safe_url": "CWE-601", "urlparse": "CWE-918"}
NOISY_WHEN_CLEAN = {"file read", "redirect", "outbound request", "unescaped markup", "insecure temp file",
                    "directory creation", "link creation", "permission change"}

WEB_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "websocket", "api_route", "view"}
CLI_DECORATORS = {"command", "group", "callback"}


# --------------------------------------------------------------------------- data classes
@dataclass
class Site:
    file: str
    line: int
    func: str            # qualname of the enclosing function ("<module>" for top level)
    text: str = ""


@dataclass
class EntryPoint(Site):
    kind: str = ""       # web-route | cli | main | console-script | library-api
    detail: str = ""     # route path, command name, ...


@dataclass
class SourceUse(Site):
    kind: str = ""
    label: str = ""
    trust: str = "high"


@dataclass
class SinkUse(Site):
    kind: str = ""
    cwe: str = ""
    call: str = ""
    tainted: bool = False
    origins: list[str] = field(default_factory=list)


@dataclass
class Flow:
    sink: dict
    source: dict                         # {"kind", "label", "file", "line"}
    entrypoint: dict | None              # None if no entry point reaches it
    path: list[dict]                     # [{"func", "file", "line"}] from entry point to sink function
    confidence: str                      # high | medium | low
    notes: list[str] = field(default_factory=list)

    @property
    def cwe(self) -> str:
        return self.sink["cwe"]


@dataclass
class CodeMap:
    root: str
    files: int = 0
    functions: int = 0
    entrypoints: list[EntryPoint] = field(default_factory=list)
    sources: list[SourceUse] = field(default_factory=list)
    sinks: list[SinkUse] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    reachable: set[str] = field(default_factory=set)      # functions reachable from an entry point
    kind: str = "library"                                  # library | application

    def to_dict(self) -> dict:
        return {"root": self.root, "kind": self.kind, "files": self.files, "functions": self.functions,
                "entrypoints": [asdict(e) for e in self.entrypoints], "sources": [asdict(s) for s in self.sources],
                "sinks": [asdict(s) for s in self.sinks], "flows": [asdict(f) for f in self.flows],
                "reachable": sorted(self.reachable)}

    def sink_at(self, file: str, line: int, window: int = 2) -> SinkUse | None:
        best = [s for s in self.sinks if s.file == file and abs(s.line - line) <= window]
        return min(best, key=lambda s: abs(s.line - line)) if best else None

    def flows_at(self, file: str, line: int, window: int = 2) -> list[Flow]:
        rank = {"high": 0, "medium": 1, "low": 2}
        hits = [f for f in self.flows if f.sink["file"] == file and abs(f.sink["line"] - line) <= window]
        return sorted(hits, key=lambda f: (rank[f.confidence], f.entrypoint is None, len(f.path)))

    def source_at(self, file: str, line: int) -> SourceUse | None:
        return next((s for s in self.sources if s.file == file and s.line == line), None)

    def entry_at(self, file: str, line: int, window: int = 1) -> EntryPoint | None:
        return next((e for e in self.entrypoints if e.file == file and abs(e.line - line) <= window), None)


# --------------------------------------------------------------------------- per-function analysis
@dataclass
class FuncInfo:
    qual: str
    module: str
    file: str
    node: ast.AST
    params: list[str]
    cls: str = ""
    # results of the intra-procedural pass
    calls: list[tuple[str, int, list[set], dict[str, set]]] = field(default_factory=list)  # callee, line, args, kw
    returns: set[str] = field(default_factory=set)


def _not_html(call: ast.Call) -> bool:
    """A response with a constant non-HTML content type (text/plain, application/json): no markup is parsed."""
    for k in call.keywords:
        if k.arg in ("content_type", "mimetype", "media_type") and isinstance(k.value, ast.Constant) \
                and isinstance(k.value.value, str):
            return "html" not in k.value.value.lower() and "xml" not in k.value.value.lower()
    return False


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        inner = _dotted(node.func)
        if inner:
            parts.append(inner + "()")
    else:
        return ""
    return ".".join(reversed(parts))


class _Module:
    def __init__(self, path: Path, rel: str, tree: ast.Module):
        self.path, self.rel, self.tree = path, rel, tree
        self.source = path.read_text(encoding="utf-8", errors="ignore")
        self.name = ".".join(Path(rel).with_suffix("").parts).removesuffix(".__init__")
        self.aliases: dict[str, str] = {}
        self.exports: set[str] | None = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
            elif isinstance(node, ast.ImportFrom) and node.level and not node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = a.name
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
                try:
                    self.exports = set(ast.literal_eval(node.value))
                except ValueError:
                    pass

    def canonical(self, name: str) -> str:
        if not name:
            return ""
        head, _, rest = name.partition(".")
        base = self.aliases.get(head, head)
        return f"{base}.{rest}" if rest else base


class _Taint(ast.NodeVisitor):
    """Single pass over a function body: which names carry which origins, where sinks/sources are."""

    def __init__(self, cm: "Analyzer", mod: _Module, fi: FuncInfo, param_origins: dict[str, set]):
        self.cm, self.mod, self.fi = cm, mod, fi
        self.env: dict[str, set] = {k: set(v) for k, v in param_origins.items()}
        self._skip: set[int] = set()

    # -- expression origins --------------------------------------------------------------------
    def origins(self, node: ast.AST | None) -> set:
        if node is None:
            return set()
        skip: set = set()
        for sub in ast.walk(node):          # a condition is not the value: `a if cond else b`, `x == y`
            if isinstance(sub, ast.IfExp):
                skip.update(id(n) for n in ast.walk(sub.test))
            elif isinstance(sub, ast.Compare) and sub is not node:
                skip.update(id(n) for n in ast.walk(sub))
        self._skip = skip
        out: set = set()
        for sub in ast.walk(node):
            if id(sub) in skip:
                continue
            parent = getattr(sub, "_vf_parent", None)
            if isinstance(parent, ast.Attribute) and parent.value is sub:
                if isinstance(sub, ast.Name) and sub.id in self.env:
                    out |= self.env[sub.id]
                continue            # only the outermost attribute chain is matched against sources
            if isinstance(sub, ast.Attribute) and id(sub) not in skip:
                dotted = _dotted(sub)
                if dotted in self.env:
                    out |= self.env[dotted]
            if isinstance(sub, ast.Call):
                cname = self.mod.canonical(_dotted(sub.func))
                classes = SANITISERS.get(cname) or SANITISERS.get(cname.split(".")[-1] if "." in cname else "")
                if classes:
                    inner = set().union(*(self.origins(a) for a in sub.args)) if sub.args else set()
                    self._skip = skip
                    tag = "*" if "*" in classes else ",".join(sorted(classes))
                    out |= {o if o.startswith("sanitised[") else f"sanitised[{tag}]{o}" for o in inner}
                    skip.update(id(n) for a in sub.args for n in ast.walk(a))
                    continue
            if id(sub) in skip:
                continue
            if isinstance(sub, ast.Name) and sub.id in self.env:
                out |= self.env[sub.id]
            elif isinstance(sub, (ast.Attribute, ast.Call, ast.Name, ast.Subscript)):
                src = self.cm.match_source(self.mod, sub)
                if src:
                    label, kind, trust = src
                    out.add(f"source:{kind}:{trust}:{label}:{self.mod.rel}:{getattr(sub, 'lineno', 0)}")
        return out

    def _assign(self, target: ast.AST, origins: set) -> None:
        if isinstance(target, ast.Name):
            if origins:
                self.env[target.id] = set(origins)
            else:
                self.env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign(elt, origins)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and origins:
            self.env[f"{target.value.id}.{target.attr}"] = set(origins)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, origins)

    # -- statements -------------------------------------------------------------------------------
    def visit_Assign(self, node):
        self.generic_visit(node)
        o = self.origins(node.value)
        for t in node.targets:
            self._assign(t, o)

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        if node.value is not None:
            self._assign(node.target, self.origins(node.value))

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        if isinstance(node.target, ast.Name):
            self.env[node.target.id] = self.env.get(node.target.id, set()) | self.origins(node.value)

    def visit_NamedExpr(self, node):
        self.generic_visit(node)
        self._assign(node.target, self.origins(node.value))

    def visit_For(self, node):
        self.visit(node.iter)
        o = self.origins(node.iter)
        # iterating an archive's members yields attacker-chosen names
        if isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Attribute) \
                and node.iter.func.attr in ARCHIVE_SOURCES:
            label = f"{_dotted(node.iter.func)}()"
            o = o | {f"source:archive member names:high:{label}:{self.mod.rel}:{node.lineno}"}
            self.cm.add_source(self.mod, self.fi, node.iter, "archive member names", label, "high")
        elif self.cm.archive_collection(self.mod, self.fi, node.iter):
            # a hand-written archive parser iterating its own entry table (py7zr: `for f in self.files`)
            label = _dotted(node.iter.func if isinstance(node.iter, ast.Call) else node.iter) or "entries"
            o = o | {f"source:archive member names:high:{label}:{self.mod.rel}:{node.lineno}"}
            self.cm.add_source(self.mod, self.fi, node.iter, "archive member names", label, "high")
        self._assign(node.target, o)
        for stmt in node.body + node.orelse:
            self.visit(stmt)

    visit_AsyncFor = visit_For

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._assign(item.optional_vars, self.origins(item.context_expr))
        for stmt in node.body:
            self.visit(stmt)

    visit_AsyncWith = visit_With

    def visit_Return(self, node):
        self.generic_visit(node)
        self.fi.returns |= self.origins(node.value)

    # -- branches: a value assigned in one branch does not erase what the other branch keeps ----------
    def _branches(self, *bodies) -> None:
        if legacy():
            for body in bodies:
                for stmt in body:
                    self.visit(stmt)
            return
        before = {k: set(v) for k, v in self.env.items()}
        results = []
        for body in bodies:
            self.env = {k: set(v) for k, v in before.items()}
            for stmt in body:
                self.visit(stmt)
            results.append(self.env)
        merged: dict[str, set] = {}
        for env in results + ([before] if len(bodies) == 1 else []):
            for k, v in env.items():
                merged[k] = merged.get(k, set()) | v
        self.env = merged

    def visit_If(self, node):
        self.visit(node.test)
        self._branches(node.body, node.orelse)

    def visit_While(self, node):
        self.visit(node.test)
        self._branches(node.body + node.orelse)

    def visit_Try(self, node):
        self._branches(node.body + node.orelse, *[h.body for h in node.handlers])
        for stmt in node.finalbody:
            self.visit(stmt)

    visit_TryStar = visit_Try

    def visit_FunctionDef(self, node):      # nested functions are analysed separately
        if node is self.fi.node:
            for stmt in node.body:
                self.visit(stmt)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        pass

    def visit_ClassDef(self, node):
        pass

    def visit_Call(self, node):
        self.generic_visit(node)
        name = self.mod.canonical(_dotted(node.func))
        args = [self.origins(a) for a in node.args]
        kws = {k.arg: self.origins(k.value) for k in node.keywords if k.arg}
        recv: set = set()
        if isinstance(node.func, ast.Attribute):
            recv = self.origins(node.func.value)
            # lst.append(tainted) -> lst carries the taint (later `for x in lst` yields it)
            if not legacy() and node.func.attr in CONTAINER_ADD and isinstance(node.func.value, (ast.Name, ast.Attribute)):
                added = set().union(*args, *kws.values()) if (args or kws) else set()
                if added:
                    key = _dotted(node.func.value)
                    if key and "()" not in key:
                        self.env[key] = self.env.get(key, set()) | added
        self.fi.calls.append((name, node.lineno, args, kws))
        self.cm.check_sink(self.mod, self.fi, node, name, args, kws, recv, self.origins)
        src = self.cm.match_source(self.mod, node)
        if src:
            self.cm.add_source(self.mod, self.fi, node, src[1], src[0], src[2])

    def visit_Attribute(self, node):
        src = self.cm.match_source(self.mod, node)
        if src and not isinstance(getattr(node, "_vf_parent", None), ast.Attribute):
            self.cm.add_source(self.mod, self.fi, node, src[1], src[0], src[2])
        self.generic_visit(node)

    def visit_Subscript(self, node):
        src = self.cm.match_source(self.mod, node.value)
        if src:
            self.cm.add_source(self.mod, self.fi, node, src[1], src[0], src[2])
        self.generic_visit(node)


class Analyzer:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.modules: dict[str, _Module] = {}
        self.funcs: dict[str, FuncInfo] = {}
        self.by_simple: dict[str, list[str]] = defaultdict(list)
        self.class_bases: dict[tuple[str, str], list[str]] = {}
        self.map = CodeMap(str(self.root))
        self._sinks: dict[tuple, SinkUse] = {}
        self._sources: dict[tuple, SourceUse] = {}
        # summaries: func -> param -> list[(sink key, path)] ; func -> list[(origin, sink key, path)]
        self.param_sinks: dict[str, dict[str, list[tuple]]] = defaultdict(lambda: defaultdict(list))
        self.source_sinks: dict[str, list[tuple]] = defaultdict(list)

    # -- loading -----------------------------------------------------------------------------------
    def load(self, include_tests: bool = False) -> None:
        from .adapters.base import inside
        for path in sorted(self.root.rglob("*.py")):
            rel = path.relative_to(self.root).as_posix()
            if SKIP_DIRS.intersection(path.relative_to(self.root).parts[:-1]):
                continue
            if path.is_symlink() and inside(self.root, rel) is None:      # untrusted repo: never read outside it
                continue
            if not include_tests and TEST_RE.search(rel):
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
            except (SyntaxError, ValueError):
                continue
            for parent in ast.walk(tree):
                for child in ast.iter_child_nodes(parent):
                    child._vf_parent = parent  # type: ignore[attr-defined]
            mod = _Module(path, rel, tree)
            self.modules[rel] = mod
            self._collect(mod, tree, "", "")
        self.map.files = len(self.modules)
        self.map.functions = len(self.funcs)

    def _collect(self, mod: _Module, node: ast.AST, prefix: str, cls: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{mod.name}:{prefix}{child.name}"
                params = [a.arg for a in child.args.posonlyargs + child.args.args + child.args.kwonlyargs]
                if child.args.vararg:
                    params.append(child.args.vararg.arg)
                if child.args.kwarg:
                    params.append(child.args.kwarg.arg)
                self.funcs[qual] = FuncInfo(qual, mod.name, mod.rel, child, params, cls)
                self.by_simple[child.name].append(qual)
                self._collect(mod, child, f"{prefix}{child.name}.", cls)
            elif isinstance(child, ast.ClassDef):
                self.class_bases[(mod.rel, child.name)] = [mod.canonical(_dotted(b)) for b in child.bases]
                self._collect(mod, child, f"{prefix}{child.name}.", child.name)

    # -- catalogs ----------------------------------------------------------------------------------
    def match_source(self, mod: _Module, node: ast.AST):
        if isinstance(node, ast.Call):
            name = mod.canonical(_dotted(node.func))
            if name in ("input", "os.getenv", "flask.request.get_json"):
                kind, trust = SOURCES.get(name, ("HTTP request", "high"))
                return name + "()", kind, trust
            if name.endswith(".recv") or name.endswith(".recvfrom"):
                return name + "()", "network", "high"
            if name.endswith("parse_args") and "argparse" in "".join(mod.aliases.values()):
                return name + "()", "command line", "high"
            if not legacy() and name.startswith("self.") and name.split(".")[-1] in TORNADO_SOURCE_METHODS \
                    and self._has_request(mod):
                return name + "()", "HTTP request", "high"
            return None
        if not isinstance(node, (ast.Attribute, ast.Name)):
            return None
        raw = _dotted(node)
        if not raw or "()" in raw:
            return None
        name = mod.canonical(raw)
        parts = name.split(".")
        if not legacy() and len(parts) >= 3 and parts[0] == "self" and parts[1] == "request" \
                and parts[2] in REQUEST_ATTRS and self._has_request(mod):
            return raw, "HTTP request", "high"
        for key, (kind, trust) in SOURCES.items():
            if name == key or name.startswith(key + "."):
                if key.startswith("request.") and not self._has_request(mod):
                    continue
                return raw, kind, trust
        return None

    def _has_request(self, mod: _Module) -> bool:
        return any(v.split(".")[0] in ("flask", "django", "starlette", "fastapi", "werkzeug", "quart", "sanic",
                                       "aiohttp", "bottle", "falcon", "tornado", "pyramid", "notebook", "jupyter_server",
                                       "rest_framework", "litestar", "flask_restful", "connexion")
                   for v in mod.aliases.values()) or any(
            any(HANDLER_BASE.search(b) for b in bases) for (rel, _), bases in self.class_bases.items() if rel == mod.rel)

    def add_source(self, mod, fi, node, kind, label, trust):
        key = (mod.rel, getattr(node, "lineno", 0), label)
        if key not in self._sources:
            self._sources[key] = SourceUse(mod.rel, getattr(node, "lineno", 0), fi.qual, label, kind, label, trust)

    def archive_collection(self, mod: _Module, fi: FuncInfo, it: ast.AST) -> bool:
        """`for e in self.files` / `for e in archive.entries()` inside code that handles archives."""
        if legacy():
            return False
        target = it.func if isinstance(it, ast.Call) else it
        if not isinstance(target, ast.Attribute) or target.attr not in ARCHIVE_COLLECTIONS:
            return False
        if target.attr in ARCHIVE_SOURCES:
            return True
        return bool(ARCHIVE_HINT.search(mod.rel) or ARCHIVE_HINT.search(fi.cls or "") or ARCHIVE_HINT.search(fi.qual))

    def check_sink(self, mod, fi, node: ast.Call, name: str, args: list[set], kws: dict[str, set],
                   recv: set | None = None, origins=None) -> None:
        spec = None
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        dangerous: set = set()
        root_mod = name.split(".")[0] if name else ""
        new = not legacy()
        str_like = method in ("replace", "rename") and (len(node.args) != 1 or any(
            isinstance(a, ast.Constant) and isinstance(a.value, (str, bytes)) for a in node.args))   # str.replace(a, b)
        if new and method in PATH_METHODS and not str_like and \
                root_mod not in ("os", "shutil", "self", "str", "re", "logging") and recv:
            spec = PATH_METHODS[method]
            dangerous = set(recv)
            if method in ("rename", "replace", "symlink_to", "hardlink_to") and args:
                dangerous |= args[0]
        elif new and method == "open" and recv and root_mod not in ("os", "io", "codecs", "builtins", "tarfile", "zipfile",
                                                             "gzip", "bz2", "lzma", "webbrowser", "self"):
            mode = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "mode"), None)
            write = isinstance(mode, ast.Constant) and isinstance(mode.value, str) and OPEN_WRITE.search(mode.value)
            spec = ("file write" if write else "file read", "CWE-22")
            dangerous = set(recv)
        elif name in SINKS and (new or name not in NEW_SINKS) and not (SINKS[name][1] == "CWE-79" and _not_html(node)):
            kind, cwe, idx, kwn = SINKS[name]
            spec = (kind, cwe)
            for i in idx:
                if i < len(args):
                    dangerous |= args[i]
            for k in kwn:
                dangerous |= kws.get(k, set())
        elif name in SUBPROCESS or name.split(".")[-1] in {s.split(".")[-1] for s in SUBPROCESS} and \
                name.startswith("subprocess"):
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                        for k in node.keywords)
            if shell or name.endswith("getoutput") or name.endswith("getstatusoutput"):
                spec = ("command execution", "CWE-78")
                dangerous = (args[0] if args else set()) | kws.get("args", set())
            else:
                spec = ("process launch (argument injection)", "CWE-88")
                argv = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
                if origins is not None and isinstance(argv, (ast.List, ast.Tuple)) and any(
                        isinstance(e, ast.Constant) and e.value == "--" for e in argv.elts):
                    # after "--" no element can become an option: only what comes before it can inject one
                    cut = next(i for i, e in enumerate(argv.elts) if isinstance(e, ast.Constant) and e.value == "--")
                    dangerous = set().union(*(origins(e) for e in argv.elts[:cut])) if cut else set()
                else:
                    dangerous = (args[0] if args else set()) | kws.get("args", set())
        elif name == "yaml.load":
            loader = next((k.value for k in node.keywords if k.arg == "Loader"), node.args[1] if len(node.args) > 1 else None)
            lname = _dotted(loader) if loader is not None else ""
            if "Safe" not in lname and "Base" not in lname:
                spec = ("deserialisation", "CWE-502")
                dangerous = args[0] if args else set()
        elif name in ("open", "io.open", "codecs.open", "builtins.open") or name.endswith("Path.write_text") \
                or name.endswith("Path.write_bytes"):
            mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            write = isinstance(mode, ast.Constant) and isinstance(mode.value, str) and OPEN_WRITE.search(mode.value)
            spec = ("file write" if write else "file read", "CWE-22")
            dangerous = args[0] if args else kws.get("file", set())
        elif method in SQL_METHODS and node.args:
            q = node.args[0]
            built = isinstance(q, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute) and q.func.attr == "format")
            if built or args[0]:
                spec = ("SQL query", "CWE-89")
                dangerous = args[0]
        elif method in ARCHIVE_METHODS and name.split(".")[0] not in ("re",):
            if "tarfile" in "".join(mod.aliases.values()) or "zipfile" in "".join(mod.aliases.values()):
                filt = any(k.arg == "filter" for k in node.keywords)
                if not filt:
                    spec = ("archive extraction", "CWE-22")
                    dangerous = set().union(*args) if args else {"source:archive member names:high:archive:" +
                                                                  f"{mod.rel}:{node.lineno}"}
        elif method == "join" and name.startswith("os.path") and len(args) > 1 and any(
                "archive member names" in o for a in args[1:] for o in a):
            spec = ("path join with archive member", "CWE-22")
            dangerous = set().union(*args[1:])
        if spec is None:
            return
        clean = set()
        for o in dangerous:
            if o.startswith("sanitised["):
                tag, _, inner = o[10:].partition("]")
                if "*" in tag.split(",") or spec[1] in tag.split(","):
                    continue
                o = inner
            clean.add(o)
        dangerous = clean
        if spec[0] in NOISY_WHEN_CLEAN and not dangerous:
            return                  # constant redirects / reads are not interesting
        key = (mod.rel, node.lineno, spec[1])
        text = ast.get_source_segment(mod.source, node) or name
        su = self._sinks.get(key)
        if su is None:
            su = SinkUse(mod.rel, node.lineno, fi.qual, text.strip()[:160], spec[0], spec[1], name or method)
            self._sinks[key] = su
            if spec[1] in self._guards(mod, fi):
                su.origins.append("guard:" + spec[1])
            elif spec[1] in ("CWE-22", "CWE-59") and not legacy() and self._lexical_only(mod, fi):
                su.origins.append("lexical-guard")
        if dangerous:
            su.tainted = True
            su.origins = sorted(set(su.origins) | dangerous)
            for o in dangerous:
                if o.startswith("param:"):
                    self.param_sinks[fi.qual][o[6:]].append((key, (fi.qual,)))
                elif o.startswith("source:"):
                    self.source_sinks[fi.qual].append((o, key, (fi.qual,)))

    def _lexical_only(self, mod: _Module, fi: FuncInfo) -> bool:
        """A containment check on the path text without resolving it first ('a/../../x' passes)."""
        names = {n.func.attr if isinstance(n.func, ast.Attribute) else _dotted(n.func).split(".")[-1]
                 for n in ast.walk(fi.node) if isinstance(n, ast.Call)}
        return bool(names & LEXICAL_CHECKS) and not (names & RESOLVERS)

    def _guards(self, mod: _Module, fi: FuncInfo) -> set[str]:
        cached = getattr(fi, "_guards", None)
        if cached is None:
            cached = set()
            for n in ast.walk(fi.node):
                if isinstance(n, ast.Call):
                    cname = mod.canonical(_dotted(n.func))
                    for g, cwe in GUARDS.items():
                        if cname == g or cname.endswith("." + g) or cname == g.split(".")[-1]:
                            cached.add(cwe)
            fi._guards = cached  # type: ignore[attr-defined]
        return cached

    # -- call resolution ---------------------------------------------------------------------------
    def resolve(self, caller: FuncInfo, name: str) -> str | None:
        if not name:
            return None
        simple = name.split(".")[-1]
        if name.startswith("self.") and caller.cls:
            cand = f"{caller.module}:{caller.cls}.{simple}"
            if cand in self.funcs:
                return cand
        cand = f"{caller.module}:{name}"
        if cand in self.funcs:
            return cand
        if "." in name:  # module.func via import
            modname, _, fname = name.rpartition(".")
            for m in (modname, modname.split(".")[-1]):
                for q in self.by_simple.get(fname, []):
                    if q.split(":")[0] == m or q.split(":")[0].endswith("." + m):
                        return q
        quals = self.by_simple.get(simple, [])
        if len(quals) == 1 and quals[0].split(":")[1].count(".") == 0:
            return quals[0]
        return None

    # -- entry points --------------------------------------------------------------------------------
    def find_entrypoints(self) -> dict[str, EntryPoint]:
        eps: dict[str, EntryPoint] = {}
        django_views = self._django_url_views()
        for q, fi in self.funcs.items():
            node = fi.node
            mod = self.modules[fi.file]
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                dname = _dotted(target)
                last = dname.split(".")[-1]
                if last in WEB_DECORATORS and "." in dname:
                    path = ""
                    if isinstance(dec, ast.Call) and dec.args and isinstance(dec.args[0], ast.Constant):
                        path = str(dec.args[0].value)
                    eps[q] = EntryPoint(fi.file, node.lineno, q, f"@{dname}", "web-route", path or dname)
                elif last in CLI_DECORATORS and ("click" in dname or "app" in dname or "cli" in dname
                                                 or "typer" in mod.canonical(dname.split(".")[0])):
                    eps[q] = EntryPoint(fi.file, node.lineno, q, f"@{dname}", "cli", node.name)
            if q not in eps and (node.name in django_views.get(fi.file, set()) or (
                    fi.params[:1] == ["request"] and Path(fi.file).name.startswith("views"))):
                eps[q] = EntryPoint(fi.file, node.lineno, q, node.name, "web-route", "django view")
            if q not in eps and fi.cls and node.name in HTTP_METHODS and not legacy() and any(
                    HANDLER_BASE.search(b) for b in self.class_bases.get((fi.file, fi.cls), [])):
                eps[q] = EntryPoint(fi.file, node.lineno, q, f"{fi.cls}.{node.name}", "web-route", "request handler")
            if q not in eps and fi.cls and Path(fi.file).name.startswith("views") and node.name in (
                    "get", "post", "put", "patch", "delete"):
                eps[q] = EntryPoint(fi.file, node.lineno, q, f"{fi.cls}.{node.name}", "web-route", "class-based view")
        # __main__ blocks and console scripts
        for rel, mod in self.modules.items():
            for node in mod.tree.body:
                if isinstance(node, ast.If) and "__main__" in ast.dump(node.test):
                    for call in ast.walk(node):
                        if isinstance(call, ast.Call):
                            fake = FuncInfo(f"{mod.name}:<main>", mod.name, rel, node, [])
                            target = self.resolve(fake, mod.canonical(_dotted(call.func)).split(".")[-1]) or \
                                self.resolve(fake, _dotted(call.func))
                            if target and target not in eps:
                                eps[target] = EntryPoint(rel, node.lineno, target, "__main__", "main", target)
        for script, target in self._console_scripts().items():
            modname, _, fname = target.partition(":")
            q = f"{modname}:{fname.split('.')[0]}"
            if q in self.funcs and q not in eps:
                fi = self.funcs[q]
                eps[q] = EntryPoint(fi.file, fi.node.lineno, q, script, "console-script", script)
        # public library API: only for libraries -- an application's internal functions are not attack surface
        # any framework route makes it an application; a few CLI commands alone do not (libraries ship CLIs)
        kinds = [e.kind for e in eps.values()]
        self.map.kind = "application" if "web-route" in kinds or sum(k in ("cli", "console-script") for k in kinds) \
            >= 3 else "library"
        for q, fi in self.funcs.items():
            if self.map.kind == "application":
                break
            if q in eps:
                continue
            mod = self.modules[fi.file]
            parts = Path(fi.file).parts
            if not (self.root / parts[0] / "__init__.py").exists() and not (
                    self.root / "src" / (parts[1] if len(parts) > 1 else "") / "__init__.py").exists():
                continue
            name = q.split(":")[1]
            if any(p.startswith("_") for p in name.split(".")) or any(p.startswith("_") and p != "__init__.py"
                                                                    for p in parts):
                continue
            if mod.exports is not None and name.split(".")[0] not in mod.exports and fi.cls not in mod.exports:
                continue
            if "." in name and not fi.cls:      # nested function
                continue
            eps[q] = EntryPoint(fi.file, fi.node.lineno, q, name, "library-api", "public API")
        return eps

    def _django_url_views(self) -> dict[str, set]:
        out: dict[str, set] = defaultdict(set)
        for rel, mod in self.modules.items():
            if not Path(rel).name.startswith("urls"):
                continue
            for call in ast.walk(mod.tree):
                if isinstance(call, ast.Call) and _dotted(call.func).split(".")[-1] in ("path", "re_path", "url") \
                        and len(call.args) > 1:
                    view = _dotted(call.args[1])
                    if view:
                        fname = view.split(".")[-1]
                        for q in self.by_simple.get(fname, []):
                            out[self.funcs[q].file].add(fname)
        return out

    def _console_scripts(self) -> dict[str, str]:
        pp = self.root / "pyproject.toml"
        out = {}
        if pp.is_file():
            try:
                data = tomllib.loads(pp.read_text())
            except tomllib.TOMLDecodeError:
                return out
            out.update(data.get("project", {}).get("scripts", {}))
            out.update(data.get("tool", {}).get("poetry", {}).get("scripts", {}) or {})
        return {k: v for k, v in out.items() if isinstance(v, str)}

    # -- main ----------------------------------------------------------------------------------------
    def run(self) -> CodeMap:
        eps = self.find_entrypoints()
        attacker_param = {"web-route", "cli", "console-script", "main"}
        # intra-procedural pass
        for _q, fi in self.funcs.items():
            mod = self.modules[fi.file]
            params = {p: {f"param:{p}"} for p in fi.params if p not in ("self", "cls")}
            _Taint(self, mod, fi, params).visit(fi.node)
        # call graph
        callers: dict[str, list[tuple[str, int, list[set], dict]]] = defaultdict(list)
        edges: dict[str, set[str]] = defaultdict(set)
        for q, fi in self.funcs.items():
            for name, line, args, kws in fi.calls:
                callee = self.resolve(fi, name)
                if callee and callee != q:
                    callers[callee].append((q, line, args, kws))
                    edges[q].add(callee)
        # summary propagation to a fixed point (bounded)
        for _ in range(8):
            changed = False
            for callee, sites in callers.items():
                cfi = self.funcs[callee]
                cparams = [p for p in cfi.params if p not in ("self", "cls")]
                for param, hits in list(self.param_sinks.get(callee, {}).items()):
                    if param not in cparams:
                        continue
                    pos = cparams.index(param)
                    for caller, _ln, args, kws in sites:
                        origins = (args[pos] if pos < len(args) else set()) | kws.get(param, set())
                        for key, path in hits:
                            if caller in path or len(path) > 7:
                                continue
                            newpath = (caller,) + path
                            for o in origins:
                                if o.startswith("param:"):
                                    lst = self.param_sinks[caller][o[6:]]
                                    if (key, newpath) not in lst:
                                        lst.append((key, newpath)); changed = True
                                elif o.startswith("source:"):
                                    lst2 = self.source_sinks[caller]
                                    if (o, key, newpath) not in lst2:
                                        lst2.append((o, key, newpath)); changed = True
            if not changed:
                break
        # reachability from entry points
        reach_from: dict[str, tuple] = {}
        for ep in eps:
            dq = deque([(ep, (ep,))])
            while dq:
                f, path = dq.popleft()
                if f in reach_from and len(reach_from[f]) <= len(path):
                    continue
                reach_from[f] = path
                for g in edges.get(f, ()):
                    if g not in path and len(path) < 12:
                        dq.append((g, path + (g,)))
        self.map.reachable = set(reach_from)
        # flows
        flows: dict[tuple, Flow] = {}

        def add_flow(key, origin, path, ep_q, conf):
            sink = self._sinks[key]
            notes = []
            if f"guard:{sink.cwe}" in sink.origins:
                conf, notes = "low", [f"a containment/allow-list check for {sink.cwe} exists in {sink.func.split(':')[1]}"]
            elif "lexical-guard" in sink.origins:
                notes = ["the containment check compares path text without resolving it: '..' segments or "
                         "symlinks may pass it (classic incomplete fix)"]
            if origin.startswith("library-api parameter") and sink.kind in (
                    "file read", "file write", "file deletion", "directory creation", "permission change", "link creation"):
                conf, notes = "low", notes + ["a library opening a path its caller passed is usually the API contract"]
            if origin.endswith("parameter 'request'") or origin.endswith("parameter 'self'"):
                conf = "medium" if conf == "high" else conf
                notes.append("tainted object is the whole request; check which attribute reaches the sink")
            if origin.startswith("source:"):
                _, kind, trust, label, sfile, sline = (origin.split(":", 5) + [""] * 6)[:6]
                source = {"kind": kind, "label": label, "file": sfile, "line": int(sline or 0), "trust": trust}
            else:
                source = {"kind": "entry-point argument", "label": origin, "file": sink.file, "line": 0, "trust": "high"}
            ep = eps.get(ep_q) if ep_q else None
            full = list(path)
            if ep_q and ep_q in reach_from and full and full[0] != ep_q:
                full = list(reach_from[full[0]][:-1]) + full if full[0] in reach_from else full
            fkey = (key, source["label"], ep_q)
            if fkey in flows and len(flows[fkey].path) <= len(full):
                return
            flows[fkey] = Flow(
                sink={"file": sink.file, "line": sink.line, "kind": sink.kind, "cwe": sink.cwe, "call": sink.call,
                      "text": sink.text, "func": sink.func},
                source=source,
                entrypoint=({"kind": ep.kind, "name": ep.text, "detail": ep.detail, "file": ep.file, "line": ep.line,
                             "func": ep.func} if ep else None),
                path=[{"func": f, "file": self.funcs[f].file, "line": self.funcs[f].node.lineno} for f in full
                      if f in self.funcs],
                confidence=conf, notes=notes)

        for q, hits in self.source_sinks.items():
            entry = q if q in eps else (reach_from[q][0] if q in reach_from else None)
            for origin, key, path in hits:
                trust = origin.split(":")[2]
                conf = "high" if trust == "high" and entry else "medium" if trust == "high" else "low"
                add_flow(key, origin, path, entry, conf)
        for q, params in self.param_sinks.items():
            if q not in eps:
                continue
            ep = eps[q]
            for param, hits in params.items():
                for key, path in hits:
                    conf = "high" if ep.kind in attacker_param else "medium"
                    add_flow(key, f"{ep.kind} parameter '{param}'", path, q, conf)
        self.map.entrypoints = sorted(eps.values(), key=lambda e: (e.kind, e.file, e.line))
        self.map.sources = sorted(self._sources.values(), key=lambda s: (s.file, s.line))
        self.map.sinks = sorted(self._sinks.values(), key=lambda s: (s.file, s.line))
        rank = {"high": 0, "medium": 1, "low": 2}
        self.map.flows = sorted(flows.values(), key=lambda f: (rank[f.confidence], f.sink["file"], f.sink["line"]))
        return self.map


def build(root: str | Path, include_tests: bool = False) -> CodeMap:
    a = Analyzer(Path(root))
    a.load(include_tests)
    cmap = a.run()
    if not legacy():                     # JavaScript / TypeScript sources, when tree-sitter is installed
        from . import jsmap
        if jsmap.available():
            jsmap.merge(cmap, jsmap.build(root))
    return cmap
