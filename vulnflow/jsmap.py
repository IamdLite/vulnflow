"""JavaScript / TypeScript attack-surface map (tree-sitter).

The same model as the Python code map (entry points, sources, sinks, flows), so JS findings flow through
deduplication, prioritisation, the explorer and the benchmark unchanged. The analysis is deliberately
simple and explainable:

* entry points: route handlers registered on express / koa / fastify / hapi-style routers
  (`app.get("/x", handler)`), exported functions (`module.exports`, `exports.x`, `export function`) as the
  library API, and files that read `process.argv`;
* sources: `req.query/body/params/headers/cookies/url...`, `ctx.request.*`, `process.argv`, `process.env`
  (low trust), `location.*` / `document.URL` / `event.data` in browser code;
* taint: per function, through declarations, destructuring, assignments, template strings, concatenation
  and calls (except sanitisers); then across functions by name, to a fixed point;
* sinks: child_process, eval / Function / vm, fs paths, sendFile, redirects, HTML responses and DOM
  writes, SQL strings, outgoing requests, unsafe deserialisers, dynamic RegExp, and prototype pollution
  (computed writes in recursive merge/set helpers with no `__proto__` check).

Needs the optional `tree-sitter` + `tree-sitter-javascript` + `tree-sitter-typescript` packages
(`pip install vulnflow[js]`); without them the map is empty and says so.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .adapters.base import inside
from .codemap import CodeMap, EntryPoint, Flow, SinkUse, SourceUse

JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
SKIP_DIRS = {"node_modules", "dist", "build", "out", "coverage", ".git", "vendor", "bower_components", "public",
             "static", "docs", "examples", "example", "benchmark", "benchmarks", "fixtures", "__tests__", "test",
             "tests", "spec", ".next", ".nuxt", "types", "typings"}
TEST_RE = re.compile(r"(\.|_|-)(test|spec)\.\w+$|(^|/)(test|tests|spec|__tests__)/", re.I)
MAX_FILE = 400_000          # bundled / minified files are not source

ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "del", "all", "use", "options", "head", "route"}
ROUTER_HINT = re.compile(r"^(app|router|api|server|routes?|fastify|koa|hapi|express|srv|web)\w*$", re.I)
REQ_NAMES = {"req", "request", "ctx", "context", "event", "evt"}
REQ_ATTRS = {"query", "body", "params", "headers", "cookies", "signedCookies", "url", "originalUrl", "path",
             "hostname", "host", "files", "file", "ip", "rawBody", "search", "href", "payload", "data", "pathParameters",
             "queryStringParameters", "header", "get", "param"}
BROWSER_SOURCES = {"location.search", "location.hash", "location.href", "location.pathname", "document.URL",
                   "document.documentURI", "document.referrer", "document.cookie", "window.name", "window.location.search",
                   "window.location.hash", "window.location.href"}

SANITIZERS = re.compile(r"^(parseInt|parseFloat|Number|Boolean|encodeURIComponent|encodeURI|escape\w*|\w*[Ss]anitize\w*|"
                        r"\w*[Ee]scape\w*|basename|path\.basename|validator\.\w+|DOMPurify\.sanitize|xss|"
                        r"mysql\.escape|pg\.escape\w*|sqlstring\.escape|JSON\.stringify|crypto\.\w+|\w*\.length|"
                        r"Math\.\w+|isNaN|uuid\w*|hash\w*)$")
SQL_RX = re.compile(r"\b(select|insert|update|delete|replace|drop|alter|create|union)\b.*\b(from|into|set|table|where|values)\b",
                    re.I | re.S)

# callee (last one or two dotted parts) -> (kind, cwe, which args are dangerous: None = any)
SINKS: dict[str, tuple[str, str, tuple[int, ...] | None]] = {}


def _sink(names: str, kind: str, cwe: str, args: tuple[int, ...] | None = (0,)) -> None:
    for n in names.split():
        SINKS[n] = (kind, cwe, args)


_sink("exec execSync child_process.exec child_process.execSync cp.exec cp.execSync shelljs.exec shell.exec "
      "execa.command execaCommand execaCommandSync", "command execution", "CWE-78")
_sink("spawn spawnSync execFile execFileSync child_process.spawn child_process.spawnSync child_process.execFile "
      "cp.spawn cp.execFile execa execa.sync fork", "command execution", "CWE-78", (0, 1))
_sink("eval Function vm.runInNewContext vm.runInThisContext vm.runInContext vm.compileFunction vm.Script "
      "new_Function new_vm.Script setTimeout_str setInterval_str", "code execution", "CWE-94", None)
_sink("fs.readFile fs.readFileSync fs.createReadStream fs.promises.readFile fsp.readFile fs.readdir "
      "fs.readdirSync fs.open fs.openSync fs.stat fs.access fs.existsSync readFile readFileSync createReadStream",
      "file read", "CWE-22")
_sink("fs.writeFile fs.writeFileSync fs.appendFile fs.appendFileSync fs.createWriteStream fs.promises.writeFile "
      "fsp.writeFile fs.copyFile fs.copyFileSync fs.rename fs.renameSync fs.symlink fs.symlinkSync writeFile "
      "writeFileSync createWriteStream fse.outputFile fse.copy fse.move", "file write", "CWE-22", (0, 1))
_sink("fs.unlink fs.unlinkSync fs.rm fs.rmSync fs.rmdir fs.rmdirSync rimraf fse.remove fse.removeSync "
      "fs.promises.unlink fs.promises.rm", "file deletion", "CWE-22")
_sink("fs.mkdir fs.mkdirSync mkdirp fse.ensureDir fs.chmod fs.chmodSync", "directory creation", "CWE-22")
_sink("res.sendFile res.download reply.sendFile send.sendFile sendFile serveFile", "file read", "CWE-22")
_sink("res.redirect reply.redirect ctx.redirect response.redirect h.redirect redirect location.assign "
      "location.replace window.open", "open redirect", "CWE-601")
_sink("res.send res.write res.end reply.send ctx.body_assign response.write response.end res.status.send",
      "unescaped markup", "CWE-79")
_sink("document.write document.writeln insertAdjacentHTML innerHTML_assign outerHTML_assign "
      "dangerouslySetInnerHTML $.html jQuery.html .html", "unescaped markup", "CWE-79", None)
_sink("query execute raw db.query connection.query pool.query client.query knex.raw sequelize.query "
      "db.run db.all db.get db.exec prisma.$queryRawUnsafe prisma.$executeRawUnsafe $queryRawUnsafe "
      "$executeRawUnsafe", "SQL query", "CWE-89")
_sink("http.get http.request https.get https.request fetch axios axios.get axios.post axios.put axios.request "
      "axios.delete got got.get got.post request request.get request.post needle superagent.get undici.request "
      "ky ky.get", "outgoing request", "CWE-918")
_sink("serialize.unserialize unserialize yaml.load jsyaml.load YAML.load funcster.deepDeserialize "
      "cryo.parse v8.deserialize", "unsafe deserialization", "CWE-502")
_sink("new_RegExp RegExp", "dynamic regular expression", "CWE-1333")
_sink("libxmljs.parseXml libxmljs.parseXmlString parseXmlString", "XML parsing", "CWE-611")
_sink("require import_dynamic", "dynamic module load", "CWE-829")

OBJ_HINT = {           # re.exec(), cache.get(), list.join()... are not the sinks of the same name
    "command execution": re.compile(r"(child_?process|childprocess|cp|shelljs|shell|execa|proc)$"),
    "file read": re.compile(r"(fs\w*|fse|fsp|promises|graceful\w*|res|reply|send)$"),
    "file write": re.compile(r"(fs\w*|fse|fsp|promises|graceful\w*)$"),
    "file deletion": re.compile(r"(fs\w*|fse|fsp|promises|rimraf)$"),
    "directory creation": re.compile(r"(fs\w*|fse|fsp|promises)$"),
    "outgoing request": re.compile(r"(axios|got|request|http|https|needle|superagent|undici|ky|client)$"),
    "code execution": re.compile(r"(vm|window|global\w*|self)$"),
    "dynamic regular expression": re.compile(r"(window|global\w*)$"),
    "dynamic module load": re.compile(r"(module|window|global\w*)$"),
    "unescaped markup": re.compile(r"(res|reply|response|ctx|document)$"),
}
NOISY_WHEN_CLEAN = {"SQL query", "unescaped markup", "outgoing request", "dynamic module load", "file read"}
POLLUTE_FN = re.compile(r"(merge|extend|assign|defaults|deep|clone|set|put|unflatten|expand|parse|copy|mixin|path)",
                        re.I)
GUARD_PROTO = re.compile(r"['\"`]__proto__['\"`]")
GUARD_CTOR = re.compile(r"['\"`](constructor|prototype)['\"`]")
GUARD_FN = re.compile(r"\b(is(Safe|Valid|Unsafe|Dangerous|Forbidden|Allowed|Disallowed|Prototype\w*)"
                      r"(Key|Path|Prop|Property|Segment)s?|isPrototypePolluted|"
                      r"(DANGEROUS|BLOCKED|FORBIDDEN|UNSAFE|RESERVED|DISALLOWED)_?(KEYS|PROPS|PROPERTIES)|"
                      r"(dangerous|blocked|forbidden|unsafe|disallowed)(Keys|Props|Properties))\b")


def available() -> bool:
    try:
        import tree_sitter  # noqa: F401
        import tree_sitter_javascript  # noqa: F401
        return True
    except ImportError:
        return False


_LANGS: dict[str, object] = {}


def _parser(path: str):
    from tree_sitter import Language, Parser
    if path.endswith((".ts", ".mts", ".cts")):
        key = "ts"
    elif path.endswith(".tsx"):
        key = "tsx"
    else:
        key = "js"
    if key not in _LANGS:
        if key == "js":
            import tree_sitter_javascript as m
            _LANGS[key] = Language(m.language())
        else:
            import tree_sitter_typescript as m
            _LANGS[key] = Language(m.language_typescript() if key == "ts" else m.language_tsx())
    return Parser(_LANGS[key])


def parse(source: str, path: str = "x.js"):
    return _parser(path).parse(source.encode("utf-8", "surrogateescape"))


def _t(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _line(node) -> int:
    return node.start_point[0] + 1


FUNC_TYPES = {"function_declaration", "function_expression", "function", "arrow_function", "method_definition",
              "generator_function_declaration", "generator_function"}


def _func_name(node) -> str:
    """Best name for a function node: its own, or what it is assigned / attached to."""
    n = node.child_by_field_name("name")
    if n is not None and node.type != "arrow_function":
        return _t(n)
    p = node.parent
    if p is None:
        return ""
    if p.type == "variable_declarator":
        return _t(p.child_by_field_name("name"))
    if p.type in ("assignment_expression", "augmented_assignment_expression"):
        left = _t(p.child_by_field_name("left"))
        if left == "module.exports" and p.parent is not None and p.parent.type == "variable_declarator":
            return _t(p.parent.child_by_field_name("name"))
        return left.replace("module.exports.", "").replace("exports.", "").replace("this.", "")
    if p.type == "pair":
        return _t(p.child_by_field_name("key")).strip("'\"")
    if p.type in ("public_field_definition", "field_definition"):
        return _t(p.child_by_field_name("name") or p.child_by_field_name("property"))
    return ""


def functions(source: str, path: str = "x.js") -> list[tuple[str, int, int]]:
    """(qualified name, first line, last line) of every named function; used by the fix-commit tooling."""
    try:
        tree = parse(source, path)
    except Exception:
        return []
    out = []

    def walk(node, prefix):
        for ch in node.named_children:
            if ch.type in FUNC_TYPES:
                name = _func_name(ch) or f"<anonymous@{_line(ch)}>"
                out.append((prefix + name, _line(ch), ch.end_point[0] + 1))
                walk(ch, prefix + name + ".")
            elif ch.type in ("class_declaration", "class"):
                cname = _t(ch.child_by_field_name("name")) or "<class>"
                walk(ch, prefix + cname + ".")
            else:
                walk(ch, prefix)
    walk(tree.root_node, "")
    return out


# ------------------------------------------------------------------------------------------ analysis
@dataclass
class _Fn:
    key: str                 # "<rel>:<qual>"
    rel: str
    qual: str
    node: object
    params: list[str]
    calls: list[tuple[str, int, list[set]]] = field(default_factory=list)   # callee name, line, arg origins
    returns: set = field(default_factory=set)


def _callee(node) -> str:
    fn = node.child_by_field_name("function") if node.type == "call_expression" else node.child_by_field_name("constructor")
    if fn is None:
        return ""
    text = _t(fn)
    if fn.type == "member_expression":
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        if obj is not None and obj.type == "call_expression":       # require('child_process').exec(...)
            m = re.match(r"require\(\s*['\"]([\w./@-]+)['\"]\s*\)$", _t(obj))
            if m:
                text = m.group(1).split("/")[-1] + "." + _t(prop)
    text = re.sub(r"\s+", "", text)
    for _ in range(4):                                   # res.status(500).send -> res.status.send
        text = re.sub(r"\((?:[^()]|\([^()]*\))*\)", "", text)
    return ("new_" + text) if node.type == "new_expression" else text


def _params(fn) -> list[str]:
    ps = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
    if ps is None:
        return []
    if ps.type == "identifier":
        return [_t(ps)]
    out = []
    for p in ps.named_children:
        if p.type in ("required_parameter", "optional_parameter"):
            p = p.child_by_field_name("pattern") or p
        if p.type == "assignment_pattern":
            p = p.child_by_field_name("left") or p
        if p.type == "identifier":
            out.append(_t(p))
        elif p.type in ("object_pattern", "array_pattern"):
            out.append(_t(p))         # destructured: handled as one name holding the whole object
        elif p.type == "rest_pattern":
            out.append(_t(p).lstrip("."))
        else:
            out.append(_t(p))
    return out


class Analyzer:
    def __init__(self, root: Path):
        self.root = root
        self.map = CodeMap(root=str(root))
        self.funcs: dict[str, _Fn] = {}
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.trees: dict[str, object] = {}
        self.sources: dict[tuple, SourceUse] = {}
        self.sinks: dict[tuple, SinkUse] = {}
        self.param_sinks: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
        self.source_sinks: dict[str, list] = defaultdict(list)
        self.entry: dict[str, EntryPoint] = {}
        self.exported: set[str] = set()
        self.node_key: dict[int, str] = {}
        self.route_calls: list[tuple[str, object]] = []
        self.pollution: dict[tuple, tuple[str, list[str]]] = {}      # sink key -> (function, key origins)
        self.partial_guard: set[tuple] = set()

    # -------------------------------------------------------------------- loading
    def files(self) -> list[Path]:
        out = []
        for p in sorted(self.root.rglob("*")):
            if not p.is_file() or not p.name.endswith(JS_EXT) or p.name.endswith((".min.js", ".d.ts", ".bundle.js")):
                continue
            rel = p.relative_to(self.root).as_posix()
            if SKIP_DIRS.intersection(Path(rel).parts[:-1]) or TEST_RE.search(rel):
                continue
            if p.is_symlink() and inside(self.root, rel) is None:          # untrusted repo: never read outside it
                continue
            try:
                if p.stat().st_size > MAX_FILE:
                    continue
            except OSError:
                continue
            out.append(p)
        return out

    def load(self) -> None:
        for p in self.files():
            rel = p.relative_to(self.root).as_posix()
            try:
                src = p.read_text(encoding="utf-8", errors="ignore")
                tree = parse(src, rel)
            except Exception:  # noqa: S112 -- unparsable file: skip it, the map covers the rest
                continue
            self.trees[rel] = tree
            self.map.files += 1
            self._collect(rel, tree.root_node, "")
            self._module_level(rel, tree.root_node)
        self.map.functions = len(self.funcs)

    def _collect(self, rel: str, node, prefix: str) -> None:
        for ch in node.named_children:
            if ch.type in FUNC_TYPES:
                name = _func_name(ch) or f"<anonymous@{_line(ch)}>"
                qual = prefix + name
                key = f"{rel}:{qual}"
                self.funcs[key] = _Fn(key, rel, qual, ch, _params(ch))
                self.node_key[ch.id] = key
                self.by_name[name.split(".")[-1]].append(key)
                self._collect(rel, ch, qual + ".")
            elif ch.type in ("class_declaration", "class"):
                self._collect(rel, ch, prefix + (_t(ch.child_by_field_name("name")) or "<class>") + ".")
            else:
                self._collect(rel, ch, prefix)

    def _module_level(self, rel: str, root) -> None:
        """Exports and route registrations."""
        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type == "export_statement":
                decl = n.child_by_field_name("declaration")
                for f in (decl.named_children if decl is not None and decl.type == "lexical_declaration" else [decl]):
                    if f is None:
                        continue
                    name = _t(f.child_by_field_name("name"))
                    if name:
                        self.exported.add(f"{rel}:{name}")
                if n.child_by_field_name("value") is not None or "default" in _t(n)[:20]:
                    v = n.child_by_field_name("value") or n.child_by_field_name("declaration")
                    if v is not None and v.id in self.node_key:
                        self.exported.add(self.node_key[v.id])
            elif n.type == "assignment_expression":
                left = _t(n.child_by_field_name("left"))
                right = n.child_by_field_name("right")
                if left.startswith(("module.exports", "exports.")) and right is not None:
                    if right.type == "object":
                        for pair in right.named_children:
                            k = pair.child_by_field_name("key") or pair.child_by_field_name("name") or \
                                (pair if pair.type == "shorthand_property_identifier" else None)
                            if k is not None:
                                self.exported.add(f"{rel}:{_t(k).strip(chr(39) + chr(34))}")
                    elif right.type == "identifier":
                        self.exported.add(f"{rel}:{_t(right)}")
                    elif right.id in self.node_key:
                        self.exported.add(self.node_key[right.id])
                    else:
                        self.exported.add(f"{rel}:{left.replace('module.exports.', '').replace('exports.', '')}")
            elif n.type == "call_expression":
                self.route_calls.append((rel, n))        # resolved once every file's functions are known

    def _route(self, rel: str, call) -> None:
        fn = call.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            return
        method = _t(fn.child_by_field_name("property"))
        obj = _t(fn.child_by_field_name("object"))
        if method not in ROUTE_METHODS:
            return
        args = call.child_by_field_name("arguments")
        if args is None or not args.named_children:
            return
        first = args.named_children[0]
        path = _t(first).strip("'\"`") if first.type in ("string", "template_string") else ""
        objname = obj.split(".")[-1].split("(")[0]
        if not (path.startswith("/") or path == "*" or ROUTER_HINT.match(objname)):
            return
        if not path and method in ("get",) and not ROUTER_HINT.match(objname):
            return
        handlers = [a for a in args.named_children if a.type in FUNC_TYPES or a.type in ("identifier", "member_expression")]
        for h in handlers:
            if h.type in ("identifier", "member_expression"):
                name = _t(h).split(".")[-1]
                keys = [k for k in self.by_name.get(name, []) if k.startswith(rel + ":")] or self.by_name.get(name, [])
            else:
                keys = [self.node_key[h.id]] if h.id in self.node_key else []
            for k in keys[:2]:
                self.entry[k] = EntryPoint(rel, _line(call), k.split(":", 1)[1], _t(call).split("\n")[0][:120],
                                           "web-route", f"{method.upper()} {path or '(middleware)'}")

    # -------------------------------------------------------------------- taint
    def origins(self, node, env: dict[str, set], fn: _Fn) -> set:
        if node is None:
            return set()
        t = node.type
        if t in ("identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"):
            return set(env.get(_t(node), ()))
        if t in ("string", "number", "true", "false", "null", "undefined", "regex", "comment"):
            return set()
        if t == "member_expression" or t == "subscript_expression":
            dotted = re.sub(r"\s+", "", _t(node))
            if dotted in env:
                return set(env[dotted])
            src = self.match_source(node, fn)
            if src:
                return {src}
            obj = node.child_by_field_name("object")
            return self.origins(obj, env, fn)
        if t == "call_expression":
            name = _callee(node)
            if SANITIZERS.match(name) or SANITIZERS.match(name.split(".")[-1]):
                return set()
            src = self.match_source(node, fn)
            if src:
                return {src}
            out = set()
            args = node.child_by_field_name("arguments")
            for a in (args.named_children if args is not None else []):
                out |= self.origins(a, env, fn)
            f = node.child_by_field_name("function")
            if f is not None and f.type == "member_expression":          # x.trim(), x.split('/')...
                out |= self.origins(f.child_by_field_name("object"), env, fn)
            return out
        if t in FUNC_TYPES:
            return set()
        out = set()
        for ch in node.named_children:
            out |= self.origins(ch, env, fn)
        return out

    def match_source(self, node, fn: _Fn) -> str | None:
        text = re.sub(r"\s+", "", _t(node))
        if text.startswith(("process.argv",)):
            return self.add_source(fn, node, "command-line argument", "process.argv", "high")
        if text.startswith("process.env"):
            return self.add_source(fn, node, "environment variable", text[:60], "low")
        for b in BROWSER_SOURCES:
            if text == b or text.startswith(b + "."):
                return self.add_source(fn, node, "browser URL / DOM", b, "high")
        if text in ("event.data", "e.data", "msg.data", "message.data") and "message" in _t(fn.node)[:400]:
            return self.add_source(fn, node, "postMessage data", text, "medium")
        parts = re.split(r"[.\[]", text)
        if len(parts) >= 2 and parts[0] in REQ_NAMES:
            first = fn.params[0] if fn.params else ""
            handler = fn.key in self.entry or parts[0] in ("req", "request") or (first == parts[0])
            attr = parts[1].split("(")[0]
            if parts[0] in ("ctx", "context") and attr in ("request", "req") and len(parts) > 2:
                attr = parts[2].split("(")[0]
            if handler and attr in REQ_ATTRS:
                return self.add_source(fn, node, "HTTP request", f"{parts[0]}.{attr}", "high")
        return None

    def add_source(self, fn: _Fn, node, kind: str, label: str, trust: str) -> str:
        line = _line(node)
        self.sources.setdefault((fn.rel, line, label), SourceUse(fn.rel, line, fn.key, _t(node)[:80], kind, label, trust))
        return f"source:{kind}:{trust}:{label}:{fn.rel}:{line}"

    def analyse(self, fn: _Fn) -> None:
        env: dict[str, set] = {p: {f"param:{p}"} for p in fn.params}
        body = fn.node.child_by_field_name("body")
        if body is None:
            return
        # handler request objects: req.query etc. are sources; the whole req passed on stays tainted
        for p in fn.params:
            if p in REQ_NAMES and (fn.key in self.entry or p in ("req", "request")):
                env[p] = env[p] | {f"source:HTTP request:high:{p}:{fn.rel}:{_line(fn.node)}"}
        for _ in range(2):           # twice: loops and late assignments
            fn.calls = []
            self._walk(body, env, fn)

    def _assign_pattern(self, pat, origins: set, env: dict[str, set]) -> None:
        if pat is None:
            return
        if pat.type == "identifier":
            env[_t(pat)] = set(origins)
        elif pat.type in ("object_pattern", "array_pattern"):
            for ch in pat.named_children:
                if ch.type == "pair_pattern":
                    self._assign_pattern(ch.child_by_field_name("value"), origins, env)
                elif ch.type in ("shorthand_property_identifier_pattern", "identifier"):
                    env[_t(ch)] = set(origins)
                elif ch.type in ("assignment_pattern", "object_assignment_pattern"):
                    self._assign_pattern(ch.child_by_field_name("left"), origins, env)
                elif ch.type == "rest_pattern":
                    self._assign_pattern(ch.named_children[0] if ch.named_children else None, origins, env)
                else:
                    self._assign_pattern(ch, origins, env)
        elif pat.type == "member_expression":
            env[re.sub(r"\s+", "", _t(pat))] = env.get(re.sub(r"\s+", "", _t(pat)), set()) | origins

    def _walk(self, node, env: dict[str, set], fn: _Fn) -> None:
        for ch in node.named_children:
            t = ch.type
            if t in FUNC_TYPES or t == "class_declaration":
                # callbacks are closures: walk them with a copy of the enclosing environment (they are also
                # analysed on their own); module level only registers them
                if fn.qual != "<module>":
                    inner = dict(env)
                    for p in _params(ch):
                        inner.pop(p, None)
                    self._walk(ch, inner, fn)
                continue
            if t == "variable_declarator":
                val = ch.child_by_field_name("value")
                self._walk(ch, env, fn)
                self._assign_pattern(ch.child_by_field_name("name"), self.origins(val, env, fn), env)
                continue
            if t in ("assignment_expression", "augmented_assignment_expression"):
                left, right = ch.child_by_field_name("left"), ch.child_by_field_name("right")
                self._walk(ch, env, fn)
                o = self.origins(right, env, fn)
                if t == "augmented_assignment_expression":
                    o |= self.origins(left, env, fn)
                self._assign_pattern(left, o, env)
                self._assignment_sink(ch, left, right, o, env, fn)
                continue
            if t in ("for_in_statement",):
                right = ch.child_by_field_name("right")
                self._assign_pattern(ch.child_by_field_name("left"), self.origins(right, env, fn), env)
            if t == "return_statement":
                fn.returns |= self.origins(ch, env, fn)
            if t in ("call_expression", "new_expression"):
                self._call(ch, env, fn)
            if t == "jsx_attribute" and _t(ch).startswith("dangerouslySetInnerHTML"):
                o = self.origins(ch, env, fn)
                self._sink_hit(fn, ch, "dangerouslySetInnerHTML", ("unescaped markup", "CWE-79", None), [o], o)
            self._walk(ch, env, fn)

    def _assignment_sink(self, node, left, right, o: set, env, fn: _Fn) -> None:
        ltext = _t(left)
        if ltext.endswith((".innerHTML", ".outerHTML")):
            self._sink_hit(fn, node, ltext.rsplit(".", 1)[-1] + "_assign", ("unescaped markup", "CWE-79", None), [o], o)
        elif ltext in ("ctx.body", "this.body"):
            self._sink_hit(fn, node, "ctx.body", ("unescaped markup", "CWE-79", None), [o], o)
        elif ltext.endswith(("location.href", "location")) and ltext.startswith(("window", "location", "document")):
            self._sink_hit(fn, node, ltext, ("open redirect", "CWE-601", None), [o], o)
        elif left.type == "subscript_expression":
            self._pollution(node, left, o, env, fn)

    def _scope_text(self, fn: _Fn) -> str:
        """The function plus the functions enclosing it (a callback's guard may live in its parent)."""
        texts, n = [_t(fn.node)], fn.node.parent
        while n is not None:
            if n.type in FUNC_TYPES:
                texts.append(_t(n))
            n = n.parent
        return "\n".join(texts[-1:] + texts[:1])

    def _pollution(self, node, left, o: set, env, fn: _Fn) -> None:
        """target[key] = value with an attacker-controlled key that descends into the target: prototype
        pollution (CWE-1321) unless both '__proto__' and 'constructor'/'prototype' are rejected."""
        idx = left.child_by_field_name("index")
        obj = left.child_by_field_name("object")
        if idx is None or idx.type in ("string", "number"):
            return
        key_o = {k for k in self.origins(idx, env, fn) if k.startswith(("param:", "source:"))}
        if not key_o:
            return
        text = self._scope_text(fn)
        guard_text = text + "\n" + self._guard_context(fn, text)
        nested = obj is not None and obj.type == "subscript_expression"            # a[k1][k2] = v
        walks = bool(re.search(r"\b(\w+)\s*=\s*\1\s*\[", text))                    # cur = cur[key]
        descends = walks or self._recurses(text)
        if not (nested or descends):
            return
        if GUARD_FN.search(guard_text) or (GUARD_PROTO.search(guard_text) and GUARD_CTOR.search(guard_text)):
            return
        self._sink_hit(fn, node, "computed property write", ("prototype pollution", "CWE-1321", None), [key_o], key_o)
        key = (fn.rel, _line(node), "prototype pollution")
        if GUARD_PROTO.search(guard_text):
            self.partial_guard.add(key)
        self.pollution.setdefault(key, (fn.key, sorted(key_o)))

    def _guard_context(self, fn: _Fn, text: str) -> str:
        """Where a key check may live outside the function: same-file helpers it calls (path splitters)
        and module-level constants (a list of disallowed keys)."""
        out = []
        for name in set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(", text)):
            for k in self.by_name.get(name, []):
                if k.startswith(fn.rel + ":") and k != fn.key:
                    out.append(_t(self.funcs[k].node))
        tree = self.trees.get(fn.rel)
        if tree is not None:
            for ch in tree.root_node.named_children:
                if ch.type in ("lexical_declaration", "variable_declaration") and len(_t(ch)) < 2000:
                    out.append(_t(ch))
        return "\n".join(out)

    @staticmethod
    def _recurses(text: str) -> bool:
        """Recursion into the sub-object: merge(target[key], ...) or sub = target[key]; ...; merge(sub, ...)."""
        if re.search(r"\b\w*(merge|extend|assign|deep|mixin|copy|clone|defaults|set)\w*\s*\([^()]*\w\s*\[\s*\w+\s*\]",
                     text, re.I):
            return True
        for name in set(re.findall(r"(?:\b(?:var|let|const)\s+|[;{}\n]\s*)(\w+)\s*=\s*[\w.]+\s*\[\s*\w+\s*\]", text)):
            if re.search(r"\b\w*(merge|extend|assign|deep|mixin|copy|clone|defaults)\w*\s*\([^()]*\b" + re.escape(name) + r"\b",
                         text, re.I):
                return True
        return False

    def _call(self, node, env, fn: _Fn) -> None:
        name = _callee(node)
        args_node = node.child_by_field_name("arguments")
        args = [a for a in (args_node.named_children if args_node is not None else []) if a.type != "comment"]
        origins = [self.origins(a, env, fn) for a in args]
        fn.calls.append((name, _line(node), origins))
        spec = self._spec(name, node, args)
        if spec:
            self._sink_hit(fn, node, name, spec, origins, set(), args)

    def _spec(self, name: str, node, args) -> tuple | None:
        if name in ("setTimeout", "setInterval") and args and args[0].type in ("string", "template_string",
                                                                                "binary_expression", "identifier"):
            return SINKS["setTimeout_str"]
        if name == "import" or (node.type == "call_expression" and _t(node.child_by_field_name("function")) == "import"):
            return SINKS["import_dynamic"]
        parts = name.split(".")
        for cand in (name, ".".join(parts[-2:]), parts[-1] if len(parts) > 1 else ""):
            if cand and cand in SINKS:
                kind = SINKS[cand][0]
                if cand == parts[-1] and len(parts) > 1:      # x.method(): only when x looks like the module
                    obj = parts[-2].lower()
                    hint = OBJ_HINT.get(kind)
                    if hint is not None and not hint.match(obj):
                        continue
                if kind == "SQL query" and not self._sqlish(args):
                    continue
                if kind == "unescaped markup" and cand.startswith(("res.", "reply.", "response.")) and args and \
                        args[0].type in ("object", "number", "true", "false"):
                    continue
                if name == ".html" or cand == "html":
                    continue
                return SINKS[cand]
        if parts[-1] == "html" and len(parts) > 1 and args:          # $(el).html(x)
            return SINKS["$.html"]
        return None

    @staticmethod
    def _sqlish(args) -> bool:
        if not args:
            return False
        a = args[0]
        return a.type in ("template_string", "binary_expression") and bool(SQL_RX.search(_t(a))) or \
            (a.type == "identifier")

    def _sink_hit(self, fn: _Fn, node, name: str, spec, origins: list[set], recv: set, args=None) -> None:
        kind, cwe, which = spec
        if kind == "SQL query" and len(args or []) > 1 and args[1].type in ("array", "object"):
            return                        # query(sql, [params]): parameterised
        if kind == "command execution" and name.split(".")[-1] in ("spawn", "spawnSync", "execFile", "execFileSync",
                                                                    "fork", "execa") and args:
            opts = _t(args[-1]) if len(args) >= 2 else ""
            if "shell" not in opts and not origins[0]:
                return                    # argv form without a shell: only the program name matters
            if "shell" not in opts:
                origins = [origins[0]]
        if kind == "dynamic regular expression" and args and args[0].type in ("string", "regex"):
            return
        sel = origins if which is None else [origins[i] for i in which if i < len(origins)]
        tainted = set().union(*sel) if sel else set()
        tainted |= recv
        line = _line(node)
        key = (fn.rel, line, kind)
        if not tainted and kind in NOISY_WHEN_CLEAN and key not in self.sinks:
            return
        if key not in self.sinks:
            self.sinks[key] = SinkUse(fn.rel, line, fn.key, _t(node).split("\n")[0][:160], kind, cwe, name, False, [])
        s = self.sinks[key]
        if tainted:
            s.tainted = True
            s.origins = sorted(set(s.origins) | {o for o in tainted if not o.startswith("param:")})
        for o in tainted:
            if o.startswith("param:"):
                lst = self.param_sinks[fn.key][o[6:]]
                if (key, (fn.key,)) not in lst:
                    lst.append((key, (fn.key,)))
            elif o.startswith("source:"):
                if (o, key, (fn.key,)) not in self.source_sinks[fn.key]:
                    self.source_sinks[fn.key].append((o, key, (fn.key,)))

    def resolve(self, caller: _Fn, name: str) -> str | None:
        base = name.replace("new_", "").split(".")[-1]
        cands = self.by_name.get(base, [])
        if not cands:
            return None
        same = [c for c in cands if c.startswith(caller.rel + ":")]
        if same:
            return same[0]
        return cands[0] if len(cands) == 1 else None

    # -------------------------------------------------------------------- whole program
    def run(self) -> CodeMap:
        for rel, call in self.route_calls:
            self._route(rel, call)
        for k in self.exported:
            if k in self.funcs and k not in self.entry:
                fn = self.funcs[k]
                self.entry[k] = EntryPoint(fn.rel, _line(fn.node), fn.qual, fn.qual, "library-api", "export")
        for fn in list(self.funcs.values()):
            self.analyse(fn)
        self._top_level()
        callers: dict[str, list] = defaultdict(list)
        edges: dict[str, set] = defaultdict(set)
        for q, fn in self.funcs.items():
            for name, line, args in fn.calls:
                callee = self.resolve(fn, name)
                if callee and callee != q:
                    callers[callee].append((q, line, args))
                    edges[q].add(callee)
        for _ in range(6):
            changed = False
            for callee, sites in callers.items():
                params = self.funcs[callee].params
                for param, hits in list(self.param_sinks.get(callee, {}).items()):
                    if param not in params:
                        continue
                    pos = params.index(param)
                    for caller, _ln, args in sites:
                        origins = args[pos] if pos < len(args) else set()
                        for key, path in hits:
                            if caller in path or len(path) > 6:
                                continue
                            newpath = (caller,) + path
                            for o in origins:
                                if o.startswith("param:"):
                                    lst = self.param_sinks[caller][o[6:]]
                                    if (key, newpath) not in lst:
                                        lst.append((key, newpath)); changed = True
                                elif o.startswith("source:") and (o, key, newpath) not in self.source_sinks[caller]:
                                    self.source_sinks[caller].append((o, key, newpath)); changed = True
            if not changed:
                break
        # reachability: entry points and everything they call
        reach: dict[str, tuple] = {}
        for ep in self.entry:
            stack = [(ep, (ep,))]
            while stack:
                f, path = stack.pop()
                if f in reach and len(reach[f]) <= len(path):
                    continue
                reach[f] = path
                for g in edges.get(f, ()):
                    if g not in path and len(path) < 10:
                        stack.append((g, path + (g,)))
        self.map.reachable = set(reach)
        flows: dict[tuple, Flow] = {}

        def add(key, origin, path, ep_key, conf):
            s = self.sinks[key]
            notes = []
            if origin.startswith("library-api parameter") and s.kind in ("file read", "file write", "file deletion",
                                                                          "directory creation", "outgoing request",
                                                                          "SQL query", "dynamic module load"):
                conf, notes = "low", ["a library using a value its caller passed is usually the API contract"]
            if origin.startswith("source:"):
                _, kind, trust, label, sfile, sline = (origin.split(":", 5) + [""] * 6)[:6]
                source = {"kind": kind, "label": label, "file": sfile, "line": int(sline or 0), "trust": trust}
            else:
                source = {"kind": "entry-point argument", "label": origin, "file": s.file, "line": 0, "trust": "high"}
            ep = self.entry.get(ep_key) if ep_key else None
            fkey = (key, source["label"], ep_key)
            full = list(path)
            if ep_key and full and full[0] != ep_key and full[0] in reach:
                full = list(reach[full[0]][:-1]) + full
            if fkey in flows and len(flows[fkey].path) <= len(full):
                return
            flows[fkey] = Flow(
                sink={"file": s.file, "line": s.line, "kind": s.kind, "cwe": s.cwe, "call": s.call, "text": s.text,
                      "func": s.func},
                source=source,
                entrypoint=({"kind": ep.kind, "name": ep.text, "detail": ep.detail, "file": ep.file, "line": ep.line,
                             "func": ep.func} if ep else None),
                path=[{"func": f, "file": self.funcs[f].rel, "line": _line(self.funcs[f].node)} for f in full
                      if f in self.funcs],
                confidence=conf, notes=notes)

        for q, hits in self.source_sinks.items():
            entry = q if q in self.entry else (reach[q][0] if q in reach else None)
            for origin, key, path in hits:
                trust = origin.split(":")[2]
                conf = "high" if trust == "high" and entry else "medium" if trust == "high" else "low"
                add(key, origin, path, entry, conf)
        for q, params in self.param_sinks.items():
            ep = self.entry.get(q)
            if ep is None:
                continue
            for param, hits in params.items():
                for key, path in hits:
                    if ep.kind == "web-route":
                        conf = "high" if param in REQ_NAMES else "low"
                    else:
                        conf = "medium" if self.sinks[key].kind in ("prototype pollution", "command execution",
                                                                     "code execution", "unsafe deserialization",
                                                                     "dynamic regular expression") else "low"
                    add(key, f"{ep.kind} parameter '{param}'", path, q, conf)
        have = {(f.sink["file"], f.sink["line"], f.sink["kind"]) for f in flows.values()}
        exported_files = {e.file for e in self.entry.values()}
        for key, (fkey, origins) in self.pollution.items():
            if key in have:
                continue                  # helpers only reached as callbacks (forIn(obj, copy)): no call edge
            s = self.sinks[key]
            label = next((f"parameter '{o[6:]}'" for o in origins if o.startswith("param:")), origins[0])
            flows[(key, label, None)] = Flow(
                sink={"file": s.file, "line": s.line, "kind": s.kind, "cwe": s.cwe, "call": s.call, "text": s.text,
                      "func": s.func},
                source={"kind": "entry-point argument", "label": label, "file": s.file, "line": 0, "trust": "medium"},
                entrypoint=None, path=[{"func": fkey, "file": self.funcs[fkey].rel,
                                        "line": _line(self.funcs[fkey].node)}] if fkey in self.funcs else [],
                confidence="medium" if s.file in exported_files else "low",
                notes=["the attacker-chosen key descends into the target object (recursive merge / path walk)"])
        firsts: dict[tuple, tuple] = {}            # one pollution finding per helper, at its first write
        for k, f in sorted(flows.items(), key=lambda kv: kv[1].sink["line"]):
            if f.sink["kind"] == "prototype pollution":
                firsts.setdefault((f.sink["func"], f.source["label"]), k)
        flows = {k: f for k, f in flows.items() if f.sink["kind"] != "prototype pollution" or
                 firsts.get((f.sink["func"], f.source["label"])) == k}
        for f in flows.values():
            if (f.sink["file"], f.sink["line"], f.sink["kind"]) in self.partial_guard:
                f.notes.append("'__proto__' is rejected but 'constructor' / 'prototype' are not: "
                               "constructor.prototype bypasses the check (classic incomplete fix)")
        self.map.entrypoints = sorted(self.entry.values(), key=lambda e: (e.kind, e.file, e.line))
        self.map.sources = sorted(self.sources.values(), key=lambda s: (s.file, s.line))
        self.map.sinks = sorted(self.sinks.values(), key=lambda s: (s.file, s.line))
        rank = {"high": 0, "medium": 1, "low": 2}
        self.map.flows = sorted(flows.values(), key=lambda f: (rank[f.confidence], f.sink["file"], f.sink["line"]))
        self.map.kind = "application" if any(e.kind == "web-route" for e in self.entry.values()) else "library"
        return self.map

    def _top_level(self) -> None:
        """Statements outside any function (scripts, CLI tools): analysed as a pseudo-function per file."""
        for rel, tree in self.trees.items():
            fn = _Fn(f"{rel}:<module>", rel, "<module>", tree.root_node, [])
            env: dict[str, set] = {}
            for ch in tree.root_node.named_children:
                if ch.type in FUNC_TYPES or ch.type in ("function_declaration", "class_declaration"):
                    continue
                wrapper = _Wrap(ch)
                self._walk(wrapper, env, fn)
            self.funcs[fn.key] = fn
            if "process.argv" in _t(tree.root_node):
                self.entry.setdefault(fn.key, EntryPoint(rel, 1, "<module>", rel, "cli", "script"))


class _Wrap:
    """Lets _walk treat one top-level statement as a body."""
    def __init__(self, node):
        self.named_children = [node]


def _ancestors(node, stop):
    n = node.parent
    while n is not None and n != stop:
        yield n
        n = n.parent


def build(root: str | Path) -> CodeMap:
    a = Analyzer(Path(root))
    if not available():
        return a.map
    a.load()
    return a.run()


def merge(into: CodeMap, other: CodeMap) -> CodeMap:
    into.files += other.files
    into.functions += other.functions
    into.entrypoints += other.entrypoints
    into.sources += other.sources
    into.sinks += other.sinks
    rank = {"high": 0, "medium": 1, "low": 2}
    into.flows = sorted(into.flows + other.flows, key=lambda f: (rank[f.confidence], f.sink["file"], f.sink["line"]))
    into.reachable |= other.reachable
    if other.kind == "application":
        into.kind = "application"
    return into
