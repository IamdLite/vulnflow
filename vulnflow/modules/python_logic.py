"""Logic modules: missing authentication, attribute pollution, unsafe defaults, state shared through the file system."""
from __future__ import annotations

import ast
import re

from . import FUNC, Ctx, detector, dotted, hit

ROUTE = re.compile(r"(^|\.)(route|get|post|put|delete|patch|websocket|api_route|view|endpoint|expose|api_view|action)$")
AUTH = re.compile(r"auth|login|permission|require|jwt|token|current_user|session_user|protected|secured|admin|role|Depends|Security\(|roles_|has_access|verify", re.I)
POWER = re.compile(r"exec|run|shell|command|delete|remove|upload|write|save|update|config|setting|admin|install|deploy|create|import|export|download|file|proxy|fetch|eval|"
                   r"invoke|call|dispatch|start|stop|kill|reset|load", re.I)


@detector("python/auth/missing", "Route without the authentication its neighbours have", "CWE-306", "high", "low", kind="guard",
          refs=("CVE-2026-55786", "CVE-2026-42864"),
          bad=("from rest_framework import permissions\nclass V:\n    permission_classes = [permissions.AllowAny]\n",
               "from flask import Flask\napp = Flask(__name__)\n@app.route('/a')\n@login_required\ndef a():\n    pass\n@app.route('/b')\n@login_required\ndef b():\n    pass\n@app.route('/run', methods=['POST'])\ndef run_command():\n    pass\n"),
          good=("from flask import Flask\napp = Flask(__name__)\n@app.route('/')\ndef index():\n    pass\n",))
def missing_auth(ctx: Ctx):
    """Most routes of the file check the caller, this one does not; or the check is switched off explicitly."""
    routes = []
    for f in ctx.funcs:
        decs = [(d, dotted(d.func if isinstance(d, ast.Call) else d)) for d in f.decorator_list]
        if any(ROUTE.search(n) and "." in n or n in ("expose", "api_view") for _, n in decs):
            sig = " ".join(ast.unparse(d) for d, _ in decs) + " " + ast.unparse(f.args)
            body = ctx.func_text(f)
            routes.append((f, bool(AUTH.search(re.sub(r"['\"][^'\"]*['\"]", "", sig))) or bool(re.search(r"(require|check|verify|authenticate|get_current)_\w*\(|current_user|is_authenticated", body))))
        for d, n in decs:
            if n.split(".")[-1] in ("csrf_exempt",):
                yield hit(f, f"`{f.name}` is exempt from CSRF protection.", "low", cwe="CWE-352")
    guarded = sum(a for _, a in routes)
    if routes and guarded >= 2 and guarded >= 0.5 * len(routes):
        for f, a in routes:
            if not a and POWER.search(f.name) and not re.search(r"login|logout|health|index|static|ping|version|callback|register", f.name, re.I):
                yield hit(f, f"`{f.name}` has no authentication although {guarded} of {len(routes)} routes in this file have.", "medium", signals=["unauthenticated"])
    for n in ctx.nodes[ast.Assign]:
        t = dotted(n.targets[0])
        if t.endswith(("permission_classes", "authentication_classes", "PERMISSION_CLASSES")):
            txt = ast.unparse(n.value)
            if "AllowAny" in txt or (txt in ("[]", "()") and t.endswith("permission_classes")):
                yield hit(n, f"`{t} = {txt[:40]}`: anybody can call this view.", "medium", signals=["unauthenticated"])
    if ctx.imports("fastapi", "starlette", "flask") and not routes:
        return
    if routes and not guarded and ctx.imports("fastapi", "flask", "aiohttp", "starlette"):
        for f, _ in routes:
            if re.search(r"(^|_)(exec|execute|run|shell|command|eval|invoke|upload|delete|install|write)(_|$)", f.name, re.I):
                yield hit(f, f"`{f.name}` is reachable without any check in this file.", "low", signals=["unauthenticated"])


@detector("python/pollution/attribute", "Attributes set or followed by names from data", "CWE-915", "high", "medium",
          refs=("CVE-2025-30358", "CVE-2023-26145"),
          bad=("def merge(instance, data):\n    for k, v in data.items():\n        setattr(instance, k, v)\n",
               "def walk(obj, path):\n    for p in path.split('.'):\n        obj = getattr(obj, p)\n    return obj\n"),
          good=("def f(o):\n    setattr(o, 'x', 1)\n", "def f(o, v):\n    for k in ('a', 'b'):\n        setattr(o, k, v)\n"))
def pollution(ctx: Ctx):
    """Names such as __class__, __globals__ or __init__ lead from any object to the whole program (class pollution, sandbox escape)."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        func = ctx.func_of(c)
        if n not in ("setattr", "getattr") or len(c.args) < 2 or func is None:
            continue
        key = c.args[1]
        if not ctx.dynamic(key, func) or ctx.origin(key, c) not in ("param", "request"):
            continue
        ft = ctx.func_text(func)
        if re.search(r"startswith\(\s*['\"]_|__\w+__['\"] in|isidentifier|allowed|_FIELDS|fields\(|__fields__|__slots__", ft):
            continue
        walk = bool(re.search(r"split\(\s*['\"]\.|for \w+ in \w*(path|parts|keys|attrs|names)|\.items\(\)", ft)) or func.name in ft.split("\n", 1)[-1]
        if n == "setattr":
            yield hit(c, "An attribute is set under a name taken from data.", "medium" if walk else "low", signals=["walk"] if walk else [])
        elif walk and re.search(r"get|resolve|lookup|walk|attr|path|traverse|deep|nested|format|eval", func.name, re.I):
            yield hit(c, "An attribute path from data is followed.", "medium", signals=["walk"])


@detector("python/deserialise/pickle-default", "Pickle chosen as a message or cache format", "CWE-502", "high", "low", refs=("CVE-2022-35411",),
          bad=("class PickleSerializer:\n    pass\nTYPES = {'application/x-pickle': PickleSerializer()}\n", "CELERY = dict(accept_content=['pickle', 'json'])\n",
               "def connect(serializer='pickle'):\n    return serializer\n"),
          good=("X = {'json': 1}\n",))
def pickle_default(ctx: Ctx):
    """A peer that may choose the format can choose the one that runs code."""
    for d in ctx.nodes[ast.Dict]:
        if re.search(r"pickle", ast.unparse(d)[:1500], re.I) and any(v is not None and re.search(r"pickle", ast.unparse(v)[:80], re.I) for v in d.values):
            if any(isinstance(v, (ast.Call, ast.Name, ast.Attribute, ast.Lambda, ast.Tuple)) for v in d.values):
                yield hit(next((k for k, v in zip(d.keys, d.values) if k is not None and re.search(r"pickle", ast.unparse(v), re.I)), d), "Pickle is offered as one of several formats.", "medium")
    for c in ctx.calls:
        for k in c.keywords:
            if k.arg in ("serializer", "accept_content", "task_serializer", "result_serializer", "format", "protocol", "deserializer", "codec") and "pickle" in ast.unparse(k.value).lower():
                yield hit(k.value, f"`{k.arg}` selects pickle.", "medium")
        if re.search(r"(^|\.)\w*Pickle\w*(Serializer|Codec|Storage|Cache|Encoder|Decoder)$", dotted(c.func)):
            yield hit(c, f"`{dotted(c.func)}` is used.", "low")
    for f in ctx.funcs:
        for a, d in zip(reversed(f.args.args), reversed(f.args.defaults)):
            if isinstance(d, ast.Constant) and d.value == "pickle":
                yield hit(f, f"`{f.name}` uses pickle unless told otherwise.", "medium")


@detector("python/path/predictable-temp", "Predictable file in a shared temporary directory", "CWE-59", "medium", "medium", refs=("CVE-2014-1938",),
          bad=("import tempfile, os\ndef f(n):\n    p = os.path.join(tempfile.gettempdir(), 'cache-%s' % n)\n    return open(p, 'w')\n", "def f():\n    return open('/tmp/app.lock', 'w')\n"),
          good=("import tempfile\ndef f():\n    return tempfile.mkstemp()\n",))
def predictable_temp(ctx: Ctx):
    """Another local user can create the file, or a link with its name, first."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        if n in ("os.path.join", "posixpath.join", "pathlib.Path") and c.args and re.search(r"gettempdir\(\)|^'/tmp|^'/var/tmp", ast.unparse(c.args[0])) and len(c.args) > 1:
            if not re.search(r"uuid|mkdtemp|mkstemp|token_hex|random|getpid\b.*random", ast.unparse(c)):
                yield hit(c, "A fixed or guessable name in the shared temporary directory.", "medium")
        elif n in ("open", "io.open", "os.makedirs", "os.mkdir") and c.args:
            txt = ctx.literal_text(c.args[0])
            if re.match(r"/(var/)?tmp/", txt):
                yield hit(c, "A fixed path below /tmp.", "low")
    for k in ctx.nodes[ast.Constant]:
        if isinstance(k.value, str) and re.match(r"/(var/)?tmp/[\w.{}%-]{3,}", k.value) and "\n" not in k.value and not isinstance(ctx.parent.get(k), ast.Expr):
            yield hit(k, "A fixed name below /tmp: somebody else can create the file, directory or link first.", "low")
    for c in ctx.calls:
        if ctx.name(c.func) == "tempfile.mktemp":
            yield hit(c, "mktemp only returns a name; the file can be created by somebody else in between.", "medium", cwe="CWE-59")


@detector("python/redirect/credentials", "Credentials kept when a redirect leaves the host", "CWE-601", "medium", "low", kind="guard",
          refs=("CVE-2018-25091", "CVE-2022-23607"),
          bad=("def urlopen(self, method, url, headers):\n    redirect_location = r.get_redirect_location()\n    for header in self.remove_headers_on_redirect:\n        headers.pop(header, None)\n    return self.urlopen(method, redirect_location, headers=headers)\n",),
          good=("def f(url):\n    return url\n",))
def credentials(ctx: Ctx):
    """HTTP client code that follows redirects: Authorization, Cookie and proxy headers must be dropped (case-insensitively) on another host, port or scheme."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if re.search(r"redirect", t, re.I) and re.search(r"headers|cookies", t) and re.search(r"location|follow|history|remove_headers|is_same_host|rebuild_auth|max_redirects", t, re.I) and \
                re.search(r"urlopen|request\(|send\(|_request|redirect", f.name, re.I) and ctx.body_lines(f) > 3 and not re.search(r"def \w*(view|login|logout)\w*\(", t):
            if ctx.imports("flask", "django", "starlette", "fastapi", "pyramid"):
                continue
            yield hit(f, f"`{f.name}` forwards a request after a redirect.", "medium" if re.search(r"authorization|cookie|remove_headers", t, re.I) else "low", signals=["validator"])
        elif re.search(r"cookie", f.name + " ".join(ctx.params(f)), re.I) and re.search(r"cookiejar_from_dict|merge_cookies", t):
            yield hit(f, f"`{f.name}` stores caller cookies without binding them to a host.", "medium")


@detector("python/redirect/host-header", "Absolute URL built from the Host or X-Forwarded-Host header", "CWE-601", "medium", "low",
          bad=("from flask import request\ndef link(path):\n    return 'https://' + request.headers['X-Forwarded-Host'] + path\n", "from flask import request\ndef u(token):\n    return request.host_url + 'reset/' + token\n"),
          good=("def f(c):\n    return c['HOST']\n",))
def host_header(ctx: Ctx):
    """The client chooses these headers: links in e-mails and redirects point where the attacker wants."""
    for c in ctx.nodes[ast.Constant]:
        if isinstance(c.value, str) and re.fullmatch(r"(HTTP_)?X[-_]Forwarded[-_]Host|X[-_]Original[-_]URL", c.value, re.I):
            yield hit(c, f"`{c.value}` is trusted.", "medium")
    for b in ctx.nodes[ast.BinOp] + ctx.nodes[ast.JoinedStr]:
        t = ast.unparse(b)
        if re.search(r"request\.(host|host_url|base_url|url_root|get_host\(\)|headers\[?['\"(.]*host)|build_absolute_uri", t, re.I) and not isinstance(ctx.parent.get(b), (ast.BinOp, ast.JoinedStr)):
            yield hit(b, "A URL contains the host the client sent.", "low")
    for c in ctx.calls:
        if re.search(r"(^|\.)ProxyFix$|tools\.proxy$", dotted(c.func)):
            yield hit(c, "Proxy headers are trusted: check that only the proxy can set them.", "low")


@detector("python/dos/leak", "Resource not released when an error occurs", "CWE-400", "low", "low", refs=("CVE-2026-23842",),
          bad=("def count(self):\n    session = self.Session()\n    n = session.query(X).count()\n    session.close()\n    return n\n",),
          good=("def count(self):\n    with self.Session() as s:\n        return s.query(X).count()\n",
                "def count(self):\n    session = self.Session()\n    try:\n        return session.query(X).count()\n    finally:\n        session.close()\n"))
def leak(ctx: Ctx):
    """connect/Session/open followed by close() outside try/finally: repeated errors exhaust the pool."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if "finally" in t:
            continue
        for n in ast.walk(f):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and isinstance(n.targets[0], ast.Name) and \
                    re.search(r"(^|\.)(Session|session|connect|get_connection|getconn|acquire|cursor|socket|create_connection)$", dotted(n.value.func)):
                v = n.targets[0].id
                if re.search(rf"^\s*{re.escape(v)}\.(close|release)\(", t, re.M) and ctx.func_of(n) is f:
                    yield hit(n, f"`{v}` stays open if a statement before close() raises.", "low")
                    break
