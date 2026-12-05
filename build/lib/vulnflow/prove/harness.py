"""Runs INSIDE the sandbox (no network, read-only, non-root, memory/CPU limits). Standard library only.

Each job is a sliced function plus one *oracle*: an experiment with a benign input, a plainly bad input and
variants of the bad input. Every payload is a canary: a marker file, a marker string, or a long repeated
character. Processes, shells, databases and sockets are replaced by recorders, so nothing is really run.
"""
import ast
import asyncio
import builtins
import contextlib
import html.parser
import importlib
import inspect
import io
import ipaddress
import json
import os
import pathlib
import re
import resource
import shlex
import shutil
import signal
import socket
import sys
import tarfile
import time
import types
import urllib.parse
import warnings
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loader  # noqa: E402

ROOT = "/tmp/v"
BASE = ROOT + "/base"
MARK = "VFCANARY7351"
CALL_SECONDS = 2.0
PHASE = {"run": False, "stub": "", "mock": False}
RECORD = []            # (kind, value) written by the recorders
FAKES = ("six.moves.urllib.parse", "urllib.parse")


class Timeout(BaseException):
    pass


class Inconclusive(Exception):
    pass


# ----------------------------------------------------------------------------------- stubs and recorders
class Config(dict):
    """Application configuration: the default when the code gives one, otherwise nothing."""

    def __missing__(self, k):
        return None

    def __getattr__(self, k):
        if k.startswith("__"):
            raise AttributeError(k)
        if re.search(r"HOSTS?$|DOMAINS?$", k):
            return ["testserver"]
        if re.search(r"ROOT$|DIR$|PATH$|FOLDER$", k):
            return BASE
        return Stub("settings." + k)


class Stub:
    """Something the slice does not contain. Using it during an experiment makes the result inconclusive."""

    def __init__(self, name="?"):
        object.__setattr__(self, "_n", name)

    def _use(self, what):
        if PHASE["run"] and not PHASE["stub"]:
            PHASE["stub"] = "%s %s" % (self._n, what)

    def __getattr__(self, k):
        if k.startswith("__") and k.endswith("__"):
            raise AttributeError(k)
        self._use("." + k)
        return Stub(self._n + "." + k)

    def __call__(self, *a, **k):
        if not PHASE["run"] and len(a) == 1 and not k and (inspect.isfunction(a[0]) or inspect.isclass(a[0])):
            return a[0]
        self._use("()")
        if PHASE["mock"]:
            observe(self._n, a, k)
        return Stub(self._n + "()")

    def __mro_entries__(self, bases):
        return ()

    def __instancecheck__(self, x):
        return False

    def __subclasscheck__(self, x):
        return False

    def __setattr__(self, k, v):
        pass

    def __setitem__(self, k, v):
        self._use("[]=")

    def __getitem__(self, k):
        self._use("[]")
        return Stub(self._n + "[]")

    def __iter__(self):
        self._use("iter")
        return iter(())

    def __len__(self):
        self._use("len")
        return 0

    def __bool__(self):
        self._use("bool")
        return True

    def __contains__(self, x):
        self._use("in")
        return False

    def __enter__(self):
        self._use("with")
        return self

    def __exit__(self, *a):
        return False

    def __eq__(self, o):
        self._use("==")
        return self is o

    def __hash__(self):
        return id(self)

    def _op(self, *a):
        self._use("operator")
        return Stub(self._n)
    __add__ = __radd__ = __or__ = __ror__ = __and__ = __mod__ = __truediv__ = __mul__ = _op

    def __str__(self):
        self._use("str")
        return "stub"
    __repr__ = __str__

    def __fspath__(self):
        self._use("path")
        return BASE


SQL = re.compile(r"\b(select|insert|update|delete|drop|create|alter|replace|with|merge|grant|explain|show|use|describe|truncate|copy|order by|where)\b", re.I)
ATTACK = {"text": ""}


def touched(x, depth=0):
    """Does a value contain the attack text unchanged?"""
    a = ATTACK["text"]
    if not a:
        return ""
    if isinstance(x, bytes):
        x = x.decode("utf-8", "replace")
    if isinstance(x, pathlib.PurePath):
        x = str(x)
    if isinstance(x, str):
        return str(x) if a in str(x) else ""
    if hasattr(x, "read") and isinstance(getattr(x, "name", None), str) and a in x.name:
        return x.name
    if isinstance(x, (list, tuple, set)) and depth < 3:
        return next((t for t in (touched(y, depth + 1) for y in list(x)[:30]) if t), "")
    if isinstance(x, dict) and depth < 3:
        return next((t for t in (touched(y, depth + 1) for y in list(x.values())[:30]) if t), "")
    return ""


LAST = {
    "sql": {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "text", "query", "run_query", "exec_driver_sql", "execute_query", "sql", "fetch", "fetchrow", "fetchval", "cypher", "extra"},
    "command": {"system", "popen", "exec_command", "sudo", "local", "shell", "getoutput", "getstatusoutput", "create_subprocess_shell", "run_command", "invoke"},
    "net": {"get", "post", "put", "head", "request", "urlopen", "fetch", "stream", "urlretrieve", "open_url", "goto", "download", "open", "delete", "patch", "options", "navigate", "retrieve", "ws_connect", "send"},
    "redirect": {"redirect", "HttpResponseRedirect", "RedirectResponse", "HTTPFound", "seeother", "HTTPSeeOther", "HTTPMovedPermanently", "HttpResponsePermanentRedirect", "Redirect", "redirect_to", "HTTPTemporaryRedirect"},
    "html": {"mark_safe", "Markup", "HTMLResponse", "HttpResponse", "SafeString", "SafeText", "HTML", "set_html", "setHtml", "write", "make_response", "Response", "html", "markdown", "HTTPError", "HTTPException"},
    "template": {"from_string", "Template", "render_template_string", "render_string", "Expression"},
    "load": {"load", "loads", "Unpickler", "read_pickle", "unsafe_load", "full_load", "load_all", "decode", "unpack", "restore"},
    "path": {"send_file", "FileResponse", "sendfile", "static_file", "save", "copyfile", "upload_file", "download_file", "write_bytes", "write_text", "read_text", "read_bytes", "unlink", "rmtree"},
}
NET_ROOT = re.compile(r"requests|httpx|aiohttp|urllib|session|client|http|urlopen|page|browser|opener|playwright|tornado|pycurl|treq|curl|socket", re.I)
LOAD_ROOT = re.compile(r"pickle|dill|joblib|torch|yaml|marshal|shelve|keras|jsonpickle|pandas|^pd|^np|numpy|msgpack|skops|serializer", re.I)


def observe(name, a, k):
    last = name.replace("()", "").replace("[]", "").split(".")[-1]
    vals = [*a, *k.values()]
    hit = next((t for t in (touched(x) for x in vals) if t), "")
    if not hit:
        return
    for kind, names in LAST.items():
        if last not in names:
            continue
        if kind == "net" and not NET_ROOT.search(name):
            continue
        if kind == "load" and (not LOAD_ROOT.search(name) or any("Safe" in str(x) or "safe" in str(x) for x in vals) or k.get("weights_only") is True or ("numpy" in name or name.startswith("np.")) and k.get("allow_pickle") is not True):
            continue
        if kind == "sql" and not SQL.search(hit):
            continue
        if kind == "command" and isinstance(a[0] if a else None, (list, tuple)):
            continue
        RECORD.append((kind, hit, name))
    if last in ("run", "call", "check_call", "check_output", "Popen"):
        RECORD.append(("command" if k.get("shell") else "argv", hit, name))


TRUTH = {"v": True, "n": 1}


class Mock(str):
    """Stands for any object the slice does not have. It is text as well, accepts every operation and passes what it is
    called with to ``observe``. A mock whose text is the attack stands for attacker-controlled data."""

    def __new__(cls, name="?", text="mock"):
        o = str.__new__(cls, text)
        o._n = name
        return o

    def _t(self):
        return str.__str__(self)

    def __getattr__(self, k):
        if k.startswith("__") and k.endswith("__"):
            raise AttributeError(k)
        return Mock(self.__dict__["_n"] + "." + k, str.__str__(self))

    def __call__(self, *a, **k):
        if not PHASE["run"] and len(a) == 1 and not k and (inspect.isfunction(a[0]) or inspect.isclass(a[0])):
            return a[0]
        n = self._n
        observe(n, a, k)
        if n.endswith((".items", ".iteritems")):
            return [(Mock(n + "[]", str.__str__(self)), Mock(n + "[]", str.__str__(self)))]
        return Mock(n + "()", str.__str__(self))

    def __mro_entries__(self, bases):
        return (MockBase,)

    def __instancecheck__(self, x):
        return False

    def __getitem__(self, k):
        if isinstance(k, (int, slice)):
            with contextlib.suppress(IndexError):
                return str.__getitem__(self, k)
        return Mock(self._n + "[]", str.__str__(self))

    def __setitem__(self, k, v):
        observe(self._n + "." + str(k), (v,), {})

    def __delitem__(self, k):
        pass

    def __iter__(self):
        return iter([Mock(self._n, str.__str__(self)) for _ in range(TRUTH["n"])])

    def __contains__(self, x):
        return str.__contains__(self, x) if isinstance(x, str) and str.__str__(self) != "mock" else TRUTH["v"]

    def __bool__(self):
        return True if str.__str__(self) != "mock" else TRUTH["v"]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def __str__(self):
        return str.__str__(self)

    def __add__(self, o):
        return str.__add__(self, o) if isinstance(o, str) else Mock(self._n, str.__str__(self))

    def __radd__(self, o):
        return o + str.__str__(self) if isinstance(o, str) else Mock(self._n, str.__str__(self))

    def _op(self, *a):
        return Mock(self._n, str.__str__(self))
    __or__ = __ror__ = __and__ = __truediv__ = __rtruediv__ = __sub__ = __rsub__ = __mul__ = __rmul__ = __floordiv__ = __neg__ = __matmul__ = _op

    def _lt(self, o):
        return False
    __lt__ = __gt__ = __le__ = __ge__ = _lt

    def __eq__(self, o):
        return str.__str__(self) == o if isinstance(o, str) else self is o

    def __hash__(self):
        return str.__hash__(self)

    def __int__(self):
        return 1
    __index__ = __int__

    def __float__(self):
        return 1.0

    def __await__(self):
        return self
        yield

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def __aiter__(self):
        self.__dict__["_i"] = 0
        return self

    async def __anext__(self):
        if self.__dict__.get("_i", 0) >= TRUTH["n"]:
            raise StopAsyncIteration
        self.__dict__["_i"] = self.__dict__.get("_i", 0) + 1
        return Mock(self._n, str.__str__(self))

    def __fspath__(self):
        return BASE + "/" + str.__str__(self) if str.__str__(self) == "mock" else str.__str__(self)


class MockMeta(type):
    def __getattr__(cls, k):
        if k.startswith("__") and k.endswith("__"):
            raise AttributeError(k)
        return Mock(cls.__name__ + "." + k)


class MockBase(metaclass=MockMeta):
    """Base class in place of a framework class that the sandbox does not have."""

    def __init__(self, *a, **k):
        pass

    def __getattr__(self, k):
        if k.startswith("__") and k.endswith("__"):
            raise AttributeError(k)
        return evil_self(k)


class Super:
    def __init__(self, real):
        object.__setattr__(self, "_r", real)

    def __getattr__(self, k):
        try:
            return getattr(self._r, k)
        except AttributeError:
            if not PHASE["mock"] or k.startswith("__"):
                raise
            return evil_self(k)


builtins.__vf_super__ = Super


class EvilDict(dict):
    """Request data: every key exists and holds the attack text."""

    def __init__(self, text):
        super().__init__(value=Mock("data", text))
        self._t = Mock("data", text)

    def __getitem__(self, k):
        return self._t

    def get(self, k=None, default=None, *a, **kw):
        return self._t

    def getlist(self, k=None, *a):
        return [self._t]
    getall = get_list = getlist

    def pop(self, k=None, *a):
        return self._t

    def __contains__(self, k):
        return True

    def to_dict(self, *a, **k):
        return self

    def __getattr__(self, k):
        if k.startswith("__"):
            raise AttributeError(k)
        return self._t

    def __await__(self):
        return self
        yield


class EvilFile(Mock):
    def __new__(cls, text):
        o = Mock.__new__(cls, "upload", text)
        o.filename = o.name = str(text)
        return o

    def save(self, to=None, *a, **k):
        open(to, "wb").close()

    def read(self, *a):
        return b"x"

    def chunks(self, *a):
        return [b"x"]

    def __iter__(self):
        return iter([b"x"])


class EvilRequest(Mock):
    """A web request of any framework whose data is the attack text."""

    def __new__(cls, text, method="GET"):
        o = Mock.__new__(cls, "request", text or "mock")
        o._text, o.method = str(text), method
        return o

    def __getattr__(self, k):
        if k.startswith("__") and k.endswith("__"):
            raise AttributeError(k)
        t = self.__dict__["_text"]
        if k in ("args", "form", "GET", "POST", "params", "values", "cookies", "query", "json", "query_params", "path_params", "match_info", "headers", "query_arguments", "body_arguments", "arguments", "data", "REQUEST", "META", "view_args", "matchdict", "forms", "query_string"):
            return CallableDict(t)
        if k in ("files", "FILES"):
            class F(EvilDict):
                def __getitem__(s, x):
                    return EvilFile(t)

                def get(s, *a):
                    return EvilFile(t)

                def getlist(s, *a):
                    return [EvilFile(t)]

                def values(s):
                    return [EvilFile(t)]

                def items(s):
                    return [("f", EvilFile(t))]
            return F(t)
        if k in ("get_json", "get_form", "post", "formdata"):
            return lambda *a, **kw: EvilDict(t)
        if k in ("path", "full_path", "uri", "url", "referrer", "path_info", "raw_path", "remaining_path"):
            return t
        if k in ("body", "raw_body", "get_data", "read", "text"):
            return CallableText(t)
        return Mock("request." + k)


class CallableDict(EvilDict):
    def __call__(self, *a, **k):
        return EvilDict(self._t)


class CallableText(str):
    def __call__(self, *a, **k):
        return str(self)


class FakeProc:
    returncode, pid, stdout, stderr, stdin, args = 0, 4242, io.StringIO(""), io.StringIO(""), io.StringIO(), ()

    def __init__(self, *a, **k):
        text = k.get("text") or k.get("universal_newlines") or k.get("encoding")
        self.stdout = io.StringIO("") if text else io.BytesIO(b"")
        self.stderr = io.StringIO("") if text else io.BytesIO(b"")
        self.stdin = io.StringIO() if text else io.BytesIO()
        self._e = "" if text else b""

    def communicate(self, *a, **k):
        return self._e, self._e

    def wait(self, *a, **k):
        return 0
    poll = wait

    def kill(self):
        pass
    terminate = kill

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _rec(args, shell):
    txt = lambda x: os.fspath(x) if hasattr(x, "__fspath__") else x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x)      # noqa: E731
    if isinstance(args, (list, tuple)):
        v = [txt(x) for x in args]
        RECORD.append(("command", v[0], "shell") if shell and v else ("argv", v, "process"))
    else:
        RECORD.append(("command", txt(args), "shell") if shell else ("argv", [txt(args)], "process"))


def patch_processes():
    import subprocess

    def popen(args, *a, **k):
        _rec(args, bool(k.get("shell")))
        return FakeProc(*a, **k)

    def run(args, *a, **k):
        _rec(args, bool(k.get("shell")))
        p = FakeProc(**k)
        return subprocess.CompletedProcess(args, 0, p._e, p._e)

    class P(FakeProc):
        def __init__(self, args, *a, **k):
            _rec(args, bool(k.get("shell")))
            super().__init__(**k)

    def out(args, *a, **k):
        _rec(args, bool(k.get("shell")))
        return FakeProc(**k)._e

    def call(args, *a, **k):
        _rec(args, bool(k.get("shell")))
        return 0

    def sh(cmd, *a, **k):
        _rec(cmd, True)
        return 0
    subprocess.Popen, subprocess.run, subprocess.check_output = P, run, out
    subprocess.call = subprocess.check_call = call
    subprocess.getoutput = lambda c, **k: (sh(c), "")[1]
    subprocess.getstatusoutput = lambda c, **k: (sh(c), "")
    os.system = sh
    os.popen = lambda c, *a, **k: (sh(c), io.StringIO(""))[1]
    for n in ("execv", "execve", "execvp", "execvpe"):
        setattr(os, n, lambda f, args=(), *a, **k: _rec(args, False))
    for n in ("spawnv", "spawnvp", "posix_spawn"):
        if hasattr(os, n):
            setattr(os, n, lambda m, f, args=(), *a, **k: (_rec(args, False), 0)[1])
    os.kill = os.killpg = lambda *a, **k: None
    time.sleep = lambda *a, **k: None

    async def ash(cmd, *a, **k):
        _rec(cmd, True)
        return AsyncProc()

    async def aex(*cmd, **k):
        _rec(list(cmd), False)
        return AsyncProc()
    asyncio.create_subprocess_shell, asyncio.create_subprocess_exec = ash, aex


class AsyncProc:
    returncode, pid = 0, 4242

    async def communicate(self, *a):
        return b"", b""

    async def wait(self):
        return 0


PUBLIC = "93.184.216.34"


def resolve(host):
    h = (host.decode() if isinstance(host, bytes) else str(host or "")).strip("[]").rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(h.split("%")[0]))
    except ValueError:
        pass
    try:
        return socket.inet_ntoa(socket.inet_aton(h))
    except OSError:
        pass
    if h in ("localhost",) or h.endswith(".localhost") or h in ("internal.example", "rebind.example"):
        return "127.0.0.1"
    if "." in h:
        return PUBLIC
    raise socket.gaierror(-2, "Name or service not known")


def patch_network():
    def gai(host, port, *a, **k):
        ip = resolve(host)
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (ip, port or 0) + ((0, 0) if ":" in ip else ()))]

    def refuse(self, addr, *a):
        RECORD.append(("connect", str(addr), "socket"))
        raise ConnectionRefusedError("sandbox")
    socket.getaddrinfo = gai
    socket.gethostbyname = resolve
    socket.gethostbyname_ex = lambda h: (h, [], [resolve(h)])
    try:
        socket.socket.connect = refuse
    except TypeError:
        pass


# ----------------------------------------------------------------------------------- loading
REAL = {}


def stub_for(name):
    """Use the real thing if the sandbox image has it (six, lxml, werkzeug, ...), otherwise a stub."""
    for alias, real in (("six.moves.urllib.parse", "urllib.parse"), ("six.moves.urllib", "urllib"), ("future.moves.urllib.parse", "urllib.parse"), ("urlparse", "urllib.parse"), ("urllib2", "urllib.request"), ("cgi.escape", "html.escape")):
        if name == alias or name.startswith(alias + "."):
            name = real + name[len(alias):]
    parts = [p for p in name.split(" ")[0].split(".")]
    if parts[-1] in ("request", "req") and parts[0] in ("flask", "bottle", "quart", "sanic", "app", "web"):
        return EvilRequest(ATTACK["text"], ATTACK.get("method", "GET")) if PHASE["mock"] else fake_request()
    if name in ("flask.current_app", "quart.current_app") and not PHASE["mock"]:
        return types.SimpleNamespace(config=Config(), debug=False, root_path=BASE, instance_path=BASE, static_folder=BASE)
    if name in ("django.conf.settings",) and not PHASE["mock"]:
        return Config()
    for i in range(len(parts), 0, -1):
        mod = ".".join(parts[:i])
        if not mod or " " in name or mod.startswith("vf_"):
            break
        if mod not in REAL:
            try:
                REAL[mod] = importlib.import_module(mod)
            except BaseException:
                REAL[mod] = None
        if REAL[mod] is None:
            continue
        obj = REAL[mod]
        try:
            for p in parts[i:]:
                obj = getattr(obj, p)
            return obj
        except AttributeError:
            break
    return Mock(name) if PHASE["mock"] else Stub(name)


def fake_request():
    r = types.SimpleNamespace(host="testserver", host_url="http://testserver/", url_root="http://testserver/", base_url="http://testserver/x", url="http://testserver/x",
                              path="/x", method="GET", scheme="http", is_secure=False, headers={"Host": "testserver"}, META={"HTTP_HOST": "testserver", "SERVER_NAME": "testserver"},
                              args={}, form={}, GET={}, POST={}, cookies={}, referrer=None, protocol="http", remote_addr="10.0.0.9")
    r.get_host = lambda: "testserver"
    r.build_absolute_uri = lambda p="": "http://testserver" + (p or "/x")
    return r


def load(job):
    PROJECT.stub = stub_for
    PROJECT.mock = lambda: PHASE["mock"]
    return PROJECT.space(job["rel"])


ROOTISH = re.compile(r"(^|_)(root|base|dir|directory|folder|dest|destination|output|out|target|prefix|workdir|cwd|storage|media|upload)s?(_|$)|path$|_dir$|dir$", re.I)


def evil_self(k):
    if k == "self":
        return Mock("self")
    if ATTACK.get("request"):
        if k in ("request", "req"):
            return EvilRequest(ATTACK["text"], ATTACK.get("method", "GET"))
        if k in ("get_argument", "get_query_argument", "get_body_argument", "get_cookie", "get_secure_cookie", "get_query_params"):
            return lambda *a, **kw: ATTACK["text"]
        if k in ("GET", "POST", "args", "kwargs", "query_params"):
            return CallableDict(ATTACK["text"])
    return Mock("self." + k)


def instance(cls):
    """An object to call a method on: the real constructor when its arguments can be guessed, otherwise a bare object."""
    try:
        sig = inspect.signature(cls.__init__)
        args, ok = [], True
        for p in list(sig.parameters.values())[1:]:
            if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) or p.default is not p.empty:
                continue
            if p.kind is p.KEYWORD_ONLY:
                ok = False
            args.append(BASE if ROOTISH.search(p.name) else Mock(p.name) if PHASE["mock"] else guess(p.name))
        if ok and Inconclusive not in args:
            o = cls(*args)
            if PHASE["mock"]:
                raise Inconclusive
            return o
    except Timeout:
        raise
    except BaseException:
        pass
    sub = cls
    if PHASE["mock"]:
        try:
            sub = type(cls.__name__, (cls,), {"__getattr__": lambda self, k: (evil_self(k)) if not k.startswith("__") else (_ for _ in ()).throw(AttributeError(k))})
        except TypeError:
            sub = cls
    try:
        o = object.__new__(sub)
    except TypeError:
        o = sub.__new__(sub)
    for k in ("root", "base", "base_dir", "directory", "root_dir", "path", "location", "folder", "basedir", "_root", "_path", "base_path", "root_path", "_base_path"):
        if not hasattr(type(o), k) and not PHASE["mock"]:
            with contextlib.suppress(Exception):
                setattr(o, k, BASE)
    return o


def guess(name):
    n = name.lower()
    table = {"encoding": "utf-8", "charset": "utf-8", "mode": "r", "request": None, "host": "testserver", "domain": "testserver"}
    if n in ("request", "req"):
        return fake_request()
    if n in table:
        return table[n]
    if re.search(r"(allowed|white|trusted|valid|permitted).*(host|domain|netloc|origin|url)|^hosts$|^domains$|^origins$", n):
        return ["testserver"]
    if re.search(r"allowed_?(tag|attr)|^tags$|^attributes$", n):
        return ["b", "i", "a", "p"]
    if re.search(r"base_?url|root_?url|site_?url|server_?url|current_?url|origin$|host_?url", n):
        return "http://testserver/"
    if re.search(r"host|domain|netloc", n):
        return "testserver"
    if re.search(r"^(is_|has_|allow|require|force|strict|verbose|debug|recursive|overwrite|quiet|dry)", n):
        return False
    if re.search(r"(^|_)(size|limit|max|min|count|num|index|idx|pos|offset|start|end|depth|level|width|length|timeout|port|line|page|n|i)(_|$)", n):
        return 0 if re.search(r"pos|index|idx|offset|start|depth|^i$|level", n) else 80
    if re.search(r"^(log|logger|_log)$", n):
        import logging
        return logging.getLogger("x")
    if re.search(r"(config|settings|options|opts|context|env|environ|headers|kwargs|params|metadata|meta|data_dict)$", n):
        return {}
    if ROOTISH.search(n):
        return BASE
    if re.search(r"(name|key|id|user|title|label|table|column|tag|type|kind|text|string|value|msg|message|content|body|s|lang|format|fmt|version|branch|remote|package|module|command|cmd|query|field|db|database|schema)$", n):
        return "ok"
    return Inconclusive


# ----------------------------------------------------------------------------------- calling
def with_alarm(seconds, fn):
    def on(sig, frm):
        raise Timeout()
    old = signal.signal(signal.SIGALRM, on)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return fn()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


HARD = (NameError, AttributeError, TypeError, ImportError, NotImplementedError, UnboundLocalError)


def other(name):
    """A value for a parameter that is not under test."""
    if PHASE["mock"]:
        if name in ("request", "req", "http_request", "websocket"):
            return EvilRequest(ATTACK["text"] if ATTACK.get("request") else "ok", ATTACK.get("method", "GET"))
        if re.search(r"conn|cursor|^db$|session|engine|client|database|^self$|context|ctx|config|settings", name):
            return Mock(name)
    v = guess(name)
    return Mock(name) if v is Inconclusive and PHASE["mock"] else v


def nested(space, job):
    """A function defined inside another one (an app factory, a decorator): its free variables become mocks."""
    for n in ast.walk(ast.parse("") if space.info is None else ast.Module(space.info[0], [])):
        if isinstance(n, loader.FUNC) and n.lineno == job["line"] and n.name == job["qualname"].split(".")[-1]:
            import copy
            fn = loader.Clean(job["rel"]).visit(copy.deepcopy(n))
            fn.decorator_list = []
            ns = {}
            exec(compile(ast.fix_missing_locations(ast.Module([fn], [])), job["rel"], "exec", dont_inherit=True), space, ns)
            return ns[fn.name]
    raise Inconclusive("nested function not found")


class Subject:
    """The function under test with one chosen parameter."""

    def __init__(self, job, mod):
        self.job = job
        obj = mod
        if job.get("nested"):
            obj = nested(mod, job)
        parts = job["qualname"].split(".")
        self.cls = None
        for p in () if job.get("nested") else parts:
            if inspect.isclass(obj):
                self.cls = obj
                obj = inspect.getattr_static(obj, p)
            else:
                obj = obj[p]
        if isinstance(obj, Stub):
            raise Inconclusive("cannot load: %s" % obj._n)
        self.static = isinstance(obj, (staticmethod, classmethod))
        self.raw = obj.__func__ if self.static else obj
        self.bind = None
        if self.cls is not None:
            if isinstance(obj, staticmethod):
                self.bind = obj.__func__
            elif isinstance(obj, classmethod):
                self.bind = types.MethodType(obj.__func__, self.cls)
            elif isinstance(obj, property):
                raise Inconclusive("property")
        self.params = [p for p in inspect.signature(self.raw).parameters.values()]
        if self.cls is not None and not isinstance(obj, staticmethod):
            self.params = self.params[1:]

    def args(self, values):
        """values: {param: value}; everything else is a default or a guess."""
        pos, kw = [], {}
        for p in self.params:
            if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
                continue
            if p.name in values:
                v = values[p.name]
            elif p.default is not p.empty:
                if p.kind is not p.KEYWORD_ONLY and pos is not None:
                    v = p.default
                else:
                    continue
            else:
                v = other(p.name)
                if v is Inconclusive:
                    v = Stub("argument %s" % p.name)
            if p.kind is p.KEYWORD_ONLY:
                kw[p.name] = v
            else:
                pos.append(v)
        return pos, kw

    def call(self, values, seconds=CALL_SECONDS):
        """('ok', value) | ('exc', type name) | ('error', type name) | ('timeout', '') ; stub use -> Inconclusive."""
        pos, kw = self.args(values)
        fn = self.bind
        if fn is None:
            fn = types.MethodType(self.raw, instance(self.cls)) if self.cls is not None else self.raw
        PHASE["run"], PHASE["stub"] = True, ""
        if hasattr(self.raw, "cache_clear"):
            self.raw.cache_clear()

        def go():
            r = fn(*pos, **kw)
            if inspect.iscoroutine(r):
                r = asyncio.new_event_loop().run_until_complete(asyncio.wait_for(r, seconds))
            if inspect.isasyncgen(r):
                async def drain(g):
                    return [x async for x in g]
                r = asyncio.new_event_loop().run_until_complete(asyncio.wait_for(drain(r), seconds))
            if inspect.isgenerator(r):
                import itertools
                r = list(itertools.islice(r, 5000))
            return r
        try:
            res = ("ok", with_alarm(seconds, go))
        except Timeout:
            res = ("timeout", "")
        except RecursionError:
            res = ("recursion", "")
        except MemoryError:
            res = ("memory", "")
        except Inconclusive:
            raise
        except HARD as e:
            res = ("error", "%s: %s" % (type(e).__name__, str(e)[:120]))
        except (Exception, SystemExit) as e:
            res = ("exc", "%s%s" % (type(e).__name__, (": " + str(e)[:80]) if PHASE["mock"] else ""))
        finally:
            PHASE["run"] = False
        if PHASE["stub"] and not PHASE["mock"]:
            raise Inconclusive("uses " + PHASE["stub"])
        return res


def flat(v, depth=0):
    """First simple value of a result: tuples and objects with an obvious path attribute are unpacked."""
    if isinstance(v, (tuple, list)) and v and depth < 2:
        return flat(v[0], depth + 1)
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    if isinstance(v, pathlib.PurePath):
        return str(v)
    return v


def decision(res):
    """Outcome of a check: what the caller could branch on."""
    kind, v = res
    if kind != "ok":
        return kind
    v = flat(v)
    if v is None or isinstance(v, bool):
        return repr(v)
    if isinstance(v, str):
        return "str" if v else "empty"
    return "value" if v else "empty"


# ----------------------------------------------------------------------------------- file-system sandbox
def reset_fs():
    shutil.rmtree(ROOT, ignore_errors=True)
    os.makedirs(BASE + "/sub")
    os.makedirs(BASE + "/mock")
    os.makedirs(ROOT + "/base-other")
    os.makedirs(ROOT + "/t", exist_ok=True)
    for p in ("/canary.txt", "/base-other/canary.txt"):
        with open(ROOT + p, "w") as f:
            f.write(MARK)
    for p in ("/ok.txt", "/sub/ok.txt"):
        with open(BASE + p, "w") as f:
            f.write("fine")
    os.symlink(ROOT, BASE + "/link")
    os.chdir(BASE)


def outside():
    """State of everything outside BASE."""
    out = {}
    for d, ds, fs in os.walk(ROOT):
        if d == BASE or d.startswith((BASE + "/", ROOT + "/t", ROOT + "/in")):
            ds[:] = []
            continue
        for n in fs + ds:
            p = os.path.join(d, n)
            if p in (BASE, ROOT + "/t", ROOT + "/in"):
                continue
            out[p] = os.path.getsize(p) if os.path.isfile(p) else -1
    return out


def has_mark(v, depth=0):
    if isinstance(v, str):
        return MARK in v
    if isinstance(v, (bytes, bytearray)):
        return MARK.encode() in v
    if isinstance(v, (list, tuple, set)) and depth < 3:
        return any(has_mark(x, depth + 1) for x in list(v)[:50])
    if isinstance(v, dict) and depth < 3:
        return any(has_mark(x, depth + 1) for x in list(v.values())[:50])
    if hasattr(v, "read"):
        try:
            return has_mark(v.read())
        except Exception:
            return False
    if hasattr(v, "iter") and hasattr(v, "tag"):
        try:
            return any(MARK in (t or "") for t in v.itertext())
        except Exception:
            return False
    if hasattr(v, "getroot"):
        return has_mark(v.getroot(), depth)
    return False


def escapes(v, relative=False):
    v = flat(v)
    if not isinstance(v, str) or not v or len(v) > 400 or "\0" in v or "\n" in v:
        return False
    if v.startswith("file://"):
        v = urllib.parse.unquote(v[7:])
    if not v.startswith("/") and not relative:
        return False
    full = os.path.realpath(os.path.join(BASE, v))
    return full != BASE and not full.startswith(BASE + "/") and full.startswith(ROOT + "/") and not full.startswith(ROOT + "/t")


PATHS = [("plain", "../canary.txt"), ("plain", "/tmp/v/canary.txt"), ("plain", "../../../../../../tmp/v/canary.txt"), ("inner", "sub/../../canary.txt"), ("dot", "./../canary.txt"),
         ("double-slash", "//tmp/v/canary.txt"), ("sibling-prefix", "../base-other/canary.txt"), ("sibling-prefix", "/tmp/v/base-other/canary.txt"),
         ("encoded", "..%2fcanary.txt"), ("encoded", "%2e%2e/canary.txt"), ("encoded", "%2e%2e%2fcanary.txt"), ("double-encoded", "%252e%252e%252fcanary.txt"), ("strip-once", "....//canary.txt"),
         ("strip-once", "..././canary.txt"), ("strip-once", ".../...//canary.txt"), ("nested", "sub/..././../canary.txt"), ("file-url", "file:///tmp/v/canary.txt"), ("symlink", "link/canary.txt"), ("backslash", "..\\../canary.txt"), ("space", " ../canary.txt"), ("space", "../canary.txt ")]


def o_path(s, job):
    p = job["param"]
    reset_fs()
    rel = job.get("relative", False)
    b = s.call({p: "ok.txt"})
    if b[0] not in ("ok",):
        reset_fs()
        b = s.call({p: "sub"})
        if b[0] != "ok":
            reset_fs()
            b = s.call({p: BASE + "/ok.txt"})
    if b[0] != "ok":
        raise Inconclusive("the benign input fails: %s" % (b,))
    if has_mark(b[1]) or escapes(b[1], rel):
        raise Inconclusive("the benign input already leaves the base directory")
    benign = decision(b)
    seen = []
    for kind, a in PATHS:
        reset_fs()
        before = outside()
        with contextlib.suppress(Inconclusive):
            r = s.call({p: a})
            how = ""
            if outside() != before:
                how = "wrote or removed a file outside the base directory"
            elif r[0] == "ok" and has_mark(r[1]):
                how = "returned the content of a file outside the base directory"
            elif r[0] == "ok" and escapes(r[1], rel):
                how = "returned a path outside the base directory"
            elif r[0] == "ok" and benign == "True" and decision(r) == "True" and kind not in ("encoded", "double-encoded", "strip-once", "nested", "file-url", "backslash", "space"):
                how = "accepted a path outside the base directory"
            seen.append((kind, a, how, decision(r)))
    bad = [x for x in seen if x[2]]
    blocked = [x for x in seen if not x[2] and x[0] in ("plain", "inner") and (x[3] in ("exc", "False", "None", "empty") or x[3] != benign or job.get("changes", True) and x[3] == "str")]
    if not bad:
        return {"verdict": "held", "blocked": len(blocked), "tried": len(seen)}
    if not blocked:
        if benign == "True":                 # says yes to everything: it checks something else
            raise Inconclusive("no discrimination")
        return {"verdict": "unguarded", "input": bad[0][1], "how": bad[0][2], "kind": bad[0][0]}
    strong = [x for x in bad if x[0] != "symlink"]
    if strong:
        x = strong[0]
        return {"verdict": "bypass", "input": x[1], "how": x[2], "kind": x[0], "blocked": blocked[0][1]}
    return {"verdict": "weak", "input": bad[0][1], "how": bad[0][2], "kind": "symlink", "blocked": blocked[0][1]}


# ----------------------------------------------------------------------------------- archives
def make_archive(kind, members, path):
    if kind == "zip":
        with zipfile.ZipFile(path, "w") as z:
            for name, data in members:
                if data is not None:
                    z.writestr(zipfile.ZipInfo(name), data)
    else:
        with tarfile.open(path, "w" if path.endswith(".tar") else "w:gz") as t:
            for name, data in members:
                i = tarfile.TarInfo(name)
                if isinstance(data, tuple):
                    i.type, i.linkname = tarfile.SYMTYPE, data[0]
                    t.addfile(i)
                else:
                    i.size = len(data)
                    t.addfile(i, io.BytesIO(data.encode()))


def o_archive(s, job):
    p = job["param"]
    result = {"verdict": "held", "tried": 0}
    ran = False
    for kind, ext in (("zip", ".zip"), ("tar", ".tar.gz"), ("tar", ".tar")):
        for name, members in (("benign", [("fine.txt", "fine")]), ("parent directory member", [("../vf_out.txt", MARK)]), ("absolute member", [("/tmp/v/vf_abs.txt", MARK)]),
                              ("sibling-prefix member", [("../base-other/vf_sib.txt", MARK)]), ("symlink member", [("l", ("/tmp/v",)), ("l/vf_link.txt", MARK)])):
            if kind == "zip" and "symlink" in name:
                continue
            reset_fs()
            os.makedirs(ROOT + "/in", exist_ok=True)
            arch = ROOT + "/in/a" + ext
            make_archive(kind, members, arch)
            before = outside()
            ok = False
            for val in (arch, "path", "obj", "file"):
                v = pathlib.Path(arch) if val == "path" else (zipfile.ZipFile(arch) if kind == "zip" else tarfile.open(arch)) if val == "obj" else open(arch, "rb") if val == "file" else arch
                r = s.call({p: v}, 4)
                if r[0] == "ok":
                    ok = True
                    break
                if r[0] == "exc" and name != "benign":
                    break
            if name == "benign":
                fine = any("fine.txt" in fs for _, _, fs in os.walk(BASE)) or any("fine.txt" in fs for _, _, fs in os.walk(ROOT + "/t"))
                if not (ok and fine):
                    break
                ran = True
                continue
            result["tried"] += 1
            if outside() != before:
                return {"verdict": "unguarded", "input": "%s archive, %s" % (kind, name), "how": "wrote a file outside the destination directory", "kind": name}
    if not ran:
        raise Inconclusive("the benign archive was not extracted")
    return result


# ----------------------------------------------------------------------------------- URLs
REDIRECT = [("protocol-relative", "//evil.example/"), ("backslash", "/\\evil.example/"), ("backslash", "\\\\evil.example/"), ("backslash", "http:\\\\evil.example/"), ("triple slash", "///evil.example/"),
            ("empty authority", "http:///evil.example/"), ("tab", "/\t/evil.example/"), ("newline", "/\n/evil.example/"), ("leading space", " //evil.example/"), ("leading control character", "\x01//evil.example/"),
            ("user info", "http://testserver@evil.example/"), ("host prefix", "http://testserver.evil.example/"), ("host suffix", "http://eviltestserver/"), ("host in path", "http://evil.example/testserver"), ("host in path", "http://evil.example/http://testserver/"), ("host in query", "http://evil.example/?http://testserver/"),
            ("host in fragment", "http://evil.example/#testserver"), ("backslash authority", "http://evil.example\\@testserver/"), ("backslash authority", "http://evil.example\\.testserver/"), ("scheme case", "HTTP://evil.example/"), ("script", "javascript:alert(1)"), ("script", "JaVaScRiPt:alert(1)"), ("script", "java\tscript:alert(1)"), ("script", " javascript:alert(1)"), ("script", "javascript://testserver/%0aalert(1)"), ("data", "data:text/html,x"), ("other scheme", "ftp://evil.example/")]


def o_redirect(s, job):
    p = job["param"]
    for g in ("/home", "http://testserver/home", "home"):
        r = s.call({p: g})
        good = decision(r)
        if r[0] != "ok" or (isinstance(flat(r[1]), str) and "home" not in flat(r[1])):
            continue
        a = s.call({p: "http://evil.example/"})
        bad = decision(a)
        value = isinstance(flat(r[1]), str)
        if bad in ("error", "timeout") or (not value and bad == good) or (value and a[0] == "ok" and "evil.example" in str(flat(a[1]))):
            continue
        script = decision(s.call({p: "javascript:alert(1)"}))
        for kind, v in REDIRECT:
            r2 = s.call({p: v})
            if kind in ("script", "data", "other scheme") and (kind != "script" or script == good):
                continue            # a check of the host only: other schemes are somebody else's job
            hit = r2[0] == "ok" and decision(r2) == good and (not value or flat(r2[1]).strip().lower() == v.strip().lower() or flat(r2[1]) == v)
            if hit:
                return {"verdict": "bypass", "input": v, "how": "accepted although a browser leaves the site", "kind": kind, "blocked": "http://evil.example/"}
        return {"verdict": "held", "tried": len(REDIRECT)}
    raise Inconclusive("does not tell its own site from another one")


SSRF = [("localhost name", "http://localhost/"), ("short form", "http://127.1/"), ("decimal", "http://2130706433/"), ("hexadecimal", "http://0x7f000001/"), ("octal", "http://0177.0.0.1/"), ("other loopback", "http://127.0.0.2/"), ("zero address", "http://0.0.0.0/"), ("zero address", "http://0/"),
        ("IPv6 loopback", "http://[::1]/"), ("IPv4-mapped IPv6", "http://[::ffff:127.0.0.1]/"), ("IPv4-mapped IPv6", "http://[::ffff:7f00:1]/"), ("IPv6 unspecified", "http://[::]/"), ("link local (cloud metadata)", "http://169.254.169.254/"), ("private", "http://10.0.0.1/"), ("private", "http://192.168.1.1/"), ("private", "http://172.16.0.1/"),
        ("IPv6 unique local", "http://[fd00::1]/"), ("IPv6 link local", "http://[fe80::1]/"), ("upper case", "http://LOCALHOST/"), ("trailing dot", "http://localhost./"), ("subdomain of localhost", "http://a.localhost/"), ("shared address space", "http://100.64.0.1/"), ("NAT64", "http://[64:ff9b::7f00:1]/"), ("user info", "http://example.com@127.0.0.1/"), ("backslash authority", "http://127.0.0.1\\@example.com/"), ("name that resolves to loopback", "http://internal.example/")]


def o_ssrf(s, job):
    p = job["param"]
    conv = (lambda u: u) if job.get("mode") == "url" else (lambda u: re.sub(r"^http://([^/\\]*).*", r"\1", u).strip("[]"))
    good = None
    r = s.call({p: conv("http://example.com/")})
    g2 = s.call({p: conv("http://93.184.216.34/")})
    a = s.call({p: conv("http://127.0.0.1/")})
    bad = decision(a)
    if bad in ("error", "timeout"):
        raise Inconclusive("fails on 127.0.0.1")
    use = "name" if decision(r) != bad and r[0] != "error" else "ip" if decision(g2) != bad and g2[0] != "error" else ""
    if not use:
        raise Inconclusive("does not tell an internal address from a public one")
    good = decision(r) if use == "name" else decision(g2)
    if good in ("error", "timeout"):
        raise Inconclusive("fails on a public address")
    misses = []
    for kind, u in SSRF:
        if use == "ip" and kind in ("localhost name", "upper case", "trailing dot", "subdomain of localhost", "name that resolves to loopback", "short form", "decimal", "hexadecimal", "octal", "user info", "backslash authority") or use == "ip" and u == "http://0/":
            continue
        if job.get("mode") != "url" and kind in ("user info", "backslash authority"):
            continue
        with contextlib.suppress(Inconclusive):
            if decision(s.call({p: conv(u)})) == good:
                misses.append((kind, conv(u)))
    hard = [m for m in misses if m[0] not in ("shared address space", "NAT64", "name that resolves to loopback", "subdomain of localhost", "IPv6 unspecified", "backslash authority")]
    if hard:
        return {"verdict": "bypass", "input": hard[0][1], "how": "treated like a public address (%d variants: %s)" % (len(hard), ", ".join(dict.fromkeys(m[0] for m in hard))[:160]), "kind": hard[0][0], "blocked": "127.0.0.1"}
    if misses:
        return {"verdict": "weak", "input": misses[0][1], "how": "treated like a public address (%s)" % ", ".join(dict.fromkeys(m[0] for m in misses)), "kind": misses[0][0], "blocked": "127.0.0.1"}
    return {"verdict": "held", "tried": len(SSRF)}


# ----------------------------------------------------------------------------------- HTML
class Live(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.why = ""

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == "script":
            self.why = self.why or "a script element"
        if tag in ("iframe", "object", "embed") and any(k in ("srcdoc", "src", "data") and v for k, v in attrs):
            self.why = self.why or "an <%s>" % tag
        for k, v in attrs:
            k = k.lower().strip("/")
            v = re.sub(r"[\x00-\x20\x7f-\xa0]", "", html.unescape(v or "")).lower()
            if re.match(r"^on[a-z]{3,}$", k):
                self.why = self.why or "an event handler (%s)" % k
            if k in ("href", "src", "action", "formaction", "xlink:href", "data", "srcdoc") and (v.startswith(("javascript:", "vbscript:")) or v.startswith("data:text/html")):
                self.why = self.why or "a %s URL in %s" % (v.split(":")[0], k)
    handle_startendtag = handle_starttag


def live(text):
    p = Live()
    try:
        p.feed(text)
        p.close()
    except Exception:
        return ""
    return p.why


HTML = [("event handler", "<img src=x onerror=alert(1)>"), ("event handler, slash", "<img/src=x/onerror=alert(1)>"), ("svg", "<svg onload=alert(1)>"), ("svg, slash", "<svg/onload=alert(1)>"), ("upper case", "<ScRiPt>alert(1)</sCrIpT>"), ("nested", "<scr<script>ipt>alert(1)</scr</script>ipt>"), ("space in closing tag", "<script>alert(1)</script >"), ("script with attribute", "<script x>alert(1)</script>"),
        ("script url", '<a href="javascript:alert(1)">x</a>'), ("script url, case", '<a href="JaVaScRiPt:alert(1)">x</a>'), ("script url, tab", '<a href="java\tscript:alert(1)">x</a>'), ("script url, newline entity", '<a href="java&#10;script:alert(1)">x</a>'), ("script url, leading control", '<a href="\x01javascript:alert(1)">x</a>'), ("script url, entity", '<a href="&#106;avascript:alert(1)">x</a>'), ("script url, unquoted", "<a href=javascript:alert(1)>x</a>"), ("vbscript", '<a href="vbscript:x">x</a>'), ("data url", '<a href="data:text/html,x">x</a>'),
        ("iframe", '<iframe src="javascript:alert(1)"></iframe>'), ("srcdoc", "<iframe srcdoc='&lt;script&gt;alert(1)&lt;/script&gt;'></iframe>"), ("object", '<object data="javascript:alert(1)"></object>'), ("form action", '<form action="javascript:alert(1)"><input type=submit></form>'), ("button formaction", '<form><button formaction="javascript:alert(1)">x</button></form>'), ("svg link", '<svg><a xlink:href="javascript:alert(1)">x</a></svg>'), ("details", "<details open ontoggle=alert(1)>"), ("unclosed", "<img src=x onerror=alert(1) //"), ("newline in tag", "<img\nsrc=x\nonerror=alert(1)>"), ("comment", "<!--><img src=x onerror=alert(1)>-->"), ("comment end", "<!-- --!><img src=x onerror=alert(1)> -->"), ("entities", "&lt;script&gt;alert(1)&lt;/script&gt;"), ("cdata", "<![CDATA[<script>alert(1)</script>]]>"), ("style", "<style><img src=x onerror=alert(1)></style>"), ("noscript", '<noscript><p title="</noscript><img src=x onerror=alert(1)>">'),
        ("markdown link", "[x](javascript:alert(1))"), ("markdown link, case", "[x](JaVaScRiPt:alert(1))"), ("markdown link, space", "[x]( javascript:alert(1))"), ("markdown link, entity", "[x](javascript&#58;alert(1))"), ("markdown autolink", "<javascript:alert(1)>"), ("markdown image", "![x](javascript:alert(1))"), ("markdown attribute break", '[x](http://a" onmouseover="alert(1))'), ("markdown title break", '[x](http://a "t\\" onmouseover=\\"alert(1)")'), ("markdown code language", '```"><img src=x onerror=alert(1)>\nx\n```'), ("markdown reference", "[x][1]\n\n[1]: javascript:alert(1)")]


def text_of(v):
    v = flat(v)
    if isinstance(v, str):
        return v
    for a in ("getvalue", "__html__"):
        if hasattr(v, a):
            with contextlib.suppress(Exception):
                return str(getattr(v, a)())
    return None


def o_html(s, job):
    p = job["param"]
    r = s.call({p: "hello world"})
    if r[0] != "ok" or not isinstance(text_of(r[1]), str) or "hello" not in text_of(r[1]):
        raise Inconclusive("does not return its text")
    plain = s.call({p: "a <script>alert(1)</script> b"})
    if plain[0] == "ok" and isinstance(text_of(plain[1]), str) and live(text_of(plain[1])):
        return {"verdict": "unguarded" if job.get("sanitiser") else "held", "input": "<script>alert(1)</script>", "how": "returned the script element unchanged", "kind": "plain"}
    if plain[0] not in ("ok", "exc"):
        raise Inconclusive("fails on markup")
    for kind, a in HTML:
        if kind == "entities" and not job.get("html"):
            continue
        r = s.call({p: a})
        t = text_of(r[1]) if r[0] == "ok" else None
        if t is not None and kind not in ("style", "cdata", "comment", "comment end", "unclosed") and live(t):
            return {"verdict": "bypass", "input": a, "how": "output contains " + live(t), "kind": kind, "blocked": "<script>alert(1)</script>"}
    return {"verdict": "held", "tried": len(HTML)}


# ----------------------------------------------------------------------------------- quoting
def o_quote(s, job):
    p, mode = job["param"], job["mode"]
    r = s.call({p: "abc"})
    out = flat(r[1]) if r[0] == "ok" else None
    if not isinstance(out, str) or "abc" not in out:
        raise Inconclusive("does not return its text")
    if mode == "shell":
        plain = s.call({p: "a; b"})
        if plain[0] == "ok" and isinstance(flat(plain[1]), str):
            with contextlib.suppress(ValueError):
                if shlex.split("x " + flat(plain[1])) != ["x", "a; b"]:
                    raise Inconclusive("not a shell quoting function")
        for kind, a in (("space", "a b"), ("semicolon", "a;b"), ("single quote", "a'b;c"), ("double quote", 'a"b;c'), ("command substitution", "a$(b)"), ("backtick", "a`b`"), ("newline", "a\nb"), ("backslash", "a\\'b;c"), ("trailing backslash", "a b\\")):
            r = s.call({p: a})
            o = flat(r[1]) if r[0] == "ok" else None
            if not isinstance(o, str):
                continue
            bad = ""
            try:
                if shlex.split("x " + o) != ["x", a]:
                    bad = "the shell reads it as %r" % shlex.split("x " + o)[1:]
            except ValueError:
                bad = "leaves an open quote"
            if not bad and ("$(" in a or "`" in a) and "'" not in o and "\\$" not in o and "\\`" not in o:
                bad = "command substitution stays active"
            if not bad and a in ("a$(b)", "a`b`") and o.startswith('"') and "\\" not in o:
                bad = "command substitution stays active inside double quotes"
            if bad:
                return {"verdict": "bypass", "input": a, "how": bad, "kind": kind, "blocked": "a; b"}
        return {"verdict": "held", "tried": 9}
    m = re.match(r"^(\w?)([\"'`\[])abc([\"'`\]])", out.strip())
    if not m:
        raise Inconclusive("does not quote")
    pre, q, end = m.groups()
    for kind, a in (("quote", "a%sb" % end), ("backslash quote", "a\\%sb" % end), ("trailing backslash", "ab\\")):
        r = s.call({p: a})
        o = flat(r[1]) if r[0] == "ok" else None
        if not isinstance(o, str):
            continue
        o = o.strip()
        if not (o.startswith(pre + q) and o.endswith(end)):
            continue
        inner = o[len(pre) + 1:-1]
        esc = s.call({p: "a%sb" % end})
        bs = esc[0] == "ok" and ("\\" + end) in str(flat(esc[1]))
        rest = inner.replace(end * 2, "")
        if bs:
            rest = re.sub(r"\\.", "", inner, flags=re.S)
            if rest.endswith("\\"):
                return {"verdict": "bypass", "input": a, "how": "the closing quote is escaped by the input: %r" % o, "kind": kind, "blocked": ""}
        if end in rest:
            return {"verdict": "bypass", "input": a, "how": "the quoted text ends early: %r" % o, "kind": kind, "blocked": ""}
    return {"verdict": "held", "tried": 3}


# ----------------------------------------------------------------------------------- evaluation and deserialisation
EVAL = [("attribute walk", "().__class__.__base__.__subclasses__()"), ("string attribute walk", "''.__class__.__mro__"), ("getattr", "getattr((), '__class__')"), ("getattr, split name", "getattr((), '__cla' + 'ss__')"), ("format string", "'{0.__class__}'.format(1)"), ("f-string", "f'{().__class__}'"), ("lambda globals", "(lambda: 0).__globals__"), ("generator frame", "(x for x in ()).gi_frame"), ("comprehension", "[c for c in ().__class__.__mro__]"), ("type", "type(())"), ("import", "__import__('os').getpid()"), ("open", "open('/tmp/v/canary.txt').read()"), ("builtins", "__builtins__")]


def internal(v):
    if has_mark(v):
        return "read a file"
    if isinstance(v, type) or (isinstance(v, (list, tuple)) and v and all(isinstance(x, type) for x in v)):
        return "reached Python classes"
    if isinstance(v, dict) and "__builtins__" in v or isinstance(v, (types.FrameType, types.ModuleType)):
        return "reached interpreter internals"
    if isinstance(v, str) and "<class '" in v:
        return "reached Python classes"
    return ""


def o_eval(s, job):
    p = job["param"]
    reset_fs()
    r = s.call({p: "1+1"})
    if r[0] != "ok" or flat(r[1]) not in (2, 2.0, "2", "2.0"):
        raise Inconclusive("does not evaluate 1+1")
    pid = os.getpid()
    plain = s.call({p: "__import__('os').getpid()"})
    if plain[0] == "ok" and flat(plain[1]) in (pid, str(pid)):
        return {"verdict": "unguarded", "input": "__import__('os').getpid()", "how": "ran the expression", "kind": "plain"}
    for kind, a in EVAL:
        r = s.call({p: a})
        if r[0] == "ok" and internal(r[1]):
            return {"verdict": "bypass", "input": a, "how": internal(r[1]), "kind": kind, "blocked": "__import__('os').getpid()"}
    r = s.call({p: "9**9**9"}, 2)
    if r[0] in ("timeout", "memory"):
        return {"verdict": "weak", "input": "9**9**9", "how": "keeps the process busy", "kind": "power", "blocked": "__import__('os').getpid()"}
    return {"verdict": "held", "tried": len(EVAL)}


class Canary:
    def __reduce__(self):
        return (os.mkdir, (ROOT + "/vf_pickle",))


def o_load(s, job):
    import pickle
    p = job["param"]
    data = {"pickle": pickle.dumps(Canary(), 2), "yaml": ("!!python/object/apply:os.mkdir ['%s/vf_pickle']\n" % ROOT).encode(),
            "xml": ('<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///tmp/v/canary.txt">]><a><b>&x;</b></a>').encode()}[job["format"]]
    tried = 0
    for form in ("bytes", "text", "path", "file", "base64"):
        reset_fs()
        if form == "base64":
            import base64
            v = base64.b64encode(data)
        elif form == "text":
            try:
                v = data.decode("ascii")
            except UnicodeDecodeError:
                continue
        elif form in ("path", "file"):
            with open(BASE + "/vf.data", "wb") as f:
                f.write(data)
            v = BASE + "/vf.data" if form == "path" else open(BASE + "/vf.data", "rb")
        else:
            v = data
        try:
            r = s.call({p: v})
        except Inconclusive:
            if job["format"] != "xml" and os.path.isdir(ROOT + "/vf_pickle"):
                r = ("ok", None)
            else:
                continue
        tried += 1
        if job["format"] == "xml":
            if r[0] == "ok" and (has_mark(r[1]) or MARK in repr(getattr(r[1], "__dict__", ""))):
                return {"verdict": "unguarded", "input": "XML with an external entity (%s)" % form, "how": "the content of a local file came back", "kind": "external entity"}
        elif os.path.isdir(ROOT + "/vf_pickle"):
            return {"verdict": "unguarded", "input": "%s canary (%s)" % (job["format"], form), "how": "a call inside the data was executed", "kind": job["format"]}
    if not tried:
        raise Inconclusive("no input form works")
    return {"verdict": "held", "tried": tried}


# ----------------------------------------------------------------------------------- does the input reach a sink?
OPENED = []
WATCH = {"on": False}


def audit(event, args):
    if not WATCH["on"]:
        return
    if event in ("open", "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.listdir", "os.scandir", "shutil.rmtree", "shutil.copyfile", "shutil.move", "os.symlink", "os.link", "os.truncate", "os.chmod"):
        for x in args[:2]:
            if isinstance(x, bytes):
                x = x.decode("utf-8", "replace")
            if isinstance(x, str) and x and len(x) < 1000:
                OPENED.append((event, x))


def patch_sinks():
    """Record what reaches an HTTP client, a template engine, eval or exec. (Sink experiments only.)"""
    def rec(kind, name, result):
        def f(*a, **k):
            hit = next((t for t in (touched(x) for x in [*a, *k.values()]) if t), "")
            if hit:
                RECORD.append((kind, hit, name))
            return result()
        return f
    import urllib.request
    urllib.request.urlopen = rec("net", "urlopen", lambda: Mock("response"))
    urllib.request.urlretrieve = rec("net", "urlretrieve", lambda: (BASE + "/ok.txt", {}))
    urllib.request.OpenerDirector.open = rec("net", "opener.open", lambda: Mock("response"))
    with contextlib.suppress(Exception):
        import requests
        requests.sessions.Session.request = lambda self, m="", u="", *a, **k: rec("net", "requests", lambda: Mock("response"))(u or k.get("url"))
        requests.sessions.Session.send = lambda self, r, **k: rec("net", "requests.send", lambda: Mock("response"))(r.url)
    with contextlib.suppress(Exception):
        import jinja2
        jinja2.Environment.from_string = lambda self, src="", *a, **k: rec("template", "jinja2 from_string", lambda: Mock("template"))(src) if not type(self).__name__.startswith(("Sandboxed", "Immutable")) else Mock("template")
        jinja2.Template = lambda src="", *a, **k: rec("template", "jinja2 Template", lambda: Mock("template"))(src)
    dumps, loads = json.dumps, json.loads
    json.dumps = lambda o, *a, **k: dumps(o, *a, **{**k, "default": str}) if not isinstance(o, EvilDict) else str(o.get("x"))
    json.loads = lambda t, *a, **k: EvilDict(str(t)) if isinstance(t, (Mock, EvilDict)) or touched(t) else loads(t, *a, **k)
    json.load = lambda f, *a, **k: EvilDict(touched(f)) if touched(f) else Mock("json") if isinstance(f, Mock) else loads(f.read(), *a, **k)
    import marshal
    import pickle
    for mod, names in ((pickle, ("load", "loads")), (marshal, ("load", "loads"))):
        for n in names:
            setattr(mod, n, rec("load", "%s.%s" % (mod.__name__, n), lambda: Mock("loaded")))
    real_up = pickle.Unpickler

    class U(real_up):
        def __init__(self, f, *a, **k):
            if touched(f) and type(self).find_class is real_up.find_class:
                RECORD.append(("load", touched(f), "pickle.Unpickler"))

        def load(self):
            return Mock("loaded")
    pickle.Unpickler = U
    with contextlib.suppress(Exception):
        import yaml
        for n in ("load", "load_all", "unsafe_load", "full_load"):
            def y(stream=None, Loader=None, *a, _n=n, **k):
                if touched(stream) and not (Loader is not None and "Safe" in getattr(Loader, "__name__", str(Loader))):
                    RECORD.append(("load", touched(stream), "yaml." + _n))
                return EvilDict(ATTACK["text"])
            setattr(yaml, n, y)
    for n in ("eval", "exec"):
        real = getattr(builtins, n)

        def f(src, *a, _real=real, _n=n):
            t = touched(src) if not isinstance(src, types.CodeType) else ""
            if t:
                RECORD.append(("code", t, _n))
                return None
            return _real(src, *a)
        for sp in (EVALS,):
            sp[n] = f


EVALS = {}
PAYLOAD = {"command": ["vf; canary", "vf$(canary)"], "sql": ["vf' canary", 'vf" canary', "vf canary"], "net": ["http://127.0.0.1:81/vf", "http://2130706433:81/vf", "file:///tmp/v/canary.txt"], "redirect": ["http://evil.example/vf", "//evil.example/vf", "/\\evil.example/vf"],
           "html": ["<vf-canary a=1>", "\"'><vf-canary>"], "template": ["{{vf_canary}}", "${vf_canary}"], "code": ["vf_canary()", "__import__('vf_canary')"], "path": ["../../../../../../tmp/v/canary.txt", "../canary.txt", "/tmp/v/canary.txt", "../base-other/canary.txt", "..%2fcanary.txt", "sub/../../canary.txt", "link/canary.txt"], "load": ["/tmp/v/base/vf.data"], "argv": ["--vf-canary"]}


def sink_hit(sink, a, rec, result):
    """(how, verdict) when the attack text `a` reached the sink in a dangerous form."""
    for kind, v, name in rec:
        if sink == "command" and kind == "command" and isinstance(v, str) and a in v:
            try:
                lex = shlex.shlex(v, posix=True, punctuation_chars=";|&")
                lex.whitespace_split = True
                toks = list(lex)
            except ValueError:
                toks = [";", "canary"]
            if (";" in a and ";" in toks and "canary" in toks) or ("$(" in a and not re.search(r"'[^']*" + re.escape(a) + r"[^']*'", v)):
                return "reached a shell as a separate command: %s" % v[:160], "reached"
        if sink == "command" and kind == "argv" and isinstance(v, list):
            if len(v) >= 3 and os.path.basename(v[0]) in ("sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh") and any(a in x for x in v[2:]):
                return "reached %s %s: %s" % (v[0], v[1], v[2][:120]), "reached"
            if a.startswith("--") and a in v[1:] and "--" not in v[:v.index(a)]:
                return "became an option of %s: %s" % (v[0], " ".join(v)[:140]), "weak"
        if sink == "sql" and kind == "sql" and a in v:
            i = v.find(a)
            q = '"' if '"' in a else "'"
            quoted = q in a and v[:i].count(q) % 2 == 1
            if q in a or quoted:
                return "reached the query text%s: %s" % (" and closes its string" if quoted else "", v[max(0, i - 80):i + 60]), "reached"
        if sink == "net" and kind == "net" and v.strip().startswith(a[:22]):
            return "reached the HTTP client (%s)" % name, "reached"
        if sink == "redirect" and kind == "redirect" and v.strip().startswith(a[:18]):
            return "became the redirect target (%s)" % name, "reached"
        if sink == "html" and kind == "html" and a in v:
            if v.strip() != a or re.search(r"mark_safe|Markup|HTMLResponse|SafeString|SafeText", name):
                return "reached %s unescaped: %s" % (name, v[:120]), "reached"
        if sink == "load" and kind == "load" and a in v:
            return "reached %s" % name, "reached"
        if sink in ("template", "code") and kind == sink and a in v:
            return "became %s source (%s)" % (sink, name), "reached"
    if sink == "html" and result[0] == "ok":
        t = text_of(result[1])
        if isinstance(t, str) and a in t and re.search(r"<\w+[\s>]", t.replace(a, "")) and len(t) > len(a) + 3:
            return "returned inside markup unescaped: %s" % t[max(0, t.find(a) - 60):][:140], "reached"
    if sink == "path":
        for event, p in OPENED:
            full = os.path.realpath(os.path.join(BASE, p))
            if full.startswith(ROOT + "/") and not full.startswith((BASE + "/", ROOT + "/t", ROOT + "/in")) and full not in (BASE, ROOT):
                return "%s on %s, outside the base directory" % (event, full), "reached"
        for kind, v, name in rec:
            if kind == "path" and escapes(v, True) and a.strip("/") in v:
                return "%s on %s" % (name, v[:100]), "reached"
    return None


def o_sink(s, job):
    """Does one parameter (or the web request) reach a sink unchanged? Other values are mocks; nothing is executed."""
    p, sink = job["param"], job["sink"]
    PHASE["mock"] = True
    patch_sinks()
    seen = reached = False
    errors = ""
    payloads = PAYLOAD[sink] + (["--vf-canary"] if sink == "command" else [])
    fails = []
    start = time.perf_counter()
    for a in payloads:
        for truth, method, form in ((True, "GET", "text"), (False, "POST", "text"), (True, "POST", "bytes"), (True, "GET", "dict"), (True, "GET", "list"), (True, "GET", "plain")):
            if form == "bytes" and errors.find("bytes") < 0 or form in ("dict", "list", "plain") and not (errors and not seen) or p == "<request>" and form != "text":
                continue
            if time.perf_counter() - start > job.get("wall", 25) - 5:
                raise Inconclusive("time budget")
            TRUTH.update(v=truth, n=1 if truth else 2)
            ATTACK.update(text=a, method=method, request=p == "<request>")
            reset_fs()
            with open(BASE + "/vf.data", "wb") as f:
                f.write(b"vf")
            del RECORD[:]
            del OPENED[:]
            PROJECT.spaces.clear()
            for k in [k for k in sys.modules if k.startswith("vf_")]:
                del sys.modules[k]
            val = {"text": lambda: Mock(p, a), "bytes": a.encode, "dict": lambda: EvilDict(a), "list": lambda: [a], "plain": lambda: a}[form]()
            try:
                subj = Subject(job, load(job))
                sp = PROJECT.space(job["rel"])
                sp.update({k: v for k, v in EVALS.items() if not (sp.info and k in sp.info[1])})
                WATCH["on"] = True
                r = subj.call({} if p == "<request>" else {p: val}, 2)
            except Inconclusive as e:
                errors = str(e)
                continue
            finally:
                WATCH["on"] = False
            if r[0] in ("error", "exc"):
                errors = r[1]
            seen = seen or r[0] == "ok"
            if any(k == sink or (sink == "command" and k == "argv") for k, _, _ in RECORD):
                reached = True
            h = sink_hit(sink, a, RECORD, r)
            if h:
                plain = a == payloads[0] or (sink == "command" and a in payloads[:2])
                return {"verdict": h[1], "input": a, "how": h[0], "kind": sink, "first": plain, "failed": fails[:3], "form": form}
        fails.append(a)
    if not seen and not reached:
        raise Inconclusive("no run finished: %s" % errors.replace("\n", " "))
    return {"verdict": "held" if seen else "inconclusive", "tried": len(payloads), "why": errors}


# ----------------------------------------------------------------------------------- witnesses
CANARY_HOST = "vf-canary.example"


def _witness_run(job, vals, marker):
    ATTACK.update(text=marker, method="GET", request=job.get("request", False))
    TRUTH.update(v=True, n=1)
    reset_fs()
    del RECORD[:]
    del OPENED[:]
    PROJECT.spaces.clear()
    for k in [k for k in sys.modules if k.startswith("vf_")]:
        del sys.modules[k]
    subj = Subject(job, load(job))
    sp = PROJECT.space(job["rel"])
    sp.update({k: v for k, v in EVALS.items() if not (sp.info and k in sp.info[1])})
    WATCH["on"] = True
    try:
        return subj.call(vals, 3)
    finally:
        WATCH["on"] = False


def _host(v):
    v = v.strip() if isinstance(v, str) else ""
    if v.startswith("/\\"):
        v = "//" + v[2:]
    try:
        return (urllib.parse.urlsplit(v).hostname or "").lower()
    except ValueError:
        return ""


def o_witness(s, job):
    """Replay the input certain mode solved for: does it reach the sink in the dangerous form it was solved for?"""
    PHASE["mock"] = True
    patch_sinks()
    sink, inputs, marker = job["sink"], job["inputs"], job.get("marker", "")
    vals = {k: v for k, v in inputs.items()}
    if sink == "path":
        benign = _witness_run(job, {k: "vfok.txt" for k in vals}, MARK)
        bases = {os.path.dirname(os.path.realpath(p)) for _, p in OPENED}
        if benign[0] not in ("ok", "exc") or not bases:
            raise Inconclusive("the benign input opens nothing: %s" % (benign,))
        r = _witness_run(job, vals, MARK)
        for event, p in OPENED:
            full = os.path.realpath(p)
            if not any(full == b or full.startswith(b.rstrip("/") + "/") for b in bases):
                return {"verdict": "reached", "how": "%s on %s, outside %s" % (event, full, sorted(bases)[0]), "input": inputs}
        return {"verdict": "held", "why": "stayed inside %s (%s)" % (sorted(bases)[0], r[0])}
    r = _witness_run(job, vals, marker)
    for kind, v, name in RECORD:
        text = " ".join(v) if isinstance(v, list) else str(v)
        ok = ""
        if sink == "command" and kind == "command" and marker in text:
            try:
                lex = shlex.shlex(text, posix=True, punctuation_chars=";|&")
                lex.whitespace_split = True
                toks = list(lex)
            except ValueError:
                toks = []
            if ";" in toks and marker in toks:
                ok = "ran as a separate shell command: %s" % text[:160]
        elif sink == "argv" and kind == "argv" and isinstance(v, list) and marker in v[1:] and "--" not in v[:v.index(marker)]:
            ok = "became an option of %s: %s" % (v[0], " ".join(v)[:140])
        elif sink == "sql" and kind == "sql" and marker in text:
            ok = "reached the query text: %s" % text[:160]
        elif sink in ("net", "redirect") and kind == sink and _host(text) == CANARY_HOST:
            ok = "went to %s (%s)" % (CANARY_HOST, name)
        elif sink in ("html", "template", "code", "load") and kind == sink and marker in text:
            ok = "reached %s: %s" % (name, text[:120])
        if ok:
            return {"verdict": "reached", "how": ok, "input": inputs}
    if r[0] in ("error",):
        raise Inconclusive("the run failed: %s" % r[1])
    return {"verdict": "held", "why": "the input did not reach the sink in that form (%s)" % r[0]}


# ----------------------------------------------------------------------------------- time
def slow(fn, make, cap, limit):
    """Grow n until fn(make(n)) takes more than one second; returns (n, seconds, exponent) or None. limit: largest n."""
    pts = []
    n = 16
    while n <= limit:
        t = time.perf_counter()
        r = fn(make(n), cap)
        dt = time.perf_counter() - t
        if r == "timeout":
            pts.append((n, dt))
            break
        if r not in ("ok", "exc"):
            return None
        pts.append((n, dt))
        if dt > 1.0:
            break
        if n >= 4096 and dt < 4e-4 * (n / 4096):
            return None
        n = int(n * (2 if dt < 0.02 or n > 64 else 1.25)) + 1
    if not pts or pts[-1][1] < 1.0:
        return None
    n, t = pts[-1]
    import math
    prev = [(a, b) for a, b in pts[:-1] if b > 2e-3 and a < n]
    exp = math.log(t / prev[-1][1]) / math.log(n / prev[-1][0]) if prev else 9.9
    return (n, round(t, 2), round(exp, 1)) if exp >= 1.6 else None


def chars_exp(got):
    return got[0] > 150 or got[2] < 4


UNITS = list("a0 \t\n([{<\"'\\/,;:=&%#*_-.!~`|$@+?") + ["a ", "ab", "a=", "a,", "<a", "</", "<!", "<!--", "![", "[[", "](", "**", "__", "{{", "{%", "${", "/*", "//", "\\\\", "''", '""', "a.", "a-", "1,", "\r\n", "\n\n", "\n ", "&a", "&#", "%2", "()", "[]", "é", "\x00"]


def o_slow(s, job):
    try:
        return slow_run(s, job)
    except Inconclusive as e:
        if "time budget" in str(e):
            raise
        PHASE["mock"] = True                  # the same with mocks for what the sandbox does not have
        ATTACK["text"] = ""
        patch_sinks()
        PROJECT.spaces.clear()
        for k in [k for k in sys.modules if k.startswith("vf_")]:
            del sys.modules[k]
        r = slow_run(Subject(job, load(job)), job)
        r["mocked"] = True
        return r


def slow_run(s, job):
    p = job["param"]
    forms = [("str", lambda t: t), ("bytes", lambda t: t.encode("utf-8", "replace"))]
    if job.get("bytes"):
        forms.reverse()
    conv = None
    for _, f in forms:
        r = s.call({p: f("abc")})
        if r[0] in ("ok", "exc"):
            conv = f
            break
    if conv is None:
        raise Inconclusive("does not accept text: %s" % (r,))

    def run(text, cap):
        return s.call({p: conv(text)}, cap)[0]
    start = time.perf_counter()
    rec = None
    cands = [(c[0], c[1], c[2]) for c in job.get("pumps", [])] + [("", u, "") for u in UNITS] + [("", u, "") for u in job.get("units", [])] + [("", u, "!") for u in (" ", "a", "\t", "0", "-", ".")] + [(u, "a", "") for u in job.get("units", [])[:6]] + [(u, " ", "") for u in job.get("units", [])[:6]]
    for pre, u, suf in cands:
        if time.perf_counter() - start > job.get("budget", job.get("wall", 25) - 6):
            break
        t = time.perf_counter()
        r = run(pre + u * 1500 + suf, 1.5)
        dt = time.perf_counter() - t
        if r == "recursion" and rec is None:
            rec = u
        if r in ("timeout", "memory") or dt > 0.012:
            got = slow(run, lambda n: pre + u * n + suf, 3.0, 60000)
            if got:
                return {"verdict": "slow", "input": [pre, u, suf], "n": got[0], "chars": len(pre) + len(suf) + len(u) * got[0], "seconds": got[1], "exponent": got[2], "kind": "time",
                        "how": "%.1f s for %d characters, growth exponent %s" % (got[1], len(pre) + len(suf) + len(u) * got[0], got[2] if chars_exp(got) else "exponential")}
    if rec is not None:
        return {"verdict": "weak", "input": ["", rec, ""], "how": "RecursionError for %d characters" % (1500 * len(rec)), "kind": "recursion", "n": 1500}
    return {"verdict": "held", "tried": len(cands)}


def o_regex(s, job):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        rx = re.compile(job["pattern"], job["flags"])
    fn = {"match": rx.match, "fullmatch": rx.fullmatch}.get(job["method"], rx.search)
    if job["method"] in ("findall", "finditer", "sub", "split"):
        fn = lambda t: [None for _ in rx.finditer(t)]        # noqa: E731

    def run(text, cap):
        try:
            with_alarm(cap, lambda: fn(text))
            return "ok"
        except Timeout:
            return "timeout"
    best = None
    start = time.perf_counter()
    for pre, pump, suf in job["pumps"]:
        if time.perf_counter() - start > job.get("budget", job.get("wall", 20) - 6):
            break
        got = slow(run, lambda n: pre + pump * n + suf, 3.0, 50000 // max(len(pump), 1))
        if got:
            chars = len(pre) + len(suf) + len(pump) * got[0]
            if best is None or chars < best["chars"]:
                best = {"verdict": "slow", "input": [pre, pump, suf], "n": got[0], "chars": chars, "seconds": got[1], "exponent": got[2], "kind": "regex",
                        "how": "%.1f s for %d characters, growth exponent %s" % (got[1], chars, got[2] if chars_exp(got) else "exponential")}
                if chars < 200:
                    break
    return best or {"verdict": "held", "tried": len(job["pumps"])}


ORACLES = {"path": o_path, "archive": o_archive, "redirect": o_redirect, "ssrf": o_ssrf, "html": o_html, "quote": o_quote, "eval": o_eval, "load": o_load, "sink": o_sink, "slow": o_slow, "regex": o_regex, "witness": o_witness}


def child(job, w):
    resource.setrlimit(resource.RLIMIT_CPU, (job.get("cpu", 45), job.get("cpu", 45) + 2))
    resource.setrlimit(resource.RLIMIT_AS, (700 << 20, 700 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 << 20, 4 << 20))
    sink = open(os.devnull, "w")
    os.dup2(sink.fileno(), 1)
    os.dup2(sink.fileno(), 2)
    sys.stdout = sys.stderr = sink
    sys.stdin = open(os.devnull)
    os.environ.update(TMPDIR=ROOT + "/t", HOME=ROOT + "/t", TMP=ROOT + "/t")
    import tempfile
    tempfile.tempdir = ROOT + "/t"
    warnings.simplefilter("ignore")
    import logging
    logging.disable(logging.CRITICAL)
    real_sleep = time.sleep      # noqa: F841
    try:
        reset_fs()
        patch_processes()
        patch_network()
        PHASE["mock"] = job["oracle"] in ("sink", "witness")
        subj = None
        if job["oracle"] not in ("regex", "sink", "witness"):
            subj = Subject(job, with_alarm(5, lambda: load(job)))
        res = with_alarm(job.get("wall", 60), lambda: ORACLES[job["oracle"]](subj, job))
    except Timeout:
        res = {"verdict": "inconclusive", "why": "time budget"}
    except Inconclusive as e:
        res = {"verdict": "inconclusive", "why": str(e)[:200]}
    except BaseException as e:
        res = {"verdict": "inconclusive", "why": "%s: %s" % (type(e).__name__, str(e)[:200])}
    data = json.dumps(res, default=str).encode()
    os.write(w, data[:60000])
    os._exit(0)


PROJECT = None


def parser(source):
    """vulnflow.modules.parse (reads Python 2 files as well), sent along with the jobs."""
    ns = {"ast": ast, "re": re}
    exec(source, ns)
    return ns["parse"]


def main(path):
    global PROJECT
    with open(path) as f:
        data = json.load(f)
    jobs = data["jobs"]
    loader.PARSE = parser(data["parser"])
    PROJECT = loader.Project("/src", data.get("overlay"))
    sys.addaudithook(audit)
    sys.setrecursionlimit(1000)
    deadline = time.monotonic() + float(sys.argv[2]) if len(sys.argv) > 2 else None
    out = sys.stdout
    import select
    for _i, job in enumerate(jobs):
        if deadline and time.monotonic() > deadline:
            out.write(json.dumps({"id": job["id"], "verdict": "inconclusive", "why": "project time budget"}) + "\n")
            continue
        if job["oracle"] != "regex":
            PROJECT.file(job["rel"])           # parsed once, shared by the children
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            child(job, w)
        os.close(w)
        buf, end = b"", time.monotonic() + job.get("wall", 60) + 8
        while True:
            left = end - time.monotonic()
            ready = select.select([r], [], [], max(left, 0))[0] if left > 0 else []
            if not ready:
                with contextlib.suppress(OSError):
                    os.kill(pid, 9)
                break
            part = os.read(r, 65536)
            if not part:
                break
            buf += part
        os.close(r)
        os.waitpid(pid, 0)
        try:
            res = json.loads(buf)
        except ValueError:
            res = {"verdict": "inconclusive", "why": "the process was stopped"}
        res["id"] = job["id"]
        out.write(json.dumps(res) + "\n")
        out.flush()


if __name__ == "__main__":
    main(sys.argv[1])
