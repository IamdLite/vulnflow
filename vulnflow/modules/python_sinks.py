"""Sink modules for Python: dangerous operations, with context that separates likely from unlikely."""
from __future__ import annotations

import ast
import re

from . import FUNC, Ctx, detector, dotted, hit

URLISH = re.compile(r"(^|_)(url|uri|link|href|endpoint|webhook|callback|host|hostname|address|target|location|domain|server)s?($|_)|url$", re.I)
PATHISH = re.compile(r"(^|_)(path|file|filename|fname|filepath|dir|directory|folder|name|dest|destination|member|entry|key|template|src|source|output|"
                     r"target|root|location|basename)s?($|_)|path$|file$|name$", re.I)
CMDISH = re.compile(r"(^|_)(cmd|cmds|command|commands|cmdline|argv|args|shell|script|cli|popenargs|call)($|_)|cmd$|command$", re.I)
REQISH = re.compile(r"(^|_)(request|req|query|params|payload|body|form|next|redirect|referrer|referer)($|_)", re.I)


def names(node) -> set[str]:
    out = set()
    for n in ast.walk(node) if node is not None else ():
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 30:
            out.add(n.value)
    return out


def matches(rx, node) -> bool:
    return any(rx.search(n) for n in names(node))


def conf_by_origin(ctx: Ctx, node, at, default="low") -> str:
    return {"request": "high", "param": "medium", "self": "medium"}.get(ctx.origin(node, at), default)


# ------------------------------------------------------------------------------------------- XML
LXML_PARSE = {"parse", "fromstring", "XML", "iterparse", "fromstringlist", "HTML", "XMLPullParser"}


@detector("python/xxe/lxml", "XML parsed by lxml with entity resolution left on", "CWE-611", "high", "medium",
          refs=("CVE-2016-5851", "CVE-2024-6961"),
          bad=("from lxml import etree\ndef load(data):\n    return etree.fromstring(data)\n",
               "from lxml.etree import XMLParser, parse\nP = XMLParser(remove_blank_text=True)\n",),
          good=("from lxml import etree\ndef load(data):\n    return etree.fromstring(data, parser=etree.XMLParser(resolve_entities=False))\n",
                "from defusedxml.lxml import fromstring\ndef load(d):\n    return fromstring(d)\n"))
def lxml(ctx: Ctx):
    """lxml expands external entities by default in older releases; a parser without resolve_entities=False reads local files."""
    if not ctx.imports("lxml"):
        return
    for c in ctx.calls:
        n = ctx.name(c.func)
        if not n.startswith("lxml."):
            continue
        last = n.split(".")[-1]
        if last in ("XMLParser", "ETCompatXMLParser", "iterparse", "XMLPullParser"):
            v = ctx.kw(c, "resolve_entities")
            if v is None or not ctx.is_false(v) and not (isinstance(v, ast.Constant) and v.value == "internal"):
                yield hit(c, f"`{last}` without resolve_entities=False: external entities in the document are expanded.",
                          "high" if ctx.is_true(v) else "medium", signals=["parser-definition"])
        elif last in LXML_PARSE and last != "HTML" and "html" not in n:
            if ctx.arg(c, 1, "parser") is None and c.args and not isinstance(c.args[0], ast.Constant):
                yield hit(c, f"`etree.{last}` with the default parser expands entities.", conf_by_origin(ctx, c.args[0], c, "medium"))


@detector("python/xxe/parser", "XML parser that can expand entities", "CWE-611", "medium", "medium", refs=("CVE-2020-29128",),
          bad=("import xml.sax\ndef f(s, h):\n    xml.sax.parseString(s, h)\n", "from xml.dom import minidom\ndef f(p):\n    return minidom.parse(p)\n"),
          good=("import defusedxml.minidom as minidom\ndef f(p):\n    return minidom.parse(p)\n",
                "import xml.etree.ElementTree as ET\nX = ET.fromstring('<a/>')\n"))
def stdlib_xml(ctx: Ctx):
    """Standard-library (and Saxon/Java/xmltodict) parsers: SAX and pulldom may fetch external entities, all expand internal ones."""
    strong = ("xml.sax", "xml.dom.pulldom", "xml.parsers.expat", "saxonche", "saxonpy", "xmlsec", "libxml2", "jpype")
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        if n.startswith(("xml.sax", "xml.dom", "xml.etree", "xml.parsers")) and last in (
                "parse", "parseString", "fromstring", "XML", "iterparse", "make_parser", "ParserCreate", "fromstringlist",
                "XMLParser", "XMLPullParser"):
            if c.args and isinstance(c.args[0], ast.Constant) and last != "ParserCreate":
                continue
            s = n.startswith(strong)
            o = ctx.origin(c.args[0], c) if c.args else ""
            yield hit(c, f"`{n}` processes a DTD; use defusedxml for untrusted documents.",
                      "medium" if s or o else "low", signals=[] if s else ["stdlib-etree"])
        elif last in ("parse_xml", "transform_to_string", "PySaxonProcessor", "compile_stylesheet") and "saxon" in ctx.low:
            yield hit(c, "Saxon resolves external entities unless it is configured otherwise.")
        elif n in ("xmltodict.parse", "untangle.parse", "objectify.parse", "lxml.objectify.fromstring"):
            yield hit(c, f"`{n}` parses XML with entity handling on.", "low")
        elif last in ("setFeature",) and c.args and "external" in ast.dump(c.args[0]).lower() and len(c.args) > 1 \
                and not ctx.is_false(c.args[1]):
            yield hit(c, "External entities are switched on.", "high")


# ------------------------------------------------------------------------------------------ SSRF
HTTP_VERBS = {"get", "post", "put", "delete", "head", "patch", "options", "request", "stream", "send", "fetch", "urlopen", "ws_connect"}
HTTP_LIBS = ("requests", "httpx", "aiohttp", "urllib3", "niquests", "curl_cffi", "cloudscraper", "treq", "pycurl", "grequests")
URL_CALLS = {"feedparser.parse", "newspaper.Article", "trafilatura.fetch_url", "wget.download", "xmlrpc.client.ServerProxy", "websocket.create_connection",
             "websockets.connect", "pandas.read_csv", "pandas.read_json", "pandas.read_html", "pandas.read_xml", "pandas.read_excel", "pandas.read_parquet",
             "imageio.imread", "imageio.v2.imread", "imageio.v3.imread", "cv2.VideoCapture", "skimage.io.imread", "torch.hub.load_state_dict_from_url",
             "torch.hub.download_url_to_file", "gdown.download", "pytube.YouTube", "scrapy.Request", "smart_open.open", "fsspec.open"}
URL_READERS = tuple(sorted({n.split(".")[0] for n in URL_CALLS} | {"playwright", "pyppeteer"}))
CLIENT_RX = re.compile(r"(session|client|http|requests|opener|pool|fetcher|downloader)", re.I)
URL_CHECK = re.compile(r"(valid|check|verify|allow|safe|private|is_global|ip_address|getaddrinfo|blocklist|denylist|ssrf|whitelist|trusted)", re.I)


def url_fixed_host(ctx: Ctx, node) -> bool:
    """`f"https://api.example.com/{x}"`: the host is a literal, so the request cannot be steered elsewhere."""
    first = node
    while isinstance(first, ast.BinOp):
        first = first.left
    if isinstance(first, ast.JoinedStr) and first.values:
        first = first.values[0]
    if isinstance(first, ast.Call) and isinstance(first.func, ast.Attribute) and first.func.attr == "format":
        first = first.func.value
    return isinstance(first, ast.Constant) and isinstance(first.value, str) and \
        bool(re.match(r"https?://[^/{%]+(/|$)", first.value))


@detector("python/ssrf/request", "Outbound request to a URL that is not fixed", "CWE-918", "high", "medium", refs=("CVE-2017-18638",),
          bad=("import requests\ndef hook(url, data):\n    return requests.post(url, json=data)\n",
               "import http.client\ndef send(url):\n    c = http.client.HTTPSConnection(url)\n",
               "import aiohttp\nasync def f(image_url):\n    async with aiohttp.ClientSession() as session:\n        async with session.get(image_url) as r:\n            return r\n"),
          good=("import requests\ndef f(i):\n    return requests.get(f'https://api.example.com/items/{i}')\n",
                "def f(d, key):\n    return d.get(key)\n"))
def ssrf(ctx: Ctx):
    """The URL or host comes from a parameter, configuration or request, and the function does not check it."""
    libs = ctx.imports(*HTTP_LIBS) or ctx.imports("urllib", "http", "tornado.httpclient", "websockets", "websocket", "six.moves", *URL_READERS)
    if not libs:
        return
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        node = None
        if last in ("HTTPConnection", "HTTPSConnection", "create_connection") and (n.startswith(("http", "socket", "six")) or last != "create_connection"):
            node = ctx.arg(c, 0, "host")
        elif last in ("urlopen", "urlretrieve", "Request", "build_opener") and (n.startswith(("urllib", "six", "urllib2")) or last == "urlopen"):
            node = ctx.arg(c, 0, "url")
        elif last == "urljoin" and len(c.args) == 2 and ctx.func_of(c) is not None and re.search(r"base|host|endpoint|api|server|root", ast.unparse(c.args[0]), re.I) and \
                not re.search(r"quote\(", ctx.func_text(ctx.func_of(c))) and ctx.origin(c.args[1], c) in ("param", "request") and \
                isinstance(c.args[1], (ast.BinOp, ast.JoinedStr, ast.Call, ast.Name)):
            yield hit(c, "A URL path from a value is joined to the API address: `..`, `//host` and `?` in it change the request.", "low", signals=["url-path"])
            continue
        elif n in URL_CALLS or (last == "goto" and ctx.imports("playwright", "pyppeteer")):
            node = ctx.arg(c, 0)
            if node is not None and n.startswith(("pandas", "cv2", "imageio")) and not matches(URLISH, node):
                continue
        elif isinstance(c.func, ast.Attribute) and last in HTTP_VERBS:
            recv = dotted(c.func.value)
            if n.startswith(HTTP_LIBS) or (CLIENT_RX.search(recv) and ctx.imports(*HTTP_LIBS, "tornado.httpclient")):
                i = 1 if last in ("request", "stream") else 0
                node = ctx.kw(c, "url") or ctx.arg(c, i)
                if recv == "self" or node is None:
                    continue
                if not n.startswith(HTTP_LIBS) and not matches(URLISH, node) and not isinstance(node, (ast.JoinedStr, ast.BinOp)):
                    continue
        if node is None or not ctx.dynamic(node, ctx.func_of(c)) or url_fixed_host(ctx, node):
            continue
        func = ctx.func_of(c)
        if func is not None and isinstance(node, ast.Name) and any(url_fixed_host(ctx, v) for v in ctx.values_of(node.id, func)):
            continue
        o = ctx.origin(node, c)
        checked = any(URL_CHECK.search(x) for x in ctx.func_calls(func)) if func is not None else False
        conf = {"request": "high", "param": "medium", "self": "medium"}.get(o, "low")
        if checked and conf != "high":
            conf = "low"
        sig = ["url-named"] if matches(URLISH, node) else []
        yield hit(c, f"`{dotted(c.func)}` contacts an address built from {o or 'a variable'}" +
                  ("" if checked else " and nothing in this function restricts the destination") + ".", conf, signals=sig)


# ----------------------------------------------------------------------------- code injection / dynamic loading
EVALS = {"eval": "evaluates a string as Python", "exec": "executes a string as Python", "execfile": "executes a file",
         "sympy.parsing.sympy_parser.parse_expr": "uses eval() internally", "sympy.parse_expr": "uses eval() internally",
         "sympy.sympify": "uses eval() internally", "sympy.S": "uses eval() internally", "sympy.core.sympify.sympify": "uses eval() internally",
         "numexpr.evaluate": "evaluates an expression string", "pandas.eval": "evaluates an expression string",
         "asteval.Interpreter": "interprets a string", "simpleeval.simple_eval": "evaluates a string", "timeit.timeit": "executes a string",
         "code.InteractiveInterpreter.runsource": "executes a string", "runpy.run_path": "executes a file", "runpy.run_module": "executes a module",
         "types.FunctionType": "builds a function from a code object", "cffi.verify": "compiles C source", "js2py.eval_js": "evaluates a script",
         "jinja2.Template": "compiles a template", "mako.template.Template": "compiles a template (Mako runs Python)",
         "tornado.template.Template": "compiles a template", "django.template.Template": "compiles a template",
         "flask.render_template_string": "compiles a template", "Cheetah.Template.Template": "compiles a template",
         "hydra.utils.instantiate": "calls the class named in the configuration", "hydra.utils.call": "calls the function named in the configuration",
         "hydra.utils.get_class": "imports the class named in the configuration", "hydra.utils.get_method": "imports the function named in the configuration",
         "builtins.eval": "evaluates a string as Python", "builtins.exec": "executes a string as Python", "lxml.etree.XSLT": "runs a style sheet",
         "chameleon.PageTemplate": "compiles a template (runs Python)", "web.template.Template": "compiles a template (runs Python)",
         "bottle.template": "compiles a template when given source text", "bottle.SimpleTemplate": "compiles a template (runs Python)", "compile": "compiles source code"}
LATEST = re.compile(r"(parse_expr|sympify|render_template_string|from_string|literal_eval|lambdify|safe_eval|eval_expr)$")


@detector("python/code/eval", "Code or template built from data", "CWE-94", "critical", "medium", refs=("CVE-2026-55546",),
          bad=("def f(x):\n    return eval(x)\n", "from sympy.parsing.sympy_parser import parse_expr\ndef v(expr):\n    return parse_expr(expr)\n",
               "def r(env, text):\n    return env.from_string(text)\n", "from jinja2 import Environment, Template\ndef r(src):\n    return Template(src)\n"),
          good=("X = eval('1+1')\n", "import ast\ndef f(x):\n    return ast.literal_eval(x)\n", "import re\ndef f():\n    return re.compile('a')\n"))
def evaluate(ctx: Ctx):
    """A string that is not a literal is evaluated, executed or compiled as a template."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        why = EVALS.get(n)
        if n == "compile" and not (len(c.args) > 1 or c.keywords):
            why = None
        if why is None and isinstance(c.func, ast.Attribute):
            if last == "from_string" and re.search(r"(env|jinja|template|engine)", dotted(c.func.value), re.I):
                why = "compiles a template"
            elif last in ("parse_expr", "sympify") and ctx.imports("sympy"):
                why = "uses eval() internally"
            elif last in ("run_cell", "run_code", "runsource", "runcode", "push") and re.search(r"(shell|ipython|interp|console|ip)(\(\))?$", dotted(c.func.value), re.I):
                why = "executes a string"
            elif last == "exec_module" and ctx.imports("importlib"):
                why = "executes a file"
            elif last in ("eval", "query") and re.search(r"(df|frame|data|pd)$", dotted(c.func.value), re.I) and ctx.imports("pandas"):
                why = "evaluates an expression string"
        if not why:
            continue
        a = ctx.arg(c, 0)
        if a is None or not ctx.dynamic(a, ctx.func_of(c)):
            continue
        kws = {k.arg for k in c.keywords}
        sandboxed = "sandbox" in ctx.func_text(ctx.func_of(c)).lower() if ctx.func_of(c) is not None else False
        conf = conf_by_origin(ctx, a, c, "low")
        yield hit(c, f"`{n}` {why}; its argument comes from {ctx.origin(a, c) or 'a variable'}.", "low" if sandboxed else conf,
                  cwe="CWE-1336" if "template" in why else "", signals=["globals-restricted"] if "globals" in kws or len(c.args) > 1 else [])


@detector("python/code/dynamic-import", "Class or module chosen by data", "CWE-94", "high", "medium",
          refs=("CVE-2021-23727", "CVE-2025-1550", "CVE-2024-29032"),
          bad=("import importlib\ndef load(name):\n    return importlib.import_module(name)\n",
               "import importlib\ndef obj(d):\n    m = importlib.import_module(d['module'])\n    return getattr(m, d['class'])(**d['args'])\n",
               "import sys\ndef mk(mod, name, args):\n    cls = getattr(sys.modules[mod], name)\n    return cls(*args)\n"),
          good=("import importlib\nM = importlib.import_module('json')\n", "def f(o):\n    return getattr(o, 'x', None)\n"))
def dynamic_import(ctx: Ctx):
    """A module is imported, or an attribute fetched from a module and called, under a name found in data."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        if n in ("importlib.import_module", "__import__", "pydoc.locate", "importlib.util.spec_from_file_location",
                 "django.utils.module_loading.import_string", "werkzeug.utils.import_string", "pkgutil.resolve_name") or \
                n.split(".")[-1] in ("import_string", "import_module", "locate_class", "import_from_string", "symbol_by_name"):
            a = ctx.arg(c, 0, "name")
            if a is None or not ctx.dynamic(a, ctx.func_of(c)):
                continue
            func = ctx.func_of(c)
            deser = func is not None and bool(re.search(r"(decode|deseriali|from_(dict|config|json)|object_hook|load|restore|unpickle|revive|to_python)",
                                                        func.name, re.I))
            yield hit(c, f"`{n}` imports a module named by {ctx.origin(a, c) or 'a variable'}.",
                      "high" if deser and ctx.origin(a, c) in ("param", "request") else conf_by_origin(ctx, a, c, "low"),
                      cwe="CWE-502" if deser else "", signals=["deserialiser-function"] if deser else [])
        elif n == "getattr" and len(c.args) >= 2 and ctx.dynamic(c.args[1], ctx.func_of(c)):
            base = c.args[0]
            txt = dotted(base)
            func = ctx.func_of(c)
            bound = [dotted(v.func) if isinstance(v, ast.Call) else dotted(v) for nm in ctx.names_in(base) for v in ctx.values_of(nm, func)] if func else []
            modlike = "sys.modules" in txt or re.search(r"(^|_)(mod|module|modules)$", txt) or any("import_module" in b or "__import__" in b or "sys.modules" in b for b in bound)
            if modlike:
                deser = func is not None and bool(re.search(r"(decode|deseriali|from_(dict|config|json)|object_hook|load|restore|retrieve|revive|to_python)", func.name, re.I))
                yield hit(c, "An attribute of a module is looked up under a name taken from data: any callable can be reached.",
                          "high" if deser else "medium", cwe="CWE-502" if deser else "", signals=["deserialiser-function"] if deser else [])


@detector("python/code/remote-code", "Code of a downloaded model or data set is run", "CWE-94", "high", "medium",
          bad=("from transformers import AutoModel\ndef f(name):\n    return AutoModel.from_pretrained(name, trust_remote_code=True)\n",),
          good=("from transformers import AutoModel\ndef f(name):\n    return AutoModel.from_pretrained(name, trust_remote_code=False)\n",))
def remote_code(ctx: Ctx):
    """`trust_remote_code=True` (or a default of True) executes Python files from the repository that is named."""
    for c in ctx.calls:
        if ctx.is_true(ctx.kw(c, "trust_remote_code")) or (ctx.name(c.func) == "torch.hub.load" and c.args and ctx.dynamic(c.args[0], ctx.func_of(c))):
            yield hit(c, f"`{dotted(c.func)}` runs code from the named repository.", conf_by_origin(ctx, c.args[0], c, "low") if c.args else "low")
    for f in ctx.funcs:
        a = f.args
        for name, d in [*zip(reversed([x.arg for x in a.args]), reversed(a.defaults)), *zip([x.arg for x in a.kwonlyargs], a.kw_defaults)]:
            if name == "trust_remote_code" and d is not None and ctx.is_true(d):
                yield hit(f, f"`{f.name}` trusts remote code unless told otherwise.", "medium")


@detector("python/code/format-string", "Format string supplied from outside", "CWE-1336", "medium", "low",
          bad=("def render(self, template, user):\n    return template.format(user=user)\n",),
          good=("def f(x):\n    return 'a {}'.format(x)\n", "def g(d):\n    return d.strftime('%Y')\n"))
def format_string(ctx: Ctx):
    """`template.format(obj)`: `{obj.__class__.__init__.__globals__}` in the template reads attributes of the program."""
    for k in ctx.classes:
        if any(ctx.name(b) in ("string.Formatter", "Formatter") and "logging" not in ctx.name(b) for b in k.bases) and ctx.imports("string"):
            m = next((x for x in k.body if isinstance(x, FUNC) and x.name in ("get_field", "format_field", "get_value", "_vformat", "vformat")), k)
            yield hit(m, f"`{k.name}` formats templates: does it refuse attributes such as __class__?", "medium", signals=["validator"])
    for c in ctx.calls:
        if not isinstance(c.func, ast.Attribute) or c.func.attr not in ("format", "format_map", "vformat") or not (c.args or c.keywords):
            continue
        v = c.func.value if c.func.attr != "vformat" else (c.args or [None])[0]
        func = ctx.func_of(c)
        if v is None or func is None or not isinstance(v, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) or not re.search(r"template|fmt|format|pattern|text|message|prompt", ast.unparse(v), re.I):
            continue
        o = ctx.origin(v, c)
        if o in ("param", "request") and ctx.dynamic(v, func):
            values = [*c.args, *[k.value for k in c.keywords]]
            objects = any(isinstance(x, ast.Starred) or not isinstance(x, (ast.Constant, ast.JoinedStr)) for x in values)
            if objects:
                yield hit(c, f"The format string comes from {o}.", "high" if o == "request" else "low")


# ------------------------------------------------------------------------------------------ deserialisation
UNPICKLE = {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads", "_pickle.load", "dill.loads", "dill.load",
            "cloudpickle.loads", "cloudpickle.load", "marshal.loads", "marshal.load", "shelve.open", "jsonpickle.decode", "jsonpickle.loads",
            "joblib.load", "pandas.read_pickle", "numpy.load", "torch.load", "yaml.load", "yaml.load_all", "yaml.unsafe_load",
            "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all", "pickle.Unpickler", "dill.Unpickler", "cloudpickle.Unpickler", "pickle5.loads",
            "hickle.load", "keras.models.load_model", "tensorflow.keras.models.load_model", "ruamel.yaml.load", "srsly.pickle_loads",
            "skops.io.load", "mlflow.pyfunc.load_model", "sklearn.externals.joblib.load", "anyjson.loads", "kombu.serialization.loads",
            "rpyc.classic.connect", "six.moves.cPickle.loads", "six.moves.cPickle.load", "compat.pickle.loads",
            "zodbpickle.loads", "zodbpickle.pickle.loads", "ray.cloudpickle.loads", "torch.jit.load", "lightning.fabric.utilities.cloud_io._load",
            "fairseq.checkpoint_utils.load_checkpoint_to_cpu", "tensorflow.saved_model.load", "tensorflow.keras.layers.deserialize", "sqlitedict.SqliteDict",
            "logging.config.listen", "paddle.load", "mindspore.load_checkpoint", "nltk.data.load", "spacy.load", "statsmodels.iolib.smpickle.load_pickle"}


@detector("python/deserialise/unsafe-load", "Object deserialisation that can run code", "CWE-502", "critical", "medium",
          refs=("CVE-2017-18342", "CVE-2025-64512"),
          bad=("import pickle\ndef f(b):\n    return pickle.loads(b)\n", "import yaml\ndef f(s):\n    return yaml.load(s)\n",
               "import torch\ndef f(p):\n    return torch.load(p)\n"),
          good=("import yaml\ndef f(s):\n    return yaml.load(s, Loader=yaml.SafeLoader)\n", "import torch\ndef f(p):\n    return torch.load(p, weights_only=True)\n",
                "import numpy as np\ndef f(p):\n    return np.load(p)\n"))
def unsafe_load(ctx: Ctx):
    """pickle and relatives call arbitrary constructors while loading."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        if n not in UNPICKLE and last not in ("recv_pyobj", "load_from_checkpoint") and not (re.search(r"pickle\.(loads?|Unpickler)$", n)):
            continue
        a = ctx.arg(c, 0)
        if n in ("torch.jit.load", "spacy.load", "nltk.data.load", "tensorflow.saved_model.load") and ctx.origin(c.args[0] if c.args else None, c) != "request":
            continue
        if n.startswith(("yaml.load", "ruamel")):
            ldr = ctx.arg(c, 1, "Loader")
            if ldr is not None and re.search(r"Safe|Base|safe", dotted(ldr)):
                continue
        if n == "numpy.load" and not ctx.is_true(ctx.kw(c, "allow_pickle")):
            continue
        if n == "torch.load" and ctx.is_true(ctx.kw(c, "weights_only")):
            continue
        if last == "load_model" and ctx.is_true(ctx.kw(c, "safe_mode")):
            continue
        if a is not None and not ctx.dynamic(a, ctx.func_of(c)):
            continue
        func = ctx.func_of(c)
        o = ctx.origin(a, c) if a is not None else ""
        net = func is not None and bool(re.search(r"recv|socket|request|redis|download|urlopen|base64|b64decode|cookie|zmq|message", ctx.func_text(func)))
        roundtrip = bool(re.search(r"pickle\.loads\(\s*pickle\.dumps", ctx.lines[c.lineno - 1]))
        yield hit(c, f"`{n}` on data from {o or 'a variable'}: a crafted input runs code while it is loaded.",
                  "low" if roundtrip else "high" if net else {"request": "high", "param": "medium", "self": "medium"}.get(o, "low"),
                  severity="high" if n.startswith(("numpy", "torch", "keras", "tensorflow")) else "", signals=["remote-data"] if net else [])


@detector("python/deserialise/loader-class", "Custom YAML loader / unpickler that is not safe", "CWE-502", "high", "medium", refs=("CVE-2017-18342",),
          bad=("import yaml\nclass L(yaml.Loader):\n    pass\n", "import yaml\ndef load(s, Loader=yaml.Loader):\n    return s\n"),
          good=("import yaml\nclass L(yaml.SafeLoader):\n    pass\n",))
def loader_class(ctx: Ctx):
    """A subclass or default argument that brings the unsafe constructor along."""
    rx = re.compile(r"(^|\.)(Loader|UnsafeLoader|FullLoader|CLoader|UnsafeConstructor|FullConstructor)$")
    for k in ctx.classes:
        for b in k.bases:
            n = ctx.name(b)
            if rx.search(n) and "yaml" in (n + " " + ctx.low[:4000]) and "Safe" not in n and "jinja" not in n and "template" not in n:
                yield hit(k, f"`{k.name}` inherits from `{n}`, which constructs arbitrary Python objects.")
            elif n.endswith("Unpickler"):
                safe = any(getattr(m, "name", "") == "find_class" for m in k.body)
                yield hit(k, f"`{k.name}` is an Unpickler" + (" with its own find_class: check the allow-list." if safe else " without a find_class allow-list."),
                          "medium" if safe else "high")
    for f in ctx.funcs:
        for d in f.args.defaults + [x for x in f.args.kw_defaults if x is not None]:
            n = ctx.name(d)
            if rx.search(n) and "Safe" not in n and ("yaml" in n or "yaml" in ctx.rel.lower() or ctx.imports("yaml")):
                yield hit(f, f"`{f.name}` uses `{n}` unless the caller asks for something safer.", "high")


@detector("python/deserialise/object-hook", "Decoder that rebuilds objects from type names", "CWE-502", "high", "medium", refs=("CVE-2024-29032",),
          bad=("import json\nclass D(json.JSONDecoder):\n    def object_hook(self, obj):\n        if '__type__' in obj:\n            return globals()[obj['__type__']](**obj)\n        return obj\n",),
          good=("def object_hook(o):\n    return dict(o)\n",))
def object_hook(ctx: Ctx):
    """`object_hook`, `from_dict`, `__setstate__`, ... that import, look up or call by a name inside the data."""
    rx = re.compile(r"^(_?object_(pairs_)?hook|default_hook|_?decode(_\w+)?|_?deseriali[sz]e(_\w+)?|from_(dict|json|config|state)|__setstate__|__reduce__|"
                    r"_?revive\w*|_?unserialize\w*|exception_to_python|_?restore\w*|load_(object|class|function|instance)\w*)$")
    danger = re.compile(r"(import_module|__import__|getattr\(\s*(sys|mod|module|globals|importlib|builtins)|globals\(\)\[|sys\.modules|pickle\.loads|dill\.loads|"
                        r"\beval\(|\bexec\(|cloudpickle|marshal\.loads|locate\(|import_string)")
    for f in ctx.funcs:
        if rx.match(f.name):
            m = danger.search(ctx.func_text(f))
            if m:
                yield hit(f, f"`{f.name}` reaches `{m.group(1)}` while decoding.", "high")


# --------------------------------------------------------------------------------------- command injection
SUBPROC = {"run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput"}
SHELLS = {"os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4", "commands.getoutput", "commands.getstatusoutput", "popen2.popen3",
          "asyncio.create_subprocess_shell", "asyncio.subprocess.create_subprocess_shell", "subprocess.getoutput", "subprocess.getstatusoutput",
          "pexpect.run", "pexpect.spawn", "invoke.run", "fabric.api.run", "fabric.api.local", "fabric.api.sudo", "anyio.run_process", "trio.run_process",
          "pty.spawn", "os.startfile", "plumbum.local", "sh.Command", "envoy.run", "delegator.run", "win32api.ShellExecute", "ctypes.windll.shell32.ShellExecuteW"}


@detector("python/command/shell", "Shell command built from data", "CWE-78", "critical", "medium", refs=("CVE-2019-10800",),
          bad=("import subprocess\ndef f(n):\n    subprocess.run('ping ' + n, shell=True)\n", "import os\ndef f(p):\n    os.system(f'rm {p}')\n",
               "import subprocess\ndef f(cmd):\n    return subprocess.check_output(cmd, shell=True)\n"),
          good=("import os\ndef f():\n    os.system('ls')\n", "import subprocess\ndef f(n):\n    subprocess.run(['ping', n])\n"))
def shell(ctx: Ctx):
    """A command string that is not a literal reaches a shell."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        sh = ctx.kw(c, "shell")
        is_shell = n in SHELLS or (last in SUBPROC and ("subprocess" in n or last in ("Popen", "check_output", "check_call")) and sh is not None and not ctx.is_false(sh))
        remote = (last in ("exec_command", "invoke_shell", "sudo", "exec_run", "exec_start") or (last == "run" and ctx.imports("fabric", "invoke"))) and isinstance(c.func, ast.Attribute)
        if not is_shell and not remote:
            if last in ("execute", "run", "run_command", "shell", "system", "execute_command", "runcmd", "run_cmd", "call", "check_output") and sh is not None \
                    and not ctx.is_false(sh):
                is_shell = True
            else:
                continue
        a = ctx.arg(c, 0, "args") or ctx.kw(c, "command") or ctx.kw(c, "cmd")
        func = ctx.func_of(c)
        if a is None or not ctx.dynamic(a, func):
            continue
        built = ctx.built_string(a, func) is not None
        quoted = func is not None and re.search(r"shlex\.quote|pipes\.quote|\bquote\(|list2cmdline", ctx.func_text(func))
        o = ctx.origin(a, c)
        yield hit(c, f"`{n}` runs a command {'assembled from variables' if built else 'held in a variable'} ({o or 'local'}) through a shell.",
                  "low" if quoted else "high" if built and o else "medium" if o or built else "low", signals=["built"] if built else [])


OPTION_TOOLS = re.compile(r"^(git|hg|svn|bzr|ssh|scp|rsync|tar|curl|wget|ffmpeg|convert|find|gcov|psql|mysql|docker|pip|npm|gpg|openssl|unzip|7z|make|"
                          r"pandoc|java|node|zip|xargs|env|cargo|go|helm|kubectl|terraform|claude|bash|sh|nmap|ping|diff|svnadmin|fossil|p4)$")


@detector("python/command/argument", "Process arguments taken from data (argument injection)", "CWE-88", "high", "low",
          refs=("CVE-2022-24065", "CVE-2026-96620", "CVE-2019-10800"),
          bad=("import subprocess\ndef clone(url, d):\n    subprocess.check_call(['git', 'clone', url, d])\n",
               "def build(self, resume):\n    cmd = [self.cli]\n    cmd.extend(['--resume', resume])\n    return cmd\n",
               "import subprocess\ndef r(cmd):\n    subprocess.Popen(cmd)\n"),
          good=("import subprocess\ndef clone(url):\n    subprocess.check_call(['git', 'clone', '--', url])\n",
                "import subprocess\ndef f():\n    subprocess.run(['ls', '-l'])\n"))
def argument(ctx: Ctx):
    """A value that starts with '-' becomes an option of the program; some options run commands."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        func = ctx.func_of(c)
        if ("subprocess" in n and last in SUBPROC or last in ("create_subprocess_exec", "Popen", "spawnv", "execv", "execvp", "execvpe", "spawnvp", "spawnve", "spawnvpe", "posix_spawn")) and \
                (ctx.kw(c, "shell") is None or ctx.is_false(ctx.kw(c, "shell"))):
            if last == "create_subprocess_exec":
                elts = list(c.args)
            else:
                a = ctx.arg(c, 0, "args")
                if a is None:
                    continue
                if isinstance(a, ast.Name) and func is not None:
                    vals = [v for v in ctx.values_of(a.id, func) if isinstance(v, (ast.List, ast.Tuple, ast.BinOp))]
                    lst = next((v for v in vals if isinstance(v, (ast.List, ast.Tuple))), None)
                    elts = lst.elts if lst is not None else [a]
                else:
                    elts = a.elts if isinstance(a, (ast.List, ast.Tuple)) else [a]
            if any(isinstance(e, ast.Constant) and e.value == "--" for e in elts):
                continue
            dyn = [e for e in elts if ctx.dynamic(e, func)]
            if not dyn:
                continue
            origins = {ctx.origin(e, c) for e in dyn}
            first = elts[0].value if isinstance(elts[0], ast.Constant) else ""
            tool = bool(isinstance(first, str) and OPTION_TOOLS.match(first.split("/")[-1]))
            conf = "high" if "request" in origins else "medium" if tool and origins & {"param", "self"} else "low"
            yield hit(c, f"`{n}` passes {len(dyn)} variable argument(s) to {first or 'a program'} without a `--` separator.", conf,
                      signals=["option-tool"] if tool else [])
        elif last in ("clone_from", "ls_remote", "fetch", "pull", "push", "archive", "clone", "checkout", "diff", "log", "show", "rev_parse", "blame") and isinstance(c.func, ast.Attribute) and ctx.imports("git", "gitpython") and \
                (last == "clone_from" or re.search(r"(^|[._])(git|remote|origin|repo)(\(\))?(\.|$|_client)|git\.Git\(\)", dotted(c.func.value))) and \
                next((a for a in c.args if ctx.dynamic(a.value if isinstance(a, ast.Starred) else a, func) and ctx.origin(a, c) in ("param", "request", "self")), None) is not None:
            yield hit(c, f"`{dotted(c.func)}` passes a value to the git command line (`ext::` URLs and options run commands).", "low", signals=["option-tool"])
        elif last in ("extend", "append") and isinstance(c.func, ast.Attribute) and re.search(r"(^|[._])(cmd|command|argv|cmdline|cli_args|args)$", dotted(c.func.value), re.I) \
                and c.args and func is not None:
            a = c.args[0]
            elts = a.elts if isinstance(a, (ast.List, ast.Tuple)) else [a]
            lit = [e.value for e in elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            dyn = [e for e in elts if ctx.dynamic(e, func) and not isinstance(e, ast.Starred)]
            if dyn and (any(x.startswith("-") for x in lit) or isinstance(a, ast.JoinedStr)) and ctx.origin(dyn[0], c) in ("param", "self", "request"):
                yield hit(c, "A command line is assembled from option values; a value starting with '-' is read as another option.", "low",
                          signals=["command-builder"])


@detector("python/command/script-text", "Command or script text assembled from variables", "CWE-77", "high", "low",
          refs=("CVE-2026-47708", "CVE-2022-42906"),
          bad=("def run(self, log_name):\n    command = f'do \"{log_name}\" ; exit'\n    self.proc.stdin.write(command)\n",
               "def base(path):\n    return 'git --git-dir %s status' % path\n"),
          good=("def f(x):\n    message = f'hello {x}'\n    return message\n",))
def script_text(ctx: Ctx):
    """A string that is a command line or script for another interpreter contains unquoted variables."""
    prog = re.compile(r"^\s*(sudo |bash |sh -c|git |hg |svn |tar |cp |mv |rm |ln |chmod |chown |cat |echo |curl |wget |ssh |scp |docker |osascript|powershell|cmd /c|"
                      r"export |cd |mkdir |python3? |pip |apt|systemctl |ip |iptables |mount |openssl |ffmpeg |find |kill |nohup |sed |awk |grep )")
    for t in (ast.Assign, ast.Return, ast.AugAssign, ast.Expr):
        for n in ctx.nodes[t]:
            v = n.value
            func = ctx.func_of(n)
            if v is None or func is None:
                continue
            target = ""
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], (ast.Name, ast.Attribute)):
                target = dotted(n.targets[0]).split(".")[-1]
            elif isinstance(n, ast.AugAssign):
                target = dotted(n.target).split(".")[-1]
            elif isinstance(n, ast.Expr):
                if not (isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr in ("write", "append", "sendline", "send") and v.args
                        and re.search(r"(cmd|command|script|stdin|shell|proc)", dotted(v.func.value), re.I)):
                    continue
                target, v = "script", v.args[0]
            b = ctx.built_string(v)
            if b is None:
                continue
            lit = ctx.literal_text(b)
            shellish = bool(prog.match(lit)) or bool(re.search(r"(&&|\|\||2>&1|\| ?(grep|sed|awk|sh|bash)\b|\$\(|; ?do\b|; ?exit)", lit))
            if not (shellish or (target and CMDISH.search(target) and isinstance(n, (ast.Assign, ast.AugAssign)) and " " in lit.strip())):
                continue
            if re.search(r"shlex\.quote|pipes\.quote|list2cmdline|shell_quote|quote\(", ctx.func_text(func)):
                continue
            o = ctx.origin(b, n)
            if not o and not shellish:
                continue
            yield hit(n, f"`{target or 'return value'}` is command text with variables ({o or 'local'}) that are not quoted.",
                      "medium" if shellish and o else "low", signals=["shell-syntax"] if shellish else [])


# ------------------------------------------------------------------------------------------------ SQL
SQL_RX = re.compile(r"(?is)\b(select\b.+\bfrom\b|insert\s+into\b|update\s+\S+\s+set\b|delete\s+from\b|create\s+(or\s+replace\s+)?(temp\w*\s+)?(table|view|stage|database|user|role|schema|index|file)\b|"
                    r"drop\s+(table|view|stage|database|schema|user|index|file)\b|alter\s+(table|user|role|database|session)\b|grant\s+\w+|truncate\s+table|merge\s+into|copy\s+into|"
                    r"\bwhere\b\s+\S+\s*(=|like|in)|order\s+by\b|explain\s+|set\s+search_path|use\s+database|show\s+(tables|columns)|pragma\s+\w+|\bsavepoint\s|release\s+savepoint|rollback\s+to\b|begin\s+transaction)")


@detector("python/sql/built-statement", "SQL statement built from variables", "CWE-89", "high", "medium", refs=("CVE-2025-24793", "CVE-2026-30930"),
          bad=("def f(cur, name):\n    cur.execute(f\"SELECT * FROM users WHERE name='{name}'\")\n",
               "def f(t):\n    q = 'DELETE FROM %s' % t\n    return q\n", "def f(cond):\n    sql = 'SELECT a FROM b WHERE ' + cond\n    return sql\n"),
          good=("def f(cur, n):\n    cur.execute('SELECT * FROM u WHERE n=%s', (n,))\n", "def f(n):\n    print(f'select {n} items')\n"))
def sql(ctx: Ctx):
    """String operations put values or identifiers into SQL text."""
    done = set()
    for t in (ast.JoinedStr, ast.BinOp, ast.Call):
        for n in ctx.nodes[t]:
            if n in done or n.lineno in done:
                continue
            if isinstance(n, ast.Call) and not (isinstance(n.func, ast.Attribute) and n.func.attr in ("format", "join")):
                continue
            b = ctx.built_string(n)
            if b is None:
                continue
            lit = ctx.literal_text(b)
            if not SQL_RX.search(lit):
                continue
            p = ctx.parent.get(n)
            if isinstance(p, (ast.BinOp, ast.JoinedStr)):       # report the outermost expression only
                continue
            call = p if isinstance(p, ast.Call) else None
            if call is not None and re.search(r"(^|\.)(debug|info|warning|warn|error|exception|print|log|critical|ValueError|RuntimeError|Exception|TypeError|KeyError|echo)$",
                                              dotted(call.func)):
                continue
            if isinstance(p, ast.Raise):
                continue
            done.add(n.lineno)
            o = ctx.origin(b, n)
            execed = call is not None and isinstance(call.func, ast.Attribute) and call.func.attr in (
                "execute", "executemany", "executescript", "raw", "text", "query", "sql", "execute_sql", "run_query", "fetch", "fetchall", "extra")
            strong = bool(re.search(r"(?i)\b(select\b.+\bfrom|insert into|update \S+ set|delete from|drop |alter |create |merge into|copy into)", lit))
            placeholder_only = bool(re.search(r"\.join\(\s*(\[|\()?\s*['\"](\?|%s)['\"]", ast.unparse(b)))
            conf = "low" if placeholder_only or not (o or execed) else "high" if execed and o and strong else "medium" if strong else "low"
            yield hit(n, f"SQL text contains variables ({o or 'local'}) instead of bound parameters.", conf, signals=["executed"] if execed else [])


@detector("python/sql/replace", "Placeholders replaced as text", "CWE-89", "high", "medium", refs=("CVE-2024-21272",),
          bad=("def bind(stmt, params):\n    for key, value in params.items():\n        stmt = stmt.replace(f'%({key})s', value)\n    return stmt\n",),
          good=("def f(text):\n    return text.replace('a', 'b')\n",))
def sql_replace(ctx: Ctx):
    """`.replace()` in a loop also replaces placeholders inside values that were inserted before."""
    for c in ctx.calls:
        if not isinstance(c.func, ast.Attribute) or c.func.attr not in ("replace", "sub") or len(c.args) < 2:
            continue
        recv = dotted(c.func.value) + " " + dotted(c.args[-1])
        func = ctx.func_of(c)
        a = ast.unparse(c.args[0])
        if func is None or not re.search(r"stmt|statement|sql|query|tmp|operation|command", recv, re.I) or not re.search(r"%\(|%s|\?|:\{|\{\w*\}", a):
            continue
        if ctx.dynamic(c.args[1], func) and re.search(r"sql|cursor|database|\bdb\b|stmt", ctx.low[:6000]):
            yield hit(c, "Parameters are put into the statement by text replacement.", "medium")


@detector("python/sql/like", "Filter pattern or query fragment built from a value", "CWE-89", "medium", "low", refs=("CVE-2020-11010",),
          bad=("def contains(field, value):\n    return field.like(f'%{value}%')\n", "from sqlalchemy import text\ndef s(q, col):\n    return q.order_by(text('%s desc' % col))\n"),
          good=("def f(field):\n    return field.like('%x%')\n",))
def like(ctx: Ctx):
    """LIKE patterns and raw fragments: wildcards, quotes and backslashes of the value reach the statement."""
    for c in ctx.calls:
        last = dotted(c.func).split(".")[-1]
        a = ctx.arg(c, 0)
        func = ctx.func_of(c)
        if a is None or func is None:
            continue
        if last in ("like", "ilike", "not_like", "rlike", "regex", "match") and last not in ("match",) and isinstance(c.func, ast.Attribute) and ctx.built_string(a, func) is not None:
            yield hit(c, "A LIKE pattern contains a raw value.", "low")
        elif last in ("text", "literal_column", "RawSQL", "raw_sql", "SQL", "Raw", "extra", "from_statement", "order_by") and ctx.built_string(a, func) is not None and \
                re.search(r"sqlalchemy|django|psycopg|peewee|pypika|sql", ctx.low[:4000]):
            yield hit(c, f"`{last}` receives text built from variables.", "medium" if ctx.origin(a, c) else "low")


# --------------------------------------------------------------------------------------------- paths
@detector("python/path/archive", "Archive members written without a containment check", "CWE-22", "high", "medium",
          refs=("CVE-2007-4559", "CVE-2026-22871", "CVE-2026-123815"),
          bad=("import tarfile\ndef f(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d)\n",
               "import zipfile, os\ndef f(p, d):\n    z = zipfile.ZipFile(p)\n    for m in z.infolist():\n        open(os.path.join(d, m.filename), 'wb').write(z.read(m))\n"),
          good=("import tarfile\ndef f(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d, filter='data')\n",))
def archive(ctx: Ctx):
    """tar/zip/rar/7z extraction: '..', absolute names, links and device nodes."""
    if not re.search(r"tarfile|zipfile|rarfile|py7zr|shutil|unpack|libarchive|patool|archive", ctx.text):
        return
    for c in ctx.calls:
        if not isinstance(c.func, ast.Attribute):
            continue
        a = c.func.attr
        recv = dotted(c.func.value)
        if a in ("extractall", "extract", "_extract_member", "unpack_archive") and (
                a != "extract" or ctx.imports("tarfile", "zipfile", "rarfile", "py7zr") and (c.args or c.keywords)):
            if a == "extract" and not re.search(r"(tar|zip|rar|arch|7z|^z|^t|^f$|self|tf|zf|ar)", recv, re.I):
                continue
            flt = ctx.kw(c, "filter")
            if flt is not None and isinstance(flt, ast.Constant) and flt.value in ("data", "tar"):
                continue
            func = ctx.func_of(c)
            tarry = bool(re.search(r"tar", recv + ctx.func_text(func) if func is not None else recv, re.I))
            safe = func is not None and re.search(r"is_relative_to|commonpath|realpath|resolve\(|safe_?join|safe_members|is_within", ctx.func_text(func))
            yield hit(c, f"`{recv}.{a}` writes members as the archive names them.", "low" if safe or not tarry else "medium",
                      signals=["guarded"] if safe else [])
        elif a == "join" and re.search(r"path$", recv) and len(c.args) > 1:
            t = " ".join(ast.unparse(x) for x in c.args[1:])
            if re.search(r"(member|info|entry|zinfo|tarinfo|item|\bm\b|\bf\b|zi)\w*\.(name|filename|path)\b|namelist|getnames", t):
                func = ctx.func_of(c)
                safe = func is not None and re.search(r"is_relative_to|commonpath|realpath|resolve\(|safe_?join|abspath", ctx.func_text(func))
                yield hit(c, "A path is joined with a name stored inside an archive.", "low" if safe else "high")


FILE_OPS = {"open", "io.open", "codecs.open", "os.remove", "os.unlink", "os.rename", "os.replace", "os.makedirs", "os.mkdir", "shutil.rmtree", "shutil.copy",
            "shutil.copyfile", "shutil.copy2", "shutil.move", "shutil.copytree", "aiofiles.open", "flask.send_file", "send_file", "flask.send_from_directory",
            "django.http.FileResponse", "starlette.responses.FileResponse", "fastapi.responses.FileResponse", "os.listdir", "os.scandir", "os.symlink", "os.link",
            "aiohttp.web.FileResponse", "gzip.open", "static_file", "bottle.static_file", "pathlib.Path", "os.walk", "quart.send_file", "jinja2.FileSystemLoader", "shutil.unpack_archive", "shutil.make_archive", "tornado.web.StaticFileHandler", "sanic.response.file", "os.chmod", "os.stat"}
SAFE_PATH = re.compile(r"secure_filename|safe_join|is_relative_to|commonpath|realpath|\.resolve\(|basename\(|\.name\b|sanitize_?(file|path)|validate_path|is_safe_path|normpath|abspath")


@detector("python/path/join", "File path built from external name", "CWE-22", "high", "low", refs=("CVE-2025-55013",),
          bad=("import os\ndef read(base, filename):\n    p = os.path.join(base, filename)\n    return open(p).read()\n",
               "from pathlib import Path\ndef save(self, name, data):\n    (Path(self.root) / name).write_bytes(data)\n",
               "def up(request, d):\n    f = request.files['f']\n    f.save(d + '/' + f.filename)\n"),
          good=("import os\nfrom werkzeug.utils import secure_filename\ndef r(base, filename):\n    p = os.path.join(base, secure_filename(filename))\n    return open(p).read()\n",
                "import os\ndef f(base):\n    return os.path.join(base, 'data')\n"))
def path_join(ctx: Ctx):
    """A directory is joined with a name from a parameter, record or request and then used, with no containment check in the function."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        func = ctx.func_of(c)
        if func is None:
            continue
        ft = ctx.func_text(func)
        node = None
        if n in ("os.path.join", "posixpath.join") and len(c.args) >= 2:
            node = next((x for x in c.args[1:] if ctx.dynamic(x, func) and ctx.origin(x, c) and matches(PATHISH, x)), None)
            if node is None:
                continue
            p = ctx.parent.get(c)
            used = isinstance(p, ast.Call)
            if isinstance(p, ast.Assign) and isinstance(p.targets[0], ast.Name):
                v = re.escape(p.targets[0].id)
                used = bool(re.search(rf"(open|remove|unlink|rmtree|makedirs|mkdir|copy\w*|move|rename|send_file|FileResponse|save|isfile|exists|write|read\w*|load\w*|extract\w*|listdir)\([^)\n]*\b{v}\b", ft))
            if not used:
                continue
        elif last in ("write_bytes", "write_text", "open", "mkdir", "unlink", "touch", "rmdir", "read_text", "read_bytes", "exists", "rmtree", "makedirs", "ZipFile", "dump") and \
                isinstance(c.func, ast.Attribute) and (isinstance(c.func.value, ast.Name) if last not in ("rmtree", "makedirs", "dump", "ZipFile") else c.args and isinstance(c.args[0], ast.Name)):
            vname = c.func.value.id if isinstance(c.func.value, ast.Name) and last not in ("rmtree", "makedirs", "dump", "ZipFile") else c.args[0].id if c.args and isinstance(c.args[0], ast.Name) else ""
            src = next((v for v in ctx.values_of(vname, func) if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Div)), None) if vname else None
            if src is None or not ctx.dynamic(src.right, func) or not ctx.origin(src.right, src):
                continue
            right = src.right
            if not (isinstance(right, ast.JoinedStr) or matches(PATHISH, right)) or re.search(r"secure_filename|basename|\.name$|safe_join", ast.unparse(right)):
                continue
            safe = SAFE_PATH.search(ft)
            yield hit(src, f"A path is built from `{ast.unparse(right)[:60]}` ({ctx.origin(right, src)}) with {'only a partial' if safe else 'no'} containment check.",
                      "low", signals=["path-variable"])
            continue
        elif last in ("save", "write_bytes", "write_text", "read_text", "read_bytes", "unlink", "open", "mkdir", "rmdir", "touch") and isinstance(c.func, ast.Attribute):
            tgt = c.args[0] if last == "save" and c.args else c.func.value
            for x in ast.walk(tgt):
                if isinstance(x, ast.BinOp) and isinstance(x.op, (ast.Div, ast.Add)) and ctx.dynamic(x.right, func) and ctx.origin(x.right, c) and matches(PATHISH, x.right):
                    node = x.right
                elif isinstance(x, ast.JoinedStr) and ctx.built_string(x) is not None and "/" in ctx.literal_text(x):
                    node = x
            if node is None:
                continue
        elif n in FILE_OPS and c.args:
            a = c.args[0] if not n.endswith("send_from_directory") or len(c.args) < 2 else c.args[1]
            if isinstance(a, (ast.JoinedStr, ast.BinOp)) and ctx.built_string(a) is not None and "/" in ctx.literal_text(a) and ctx.origin(a, c):
                node = a
            elif ctx.origin(a, c) == "request":
                node = a
            else:
                continue
        else:
            continue
        o = ctx.origin(node, c)
        if re.search(r"secure_filename|safe_join|basename\(", ast.unparse(node)):
            continue
        safe = SAFE_PATH.search(ft)
        fn = any(re.search(r"filename|member|upload|entry|archive|key|attachment|disposition", x, re.I) for x in names(node))
        yield hit(c, f"A path contains `{ast.unparse(node)[:60]}` ({o}) and this function has {'only a partial' if safe else 'no'} containment check.",
                  "low" if safe else "high" if o == "request" else "medium" if fn else "low", signals=["filename"] if fn else [])


# ---------------------------------------------------------------------------------------------- XSS
TAG = re.compile(r"</?(a|b|i|p|div|span|script|img|input|form|td|tr|th|table|li|ul|ol|h[1-6]|br|html|body|head|title|button|iframe|svg|option|select|pre|code|link|style|textarea|label|strong|em|small|meta|ruby|rb|rt|rp|section|article|nav|header|footer|main|sup|sub|u|s|center|font|big|blockquote|dl|dt|dd|video|audio|source|canvas|figure|figcaption|details|summary|mark|q|cite|kbd|samp|var|tbody|thead|tfoot|caption|col|fieldset|legend|object|embed|base|frame)(?=[\s>/]|$)", re.I)
ESC = re.compile(r"escape\(|html_escape|format_html|conditional_escape|bleach|sanitize|\besc\(|cgi\.escape|xhtml_escape|quoteattr|saxutils|markupsafe|_e\(", re.I)


@detector("python/xss/html-string", "HTML assembled from variables without escaping", "CWE-79", "medium", "low", refs=("CVE-2025-67724", "CVE-2026-49264"),
          bad=("def page(name):\n    return f'<h1>Hello {name}</h1>'\n", "def cell(v):\n    return '<td>%s</td>' % v\n",
               "def jsonp(callback, body):\n    return callback + '(' + body + ');'\n"),
          good=("from html import escape\ndef page(n):\n    return f'<h1>{escape(n)}</h1>'\n", "def f(a):\n    return f'{a} < b'\n"))
def html_string(ctx: Ctx):
    """String operations put values between HTML tags (or around a JSONP callback)."""
    for t in (ast.JoinedStr, ast.BinOp, ast.Call):
        for n in ctx.nodes[t]:
            if isinstance(n, ast.Call) and not (isinstance(n.func, ast.Attribute) and n.func.attr == "format"):
                continue
            if isinstance(ctx.parent.get(n), (ast.BinOp, ast.JoinedStr)):
                continue
            b = ctx.built_string(n)
            if b is None:
                continue
            func = ctx.func_of(n)
            lit = ctx.literal_text(b)
            jsonp = func is not None and any(re.search(r"callback|jsonp", x, re.I) for x in names(b)) and re.search(r"\(", lit) and len(lit) < 12
            attr = bool(re.search(r"(^|\s)[\w-]*=[\"']\s*$|=[\"'] [\"']|=\"\s+\"|^\s*=\"", lit)) and func is not None and \
                bool(re.search(r"attr|html|tag|render|widget|data_|style|link", func.name, re.I))
            if not TAG.search(lit) and not jsonp and not attr:
                continue
            ft = ctx.func_text(func) if func is not None else ""
            if ESC.search(ast.unparse(b)):
                continue
            o = ctx.origin(b, n)
            esc = bool(ESC.search(ft))
            html_fn = func is not None and bool(re.search(r"html|render|format|widget|repr_html|template|markup|as_|tag|link|page|error|body|response", func.name, re.I))
            yield hit(n, f"HTML text contains variables ({o or 'local'}) that are not escaped here.",
                      "high" if o == "request" or jsonp else "low" if esc or not o else "medium" if html_fn else "low",
                      signals=["html-function"] if html_fn else [])


@detector("python/xss/safe-markup", "Markup marked as safe", "CWE-79", "medium", "medium",
          bad=("from django.utils.safestring import mark_safe\ndef f(v):\n    return mark_safe('<b>%s</b>' % v)\n", "from markupsafe import Markup\ndef f(v):\n    return Markup(v)\n",
               "from jinja2 import Environment\ne = Environment(loader=None)\n", "class W:\n    def __html__(self):\n        return self.value\n"),
          good=("from markupsafe import Markup\nX = Markup('<br>')\n", "from jinja2 import Environment\ne = Environment(autoescape=True)\n"))
def safe_markup(ctx: Ctx):
    """The template engine's auto-escaping is switched off for a value that is not a literal."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        if last in ("mark_safe", "Markup", "SafeString", "SafeText", "HTML", "format_html", "literal", "safe") and (last != "safe" or n == "django.template.defaultfilters.safe") and (
                last not in ("HTML", "literal", "format_html") or ctx.imports("IPython", "webhelpers", "panel", "django")):
            a = ctx.arg(c, 0)
            func = ctx.func_of(c)
            if a is None or not ctx.dynamic(a, func) or (last == "format_html" and ctx.built_string(a) is None):
                continue
            esc = ESC.search(ast.unparse(a))
            built = ctx.built_string(a, func) is not None
            yield hit(c, f"`{last}` marks a value ({ctx.origin(a, c) or 'local'}) as safe HTML.", "low" if esc else "high" if built and ctx.origin(a, c) else "medium")
        elif n in ("jinja2.Environment", "jinja2.environment.Environment", "jinja2.sandbox.SandboxedEnvironment", "jinja2.nativetypes.NativeEnvironment"):
            v = ctx.kw(c, "autoescape")
            if v is None or ctx.is_false(v):
                html = bool(re.search(r"html", ctx.low))
                yield hit(c, "Jinja environment without autoescape: every template variable is inserted raw.", "medium" if html else "low")
        elif last in ("markdown", "Markdown", "convert", "clean", "Cleaner") and (ctx.is_false(ctx.kw(c, "escape")) or ctx.is_true(ctx.kw(c, "unsafe")) or
                                                                           ctx.is_false(ctx.kw(c, "safe_mode")) or ctx.is_false(ctx.kw(c, "sanitize"))):
            yield hit(c, "HTML sanitising is switched off.", "medium")
        elif last in ("get_redoc_html", "get_swagger_ui_html") and any(ctx.dynamic(k.value, ctx.func_of(c)) and ctx.built_string(k.value, ctx.func_of(c)) for k in c.keywords):
            yield hit(c, "The documentation page inserts this text into a script without escaping.", "medium")
    for f in ctx.funcs:
        if re.fullmatch(r"renderCell|render_cell|getLinkContent|renderHeadCell|render_\w+_cell", f.name) and not ESC.search(ctx.func_text(f)) and "return" in ctx.func_text(f):
            yield hit(f, f"`{f.name}` returns cell text that the table inserts as HTML.", "low")
        if f.name in ("__html__", "_repr_html_") and not ESC.search(ctx.func_text(f)):
            if any(isinstance(x, ast.Return) and x.value is not None and not isinstance(x.value, ast.Constant) for x in ast.walk(f)):
                yield hit(f, f"`{f.name}` returns text the page will not escape.", "medium")


@detector("python/xss/response", "Response body or header from data", "CWE-79", "medium", "low",
          bad=("from django.http import HttpResponse\ndef v(request):\n    return HttpResponse(request.GET['q'])\n",
               "class H:\n    def send_error(self, code, reason):\n        self.set_status(code, reason)\n        self.write(reason)\n"),
          good=("from django.http import HttpResponse\ndef v(request):\n    return HttpResponse('ok')\n",
                "from django.http import HttpResponse\ndef v(request):\n    return HttpResponse(request.GET['q'], content_type='text/plain')\n"))
def response(ctx: Ctx):
    """Request data returned without a template; reason phrases and headers that accept line breaks."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        if last in ("HttpResponse", "HTMLResponse", "make_response", "Response", "HttpResponseBadRequest", "HttpResponseNotFound", "HttpResponseServerError"):
            ctype = ctx.kw(c, "content_type") or ctx.kw(c, "mimetype") or ctx.kw(c, "media_type")
            if isinstance(ctype, ast.Constant) and isinstance(ctype.value, str) and not re.search(r"html|xml", ctype.value, re.I):
                continue            # text/plain, application/json: the browser does not parse markup
            a = ctx.arg(c, 0, "content") or ctx.kw(c, "body") or ctx.kw(c, "text")
            if a is not None and ctx.origin(a, c) == "request" and not ESC.search(ast.unparse(a)) and "json" not in ast.unparse(c).lower():
                yield hit(c, "Request data is returned in the response body.", "medium")
        elif n in ("self.write", "self.finish") and c.args and ctx.origin(c.args[0], c) in ("request", "param") and re.search(r"handler|web|http", ctx.rel + " " + (getattr(ctx.class_of(c), "name", "") or "") + ctx.low[:3000], re.I) \
                and not isinstance(c.args[0], ast.Dict) and not ESC.search(ast.unparse(c.args[0])):
            yield hit(c, "Data is written to the HTTP response without escaping.", "medium" if ctx.origin(c.args[0], c) == "request" else "low")
        elif last in ("dumps", "dump_json") and isinstance(ctx.parent.get(c), ast.Return) and ctx.imports("flask", "bottle", "cherrypy", "webob"):
            f = ctx.func_of(c)
            if f is not None and any(re.search(r"route|expose|get$|post$|put$", dotted(d.func if isinstance(d, ast.Call) else d)) for d in f.decorator_list) and \
                    not re.search(r"content_type|mimetype|jsonify|Content-Type", ctx.func_text(f)):
                yield hit(f, "JSON text is returned as text/html (no content type): a browser renders markup in it.", "medium", signals=["json-as-html"])
        elif last in ("set_status", "send_error", "send_response") and len(c.args) > 1 and ctx.origin(c.args[1], c) in ("param", "request"):
            yield hit(c, "The reason phrase comes from a variable: line breaks inject headers or a body.", "low")


@detector("python/xss/uneven-escaping", "Some values escaped, a neighbour not", "CWE-79", "medium", "medium", refs=("CVE-2016-10516",),
          bad=("from html import escape\ndef page(self):\n    return TPL % {'a': escape(self.a), 'b': escape(self.b), 'text': self.text}\n",),
          good=("from html import escape\ndef page(self):\n    return TPL % {'a': escape(self.a), 'b': escape(self.b), 'n': 3}\n",))
def uneven(ctx: Ctx):
    """The author knew the values must be escaped: the one that is not is worth a look."""
    esc = re.compile(r"(^|\.|_)(escape|esc|html_escape|conditional_escape|xhtml_escape|quoteattr|clean|sanitize\w*|e)$")
    for t in (ast.Dict, ast.Call, ast.JoinedStr, ast.Tuple):
        for n in ctx.nodes[t]:
            func = ctx.func_of(n)
            if isinstance(n, ast.Dict):
                vals = n.values
            elif isinstance(n, ast.Call):
                if not (isinstance(n.func, ast.Attribute) and n.func.attr in ("format", "substitute", "safe_substitute", "render")):
                    continue
                vals = [*n.args, *[k.value for k in n.keywords]]
            elif isinstance(n, ast.JoinedStr):
                vals = [v.value for v in n.values if isinstance(v, ast.FormattedValue)]
            else:
                p = ctx.parent.get(n)
                if not (isinstance(p, ast.BinOp) and isinstance(p.op, ast.Mod)):
                    continue
                vals = n.elts
            done = [v for v in vals if isinstance(v, ast.Call) and esc.search(dotted(v.func)) and not dotted(v.func).startswith(("re.", "shlex", "sql"))]
            if not done or func is None:
                continue
            raw = [v for v in vals if isinstance(v, (ast.Name, ast.Attribute, ast.Subscript)) and ctx.dynamic(v, func) and ctx.origin(v, n) in ("param", "self", "request")
                   and not re.search(r"id$|count|num|lineno|index|class|type|size|width|height|level|color|color|depth", dotted(v), re.I)]
            for v in raw[:3]:
                yield hit(v, f"`{ast.unparse(v)[:50]}` is not escaped; {len(done)} other value(s) here are.", "medium" if len(done) > 1 else "low")


# -------------------------------------------------------------------------------------------- redirects
REDIR = {"redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect", "RedirectResponse", "HTTPFound", "HTTPSeeOther", "HTTPMovedPermanently", "HTTPTemporaryRedirect",
         "HTTPMovedTemporarily", "RedirectView", "redirect_to", "seeother", "_redirect", "safe_redirect"}
NEXT = re.compile(r"(^|_)(next|redirect|return_?to|return_?url|goto|continue|callback|referr?er|came_from|success_url|target|url|destination|back|location)($|_)|url$|uri$", re.I)
URL_SAFE = re.compile(r"url_has_allowed_host|is_safe_url|safe_url|is_safe_redirect|allowed_host|url_for\(|reverse\(|get_safe|validate_redirect|is_same_domain|netloc", re.I)


@detector("python/redirect/open", "Redirect to an address taken from the request", "CWE-601", "medium", "medium",
          refs=("CVE-2022-0697", "CVE-2021-32805"),
          bad=("from flask import redirect, request\ndef login():\n    return redirect(request.args.get('next') or '/')\n",
               "class H:\n    def get(self):\n        url = self.get_argument('next')\n        self.redirect(url)\n"),
          good=("from flask import redirect, url_for\ndef f():\n    return redirect(url_for('index'))\n",))
def open_redirect(ctx: Ctx):
    """redirect() with request data, or with a parameter named like a redirect target."""
    for c in ctx.calls:
        last = ctx.name(c.func).split(".")[-1]
        if last not in REDIR:
            continue
        a = ctx.arg(c, 0, "url") or ctx.kw(c, "location") or ctx.kw(c, "redirect_to")
        func = ctx.func_of(c)
        if a is None or not ctx.dynamic(a, func) or re.match(r"(flask\.)?(url_for|reverse)\(", ast.unparse(a)):
            continue
        o = ctx.origin(a, c)
        named = matches(NEXT, a)
        if not (o == "request" or named):
            continue
        checked = func is not None and URL_SAFE.search(ctx.func_text(func).replace("url_for(", ""))
        yield hit(c, f"Redirect target `{ast.unparse(a)[:60]}` comes from {o or 'a variable'}" + (" after a check in this function" if checked else "") + ".",
                  "high" if o == "request" and not checked else "medium" if o == "request" or (named and not checked) else "low", signals=["checked"] if checked else [])
    for n in ctx.nodes[ast.Assign]:
        t = n.targets[0]
        if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and str(t.slice.value).lower() in ("location", "refresh") and \
                ctx.dynamic(n.value, ctx.func_of(n)):
            yield hit(n, "The Location header is set from a variable.", "medium" if ctx.origin(n.value, n) else "low")
