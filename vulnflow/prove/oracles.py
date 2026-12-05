"""Which functions deserve which experiment. Reads source only; the experiments run in harness.py, in the sandbox."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from ..modules import Ctx
from . import regex

FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
PATHP = re.compile(r"^(path|file_?path|file_?name|fname|fn|name|file|key|filepath|rel_?path|relpath|relative_path|subpath|sub_path|p|target_path|member|entry|resource|resource_path|"
                   r"uri|url_path|page|template|template_name|object_name|object_path|asset|src|source|f|filename_or_path|local_path|user_path|request_path|pathname|item|location|"
                   r"doc_name|doc_id|identifier|id|session_id|uid|.*_path|.*_file|.*_?filename|.*_name|.*_id|.*_key)$", re.I)
ROOTP = re.compile(r"(^|_)(root|base|dir|directory|folder|dest|destination|output|out|workdir|cwd|storage|media|upload|parent)s?(_|$)|dir$|_root$", re.I)
PATHOPS = re.compile(r"os\.path|pathlib|Path\(|\bopen\(|\.joinpath|os\.(remove|unlink|rename|makedirs|mkdir|listdir)|shutil\.|\.(read|write)_(text|bytes)|realpath|normpath|abspath|basename")
GUARDISH = re.compile(r"safe|secur|valid|sanit|clean|check|verify|normali|allow|within|inside|contain|escape|travers|is_sub|ensure|resolve|protect|legal|restrict|trust", re.I)
URLP = re.compile(r"^(url|uri|link|href|next|next_url|redirect|redirect_url|redirect_uri|redirect_to|target|location|return_to|return_url|came_from|dest|to|continue_url|value|referrer|referer|origin|path|u|src|address|endpoint|"
                  r"webhook_url|.*_url|.*_uri|.*url)$", re.I)
HOSTP = re.compile(r"^(host|hostname|ip|addr|address|ip_address|ip_str|ipaddr|host_name|domain|netloc|value|h|.*_host|.*_ip|.*_addr|.*_hostname)$", re.I)
URLGUARD = re.compile(r"(safe|valid|allow|local|same|check|verify|trust|is_|ensure|sanit|clean|legal|secur|permit|internal|relative|redirect).*(url|uri|redirect|next|link|host|origin|target|location|domain|href)|"
                      r"(url|uri|redirect|next|link|host|origin|target|domain|href).*(safe|valid|allow|local|same|check|verify|trust|permit|sanit|legal|whitelist)", re.I)
SSRFGUARD = re.compile(r"private|internal|loopback|localhost|ssrf|public|reserved|blocked|block(list)?|safe|valid|allow|forbid|restrict|check|verify|is_local|deny|denied|global|routable|resolve", re.I)
HTMLNAME = re.compile(r"sanit|clean|escape|bleach|strip_?(tag|html|script)|safe_?(html|markup|text)|purif|filter_?(html|tag|xss)|remove_?(script|tag|html|xss)|xss|html|markdown|markup|render|linkify|urlize|autolink|\bmd\b|to_html|format|wiki|rst", re.I)
HTMLSTRONG = re.compile(r"sanit|bleach|purif|xss|safe_?html|clean_?html|strip_?(tag|html|script)|escape|filter_?(html|xss)|remove_?(script|html|xss)", re.I)
TEXTP = re.compile(r"^(s|st|t|txt|text|string|str_?|value|val|v|data|html|markup|content|body|input|src|source|raw|message|msg|comment|md|markdown|markdown_text|html_?text|html_?string|html_?content|line|lines|buf|buffer|header|headers?|"
                   r"header_value|accept|language|template|query|q|expr|expression|code|doc|document|document_text|xml|json|yaml|css|pattern|name|url|uri|email|date|date_string|datestring|version|spec|arg|user_agent|ua|ua_string|cookie|cookies?|"
                   r"stream|response|payload|token|rule|path|filename|address|log|title|param|params|field|fragment|snippet|formula|sql|command|cmd|.*_(text|string|str|value|header|html|content|line|data|input|expr|url|name|body))$", re.I)
QUOTEFN = re.compile(r"quot|escap", re.I)
EVALFN = re.compile(r"eval|expr|formula|calc|comput|arith|math|literal|safe_exec|interpret|resolve_value|condition", re.I)
ARCHFN = re.compile(r"extract|unpack|unzip|untar|uncompress|decompress|unarchive|expand|restore|import|install|load", re.I)
CMDSRC = re.compile(r"subprocess|os\.system|os\.popen|popen|commands\.get|check_output|check_call|create_subprocess|exec_command|os\.exec|os\.spawn|shell\s*=\s*True")
SQLSRC = re.compile(r"\.(execute|executemany|executescript|raw|read_sql|read_sql_query|run_query|execute_query|query|sql)\(|\btext\(")
SINKS = {
    "command": (CMDSRC, "CWE-78"), "sql": (SQLSRC, "CWE-89"),
    "net": (re.compile(r"requests\.|httpx|aiohttp|urlopen|urlretrieve|session\.(get|post|request|put|head)|client\.(get|post|request|put|head|fetch|stream)|http_client|\.fetch\(|\.goto\(|urllib"), "CWE-918"),
    "redirect": (re.compile(r"[Rr]edirect|HTTPFound|seeother|HTTPSeeOther"), "CWE-601"),
    "html": (re.compile(r"mark_safe|Markup\(|HTMLResponse|HttpResponse\(|SafeString|self\.write\(|</|<(a|div|p|span|img|td|li|h\d|b|pre|code|input|script)\b|set_html|format_html"), "CWE-79"),
    "load": (re.compile(r"pickle|\bdill\b|joblib|torch\.load|yaml\.(load|unsafe|full)|marshal\.load|np\.load|numpy\.load|shelve"), "CWE-502"),
    "template": (re.compile(r"from_string|Template\(|render_template_string"), "CWE-1336"), "code": (re.compile(r"\b(eval|exec)\("), "CWE-94"),
    "path": (re.compile(r"\bopen\(|send_file|FileResponse|\.(read|write)_(text|bytes)\(|os\.(remove|unlink|rename|makedirs|mkdir|listdir|scandir)|shutil\.|\.unlink\(|\.mkdir\(|rmtree|\.save\(|static_file|\.iterdir\("), "CWE-22"),
}
REQUEST = re.compile(r"\brequest\b|\breq\.|get_(query_|body_)?argument|\.GET\b|\.POST\b")
NOT_INPUT = re.compile(r"conn|cursor|^db$|session|engine|client|logger|timeout|callback|verbose|^env$|^cwd$|^request$|^req$|^args$|^kwargs$|^self$|^cls$|encoding|^mode$")
SKIP_NAME = re.compile(r"^(__(?!call__)|test|main$|setup$|cli$|print|log|debug|get_version|parse_args|run_tests)", re.I)


@dataclass
class Job:
    oracle: str
    rel: str
    qualname: str
    line: int
    end: int
    param: str = ""
    cwe: str = ""
    extra: dict = field(default_factory=dict)
    weight: float = 0.0                # order within the budget

    @property
    def key(self) -> tuple:
        return (self.oracle, self.rel, self.qualname, self.param, str(sorted((k, str(v)) for k, v in self.extra.items() if k in ("mode", "format", "sink", "line"))))


CWE = {"path": "CWE-22", "archive": "CWE-22", "redirect": "CWE-601", "ssrf": "CWE-918", "html": "CWE-79", "eval": "CWE-94", "slow": "CWE-400", "regex": "CWE-1333"}


def _functions(ctx: Ctx):
    """(qualified name, node, is a method, is nested in another function)"""
    def inner(q, fn):
        for c in ast.walk(fn):
            if isinstance(c, FUNC) and c is not fn:
                yield f"{q}.{c.name}", c, "self" in [a.arg for a in c.args.args[:1]], True
    for n in ctx.tree.body if ctx.tree else ():
        if isinstance(n, FUNC):
            yield n.name, n, False, False
            yield from inner(n.name, n)
        elif isinstance(n, ast.ClassDef):
            for b in n.body:
                if isinstance(b, FUNC):
                    static = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in b.decorator_list)
                    if not any(isinstance(d, ast.Name) and d.id in ("property", "cached_property", "abstractmethod", "overload") for d in b.decorator_list):
                        yield f"{n.name}.{b.name}", b, not static, False
        elif isinstance(n, (ast.If, ast.Try)):
            for c in n.body:
                if isinstance(c, FUNC):
                    yield c.name, c, False, False


def _params(fn, method) -> list[str]:
    a = [x.arg for x in fn.args.posonlyargs + fn.args.args]
    return (a[1:] if method else a) + [x.arg for x in fn.args.kwonlyargs]


def _literals(fn) -> list[str]:
    out = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)):
            v = n.value.decode("latin-1") if isinstance(n.value, bytes) else n.value
            if 1 <= len(v) <= 8 and "\n\n" not in v:
                out.append(v)
    return list(dict.fromkeys(out))


def jobs_for(ctx: Ctx, flagged: dict[int, set] | None = None) -> list[Job]:
    """All experiments of one file. `flagged`: lines with findings (their functions come first)."""
    if ctx.tree is None:
        return []
    out: list[Job] = []
    flagged = flagged or {}
    pats = regex.patterns(ctx)
    by_name = {}
    for p in pats:                                   # regexes compiled at module level, by the name they are bound to
        par = ctx.parent.get(p["node"])
        if isinstance(par, ast.Assign) and isinstance(par.targets[0], ast.Name):
            by_name[par.targets[0].id] = p
        pp = regex.pumps(p["pattern"], p["flags"])
        if pp:
            f = ctx.func_of(p["node"])
            out.append(Job("regex", ctx.rel, f.name if f is not None else "<module>", p["line"], p["line"], "", CWE["regex"],
                           {"pattern": p["pattern"], "flags": p["flags"], "method": p["method"], "pumps": pp, "line": p["line"]}, 2.0))
    for qual, fn, method, nest in _functions(ctx):
        short = qual.split(".")[-1]
        if SKIP_NAME.search(short):
            continue
        params = _params(fn, method)
        if len(params) > 12:
            continue
        text = ctx.func_text(fn)
        low = text.lower()
        end = fn.end_lineno or fn.lineno
        near = sum(1 for l in flagged if fn.lineno <= l <= end)
        guard = bool(GUARDISH.search(short))

        def add(oracle, param, weight=1.0, cwe="", **extra):
            if nest:
                if oracle != "sink":
                    return
                extra.update(nested=True, line=fn.lineno)
            out.append(Job(oracle, ctx.rel, qual, fn.lineno, end, param, cwe or CWE.get(oracle, ""), extra, weight + 2 * bool(near) + guard))
        roots = [p for p in params if ROOTP.search(p)]
        cands = [p for p in params if PATHP.search(p) and p not in roots]
        if not cands and len(roots) > 1:
            cands = roots[1:]
        checks = bool(re.search(r"\.\.|startswith|commonpath|commonprefix|is_relative_to|relative_to|realpath|secure_filename|normpath|basename|raise |abspath|lstrip|replace\(|isalnum|re\.(match|sub|search)", text))
        if PATHOPS.search(text) and cands:
            for p in cands[:2]:
                add("path", p, 1.0 + checks)
        elif cands and (guard or checks) and re.search(r"path|file|dir|name|slug|key", short + " " + " ".join(cands), re.I):
            add("path", cands[0], 0.5 + checks, relative=True)
        elif cands and params[0] in cands and re.search(r"(file|path|name).*(sanit|clean|safe|valid|secure|normal|escape)|(sanit|clean|safe|valid|secure|normal|escape).*(file|path|name)", short, re.I):
            add("path", cands[0], 1.5, relative=True)
        if re.search(r"sanit|clean|secure|safe|normali|slug", short, re.I) and re.search(r"file|path|name", short, re.I) and params:
            add("path", params[0], 2.0, relative=True)
        if re.search(r"zipfile|tarfile|extractall|\.extract\(|namelist|getmembers|infolist|ZipFile", text):
            arch = [p for p in params if re.search(r"arch|zip|tar|file|path|src|source|input|bundle|package|f$|name|z$|t$|data|blob|obj|tgz", p, re.I) and not ROOTP.search(p)] or params[:1]
            if arch:
                add("archive", arch[0], 2.0)
        urls = [p for p in params if URLP.search(p)]
        if urls and (URLGUARD.search(short) or re.search(r"urlparse|urlsplit|netloc|startswith\(.(/|http)|hostname", text)):
            add("redirect", urls[0], 1.0 + bool(URLGUARD.search(short)))
            if SSRFGUARD.search(short) or re.search(r"is_private|is_loopback|127\.0|localhost|169\.254|ipaddress|getaddrinfo|gethostby", low):
                add("ssrf", urls[0], 1.5, mode="url")
        hosts = [p for p in params if HOSTP.search(p)]
        if hosts and re.search(r"is_private|is_loopback|127\.0|localhost|169\.254|ipaddress|getaddrinfo|gethostby|10\.|192\.168|loopback|private", low):
            add("ssrf", hosts[0], 1.5, mode="host")
        texts = [p for p in params if TEXTP.search(p)]
        if texts and HTMLNAME.search(short) and (re.search(r"html|<|&lt|markup|markdown|tag|script|escape|xss|link|md\b", low)):
            add("html", texts[0], 0.5 + bool(HTMLSTRONG.search(short)), sanitiser=bool(re.search(r"sanit|bleach|purif|xss|safe_?html|clean_?html", short, re.I)), html="html" in short.lower())
        if texts and QUOTEFN.search(short) and not re.search(r"html|xml|un_?(quot|escap)|url|json|markdown|latex|regex|re_|js|rst", short, re.I):
            if re.search(r"shell|sh\b|bash|cmd|command|arg", low + short.lower()):
                add("quote", texts[0], 1.0, "CWE-78", mode="shell")
            elif re.search(r"['\"`]", text):
                add("quote", texts[0], 1.0, "CWE-89", mode="sql")
        if re.search(r"quote_?(ident|name|string|literal|value|param)|escape_?(string|literal|ident|value|param|sql)|literal|(string|ident).*(quote|escape)", short, re.I) and params and not re.search(r"html|xml", short, re.I):
            add("quote", params[0], 1.0, "CWE-89", mode="sql")
        if texts and (EVALFN.search(short) and re.search(r"eval\(|exec\(|compile\(|ast\.|parse\(", text)):
            add("eval", texts[0], 1.5)
        for fmt, rx in (("pickle", r"pickle|cloudpickle|dill|joblib|_pickle"), ("yaml", r"yaml\.(load|unsafe_load|full_load|load_all)|Loader"), ("xml", r"etree|minidom|sax|lxml|expat|xml")):
            if re.search(rx, text) and re.search(r"load|pars|fromstring|read|XML\(|decod|deseri|unpickl", text):
                cand = [p for p in params if TEXTP.search(p) or PATHP.search(p) or re.search(r"obj|blob|raw|bytes|state|fp|stream|xml|message", p)] or params[:1]
                if cand:
                    add("load", cand[0], 0.8, {"pickle": "CWE-502", "yaml": "CWE-502", "xml": "CWE-611"}[fmt], format=fmt)
        for sink, (rx, cwe) in SINKS.items():
            if not rx.search(text):
                continue
            web = bool(REQUEST.search(text))
            tested = [p for p in params if not NOT_INPUT.search(p)]
            if sink == "path":                      # the directory argument is the caller's own choice
                tested = [p for p in tested if p not in roots] or tested[:1]
            for p in tested[:4]:
                add("sink", p, 0.6, cwe, sink=sink, mode=sink)
            if web:
                add("sink", "<request>", 0.9, cwe, sink=sink, mode=sink)
        loops = bool(re.search(r"\b(while|for)\b|re\.|\.(match|search|sub|split|findall|finditer|find|index|replace|strip)\(", text))
        if loops and (texts or len(params) == 1):
            p = texts[0] if texts else params[0]
            pumps = []
            names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
            for q in pats:
                par = ctx.parent.get(q["node"])
                nm = par.targets[0].id if isinstance(par, ast.Assign) and isinstance(par.targets[0], ast.Name) else ""
                if fn.lineno <= q["line"] <= end or nm in names:
                    pumps += regex.pumps(q["pattern"], q["flags"], 30)
            add("slow", p, 0.5 + 0.5 * bool(pumps) + 0.5 * bool(re.search(r"pars|match|split|token|lex|scan|strip|clean|find|convert|decode|format|valid|normal|unescape|render|highlight", short, re.I)),
                "CWE-1333" if pumps else "CWE-400", pumps=pumps[:60], units=_literals(fn)[:14])
    uniq = {}
    for j in out:
        uniq.setdefault(j.key, j)
    return list(uniq.values())
