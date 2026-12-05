"""Guard modules: security checks that are easy to bypass.

Many CVEs are not a missing check but a wrong one. These modules find functions whose *job* is to
validate, sanitise or contain, and report the construction that past advisories show to be
bypassable (text comparison of paths or URLs, deny-lists, regular expressions over markup, ...).
"""
from __future__ import annotations

import ast
import re

from . import Ctx, detector, dotted, hit

CHECK_FN = re.compile(r"^_?_?(is|has|check|validate|verify|ensure|assert|allow|can|should|safe|sanitize|sanitise|clean|escape|quote|strip|filter|encode|normali[sz]e|"
                      r"prevent|block|reject|deny|contains|within|guard|secure|get_safe|make_safe)", re.I)


def words(f) -> str:
    return f.name.lower()


def topical(f, ctx: Ctx, rx: str) -> bool:
    cls = ctx.class_of(f)
    return bool(re.search(rx, f.name + " " + (cls.name if cls is not None else "") + " " + " ".join(ctx.params(f)), re.I))


def first_line(ctx: Ctx, f, rx: str) -> int:
    for i in range(f.lineno, (f.end_lineno or f.lineno) + 1):
        if re.search(rx, ctx.lines[i - 1]):
            return i
    return f.lineno


@detector("python/guard/url-validator", "URL check that can be bypassed", "CWE-601", "medium", "medium", kind="guard",
          refs=("CVE-2019-10856", "CVE-2020-26275", "CVE-2021-32618"),
          bad=("from urllib.parse import urlparse\ndef is_safe_url(url):\n    p = urlparse(url)\n    return not p.netloc\n",
               "def _redirect_safe(self, url):\n    if not url.startswith('/'):\n        url = self.default\n    self.redirect(url)\n",
               "def is_secure_transport(uri):\n    return uri.startswith('https://') or uri.startswith('http://localhost')\n"),
          good=("def join_url(a, b):\n    return a + b\n",))
def url_validator(ctx: Ctx):
    """Browsers and urlparse disagree ('//host', '\\\\host', '///host', userinfo '@', control characters); startswith compares text."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if not topical(f, ctx, r"redirect|url|uri|link|host|origin|referr?er|domain|transport|next"):
            continue
        check = bool(CHECK_FN.match(f.name)) or bool(re.search(r"safe|valid|allow|secure|trusted|local|same", f.name, re.I))
        if not check:
            continue
        m = re.search(r"urlparse|urlsplit|\.netloc|\.startswith\(|\.hostname|re\.(match|search|compile)|\.endswith\(|\bin\s+\w*(hosts|domains|origins)", t)
        if not m:
            continue
        redir = topical(f, ctx, r"redirect|next|referr?er|login")
        ssrf = bool(re.search(r"ssrf|private|is_loopback|ip_address|getaddrinfo|gethostbyname|internal|metadata", t + f.name, re.I)) and not redir
        robust = bool(re.search(r"replace\(\s*['\"]\\\\\\\\|strip\(\)|unicodedata|is_global", t)) and ".scheme" in t
        yield hit(first_line(ctx, f, r"urlparse|urlsplit|\.netloc|\.startswith\(|\.hostname|re\.(match|search)|\.endswith\("),
                  f"`{f.name}` decides whether a URL is allowed by looking at `{m.group(0)}`; compare with how the client parses the same text.",
                  "low" if robust else "high" if redir else "medium", cwe="CWE-918" if ssrf else "", signals=["validator"])


@detector("python/guard/ssrf-filter", "Address filter for outbound requests", "CWE-918", "medium", "medium", kind="guard", refs=("CVE-2025-68616",),
          bad=("import socket, ipaddress\ndef check_host(host):\n    ip = ipaddress.ip_address(socket.gethostbyname(host))\n    if ip.is_private:\n        raise ValueError\n",
               "from urllib.request import urlopen\ndef default_url_fetcher(url, timeout=10):\n    return urlopen(url, timeout=timeout)\n"),
          good=("def f(x):\n    return x\n",))
def ssrf_filter(ctx: Ctx):
    """The name is resolved again for the request (DNS rebinding), redirects are followed, or only some ranges are blocked."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if re.search(r"is_private|is_loopback|169\.254|127\.0\.0\.1|metadata\.google|is_reserved|10\.0\.0\.0/8|gethostbyname", t) and (
                CHECK_FN.match(f.name) or re.search(r"host|url|ip|ssrf|addr|request|fetch", f.name, re.I)):
            yield hit(first_line(ctx, f, r"is_private|is_loopback|169\.254|127\.0\.0\.1|metadata|gethostbyname|is_reserved"),
                      f"`{f.name}` filters addresses: check redirects, DNS rebinding, IPv6-mapped and alternative notations.", "medium", signals=["validator"])
        elif re.search(r"(url_fetcher|fetch_(url|remote|image|resource)|download_(url|file|image|from)|load_(external|http\w*|remote|url|image)|resolve_(ref|external|uri|url|import)\w*|get_(document|remote_\w+|external)|proxy_request|load_(from_)?url|get_remote|open_url|fetch)$", f.name, re.I) and \
                re.search(r"urlopen|requests\.|httpx\.|session\.|client\.(get|stream)|aiohttp|HTTPConnection", t) and \
                not re.search(r"allow_redirects\s*=\s*False|follow_redirects\s*=\s*False|is_private|is_global|allowed_hosts", t):
            yield hit(first_line(ctx, f, r"urlopen|requests\.|httpx\.|session\.|client\.|aiohttp|HTTPConnection"),
                      f"`{f.name}` downloads whatever address it is given and follows redirects.", "medium", signals=["fetcher"])


@detector("python/guard/path-containment", "Path containment check that compares text", "CWE-22", "high", "medium", kind="guard",
          refs=("CVE-2026-29790", "CVE-2026-22871"),
          bad=("import os\ndef _is_within_directory(d, t):\n    return os.path.commonprefix([d, t]) == d\n",
               "import os\ndef check(root, p):\n    p = os.path.abspath(os.path.join(root, p))\n    if not p.startswith(root):\n        raise ValueError\n",
               "def sanitize_filename(name):\n    return name.replace('../', '')\n"),
          good=("import os\ndef inside(root, p):\n    return os.path.commonpath([root, os.path.realpath(p)]) == root\n",))
def path_containment(ctx: Ctx):
    """commonprefix/startswith accept sibling directories ('/data-evil'); removing '../' once leaves '....//'; abspath ignores symlinks."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        for c in ast.walk(f):
            if not isinstance(c, ast.Call) or ctx.func_of(c) is not f:
                continue
            n = ctx.name(c.func)
            if n.endswith("os.path.commonprefix") or n == "commonprefix":
                yield hit(c, "`commonprefix` compares characters, not path components: '/data' is a prefix of '/data-evil'.", "high", signals=["validator"])
            elif isinstance(c.func, ast.Attribute) and c.func.attr == "startswith" and c.args and \
                    re.search(r"(root|base|dir|directory|folder|dest\w*|target|prefix|cwd|path|home|parent|allowed\w*|workspace)s?\b", ast.unparse(c.args[0]), re.I) and \
                    not isinstance(c.args[0], ast.Constant) and re.search(r"abspath|realpath|normpath|resolve\(|os\.path|Path\(|path", t):
                if not re.search(r"os\.sep|os\.path\.sep|['\"]/['\"]", ast.unparse(c.args[0])):
                    yield hit(c, "Containment is tested with startswith on path text without a trailing separator.", "medium", signals=["validator"])
            elif isinstance(c.func, ast.Attribute) and c.func.attr == "replace" and c.args and isinstance(c.args[0], ast.Constant) and c.args[0].value in ("../", "..", "..\\"):
                yield hit(c, "Removing '..' once can leave a new '..' behind.", "high", signals=["validator"])
        m = re.search(r"unquote(_plus)?\(|\.lstrip\(\s*['\"][./\\\\]+['\"]\s*\)", t)
        if m and topical(f, ctx, r"path|file|dir|name|key|uri|route|static|serve|stor") and re.search(r"join\(|open\(|Path\(|isfile|exists|send_file|stat\(", t):
            yield hit(first_line(ctx, f, r"unquote(_plus)?\(|\.lstrip\(\s*['\"][./\\\\]+"), f"`{f.name}` decodes or strips a path before using it: check the order of decoding, normalising and checking.", "low", signals=["validator"])
        if re.search(r"(sanit|clean|secure|safe|valid|check|within|contain|normali)", f.name, re.I) and re.search(r"path|file|dir|member|extract|name", f.name, re.I):
            if re.search(r"['\"]\.\.['\"/\\]|os\.path\.(normpath|abspath|isabs)|\.is_absolute|\bissym|islnk|isdev|realpath", t):
                weak = not re.search(r"realpath|\.resolve\(|is_relative_to|commonpath", t)
                yield hit(first_line(ctx, f, r"['\"]\.\.['\"/\\]|normpath|abspath|isabs|is_absolute|issym|islnk|isdev|realpath|resolve\("),
                          f"`{f.name}` filters paths" + (" without resolving symlinks" if weak else "") + ": check absolute names, '..' after decoding, links and special files.",
                          "medium" if weak else "low", signals=["validator"])
            elif re.search(r"extract", f.name) and re.search(r"\btar|\bzip", t):
                yield hit(f, f"`{f.name}` is the project's own safe extraction: check links, device nodes and absolute names.", "medium", signals=["validator"])


@detector("python/guard/html-sanitiser", "HTML sanitiser or escaper logic", "CWE-79", "medium", "medium", kind="guard", refs=("CVE-2024-52595",),
          bad=("import re\nclass Cleaner:\n    def _has_sneaky_javascript(self, style):\n        style = re.sub(r'\\s+', '', style)\n        if 'javascript:' in style:\n            return True\n",
               "def strip_tags(html):\n    import re\n    return re.sub('<[^>]+>', '', html)\n"),
          good=("def clean(d):\n    d.clear()\n",))
def html_sanitiser(ctx: Ctx):
    """Regular expressions and word lists over markup miss alternative encodings, nesting, comments, svg/math and new attributes."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if not (CHECK_FN.match(f.name) or re.search(r"clean|sanit|escape|strip|javascript|html|tags|filter|linkify|attr|allow", f.name, re.I)):
            continue
        if not re.search(r"javascript:|<script|&lt;|on\w+=|\bhtml\b|style|href|svg|<\[|tags?\b|attrs?\b", t, re.I):
            continue
        if re.search(r"attr|widget|html|render|data", f.name, re.I) and re.search(r"replace\(\s*'\"'\s*,\s*['\"]\\\\", t):
            yield hit(first_line(ctx, f, r"replace\(\s*'\"'"), "A backslash does not escape a quote in HTML.", "high", signals=["validator"])
            continue
        strong = re.search(r"javascript:|<script|&lt;|&quot;|<\[\^>\]|vbscript|data:", t, re.I)
        logic = re.search(r"re\.(sub|compile|match|search)|\.replace\(|_re\.|_rx\.| in |\.sub\(|\.search\(", t)
        if strong and logic:
            yield hit(first_line(ctx, f, r"javascript:|<script|&lt;|&quot;|<\[\^>\]|vbscript|data:"),
                      f"`{f.name}` filters markup with text operations.", "medium", signals=["validator"])


@detector("python/guard/quote-escaping", "HTML escaping that leaves quotes alone", "CWE-79", "medium", "medium", kind="guard", refs=("CVE-2026-27469",),
          bad=("import html\ndef f(x):\n    return html.escape(x, quote=False)\n", "import cgi\ndef f(x):\n    return cgi.escape(x)\n",
               "def esc(s):\n    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')\n"),
          good=("import html\ndef f(x):\n    return html.escape(x)\n",
                "def esc(s):\n    return s.replace('&', '&amp;').replace('<', '&lt;').replace('\"', '&quot;').replace(\"'\", '&#39;')\n"))
def quote_escaping(ctx: Ctx):
    """A value escaped without quotes breaks out of an attribute."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        if n.split(".")[-1] == "escape" and not n.startswith(("re.", "shlex", "glob")):
            q = ctx.kw(c, "quote") or (c.args[1] if len(c.args) > 1 and not isinstance(c.args[1], ast.Dict) else None)
            if (q is not None and ctx.is_false(q)) or n == "cgi.escape" and not ctx.is_true(q) or (n.startswith("xml.sax.saxutils") and len(c.args) == 1):
                yield hit(c, f"`{n}` is told to leave quotes as they are." if q is not None else f"`{n}` leaves quotes as they are.", "medium" if not n.startswith("xml") else "low", signals=["validator"])
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if "&lt;" in t and "replace" in t and not re.search(r"&quot;|&#34;|&#x22;|quoteattr", t) and ctx.body_lines(f) < 40:
            yield hit(first_line(ctx, f, r"&lt;"), f"`{f.name}` escapes < but not quotes.", "medium", signals=["validator"])


@detector("python/guard/escaping", "Own escaping or quoting function", "CWE-89", "medium", "medium", kind="guard", refs=("CVE-2024-36039",),
          bad=("def escape_string(cursor, v):\n    return v.replace(\"'\", \"''\")\n", "def escape_dict(val, charset, mapping=None):\n    n = {}\n    for k, v in val.items():\n        n[k] = escape_item(v, charset, mapping)\n    return n\n",
               "def quote_identifier(cursor, name):\n    return '\"' + name + '\"'\n"),
          good=("def escape_html(v):\n    return v.replace('<', '&lt;')\n",))
def escaping(ctx: Ctx):
    """Hand-written SQL/LDAP/shell quoting: missing escapes, unescaped keys or identifiers, encodings, types that skip it."""
    sqlish = re.search(r"sql|cursor|database|\bdb\b|query|mysql|postgres|sqlite|snowflake|mapping|charset", ctx.low[:200000] + ctx.rel.lower())
    for f in ctx.funcs:
        m = re.match(r"^_?_?(escape|quote|sanitize|literal|format|encode|bind|mogrify|adapt|prepare|render|normalize|convert)_?(\w*)$", f.name, re.I)
        if not m:
            continue
        t = ctx.func_text(f)
        verb, what = m.group(1).lower(), m.group(2).lower()
        if re.search(r"html|xml|url|markdown|latex|json|regex|unicode|css|js|rst|csv", what):
            continue
        ops = re.search(r"\.replace\(|translate\(|['\"]['\"]{1,3}|\+ ?['\"]|re\.sub|escape_|quote_|%s|\\\\'|f['\"]", t)
        if not ops:
            continue
        if verb in ("escape", "quote", "literal", "mogrify", "adapt", "bind", "sanitize"):
            shell = re.search(r"shell|cmd|command|arg|template", f.name, re.I)
            if shell:
                yield hit(f, f"`{f.name}` is hand-written command quoting.", "medium", cwe="CWE-78", signals=["validator"])
            elif sqlish:
                yield hit(f, f"`{f.name}` is hand-written quoting: check keys, identifiers, nested types and backslashes.",
                          "medium" if verb in ("escape", "quote", "literal", "mogrify") else "low", signals=["validator"])
        elif verb in ("normalize", "format", "render", "convert") and sqlish and re.search(r"f['\"]'\{|['\"]'['\"] ?\+|\"'%s'\"|'\\'%s\\''|\"'\{", t):
            yield hit(first_line(ctx, f, r"f['\"]'\{|['\"]'['\"] ?\+|\"'%s'\"|'\\'%s\\''|\"'\{"), f"`{f.name}` wraps values in quotes itself.", "high", signals=["validator"])


@detector("python/guard/command-sanitiser", "Command or shell sanitiser", "CWE-78", "medium", "medium", kind="guard", refs=("CVE-2026-68518",),
          bad=("def _sanitize_command(v):\n    for ch in ('&&', '|', '>'):\n        v = v.replace(ch, ' ')\n    return v\n",
               "BLOCKED_COMMANDS = ['rm', 'dd']\ndef is_allowed(cmd):\n    return cmd.split()[0] not in BLOCKED_COMMANDS\n"),
          good=("def f(v):\n    return v.replace('a', 'b')\n",))
def command_sanitiser(ctx: Ctx):
    """Removing shell operators or rejecting listed commands leaves newlines, '$()', quotes, options and cross-field splicing."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        ops = re.findall(r"['\"](&&|\|\||\||;|`|\$\(|>|>>|&)['\"]", t)
        listed = re.search(r"(BLOCK|DENY|DANGEROUS|FORBID|DISALLOW|BLACKLIST|ALLOWED|WHITELIST|SAFE)\w*(CMD|COMMAND|BIN|OPERATOR|CHAR|PATTERN)\w*", t, re.I)
        if len(set(ops)) >= 2 and re.search(r"\.replace\(|\.split\(| in |re\.", t) and re.search(r"sanit|clean|valid|check|safe|secure|split|command|cmd|shell|exec|action|run|mustache|escape|filter", f.name, re.I):
            yield hit(first_line(ctx, f, r"['\"](&&|\|\||\||;|`|\$\(|>|>>)['\"]"), f"`{f.name}` handles shell operators as text.", "medium", signals=["validator"])
        elif listed and re.search(r"cmd|command|shell|exec|allow|valid|safe", f.name, re.I):
            yield hit(first_line(ctx, f, re.escape(listed.group(0))), f"`{f.name}` decides by a command list.", "medium", signals=["validator"])


@detector("python/guard/deny-list", "Deny-list of dangerous names", "CWE-184", "medium", "medium", kind="guard", refs=("CVE-2025-71376",),
          bad=("_unsafe_globals = {'os': '*', 'subprocess': '*', 'builtins': {'eval', 'exec'}}\n", "BLOCKED_TAGS = ['script', 'iframe', 'object']\n",
               "FORBIDDEN_ATTRS = {'__class__', '__globals__', '__subclasses__'}\n"),
          good=("COLORS = {'red', 'blue'}\n", "SKIP = ['a', 'b']\n"))
def deny_list(ctx: Ctx):
    """Everything that is not on the list passes: look for what is missing."""
    rx = re.compile(r"(unsafe|blacklist|black_list|blocklist|block_list|denylist|deny_list|blocked|dangerous|forbidden|disallow|banned|prohibit|restricted|malicious|suspicious|evil|illegal|invalid_char|bad_)", re.I)
    for k in (ast.Assign, ast.AnnAssign):
        for n in ctx.nodes[k]:
            t = n.targets[0] if isinstance(n, ast.Assign) else n.target
            name = dotted(t)
            v = n.value
            if v is None or not rx.search(name.split(".")[-1]):
                continue
            if isinstance(v, ast.Call) and v.args:
                v = v.args[0] if not isinstance(v.args[0], ast.Constant) else v
            items = [x.value for x in ast.walk(v) if isinstance(x, ast.Constant) and isinstance(x.value, str)]
            if len(items) < 2 and not (items and len(items[0]) > 12):
                continue
            blob = " ".join(items).lower()
            cwe = ("CWE-502" if re.search(r"pickle|__reduce__|builtin|subprocess", blob) and re.search(r"global|pickle|import|module|operator|reduce", name + ctx.rel + blob, re.I) else
                   "CWE-94" if re.search(r"__class__|__globals__|__import__|eval|exec|__subclasses__|import", blob) else
                   "CWE-79" if re.search(r"script|iframe|javascript|onerror|onload", blob) else
                   "CWE-78" if re.search(r"&&|\brm\b|\bsudo\b|[|;`]", blob) else "CWE-22" if ".." in blob or "/etc" in blob else
                   "CWE-918" if re.search(r"127\.0|169\.254|localhost|metadata", blob) else "CWE-89" if re.search(r"drop|insert|delete|update|--", blob) else "")
            if cwe:
                yield hit(n, f"`{name}` lists what is not allowed ({len(items)} entries); anything missing passes.", "medium" if len(items) > 2 else "low", cwe=cwe, signals=["validator"])


DANGEROUS_NAMES = {"os", "subprocess", "eval", "exec", "builtins", "__builtin__", "__builtins__", "socket", "pty", "marshal", "runpy", "shutil", "sys", "posix", "nt",
                   "commands", "popen2", "importlib", "ctypes", "pickle", "compile", "__import__", "open", "system", "popen", "script", "iframe", "object", "embed",
                   "onerror", "onload", "javascript", "vbscript", "data", "style", "__class__", "__globals__", "__subclasses__", "__mro__", "__base__", "__bases__",
                   "file", "input", "globals", "locals", "getattr", "setattr", "delattr", "vars"}


@detector("python/guard/inline-deny-list", "Comparison with a list of dangerous names", "CWE-184", "medium", "medium", kind="guard", refs=("CVE-2026-22607",),
          bad=("def unsafe(node):\n    if node.module in ('os', 'subprocess', 'socket', 'pty'):\n        return True\n",),
          good=("def f(x):\n    return x in ('a', 'b', 'c')\n",))
def inline_deny_list(ctx: Ctx):
    """`x in ("os", "subprocess", ...)`: whatever the list forgets is allowed."""
    for c in ctx.nodes[ast.Compare]:
        if not any(isinstance(o, (ast.In, ast.NotIn)) for o in c.ops):
            continue
        items = [x.value for k in c.comparators for x in ast.walk(k) if isinstance(x, ast.Constant) and isinstance(x.value, str)]
        bad = [i for i in items if i.lower().strip("<: =(") in DANGEROUS_NAMES]
        if len(items) >= 3 and len(bad) >= max(2, 0.4 * len(items)):
            blob = " ".join(items).lower()
            cwe = ("CWE-79" if re.search(r"script|iframe|onerror", blob) else "CWE-502" if re.search(r"pickle|unpickl|fickle|serial", ctx.rel + ctx.low[:3000]) else "CWE-94")
            yield hit(c, f"Rejects {len(items)} listed names; anything missing passes.", "high", cwe=cwe, signals=["validator"])


@detector("python/guard/code-filter", "Filter or sandbox for evaluated code", "CWE-94", "high", "medium", kind="guard", refs=("CVE-2026-55546",),
          bad=("def safe_eval(expr):\n    if '__' in expr or 'import' in expr:\n        raise ValueError\n    return eval(expr, {'__builtins__': {}})\n",
               "def is_safe(code):\n    for bad in ('import', 'exec', 'open'):\n        if bad in code:\n            return False\n    return True\n"),
          good=("def f(code):\n    return code\n",))
def code_filter(ctx: Ctx):
    """Text checks and an empty __builtins__ do not contain Python: attributes reach every class."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        m = re.search(r"['\"]__builtins__['\"]\s*:|['\"](__|import|exec|eval|__import__|lambda|os\.|__class__)['\"]\s*(in|,|\))", t)
        if m and re.search(r"safe|valid|check|eval|exec|run|sandbox|sanit|filter|restrict|expr|code|script|allow", f.name, re.I):
            yield hit(first_line(ctx, f, r"__builtins__|['\"](__|import|exec|eval|__import__|lambda|os\.|__class__)['\"]"), f"`{f.name}` filters code as text or empties __builtins__.", "high" if "eval(" in t or "exec(" in t else "medium", signals=["validator"])
        elif re.search(r"safe\w*_?(eval|exec|call|format|attr)|sandbox", f.name, re.I) or (re.search(r"\b(getattr|setattr)\(", t) and re.search(r"sandbox|is_safe_attribute|is_safe_callable", t)):
            yield hit(f, f"`{f.name}` is part of a sandbox: follow every way to reach an attribute or callable that skips the check.", "medium", signals=["validator"])
        elif re.search(r"ast\.(walk|parse|NodeVisitor)|NodeVisitor", t) and re.search(r"safe|valid|check|sandbox|allow|restrict|secure", f.name, re.I):
            yield hit(f, f"`{f.name}` allows or rejects syntax nodes: check attributes, comprehensions, format strings and f-strings.", "low", signals=["validator"])


@detector("python/guard/regex-anchor", "Security regular expression that does not match the whole value", "CWE-20", "medium", "low", kind="guard",
          bad=("import re\ndef validate_name(n):\n    if not re.match('[a-z]+', n):\n        raise ValueError\n", "import re\ndef is_valid_host(h):\n    return re.match(r'^[a-z.]+$', h)\n"),
          good=("import re\ndef validate_name(n):\n    return re.fullmatch('[a-z]+', n)\n",))
def regex_anchor(ctx: Ctx):
    """re.match without an end anchor accepts any suffix; '$' also accepts a trailing newline."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        if n not in ("re.match", "re.search") or not c.args or not isinstance(c.args[0], ast.Constant) or not isinstance(c.args[0].value, str):
            continue
        func = ctx.func_of(c)
        if func is None or not re.search(r"valid|check|safe|verify|allow|is_|sanit|ensure", func.name, re.I):
            continue
        pat = c.args[0].value
        if pat.endswith("\\Z") or (n == "re.search" and not pat.startswith("^")):
            continue
        topic = func.name + " " + " ".join(ctx.params(func))
        cwe = ("CWE-601" if re.search(r"redirect|next", topic, re.I) else "CWE-918" if re.search(r"url|uri|host|domain", topic, re.I) else
               "CWE-22" if re.search(r"path|file|dir", topic, re.I) else "CWE-78" if re.search(r"cmd|command|arg|shell", topic, re.I) else
               "CWE-89" if re.search(r"sql|table|column|identifier|query", topic, re.I) else "CWE-20")
        yield hit(c, f"`{func.name}` uses `{n}` with {'a `$` anchor (a trailing newline passes)' if pat.endswith('$') else 'no end anchor (any suffix passes)'}.",
                  "low" if pat.endswith("$") else "medium", cwe=cwe, signals=["validator"])


@detector("python/guard/type-check", "Serialised type allow-list", "CWE-502", "medium", "medium", kind="guard",
          bad=("import pickle\nclass U(pickle.Unpickler):\n    def find_class(self, module, name):\n        if module.startswith('mypkg'):\n            return super().find_class(module, name)\n        raise ValueError\n",),
          good=("def find(self, a):\n    return a\n",))
def type_check(ctx: Ctx):
    """find_class / allow-listed modules: a prefix test, or one listed module that reaches os, opens the rest."""
    for f in ctx.funcs:
        if f.name in ("find_class", "persistent_load") or re.search(r"(allowed|trusted|safe|whitelist|allow)\w*(class|type|module|global)", f.name, re.I):
            t = ctx.func_text(f)
            if re.search(r"startswith|in |getattr|import|super\(\)", t):
                yield hit(f, f"`{f.name}` decides which classes may be loaded.", "high" if "startswith" in t else "medium", signals=["validator"])
