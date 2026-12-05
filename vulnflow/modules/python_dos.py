"""Denial-of-service modules: regular expressions with super-linear matching, unbounded work or memory."""
from __future__ import annotations

import ast
import re
import warnings

from . import Ctx, detector, dotted, hit

try:                                   # Python 3.11+: the stdlib regex parser (read only: nothing is matched)
    from re import _parser as sre_parse, _constants as sre
except ImportError:                    # pragma: no cover
    import sre_parse
    import sre_constants as sre

RE_FUNCS = {"re.compile", "re.match", "re.search", "re.sub", "re.subn", "re.findall", "re.finditer", "re.split", "re.fullmatch",
            "regex.compile", "regex.match", "regex.search", "regex.sub", "re.template"}
INF = sre.MAXREPEAT
ALPHABET = [chr(c) for c in range(32, 127)] + ["\n", "\t", "é"]


def _charset(items) -> set[str]:
    """Sample characters a single-character token accepts."""
    out: set[str] = set()
    for op, av in items:
        if op is sre.LITERAL:
            out.add(chr(av))
        elif op is sre.NOT_LITERAL:
            out |= {c for c in ALPHABET if c != chr(av)}
        elif op is sre.ANY:
            out |= set(ALPHABET) - {"\n"}
        elif op is sre.RANGE:
            out |= {c for c in ALPHABET if av[0] <= ord(c) <= av[1]}
        elif op is sre.CATEGORY:
            name = str(av).lower()
            neg = "not_" in name
            test = (str.isdigit if "digit" in name else str.isspace if "space" in name else lambda c: c.isalnum() or c == "_")
            out |= {c for c in ALPHABET if test(c) != neg}
        elif op is sre.IN:
            sub = [x for x in av if x[0] is not sre.NEGATE]
            s = _charset(sub)
            out |= (set(ALPHABET) - s) if any(x[0] is sre.NEGATE for x in av) else s
    return out


SINGLE = {sre.LITERAL, sre.NOT_LITERAL, sre.ANY, sre.IN}


def _first(seq) -> set[str]:
    """Characters that can start a match of the sequence."""
    out: set[str] = set()
    for op, av in seq:
        if op in SINGLE:
            return out | _charset([(op, av)])
        if op in (sre.MAX_REPEAT, sre.MIN_REPEAT) or str(op) == "POSSESSIVE_REPEAT":
            out |= _first(av[2])
            if av[0] > 0:
                return out
        elif op is sre.SUBPATTERN:
            out |= _first(av[3])
            if not _nullable(av[3]):
                return out
        elif op is sre.BRANCH:
            for b in av[1]:
                out |= _first(b)
            if not any(_nullable(b) for b in av[1]):
                return out
    return out


def _nullable(seq) -> bool:
    for op, av in seq:
        if op in SINGLE:
            return False
        if op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            if av[0] > 0 and not _nullable(av[2]):
                return False
        elif op is sre.SUBPATTERN:
            if not _nullable(av[3]):
                return False
        elif op is sre.BRANCH:
            if not any(_nullable(b) for b in av[1]):
                return False
    return True


def _unbounded(op, av) -> bool:
    return op in (sre.MAX_REPEAT, sre.MIN_REPEAT) and (av[1] is INF or av[1] > 50)


def _unwrap(seq):
    seq = list(seq)
    while len(seq) == 1 and seq[0][0] is sre.SUBPATTERN:
        seq = list(seq[0][1][3])
    return seq


def analyse(pattern: str, flags: int = 0) -> tuple[str, str]:
    """('high'|'medium'|'', reason): exponential or polynomial matching time."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = sre_parse.parse(pattern, flags)
    except Exception:
        return "", ""
    best = ("", "")

    def note(level, why):
        nonlocal best
        if level == "high" or not best[0]:
            best = (level, why) if best[0] != "high" else best

    def walk(seq, in_loop=False):
        seq = list(seq)
        for i, (op, av) in enumerate(seq):
            if _unbounded(op, av):
                inner = _unwrap(av[2])
                # (a+)+  /  (a*b?)*: the loop body itself ends in a loop and can be re-entered by the same characters
                loops = [(o, a) for o, a in inner if _unbounded(o, a)]
                if loops:
                    req = [x for x in inner if not (x[0] in (sre.MAX_REPEAT, sre.MIN_REPEAT) and x[1][0] == 0) and not _unbounded(*x) and x[0] is not sre.AT]
                    sep = set()
                    for x in req:
                        sep |= _first([x])
                    inside = set().union(*(_first(a[2]) for _, a in loops))
                    if not req:
                        note("high", "nested quantifiers: the same text can be split between the inner and outer loop")
                    elif sep & inside and not any(_first([x]).isdisjoint(inside) for x in req):
                        note("high", "nested quantifiers whose separator also matches inside the loop")
                for o, a in inner if len(inner) == 1 else []:
                    if o is sre.BRANCH:
                        firsts = [_first(b) for b in a[1]]
                        for x in range(len(firsts)):
                            for y in range(x + 1, len(firsts)):
                                common = firsts[x] & firsts[y]
                                if common and all(len(list(b)) == 1 or any(_unbounded(*t) for t in b) for b in (a[1][x], a[1][y])):
                                    note("high", "repeated alternation whose branches match the same text")
                # X*Y* with overlap, separated only by optional parts: polynomial
                here = _first(av[2])
                for op2, av2 in seq[i + 1:]:
                    if _unbounded(op2, av2):
                        if len(here & _first(av2[2])) > 0:
                            rest_fails = i + 1 < len(seq)
                            if rest_fails:
                                note("medium", "adjacent loops over the same characters: quadratic backtracking")
                        break
                    if op2 in (sre.MAX_REPEAT, sre.MIN_REPEAT) and av2[0] == 0 or op2 is sre.SUBPATTERN and _nullable(av2[3]):
                        inner2 = _unwrap(av2[2] if op2 is not sre.SUBPATTERN else av2[3])
                        if any(_unbounded(*t) and here & _first(t[1][2]) for t in inner2 if t[0] in (sre.MAX_REPEAT, sre.MIN_REPEAT)):
                            note("medium", "adjacent loops over the same characters: quadratic backtracking")
                        continue
                    break
                walk(av[2], True)
            elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
                walk(av[2], in_loop)
            elif op is sre.SUBPATTERN:
                walk(av[3], in_loop)
            elif op is sre.BRANCH:
                for b in av[1]:
                    walk(b, in_loop)
            elif op in (sre.ASSERT, sre.ASSERT_NOT):
                walk(av[1], in_loop)
    walk(tree)
    if not best[0]:
        # an unanchored search that starts with a greedy loop and needs something after it: quadratic over long runs
        seq = [x for x in tree if x[0] is not sre.AT or x[1] not in (sre.AT_BEGINNING, sre.AT_BEGINNING_STRING)]
        anchored = len(seq) != len(list(tree)) and list(tree)[0][0] is sre.AT
        loops = [i for i, x in enumerate(seq) if _unbounded(*x)]
        if not anchored and loops and loops[0] == 0 and len(seq) > 1:
            best = ("low", "unanchored pattern that starts with a loop: quadratic on long runs")
    return best


@detector("python/redos/regex", "Regular expression with super-linear matching time", "CWE-1333", "medium", "medium",
          bad=("import re\nR = re.compile(r'^(a+)+$')\n", "import re\ndef f(s):\n    return re.match(r'(\\w+\\s*)+:', s)\n", "import re\nX = re.compile(r'(\\s*\\s*)x')\n"),
          good=("import re\nR = re.compile(r'^[a-z]+$')\n", "import re\nR = re.compile(r'(\\d+)-(\\d+)')\n"))
def redos(ctx: Ctx):
    """Nested or adjacent quantifiers over the same characters: a short crafted text keeps the matcher busy for minutes."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        if n not in RE_FUNCS or not c.args:
            continue
        a = c.args[0]
        if isinstance(a, ast.Name):
            func = ctx.func_of(c)
            vals = ctx.values_of(a.id, func) or ([ctx.consts[a.id]] if a.id in ctx.consts else [])
            a = vals[0] if vals else a
        text = ""
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            text = a.value
        else:
            text = _const_text(ctx, a)
        if len(text) < 4:
            continue
        flags = 0
        ftxt = ast.unparse(c)
        if re.search(r"re\.(X|VERBOSE)\b", ftxt):
            flags |= re.X
        level, why = analyse(text, flags)
        if level and level != "low":
            yield hit(c, f"`{text[:50]}`: {why}.", "high" if level == "high" else "medium" if isinstance(a, ast.Constant) else "low", signals=["exponential"] if level == "high" else [])
        elif level == "low":
            yield hit(c, f"`{text[:50]}`: {why}.", "low", signals=["weak-redos"])


def _module_names(ctx: Ctx) -> dict[str, ast.AST]:
    if not hasattr(ctx, "_mod_names"):
        out: dict[str, ast.AST] = {}
        for n in ctx.nodes[ast.Assign]:
            if ctx.func_of(n) is None and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                out.setdefault(n.targets[0].id, n.value)
        ctx._mod_names = out
    return ctx._mod_names


def _const_text(ctx: Ctx, node, depth: int = 0) -> str:
    """Text of a pattern: literals, concatenations, f-strings, % and .format() of other module-level constants."""
    if depth > 12 or node is None:
        return ""
    go = lambda x: _const_text(ctx, x, depth + 1)                         # noqa: E731
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else node.value.decode("latin-1") if isinstance(node.value, bytes) else ""
    if isinstance(node, ast.Name):
        return go(_module_names(ctx).get(node.id))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return go(node.left) + go(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left = go(node.left)
        vals = [go(v) for v in node.right.elts] if isinstance(node.right, ast.Tuple) else [go(node.right)]
        if isinstance(node.right, ast.Dict):
            m = {k.value: go(v) for k, v in zip(node.right.keys, node.right.values) if isinstance(k, ast.Constant)}
            return re.sub(r"%\((\w+)\)s", lambda x: m.get(x.group(1), "x"), left)
        it = iter(vals)
        return re.sub(r"%s", lambda x: next(it, "x") or "x", left)
    if isinstance(node, ast.JoinedStr):
        return "".join(go(x) if isinstance(x, ast.Constant) else go(x.value) or "x" for x in node.values)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        kw = {k.arg: go(k.value) for k in node.keywords if k.arg}
        pos = [go(a) for a in node.args]
        it = iter(pos)
        return re.sub(r"\{(\w*)\}", lambda x: kw.get(x.group(1)) or (pos[int(x.group(1))] if x.group(1).isdigit() and int(x.group(1)) < len(pos) else next(it, "x") if not x.group(1) else x.group(0)), go(node.func.value))
    if isinstance(node, ast.Call) and node.args and dotted(node.func).split(".")[-1] in ("compile", "encode", "latin1", "tobytes"):
        return go(node.args[0])
    return ""


@detector("python/redos/constant", "Pattern constant with super-linear matching time", "CWE-1333", "medium", "medium", refs=("CVE-2022-1930", "CVE-2026-77387"),
          bad=("TYPE_REGEX = r'^[a-z]+(\\[([1-9]\\d*)*\\])*$'\n",),
          good=("NAME_PATTERN = r'^[a-z]+$'\n",))
def redos_constant(ctx: Ctx):
    """The pattern is stored in a constant and matched elsewhere."""
    bad: dict[str, tuple] = {}
    for n in ctx.nodes[ast.Assign]:
        t = dotted(n.targets[0]).split(".")[-1]
        v = n.value
        compiled = isinstance(v, ast.Call) and ctx.name(v.func) in RE_FUNCS and v.args
        text = _const_text(ctx, v.args[0] if compiled else v)
        if len(text) < 6 or not (compiled or re.search(r"re(gex|gexp)?$|pattern|_rx$|format$", t, re.I)):
            continue
        flags = re.X if re.search(r"re\.(X|VERBOSE)\b", ast.unparse(v)) or re.search(r"\n\s{4,}", text) else 0
        level, why = analyse(text, flags)
        if level in ("high", "medium"):
            bad[t] = (level, why)
            if not compiled:
                yield hit(n, f"`{t}`: {why}.", level)
    for t in (ast.List, ast.Tuple, ast.Dict):          # rule tables of lexers and parsers
        for n in ctx.nodes[t]:
            p = ctx.parent.get(n)
            if isinstance(p, (ast.Assign, ast.AnnAssign)) and re.search(r"re(gex|gexp)|pattern|rules?$|tokens?$|lex", dotted(p.targets[0] if isinstance(p, ast.Assign) else p.target), re.I):
                for x in ast.walk(n):
                    if isinstance(x, ast.Constant) and isinstance(x.value, str) and len(x.value) > 7 and re.search(r"[*+]", x.value):
                        level, why = analyse(x.value)
                        if level in ("high", "medium"):
                            yield hit(x, f"rule table: {why}.", level)
    for c in ctx.calls:                        # where it is matched
        last = dotted(c.func).split(".")[-1]
        if last not in ("match", "search", "sub", "findall", "finditer", "fullmatch", "split"):
            continue
        recv = dotted(c.func.value).split(".")[-1] if isinstance(c.func, ast.Attribute) else ""
        arg = dotted(c.args[0]).split(".")[-1] if c.args else ""
        for k in (recv, arg):
            if k in bad:
                yield hit(c, f"matches `{k}`: {bad[k][1]}.", bad[k][0])
                break


@detector("python/redos/dynamic", "Regular expression built from data", "CWE-1333", "medium", "low", refs=("CVE-2026-55520",),
          bad=("import re\ndef f(pattern, s):\n    return re.match(pattern, s)\n", "import re\ndef c(rule):\n    return re.compile(rule.replace('*', '.*'))\n"),
          good=("import re\ndef f(word, s):\n    return re.match(re.escape(word), s)\n", "import re\ndef f(s):\n    return re.match('a', s)\n"))
def redos_dynamic(ctx: Ctx):
    """Whoever chooses the pattern (or the wildcards turned into `.*`) chooses the matching time."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        func = ctx.func_of(c)
        if n not in RE_FUNCS or not c.args or func is None or not ctx.dynamic(c.args[0], func):
            continue
        ft = ctx.func_text(func)
        if "escape(" in ast.unparse(c.args[0]) or ctx.origin(c.args[0], c) not in ("param", "request", "self"):
            continue
        wild = bool(re.search(r"replace\(\s*r?['\"]\\*\*['\"]|['\"]\.\*\??['\"]|fnmatch|wildcard|glob", ft))
        o = ctx.origin(c.args[0], c)
        if wild or o in ("request", "param"):
            yield hit(c, f"The pattern comes from {o}" + (" and wildcards become `.*`" if wild else "") + ".", "high" if o == "request" else "medium" if wild and "escape(" not in ft else "low",
                      signals=["wildcard"] if wild else [])


@detector("python/dos/kdf", "Key-derivation cost taken from the message", "CWE-400", "high", "medium", refs=("CVE-2023-6681",),
          bad=("from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\ndef key(salt, p2c):\n    return PBKDF2HMAC(algorithm=H, length=16, salt=salt, iterations=p2c)\n",),
          good=("from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\ndef key(salt):\n    return PBKDF2HMAC(algorithm=H, length=16, salt=salt, iterations=100000)\n",))
def kdf(ctx: Ctx):
    """An iteration count, memory cost or key length from a token or header lets one message use minutes of CPU."""
    for c in ctx.calls:
        last = dotted(c.func).split(".")[-1]
        func = ctx.func_of(c)
        if func is None or last not in ("PBKDF2HMAC", "pbkdf2_hmac", "scrypt", "Scrypt", "PBKDF2", "bcrypt_kdf", "kdf", "hash_secret_raw"):
            continue
        for i, v in [*enumerate(c.args), *[(k.arg, k.value) for k in c.keywords]]:
            if (i in ("iterations", "count", "n", "N", "rounds", "time_cost", "memory_cost", "dkLen", "length") or i == 3) and ctx.dynamic(v, func) and ctx.origin(v, c) in ("param", "request"):
                if not re.search(r"max|limit|>\s*[\w.]*\d{3,}|MAX", ctx.func_text(func)):
                    yield hit(c, f"`{last}`: the cost ({ast.unparse(v)[:30]}) is not limited.", "medium")
                break


@detector("python/dos/decompression", "Decompression without an output limit", "CWE-400", "high", "medium", refs=("CVE-2026-59939",),
          bad=("import zlib\ndef f(data):\n    return zlib.decompress(data)\n", "import gzip, io\ndef f(body):\n    return gzip.GzipFile(fileobj=io.BytesIO(body)).read()\n"),
          good=("import zlib\ndef f(d):\n    return zlib.decompressobj().decompress(d, 1000)\n", "import gzip, io\ndef f(body, n):\n    return gzip.GzipFile(fileobj=io.BytesIO(body)).read(n)\n"))
def decompression(ctx: Ctx):
    """A few kilobytes expand to gigabytes: the output size must be limited before it is produced."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        func = ctx.func_of(c)
        if func is None:
            continue
        limited = bool(re.search(r"max_(length|size|bytes|output|decompress\w*|len)|MAX_|size_limit|limit", ctx.func_text(func)))
        net = bool(re.search(r"response|request|header|encoding|body|content|message|frame|payload|recv|packet|token", ctx.func_text(func) + ctx.rel, re.I))
        if n in ("zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress", "brotli.decompress", "zstandard.decompress", "snappy.decompress", "lz4.frame.decompress", "zstd.decompress") \
                and c.args and ctx.dynamic(c.args[0], func) and ctx.kw(c, "max_length") is None:
            yield hit(c, f"`{n}` expands the whole input.", "low" if limited or not net else "medium", signals=["decompression"])
        elif isinstance(c.func, ast.Attribute) and c.func.attr == "read" and not c.args and isinstance(c.func.value, ast.Call) and \
                ctx.name(c.func.value.func) in ("gzip.GzipFile", "gzip.open", "bz2.BZ2File", "lzma.LZMAFile") and "fileobj" in ast.unparse(c.func.value):
            yield hit(c, "The whole stream is expanded in memory.", "low" if limited or not net else "medium", signals=["decompression"])
        elif isinstance(c.func, ast.Attribute) and c.func.attr in ("decompress", "decode") and len(c.args) == 1 and re.search(r"decompress|inflat|zlib|gzip|brotli", dotted(c.func.value), re.I) and \
                "decompress" in ctx.low and not n.startswith(("zlib.", "gzip.")):
            yield hit(c, "Streaming decompression without an output limit.", "low", signals=["decompression"])


@detector("python/dos/message-limit", "Message parser without a size or count limit", "CWE-400", "medium", "low", refs=("CVE-2023-30798", "CVE-2021-21419"),
          bad=("class MultiPartParser:\n    def __init__(self, headers, stream):\n        self.items = []\n    def on_part_begin(self):\n        self.items.append(1)\n",),
          good=("class MultiPartParser:\n    def __init__(self, headers, stream, max_files=100):\n        self.items = []\n    def on_part_begin(self):\n        self.items.append(1)\n",))
def message_limit(ctx: Ctx):
    """Multipart, WebSocket and frame parsers need limits for parts, fields, header lines and message length."""
    for k in ctx.classes:
        if not re.search(r"(multi_?part|form|web_?socket|frame|chunk|message|header|packet|connection|protocol)\w*(parser|reader|decoder|handler|protocol|websocket|receiver|socket)?$", k.name, re.I) or \
                not re.search(r"pars|read|decod|protocol|websocket|socket|receiv", k.name, re.I):
            continue
        t = "\n".join(ctx.lines[k.lineno - 1:k.end_lineno])
        if re.search(r"max_?\w*|limit|maximum|MAX", t) or not re.search(r"\.append\(|\+=|\.extend\(|bytearray", t) or k.end_lineno - k.lineno < 4:
            continue
        init = next((m for m in k.body if getattr(m, "name", "") == "__init__"), k)
        yield hit(init, f"`{k.name}` collects data and has no limit of any kind.", "medium" if re.search(r"multi_?part|websocket", k.name, re.I) else "low")


@detector("python/dos/varint", "Variable-length integer without a size limit", "CWE-400", "high", "medium", refs=("CVE-2026-59980",),
          bad=("def decode(data):\n    n = shift = 0\n    for b in data:\n        pass\n    while True:\n        b = data.pop()\n        n += (b & 127) << shift\n        shift += 7\n        if not b & 128:\n            return n\n",),
          good=("def decode(data):\n    n = shift = 0\n    while True:\n        b = data.pop()\n        n += (b & 127) << shift\n        shift += 7\n        if shift > 63:\n            raise ValueError\n        if not b & 128:\n            return n\n",))
def varint(ctx: Ctx):
    """Continuation bytes are added for as long as the sender likes: the integer grows and every step costs more."""
    for w in ctx.nodes[ast.While]:
        func = ctx.func_of(w)
        body = "\n".join(ctx.lines[w.lineno - 1:w.end_lineno])
        f2 = ""
        if func is not None and re.search(r"<<\s*\w*shift|\*\s*128|shift\s*\+=\s*7|<<=?\s*\(?7", body + f2) and not re.search(r"shift\s*[>=]{1,2}\s*\d|max|limit|len\(\w+\)\s*[<>]", body, re.I):
            yield hit(w, "A variable-length integer is read without a size limit.", "medium", signals=["varint"])


@detector("python/dos/unbounded", "Work or memory controlled by the input", "CWE-400", "medium", "low", default=False,
          bad=("import zlib\ndef f(data):\n    return zlib.decompress(data)\n", "def h(request):\n    return request.stream.read()\n",
               "def p(n):\n    return [0] * int(n)\n"),
          good=("import zlib\ndef f(d):\n    return zlib.decompressobj().decompress(d, 1000)\n",))
def unbounded(ctx: Ctx):
    """Decompression, body reads, allocations and loops whose size the sender chooses, without a limit."""
    for c in ctx.calls:
        n = ctx.name(c.func)
        last = n.split(".")[-1]
        func = ctx.func_of(c)
        if func is None:
            continue
        ft = ctx.func_text(func)
        limited = bool(re.search(r"max_|limit|_MAX|MAX_|maximum", ft))
        if n in ("zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress", "brotli.decompress", "zstandard.decompress", "snappy.decompress") and c.args and ctx.dynamic(c.args[0], func):
            if ctx.kw(c, "max_length") is None:
                yield hit(c, f"`{n}` expands the whole input: a small message can fill memory.", "low" if limited else "medium", signals=["decompression"])
        elif last == "decompress" and isinstance(c.func, ast.Attribute) and len(c.args) == 1 and not n.startswith(("zlib", "gzip")) and ctx.origin(c.args[0], c):
            yield hit(c, "Decompression without an output limit.", "low" if limited else "medium", signals=["decompression"])
        elif last in ("read", "readline", "readlines", "body", "json", "form", "get_data") and not c.args and isinstance(c.func, ast.Attribute) and \
                re.search(r"(request|req|stream|rfile|response|resp|socket|sock|conn|reader|upload|content)", dotted(c.func.value), re.I) and not limited:
            yield hit(c, "The whole message is read without a size limit.", "low", signals=["read-all"])
        elif n == "PIL.Image.open":
            yield hit(c, "Image dimensions are chosen by the file.", "low")
    for b in ctx.nodes[ast.BinOp]:
        if isinstance(b.op, (ast.Mult, ast.Pow, ast.LShift)) and isinstance(b.left, (ast.List, ast.Constant)) and not isinstance(b.right, ast.Constant):
            if isinstance(b.left, ast.Constant) and not isinstance(b.left.value, (str, bytes)) and isinstance(b.op, ast.Mult):
                continue
            if ctx.origin(b.right, b) in ("param", "request") and re.search(r"int\(|size|count|length|len|width|num|^n$", ast.unparse(b.right)) and not re.search(r"\blen\(", ast.unparse(b.right)):
                yield hit(b, "An allocation is sized by a value from outside.", "low", signals=["allocation"])
    for w in ctx.nodes[ast.While]:
        func = ctx.func_of(w)
        if func is not None and isinstance(w.test, ast.Constant) and w.test.value and re.search(r"pars|read|decode|scan|token|lex|unpack|consume|skip|header|chunk", func.name, re.I):
            body = "\n".join(ctx.lines[w.lineno - 1:w.end_lineno])
            if not re.search(r"\bbreak\b|\breturn\b|\braise\b", body):
                yield hit(w, "An endless loop in a parser without an exit.", "medium", signals=["loop"])
    for f in ctx.funcs:
        if re.search(r"pars|decode|load|visit|flatten|convert|walk|render|resolve|expand|process|read|traverse|normali", f.name, re.I):
            t = ctx.func_text(f)
            calls = re.findall(rf"(?:self\.|cls\.|\b){re.escape(f.name)}\(", t)
            if len(calls) > 1 and not re.search(r"depth|level|recursion|max_|limit|seen|visited", t, re.I):
                yield hit(f, f"`{f.name}` calls itself without a depth limit: nested input exhausts the stack.", "low", signals=["recursion"])

