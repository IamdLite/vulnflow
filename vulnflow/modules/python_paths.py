"""Path modules beyond join(): resolvers, values that are "a URL or a file", names chosen by the other side."""
from __future__ import annotations

import ast
import re

from . import Ctx, detector, dotted, hit

SAFE = re.compile(r"secure_filename|safe_join|is_relative_to|commonpath|relative_to\(|basename\(|sanitize_?(file|path|name)|validate_(path|file)|is_safe_path|check_path|"
                  r"within|contain|traversal|startswith\(")
NAMES = re.compile(r"path|file|dir|folder|location|root|template|subdir|resource|asset", re.I)


@detector("python/path/resolver", "Function that turns a name into a path", "CWE-22", "high", "medium", refs=("CVE-2026-40576", "CVE-2026-34726", "CVE-2008-0252"),
          bad=("import os\ndef get_excel_path(filename):\n    if os.path.isabs(filename):\n        return filename\n    return os.path.join(BASE, filename)\n",
               "import os\nclass S:\n    def _get_file_path(self):\n        return os.path.join(self.storage_path, 'session-' + self.id)\n",
               "class W:\n    def copy_root(self):\n        subdir = self.render(self.t.subdirectory)\n        return self.t.local_path / subdir\n"),
          good=("import os\ndef data_path():\n    return os.path.join(BASE, 'data.json')\n",
                "import os\ndef get_path(root, name):\n    p = os.path.realpath(os.path.join(root, name))\n    if os.path.commonpath([root, p]) != root:\n        raise ValueError\n    return p\n"))
def resolver(ctx: Ctx):
    """Every caller relies on it, so one missing containment check here is reachable from all of them."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if ctx.body_lines(f) > 60 or not (NAMES.search(f.name) or re.search(r"resolve|locate|lookup", f.name)):
            continue
        if re.search(r"is_relative_to\(|commonpath\(|safe_join\(|secure_filename\(", t):
            continue
        safe = SAFE.search(t)
        for r in ast.walk(f):
            if not isinstance(r, ast.Return) or r.value is None or ctx.func_of(r) is not f:
                continue
            vals = [r.value]
            if isinstance(r.value, ast.Name):
                vals += ctx.values_of(r.value.id, f)
            for v in vals:
                parts = []
                for x in ast.walk(v):
                    if isinstance(x, ast.Call):
                        n = ctx.name(x.func)
                        if n in ("os.path.join", "posixpath.join", "os.path.abspath", "os.path.normpath", "pathlib.Path", "str") and len(x.args) > 1:
                            parts += x.args[1:]
                        elif isinstance(x.func, ast.Attribute) and x.func.attr == "joinpath":
                            parts += x.args
                        elif isinstance(x.func, ast.Attribute) and x.func.attr == "join" and x.args and isinstance(x.args[0], (ast.List, ast.Tuple)) and \
                                re.search(r"sep|['\"]/['\"]", ast.unparse(x.func.value)):
                            parts += x.args[0].elts[1:]
                    elif isinstance(x, ast.BinOp) and isinstance(x.op, ast.Div):
                        parts.append(x.right)
                dyn = [p for p in parts if ctx.dynamic(p, f) and ctx.origin(p, r) in ("param", "self", "request")]
                if dyn:
                    o = {ctx.origin(p, r) for p in dyn}
                    absolute = bool(re.search(r"isabs\(|is_absolute\(", t))
                    yield hit(r, f"`{f.name}` joins `{ast.unparse(dyn[0])[:40]}` ({'/'.join(sorted(o))})" + (" and lets absolute paths through" if absolute and not safe else "")
                              + ("" if safe else " without a containment check") + ".",
                              "low" if safe else "high" if absolute else "medium" if "param" in o or "request" in o else "low", signals=["resolver"] + (["absolute"] if absolute else []))
                    break


@detector("python/path/url-or-file", "Value that may be a URL, data or a local file", "CWE-22", "high", "medium", refs=("CVE-2025-61784",),
          bad=("import os\ndef to_b64(image):\n    if image.startswith('http'):\n        return get(image)\n    elif os.path.exists(image):\n        return open(image, 'rb').read()\n",),
          good=("import os\ndef read(path):\n    if os.path.exists(path):\n        return open(path).read()\n",))
def url_or_file(ctx: Ctx):
    """When the value comes from a message or API call, the sender can name any file the process can read (or any internal URL)."""
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if not re.search(r"['\"](https?(://)?|data:|file:|s3:|gs:|ftp)|urlparse|is_url|base64|b64decode", t):
            continue
        for c in ast.walk(f):
            if not isinstance(c, ast.Call) or ctx.func_of(c) is not f or not c.args:
                continue
            n = ctx.name(c.func)
            if n in ("open", "io.open", "os.path.exists", "os.path.isfile", "aiofiles.open", "PIL.Image.open", "pathlib.Path") and isinstance(c.args[0], (ast.Name, ast.Attribute, ast.Subscript)):
                v = ast.unparse(c.args[0])
                if ctx.origin(c.args[0], c) not in ("param", "request") or not ctx.dynamic(c.args[0], f):
                    continue
                if re.search(rf"(?:\b{re.escape(v)}\.startswith|urlparse\(\s*{re.escape(v)}|is_\w*url\w*\(\s*{re.escape(v)}|b64decode\(\s*{re.escape(v)}|['\"](?:https?://|data:|file://)\w*['\"] in {re.escape(v)}|match\([^)]*{re.escape(v)})", t):
                    yield hit(c, f"`{v}` is treated as a local file when it is not a URL.", "low" if SAFE.search(re.sub(r"startswith\(", "", t)) else "medium", signals=["url-or-file"])
                    break


@detector("python/path/untrusted-name", "File name taken from a message, header or metadata", "CWE-22", "high", "medium", refs=("CVE-2026-114140", "CVE-2025-67720", "CVE-2026-24486"),
          bad=("def save(out):\n    filename = out.metadata['filename']\n    open('d/' + filename, 'w')\n",
               "import os\ndef store(self, media, d):\n    name = getattr(media, 'file_name', None)\n    p = os.path.join(d, name)\n    return p\n",
               "import os\ndef dl(bucket, obj, dest):\n    path = os.path.join(dest, obj.key)\n    bucket.download_file(obj.key, path)\n"),
          good=("import os\ndef save(out):\n    filename = os.path.basename(out.metadata['filename'])\n    return filename\n",))
def untrusted_name(ctx: Ctx):
    """Attachment, upload, object-store, archive and Content-Disposition names may contain separators or be absolute."""
    src = re.compile(r"(\.metadata|\.headers|\.info|\.attachment\w*|\.disposition|params|\.meta)(\.get\(|\[)\s*['\"](file_?name|name|path|content-disposition)['\"]|"
                     r"getattr\(\s*\w+\s*,\s*['\"]file_?name['\"]|\.get_filename\(\)|\.(original_filename|file_name|remote_name|download_name)\b(?!\s*=)|"
                     r"content[-_]disposition.{0,40}(filename|findall|search|split)|\b(obj|key|blob|item|entry|object|s3_object|remote_file|asset|attachment)\.(key|filename)\b|"
                     r"\b(obj|content|item|s3_object)\[['\"](Key|name|filename)['\"]\]", re.I)
    use = re.compile(r"join\(|open\(|\bPath\(|/ ?\w*name|write_|save|download|makedirs|mkdir|splitext|\+ ?\w*name|resources|rename")
    for f in ctx.funcs:
        t = ctx.func_text(f)
        if not src.search(t) or not use.search(t):
            continue
        if re.search(r"secure_filename|basename\(|sanitize|slugify|safe_join|get_valid_filename|is_relative_to|commonpath|\.name\)", t):
            conf = "low"
        else:
            conf = "medium"
        for i in range(f.lineno - 1, min(f.end_lineno, len(ctx.lines))):
            line = ctx.lines[i]
            if src.search(line) and not line.lstrip().startswith(("#", "def ")) and "basename" not in line:
                yield hit(i + 1, f"`{f.name}` uses a name the other side chose.", conf, signals=["filename"])
                break


@detector("python/ssrf/host-suffix", "Host of a URL can be changed by the next part", "CWE-918", "high", "high", refs=("CVE-2026-47157",),
          bad=("def f(client, path):\n    return client.get(f'https://api.example.com{path}')\n", "def f(p):\n    url = 'https://api.example.com' + p\n    return url\n"),
          good=("def f(client, path):\n    return client.get(f'https://api.example.com/{path}')\n", "def f(port):\n    return f'https://api.example.com:{port}/'\n"))
def host_suffix(ctx: Ctx):
    """`https://api.example.com` + value: a value such as `.evil.org/` or `@evil.org/` sends the request (and its token) elsewhere."""
    rx = re.compile(r"^(https?|wss?)://[\w-]+(\.[\w-]+)+$")
    for n in ctx.nodes[ast.JoinedStr] + ctx.nodes[ast.BinOp]:
        if isinstance(n, ast.JoinedStr):
            if len(n.values) < 2 or not isinstance(n.values[0], ast.Constant) or not isinstance(n.values[1], ast.FormattedValue):
                continue
            first, nxt = n.values[0].value, n.values[1].value
        else:
            if not isinstance(n.op, ast.Add) or not isinstance(n.left, ast.Constant):
                continue
            first, nxt = n.left.value, n.right
        func = ctx.func_of(n)
        if not isinstance(first, str) or not rx.match(first) or not ctx.dynamic(nxt, func):
            continue
        if isinstance(nxt, ast.Call) and re.search(r"reverse|url_for|quote", dotted(nxt.func)):
            continue
        lit = [v for v in ctx.values_of(nxt.id, func)] if isinstance(nxt, ast.Name) else []
        if lit and all(ctx.literal_text(v).startswith("/") for v in lit):
            continue
        if re.search(r"(^|[._])(port|_?version)$", dotted(nxt)):
            continue
        o = ctx.origin(nxt, n)
        yield hit(n, f"`{first}` is followed directly by `{ast.unparse(nxt)[:40]}` ({o or 'local'}).", "medium" if o in ("param", "request") else "low")


@detector("python/path/url-path", "API path built from a value that is not encoded", "CWE-22", "medium", "low", refs=("CVE-2026-57496",),
          bad=("async def nl_get(path, client):\n    url = f'{BASE_URL}{path}'\n    return await client.get(url)\n", "def get(self, uid):\n    return self.session.get(f'{self.base_url}/users/{uid}')\n"),
          good=("from urllib.parse import quote\ndef get(self, uid):\n    return self.session.get(f'{self.base_url}/users/{quote(uid)}')\n",))
def url_path(ctx: Ctx):
    """`..`, `/`, `?` and `#` in the value select another endpoint of the API with the caller's credentials."""
    per = 0
    for n in ctx.nodes[ast.JoinedStr]:
        func = ctx.func_of(n)
        if func is None or len(n.values) < 2 or not isinstance(n.values[0], ast.FormattedValue):
            continue
        base = ast.unparse(n.values[0].value)
        if not re.search(r"(^|[._])(base_?url|api_?url|endpoint|base_?uri|api_?base|server_?url|host_?url|root_?url|_url|url)$", base, re.I):
            continue
        dyn = [v.value for v in n.values[1:] if isinstance(v, ast.FormattedValue) and ctx.origin(v.value, n) in ("param", "request") and "quote" not in ast.unparse(v.value)]
        if dyn and not re.search(r"quote\(|urlencode\(|uuid\.UUID|int\(", ctx.func_text(func)):
            per += 1
            if per > 12:
                return
            direct = len(n.values) == 2
            yield hit(n, f"`{ast.unparse(dyn[0])[:40]}` is placed in an API path as it is.", "medium" if direct else "low", signals=["url-path"])
