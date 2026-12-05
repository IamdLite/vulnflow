"""Dependency reachability: does the target call the code a dependency advisory fixed?

A vulnerable dependency is an upgrade task, but how urgent depends on use. For each dependency finding:

1. the advisory's fix commits (OSV.dev references and GIT ranges) give the functions the fix changed,
   read from the file *before* the fix (`fixes.py`, cached);
2. the target's own code (Python AST / JavaScript require-import bindings) is searched for imports of
   the package and calls of those functions.

Verdicts: ``called`` (a call site of a fixed function: listed), ``imported`` (the package is used, the
fixed functions are not called directly: they may still run underneath), ``not-imported`` (no import in
the target's code: transitive or tooling-only), ``unknown`` (no usable fix commit). It is a lightweight
signal, not a proof: dynamic dispatch and re-exports are not followed, and the note says which.
"""
from __future__ import annotations

import ast
import json
import re
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

import requests

from . import fixes, tools

OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
CACHE = tools.CACHE / "reach"
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "site-packages", "dist", "build", "__pycache__", ".tox"}
PY_ROOTS = ("src/", "lib/", "lib3/", "python/", "py/")
# distribution name -> import name, where they differ (the common cases; fix commits reveal the rest)
IMPORT_NAMES = {"pillow": "PIL", "pyyaml": "yaml", "beautifulsoup4": "bs4", "scikit-learn": "sklearn",
                "scikit-image": "skimage", "opencv-python": "cv2", "opencv-python-headless": "cv2",
                "opencv-contrib-python": "cv2", "python-dateutil": "dateutil", "pyjwt": "jwt", "pycryptodome": "Crypto",
                "pycryptodomex": "Cryptodome", "protobuf": "google.protobuf", "attrs": "attr", "python-jose": "jose",
                "psycopg2-binary": "psycopg2", "psycopg-binary": "psycopg", "python-multipart": "multipart",
                "pymongo": "pymongo", "dnspython": "dns", "pyopenssl": "OpenSSL", "markdown": "markdown",
                "msgpack-python": "msgpack", "python-ldap": "ldap", "ldap3": "ldap3", "pysaml2": "saml2",
                "python-magic": "magic", "pyzmq": "zmq", "pywin32": "win32api", "setuptools": "setuptools",
                "djangorestframework": "rest_framework", "django-cors-headers": "corsheaders", "gitpython": "git",
                "pygments": "pygments", "lxml": "lxml", "ruamel.yaml": "ruamel", "python-socketio": "socketio",
                "python-engineio": "engineio", "websocket-client": "websocket", "jinja2": "jinja2",
                "markupsafe": "markupsafe", "itsdangerous": "itsdangerous", "werkzeug": "werkzeug",
                "pyasn1": "pyasn1", "rsa": "rsa", "paramiko": "paramiko", "pynacl": "nacl", "pysnmp": "pysnmp",
                "tensorflow-cpu": "tensorflow", "tensorflow-gpu": "tensorflow", "torch": "torch", "mlflow": "mlflow"}


def import_names(dist: str) -> set[str]:
    d = dist.lower()
    out = {IMPORT_NAMES[d].split(".")[0]} if d in IMPORT_NAMES else set()
    base = d.removeprefix("python-").removesuffix("-binary").removesuffix("-python")
    out |= {base.replace("-", "_").replace(".", "_"), base.replace("-", "_").removeprefix("py")}
    return {m for m in out if m}


GENERIC = {"__init__", "main", "run", "get", "set", "call", "__call__", "parse", "load", "read", "open", "close",
           "write", "update", "init", "setup", "handle", "process", "validate", "check", "<module>"}


@dataclass
class Reach:
    status: str                                       # called | imported | not-imported | unknown
    functions: list[str] = field(default_factory=list)  # functions the fix changed
    sites: list[dict] = field(default_factory=list)   # {"file", "line", "call", "function"}
    imports: list[dict] = field(default_factory=list)  # {"file", "line", "module"}
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _osv(vid: str) -> dict:
    path = CACHE / f"osv-{re.sub(r'[^A-Za-z0-9-]', '_', vid)}.json"
    if path.is_file():
        return json.loads(path.read_text())
    try:
        r = requests.get(OSV_VULN.format(vid), timeout=30, headers={"User-Agent": "vulnflow-reach"})
        d = r.json() if r.ok else {}
    except (requests.RequestException, ValueError):
        return {}
    if d:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(d))
    return d


def fix_commits(advisory: dict) -> list[str]:
    urls = [r["url"] for r in advisory.get("references", []) if fixes.COMMIT_RX.search(r.get("url", ""))]
    for a in advisory.get("affected", []):
        for rg in a.get("ranges", []):
            repo = rg.get("repo", "")
            m = re.search(r"github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?$", repo)
            if rg.get("type") == "GIT" and m:
                urls += [f"https://github.com/{m.group(1)}/commit/{e['fixed']}" for e in rg.get("events", [])
                         if "fixed" in e]
    seen, out = set(), []
    for u in urls:
        m = fixes.COMMIT_RX.search(u)
        key = (m.group(1).lower(), m.group(2)[:12])
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out[:6]


def changed_functions(ids: list[str], import_as: set[str] | None = None) -> tuple[list[dict], str]:
    """[{"file", "module", "function", "qual"}] changed by the advisory's fix commits. PYSEC records often lack
    the commit their GHSA / CVE aliases carry, so aliases are followed until fix commits are found; failing
    that, dotted names in the advisory text rooted at the package (``PIL.ImageMath.eval``) are used."""
    queue, seen, texts, commits, found = [i for i in ids if i], set(), [], [], False
    while queue and len(seen) < 8:
        vid = queue.pop(0)
        if vid in seen:
            continue
        seen.add(vid)
        adv = _osv(vid)
        if not adv:
            continue
        found = True
        texts.append(f"{adv.get('summary', '')} {adv.get('details', '')}")
        commits += [c for c in fix_commits(adv) if c not in commits]      # union: one record may list only
        queue += [a for a in adv.get("aliases", []) if a not in seen and   # a version bump, another the fix
                  re.match(r"^(GHSA|CVE|PYSEC|GO|RUSTSEC)-", a)]
    commits = commits[:6]
    if not found:
        return [], "advisory not found on OSV.dev"
    out, native = [], False
    for url in commits:
        c = fixes.commit_from_url(url)
        if c is None:
            continue
        native = native or any(f.path.endswith((".c", ".h", ".cc", ".cpp", ".rs", ".go", ".pyx", ".java"))
                               for f in c.files)
        for fc in c.code_files()[:12]:
            src = fixes.file_at(c.repo, c.parent, fc.old_path or fc.path) if c.parent else None
            if not src:
                continue
            for qual, _, _ in fixes.functions_at(fc.path, src, fc.touched_old_lines()):
                out.append({"file": fc.path, "module": _module(fc.path), "function": qual.split(".")[-1], "qual": qual})
    if not out and import_as:
        for t in texts:                       # "PIL.ImageMath.eval in Pillow before 9.0.0 allows ..."
            for m in re.finditer(r"\b(" + "|".join(map(re.escape, sorted(import_as))) + r")((?:\.[A-Za-z_]\w*)+)\(?", t):
                parts = (m.group(1) + m.group(2)).split(".")
                out.append({"file": "", "module": ".".join(parts[:-1]), "function": parts[-1],
                            "qual": ".".join(parts[1:]), "from_text": True})
        if out:
            uniq = {d["qual"]: d for d in out}
            return list(uniq.values()), ""
    if not out:
        return [], ("the advisory lists no fix commit" if not commits else
                    "the fix is in native code (C / Rust / Cython extension)" if native else
                    "the fix commits change no function (data, configuration or module-level code)")
    uniq = {(d["file"], d["qual"]): d for d in out}
    return list(uniq.values()), ""


def default_export(qual: str) -> bool:
    return qual.startswith(("module.exports", "<anonymous")) or qual == "default"


def _testish(path: str) -> bool:
    return bool(re.search(r"(^|/)(tests?|docs?|examples?|scripts?|tools?|benchmarks?)/|^setup\.py$", path))


def _module(path: str) -> str:
    p = path
    for r in PY_ROOTS:
        if p.startswith(r):
            p = p[len(r):]
            break
    if p.endswith(".py"):
        p = p[:-3].replace("/", ".").removesuffix(".__init__")
    return p


# ------------------------------------------------------------------------------------------ target usage
def _files(root: Path, ext: tuple[str, ...]):
    for p in root.rglob("*"):
        if p.is_file() and p.name.endswith(ext) and not SKIP_DIRS.intersection(p.relative_to(root).parts[:-1]):
            if p.stat().st_size < 1_000_000:
                yield p


def py_usage(root: Path, modules: set[str]) -> tuple[list[dict], list[dict]]:
    """Imports of any of `modules` (top-level names) and every call through them: (imports, calls)."""
    imports, calls = [], []
    for p in _files(root, (".py",)):
        rel = p.relative_to(root).as_posix()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(p.read_text(encoding="utf-8", errors="ignore"))
        except (SyntaxError, ValueError):
            continue
        alias: dict[str, str] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.name.split(".")[0] in modules:
                        alias[(a.asname or a.name).split(".")[0] if not a.asname else a.asname] = \
                            a.name if a.asname else a.name.split(".")[0]
                        imports.append({"file": rel, "line": n.lineno, "module": a.name})
            elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0 and n.module.split(".")[0] in modules:
                for a in n.names:
                    alias[a.asname or a.name] = f"{n.module}.{a.name}"
                imports.append({"file": rel, "line": n.lineno, "module": n.module})
        if not alias:
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                name = _dotted(n.func)
                if not name:
                    continue
                head, _, rest = name.partition(".")
                if head in alias:
                    calls.append({"file": rel, "line": n.lineno, "call": alias[head] + ("." + rest if rest else "")})
                elif isinstance(n.func, ast.Attribute):          # method on an object of the package (best effort)
                    calls.append({"file": rel, "line": n.lineno, "call": "?." + n.func.attr, "method": True})
    return imports, calls


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id] + parts[::-1])
    return ""


REQ = r"""(?:const|let|var)\s+({[^}]*}|[\w$]+)\s*=\s*require\(\s*['"]{pkg}(?:/[^'"]*)?['"]\s*\)(?:\.([\w$]+))?"""
IMP = r"""import\s+([\w$]+\s*,\s*)?({[^}]*}|\*\s+as\s+[\w$]+|[\w$]+)?\s*from\s+['"]{pkg}(?:/[^'"]*)?['"]"""


def js_usage(root: Path, package: str) -> tuple[list[dict], list[dict]]:
    imports, calls = [], []
    pkg = re.escape(package)
    req, imp = re.compile(REQ.replace("{pkg}", pkg)), re.compile(IMP.replace("{pkg}", pkg))
    for p in _files(root, (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
        if p.name.endswith((".min.js", ".d.ts")):
            continue
        rel = p.relative_to(root).as_posix()
        text = p.read_text(encoding="utf-8", errors="ignore")
        if package not in text:
            continue
        bind: dict[str, str] = {}                      # local name -> package export ("default" or a name)
        for m in req.finditer(text):
            _bind(bind, m.group(1), m.group(2))
            imports.append({"file": rel, "line": text.count("\n", 0, m.start()) + 1, "module": package})
        for m in imp.finditer(text):
            if m.group(1):
                bind[m.group(1).strip(" ,")] = "default"
            if m.group(2):
                _bind(bind, m.group(2), None)
            imports.append({"file": rel, "line": text.count("\n", 0, m.start()) + 1, "module": package})
        for local, export in bind.items():
            for m in re.finditer(rf"(?<![\w$.]){re.escape(local)}\s*(?:\.\s*([\w$]+)\s*)?\(", text):
                fn = m.group(1) or (export if export != "default" else "default")
                if export not in ("default", "*") and m.group(1):
                    fn = m.group(1)
                calls.append({"file": rel, "line": text.count("\n", 0, m.start()) + 1,
                              "call": f"{package}.{fn}" if fn != "default" else package})
    return imports, calls


def _bind(bind: dict, spec: str, member: str | None) -> None:
    spec = spec.strip()
    if spec.startswith("{"):
        for part in spec.strip("{}").split(","):
            part = part.strip()
            if not part:
                continue
            name, _, local = part.partition(":") if ":" in part else part.partition(" as ")
            bind[(local or name).strip()] = name.strip()
    elif spec.startswith("*"):
        bind[spec.split()[-1]] = "*"
    else:
        bind[spec] = member or "default"


# ------------------------------------------------------------------------------------------ verdict
def assess(root: Path, package: str, ids: list[str], ecosystem: str = "") -> Reach:
    name = package.rsplit("@", 1)[0] if package.count("@") > (1 if package.startswith("@") else 0) else package
    eco = ecosystem or ("npm" if (root / "package.json").is_file() and not (root / "pyproject.toml").is_file()
                        else "PyPI")
    funcs, why = changed_functions(ids, import_names(name) if eco != "npm" else {name})
    if eco == "npm":
        imports, calls = js_usage(root, name)
    else:
        mods = {f["module"].split(".")[0] for f in funcs if f["file"].endswith(".py") and not
                _testish(f["file"])} | import_names(name)
        imports, calls = py_usage(root, mods)
    if not imports:
        return Reach("not-imported", [f["qual"] for f in funcs], note=(
            f"{name} is not imported by the target's own code: a transitive, optional or tooling dependency "
            "(still upgrade it; urgency is lower)"))
    if not funcs:
        return Reach("imported", imports=imports[:10], note=f"{name} is imported; {why}: reachability unknown")
    sites = []
    for c in calls:
        for f in funcs:
            fn = f["function"]
            default = eco == "npm" and c["call"] == name and (f["qual"].startswith(("module.exports", "<anonymous"))
                                                              or fn in ("default",))
            if default or c["call"].split(".")[-1] == fn and (not c.get("method") or fn not in GENERIC):
                sites.append({**c, "function": f["qual"], "file_fixed": f["file"]})
    if sites:
        by_site: dict[tuple, dict] = {}
        for st in sites:
            if default_export(st["function"]):
                st["function"] = "default export"
            by_site.setdefault((st["file"], st["line"], st["function"]), st)
        sites = list(by_site.values())
        method_only = all(s.get("method") for s in sites)
        return Reach("called", [f["qual"] for f in funcs], sites[:12], imports[:10], note=(
            f"the target calls {len({s['function'] for s in sites})} function(s) the fix changed"
            + (" (matched by method name only: confirm the receiver is the package's class)" if method_only else "")
            + ": " + ", ".join(sorted({s['function'] for s in sites})[:4])))
    return Reach("imported", [f["qual"] for f in funcs], [], imports[:10], note=(
        f"{name} is imported but none of the {len(funcs)} fixed function(s) is called directly "
        f"({', '.join(sorted({f['qual'] for f in funcs})[:3])}{'…' if len(funcs) > 3 else ''}); "
        "they may still run inside the package's own code"))


def annotate(findings, root: Path, limit: int = 30, workers: int = 6, progress=None) -> dict[str, Reach]:
    """Reachability for the dependency findings (most severe first), stored in finding.flow["reach"] (the
    triage score reads it) and as a note."""
    deps = [f for f in findings if f.category == "dependency" and f.package]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    deps.sort(key=lambda f: order.get(getattr(f.severity, "value", str(f.severity)), 5))
    deps = deps[:limit]
    out: dict[str, Reach] = {}

    def one(f):
        try:
            return f, assess(root, f.package, [f.rule_id, *f.known_ids])
        except Exception as exc:                     # network, rate limit, odd advisory
            return f, Reach("unknown", note=f"reachability not computed: {type(exc).__name__}")
    with ThreadPoolExecutor(workers) as ex:
        for f, r in ex.map(one, deps):
            out[f.id] = r
            f.flow = {**(f.flow or {}), "reach": r.to_dict()}
            note = f"reachability: {r.status} -- {r.note}"
            f.notes = [n for n in f.notes if not n.startswith("reachability:")] + [note]
            if progress:
                progress(f, r)
    return out
