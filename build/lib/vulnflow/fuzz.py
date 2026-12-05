"""Coverage-guided fuzzing of a library's parsers, inside the no-network sandbox.

VulnFlow picks public functions and classes that take raw input (bytes, a file object, text) --
parsers, loaders, archive readers -- and writes an Atheris (libFuzzer) harness for each. The
harnesses run in the sandbox image of the target plus Atheris: no network, read-only root file
system, non-root, all capabilities dropped, memory and process limits. The only writable place is
an in-memory /tmp.

What counts as a finding:

    path escape    an extraction wrote (or linked) outside its output directory   CWE-22 / CWE-59   high
    timeout        one input takes more than 10 s                                   CWE-400 / CWE-834  medium
    out of memory  one input needs more than 1.5 GB                                 CWE-400 / CWE-789  medium
    recursion      RecursionError                                                    CWE-674           medium
    crash          an exception that is not the library's documented error           CWE-703           low

ValueError, EOFError, OSError, UnicodeError and the package's own exception classes are the
library *rejecting* bad input, which is correct behaviour, so they are not findings. Every finding
keeps its reproducer file; `vulnflow fuzz --reproduce FILE` replays it.
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import textwrap
import time
import uuid
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import sandbox
from .models import Finding, Location, Severity

ATHERIS = "atheris>=3.0,<3.2"      # 3.1 has CPython 3.12 wheels, 3.0 has 3.11 (old-toolchain images)
FUZZ_DOCKERFILE = """FROM {base}
USER root
RUN pip install --no-cache-dir "{atheris}" && rm -rf /root/.cache
USER 65534:65534
"""
VERB = re.compile(r"(parse|load|read|open|decode|decompress|extract|unpack|convert|render|from_|deserial|process|"
                  r"scan|analy|tokeni|lex|unmarshal|import|inflate|untar|unzip|feed|sanit|clean|markdown|to_html)", re.I)
FILE_PARAMS = {"fp", "fileobj", "file_obj", "fobj", "stream", "file", "f", "archive", "infile", "handle", "fh", "io",
               "buf", "reader", "src_file", "filename_or_obj"}
BYTES_PARAMS = {"data", "buf", "buffer", "raw", "payload", "blob", "b", "content", "contents", "bytes", "packet",
                "body", "chunk", "binary", "s", "string", "source", "src", "text", "input", "xml", "html", "md",
                "markdown", "document", "doc", "json", "yaml", "toml", "expr", "expression", "template", "value", "code"}
TEXT_PARAMS = {"text", "s", "string", "source", "src", "xml", "html", "md", "markdown", "document", "doc", "json",
               "yaml", "toml", "expr", "expression", "template", "value", "code", "input", "content", "contents"}
READ_METHODS = ["getnames", "namelist", "infolist", "getmembers", "list", "files", "readall", "read", "testzip",
                "test", "getinfo", "parse", "to_dict", "headers", "items", "entries", "members"]
EXTRACT_METHODS = ["extractall", "extract", "unpack", "unpack_archive"]
# listing calls that only parse headers; when a class can extract, these plus one extraction are enough (calling
# readall/read/testzip as well would decompress every input several times, which instrumentation makes very slow)
META_METHODS = {"getnames", "namelist", "infolist", "getmembers", "list", "files", "headers", "entries", "members"}
PRIMITIVE = re.compile(r"_(u?int\d*|real_u?int\d*|bytes?|real|bool|float|double|utf\d*|char|varint|crcs?|bits?|"
                       r"number|short|long|word)$", re.I)     # read_uint32 & co.: field readers, not parsers
MIN_STATEMENTS = 3          # smaller public functions are byte/field helpers: fuzzing them only finds their contract
ARCHIVE_HINT = re.compile(r"(zip|tar|7z|sevenz|archive|rar|cab|lzh|arj|unpack|extract|squash|cpio|iso)", re.I)
DICT = ['"../"', '"..\\\\"', '"/tmp/"', '"\\x00"', '"%2e%2e/"', '"..%2f"', '"../../../../tmp/vf"', '"/"',
        '"\\xff\\xff\\xff\\x7f"', '"\\x00\\x00\\x00\\x80"']


@dataclass
class FuzzTarget:
    name: str                # harness name
    module: str              # import path
    qual: str                # function or class name inside the module
    kind: str                # function | class
    arg: str                 # bytes | file | text
    file: str                # source file (relative)
    line: int
    methods: list[str] = field(default_factory=list)      # class: zero-argument read methods to call
    extract: str = ""                                       # class/function: extraction method / function
    score: int = 0


def _module_name(rel: str) -> str:
    parts = list(Path(rel).with_suffix("").parts)
    if parts and parts[0] in ("src", "lib", "python"):
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _arg_kind(name: str) -> str | None:
    n = name.lower()
    if n in FILE_PARAMS:
        return "file"
    if n in TEXT_PARAMS:
        return "text"
    if n in BYTES_PARAMS:
        return "bytes"
    return None


def _required(args: ast.arguments, skip_self: bool) -> list[str]:
    pos = args.posonlyargs + args.args
    if skip_self and pos:
        pos = pos[1:]
    n_req = len(pos) - len(args.defaults)
    req = [a.arg for a in pos[:max(n_req, 0)]]
    req += [a.arg for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is None]
    return req


def _size(fn: ast.AST) -> int:
    """Statements in a function, nested ones included, docstring excluded."""
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant):
        body = body[1:]
    return sum(1 for b in body for n in ast.walk(b) if isinstance(n, ast.stmt))


def find_targets(root: Path, limit: int = 6) -> list[FuzzTarget]:
    """Public input-taking functions/classes of the library, best candidates first."""
    from .codemap import SKIP_DIRS, TEST_RE
    out: list[FuzzTarget] = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        parts = Path(rel).parts
        if SKIP_DIRS.intersection(parts[:-1]) or TEST_RE.search(rel) or len(parts) < 2:
            continue
        if any(p.startswith("_") and p != "__init__.py" for p in parts) or parts[0] in ("setup.py", "scripts", "tools"):
            continue
        if not (root / parts[0] / "__init__.py").exists() and not (
                parts[0] in ("src", "lib") and (root / parts[0] / parts[1] / "__init__.py").exists()):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
        except (SyntaxError, ValueError):
            continue
        mod = _module_name(rel)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_") \
                    and isinstance(node, ast.FunctionDef):
                req = _required(node.args, False)
                if len(req) != 1 or _size(node) < MIN_STATEMENTS or PRIMITIVE.search(node.name):
                    continue
                kind = _arg_kind(req[0])
                if not kind:
                    continue
                score = 2 * bool(VERB.search(node.name)) + bool(ARCHIVE_HINT.search(rel + node.name)) + 1
                ext = node.name if any(node.name.startswith(e) for e in EXTRACT_METHODS) else ""
                if ext:
                    continue          # extract(path, dest) style needs a real file: covered through classes
                out.append(FuzzTarget(f"{mod}.{node.name}", mod, node.name, "function", kind, rel, node.lineno,
                                      score=score))
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                init = next((n for n in node.body if isinstance(n, ast.FunctionDef) and n.name == "__init__"), None)
                if init is None:
                    continue
                req = _required(init.args, True)
                if len(req) != 1:
                    continue
                kind = _arg_kind(req[0])
                if not kind:
                    continue
                methods = {n.name: n for n in node.body if isinstance(n, ast.FunctionDef)}
                reads = [m for m in READ_METHODS if m in methods and not _required(methods[m].args, True)]
                extract = next((m for m in EXTRACT_METHODS if m in methods and len(_required(methods[m].args, True)) <= 1),
                               "")
                if not reads and not extract:
                    continue
                if extract:
                    reads = [m for m in reads if m in META_METHODS][:2]
                score = 3 * bool(extract) + 2 * bool(ARCHIVE_HINT.search(rel + node.name)) + len(reads) // 2 + 1
                out.append(FuzzTarget(f"{mod}.{node.name}", mod, node.name, "class",
                                      "file" if kind != "text" else "text", rel, node.lineno, reads[:5], extract,
                                      score))
    out.sort(key=lambda t: (-t.score, t.name))
    seen, uniq = set(), []
    for t in out:
        if t.name not in seen:
            seen.add(t.name)
            uniq.append(t)
    return uniq[:limit]


# ------------------------------------------------------------------------------------------ harness
HARNESS = '''\
# VulnFlow fuzz harness for {name} (generated; edit freely). Runs inside the no-network sandbox.
import io, os, shutil, struct, sys, tempfile
import atheris

with atheris.instrument_imports(include=[{top!r}]):     # the target only: instrumenting the stdlib is slow
    try:
        import {top}
    except ImportError:          # image built from the source tree (python -I ignores PYTHONPATH)
        sys.path[:0] = [p for p in ("/opt/target/src", "/opt/target") if os.path.isdir(p)]
        import {top}
    from {module} import {qual} as TARGET

PKG = {top!r}
EXPECTED = (ValueError, EOFError, OSError, UnicodeError, NotImplementedError, struct.error)
for _mod, _name in (("lzma", "LZMAError"), ("zlib", "error"), ("zipfile", "BadZipFile"), ("tarfile", "TarError"),
                    ("binascii", "Error"), ("json", "JSONDecodeError"), ("xml.etree.ElementTree", "ParseError")):
    try:                         # the codecs' own "corrupt data" errors are the documented reaction to bad input
        EXPECTED += (getattr(__import__(_mod, fromlist=[_name]), _name),)
    except (ImportError, AttributeError):
        pass


def _package_errors():
    out = []
    for name, m in list(sys.modules.items()):
        if name == PKG or name.startswith(PKG + "."):
            for v in vars(m).values():
                if isinstance(v, type) and issubclass(v, Exception) and (v.__module__ or "").startswith(PKG):
                    out.append(v)
    return tuple(set(out))


EXPECTED = EXPECTED + _package_errors()
BASE = tempfile.mkdtemp(prefix="vf-", dir="/tmp")


class PathEscape(BaseException):
    """Raised when an extraction wrote or linked outside its output directory (never caught)."""


def _check(out):
    real_out = os.path.realpath(out)
    for dirpath, dirnames, filenames in os.walk("/tmp"):
        if os.path.realpath(dirpath).startswith(real_out) or dirpath.startswith(out):
            for n in dirnames + filenames:
                p = os.path.join(dirpath, n)
                if os.path.islink(p):
                    dest = os.path.realpath(p)
                    if not dest.startswith(real_out + os.sep):
                        raise PathEscape(f"VULNFLOW-PATH-ESCAPE symlink {{p}} -> {{os.readlink(p)}}")
            continue
        for n in filenames:
            p = os.path.join(dirpath, n)
            if not p.startswith(BASE) and "libFuzzer" not in p and not n.startswith(("fuzz-", "crash-", "timeout-")):
                raise PathEscape(f"VULNFLOW-PATH-ESCAPE wrote {{p}}")
            if p.startswith(BASE) and not p.startswith(out):
                raise PathEscape(f"VULNFLOW-PATH-ESCAPE wrote {{p}}")


def TestOneInput(data):
    out = tempfile.mkdtemp(dir=BASE)
    try:
        try:
{body}
        except EXPECTED:
            pass
        except Exception as e:   # a library-defined error class (ZstdError, BadRarFile...) is a deliberate rejection;
            if type(e).__module__ == "builtins":        # bare IndexError/KeyError/TypeError... are bugs
                raise
        _check(out)
    finally:
        shutil.rmtree(out, ignore_errors=True)
        for n in os.listdir(BASE):
            shutil.rmtree(os.path.join(BASE, n), ignore_errors=True)


atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
'''


def _body(t: FuzzTarget) -> str:
    arg = {"bytes": "data", "file": "io.BytesIO(data)", "text": "data.decode('utf-8', 'surrogateescape')"}[t.arg]
    lines = []
    if t.kind == "function":
        lines.append(f"TARGET({arg})")
    else:
        lines.append(f"obj = TARGET({arg})")
        for m in t.methods:
            lines.append(f"r = getattr(obj, {m!r}); r() if callable(r) else r")
        if t.extract:
            lines.append(f"obj = TARGET({arg})")
            lines.append(f"obj.{t.extract}(out)")
        lines.append("getattr(obj, 'close', lambda: None)()")
    return textwrap.indent("\n".join(lines), " " * 12)


def write_harness(t: FuzzTarget, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / f"fuzz_{re.sub(r'[^A-Za-z0-9]+', '_', t.name)}.py"
    path.write_text(HARNESS.format(name=t.name, top=t.module.split(".")[0], module=t.module, qual=t.qual,
                                   body=_body(t)))
    return path


def seeds(root: Path, dest: Path, limit: int = 60, max_kb: int = 128) -> int:
    """Seed corpus: the project's own test fixtures (real, valid inputs) plus a few generic ones."""
    dest.mkdir(parents=True, exist_ok=True)
    n = 0
    for p in sorted(root.rglob("*")):
        if n >= limit:
            break
        rel = p.relative_to(root).as_posix().lower()
        if not p.is_file() or p.suffix in (".py", ".pyc", ".md", ".rst", ".cfg", ".toml", ".ini") or ".git/" in rel:
            continue
        if not re.search(r"(^|/)(tests?|testing|testdata|fixtures?|samples?|data|resources|corpus)/", rel):
            continue
        if p.stat().st_size > max_kb * 1024:
            continue
        shutil.copy(p, dest / f"seed-{n:03d}{p.suffix[:8]}")
        n += 1
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a/b.txt", "hello")
    (dest / "gen-zip.zip").write_bytes(buf.getvalue())
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("a/b.txt")
        info.size = 5
        tf.addfile(info, io.BytesIO(b"hello"))
    (dest / "gen-tar.tar").write_bytes(buf.getvalue())
    for i, s in enumerate([b"", b"\x00" * 32, b"<a b='c'>d</a>", b'{"a": [1, 2]}', b"a: 1\n", b"# t\n*x*"]):
        (dest / f"gen-{i}").write_bytes(s)
    return n


# ------------------------------------------------------------------------------------------ running
def fuzz_image(target: str, source: Path) -> str:
    base = sandbox.build_image(target, source)
    tag = base.replace("vulnflow-sandbox/", "vulnflow-fuzz/")
    if subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode == 0:
        return tag
    import tempfile
    with tempfile.TemporaryDirectory(prefix="vulnflow-fuzz-") as ctx:
        (Path(ctx) / "Dockerfile").write_text(FUZZ_DOCKERFILE.format(base=base, atheris=ATHERIS))
        p = subprocess.run(["docker", "build", "-q", "-t", tag, ctx], capture_output=True, text=True, timeout=1800)
        if p.returncode:
            raise sandbox.SandboxError(f"fuzz image build failed: {p.stderr[-800:]}")
    return tag


def policy(seconds: int) -> sandbox.SandboxPolicy:
    return sandbox.SandboxPolicy(memory="2g", pids_limit=64, cpus="1", tmpfs="/tmp:rw,nosuid,nodev,size=256m",
                                 timeout=seconds + 180)


def _docker(image: str, workdir: Path, args: list[str], seconds: int) -> subprocess.CompletedProcess:
    name = f"vulnflow-fuzz-{uuid.uuid4().hex[:10]}"
    cmd = ["docker", "run", "--name", name, *policy(seconds).docker_args(),
           "-v", f"{workdir / 'harness'}:/fuzz/h:ro", "-v", f"{workdir / 'seeds'}:/fuzz/seeds:ro",
           "-v", f"{workdir / 'out'}:/fuzz/out", image, *args]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 240)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")


def _sha1(path: Path) -> str:
    return hashlib.sha1(path.read_bytes(), usedforsecurity=False).hexdigest()


def run_harness(image: str, workdir: Path, harness: Path, seconds: int, rounds: int = 6) -> dict:
    """Fuzz one harness for `seconds`. libFuzzer stops at the first crash, so an input that already fails among
    the seeds (a slow or broken test fixture) would end the run before any mutation: such seeds are quarantined
    for this harness and the run resumes with the time left. They are reported, but not as fuzzing findings."""
    tag = harness.stem
    out = workdir / "out"
    corpus = out / f"corpus-{tag}"
    quarantine = out / f"quarantine-{tag}"
    corpus.mkdir(parents=True, exist_ok=True)
    for d in (corpus, out):
        d.chmod(0o777)
    for f in (workdir / "seeds").glob("*"):            # per-harness copy: quarantine affects this harness only
        if f.is_file() and not (quarantine / f.name).exists():
            shutil.copy(f, corpus / f.name)
    t0, execs, cov, logs, seed_hits = time.time(), 0, 0, [], []
    before = {a.name for a in out.glob(f"{tag}-*")}
    for _ in range(rounds):
        left = seconds - int(time.time() - t0)
        if left < 15:
            break
        args = ["python", "-I", f"/fuzz/h/{harness.name}", f"/fuzz/out/corpus-{tag}",
                f"-max_total_time={left}", "-timeout=10", "-rss_limit_mb=1536", "-print_final_stats=1",
                f"-artifact_prefix=/fuzz/out/{tag}-", "-dict=/fuzz/h/dict.txt", "-close_fd_mask=1"]
        p = _docker(image, workdir, args, left)
        log = (p.stderr or "")[-20000:]
        logs.append(log)
        execs += sum(int(x) for x in re.findall(r"stat::number_of_executed_units:\s*(\d+)", log)[-1:])
        cov = max([cov] + [int(x) for x in re.findall(r"cov: (\d+)", log)])
        new = [a for a in out.glob(f"{tag}-*") if a.name not in before]
        if not new:
            break
        seeds_by_hash = {_sha1(f): f for f in corpus.iterdir() if f.is_file() and f.name.startswith(("seed-", "gen-"))}
        real = False
        for a in new:
            seed = seeds_by_hash.get(a.name.rsplit("-", 1)[-1]) or seeds_by_hash.get(_sha1(a))
            if seed is None:
                real = True
                before.add(a.name)
                continue
            quarantine.mkdir(exist_ok=True)
            shutil.move(str(seed), quarantine / seed.name)
            kind = a.name[len(tag) + 1:].split("-", 1)[0]
            seed_hits.append({"seed": seed.name, "kind": kind})
            a.unlink()
        if real:
            break
    log = "\n--- next round ---\n".join(logs)[-20000:]
    (out / f"{tag}.log").write_text(log)
    return {"harness": harness.name, "seconds": round(time.time() - t0), "rounds": len(logs),
            "execs": execs, "coverage": cov, "quarantined_seeds": seed_hits,
            "artifacts": sorted(a.name for a in out.glob(f"{tag}-*"))}


def reproduce(image: str, workdir: Path, harness: str, artifact: str) -> str:
    p = _docker(image, workdir, ["python", "-I", f"/fuzz/h/{harness}", f"/fuzz/out/{artifact}", "-timeout=10",
                                 "-rss_limit_mb=1536"], 60)
    return (p.stderr or "") + (p.stdout or "")


FRAME = re.compile(r'File "([^"]+)", line (\d+), in (\S+)')


def classify(artifact: str, log: str) -> tuple[str, str, Severity, str]:
    """(kind, CWE, severity, short title)."""
    if "VULNFLOW-PATH-ESCAPE" in log:
        what = re.search(r"VULNFLOW-PATH-ESCAPE (.+)", log)
        cwe = "CWE-59" if what and "symlink" in what.group(1) else "CWE-22"
        return "path-escape", cwe, Severity.HIGH, "extraction writes outside the output directory: " + (
            what.group(1)[:120] if what else "")
    if artifact.startswith("timeout") or "-timeout-" in artifact or "ALARM: working on the last Unit" in log:
        return "timeout", "CWE-400", Severity.MEDIUM, "one input takes more than 10 s (denial of service)"
    if "-oom-" in artifact or "out-of-memory" in log or "MemoryError" in log:
        return "oom", "CWE-789", Severity.MEDIUM, "one input exhausts memory (denial of service)"
    if "RecursionError" in log:
        return "recursion", "CWE-674", Severity.MEDIUM, "unbounded recursion on crafted input"
    exc = re.findall(r"^(\w+(?:\.\w+)*(?:Error|Exception|Exit|error)): ?(.*)$", log, re.M)
    name = exc[-1][0] if exc else "uncaught exception"
    return "crash", "CWE-703", Severity.LOW, f"unhandled {name} on malformed input"


def locate(log: str, root: Path, top: str) -> tuple[str, int, str]:
    """Deepest traceback frame inside the target package, as a path relative to the source tree."""
    frames = [(f, int(l), fn) for f, l, fn in FRAME.findall(log) if f"/{top}/" in f and "/fuzz/h/" not in f]
    for f, line, fn in reversed(frames):
        tail = f.split(f"/{top}/", 1)[1]
        for cand in (root / top / tail, root / "src" / top / tail):
            if cand.is_file():
                return cand.relative_to(root).as_posix(), line, fn
    return "", 0, ""


def findings_from(target: str, root: Path, t: FuzzTarget, artifact: Path, log: str) -> Finding:
    kind, cwe, sev, title = classify(artifact.name, log)
    path, line, _fn = locate(log, root, t.module.split(".")[0])
    if not path:
        path, line = t.file, t.line
    from .adapters.base import read_snippet
    f = Finding(target=target, rule_id=f"fuzz-{kind}", tool="fuzz", title=f"Fuzzing: {title}", cwe=[cwe], severity=sev,
                confidence="high", location=Location(path, line, line, read_snippet(root, path, line)),
                message=f"{t.name} with input {artifact.name}: {title}. Last frames:\n"
                        + "\n".join(log.strip().splitlines()[-12:])[:1500])
    f.notes.append(f"fuzz reproducer: {artifact} (harness {t.name}); replay: vulnflow fuzz {target} --reproduce {artifact.name}")
    f.category = "sink" if kind == "path-escape" else "weakness"
    return f


@dataclass
class FuzzReport:
    target: str
    workdir: str
    targets: list[dict]
    runs: list[dict]
    findings: list[Finding]


def fuzz(target: str, root: Path, home: Path, seconds: int = 300, only: list[str] | None = None, limit: int = 6,
         progress=print) -> FuzzReport:
    workdir = home / "fuzz" / target
    (workdir / "out").mkdir(parents=True, exist_ok=True)
    cands = find_targets(root, limit=50)
    if only:
        cands = [c for c in cands if c.name in only or c.qual in only]
    cands = cands[:limit]
    if not cands:
        raise LookupError("no public function or class that takes bytes / a file / text: write a harness by hand "
                          f"in {workdir / 'harness'} (see `vulnflow manual`)")
    progress(f"building the fuzz image (sandbox image + {ATHERIS})")
    image = fuzz_image(target, root)
    hdir = workdir / "harness"
    harnesses = [write_harness(c, hdir) for c in cands]
    (hdir / "dict.txt").write_text("\n".join(DICT) + "\n")
    n = seeds(root, workdir / "seeds")
    progress(f"{len(harnesses)} harnesses, {n} seed files from the project's tests; {seconds}s each")
    per = max(30, seconds)
    runs, found = [], []
    seen = set()
    for c, h in zip(cands, harnesses):
        progress(f"fuzzing {c.name} ({c.kind}, {c.arg} input{', extract → ' + c.extract if c.extract else ''})")
        r = run_harness(image, workdir, h, per)
        runs.append(r)
        for q in r["quarantined_seeds"]:
            origin = "a generated seed" if q["seed"].startswith("gen-") else "from the project's tests"
            progress(f"  seed {q['seed']} ({origin}) already gives a {q['kind']}: set aside")
        progress(f"  {r['execs']:,} inputs, coverage {r['coverage']}, {len(r['artifacts'])} artifacts")
        for a in r["artifacts"][:10]:
            log = reproduce(image, workdir, h.name, a)
            f = findings_from(target, root, c, workdir / "out" / a, log)
            key = (f.rule_id, f.location.path, f.location.start_line, f.title)
            if key in seen:
                continue
            seen.add(key)
            found.append(f)
    rep = FuzzReport(target, str(workdir), [asdict(c) for c in cands], runs, found)
    (workdir / "report.json").write_text(json.dumps({"target": target, "targets": rep.targets, "runs": runs,
                                                     "findings": [f.to_dict() for f in found]}, indent=1))
    return rep
