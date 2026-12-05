"""Experiments that turn a suspicion into evidence.

``collect`` picks functions worth an experiment; inside the hardened sandbox (no network, read-only, non-root)
``loader`` loads each one without its project and ``harness`` runs it against canary inputs. Outcomes:

* **bypass**     the function rejects a plainly bad input and accepts a variant of it;
* **unguarded**  a bad input reaches the dangerous operation and nothing in the function stops it;
* **reached**    with everything else mocked, the input reaches a sink unchanged (a guard elsewhere is not seen);
* **slow**       measured super-linear time, with the input that causes it;
* **weak**       the same as above for a variant that is often out of scope (symlinks, deep recursion, options).

A result is evidence about one function. Whether an attacker can call it with such input stays a human decision:
``verify`` (a PoC against the installed target) is still the only way to the status *verified*.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .. import sandbox
from ..models import Finding, Severity
from ..modules import Ctx, files
from . import oracles
from .oracles import Job

INSIDE = ("harness.py", "loader.py")                 # the two files that run inside the sandbox
# pure-Python (or wheel) libraries that sliced functions often need; pinned, installed once, never updated silently
LIBS = ("six==1.16.0", "lxml==4.9.4", "beautifulsoup4==4.12.3", "markupsafe==2.1.5", "PyYAML==6.0.1", "werkzeug==2.3.8", "jinja2==3.1.2", "packaging==23.2", "requests==2.31.0",
        "idna==3.6", "html5lib==1.1", "attrs==23.2.0", "python-dateutil==2.8.2")
DOCKERFILE = f"FROM {sandbox.BASE_IMAGE}\nENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1\nRUN pip install --no-cache-dir --only-binary=:all: {' '.join(LIBS)}\nUSER 65534:65534\nWORKDIR /tmp\n"
# content-addressed tag: changing LIBS or the base image builds a new image instead of reusing a stale one
IMAGE = "vulnflow-prove:" + hashlib.sha256(DOCKERFILE.encode()).hexdigest()[:12]
POLICY = dict(memory="1g", pids_limit=128, tmpfs="/tmp:rw,nosuid,nodev,size=32m")
SEVERITY = {"bypass": Severity.HIGH, "unguarded": Severity.MEDIUM, "slow": Severity.MEDIUM, "reached": Severity.MEDIUM, "weak": Severity.LOW}
LIMITS = {"slow": 160, "regex": 250, "path": 90, "archive": 25, "redirect": 40, "ssrf": 25, "html": 60, "quote": 25, "eval": 20, "load": 30, "sink": 260}
WALL = {"slow": 25, "regex": 20, "archive": 25, "sink": 25}
PROVEN = ("bypass", "unguarded", "reached", "slow", "weak")


@dataclass
class Result:
    job: Job
    verdict: str                      # bypass | unguarded | slow | weak | held | inconclusive
    detail: dict = field(default_factory=dict)

    @property
    def proven(self) -> bool:
        return self.verdict in PROVEN


def ensure_image(progress: Callable[[str], None] = lambda s: None) -> str:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        progress("building the sandbox image (once)")
        with tempfile.TemporaryDirectory(prefix="vulnflow-prove-") as d:
            (Path(d) / "Dockerfile").write_text(DOCKERFILE)
            p = subprocess.run(["docker", "build", "-q", "-t", IMAGE, d], capture_output=True, text=True, timeout=1800)
            if p.returncode:
                raise sandbox.SandboxError("image build failed: " + p.stderr[-500:])
    return IMAGE


def collect(root: Path, findings: list[Finding] | None = None, only: set[str] | None = None, where: Callable[[str], bool] | None = None,
            overlay: dict[str, str] | None = None, limits: dict | None = None) -> list[Job]:
    flagged: dict[str, dict[int, set]] = defaultdict(dict)
    for f in findings or []:
        flagged[f.location.path].setdefault(f.location.start_line, set()).add(f.rule_id)
    out: list[Job] = []
    for path, rel in files(root, {".py"}):
        if where and not where(rel):
            continue
        text = (overlay or {}).get(rel) or path.read_text(encoding="utf-8", errors="ignore")
        try:
            ctx = Ctx(rel, text)
            out += [j for j in oracles.jobs_for(ctx, flagged.get(rel)) if not only or j.oracle in only]
        except (SyntaxError, ValueError, RecursionError):
            continue
    from ..ranker import AUX_DIR
    for j in out:
        if AUX_DIR.search(j.rel):
            j.weight -= 1.5
    kept: list[Job] = []
    n: dict[str, int] = defaultdict(int)
    lim = {**LIMITS, **(limits or {})}
    for j in sorted(out, key=lambda j: (-j.weight, j.rel, j.line)):
        if n[j.oracle] < lim[j.oracle]:
            n[j.oracle] += 1
            kept.append(j)
    return kept


def _payload(jobs: list[Job]) -> list[dict]:
    # each experiment gets its own wall clock, so that one slow function cannot use the whole budget
    out = [{"id": i, "oracle": j.oracle, "param": j.param, "rel": j.rel, "qualname": j.qualname, "wall": WALL.get(j.oracle, 15), **j.extra} for i, j in enumerate(jobs)]
    return sorted(out, key=lambda d: (d["oracle"] in ("slow", "regex"), d["oracle"] == "sink"))


def _parser_source() -> str:
    import inspect

    from .. import modules
    src = inspect.getsource(modules)
    return src[src.index("PY2 = "):src.index("class Ctx")].replace("-> ast.Module", "")


def run(root: Path, jobs: list[Job], seconds: int = 600, overlay: dict[str, str] | None = None, cpus: str = "1") -> list[Result]:
    """Run the jobs in one disposable container; the source tree is mounted read-only."""
    results: list[Result] = []
    payload = _payload(jobs)
    if not payload:
        return results
    image = ensure_image()
    policy = sandbox.SandboxPolicy(timeout=seconds + 60, cpus=cpus, **POLICY)
    name = f"vulnflow-prove-{uuid.uuid4().hex[:12]}"
    with tempfile.TemporaryDirectory(prefix="vulnflow-prove-") as d:
        # the jobs travel as one JSON file: nothing from the target is put on a command line
        (Path(d) / "jobs.json").write_text(json.dumps({"jobs": payload, "parser": _parser_source(), "overlay": overlay or {}}))
        for n in INSIDE:
            (Path(d) / n).write_text(Path(__file__).with_name(n).read_text())
        Path(d).chmod(0o755)
        cmd = ["docker", "run", "--name", name, *policy.docker_args(), "-v", f"{d}:/job:ro", "-v", f"{Path(root).resolve()}:/src:ro", image, "python", "-I", "/job/harness.py", "/job/jobs.json", str(seconds)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=policy.timeout)
            out = proc.stdout
            if not out.strip():              # a broken harness must not look like "nothing found"
                raise sandbox.SandboxError("the experiments did not start: " + (proc.stderr.strip() or f"exit code {proc.returncode}")[-600:])
        except subprocess.TimeoutExpired as exc:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
            out = exc.stdout or b""
            out = out.decode("utf-8", "replace") if isinstance(out, bytes) else out
    got = {}
    for line in out.splitlines():
        try:
            d = json.loads(line)
            got[d.pop("id")] = d
        except (ValueError, KeyError, AttributeError):
            continue
    for d in payload:
        r = got.get(d["id"], {"verdict": "inconclusive", "why": "project time budget"})
        results.append(Result(jobs[d["id"]], r.pop("verdict"), r))
    return results
