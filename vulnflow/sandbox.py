"""Hardened, disposable Docker sandbox for proofs of concept.

Build stage (has network, installs only the target and its declared dependencies):
    FROM python:3.12-slim; COPY target; pip install .
Run stage (every PoC run, fresh container):
    --network none --read-only --tmpfs /tmp --user 65534 --cap-drop ALL
    --security-opt no-new-privileges --pids-limit --memory --cpus, wall-clock timeout.
The PoC is mounted read-only; it can only write to an in-memory /tmp.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

BASE_IMAGE = "python:3.12-slim"
OLD_BASE_IMAGE = "python:3.11-slim"     # with the older build toolchain (setuptools<65 needs Python <= 3.11)
DOCKERFILE = """FROM {base}
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# projects versioned by git tags (setuptools-scm, hatch-vcs, ...) cannot see .git in the image
ENV SETUPTOOLS_SCM_PRETEND_VERSION={version}
COPY target /opt/target
RUN pip install --no-cache-dir /opt/target && rm -rf /root/.cache
WORKDIR /tmp
USER 65534:65534
"""
# older releases often fail with today's build tools: retry with an era-appropriate toolchain,
# then fall back to running the source tree directly (dependencies installed best effort)
DOCKERFILE_OLD_TOOLS = DOCKERFILE.replace(
    "COPY target /opt/target",
    'RUN printf "setuptools<65\\nsetuptools_scm<8\\nwheel<0.44\\n" > /opt/constraints.txt\n'
    "ENV PIP_CONSTRAINT=/opt/constraints.txt\nCOPY target /opt/target")
DOCKERFILE_SOURCE = """FROM {base}
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY target /opt/target
COPY deps.txt /opt/deps.txt
RUN while read -r d; do [ -n "$d" ] && (pip install --no-cache-dir "$d" || pip install --no-cache-dir "$(echo "$d" | sed 's/[<>=!~;[ ].*//')" || echo "skipped $d"); done < /opt/deps.txt; \\
    rm -rf /root/.cache
ENV PYTHONPATH=/opt/target/src:/opt/target
WORKDIR /tmp
USER 65534:65534
"""


def declared_deps(source: Path) -> list[str]:
    """Runtime dependencies from pyproject.toml / requirements.txt (for the source-tree fallback)."""
    import tomllib
    deps: list[str] = []
    pp = source / "pyproject.toml"
    if pp.is_file():
        try:
            data = tomllib.loads(pp.read_text())
            deps += data.get("project", {}).get("dependencies", []) or []
        except tomllib.TOMLDecodeError:
            pass
    cfg = source / "setup.cfg"
    if cfg.is_file():
        import configparser
        cp = configparser.ConfigParser()
        try:
            cp.read_string(cfg.read_text(encoding="utf-8", errors="ignore"))
            raw = cp.get("options", "install_requires", fallback="")
            deps += [l.strip() for l in raw.splitlines() if l.strip() and not l.strip().startswith("#")]
        except configparser.Error:
            pass
    sp = source / "setup.py"
    if sp.is_file():
        import re
        m = re.search(r"install_requires\s*=\s*\[([^\]]*)\]", sp.read_text(encoding="utf-8", errors="ignore"))
        if m:
            deps += re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))
    req = source / "requirements.txt"
    if req.is_file():
        deps += [l.strip() for l in req.read_text().splitlines() if l.strip() and not l.startswith(("#", "-"))]
    return deps


@dataclass
class SandboxPolicy:
    network: str = "none"
    read_only: bool = True
    user: str = "65534:65534"
    cap_drop: str = "ALL"
    no_new_privileges: bool = True
    pids_limit: int = 64
    memory: str = "256m"
    cpus: str = "1"
    tmpfs: str = "/tmp:rw,nosuid,nodev,size=16m"
    timeout: int = 60
    # VULNFLOW_DOCKER_RUNTIME=runsc runs every container under gVisor (a user-space kernel): a kernel exploit in
    # the analysed code then meets gVisor, not the host kernel. Install runsc and register it with Docker first.
    runtime: str = field(default_factory=lambda: os.environ.get("VULNFLOW_DOCKER_RUNTIME", ""))

    def docker_args(self) -> list[str]:
        args = ["--rm", "--network", self.network, "--user", self.user, "--cap-drop", self.cap_drop,
                "--pids-limit", str(self.pids_limit), "--memory", self.memory, "--memory-swap", self.memory,
                "--cpus", self.cpus, "--tmpfs", self.tmpfs]
        if self.read_only:
            args.append("--read-only")
        if self.no_new_privileges:
            args += ["--security-opt", "no-new-privileges"]
        if self.runtime:
            args += ["--runtime", self.runtime]
        return args


class SandboxError(RuntimeError):
    pass


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0


def image_tag(target: str, source: Path) -> str:
    digest = hashlib.sha256()
    for p in sorted(source.rglob("*")):
        if p.is_file() and not {".git", "__pycache__", ".venv"} & set(p.parts):
            digest.update(str(p.relative_to(source)).encode())
            digest.update(p.read_bytes())
    return f"vulnflow-sandbox/{target.lower()}:{digest.hexdigest()[:12]}"


def source_version(source: Path) -> str:
    """A PEP 440 version for the checkout: its git tag if any, else 0.0.0."""
    import re
    try:
        tag = subprocess.run(["git", "-C", str(source), "describe", "--tags", "--abbrev=0"], capture_output=True,
                             text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        tag = ""
    m = re.search(r"(\d+(?:\.\d+)*)", tag)
    return m.group(1) if m else "0.0.0"


def build_image(target: str, source: Path, base: str = BASE_IMAGE, force: bool = False) -> str:
    """Build (or reuse) the target image; the tag is content-addressed, so builds are reproducible."""
    tag = image_tag(target, source)
    exists = subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode == 0
    if exists and not force:
        return tag
    with tempfile.TemporaryDirectory(prefix="vulnflow-build-") as ctx:
        ctx = Path(ctx)
        shutil.copytree(source, ctx / "target", ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__"))
        (ctx / "deps.txt").write_text("\n".join(dict.fromkeys(declared_deps(source))) + "\n")
        errors = []
        for template, img in ((DOCKERFILE, base), (DOCKERFILE_OLD_TOOLS, OLD_BASE_IMAGE), (DOCKERFILE_SOURCE, base)):
            (ctx / "Dockerfile").write_text(template.format(base=img, version=source_version(source)))
            proc = subprocess.run(["docker", "build", "-q", "-t", tag, str(ctx)], capture_output=True, text=True,
                                  timeout=1800)
            if proc.returncode == 0:
                break
            errors.append(proc.stderr[-700:])
        else:
            raise SandboxError("image build failed (pip install, old build tools, source tree): " + errors[-1])
    return tag


@dataclass
class RunResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool


def run(image: str, script: Path, policy: SandboxPolicy | None = None, args: list[str] | None = None) -> RunResult:
    policy = policy or SandboxPolicy()
    script = script.resolve()
    name = f"vulnflow-poc-{uuid.uuid4().hex[:12]}"
    cmd = ["docker", "run", "--name", name, *policy.docker_args(), "-v", f"{script}:/poc/poc.py:ro", image,
           "python", "-I", "/poc/poc.py", *(args or [])]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=policy.timeout)
        return RunResult(proc.returncode, proc.stdout[-4000:], proc.stderr[-4000:], False)
    except subprocess.TimeoutExpired as exc:
        # killing the docker CLI does not stop the container: remove it explicitly
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
        return RunResult(124, str(exc.stdout or "")[-4000:], "timeout", True)


def policy_dict(policy: SandboxPolicy) -> dict:
    return asdict(policy)
