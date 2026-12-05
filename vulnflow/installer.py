"""Installing the analysers: what is installed, how big each download is, and the installers
behind `vulnflow setup` and `vulnflow tools install|pull|status`.

Install methods (``ToolSpec.install``):

    docker     docker pull <pinned image>
    pip        python -m pip install <requirement>   (into VulnFlow's own environment)
    codeql     CodeQL bundle from GitHub releases, resumable, extracted to ~/.cache/vulnflow/tools/codeql
    sonarqube  server + scanner images, start the local server (127.0.0.1 only), create a token
    builtin    nothing to install
    manual     VulnFlow only prints the homepage
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import tools

CODEQL_URL = ("https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.20.1/"
              "codeql-bundle-linux64.tar.gz")
CODEQL_BYTES = 657_193_874                    # size of that bundle (used when the server cannot be asked)
DOWNLOADS = tools.CACHE / "downloads"
SONAR_SERVER_IMAGE = "sonarqube:25.1.0.102122-community"
SONAR_CONTAINER = "vulnflow-sonarqube"


def offline() -> bool:
    return os.environ.get("VULNFLOW_OFFLINE", "").lower() in ("1", "true", "yes")


# ------------------------------------------------------------------------------------------ state
def installed(spec: tools.ToolSpec) -> bool:
    if spec.install == "builtin":
        return True
    if spec.install == "sonarqube":
        return spec.image_present() and _image_present(SONAR_SERVER_IMAGE)
    return bool(spec.mode())


def _image_present(image: str) -> bool:
    return bool(shutil.which("docker")) and subprocess.run(
        ["docker", "image", "inspect", image], capture_output=True).returncode == 0


def method(spec: tools.ToolSpec) -> str:
    return {"docker": f"docker pull {spec.image}" if spec.image else "docker (no image given)",
            "pip": f"pip install {spec.pip}", "venv": f"own virtualenv: {spec.pip}",
            "codeql": "CodeQL bundle (GitHub release, resumable)",
            "sonarqube": "2 images + local server on 127.0.0.1:9000 + token",
            "builtin": "built in", "manual": f"by hand: {spec.homepage or spec.binary}"}.get(spec.install, spec.install)


@dataclass
class Choice:
    index: int
    spec: tools.ToolSpec
    installed: bool

    @property
    def size(self) -> str:
        return "—" if self.spec.install == "builtin" else (f"{self.spec.download_mb:,} MB" if self.spec.download_mb else "?")


def choices() -> list[Choice]:
    """Every tool that can be installed, numbered for the setup prompt (built-in code map excluded)."""
    out = []
    for spec in tools.TOOLS.values():
        if spec.install == "builtin":
            continue
        out.append(Choice(len(out) + 1, spec, installed(spec)))
    return out


def parse_selection(text: str, items: list[Choice]) -> list[Choice]:
    """'all' | 'none' | 'missing' | '1,3,5' | '2-4' | 'semgrep,codeql' (names and numbers can be mixed)."""
    text = text.strip().lower()
    if text in ("", "missing"):
        return [c for c in items if not c.installed]
    if text == "all":
        return list(items)
    if text in ("none", "0", "q"):
        return []
    picked: dict[int, Choice] = {}
    by_name = {c.spec.name: c for c in items}
    for part in text.replace(" ", ",").split(","):
        if not part:
            continue
        if "-" in part and part.replace("-", "").isdigit():
            a, b = (int(x) for x in part.split("-", 1))
            nums = range(min(a, b), max(a, b) + 1)
        elif part.isdigit():
            nums = [int(part)]
        elif part in by_name:
            nums = [by_name[part].index]
        else:
            raise ValueError(f"unknown choice {part!r}: use numbers (1,3 or 2-4), tool names, all, missing or none")
        for n in nums:
            if not 1 <= n <= len(items):
                raise ValueError(f"no tool number {n} (1-{len(items)})")
            picked[n] = items[n - 1]
    return [picked[k] for k in sorted(picked)]


# ------------------------------------------------------------------------------------------ installers
Log = Callable[[str], None]


def install(spec: tools.ToolSpec, log: Log, progress=None, sonar_start: bool = True) -> str:
    """Install one tool; returns a one-line result. Raises RuntimeError on failure."""
    if spec.install == "builtin":
        return "built in"
    if spec.install == "pip":
        return pip_install(spec)
    if spec.install == "venv":
        return venv_install(spec)
    if spec.install == "codeql":
        return install_codeql(progress=progress, log=log)
    if spec.install == "sonarqube":
        return install_sonarqube(spec, log, start=sonar_start)
    if spec.install == "docker" and spec.image:
        return docker_pull(spec.image)
    raise RuntimeError(f"install {spec.name} by hand ({spec.homepage or spec.binary}); "
                       "VulnFlow uses it as soon as it is on PATH")


def docker_pull(image: str) -> str:
    if not shutil.which("docker"):
        raise RuntimeError("docker is not installed")
    r = subprocess.run(["docker", "pull", "-q", image], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr.strip()[:200] or f"docker pull {image} failed")
    return image


def venv_install(spec: tools.ToolSpec) -> str:
    """A tool with pinned dependencies of its own: a separate virtual environment under the tool cache."""
    d = tools.CACHE / "tools" / spec.name
    uv = shutil.which("uv")
    steps = ([[uv, "venv", "-q", "-p", "3.12", str(d)], [uv, "pip", "install", "-q", "--python", str(d / "bin" / "python"), spec.pip]]
             if uv else [[sys.executable, "-m", "venv", str(d)], [str(d / "bin" / "python"), "-m", "pip", "install", "-q", spec.pip]])
    for cmd in steps:
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError((r.stderr.strip().splitlines() or [f"{cmd[0]} failed"])[-1][:200])
    return f"{spec.pip} in {d}"


def pip_install(spec: tools.ToolSpec) -> str:
    req = spec.pip or spec.name
    r = subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", req], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr.strip().splitlines()[-1][:200] if r.stderr.strip() else f"pip install {req} failed")
    return f"pip {req}"


def install_sonarqube(spec: tools.ToolSpec, log: Log, start: bool = True,
                      url: str = "http://127.0.0.1:9000") -> str:
    from .adapters import sonarqube
    for image in (SONAR_SERVER_IMAGE, spec.image):
        log(f"pulling {image}")
        docker_pull(image)
    if not start:
        return "images pulled (start: docker compose --profile sonarqube up -d; vulnflow tools setup sonarqube)"
    if not sonarqube.server_up(url):
        exists = subprocess.run(["docker", "container", "inspect", SONAR_CONTAINER], capture_output=True).returncode == 0
        cmd = (["docker", "start", SONAR_CONTAINER] if exists else
               ["docker", "run", "-d", "--name", SONAR_CONTAINER, "-p", "127.0.0.1:9000:9000",
                "-e", "SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true", "-v", "vulnflow-sonar-data:/opt/sonarqube/data",
                "-v", "vulnflow-sonar-extensions:/opt/sonarqube/extensions", SONAR_SERVER_IMAGE])
        log("starting the SonarQube server (local only, 127.0.0.1:9000)")
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(r.stderr.strip()[:200])
    if sonarqube.config().get("token"):
        return "server up, token already stored"
    log("waiting for SonarQube to start, then creating a token (1-3 minutes)")
    sonarqube.setup(url)
    return f"server up, token in {sonarqube.CONFIG}"


# ------------------------------------------------------------------------------------------ CodeQL
def codeql_paths() -> tuple[Path, Path]:
    dl = DOWNLOADS / "codeql-bundle-linux64.tar.gz"
    return dl, dl.with_name(dl.name + ".json")


def _write_meta(meta: Path, **kw) -> None:
    meta.parent.mkdir(parents=True, exist_ok=True)
    old = json.loads(meta.read_text()) if meta.is_file() else {}
    meta.write_text(json.dumps(old | kw))


def download_codeql(progress=None, log: Log = print, attempts: int = 50) -> Path:
    """Resumable download (HTTP Range) of the CodeQL bundle; `progress(done, total)` is called per MB."""
    import requests
    dl, meta = codeql_paths()
    dl.parent.mkdir(parents=True, exist_ok=True)
    try:
        total = int(requests.head(CODEQL_URL, allow_redirects=True, timeout=60).headers.get("Content-Length", 0))
    except requests.RequestException:
        total = 0
    total = total or CODEQL_BYTES
    _write_meta(meta, url=CODEQL_URL, total=total, pid=os.getpid(), started=time.time())
    for attempt in range(attempts):               # slow links: resume after every stall
        have = dl.stat().st_size if dl.exists() else 0
        if have >= total:
            break
        try:
            with requests.get(CODEQL_URL, stream=True, timeout=60, headers={"Range": f"bytes={have}-"}) as r:
                if r.status_code == 416:
                    break
                r.raise_for_status()
                with open(dl, "ab" if r.status_code == 206 else "wb") as fh:
                    for chunk in r.iter_content(1 << 20):
                        fh.write(chunk)
                        if progress:
                            progress(fh.tell(), total)
        except requests.RequestException as exc:
            log(f"stalled ({type(exc).__name__}); resuming (attempt {attempt + 1}/{attempts})")
    size = dl.stat().st_size if dl.exists() else 0
    if size != total:
        raise RuntimeError(f"download incomplete ({size:,}/{total:,} bytes); run the command again to resume")
    _write_meta(meta, pid=None, finished=time.time())
    return dl


def install_codeql(bundle: Path | None = None, progress=None, log: Log = print) -> str:
    src = bundle or download_codeql(progress=progress, log=log)
    dest = tools.CACHE / "tools"
    dest.mkdir(parents=True, exist_ok=True)
    log("extracting the CodeQL bundle (2.1 GB on disk)")
    with tarfile.open(src) as tf:
        tf.extractall(dest, filter="data")
    binary = dest / "codeql" / "codeql"
    ver = subprocess.run([str(binary), "version", "--format=terse"], capture_output=True, text=True).stdout.strip()
    return f"CodeQL {ver} at {binary}"


# ------------------------------------------------------------------------------------------ status
@dataclass
class Download:
    name: str
    path: Path
    have: int
    total: int
    running: bool
    pid: int | None
    modified: float

    @property
    def percent(self) -> float:
        return 100.0 * self.have / self.total if self.total else 0.0

    @property
    def complete(self) -> bool:
        return bool(self.total) and self.have >= self.total


def _pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def _installer_pid() -> int | None:
    """A running `vulnflow ... install codeql` / `setup` process started before the metadata file existed."""
    if not shutil.which("pgrep"):
        return None
    r = subprocess.run(["pgrep", "-f", r"vulnflow.*(tools install codeql|setup)"], capture_output=True, text=True)
    pids = [int(p) for p in r.stdout.split() if p.isdigit() and int(p) != os.getpid()]
    return pids[0] if pids else None


def downloads() -> list[Download]:
    out = []
    dl, meta = codeql_paths()
    if dl.exists():
        m = json.loads(meta.read_text()) if meta.is_file() else {}
        pid = m.get("pid") if _pid_alive(m.get("pid")) else _installer_pid()
        st = dl.stat()
        out.append(Download("codeql", dl, st.st_size, int(m.get("total") or CODEQL_BYTES), pid is not None, pid,
                            st.st_mtime))
    return out
