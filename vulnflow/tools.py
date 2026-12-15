"""Tool registry and runner: every analyser runs from a local binary or its official Docker image.

Analysers only *read* the target, so the source tree is always mounted read-only. Tools that
do not need the network (Gitleaks, CodeQL analysis, Semgrep with local rules) get none.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

CACHE = Path(os.environ.get("VULNFLOW_CACHE", Path.home() / ".cache" / "vulnflow"))


@dataclass
class ToolSpec:
    name: str
    category: str            # SAST | taint | SCA | secrets | IaC | platform
    what: str
    binary: str = ""
    image: str = ""
    homepage: str = ""
    languages: str = "many"
    needs: str = ""          # extra requirement shown by `vulnflow doctor`
    default: bool = True     # part of `vulnflow hunt` by default
    download_mb: int = 0     # approximate download size (shown by `vulnflow setup`)
    size_note: str = ""      # what the size covers
    install: str = "docker"  # docker | pip | venv | codeql | sonarqube | builtin | manual
    pip: str = ""            # pip requirement when install == "pip"
    origin: str = "built-in" # built-in | plugin file path

    def local(self) -> str | None:
        if not self.binary:
            return None
        found = shutil.which(self.binary)
        if found:
            return found
        bundled = CACHE / "tools" / self.binary / self.binary
        if bundled.exists():
            return str(bundled)
        venv = CACHE / "tools" / self.name / "bin" / self.binary      # install == "venv": the tool's own environment
        return str(venv) if venv.exists() else None

    def image_present(self) -> bool:
        if not self.image or not shutil.which("docker"):
            return False
        return subprocess.run(["docker", "image", "inspect", self.image], capture_output=True).returncode == 0

    def mode(self) -> str:
        """'local', 'docker', or '' (unavailable)."""
        if self.local():
            return "local"
        if self.image_present():
            return "docker"
        return ""


TOOLS: dict[str, ToolSpec] = {t.name: t for t in [
    ToolSpec("modules", "detectors", "VulnFlow detector modules: dangerous operations and bypassable security checks",
             languages="python, templates", install="builtin"),
    ToolSpec("semgrep", "SAST + taint", "pattern and taint rules (VulnFlow CVE-class rules, registry packs)",
             binary="semgrep", image="semgrep/semgrep:1.168.0", homepage="https://semgrep.dev",
             download_mb=60, size_note="pip wheel (the Docker image would be 396 MB)", install="pip",
             pip="semgrep==1.168.0"),
    ToolSpec("codeql", "SAST + taint", "semantic data-flow queries (security-extended suite), source-to-sink paths",
             binary="codeql", homepage="https://codeql.github.com", needs="CodeQL bundle (`vulnflow tools install codeql`)",
             download_mb=627, size_note="CLI + all query packs, 2.1 GB on disk", install="codeql"),
    ToolSpec("sonarqube", "SAST", "SonarQube rules, security hotspots and bugs via the SonarQube Web API",
             image="sonarsource/sonar-scanner-cli:11.1", homepage="https://www.sonarsource.com/products/sonarqube/",
             needs="SonarQube server (`docker compose --profile sonarqube up -d`)", default=False,
             download_mb=1251, size_note="server image 880 MB + scanner image 371 MB, ~2 GB RAM", install="sonarqube"),
    ToolSpec("bandit", "SAST", "Python AST security linter (PyCQA)", binary="bandit",
             homepage="https://github.com/PyCQA/bandit", languages="python", download_mb=1, size_note="pip package",
             install="pip", pip="bandit>=1.7.9"),
    ToolSpec("pysa", "taint", "Meta's interprocedural taint analyser for Python (pyre-check), with VulnFlow's "
             "framework models", binary="pyre", homepage="https://pyre-check.org/docs/pysa-basics/", languages="python",
             needs="~1 GB RAM for a mid-sized project", default=False, download_mb=190,
             size_note="own virtual environment (pyre-check 0.9.25)", install="venv", pip="pyre-check==0.9.25"),
    ToolSpec("osv-scanner", "SCA", "known vulnerabilities in every lockfile/requirements file (OSV.dev)",
             binary="osv-scanner", image="ghcr.io/google/osv-scanner:v1.9.2", homepage="https://google.github.io/osv-scanner/",
             download_mb=143, size_note="Docker image"),
    ToolSpec("trivy", "SCA + secrets + IaC", "dependencies, secrets and Dockerfile/K8s/Terraform misconfiguration",
             binary="trivy", image="aquasec/trivy:0.58.1", homepage="https://trivy.dev",
             download_mb=130, size_note="Docker image ~55 MB + vulnerability DB ~75 MB (1.7 GB unpacked)"),
    ToolSpec("gitleaks", "secrets", "hard-coded credentials and keys", binary="gitleaks",
             image="zricethezav/gitleaks:v8.21.2", homepage="https://gitleaks.io", download_mb=16, size_note="Docker image"),
    ToolSpec("variants", "variant search", "Semgrep rules mined from the target's published fixes: incomplete fixes, "
             "sibling call sites", homepage="https://github.com/IamdLite/vulnflow", needs="semgrep + network (OSV.dev/GitHub)",
             install="builtin", size_note="uses Semgrep"),
    ToolSpec("codemap", "taint", "VulnFlow attack-surface map: entry points, sources, sinks, flows",
             homepage="(built in)", languages="python", install="builtin"),
]}


@dataclass
class Mount:
    host: Path
    container: str
    read_only: bool = True


@dataclass
class Invocation:
    """A tool command, independent of whether it runs locally or in Docker."""
    args: list[str]
    mounts: list[Mount] = field(default_factory=list)
    network: bool = False
    ok_codes: tuple[int, ...] = (0, 1)
    timeout: int = 1800
    env: dict[str, str] = field(default_factory=dict)
    workdir: str = ""


def run(spec: ToolSpec, inv: Invocation) -> subprocess.CompletedProcess:
    """Run locally if the binary exists (paths stay host paths), else in the tool's image."""
    local = spec.local()
    if local:
        args = [local] + [_host_path(a, inv.mounts) for a in inv.args]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=inv.timeout,
                              env={**os.environ, **inv.env}, cwd=_host_path(inv.workdir, inv.mounts) or None)
    elif spec.image:
        cmd = ["docker", "run", "--rm", "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
               "--user", f"{os.getuid()}:{os.getgid()}"]
        if not inv.network:
            cmd += ["--network", "none"]
        else:
            cmd += ["--network", "host"]
        for m in inv.mounts:
            cmd += ["-v", f"{m.host.resolve()}:{m.container}{':ro' if m.read_only else ''}"]
        for k, v in inv.env.items():
            cmd += ["-e", f"{k}={v}"]
        if inv.workdir:
            cmd += ["-w", inv.workdir]
        proc = subprocess.run(cmd + [spec.image] + inv.args, capture_output=True, text=True, timeout=inv.timeout)
    else:
        raise RuntimeError(f"{spec.name} is not installed and has no Docker image")
    if proc.returncode not in inv.ok_codes:
        raise RuntimeError(f"{spec.name} exited {proc.returncode}: {(proc.stderr or proc.stdout)[-600:]}")
    return proc


def _host_path(arg: str, mounts: list[Mount]) -> str:
    for m in mounts:
        if arg == m.container or arg.startswith(m.container + "/") or arg.startswith(m.container + "="):
            return arg.replace(m.container, str(m.host.resolve()), 1)
        if "=" in arg and m.container in arg:
            return arg.replace(m.container, str(m.host.resolve()))
    return arg


def strip_mount(path: str, prefix: str = "/src/") -> str:
    return path[len(prefix):] if path.startswith(prefix) else path
