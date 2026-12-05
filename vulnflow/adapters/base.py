"""Adapter contract: every analyser is wrapped, never re-implemented.

An adapter runs (or imports the output of) an existing tool and converts each result
into a :class:`~vulnflow.models.Finding`. Adding a tool means adding one subclass and
registering it in ``ADAPTERS``.
"""
from __future__ import annotations

import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Finding


@dataclass
class AdapterResult:
    tool: str
    findings: list[Finding] = field(default_factory=list)
    seconds: float = 0.0
    skipped: str = ""              # reason, when the tool is unavailable
    raw_path: str = ""             # where the untouched tool output was saved
    note: str = ""                 # the tool ran, but not completely


class Adapter(ABC):
    name: str = "base"
    binary: str = ""
    category: str = ""             # default Finding.category for this tool's results ("" = decide later)

    @property
    def spec(self):
        from ..tools import TOOLS
        return TOOLS.get(self.name)

    def available(self) -> bool:
        if self.spec is not None and (self.spec.binary or self.spec.image):
            return bool(self.spec.mode())
        return not self.binary or shutil.which(self.binary) is not None

    def unavailable_reason(self) -> str:
        spec = self.spec
        if spec is not None and spec.needs:
            return spec.needs
        return f"{self.binary or self.name} not installed" + (f" and image {spec.image} not pulled"
                                                              if spec is not None and spec.image else "")

    def run(self, target: str, root: Path, out_dir: Path) -> AdapterResult:
        if not self.available():
            return AdapterResult(self.name, skipped=self.unavailable_reason())
        start = time.perf_counter()
        raw = self.execute(root, out_dir)
        raw_path = out_dir / f"{self.name}.raw"
        raw_path.write_text(raw, encoding="utf-8")
        findings = self.parse(raw, target, root)
        for f in findings:
            if self.category and not f.category:
                f.category = self.category
        return AdapterResult(self.name, findings, time.perf_counter() - start, raw_path=str(raw_path))

    @abstractmethod
    def execute(self, root: Path, out_dir: Path) -> str:
        """Run the tool and return its raw machine-readable output."""

    @abstractmethod
    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        """Convert raw output into Findings (paths relative to root)."""


def run_tool(cmd: list[str], ok_codes=(0, 1), timeout: int = 900) -> str:
    """Run an analyser; most return 1 when they found something, which is not an error."""
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode not in ok_codes:
        raise RuntimeError(f"{cmd[0]} failed ({proc.returncode}): {proc.stderr[-800:]}")
    return proc.stdout


def relpath(path: str, root: Path) -> str:
    p = Path(path)
    try:
        return str(p.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(p)


def norm_cwe(value) -> list[str]:
    """Accept 22, '22', 'CWE-22', 'CWE-22: Path Traversal', lists thereof."""
    if value in (None, "", []):
        return []
    values = value if isinstance(value, list) else [value]
    out = []
    for v in values:
        text = str(v.get("id", "")) if isinstance(v, dict) else str(v)
        text = text.upper().split(":")[0].strip()
        digits = text.replace("CWE-", "").strip()
        if digits.isdigit():
            out.append(f"CWE-{int(digits)}")
    return list(dict.fromkeys(out))


def inside(root: Path, rel: str | Path) -> Path | None:
    """``root / rel`` if it stays inside the target after symlinks and ``..`` are resolved, else None.

    A scanned repository is untrusted: a symlink (``notes.py -> ~/.ssh/id_rsa``) or a ``../`` path in a plugin's
    report must not make VulnFlow copy text from outside the target into findings, exports or advisories.
    """
    p = root / rel
    try:
        p.resolve().relative_to(root.resolve())
    except (ValueError, OSError, RuntimeError):     # outside, unreadable, or a symlink loop
        return None
    return p


def read_snippet(root: Path, path: str, start: int, end: int = 0, limit: int = 300) -> str:
    """Source lines of a finding (Semgrep OSS without login returns 'requires login')."""
    p = inside(root, path)
    if p is None:
        return ""
    try:
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    end = max(end, start)
    return "\n".join(lines[max(start - 1, 0):min(end, start + 4)]).strip()[:limit]
