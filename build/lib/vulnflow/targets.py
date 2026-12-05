"""Target selection: rank candidate projects by how promising and how *disclosable* they are.

Signals (all computed locally on source code already checked out):
* attack surface -- count of risky APIs that parse untrusted input (archives, YAML/pickle,
  subprocess, eval, SQL, XML) per 1k lines;
* disclosure readiness -- a SECURITY.md / security.txt or a maintainer contact exists;
* maintenance -- tests present, recent commit (git), version declared;
* known history -- prior advisories in OSV for the package (optional, online).
"""
from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

RISKY = {
    "archive": re.compile(r"\b(zipfile|tarfile|shutil\.unpack_archive)\b"),
    "deserialise": re.compile(r"\b(yaml\.load|pickle\.loads?|marshal\.loads|jsonpickle)\b"),
    "command": re.compile(r"\b(subprocess\.\w+|os\.system|os\.popen)\b"),
    "code": re.compile(r"\b(eval|exec)\s*\("),
    "sql": re.compile(r"\.(execute|raw)\s*\(\s*f?[\"']"),
    "xml": re.compile(r"\b(xml\.etree|lxml|xml\.dom|xml\.sax)\b"),
    "path": re.compile(r"\bos\.path\.join\s*\([^)]*(request|filename|name|member)"),
}
SKIP = {".git", ".venv", "venv", "node_modules", "site-packages", "__pycache__", "build", "dist"}


@dataclass
class TargetScore:
    name: str
    path: str
    loc: int
    risky: dict = field(default_factory=dict)
    has_policy: bool = False
    has_tests: bool = False
    days_since_commit: float | None = None
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)


def python_files(root: Path):
    for p in root.rglob("*.py"):
        if not SKIP.intersection(p.relative_to(root).parts):
            yield p


def assess(name: str, root: Path) -> TargetScore:
    loc = 0
    risky = {k: 0 for k in RISKY}
    tests = False
    for p in python_files(root):
        text = p.read_text(encoding="utf-8", errors="ignore")
        loc += text.count("\n") + 1
        if "test" in p.name or "tests" in p.parts:
            tests = True
            continue
        for k, rx in RISKY.items():
            risky[k] += len(rx.findall(text))
    policy = any((root / f).is_file() for f in ("SECURITY.md", ".github/SECURITY.md", "security.txt",
                                                ".well-known/security.txt"))
    days = None
    try:
        ts = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%ct"],
                            capture_output=True, text=True, timeout=10).stdout.strip()
        days = (time.time() - int(ts)) / 86400 if ts else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    t = TargetScore(name, str(root), loc, risky, policy, tests, days)
    density = sum(risky.values()) / max(loc / 1000, 0.2)
    categories = sum(1 for v in risky.values() if v)
    t.score = min(density, 40) / 4 + 1.5 * categories
    t.reasons.append(f"{sum(risky.values())} risky API uses in {categories} categories, {loc} LOC")
    if policy:
        t.score += 3
        t.reasons.append("security policy present (disclosure channel known)")
    else:
        t.reasons.append("no security policy: contact discovery needed")
    if tests:
        t.score += 1
        t.reasons.append("has tests (PoC can be turned into a regression test)")
    if days is not None and days > 730:
        t.score -= 3
        t.reasons.append("no commit for 2+ years: fix unlikely, consider CVE via CNA-LR")
    t.score = round(t.score, 2)
    return t


def rank_targets(entries: dict[str, str]) -> list[TargetScore]:
    return sorted((assess(n, Path(p)) for n, p in entries.items()), key=lambda t: -t.score)
