"""Keep the queue to what a reviewer must look at: baselines, inline suppressions, changed code only.

A hunt reports every finding it can rank (a median of 218 per project on the benchmark). A team adopting the
tool needs three filters on top, all applied *after* ranking so that scanning and the benchmark do not change:

* **baseline** -- a file in the scanned repository (``.vulnflow-baseline.json``) that lists the findings the team
  has accepted. Later hunts report only findings that are not in it. Entries are keyed on the file, the weakness
  class and the text of the flagged line, not on the line number, so they survive edits elsewhere in the file.
* **inline suppression** -- ``# vulnflow: ignore[CWE-22] reason`` (or ``// vulnflow: ignore ...`` in JS/TS) on the
  flagged line or the line just above it. Without a list it covers every class; a reason is expected and a
  missing one is reported.
* **changed code** -- with a git base reference, only findings on changed lines or inside a changed function.

A filtered finding is kept in the store with ``Finding.suppressed`` saying why ("baseline", "inline: reason",
"unchanged"), so nothing disappears silently: ``vulnflow findings --all`` lists them, SARIF marks them suppressed.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, utcnow

SCHEMA = "vulnflow-baseline/1"
FILENAME = ".vulnflow-baseline.json"
_IGNORE = re.compile(r"(?:#|//)\s*vulnflow:\s*ignore(?:\[(?P<ids>[^\]]*)\])?(?P<reason>[^\n]*)", re.I)
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


# --------------------------------------------------------------------------- stable identity

def _lines(root: Path, rel: str, cache: dict[str, list[str]]) -> list[str]:
    if rel not in cache:
        from .adapters.base import inside
        p = inside(root, rel)
        try:
            cache[rel] = p.read_text(encoding="utf-8", errors="replace").splitlines() if p else []
        except OSError:
            cache[rel] = []
    return cache[rel]


def _norm(text: str) -> str:
    return " ".join(text.split())


def stable_key(f: Finding, root: Path | None, cache: dict[str, list[str]] | None = None) -> str:
    """Identity that survives edits elsewhere in the file: path + class + text of the flagged line.

    Dependency findings are keyed on the package and advisory. Two identical flagged lines in one file of the
    same class share a key; accepting one accepts both, which is the conservative reading of "same finding".
    """
    if f.package:
        ids = f.known_ids or [f.rule_id]
        primary = min(ids, key=lambda i: (not i.startswith("CVE-"), i))
        key = f"dep|{f.package}|{primary}"
    else:
        cwe = f.cwe[0] if f.cwe else "CWE-unknown"
        text = ""
        if root is not None:
            lines = _lines(root, f.location.path, cache if cache is not None else {})
            if 0 < f.location.start_line <= len(lines):
                text = _norm(lines[f.location.start_line - 1])
        if not text:
            text = _norm(f.location.snippet.splitlines()[0]) if f.location.snippet.strip() else f"line {f.location.start_line}"
        key = f"code|{f.location.path}|{cwe}|{text}"
    return hashlib.sha256(key.encode()).hexdigest()[:20]


# --------------------------------------------------------------------------- baseline file

@dataclass
class Baseline:
    entries: dict[str, dict] = field(default_factory=dict)     # stable key -> {path, cwe, title, line, reason}
    path: Path | None = None

    def __contains__(self, key: str) -> bool:
        return key in self.entries

    def __len__(self) -> int:
        return len(self.entries)


def default_path(root: Path) -> Path:
    return root / FILENAME


def load(path: Path) -> Baseline:
    data = json.loads(path.read_text())
    if data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not a VulnFlow baseline (schema {data.get('schema')!r}, expected {SCHEMA!r})")
    return Baseline({e["key"]: e for e in data.get("findings", [])}, path)


def write(path: Path, findings: list[Finding], root: Path, reason: str = "", keep: Baseline | None = None) -> Baseline:
    """Write a baseline of ``findings`` (merged into ``keep``, whose reasons are preserved). Sorted for clean diffs."""
    from . import __version__
    cache: dict[str, list[str]] = {}
    entries = dict(keep.entries) if keep else {}
    for f in findings:
        k = stable_key(f, root, cache)
        if k in entries:
            continue
        entries[k] = {"key": k, "path": f.package or f.location.path, "cwe": f.cwe[0] if f.cwe else "",
                      "title": f.title, "line": f.location.start_line, "reason": reason}
    doc = {"schema": SCHEMA, "tool": f"vulnflow {__version__}", "updated": utcnow(),
           "findings": sorted(entries.values(), key=lambda e: (e["path"], e["line"], e["cwe"], e["key"]))}
    path.write_text(json.dumps(doc, indent=2) + "\n")
    return Baseline(entries, path)


# --------------------------------------------------------------------------- inline suppression

def inline(f: Finding, root: Path | None, cache: dict[str, list[str]] | None = None) -> str | None:
    """The suppression comment covering this finding, as "reason" ("" when none was given), or None."""
    if root is None or f.package:
        return None
    lines = _lines(root, f.location.path, cache if cache is not None else {})
    n = f.location.start_line
    for i in (n, n - 1):                       # the flagged line, or a comment line just above it
        if not 0 < i <= len(lines):
            continue
        m = _IGNORE.search(lines[i - 1])
        if not m or (i == n - 1 and not lines[i - 1].lstrip().startswith(("#", "//"))):
            continue
        ids = {x.strip().upper() for x in (m.group("ids") or "").split(",") if x.strip()}
        if ids and not ids & ({c.upper() for c in f.cwe} | {r.upper() for r in f.rule_ids} | {f.rule_id.upper()}):
            continue
        return m.group("reason").strip(" -:—")
    return None


# --------------------------------------------------------------------------- changed code

def changed_lines(root: Path, base: str) -> dict[str, set[int]]:
    """Lines added or changed since the merge base with ``base`` (working tree included), by path relative to root.

    Untracked files count as wholly changed. Raises RuntimeError when ``root`` is not in a git work tree or the
    reference is unknown.
    """
    def git(*args: str) -> str:
        r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip() or 'failed'}")
        return r.stdout

    git("rev-parse", "--show-toplevel")      # fails clearly outside a work tree
    mb = git("merge-base", base, "HEAD").strip()
    out: dict[str, set[int]] = {}
    path = None
    # `-C root` + `--relative` and `ls-files` give paths relative to the target root, as findings use
    for line in git("diff", "-U0", "--no-color", "--no-ext-diff", "--relative", mb, "--", ".").splitlines():
        if line.startswith("+++ "):
            path = None if line[4:] == "/dev/null" else line[4:].removeprefix("b/")
        elif path and (m := _HUNK.match(line)):
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            out.setdefault(path, set()).update(range(start, start + max(count, 0)))
    for rel in git("ls-files", "--others", "--exclude-standard").splitlines():
        try:
            n = sum(1 for _ in (root / rel).open(errors="replace"))
        except OSError:
            continue
        out.setdefault(rel, set()).update(range(1, n + 1))
    return out


def in_changed_code(f: Finding, root: Path, changed: dict[str, set[int]]) -> bool:
    """On a changed line, or inside a function that has a changed line (a new sink call or a removed check)."""
    if f.package:
        return any(p.rsplit("/", 1)[-1] in ("requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile.lock",
                                           "poetry.lock", "package.json", "package-lock.json", "yarn.lock", "uv.lock")
                   for p in changed)
    lines = changed.get(f.location.path)
    if not lines:
        return False
    end = max(f.location.end_line, f.location.start_line)
    if any(f.location.start_line <= n <= end for n in lines):
        return True
    from .ranker import enclosing
    name, s, e = enclosing(root, f)
    return bool(name) and any(s <= n <= e for n in lines)


# --------------------------------------------------------------------------- apply

@dataclass
class Filtered:
    reported: list[Finding] = field(default_factory=list)
    baseline: int = 0
    inline: int = 0
    unchanged: int = 0
    no_reason: list[Finding] = field(default_factory=list)     # inline suppressions without a reason

    def summary(self) -> str:
        parts = [f"{len(self.reported)} reported"]
        for n, what in ((self.baseline, "in the baseline"), (self.inline, "suppressed inline"),
                        (self.unchanged, "in unchanged code")):
            if n:
                parts.append(f"{n} {what}")
        return " · ".join(parts)


def apply(findings: list[Finding], root: Path, base: Baseline | None = None,
          changed: dict[str, set[int]] | None = None) -> Filtered:
    """Set ``Finding.suppressed`` on every finding (cleared when nothing applies) and return what is left.

    Order of precedence: inline comment, then baseline, then changed-code scope -- the most deliberate wins.
    """
    cache: dict[str, list[str]] = {}
    res = Filtered()
    for f in findings:
        f.suppressed = ""
        reason = inline(f, root, cache)
        if reason is not None:
            f.suppressed = f"inline: {reason}" if reason else "inline"
            res.inline += 1
            if not reason:
                res.no_reason.append(f)
        elif base is not None and stable_key(f, root, cache) in base:
            f.suppressed = "baseline"
            res.baseline += 1
        elif changed is not None and not in_changed_code(f, root, changed):
            f.suppressed = "unchanged"
            res.unchanged += 1
        else:
            res.reported.append(f)
    return res
