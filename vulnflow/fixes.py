"""Security fix commits: what changed, where, and in which functions.

Shared by the benchmark (where is the bug that was fixed?) and the variant search (what did the
vulnerable code look like, and what guard did the fix add?). Everything comes from public GitHub
data and is cached for 90 days (commits never change).
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

import requests

from . import tools
from .discover import github_token

GH = "https://api.github.com"
RAW = "https://raw.githubusercontent.com/{repo}/{sha}/{path}"
UA = {"User-Agent": "vulnflow-fixes"}
CACHE = tools.CACHE / "fixes"
COMMIT_RX = re.compile(r"github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})", re.I)
TEST_RX = re.compile(r"(^|/)(tests?|testing|testdata|fixtures?|__tests__|spec)/|(^|/)test_[^/]*$|_test\.\w+$|"
                     r"conftest\.py$|(^|/)tests?\.\w+$|\.(test|spec)\.\w+$", re.I)
CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")


@dataclass
class FileChange:
    path: str
    status: str                                   # modified | added | removed | renamed
    old_path: str = ""
    removed: list[int] = field(default_factory=list)    # old-file line numbers deleted or replaced
    added: list[int] = field(default_factory=list)      # new-file line numbers inserted
    hunks: list[tuple[int, int, int, int]] = field(default_factory=list)   # old_start, old_len, new_start, new_len

    @property
    def is_test(self) -> bool:
        return bool(TEST_RX.search(self.path))

    @property
    def is_code(self) -> bool:
        return self.path.endswith(CODE_EXT)

    def touched_old_lines(self) -> list[int]:
        """Old-file lines the fix is about: removed lines, or (pure insertions) the lines around the insertion."""
        if self.removed:
            return self.removed
        out = []
        for os_, ol, _, _ in self.hunks:
            out += list(range(max(os_, 1), os_ + max(ol, 1)))
        return out


@dataclass
class Commit:
    repo: str
    sha: str
    parent: str
    message: str
    files: list[FileChange]

    def code_files(self) -> list[FileChange]:
        return [f for f in self.files if f.is_code and not f.is_test and f.status != "added"]


def _cached(key: str, fn):
    path = CACHE / f"{key}.json"
    if path.is_file():
        return json.loads(path.read_text())
    data = fn()
    if data is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    return data


def _gh(url: str, token: str | None = None):
    token = github_token() if token is None else token
    hdr = {**UA, "Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})}
    r = requests.get(url, headers=hdr, timeout=40)
    if r.status_code in (404, 422):
        return None
    r.raise_for_status()
    return r.json()


def parse_patch(patch: str) -> tuple[list[int], list[int], list[tuple[int, int, int, int]]]:
    removed, added, hunks = [], [], []
    old = new = 0
    for line in (patch or "").splitlines():
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
        if m:
            old, new = int(m.group(1)), int(m.group(3))
            hunks.append((old, int(m.group(2) or 1), new, int(m.group(4) or 1)))
            continue
        if line.startswith("-"):
            removed.append(old)
            old += 1
        elif line.startswith("+"):
            added.append(new)
            new += 1
        elif not line.startswith("\\"):
            old += 1
            new += 1
    return removed, added, hunks


def commit(repo: str, sha: str, token: str | None = None) -> Commit | None:
    def fetch():
        d = _gh(f"{GH}/repos/{repo}/commits/{sha}", token)
        if not d:
            return None
        files = []
        for f in d.get("files", []):
            rem, add, hunks = parse_patch(f.get("patch", ""))
            files.append(asdict(FileChange(f["filename"], f.get("status", "modified"), f.get("previous_filename", ""),
                                           rem, add, hunks)))
        return {"repo": repo, "sha": d["sha"], "parent": (d.get("parents") or [{}])[0].get("sha", ""),
                "message": (d.get("commit") or {}).get("message", "")[:2000], "files": files}
    try:
        data = _cached(f"commit-{repo.replace('/', '__')}-{sha}", fetch)
    except requests.RequestException:
        return None
    if not data:
        return None
    return Commit(data["repo"], data["sha"], data["parent"], data["message"],
                  [FileChange(**{**f, "hunks": [tuple(h) for h in f["hunks"]]}) for f in data["files"]])


def commit_from_url(url: str, token: str | None = None) -> Commit | None:
    m = COMMIT_RX.search(url)
    return commit(m.group(1), m.group(2), token) if m else None


def file_at(repo: str, sha: str, path: str) -> str | None:
    """File content at a commit (raw.githubusercontent.com: no API quota)."""
    def fetch():
        try:
            r = requests.get(RAW.format(repo=repo, sha=sha, path=path), headers=UA, timeout=40)
        except requests.RequestException:
            return None
        return {"text": r.text} if r.ok else None
    d = _cached(f"raw-{repo.replace('/', '__')}-{sha}-{path.replace('/', '__')}", fetch)
    return d["text"] if d else None


# ------------------------------------------------------------------------------------------ functions
def py_functions(source: str) -> list[tuple[str, int, int]]:
    """(qualified name, first line, last line) of every function in a Python file."""
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    out = []

    def walk(node, prefix):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = min([d.lineno for d in ch.decorator_list] + [ch.lineno])
                out.append((prefix + ch.name, start, ch.end_lineno or ch.lineno))
                walk(ch, prefix + ch.name + ".")
            elif isinstance(ch, ast.ClassDef):
                walk(ch, prefix + ch.name + ".")
    walk(tree, "")
    return out


def js_functions(source: str, path: str = "x.js") -> list[tuple[str, int, int]]:
    try:
        from .jsmap import functions as jsf
        return jsf(source, path)
    except Exception:
        return []


def functions_at(path: str, source: str, lines: list[int]) -> list[tuple[str, int, int]]:
    """Innermost functions containing any of the lines."""
    funcs = py_functions(source) if path.endswith(".py") else js_functions(source, path)
    hit = {}
    for ln in lines:
        inner = [f for f in funcs if f[1] <= ln <= f[2]]
        if inner:
            best = min(inner, key=lambda f: f[2] - f[1])
            hit[best[0]] = best
    return list(hit.values())


def enclosing(path: str, source: str, line: int) -> tuple[str, int, int] | None:
    funcs = py_functions(source) if path.endswith(".py") else js_functions(source, path)
    inner = [f for f in funcs if f[1] <= line <= f[2]]
    return min(inner, key=lambda f: f[2] - f[1]) if inner else None
