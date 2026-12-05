"""Patch verification (vulnflow/fixcheck): a fix that still lets a witness through is a bypass, a real fix holds.

GitHub is replaced by an in-memory repository: the commit, its files at both sides and the tree.
"""
import difflib
import os

import pytest

pytest.importorskip("z3")

from vulnflow import fixcheck, fixes  # noqa: E402

UTIL = '''
import os
BASE = "/srv/files"
def under(name):
    return os.path.join(BASE, name)
'''

BEFORE = '''
from .util import under

def read(name):
    return open(under(name)).read()
'''

INCOMPLETE = '''
from .util import under

def read(name):
    name = name.replace("../", "")
    return open(under(name)).read()
'''

REAL = '''
import os
from .util import under, BASE

def read(name):
    path = os.path.realpath(under(name))
    if not path.startswith(BASE + "/"):
        raise ValueError("outside")
    return open(path).read()
'''


def _change(old: str, new: str, path: str) -> fixes.FileChange:
    removed, added, hunks = [], [], []
    sm = difflib.SequenceMatcher(a=old.splitlines(), b=new.splitlines())
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        removed += list(range(i1 + 1, i2 + 1))
        added += list(range(j1 + 1, j2 + 1))
        hunks.append((i1 + 1, i2 - i1, j1 + 1, j2 - j1))
    return fixes.FileChange(path, "modified", "", removed, added, hunks)


@pytest.fixture
def repo(monkeypatch):
    files: dict[tuple[str, str], str] = {}

    def setup(after: str, before: str = BEFORE):
        files.clear()
        for sha, text in (("parent", before), ("fix", after)):
            files[(sha, "pkg/files.py")] = text
            files[(sha, "pkg/util.py")] = UTIL
            files[(sha, "pkg/__init__.py")] = ""
        commit = fixes.Commit("o/r", "fix", "parent", "fix traversal", [_change(before, after, "pkg/files.py")])
        monkeypatch.setattr(fixes, "commit_from_url", lambda url, token=None: commit)
        monkeypatch.setattr(fixes, "file_at", lambda r, sha, path: files.get((sha, path)))
        monkeypatch.setattr(fixcheck, "tree_paths", lambda r, sha, token=None: sorted({p for _, p in files}))
    return setup


WEB_BEFORE = '''
from flask import request
from .util import under

def read():
    return open(under(request.args["name"])).read()
'''

WEB_INCOMPLETE = '''
from flask import request
from .util import under

def read():
    name = request.args["name"].replace("../", "")
    return open(under(name)).read()
'''


def test_an_incomplete_fix_of_a_request_handler_is_a_bypass(repo):
    repo(WEB_INCOMPLETE, WEB_BEFORE)
    v = fixcheck.check("https://github.com/o/r/commit/fix", ["CWE-22"], "GHSA-test")
    assert v.status == "bypass" and v.before, v.note
    w = v.after[0]["witness"]["request:args.name"]
    assert not os.path.normpath(os.path.join("/srv/files", w.replace("../", ""))).startswith("/srv/files/")


def test_an_incomplete_fix_with_a_parameter_witness_needs_its_callers_checked(repo):
    repo(INCOMPLETE)
    v = fixcheck.check("https://github.com/o/r/commit/fix", ["CWE-22"], "GHSA-test")
    assert v.status == "bypass-param" and v.before, v.note
    w = v.after[0]["witness"]["param:name"]
    assert not os.path.normpath(os.path.join("/srv/files", w.replace("../", ""))).startswith("/srv/files/")
    assert "pkg/files.py:read" in v.functions and v.files == 2     # the imported helper was fetched too


def test_a_real_fix_holds(repo):
    repo(REAL)
    v = fixcheck.check("https://github.com/o/r/commit/fix", ["CWE-22"], "GHSA-test")
    assert v.status == "holds" and v.before and not v.after, v.note
    assert "call:os.path.realpath" in v.guards_added


def test_imports_resolve_inside_the_repository():
    paths = ["src/pkg/__init__.py", "src/pkg/util.py", "src/pkg/sub/x.py", "other.py"]
    text = "import os\nfrom .util import a\nfrom pkg.sub import x\nimport other\n"
    assert set(fixcheck.imports_of("src/pkg/files.py", text, paths)) == {"src/pkg/util.py", "src/pkg/sub/x.py", "other.py"}
