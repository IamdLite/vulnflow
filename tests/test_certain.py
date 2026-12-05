"""Certain mode (vulnflow/certain): proofs with witnesses, and silence where a check really holds.

Every reported witness is replayed here through the real Python functions the target used (re, str.replace,
os.path ...): the engine's claim is that the input gets past every check, so the test checks exactly that.
"""
import os
import re

import pytest

pytest.importorskip("z3")

from vulnflow import certain  # noqa: E402
from vulnflow.certain import regex as crx  # noqa: E402

BASE = "/srv/data"

SRC = r'''
import html, os, re, subprocess, tarfile
from flask import request, redirect
BASE = "/srv/data"

def read_bad(name):
    return open(os.path.join(BASE, name)).read()

def read_replace(name):
    name = name.replace("../", "")
    return open(os.path.join(BASE, name)).read()

def read_guard(name):
    if ".." in name or name.startswith("/"):
        raise ValueError("bad")
    return open(os.path.join(BASE, name)).read()

def read_regex(name):
    if not re.fullmatch(r"[a-z0-9_]+\.txt", name):
        raise ValueError("bad")
    return open(os.path.join(BASE, name)).read()

def read_basename(name):
    return open(os.path.join(BASE, os.path.basename(name))).read()

def _helper(n):
    return os.path.join(BASE, n)

def read_inter(name):
    with open(_helper(name)) as f:
        return f.read()

def ping(host):
    if not re.match(r"^[\w.-]+$", host):
        return None
    return subprocess.check_output("ping -c1 " + host, shell=True)

def ping_prefix(host):
    if not re.match(r"[\w.-]+", host):
        return None
    return os.system(f"ping -c1 {host}")

def run_tool(path):
    os.system(path)

def find_user(cur, uid):
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)

def find_user_int(cur, uid):
    if not uid.isdigit():
        return
    cur.execute("SELECT * FROM users WHERE id = " + uid)

def find_user_bound(cur, uid):
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))

def go():
    nxt = request.args.get("next", "/")
    if not nxt.startswith("/"):
        nxt = "/"
    return redirect(nxt)

def go_safe():
    nxt = request.args.get("next", "/")
    if not nxt.startswith("/") or nxt.startswith("//") or nxt.startswith("/\\"):
        nxt = "/"
    return redirect(nxt)

def unpack(archive, dest):
    with tarfile.open(archive) as tar:
        for m in tar.getmembers():
            tar.extract(m, dest)

def unpack_checked(archive, dest):
    with tarfile.open(archive) as tar:
        for m in tar.getmembers():
            if m.name.startswith("/") or ".." in m.name:
                continue
            tar.extract(m, dest)

def unpack_patched(archive, dest):
    with tarfile.open(archive) as tar:
        orig = tar._extract_member
        def guarded(ti, tp, *a, **k):
            if not os.path.realpath(tp).startswith(dest + "/"):
                return
            orig(ti, tp, *a, **k)
        tar._extract_member = guarded
        tar.extractall(dest)

def render_error(text):
    return '<div class="error"><pre>' + text + "</pre></div>\n"

def render_attr(key, value):
    return f'{key}="{value}"'

def render_escaped(text):
    return '<pre>' + html.escape(text) + '</pre>'

def unpack_loop_checked(archive, dest):
    with tarfile.open(archive) as tar:
        for m in tar.getmembers():
            if not os.path.realpath(os.path.join(dest, m.name)).startswith(dest + "/"):
                raise ValueError("outside")
        tar.extractall(path=dest)

def unpack_wrapped(archive, dest):
    with tarfile.open(archive) as tar:
        def add_w(func):
            def inner(*args, **kwargs):
                args[0].mode |= 0o200
                func(*args, **kwargs)
            return inner
        tar._extract_member = add_w(tar._extract_member)
        tar.extractall(dest)
'''


@pytest.fixture(scope="module")
def found(tmp_path_factory):
    root = tmp_path_factory.mktemp("certain")
    (root / "app").mkdir()
    (root / "app" / "files.py").write_text(SRC)
    stats = {}
    fs = certain.scan("toy", root, stats=stats)
    return {f.flow["function"]: f for f in fs}, stats


def escapes(path: str) -> bool:
    return not os.path.normpath(path).startswith(BASE + "/") and os.path.normpath(path) != BASE


def test_path_traversal_and_the_replace_bypass_are_proven(found):
    fs, _ = found
    for fn, prep in (("read_bad", lambda w: w), ("read_replace", lambda w: w.replace("../", "")),
                     ("read_inter", lambda w: w)):
        f = fs[fn]
        assert f.cwe == ["CWE-22"] and f.tool == "certain" and "certain" in f.signals
        w = f.flow["witness"]["param:name"]
        assert escapes(os.path.join(BASE, prep(w))), (fn, w)


def test_real_checks_keep_it_silent(found):
    fs, _ = found
    for fn in ("read_guard", "read_regex", "read_basename", "ping", "find_user_int", "find_user_bound", "go_safe",
               "unpack_checked", "run_tool", "unpack_patched", "unpack_loop_checked", "render_escaped"):
        assert fn not in fs, fs.get(fn) and fs[fn].message


def test_prefix_only_regex_is_bypassed(found):
    fs, _ = found
    w = fs["ping_prefix"].flow["witness"]["param:host"]
    assert re.match(r"[\w.-]+", w) and ";vf_canary;" in f"ping -c1 {w}"


def test_sql_witness_breaks_out_of_the_quotes(found):
    fs, _ = found
    w = fs["find_user"].flow["witness"]["param:uid"]
    q = "SELECT * FROM users WHERE id = '%s'" % w
    assert "' or 1=1-- " in q and fs["find_user"].cwe == ["CWE-89"]


def test_open_redirect_past_a_leading_slash_check_from_request_data(found):
    fs, _ = found
    f = fs["go"]
    w = f.flow["witness"]["request:args.next"]
    assert w.startswith("/") and w[1] in "/\\" and f.confidence == "high"


def test_renderers_that_return_unescaped_markup_are_xss(found):
    fs, _ = found
    for fn, build in (("render_error", lambda w: '<div class="error"><pre>' + w.get("text", "") + "</pre></div>"),
                      ("render_attr", lambda w: f'{w.get("key", "k")}="{w.get("value", "v")}"')):
        f = fs[fn]
        w = {k.split(":", 1)[1]: v for k, v in f.flow["witness"].items()}
        assert f.cwe == ["CWE-79"] and "<vf-xss>" in build(w), (fn, w)


def test_archive_member_names_are_attacker_data(found):
    fs, _ = found
    assert "unpack_wrapped" in fs           # a pass-through wrapper on _extract_member checks nothing
    f = fs["unpack"]
    assert f.confidence == "high" and any(k.startswith("archive:") for k in f.flow["witness"])
    assert escapes(os.path.join(BASE, next(iter(f.flow["witness"].values()))))


@pytest.mark.parametrize("pattern,how,good,bad", [
    (r"[a-z0-9_]+\.txt", "fullmatch", "ab_1.txt", "../x.txt"),
    (r"^[\w.-]+$", "match", "host.example", "a;b"),
    (r"\d{2,4}", "fullmatch", "123", "12345"),
    (r"(?i)abc|def", "match", "ABC", "xyz"),
    (r"[^/\\]+", "fullmatch", "name", "a/b"),
])
def test_regex_translation_agrees_with_python(pattern, how, good, bad):
    import z3
    s = z3.String("s")
    for text, expect in ((good, True), (bad, False)):
        b = crx.matches(s, pattern, 0, how)
        solver = z3.Solver()
        solver.add(b, s == z3.StringVal(text))
        assert (solver.check() == z3.sat) == expect == bool(getattr(re, how)(pattern, text)), (pattern, text)


def test_unsupported_regex_is_not_guessed():
    import z3
    assert crx.matches(z3.String("s"), r"(a)\1", 0, "match") is None
    assert crx.matches(z3.String("s"), r"(?=x)y", 0, "match") is None


def test_hunt_runs_certain_as_a_tool(tmp_path):
    from vulnflow.hunt import make_adapters
    (tmp_path / "m.py").write_text(SRC)
    [a] = make_adapters(["certain"])
    r = a.run("toy", tmp_path, tmp_path)
    assert {f.rule_id for f in r.findings} >= {"certain/path", "certain/sql", "certain/redirect"}
    assert "solver calls" in r.note


@pytest.mark.skipif(not __import__("vulnflow.sandbox", fromlist=["x"]).docker_available(), reason="Docker is not available")
def test_witnesses_are_confirmed_by_running_them_and_blocked_ones_hold(found, tmp_path_factory):
    import copy
    from vulnflow.certain import replay
    import shutil
    fs, _ = found
    root = tmp_path_factory.mktemp("replay")
    shutil.copytree(next(p for p in tmp_path_factory.getbasetemp().iterdir() if (p / "app" / "files.py").is_file()) / "app",
                    root / "app")
    for p in [root, root / "app"]:                     # the sandbox user (nobody) must be able to read the tree
        p.chmod(0o755)
    (root / "app" / "files.py").chmod(0o644)
    real = [copy.deepcopy(fs[n]) for n in ("read_replace", "ping_prefix", "find_user", "go")]
    assert replay.confirm(root, real, seconds=200) == {"confirmed": 4, "held": 0, "inconclusive": 0}
    blocked = copy.deepcopy(fs["read_bad"])            # the same witness against the function whose check holds
    blocked.flow.update(entry="read_guard", function="read_guard",
                        entry_lines=[SRC[:SRC.index("def read_guard")].count("\n") + 1, SRC[:SRC.index("def read_regex")].count("\n")],
                        witness={"param:name": "../../../etc/passwd"})
    assert replay.confirm(root, [blocked], seconds=120)["held"] == 1 and "witness held" in blocked.signals
