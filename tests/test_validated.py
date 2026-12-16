"""Guarded findings: a complete check before the sink keeps the finding out of the review queue and the CI gate."""
import shutil
import textwrap
from pathlib import Path

import pytest

from vulnflow import codemap
from vulnflow.cli import main
from vulnflow.store import Store
from vulnflow.validated import _File, guard_for

HEAD = '''
import os, subprocess
from flask import request, abort
BASE = os.path.realpath("/srv/logs")
LOGS = {"app.log", "error.log"}
'''


def _guard(body: str, line_text: str, cwes=("CWE-22",)) -> str:
    src = textwrap.dedent(HEAD) + textwrap.dedent(body)
    line = next(i for i, ln in enumerate(src.splitlines(), 1) if line_text in ln)
    return guard_for(_File(src), line, set(cwes))


ALLOW = '''
def f():
    name = request.args["n"]
    if name not in LOGS:
        abort(404)
    return open(os.path.join(BASE, name)).read()
'''
CONTAIN = '''
def f():
    p = os.path.realpath(os.path.join(BASE, request.args["n"]))
    if os.path.commonpath([p, BASE]) != BASE:
        raise ValueError(p)
    return open(p).read()
'''
POSITIVE = '''
def f():
    name = request.args["n"]
    if name in LOGS:
        return open(os.path.join(BASE, name)).read()
    return ""
'''


@pytest.mark.parametrize("body", [ALLOW, CONTAIN, POSITIVE])
def test_complete_checks_guard_the_sink(body):
    assert _guard(body, "open(")


@pytest.mark.parametrize("body", [
    # no separator: /srv/logs-old/x passes
    ALLOW.replace("if name not in LOGS:", "if not os.path.realpath(name).startswith(BASE):"),
    # containment on the unresolved path: '..' still escapes
    CONTAIN.replace("os.path.realpath(os.path.join(BASE, request.args[\"n\"]))", "os.path.join(BASE, request.args[\"n\"])"),
    # a deny-list is not an allow-list
    ALLOW.replace("if name not in LOGS:", "if '..' in name:"),
    # the check does not leave the function
    ALLOW.replace("        abort(404)", "        print('bad')"),
    # the check comes after the sink
    "def f():\n    name = request.args['n']\n    data = open(name).read()\n    if name not in LOGS:\n        abort(404)\n",
    # a parameter that was never checked
    "def f(name):\n    return open(os.path.join(BASE, name)).read()\n",
])
def test_incomplete_checks_do_not(body):
    assert _guard(body, "open(") == ""


def test_startswith_with_separator_on_a_resolved_path_is_accepted():
    body = CONTAIN.replace("if os.path.commonpath([p, BASE]) != BASE:", "if not p.startswith(BASE + os.sep):")
    assert _guard(body, "open(")


def test_allow_list_guards_injection_but_containment_does_not():
    cmd = "def f():\n    h = request.args['h']\n    if h not in LOGS:\n        abort(400)\n    subprocess.run('tail ' + h, shell=True)\n"
    assert _guard(cmd, "subprocess.run", ("CWE-78",))
    contain = CONTAIN.replace("return open(p).read()", "subprocess.run('cat ' + p, shell=True)")
    assert _guard(contain, "subprocess.run", ("CWE-78",)) == ""


def test_double_dash_ends_options():
    body = "def f():\n    h = request.args['h']\n    subprocess.run(['ping', '-c', '1', '--', h])\n"
    assert "--" in _guard(body, "subprocess.run", ("CWE-88",))
    assert _guard(body.replace("'--', ", ""), "subprocess.run", ("CWE-88",)) == ""


def _flows(tmp_path: Path, body: str):
    (tmp_path / "app.py").write_text(textwrap.dedent(body))
    return codemap.build(tmp_path).flows


def test_a_condition_is_not_the_value(tmp_path):
    flows = _flows(tmp_path, '''
        import subprocess
        from flask import Flask, request
        from django.http import HttpResponse
        app = Flask(__name__)

        @app.route("/p")
        def p():
            r = subprocess.run(["ping", "--", request.args["h"]])
            return HttpResponse("up" if r.returncode == 0 else "down")

        @app.route("/q")
        def q():
            return HttpResponse("yes" if request.args["a"] == "1" else "no")
    ''')
    assert not [f for f in flows if f.cwe == "CWE-79"]
    assert not [f for f in flows if f.cwe == "CWE-88"]


def test_reflected_value_is_still_a_flow(tmp_path):
    flows = _flows(tmp_path, '''
        from flask import Flask, request
        from django.http import HttpResponse
        app = Flask(__name__)

        @app.route("/q")
        def q():
            return HttpResponse(request.args["a"] if request.args else "none")
    ''')
    assert [f for f in flows if f.cwe == "CWE-79"]


FIXTURE = Path(__file__).parent / "fixtures" / "diagnostics"


def test_hunt_guarded_fix_is_quiet_and_vulnerable_version_is_not(tmp_path):
    shutil.copytree(FIXTURE, tmp_path / "src")
    (tmp_path / "scope.yml").write_text(
        "researcher: T <t@example.org>\npolicy_accepted: vulnflow-cvd-1.0\ntargets:\n"
        "  - {name: guarded, source: src/guarded}\n  - {name: vuln, source: src/vuln}\n")

    def hunt(t):
        rc = main(["--plain", "--scope", str(tmp_path / "scope.yml"), "hunt", t, "-t", "modules", "--offline",
                   "--no-known", "--fail-on", "medium"])
        return rc, Store(tmp_path / ".vulnflow" / "vulnflow.db").findings(t)

    rc, vuln = hunt("vuln")
    assert rc != 0
    assert {("CWE-78", "critical"), ("CWE-22", "high")} <= {(f.cwe[0], f.severity.value) for f in vuln}
    rc, guarded = hunt("guarded")
    assert rc == 0
    assert not [f for f in guarded if f.severity.value in ("medium", "high", "critical")]
    assert any(f.guarded for f in guarded)


def test_plain_text_response_is_not_markup(tmp_path):
    flows = _flows(tmp_path, '''
        from flask import Flask, request
        from django.http import HttpResponse
        app = Flask(__name__)

        @app.route("/t")
        def t():
            return HttpResponse(request.args["a"], content_type="text/plain")

        @app.route("/h")
        def h():
            return HttpResponse(request.args["a"], content_type="text/html")
    ''')
    assert [f.sink["line"] for f in flows if f.cwe == "CWE-79"] == [12]


def test_a_parameter_checked_by_every_caller_is_guarded():
    helper = '''
def write(path):
    with open(path, "a") as fh:
        fh.write("x")

def f():
    name = request.args["n"]
    if name not in LOGS:
        abort(404)
    write(os.path.join(BASE, name))
'''
    assert "in the caller" in _guard(helper, 'open(path, "a")')
    unchecked = helper + "\ndef g():\n    write(request.args['n'])\n"
    assert _guard(unchecked, 'open(path, "a")') == ""            # one caller passes an unchecked value
    callback = helper + "\nHANDLERS = [write]\n"
    assert _guard(callback, 'open(path, "a")') == ""             # called from elsewhere: callers unknown


def test_request_and_argv_are_never_constants():
    body = ALLOW.replace("return open(os.path.join(BASE, name)).read()",
                         "return open(os.path.join(BASE, name, sys.argv[1])).read()")
    assert _guard("import sys\n" + body, "open(") == ""
