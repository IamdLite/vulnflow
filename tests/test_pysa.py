"""Pysa adapter: issues become findings with the right CWE, file and source; the real run where Pysa is installed."""
import json
import tempfile
from pathlib import Path

import pytest

from vulnflow.adapters.pysa import PysaAdapter, pyre_binary

APP = '''import os
import subprocess
from flask import request
from django.http import HttpRequest

def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c1 " + host, shell=True)

def show(request: HttpRequest):
    return open(os.path.join("/srv", request.GET["f"])).read()

def fine():
    return subprocess.check_output(["ping", "-c1", "localhost"])
'''


def test_parse_maps_kinds_files_and_sources(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text(APP)
    issue = {"callable": "app.views.show", "code": 5011, "line": 11, "filename": "*",
             "message": "Data from [UserControlled] source(s) may reach [FileSystem_ReadWrite] sink(s)",
             "traces": [{"name": "forward", "roots": [{"kinds": [{"leaves": [{"name": "Obj{django.http.HttpRequest.GET}"}],
                                                                   "kind": "UserControlled"}], "origin": {"line": 11}}]}],
             "sink_handle": {"callee": "open"}}
    demo = {**issue, "code": 5002, "message": "Data from [Test] source(s) may reach [Test] sink(s)"}
    [f] = PysaAdapter().parse(json.dumps({"issues": [issue, demo], "work": str(tmp_path)}), "t", tmp_path)
    assert f.cwe == ["CWE-22"] and f.location.path == "app/views.py" and f.location.start_line == 11
    assert "request.GET" in f.location.snippet and f.flow["source"]["label"] == "django.http.HttpRequest.GET"


@pytest.mark.skipif(pyre_binary() is None, reason="Pysa is not installed (vulnflow tools install pysa)")
def test_pysa_finds_flask_and_django_flows(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text(APP)
    with tempfile.TemporaryDirectory() as out:
        r = PysaAdapter().run("t", tmp_path, Path(out))
    got = {(f.location.start_line, f.cwe[0]) for f in r.findings}
    assert (8, "CWE-78") in got and (11, "CWE-22") in got
    assert not any(f.location.start_line == 14 for f in r.findings)
