"""Attack-surface map: entry points, sources, sinks and the flows between them."""
import textwrap

from conftest import LAB
from vulnflow import codemap, normalize


def _flows(cm, cwe):
    return [f for f in cm.flows if f.cwe == cwe]


def test_lab_v10_has_a_high_confidence_zip_slip_flow():
    cm = codemap.build(LAB / "v1.0")
    assert cm.kind == "library"
    zip_slip = _flows(cm, "CWE-22")
    assert any(f.confidence == "high" and f.source["kind"] == "archive member names" for f in zip_slip)
    assert {"CWE-78", "CWE-502"} <= {f.cwe for f in cm.flows}


def test_lab_v11_fixes_downgrade_every_flow_and_emit_no_flow_findings():
    cm = codemap.build(LAB / "v1.1")
    assert cm.flows and all(f.confidence == "low" for f in cm.flows)
    assert normalize.flow_findings("tinyarchive-fixed", cm) == []


def test_flask_route_to_shell_is_traced_through_a_helper(tmp_path):
    (tmp_path / "app.py").write_text(textwrap.dedent('''
        import subprocess
        from flask import Flask, request

        app = Flask(__name__)

        def run(cmd):
            return subprocess.check_output(cmd, shell=True)

        @app.route("/ping")
        def ping():
            host = request.args.get("host")
            return run("ping -c1 " + host)

        @app.route("/safe")
        def safe():
            return run("uptime")
    '''))
    cm = codemap.build(tmp_path)
    assert cm.kind == "application"
    assert {e.kind for e in cm.entrypoints} == {"web-route"}
    flows = _flows(cm, "CWE-78")
    assert flows, cm.to_dict()
    best = flows[0]
    assert best.confidence == "high"
    assert best.entrypoint and best.entrypoint["detail"].endswith("/ping")
    assert best.source["kind"].lower().startswith("http")
    assert [p["func"].split(":")[-1].split(".")[-1] for p in best.path][-1] == "run"


def test_codemap_flow_becomes_a_sink_finding(tmp_path):
    cm = codemap.build(LAB / "v1.0")
    found = normalize.flow_findings("tinyarchive", cm)
    assert found and all(f.category == "sink" and f.tool == "codemap" and f.flow for f in found)
