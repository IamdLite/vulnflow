"""DefectDojo export against a local mock of the /api/v2/import-scan/ endpoint."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vulnflow.exporters import defectdojo

RECEIVED = {}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        RECEIVED.update(path=self.path, auth=self.headers["Authorization"], body=body,
                        ctype=self.headers["Content-Type"])
        if self.headers["Authorization"] != "Token good":
            self.send_response(403); self.end_headers(); self.wfile.write(b'{"detail":"bad token"}'); return
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"test": 7, "engagement": 3, "scan_type": "SARIF"}).encode())

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_import_scan_sends_sarif_multipart(server):
    sarif = {"version": "2.1.0", "runs": []}
    res = defectdojo.import_scan(server, "good", sarif, "VulnFlow", "research")
    assert res["test"] == 7
    assert RECEIVED["path"] == "/api/v2/import-scan/"
    assert RECEIVED["auth"] == "Token good"
    assert RECEIVED["ctype"].startswith("multipart/form-data")
    for field in (b'name="scan_type"', b"SARIF", b'name="product_name"', b'filename="vulnflow.sarif"', b'"2.1.0"'):
        assert field in RECEIVED["body"]


def test_import_scan_reports_http_errors(server):
    with pytest.raises(RuntimeError, match="403"):
        defectdojo.import_scan(server, "bad", {}, "p", "e")


def test_native_parser_upload_uses_tool_scan_type(server):
    res = defectdojo.import_scan(server, "good", '{"results": []}', "p", "e", scan_type="Bandit Scan",
                                 filename="bandit.json")
    assert res["test"] == 7
    assert b"Bandit Scan" in RECEIVED["body"] and b'filename="bandit.json"' in RECEIVED["body"]
