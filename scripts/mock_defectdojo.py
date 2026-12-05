"""Minimal stand-in for DefectDojo's /api/v2/import-scan/ (used when the real stack is too
heavy to run). It checks the token, parses the uploaded SARIF and reports what it imported."""
import json
import sys
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if not self.path.startswith("/api/v2/import-scan/"):
            self.send_response(404); self.end_headers(); return
        if self.headers.get("Authorization") != "Token demo-token":
            self.send_response(403); self.end_headers(); self.wfile.write(b'{"detail":"bad token"}'); return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        msg = BytesParser(policy=default).parsebytes(
            b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\n\r\n" + body)
        fields = {p.get_param("name", header="content-disposition"): p.get_content() for p in msg.iter_parts()}
        doc = json.loads(fields["file"] if isinstance(fields["file"], str) else fields["file"].decode())
        n = sum(len(r["results"]) for r in doc["runs"]) if "runs" in doc else len(doc.get("results", []))
        print(f"[mock-defectdojo] import-scan scan_type={fields['scan_type']} product={fields['product_name']} "
              f"findings={n}", file=sys.stderr, flush=True)
        self.send_response(201); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"test": 1, "engagement": 1, "statistics": {"after": {"total": n}}}).encode())

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 8080), Handler).serve_forever()
