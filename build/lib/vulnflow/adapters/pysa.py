"""Pysa adapter (Meta's taint analyser for Python, from pyre-check): interprocedural source-to-sink flows.

Pysa runs in its own virtual environment (``vulnflow tools install pysa`` creates it under the tool cache with
pyre-check 0.9.25, the last release built on Pyre's own type checker). The stock framework models describe old
library versions, so VulnFlow passes its own: small Flask / Django stubs (data/pysa/stubs) whose request
attributes are sources whatever version the target uses, and model queries that make route-handler parameters
and the ``request`` parameter of views sources. Third-party packages are not type-checked (only the target's
code is analysed), which keeps memory around 1 GB for mid-sized projects. Opt-in: ``-t pysa``.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from ..models import Finding, Location, Severity
from .base import Adapter, relpath

DATA = Path(__file__).resolve().parents[1] / "data" / "pysa"
# sink kind -> (CWE, severity)
KINDS = {
    "RemoteCodeExecution": ("CWE-78", "high"), "ExecArgSink": ("CWE-78", "high"), "SQL": ("CWE-89", "high"),
    "FileSystem_ReadWrite": ("CWE-22", "high"), "FileSystem_Other": ("CWE-22", "medium"),
    "XMLParser": ("CWE-611", "medium"), "XSS": ("CWE-79", "medium"), "Redirect": ("CWE-601", "medium"),
    "HTTPClientRequest": ("CWE-918", "high"), "HTTPClientRequest_URI": ("CWE-918", "high"),
    "ServerSideTemplateInjection": ("CWE-1336", "high"), "ExecDeserializationSink": ("CWE-502", "high"),
    "FileContentDeserializationSink": ("CWE-502", "high"), "ExecEnvSink": ("CWE-94", "high"),
    "ExecImportSink": ("CWE-94", "high"), "LDAPInjection": ("CWE-90", "medium"),
    "ResponseHeaderName": ("CWE-113", "low"), "ResponseHeaderValue": ("CWE-113", "low"),
    "FormatString": ("CWE-134", "low"),
}
SKIP_CODES = {5002, 5009, 5027, 6074, 6302, 6306, 6108, 5036}      # test/demo flows, privacy rules
EXCLUDE = r".*/(tests?|testing|\.venv|venv|node_modules|docs?|examples?|build|dist|\.git)/.*"


def pyre_binary() -> str | None:
    from ..tools import CACHE
    p = CACHE / "tools" / "pysa" / "bin" / "pyre"
    return str(p) if p.is_file() else None


class PysaAdapter(Adapter):
    name = "pysa"
    binary = "pyre"
    category = "sink"

    def available(self) -> bool:
        return pyre_binary() is not None

    def unavailable_reason(self) -> str:
        return "not installed (vulnflow tools install pysa)"

    def execute(self, root: Path, out_dir: Path) -> str:
        pyre = pyre_binary()
        if pyre is None:
            raise RuntimeError("Pysa is not installed (vulnflow tools install pysa)")
        lib = Path(pyre).parents[1] / "lib" / "pyre_check"
        work = out_dir / "pysa"
        work.mkdir(parents=True, exist_ok=True)
        (work / ".pyre_configuration").write_text(json.dumps({
            "source_directories": [str(root.resolve())],
            "taint_models_path": [str(lib / "taint"), str(DATA / "models")],
            "typeshed": str(lib / "typeshed"),
            "search_path": [str(DATA / "stubs")],
            "exclude": [EXCLUDE],
        }))
        env = {**os.environ, "PATH": f"{Path(pyre).parent}{os.pathsep}{os.environ.get('PATH', '')}"}
        proc = subprocess.run([pyre, "--noninteractive", "analyze", "--no-verify", "--save-results-to", str(work / "out")],
                              cwd=work, env=env, capture_output=True, text=True, timeout=3600)
        out = work / "out" / "taint-output.json"
        if proc.returncode not in (0, 1) or not out.is_file():
            tail = [ln for ln in (proc.stderr or proc.stdout).splitlines() if "ERROR" in ln and "Could not find" not in ln]
            raise RuntimeError(f"pyre analyze failed ({proc.returncode}): {' | '.join(tail[-3:])[:600]}")
        issues = []
        for line in out.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get("kind") == "issue":
                issues.append(d["data"])
        return json.dumps({"root": str(root.resolve()), "work": str(work.resolve()), "issues": issues})

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        data = json.loads(raw or "{}")
        work = Path(data.get("work", "."))
        out = []
        for x in data.get("issues", []):
            if x.get("code") in SKIP_CODES:
                continue
            kinds = re.findall(r"\[([^\]]+)\] sink", x.get("message", ""))
            sink_kinds = [k.strip() for grp in kinds for k in grp.split(",")]
            cwe, sev = next((KINDS[k] for k in sink_kinds if k in KINDS), ("", "medium"))
            if not cwe:
                continue
            rel = _rel(x.get("filename", ""), root, work, x.get("callable", ""))
            src = _source(x)
            line = int(x.get("line", 0))
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="ignore").splitlines()
                snippet = text[line - 1].strip()[:300] if 0 < line <= len(text) else ""
            except OSError:
                snippet = ""
            callee = (x.get("sink_handle") or {}).get("callee", "")
            out.append(Finding(
                target=target, rule_id=f"pysa/{x.get('code')}", tool=self.name,
                title=x.get("message", "taint flow").split(" may reach ")[0].replace("Data from ", "")[:40] + " → "
                + ", ".join(sink_kinds)[:60],
                cwe=[cwe], severity=Severity(sev), confidence="medium",
                location=Location(rel, line, line, snippet),
                message=f"{x.get('message', '')} (in {x.get('callable', '')}{', call to ' + callee if callee else ''})",
                category="sink",
                flow={"source": {"kind": "tool-reported source", "label": src.get("label", "source"), "file": rel,
                                 "line": src.get("line", 0), "trust": "high"},
                      "sink": {"file": rel, "line": int(x.get("line", 0)), "kind": "tool-reported sink", "cwe": cwe,
                               "call": callee, "text": callee, "func": x.get("callable", "")},
                      "entrypoint": None, "path": [], "confidence": "high",
                      "notes": [f"interprocedural taint flow reported by Pysa (rule {x.get('code')})"]}))
        return out


def _rel(filename: str, root: Path, work: Path, callable_: str = "") -> str:
    if not filename or filename == "*":
        # source directory outside the configuration directory: Pysa gives no file name; the callable's module is
        # its dotted path from the source root (app.views.Handler.get -> app/views.py)
        parts = callable_.split(".")
        for n in range(len(parts) - 1, 0, -1):
            for cand in (Path(*parts[:n]).with_suffix(".py"), Path(*parts[:n]) / "__init__.py"):
                if (root / cand).is_file():
                    return str(cand)
        return "?"
    p = Path(filename)
    if not p.is_absolute():
        for base in (root, work):
            if (base / p).exists():
                p = base / p
                break
    return relpath(str(p), root)


def _source(x: dict) -> dict:
    for tr in x.get("traces", []):
        if tr.get("name") != "forward":
            continue
        for r in tr.get("roots", []):
            leaves = [lf.get("name", "") for k in r.get("kinds", []) for lf in k.get("leaves", [])]
            org = r.get("origin") or {}
            return {"label": (leaves[0] if leaves else "source").replace("Obj{", "").rstrip("}"), "line": org.get("line", 0)}
    return {}
