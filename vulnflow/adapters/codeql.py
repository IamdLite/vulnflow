"""CodeQL adapter: builds a database and runs the security-extended suite; data-flow paths
(SARIF codeFlows) become VulnFlow flows with an explicit source and sink."""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from .. import tools
from ..models import Finding
from .sarif_import import SarifImportAdapter

LANG_EXT = {"python": (".py",), "javascript-typescript": (".js", ".ts", ".jsx", ".tsx", ".mjs"),
            "java-kotlin": (".java", ".kt"), "go": (".go",), "ruby": (".rb",), "csharp": (".cs",)}
SUITE = "codeql/{pack}-queries:codeql-suites/{pack}-security-extended.qls"
PACK = {"python": "python", "javascript-typescript": "javascript", "java-kotlin": "java", "go": "go",
        "ruby": "ruby", "csharp": "csharp"}


LIBRARY_PACKS = {"python": Path(__file__).resolve().parents[2] / "rules" / "codeql" / "python-library"}


def detect_languages(root: Path, min_files: int = 5, min_share: float = 0.15) -> list[str]:
    """Every CodeQL language with a real share of the code (a repo may be Python + a JS front end)."""
    counts: Counter = Counter()
    for p in root.rglob("*"):
        if p.is_file() and not {"node_modules", ".git", ".venv", "venv", "dist", "build", "vendor"} & set(p.parts):
            if p.name.endswith((".min.js", ".bundle.js")):
                continue
            for lang, exts in LANG_EXT.items():
                if p.suffix in exts:
                    counts[lang] += 1
    total = sum(counts.values())
    langs = [l for l, n in counts.most_common() if n >= min_files and n >= min_share * total]
    return langs or ([counts.most_common(1)[0][0]] if counts else ["python"])


def detect_language(root: Path) -> str:
    return detect_languages(root)[0]


def threat_models() -> list[str]:
    """VULNFLOW_CODEQL_THREAT_MODELS=local,!environment (default: CodeQL's own, remote sources only)."""
    raw = os.environ.get("VULNFLOW_CODEQL_THREAT_MODELS", "")
    return [f"--threat-model={t.strip()}" for t in raw.split(",") if t.strip()]


class CodeQLAdapter(SarifImportAdapter):
    name = "codeql"

    def __init__(self, language: str | None = None, library_mode: bool = True):
        self.language = language
        self.library_mode = library_mode and os.environ.get("VULNFLOW_CODEQL_LIBRARY_MODE", "1") != "0"
        self.path = None

    def execute(self, root: Path, out_dir: Path) -> str:
        langs = [self.language] if self.language else detect_languages(root)
        runs = []
        for lang in langs:
            db = out_dir / f"codeql-db-{lang}"
            sarif = out_dir / f"codeql-{lang}.sarif"
            tools.run(self.spec, tools.Invocation(["database", "create", str(db), f"--language={lang}",
                                                   f"--source-root={root}", "--overwrite", "--threads=0"],
                                                  timeout=3600))
            queries = [SUITE.format(pack=PACK[lang])]
            if self.library_mode and lang in LIBRARY_PACKS and LIBRARY_PACKS[lang].is_dir():
                queries.append(str(LIBRARY_PACKS[lang]))
            tools.run(self.spec, tools.Invocation(["database", "analyze", str(db), *queries, *threat_models(),
                                                   "--format=sarif-latest", f"--output={sarif}", "--threads=0"],
                                                  timeout=3600))
            runs += json.loads(sarif.read_text()).get("runs", [])
        doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs}
        text = json.dumps(doc)
        (out_dir / "codeql.sarif").write_text(text)
        return text

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        findings = super().parse(raw, target, root)
        for f in findings:
            f.tool = "codeql"
            f.tools = ["codeql"]
            if f.rule_id.startswith("vulnflow/"):
                f.notes.append("CodeQL library mode: the source is a parameter of the public API")
        return findings


def flows_from_sarif(result: dict) -> dict:
    """First code flow of a SARIF result as a VulnFlow flow dict (source = first step, sink = last)."""
    for cf in result.get("codeFlows", []) or []:
        for tf in cf.get("threadFlows", []) or []:
            steps = []
            for loc in tf.get("locations", []):
                phys = (loc.get("location") or {}).get("physicalLocation", {})
                region = phys.get("region", {})
                steps.append({"file": phys.get("artifactLocation", {}).get("uri", "?"),
                              "line": region.get("startLine", 0),
                              "text": ((loc.get("location") or {}).get("message") or {}).get("text", "")})
            if len(steps) >= 2:
                return {"source": {"kind": "tool-reported source", "label": steps[0]["text"] or "source",
                                   "file": steps[0]["file"], "line": steps[0]["line"], "trust": "high"},
                        "sink": {"file": steps[-1]["file"], "line": steps[-1]["line"], "kind": "tool-reported sink",
                                 "cwe": "", "call": steps[-1]["text"], "text": steps[-1]["text"], "func": ""},
                        "entrypoint": None, "path": [{"func": s["text"], "file": s["file"], "line": s["line"]}
                                                     for s in steps],
                        "confidence": "high", "notes": [f"data-flow path with {len(steps)} steps reported by the tool"]}
    return {}


def load_sarif(text: str) -> dict:
    return json.loads(text)
