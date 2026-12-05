"""Ranking: an additive score whose weights are learned from historical CVEs.

Every finding gets named features (weakness class, confidence, flow, how rare the rule is in this
project, what the enclosing function and file are for, ...). The weights are fitted on the *tuning*
benchmark cases only (``scripts/train_ranker.py``), so that the finding that became a CVE is ranked
above the other findings of the same project. The score is a plain sum: ``vulnflow show`` prints every
feature with its points. No code is sent anywhere and nothing is learned from your targets.
"""
from __future__ import annotations

import ast
import json
import math
import re
import warnings
from collections import Counter
from functools import lru_cache
from pathlib import Path

from .models import Finding

WEIGHTS = Path(__file__).parent / "data" / "ranker.json"
STRONG_SINKS = {"sql", "redirect", "code", "load", "command", "template"}   # experiment sinks precise on the tuning set
GROUPS = {
    "xxe": {"CWE-611", "CWE-776", "CWE-91"}, "sql": {"CWE-89", "CWE-943", "CWE-564"}, "command": {"CWE-78", "CWE-77"},
    "argument": {"CWE-88"}, "code": {"CWE-94", "CWE-95", "CWE-1336", "CWE-917"}, "deserialise": {"CWE-502"},
    "path": {"CWE-22", "CWE-23", "CWE-36", "CWE-59", "CWE-73", "CWE-434"}, "ssrf": {"CWE-918"}, "xss": {"CWE-79", "CWE-80", "CWE-116"},
    "redirect": {"CWE-601"}, "auth": {"CWE-306", "CWE-862", "CWE-352", "CWE-287"}, "pollution": {"CWE-915", "CWE-1321"}, "dos": {"CWE-1333", "CWE-400", "CWE-770", "CWE-674", "CWE-835"}, "denylist": {"CWE-184", "CWE-20"},
}
SECURITY_WORD = re.compile(r"safe|valid|sanit|escape|clean|check|auth|login|redirect|quote|allow|verify|secure|filter|strip|trust|permission|sandbox", re.I)
INPUT_WORD = re.compile(r"load|parse|read|decode|deseriali|extract|unpack|upload|import|fetch|download|request|handle|process|receive|from_|open|render|"
                        r"execute|exec|run|build|query|clone|send|export|convert|eval", re.I)
SECURITY_FILE = re.compile(r"secur|auth|login|sanit|clean|escap|valid|url|uri|redirect|utils?|helper|archive|extract|unpack|upload|pars|xml|serial|pickle|json|yaml|"
                           r"convert|handler|view|route|api|request|fetch|download|template|render|sql|query|client|backend|load|subprocess|command|shell|exec", re.I)
AUX_DIR = re.compile(r"(^|/)(tests?|testing|docs?|examples?|samples?|demos?|scripts?|tools?|benchmarks?|contrib|vendor(ed)?|third_?party|external|extern|_vendor|migrations?|"
                     r"fixtures?|ci|\.github|devtools?|dev|build|notebooks?|tutorials?|playground|e2e|integration)(/|$)", re.I)
AUX_FILE = re.compile(r"(^|/)(setup|conftest|versioneer|_version|noxfile|tasks|fabfile|conf|manage|__main__|cli|ez_setup|get-pip|bootstrap)\.py$", re.I)


def group(cwes) -> str:
    s = set(cwes[:1]) or set()
    for g, members in GROUPS.items():
        if s & members:
            return g
    for g, members in GROUPS.items():
        if set(cwes) & members:
            return g
    return "other"


TOPIC = {
    "xxe": r"xml|xslt|soap|saml|svg|feed|sitemap|rss|docx|xlsx|epub|wsdl|opc", "sql": r"sql|database|\borm\b|postgres|mysql|sqlite|snowflake|warehouse|query builder",
    "command": r"shell|command|subprocess|\bssh\b|\bgit\b|deploy|devops|terminal|clipboard|ffmpeg|wrapper|automation|agent|notebook",
    "argument": r"\bgit\b|\bssh\b|rsync|ffmpeg|command", "code": r"template|eval|expression|sandbox|notebook|plugin|agent|\bllm\b|formula|interpreter|pipeline|workflow",
    "deserialise": r"pickle|serial|machine learning|\bml\b|deep learning|pytorch|model|cache|queue|\brpc\b|checkpoint|distributed|yaml",
    "path": r"archive|\bzip\b|\btar\b|upload|static|file server|files|ftp|storage|download|package manager|documentation|backup|notebook",
    "ssrf": r"crawl|scrap|fetch|proxy|webhook|http client|\boembed\b|preview|\bllm\b|agent|loader|convert|feed",
    "xss": r"html|markdown|template|wiki|blog|\bcms\b|web|render|widget|admin|forum|sanitiz|bleach|django|flask", "redirect": r"auth|oauth|login|sso|saml|http client|session|django|flask|web",
    "dos": r"pars|regex|markdown|html|http|user.agent|validat|template|highlight|lex|format|protobuf|decod", "pollution": r"dict|nested|path|config|merge|utility|json",
    "auth": r"api|server|agent|dashboard|admin|proxy|gateway", "denylist": r"sandbox|scanner|analy[sz]|sanitiz|secur|filter",
}


@lru_cache(maxsize=4096)
def _functions(path: str) -> tuple:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from .modules import parse
            tree = parse(Path(path).read_text(encoding="utf-8", errors="ignore"))
    except (SyntaxError, OSError, ValueError, RecursionError):
        return ()
    return tuple((n.name, n.lineno, n.end_lineno or n.lineno) for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))


def enclosing(root: Path, f: Finding) -> tuple[str, int, int]:
    best, span = ("", 0, 0), 10**9
    if f.location.path.endswith(".py"):
        for name, s, e in _functions(str(root / f.location.path)):
            if s <= f.location.start_line <= e and e - s < span:
                best, span = (name, s, e), e - s
    return best


class Context:
    """Project-wide counts the features need."""

    def __init__(self, findings: list[Finding], root: Path):
        self.root = root
        code = [f for f in findings if not f.package]
        self.rules: Counter = Counter()
        self.groups: Counter = Counter()
        self.file_group: Counter = Counter()
        self.files: Counter = Counter()
        for f in code:
            g = group(f.cwe)
            self.groups[g] += 1
            self.files[f.location.path] += 1
            self.file_group[(f.location.path, g)] += 1
            for r in set(f.rule_ids or [f.rule_id]):
                self.rules[r] += 1
        self.total = max(len(code), 1)


def features(f: Finding, ctx: Context) -> dict[str, float]:
    x: dict[str, float] = {}
    g = group(f.cwe)
    rules = [r.split(":", 1)[-1] for r in (f.rule_ids or [f.rule_id])]
    tools = set(f.tools or [f.tool])
    guard = any(r.startswith("python/guard") for r in rules)
    x[f"class {g}"] = 1
    if guard:
        x["security check under review"] = 1
        x[f"guard {g}"] = 1
    x[f"severity {f.severity.value}"] = 1
    x[f"confidence {f.confidence}"] = 1
    for r in rules:
        if r.startswith(("python/", "template/", "user/")):
            x[f"module {r}"] = 1
    if not tools & {"modules", "codemap", "semgrep", "codeql", "prove", "certain", "pysa"}:
        x["linter only"] = 1
    if len(tools) > 1:
        x["agreeing tools"] = len(tools) - 1
    if f.flow and f.flow.get("confidence"):
        x[f"{f.flow['confidence']}-confidence flow"] = 1
        if f.flow.get("entrypoint"):
            x["reachable from an entry point"] = 1
            x[f"entry {f.flow['entrypoint'].get('kind', '')}"] = 1
    for sig in f.signals:
        if sig.startswith("evidence "):
            # Only two coarse evidence features: per-verdict features over-fitted and did not move
            # cross-validated ranking (v0.7 tuning, 294 cases).
            x["signal evidence ran"] = 1
            if sig.split()[1] in ("reached", "unguarded") and sig.split()[-1] in STRONG_SINKS:
                x["signal evidence strong sink"] = 1
        else:
            x[f"signal {sig}"] = 1
    if "prove" in tools:
        x["found by an experiment"] = 1
    m = re.search(r"\b(request|param|self)\b", f.message) if "modules" in tools else None
    if m:
        x[f"value from {m.group(1)}"] = 1
    n_rule = min((ctx.rules[r] for r in (f.rule_ids or [f.rule_id])), default=1)
    x["rule repeats in the project (log)"] = math.log(max(n_rule, 1))
    x["class repeats in the project (log)"] = math.log(max(ctx.groups[g], 1))
    x["same class in this file (log)"] = math.log(max(ctx.file_group[(f.location.path, g)], 1))
    share = ctx.file_group[(f.location.path, g)] / max(ctx.groups[g], 1)
    x["file concentrates this class"] = share
    path = f.location.path
    if AUX_DIR.search(path):
        x["auxiliary code (tests, docs, scripts, vendored)"] = 1
    if AUX_FILE.search(path):
        x["setup/CLI file"] = 1
    if SECURITY_FILE.search(Path(path).stem):
        x["file handles input or security"] = 1
    if not path.endswith(".py"):
        x["not Python code"] = 1
    name, s, e = enclosing(ctx.root, f)
    if name:
        if SECURITY_WORD.search(name):
            x["function name: security check"] = 1
        if INPUT_WORD.search(name):
            x["function name: handles input"] = 1
        if not name.startswith("_"):
            x["public function"] = 1
        if name in ("main", "cli", "__main__", "__repr__", "__str__"):
            x["main/repr function"] = 1
        x["function length (log)"] = math.log(max(e - s + 1, 1))
    elif path.endswith(".py"):
        x["module level"] = 1
    if f.hot:
        x["hot file"] = 1
    if re.search(TOPIC.get(g, r"$^"), path.lower().replace("_", " ").replace("/", " ")):
        x["file name fits the class"] = 1
    for r in rules:
        if r.startswith(("python/", "template/")):
            x[f"{r} + {f.confidence}"] = 1
            if m:
                x[f"{r} + {m.group(1)}"] = 1
    return x


@lru_cache(maxsize=1)
def weights() -> dict[str, float]:
    if WEIGHTS.is_file():
        return json.loads(WEIGHTS.read_text())["weights"]
    return {}


def points(f: Finding, ctx: Context, w: dict[str, float] | None = None) -> list[tuple[float, str]]:
    w = weights() if w is None else w
    out = []
    for k, v in features(f, ctx).items():
        p = w.get(k, 0.0) * v
        if abs(p) >= 0.005:
            out.append((round(p, 2), k))
    return out
