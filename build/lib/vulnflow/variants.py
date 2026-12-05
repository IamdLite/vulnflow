"""Variant search: turn each published security fix into Semgrep rules and look for siblings.

For a fix commit VulnFlow reads the file before and after the fix and extracts

    the vulnerable call shapes   calls on the lines the fix removed or changed (or, for a fix that only
                                 inserted a check, the dangerous calls in the function it changed);
    the guards the fix added     calls that appear in the fixed function and not in the vulnerable one
                                 (check_archive_path, is_safe_url, realpath, quote, ...).

Each vulnerable call shape becomes a rule "this call, in a function that does not call any of the
guards". Run on the fixed release it finds call sites the fix missed (incomplete fix); run on other
projects it finds the same bug pattern elsewhere. The rules are written to a YAML file you can read,
edit and reuse with plain Semgrep.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import warnings
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import fixes
from .adapters.base import Adapter
from .models import Finding

# calls that say nothing about a bug (they appear in every function)
BORING = {"print", "len", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "isinstance", "getattr",
          "hasattr", "setattr", "super", "range", "enumerate", "zip", "sorted", "min", "max", "repr", "type", "format",
          "append", "extend", "get", "items", "keys", "values", "pop", "update", "startswith", "endswith", "strip",
          "lstrip", "rstrip", "split", "lower", "upper", "encode", "decode", "debug", "info", "warning", "error",
          "exception", "critical", "log", "warn", "add", "copy", "sum", "any", "all", "map", "filter", "next", "iter",
          "ValueError", "TypeError", "KeyError", "Exception", "RuntimeError", "_", "gettext", "ngettext", "id",
          "match", "search", "sub", "compile_", "assertEqual", "assertTrue", "join_"}
# calls that look like a containment / validation / escaping step when a fix adds them
GUARD_HINT = re.compile(r"(check|valid|safe|sanit|escape|quote|clean|allow|permit|verify|secure|realpath|abspath|"
                        r"resolve|normpath|commonpath|is_relative_to|relative_to|basename|literal_eval|safe_load|"
                        r"defusedxml|is_safe|whitelist|allowlist|reject|forbid|deny|filter|strip_tags|bleach|within|inside|contain)", re.I)
MAX_CHANGED_LINES = 250        # bigger commits are refactors: their "removed calls" are not the bug
MAX_RULES_PER_FIX = 8
SINK_METHODS = {"extract", "extractall", "joinpath", "execute", "executemany", "executescript", "raw", "redirect",
                "open", "write_text", "write_bytes", "mkdir", "makedirs", "symlink_to", "hardlink_to", "rename",
                "replace", "unlink", "rmtree", "chmod", "render_template_string", "from_string", "loads", "load",
                "unsafe_load", "full_load", "urlopen", "urlretrieve", "send_file", "send_from_directory",
                "mark_safe", "fromstring", "XML", "parseString", "import_module", "system", "popen", "spawnl",
                "spawnv", "Popen", "call", "check_call", "check_output", "run", "getoutput", "eval", "exec"}


def is_sink_call(pattern: str) -> bool:
    """Only calls that do something dangerous are worth a variant rule (not `$X.read(...)`)."""
    from .codemap import PATH_METHODS, SINKS, SUBPROCESS
    head = pattern.split("(")[0]
    if head in SINKS or head in SUBPROCESS or head in ("open", "eval", "exec", "compile", "__import__",
                                                         "os.path.join", "builtins.open", "io.open", "codecs.open"):
        return True
    last = head.split(".")[-1]
    if head.startswith("$X.") or head.startswith("self."):
        return last in SINK_METHODS or last in PATH_METHODS
    return last in SINK_METHODS and not head.startswith(("re.", "json.", "logging.", "typing."))


SINK_HINT = re.compile(r"(open|join|joinpath|extract|write|mkdir|makedirs|remove|unlink|rmtree|move|copy|rename|"
                       r"system|popen|call|run|Popen|check_output|exec|eval|compile|loads?|redirect|render|Template|"
                       r"execute|executemany|raw|urlopen|get|post|request|fromstring|parse|XMLParser|send_file|"
                       r"mark_safe|Markup|format_html|import_module|__import__|getattr|symlink|chmod|spawn)$")


@dataclass
class VariantRule:
    id: str
    advisory: str
    cwes: list[str]
    call: str                       # pattern of the vulnerable call
    guards: list[str]               # guard call patterns the fix added
    origin: str                     # file:line of the vulnerable call in the fixed project
    fix: str                        # fix commit URL
    shell_true: bool = False

    def to_semgrep(self) -> dict:
        pats: list[dict] = [{"pattern": self.call}]
        for g in self.guards:
            pats.append({"pattern-not-inside": f"def $F(...):\n  ...\n  <... {g} ...>\n  ...\n"})
            pats.append({"pattern-not-inside": f"if <... {g} ...>:\n  ...\n"})
        guards = ", ".join(self.guards) or "none (the fix rewrote the call)"
        return {"id": self.id, "languages": ["python"], "severity": "WARNING",
                "message": (f"Same call as the code fixed by {self.advisory} ({self.origin}); the fix added: {guards}. "
                            "Check whether this call site needs the same fix."),
                "metadata": {"cwe": self.cwes, "advisory": self.advisory, "fix": self.fix, "origin": self.origin,
                             "guards": self.guards, "category": "security", "vulnflow": "variant"},
                "patterns": pats}


def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def call_pattern(node: ast.Call, aliases: dict[str, str]) -> str:
    """Semgrep pattern for the call: module functions keep their module, methods get a metavariable receiver."""
    f = node.func
    shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
    tail = "(..., shell=True, ...)" if shell else "(...)"
    if isinstance(f, ast.Name):
        full = aliases.get(f.id, f.id)
        return f"{full}{tail}"
    if isinstance(f, ast.Attribute):
        dotted = _dotted(f)
        head = dotted.split(".")[0] if dotted else ""
        if head and head in aliases and head not in ("self", "cls"):        # module.func(...)
            return aliases[head] + dotted[len(head):] + tail
        if head == "self":
            return f"self.{f.attr}{tail}" if dotted.count(".") == 1 else f"$X.{f.attr}{tail}"
        return f"$X.{f.attr}{tail}"
    return ""


def _aliases(tree: ast.AST) -> dict[str, str]:
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names:
                out[a.asname or a.name] = f"{n.module}.{a.name}"
    return out


def _parse(src: str):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(src)
    except (SyntaxError, ValueError):
        return None


def _calls_in(tree: ast.AST, lines: set[int] | None = None, span: tuple[int, int] | None = None) -> list[ast.Call]:
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        rng = set(range(n.lineno, (n.end_lineno or n.lineno) + 1))
        if lines is not None and not (rng & lines):
            continue
        if span is not None and not (span[0] <= n.lineno <= span[1]):
            continue
        out.append(n)
    return out


def mine(commit: fixes.Commit, advisory: str, cwes: list[str], url: str = "") -> list[VariantRule]:
    """Variant rules from one fix commit (Python files)."""
    rules: dict[str, VariantRule] = {}
    url = url or f"https://github.com/{commit.repo}/commit/{commit.sha}"
    if sum(len(f.removed) + len(f.added) for f in commit.code_files()) > MAX_CHANGED_LINES:
        return []
    for fc in commit.code_files():
        if not fc.path.endswith(".py"):
            continue
        old = fixes.file_at(commit.repo, commit.parent, fc.old_path or fc.path)
        new = fixes.file_at(commit.repo, commit.sha, fc.path)
        to, tn = _parse(old or ""), _parse(new or "")
        if to is None or tn is None:
            continue
        aliases = {**_aliases(to), **_aliases(tn)}
        removed = set(fc.removed)
        old_funcs = fixes.functions_at(fc.path, old, fc.touched_old_lines())
        new_funcs = fixes.functions_at(fc.path, new, fc.added)
        # guards: calls on added lines whose name does not occur in the old version of the changed functions
        old_names = {_call_name(c) for _, s, e in old_funcs for c in _calls_in(to, span=(s, e))}
        guards = []
        for c in _calls_in(tn, set(fc.added)):
            nm = _call_name(c)
            if nm and nm not in old_names and nm not in BORING and GUARD_HINT.search(nm):
                pat = call_pattern(c, aliases)
                if pat and pat not in guards:
                    guards.append(pat)
        for _, s, e in new_funcs:            # a guard may sit on unchanged lines of a rewritten condition
            for c in _calls_in(tn, span=(s, e)):
                nm = _call_name(c)
                if nm and nm not in old_names and GUARD_HINT.search(nm) and nm not in BORING:
                    pat = call_pattern(c, aliases)
                    if pat and pat not in guards:
                        guards.append(pat)
        # vulnerable calls: on removed lines; else dangerous-looking calls in the changed functions
        removed_calls = [c for c in _calls_in(to, removed) if _call_name(c) not in BORING]
        cands = list(removed_calls)
        if guards:      # the fix inserted a check: the dangerous call is right after it (same function, few lines)
            near = {ln for _, s0, l0, _ in fc.hunks for ln in range(s0, s0 + l0 + 6)}
            cands += [c for _, s, e in old_funcs for c in _calls_in(to, span=(s, e)) if c.lineno in near]
        removed_ids = {id(c) for c in removed_calls}
        guard_names = {g.split("(")[0].split(".")[-1] for g in guards}
        for c in cands:
            nm = _call_name(c)
            if nm in guard_names or GUARD_HINT.search(nm):
                continue                      # an old (weaker) check, not the dangerous operation
            pat = call_pattern(c, aliases)
            if not pat or not is_sink_call(pat):
                continue
            if not guards and id(c) not in removed_ids:
                continue
            if pat.split("(")[0] in ("open", "$X.open", "builtins.open", "io.open") and id(c) not in removed_ids:
                continue                      # every function opens files: only when the fix changed that open()
            if len(rules) >= MAX_RULES_PER_FIX:
                break
            key = hashlib.sha1(f"{advisory}|{pat}|{','.join(sorted(guards))}".encode(), usedforsecurity=False).hexdigest()[:8]
            rid = f"vulnflow-variant-{re.sub(r'[^a-z0-9]+', '-', advisory.lower())}-{key}"
            rules.setdefault(rid, VariantRule(rid, advisory, cwes, pat, sorted(guards)[:6],
                                              f"{fc.old_path or fc.path}:{c.lineno}", url,
                                              "shell=True" in pat))
    return list(rules.values())


def rules_for_report(rep, token: str | None = None) -> list[VariantRule]:
    """Rules from every fix commit of the advisories in a known.KnownReport."""
    out: list[VariantRule] = []
    for a in rep.advisories:
        for url in a.fixes[:4]:
            c = fixes.commit_from_url(url, token)
            if c and c.parent:
                out += mine(c, a.cve or a.id, a.cwes, url)
    seen, uniq = set(), []
    for r in out:
        if r.id not in seen:
            seen.add(r.id)
            uniq.append(r)
    return uniq


def write_rules(rules: list[VariantRule], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# VulnFlow variant rules: mined from published security fixes (see `vulnflow manual`).\n"
                    + yaml.safe_dump({"rules": [r.to_semgrep() for r in rules]}, sort_keys=False, width=110))
    return path


class VariantsAdapter(Adapter):
    """Semgrep rules mined from the target's own published fixes: incomplete fixes and sibling call sites."""
    name = "variants"
    category = ""

    def __init__(self, rules_file: Path | None = None):
        self.rules_file = rules_file

    @property
    def spec(self):
        from .tools import TOOLS
        return TOOLS.get("semgrep")

    def available(self) -> bool:
        import os
        return os.environ.get("VULNFLOW_OFFLINE", "") != "1" and bool(self.spec and self.spec.mode())

    def unavailable_reason(self) -> str:
        return "offline" if not self.spec or self.spec.mode() else "needs semgrep"

    def execute(self, root: Path, out_dir: Path) -> str:
        from . import known as kn
        from . import tools
        rules_file = self.rules_file
        if rules_file is None:
            rep = kn.lookup(getattr(self, "target", root.name), root)
            rules = rules_for_report(rep)
            rules_file = write_rules(rules, out_dir / "variant-rules.yml")
            if not rules:
                return json.dumps({"results": [], "errors": [], "note": "no Python fix commits to learn from"})
        proc = tools.run(self.spec, tools.Invocation(
            ["scan", "--config", "/rules/" + rules_file.name, "--json", "--metrics=off", "--quiet",
             "--disable-version-check", "--timeout", "20", "--exclude", "tests", "--exclude", "test", "/src"],
            mounts=[tools.Mount(root, "/src"), tools.Mount(rules_file.parent, "/rules")],
            ok_codes=(0, 1), timeout=1800))
        return proc.stdout.replace(str(root.resolve()) + "/", "")

    def run(self, target: str, root: Path, out_dir: Path):
        self.target = target
        return super().run(target, root, out_dir)

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        from .adapters.semgrep import SemgrepAdapter
        found = SemgrepAdapter.parse(self, raw, target, root)
        meta = {r.get("check_id", "").split(".")[-1]: (r.get("extra") or {}).get("metadata", {})
                for r in json.loads(raw or "{}").get("results", [])}
        for f in found:
            f.tool = "variants"
            f.tools = ["variants"]
            f.hot = True
            m = meta.get(f.rule_id.split(".")[-1], {})
            if m:
                f.notes.append(f"variant of {m.get('advisory')}: same call as {m.get('origin')} "
                               f"(fix {m.get('fix')}); guards the fix added: {', '.join(m.get('guards') or []) or 'none'}")
        return found
