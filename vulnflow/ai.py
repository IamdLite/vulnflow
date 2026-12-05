"""Opt-in AI triage: a second opinion on a finding from Claude, with the code around it.

OFF by default. Nothing is sent unless the user runs `vulnflow ai-triage`, sees exactly what will leave
the machine (files, line ranges, size) and confirms -- or passes --yes. Privacy rules, enforced here:

* only the finding's own snippet window and the functions on its flow path are sent, never whole repos;
* secret findings are never sent, files that usually hold secrets (.env, keys, credentials) are never
  read, and anything that looks like a credential in the snippets is redacted before sending;
* no workspace metadata (scope file, user names, paths outside the target) is included;
* the verdict is advisory: it is stored as a note, never changes a finding's status by itself.

Uses the official Anthropic SDK (`pip install vulnflow[ai]`); credentials come from the SDK's usual
resolution (ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
CONTEXT_LINES = 40
MAX_CHARS = 24_000                 # per finding, all snippets together
NEVER_READ = re.compile(r"(^|/)(\.env(\.\w+)?|.*\.(pem|key|p12|pfx|jks|kdbx)|id_(rsa|dsa|ecdsa|ed25519)|"
                        r".*credentials?.*|.*secrets?\.(ya?ml|json|toml|ini)|\.npmrc|\.pypirc|\.netrc)$", re.I)
SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "<private key>"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "<aws key id>"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"), "<github token>"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "<slack token>"),
    (re.compile(r"\bsk-(ant-)?[A-Za-z0-9_-]{20,}\b"), "<api key>"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "<google api key>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "<jwt>"),
    (re.compile(r"""(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"""
                r"""client[_-]?secret|auth)\w*\s*[:=]\s*)(['"])([^'"\n]{6,})\2"""), r"\1\2<redacted>\2"),
    (re.compile(r"(?i)(://[^/\s:@]+:)([^@\s/]{3,})(@)"), r"\1<redacted>\3"),        # user:password@host
]

SYSTEM = """You are a senior application-security engineer doing defensive triage for an authorised, \
source-code-only review of an open-source project. Each request holds one static-analysis finding \
(rule, tool, CWE, message, any source-to-sink flow) and the relevant code. Decide whether it is a real, \
exploitable weakness in the code as written. Reason about who controls the input, the path to the sink, \
existing validation or sanitisation, the framework's guarantees, and the preconditions an attacker needs. \
Prefer "needs-review" over guessing when the code shown is not enough, and say what is missing. Do not \
write exploit code or payloads; describe impact and the fix in prose."""

SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["likely-true-positive", "likely-false-positive", "needs-review"]},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "summary": {"type": "string", "description": "one or two sentences"},
        "attacker_input": {"type": "string", "description": "what an attacker controls, or 'none found'"},
        "preconditions": {"type": "array", "items": {"type": "string"}},
        "reasons": {"type": "array", "items": {"type": "string"}},
        "missing_context": {"type": "array", "items": {"type": "string"}},
        "suggested_fix": {"type": "string"},
        "cwe": {"type": "string", "description": "the most fitting CWE id, e.g. CWE-22"},
    },
    "required": ["verdict", "confidence", "summary", "attacker_input", "preconditions", "reasons",
                 "missing_context", "suggested_fix", "cwe"],
    "additionalProperties": False,
}


@dataclass
class Snippet:
    file: str
    start: int
    end: int
    text: str
    why: str


@dataclass
class Request:
    finding_id: str
    title: str
    snippets: list[Snippet] = field(default_factory=list)
    redactions: int = 0
    skipped: str = ""

    @property
    def chars(self) -> int:
        return sum(len(s.text) for s in self.snippets)


def redact(text: str) -> tuple[str, int]:
    n = 0
    for rx, repl in SECRET_PATTERNS:
        text, k = rx.subn(repl, text)
        n += k
    return text, n


def _window(root: Path, rel: str, line: int, before: int, after: int, why: str) -> Snippet | None:
    if NEVER_READ.search(rel):
        return None
    p = (root / rel).resolve()
    if not p.is_file() or root.resolve() not in p.parents:
        return None
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    a, b = max(1, line - before), min(len(lines), line + after)
    body = "\n".join(f"{i:>5}  {lines[i - 1]}" for i in range(a, b + 1))
    return Snippet(rel, a, b, body, why)


def build_request(f, root: Path) -> Request:
    """The exact code that would be sent for one finding."""
    req = Request(f.id, f.title)
    if f.category == "secret" or f.tool == "gitleaks":
        req.skipped = "secret findings are never sent"
        return req
    if not f.location.path or f.category == "dependency":
        req.skipped = "no code location (dependency or project-level finding)"
        return req
    if NEVER_READ.search(f.location.path):
        req.skipped = "file type that usually holds secrets: never sent"
        return req
    main = _window(root, f.location.path, f.location.start_line, CONTEXT_LINES, CONTEXT_LINES, "finding location")
    if main:
        req.snippets.append(main)
    flow = f.flow or {}
    for step in (flow.get("path") or [])[:-1][:4]:          # callers on the way from the entry point
        if step.get("file") and step.get("line"):
            s = _window(root, step["file"], step["line"], 2, 30, f"caller {step.get('func', '').split(':')[-1]}")
            if s and not any(o.file == s.file and o.start <= s.start <= o.end for o in req.snippets):
                req.snippets.append(s)
    src = flow.get("source") or {}
    if src.get("file") and src.get("line"):
        s = _window(root, src["file"], src["line"], 5, 10, f"source {src.get('label', '')}")
        if s and not any(o.file == s.file and o.start <= s.start <= o.end for o in req.snippets):
            req.snippets.append(s)
    total = 0
    kept = []
    for s in req.snippets:
        s.text, n = redact(s.text)
        req.redactions += n
        if total + len(s.text) > MAX_CHARS:
            s.text = s.text[: max(0, MAX_CHARS - total)] + "\n  … (truncated: size limit)"
        total += len(s.text)
        kept.append(s)
        if total >= MAX_CHARS:
            break
    req.snippets = kept
    if not req.snippets:
        req.skipped = "source file not readable inside the target"
    return req


def _prompt(f, req: Request) -> str:
    flow = f.flow or {}
    facts = {
        "rule": f.rule_id, "tools": sorted(set(f.tools)), "cwe": f.cwe, "severity": f.severity.value,
        "title": f.title, "message": redact(f.message or "")[0][:1500],
        "location": f"{f.location.path}:{f.location.start_line}",
        "flow": {k: flow.get(k) for k in ("confidence", "source", "entrypoint", "notes") if flow.get(k)} or None,
        "vulnflow_notes": [n for n in (f.notes or []) if not n.startswith("AI triage")][:6],
    }
    code = "\n\n".join(f"--- {s.file} lines {s.start}-{s.end} ({s.why}) ---\n{s.text}" for s in req.snippets)
    return (f"Finding (JSON):\n{json.dumps(facts, indent=1, default=str)}\n\nCode (line numbers on the left):\n"
            f"{code}\n\nTriage this finding.")


def available() -> str:
    """'' when the SDK is installed, else the reason."""
    try:
        import anthropic  # noqa: F401
    except ImportError:
        return "the Anthropic SDK is not installed: pip install 'vulnflow[ai]'"
    return ""


def triage_one(client, f, req: Request, effort: str = "high") -> dict:
    """One Messages API call; returns the parsed verdict (or an 'error' entry)."""
    import anthropic
    try:
        resp = client.beta.messages.create(
            model=MODEL,
            max_tokens=16000,
            system=SYSTEM,
            betas=[FALLBACK_BETA],
            fallbacks="default",                       # a classifier decline is retried on the recommended model
            output_config={"effort": effort, "format": {"type": "json_schema", "schema": SCHEMA}},
            messages=[{"role": "user", "content": _prompt(f, req)}],
        )
    except anthropic.AuthenticationError:
        return {"error": "authentication failed: set ANTHROPIC_API_KEY or run `ant auth login`"}
    except anthropic.RateLimitError:
        return {"error": "rate limited: try again later or with fewer findings (-n)"}
    except anthropic.APIStatusError as e:
        return {"error": f"API error {e.status_code}: {str(e.message)[:200]}"}
    except anthropic.APIConnectionError:
        return {"error": "network error"}
    if resp.stop_reason == "refusal":
        cat = getattr(getattr(resp, "stop_details", None), "category", None)
        return {"error": f"declined by the model's safety classifier ({cat or 'no category'})"}
    if resp.stop_reason == "max_tokens":
        return {"error": "answer cut off (max_tokens)"}
    text = next((b.text for b in resp.content if b.type == "text"), "")
    try:
        data = json.loads(text)
    except ValueError:
        return {"error": "unparseable answer"}
    data["model"] = resp.model
    usage = getattr(resp, "usage", None)
    if usage is not None:
        data["tokens"] = {"input": getattr(usage, "input_tokens", 0), "output": getattr(usage, "output_tokens", 0)}
    return data


def apply(f, verdict: dict) -> None:
    """Advisory only: a note plus finding.flow['ai']; the status is the user's decision."""
    f.flow = {**(f.flow or {}), "ai": verdict}
    f.notes = [n for n in (f.notes or []) if not n.startswith("AI triage")]
    if "error" in verdict:
        f.notes.append(f"AI triage: not available ({verdict['error']})")
    else:
        f.notes.append(f"AI triage ({verdict.get('model', MODEL)}, advisory): {verdict['verdict']} "
                       f"[{verdict['confidence']}] -- {verdict['summary']}")


def preview(reqs: list[Request]) -> list[dict]:
    return [{"finding": r.finding_id, "title": r.title, "skipped": r.skipped, "redactions": r.redactions,
             "chars": r.chars, "snippets": [asdict(s) | {"text": None} for s in r.snippets]} for r in reqs]
