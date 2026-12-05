"""Confirm certain-mode witnesses by running them: the solver's input, replayed in the prove sandbox.

The engine proves on paper that an input passes every check it models. Replay checks the claim against the
real code: the entry function is loaded alone in the no-network sandbox (prove/), called with the witness, and
the recorders see whether the dangerous form arrives at the sink -- a separate shell command, a query whose
quote is closed, a request or redirect to the canary host, a file opened outside the directory a benign input
used. Results become the signals ``witness confirmed`` / ``witness held`` on the finding.
"""
from __future__ import annotations

from pathlib import Path

from ..models import Finding

SINK = {"path": "path", "shell": "command", "argument": "argv", "sql": "sql", "ssrf": "net", "redirect": "redirect",
        "xss": "html", "template": "template", "code": "code", "deserialise": "load"}
MARKER = {"shell": "vf_canary", "sql": "1=1-- ", "ssrf": "vf-canary.example", "redirect": "vf-canary.example",
          "xss": "<vf-xss>", "template": "{{vf_canary}}", "code": "vf_canary()"}


def jobs(findings: list[Finding]):
    from ..prove.oracles import Job
    out = []
    for f in findings:
        fl = f.flow or {}
        if fl.get("kind") != "certain" or not fl.get("entry_rel"):
            continue
        cls = f.rule_id.split("/", 1)[-1]
        if cls not in SINK:
            continue
        wit = fl.get("witness") or {}
        params = {k.split(":", 1)[1]: v for k, v in wit.items() if k.startswith("param:") and "." not in k.split(":", 1)[1]}
        request = any(k.startswith("request:") for k in wit)
        if not params and not request:
            continue                       # archive members and decoded data need a container, not a call
        marker = MARKER.get(cls, "")
        if request:
            marker = next(v for k, v in wit.items() if k.startswith("request:"))
        if cls in ("argument", "deserialise"):
            marker = next(iter(params.values()), "") if params else marker
            if cls == "deserialise" and len(marker) < 4:
                params = {k: "vfloadcanary" for k in params}
                marker = "vfloadcanary"
        s, e = fl.get("entry_lines") or [f.location.start_line, f.location.start_line]
        out.append((f, Job("witness", fl["entry_rel"], fl["entry"], s, e, next(iter(params), "<request>"), f.cwe[0],
                           {"sink": SINK[cls], "inputs": params, "marker": marker, "request": request})))
    return out


def confirm(root: Path, findings: list[Finding], seconds: int = 300) -> dict[str, int]:
    """Replay every certain witness in the sandbox and record the verdicts on the findings."""
    from .. import prove
    from .. import sandbox
    pairs = jobs(findings)
    counts = {"confirmed": 0, "held": 0, "inconclusive": 0}
    if not pairs or not sandbox.docker_available():
        return counts
    results = prove.run(root, [j for _, j in pairs], seconds=seconds)
    for (f, _), r in zip(pairs, results):
        if r.verdict == "reached":
            counts["confirmed"] += 1
            f.signals = sorted({*f.signals, "witness confirmed"})
            f.notes = [*f.notes, f"Witness replayed in the sandbox: {r.detail.get('how', '')}"]
            f.confidence = "high"
        elif r.verdict == "held":
            counts["held"] += 1
            f.signals = sorted({*f.signals, "witness held"})
            f.notes = [*f.notes, f"Witness replayed in the sandbox did not reach the sink: {r.detail.get('why', '')}"]
        else:
            counts["inconclusive"] += 1
    return counts
