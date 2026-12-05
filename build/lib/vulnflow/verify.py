"""Verification: generate a canary-based PoC, run it N times in the sandbox, record evidence.

PoC contract (see poc_templates/): the script exercises the weakness with a harmless
*canary* -- a random marker that must appear somewhere it should never be able to reach
(outside an extraction directory, in a file created by an injected command, as the result
of a constructor the safe loader would refuse). It prints one line
``VULNFLOW_RESULT {reproduced|not_reproduced} <detail>`` and exits 0 / 1 respectively.
Any other exit code is an error (crash, timeout, missing dependency).
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from . import sandbox
from .models import Finding, TriageStatus, Verification
from .triage import enclosing_function

TEMPLATES = Path(__file__).resolve().parents[1] / "poc_templates"
TEMPLATE_FOR_CWE = {"CWE-22": "cwe22_archive_traversal.py.j2", "CWE-78": "cwe78_command_injection.py.j2",
                    "CWE-502": "cwe502_unsafe_yaml.py.j2"}
SELFTEST = TEMPLATES / "sandbox_selftest.py"


def module_name(path: str) -> str:
    p = Path(path).with_suffix("")
    parts = [x for x in p.parts if x not in ("src",)]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def generate_poc(f: Finding, root: Path, out_dir: Path) -> Path:
    cwe = next((c for c in f.cwe if c in TEMPLATE_FOR_CWE), None)
    if cwe is None:
        raise LookupError(f"no PoC template for {f.cwe}; write one by hand in {out_dir}")
    func = enclosing_function(root, f)
    if not func:
        raise LookupError("could not locate the enclosing function of the finding")
    module = module_name(f.location.path)
    # file paths come from the (untrusted) target: never let them inject code into the PoC
    if not (func.isidentifier() and module and all(p.isidentifier() for p in module.split("."))):
        raise LookupError(f"refusing to template a PoC for non-identifier module/function {module!r}.{func!r}")
    # autoescape is for HTML; the output is Python and every interpolated value is validated above
    env = Environment(loader=FileSystemLoader(TEMPLATES), undefined=StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    code = env.get_template(TEMPLATE_FOR_CWE[cwe]).render(
        finding_id=f.id, module=module, function=func, cwe=cwe,
        location=f"{f.location.path}:{f.location.start_line}")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"poc_{f.id}.py"
    path.write_text(code, encoding="utf-8")
    return path


def verify(f: Finding, poc: Path, image: str, runs: int = 3,
           policy: sandbox.SandboxPolicy | None = None) -> Verification:
    policy = policy or sandbox.SandboxPolicy()
    codes, evidence, successes = [], [], 0
    for i in range(runs):
        r = sandbox.run(image, poc, policy)
        codes.append(r.exit_code)
        line = next((l for l in r.stdout.splitlines() if l.startswith("VULNFLOW_RESULT")), "")
        evidence.append(f"run {i + 1}: exit={r.exit_code} {line or (r.stderr.strip().splitlines() or ['?'])[-1]}")
        successes += int(r.exit_code == 0 and " reproduced" in line)
    return Verification(
        finding_id=f.id, poc=str(poc), image=image, reproduced=successes == runs, runs=runs,
        successes=successes, exit_codes=codes, evidence="\n".join(evidence)[:4000],
        sandbox=sandbox.policy_dict(policy), poc_sha256=hashlib.sha256(poc.read_bytes()).hexdigest())


def apply(f: Finding, v: Verification) -> Finding:
    f.status = TriageStatus.VERIFIED if v.reproduced else TriageStatus.NOT_REPRODUCED
    return f


def selftest(image: str, policy: sandbox.SandboxPolicy | None = None) -> sandbox.RunResult:
    """Prove the isolation claims inside the real image: no network, read-only root, non-root."""
    return sandbox.run(image, SELFTEST, policy)
