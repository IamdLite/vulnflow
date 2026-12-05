"""Measure VulnFlow against the proposal's success criteria; writes docs/report/metrics.json."""
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vulnflow import advisory, normalize, sandbox, triage, verify  # noqa: E402
from vulnflow.adapters import BanditAdapter, OsvAdapter, SemgrepAdapter  # noqa: E402
from vulnflow.adapters.semgrep import RULES  # noqa: E402
from vulnflow.models import TriageStatus  # noqa: E402

LAB = ROOT / "labs" / "tinyarchive"
PYGOAT = (ROOT / "../../lab5/pygoat").resolve()
SEEDED = {"CWE-22": 15, "CWE-78": 23, "CWE-502": 29}
M: dict = {}


def analyse(name, root, adapters):
    out = Path(tempfile.mkdtemp(prefix="vf-eval-"))
    raw, per_tool = [], {}
    for a in adapters:
        r = a.run(name, root, out)
        per_tool[r.tool] = {"raw": len(r.findings), "seconds": round(r.seconds, 2)}
        raw += r.findings
    merged = triage.rank(normalize.normalise(list(raw)), root)
    return raw, merged, per_tool


# 1. lab target ---------------------------------------------------------------------
for version in ("v1.0", "v1.1"):
    raw, merged, per_tool = analyse("tinyarchive", LAB / version, [SemgrepAdapter(), BanditAdapter()])
    found = {}
    for cwe, line in SEEDED.items():
        hits = [f for f in merged if cwe in f.cwe and abs(f.location.start_line - line) <= 2 and f.priority > 0]
        found[cwe] = sorted({t for f in hits for t in f.tools})
    M[f"lab_{version}"] = {"per_tool": per_tool, "raw": len(raw), "unique": len(merged),
                           "actionable": sum(f.priority > 0 for f in merged), "seeded_found_by": found}

# 2. verification -------------------------------------------------------------------
imgs = {v: sandbox.build_image(f"eval-tinyarchive-{v}", LAB / v) for v in ("v1.0", "v1.1")}
st = verify.selftest(imgs["v1.0"])
M["sandbox_selftest"] = [l.split()[1:] for l in st.stdout.splitlines()]
_, lab, _ = analyse("tinyarchive", LAB / "v1.0", [SemgrepAdapter(), BanditAdapter()])
ver = {}
tmp = Path(tempfile.mkdtemp(prefix="vf-poc-"))
for cwe in SEEDED:
    f = next(f for f in lab if f.cwe[0] == cwe and f.priority > 0)
    poc = verify.generate_poc(f, LAB / "v1.0", tmp)
    t0 = time.perf_counter()
    v = verify.verify(f, poc, imgs["v1.0"], runs=3)
    per_run = (time.perf_counter() - t0) / 3
    fixed = verify.verify(f, poc, imgs["v1.1"], runs=3)
    rec = advisory.build_osv([f], LAB / "v1.0", fixed="1.1", credits=["eval"],
                             verification={"successes": v.successes, "runs": v.runs})
    advisory.validate(rec)
    ver[cwe] = {"finding": f.id, "vulnerable": f"{v.successes}/{v.runs}", "fixed": f"{fixed.successes}/{fixed.runs}",
                "seconds_per_run": round(per_run, 2), "osv_valid": True,
                "cvss": rec["severity"][0]["score"], "cvss_score": rec["database_specific"]["cvss_base_score"]}
M["verification"] = ver

# 3. PyGoat: dedup and known-vulnerability separation -----------------------------------
raw, merged, per_tool = analyse("pygoat", PYGOAT, [SemgrepAdapter([str(RULES), "p/python"]), BanditAdapter(),
                                                   OsvAdapter()])
code_raw = [f for f in raw if not f.package]
dep_raw = [f for f in raw if f.package]
code = [f for f in merged if not f.package]
deps = [f for f in merged if f.package]
M["pygoat"] = {
    "per_tool": per_tool, "raw": len(raw), "unique": len(merged),
    "code_raw": len(code_raw), "code_unique": len(code),
    "code_multi_tool": sum(len(f.tools) > 1 for f in code),
    "dep_raw": len(dep_raw), "dep_unique_advisories": len(deps),
    "dep_packages": len({f.package for f in deps}),
    "known": sum(f.status == TriageStatus.KNOWN for f in merged),
    "candidates": sum(f.status != TriageStatus.KNOWN for f in merged),
    "candidates_high_priority": sum(f.status != TriageStatus.KNOWN and f.priority >= 8 for f in merged),
    "top10": [{"cwe": f.cwe[0] if f.cwe else "-", "tools": f.tools, "where": f"{f.location.path}:{f.location.start_line}",
               "title": f.title[:60], "priority": f.priority} for f in merged[:10]],
    "loc": sum(1 for p in PYGOAT.rglob("*.py") if ".venv" not in p.parts for _ in open(p, errors="ignore")),
}

# 4. tests ------------------------------------------------------------------------------
res = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=ROOT, capture_output=True, text=True)
M["tests"] = res.stdout.strip().splitlines()[-1]

out = ROOT / "docs" / "report" / "metrics.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(M, indent=2))
print(json.dumps(M, indent=1)[:6000])
