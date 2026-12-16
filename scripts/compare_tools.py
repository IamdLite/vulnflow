"""Head-to-head: VulnFlow against the analysers people use on their own, on the same benchmark checkouts.

    python scripts/compare_tools.py heldout4 [--tools bandit,semgrep,codeql,vulnflow] [--limit N]

Every tool runs standalone on the vulnerable revision (parent of the fix commit) of each case:

  bandit    Bandit, default profile (every plugin), ``tests/`` excluded as VulnFlow does
  semgrep   Semgrep CE with the registry pack ``p/python`` (fetched once to bench/rules/p-python.yml, not
            redistributed, so every case uses the same rules), ``tests/`` excluded
  codeql    CodeQL, stock ``python-security-extended`` suite (no VulnFlow library models), all cores, --ram 3000
  vulnflow  ``vulnflow hunt -t modules,semgrep,bandit`` (VulnFlow's own rules + Bandit, merged and ranked)

Each tool is scored with the same rule as ``vulnflow bench``: a finding counts when it has the case's weakness class
(by the tool's own CWE labels) and lies in a function the fix changed (``function``) or within 3 lines of a changed
line (``line``). The order a reviewer reads in is the tool's own: VulnFlow's priority; for the others severity, then
confidence, then file and line. When a tool found the bug, it is run again on the fixed revision: findings of the same
class left in the fixed functions mean it cannot tell the fixed code from the vulnerable code.

Results go to bench/results/compare-<set>.jsonl, one line per case and tool; a rerun skips what is done.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnflow import bench  # noqa: E402
from vulnflow.adapters.bandit import BanditAdapter  # noqa: E402
from vulnflow.adapters.codeql import CodeQLAdapter  # noqa: E402
from vulnflow.adapters.semgrep import SemgrepAdapter  # noqa: E402
from vulnflow.models import Finding  # noqa: E402
from vulnflow.tools import TOOLS  # noqa: E402

P_PYTHON = ROOT / "bench" / "rules" / "p-python.yml"
SETS = {"cases", "dev", "heldout", "heldout2", "heldout3", "heldout4"}
CONF = {"high": 2, "medium": 1, "low": 0}


def _order(findings: list[Finding]) -> list[Finding]:
    """A standalone tool's report, in the order its own output sorts it: severity, confidence, file, line."""
    out = sorted(findings, key=lambda f: (-f.severity.rank, -CONF.get(str(f.confidence).lower(), 0),
                                          f.location.path, f.location.start_line))
    for i, f in enumerate(out):
        f.id = f"r{i}"
        f.priority = float(len(out) - i)
    return out


def run_bandit(root: Path, work: Path) -> list[Finding]:
    a = BanditAdapter()
    return a.parse(a.execute(root, work), "t", root)


def run_semgrep(root: Path, work: Path) -> list[Finding]:
    if not P_PYTHON.is_file():     # Semgrep Rules License: fetched, not redistributed with VulnFlow
        import urllib.request
        P_PYTHON.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen("https://semgrep.dev/c/p/python", timeout=60) as r:  # noqa: S310 -- fixed URL
            P_PYTHON.write_bytes(r.read())
    a = SemgrepAdapter([str(P_PYTHON)])
    return a.parse(a.execute(root, work), "t", root)


def run_codeql(root: Path, work: Path) -> list[Finding]:
    codeql = TOOLS["codeql"].local()
    if not codeql:
        raise RuntimeError("codeql not installed")
    db, sarif = work / "codeql-db", work / "codeql.sarif"
    common = ["--threads=0", "--ram=3000"]
    subprocess.run([codeql, "database", "create", str(db), "--language=python", f"--source-root={root}",
                    "--overwrite", *common], check=True, capture_output=True, timeout=1800)
    subprocess.run([codeql, "database", "analyze", str(db),
                    "codeql/python-queries:codeql-suites/python-security-extended.qls",
                    "--format=sarif-latest", f"--output={sarif}", *common], check=True, capture_output=True,
                   timeout=1800)
    findings = CodeQLAdapter(library_mode=False).parse(sarif.read_text(), "t", root)
    shutil.rmtree(db, ignore_errors=True)
    return findings


def run_vulnflow(root: Path, work: Path) -> list[Finding]:
    from vulnflow import hunt
    from vulnflow.store import Store
    store = Store(work / "vf.db")
    try:
        res = hunt.run("bench-compare", root, work / ".vulnflow", store, ["modules", "semgrep", "bandit"],
                       hunt.Events(), known_check=False)
        return res.findings
    finally:
        store.db.close()


RUN = {"bandit": run_bandit, "semgrep": run_semgrep, "codeql": run_codeql, "vulnflow": run_vulnflow}


def evaluate(case: dict, tool: str, root: Path, work: Path) -> dict:
    t0 = time.time()
    found = RUN[tool](root, work)
    secs = time.time() - t0
    code = [f for f in found if f.category not in ("dependency", "secret", "config") and not f.package]
    ranked = code if tool == "vulnflow" else _order(code)
    best, _ = bench.score(case, ranked)
    pos = bench.positions(case, ranked)
    return {"case": case["id"], "cve": case["cve"], "cls": case["class"], "tool": tool, "seconds": round(secs, 1),
            "findings": len(code), "high": sum(f.severity.rank >= 3 for f in code),
            "queue": pos["queue"] if tool == "vulnflow" else len(code),
            "best": best.__dict__ if best else None, "ranks": pos["ranks"], "chance10": pos["chance10"],
            "kloc": bench.kloc(root)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("set")
    ap.add_argument("--tools", default="bandit,semgrep,vulnflow,codeql")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--no-paired", action="store_true")
    a = ap.parse_args()
    tools = [t for t in a.tools.split(",") if t]
    name = a.set
    if name not in SETS:
        raise SystemExit(f"unknown set {name!r}: {', '.join(sorted(SETS))}")
    cases = bench.load_set(name)[: a.limit or None]
    out = ROOT / "bench" / "results" / f"compare-{name}.jsonl"
    done = set()
    if out.exists():
        done = {(r["case"], r["tool"]) for r in map(json.loads, out.read_text().splitlines()) if r}
    work_root = bench.WORK / "compare"
    for i, case in enumerate(cases, 1):
        todo = [t for t in tools if (case["id"], t) not in done]
        if not todo:
            continue
        try:
            root = bench.checkout(case, work_root)
        except Exception as exc:  # noqa: BLE001
            for t in todo:
                _write(out, {"case": case["id"], "tool": t, "error": f"checkout: {exc}"[:300]})
            continue
        fixed: Path | None = None
        for t in todo:
            with tempfile.TemporaryDirectory(dir=work_root) as tmp:
                try:
                    r = evaluate(case, t, root, Path(tmp))
                except Exception as exc:  # noqa: BLE001 -- a failing tool is a result, not a crash
                    r = {"case": case["id"], "cve": case["cve"], "cls": case["class"], "tool": t,
                         "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            b = r.get("best")
            if not a.no_paired and b and b["same_class"] and b["level"] in ("line", "function"):
                try:
                    fixed = fixed or bench.checkout(case, work_root, "fix")
                    with tempfile.TemporaryDirectory(dir=work_root) as tmp:
                        after = RUN[t](fixed, Path(tmp))
                    r["fixed_flags"] = bench.fixed_flags(case, fixed, after)
                except Exception as exc:  # noqa: BLE001
                    r["fixed_error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            _write(out, r)
            hit = (f"{b['level']}{'' if b['same_class'] else ' other-class'}" if b else "miss")
            print(f"{i:3}/{len(cases)} {case['id']:28} {t:9} {r.get('error', hit)[:60]:30} "
                  f"{r.get('findings', 0):5} findings {r.get('seconds', 0):6.0f}s"
                  f"{'  after fix: ' + str(r['fixed_flags']) if 'fixed_flags' in r else ''}", flush=True)
        # vulnflow: ignore[CWE-22] case ids come from the checked-in, checksummed benchmark set (GHSA-/PYSEC- ids)
        shutil.rmtree(work_root / "src" / case["id"], ignore_errors=True)
        # vulnflow: ignore[CWE-22] same: an id from the benchmark set
        shutil.rmtree(work_root / "src" / f"{case['id']}-fixed", ignore_errors=True)


def _write(path: Path, row: dict) -> None:
    with path.open("a") as fh:
        fh.write(json.dumps(row) + "\n")


if __name__ == "__main__":
    main()
