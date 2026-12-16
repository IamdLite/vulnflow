"""GitHub Actions output: workflow annotations on the flagged lines and a Markdown job summary.

SARIF uploaded to code scanning is the durable record, but its alerts are visible only to people with write access.
Annotations (``::error file=...``) show on the pull request diff and the run page for anyone who can see the
repository, and the job summary is the first thing a reviewer opens. Only *reported* findings are annotated: not
suppressed (baseline, inline, unchanged code), not guarded by a complete check, not known and not false positives --
the same set ``--fail-on`` gates on.

The summary also shows what each analyser contributed: its raw results, how many of the merged findings it is part
of, how many only it found, and how many duplicates the merge removed (one finding per file, line and weakness class,
whatever number of analysers reported it).
"""

import json
import os
from collections import Counter
from pathlib import Path

from ..models import Finding, Severity, TriageStatus

_COMMAND = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
            Severity.LOW: "notice", Severity.INFO: "notice"}
MAX_ANNOTATIONS = 50        # GitHub keeps at most 50 annotations per job (10 errors + 10 warnings per step)


def reported(findings: list[Finding]) -> list[Finding]:
    return sorted((f for f in findings if not f.suppressed and not f.guarded
                   and f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE)),
                  key=lambda f: (-f.severity.rank, -f.priority, f.location.path, f.location.start_line))


def _escape(text: str, prop: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def _path(f: Finding, prefix: str) -> str:
    prefix = prefix.strip().removeprefix("./").strip("/")
    return f"{prefix}/{f.location.path}" if prefix and prefix != "." else f.location.path


def annotations(findings: list[Finding], prefix: str = "", min_severity: Severity = Severity.LOW) -> list[str]:
    """``::error file=app.py,line=3,title=CWE-78 ...::message`` lines for the reported findings."""
    out = []
    for f in reported(findings):
        if f.severity.rank < min_severity.rank or f.package:
            continue
        cwe = f.cwe[0] if f.cwe else "CWE-unknown"
        title = _escape(f"VulnFlow {cwe}: {f.title}", prop=True)
        msg = f"{f.message or f.title}\n[{f.severity.value}, priority {f.priority:.1f}, {', '.join(f.tools or [f.tool])}]"
        out.append(f"::{_COMMAND[f.severity]} file={_escape(_path(f, prefix), True)},"
                   f"line={max(f.location.start_line, 1)},title={title}::{_escape(msg)}")
        if len(out) >= MAX_ANNOTATIONS:
            break
    return out


def last_run(home: Path, target: str) -> dict:
    """The newest ``runs/<target>-*/summary.json`` the hunt wrote (per-analyser raw counts and the funnel)."""
    runs = sorted(Path(home, "runs").glob(f"{target}-*/summary.json"), key=lambda p: p.stat().st_mtime)
    for p in reversed(runs):
        if p.parent.name.rsplit("-", 1)[0] == target:
            try:
                return dict(json.loads(p.read_text()))
            except (OSError, ValueError):
                return {}
    return {}


def analysers(findings: list[Finding], run: dict) -> list[str]:
    """Markdown table: what each analyser reported, and what merging their results removed."""
    tools: dict = run.get("tools") or {}
    current = [f for f in findings if f.status != TriageStatus.FALSE_POSITIVE]
    names = list(tools) + sorted({t for f in current for t in (f.tools or [f.tool])} - set(tools))
    if not names:
        return []
    rows = ["| analyser | raw results | in merged findings | found only by it | confirmed by another | time |",
            "|---|---:|---:|---:|---:|---:|"]
    for n in names:
        mine = [f for f in current if n in (f.tools or [f.tool])]
        alone = sum(set(f.tools or [f.tool]) == {n} for f in mine)
        t = tools.get(n, {})
        status = t.get("status", "ok")
        raw = t.get("raw", "-") if status == "ok" else f"{status}"
        secs = f"{t['seconds']:.1f} s" if isinstance(t.get("seconds"), (int, float)) else "-"
        rows.append(f"| {n} | {raw} | {len(mine)} | {alone} | {len(mine) - alone} | {secs} |")
    funnel = run.get("funnel") or {}
    raw_total, unique = funnel.get("raw"), funnel.get("unique", len(current))
    multi = sum(len(set(f.tools or [f.tool])) > 1 for f in current)
    head = (f"**{len(names)} analysers, {raw_total} raw results → {unique} findings** "
            f"({raw_total - unique} duplicate results merged; {multi} confirmed by two or more analysers)."
            if isinstance(raw_total, int) else f"**{len(names)} analysers → {len(current)} findings.**")
    return [head, "", *rows, ""]


def summary(findings: list[Finding], target: str, prefix: str = "", fail_on: str = "none", show: int = 25,
            run: dict | None = None) -> str:
    """Markdown for ``$GITHUB_STEP_SUMMARY``: verdict, counts, the reported findings, what was left out and why."""
    rep = reported(findings)
    left_out = Counter(f.suppressed.partition(":")[0] for f in findings if f.suppressed)
    guarded = sum(bool(f.guarded) and not f.suppressed and f.status != TriageStatus.KNOWN for f in findings)
    known = sum(f.status == TriageStatus.KNOWN and not f.suppressed for f in findings)
    by_sev = Counter(f.severity for f in rep)
    failing = [f for f in rep if fail_on != "none" and f.severity.rank >= Severity(fail_on).rank]
    repo, sha = os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_SHA", "")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")

    def where(f: Finding) -> str:
        path, line = _path(f, prefix), max(f.location.start_line, 1)
        if f.package:
            return f"`{f.package}`"
        return f"[`{path}:{line}`]({server}/{repo}/blob/{sha}/{path}#L{line})" if repo and sha else f"`{path}:{line}`"

    if fail_on == "none":
        verdict = f"**{len(rep)} finding(s) reported** (no gate)"
    elif failing:
        verdict = f":x: **{len(failing)} new finding(s) at or above `{fail_on}`: the check fails**"
    else:
        verdict = f":white_check_mark: **no new finding at or above `{fail_on}`**"
    lines = [f"## VulnFlow: `{target}`", "", verdict, "",
             "| reported | critical | high | medium | low | info |", "|---:|---:|---:|---:|---:|---:|",
             f"| {len(rep)} | " + " | ".join(str(by_sev.get(s, 0)) for s in Severity) + " |", ""]
    lines += analysers(findings, run or {})
    if left_out or known or guarded:
        why = {"baseline": "accepted in `.vulnflow-baseline.json`", "unchanged": "in code this change did not touch",
               "inline": "suppressed inline (`# vulnflow: ignore`)"}
        parts = [f"{n} {why.get(k, k)}" for k, n in sorted(left_out.items())]
        if guarded:
            parts.append(f"{guarded} behind a complete check (allow-list, path containment, `--`): "
                         "`vulnflow findings --all` lists them")
        if known:
            parts.append(f"{known} already public (known CVE/advisory)")
        lines += ["Left out: " + "; ".join(parts) + ".", ""]
    if rep:
        lines += ["| severity | CWE | finding | where | analysers | priority |", "|---|---|---|---|---|---:|"]
        for f in rep[:show]:
            title = (f.title or f.rule_id).replace("|", "\\|")
            lines.append(f"| {f.severity.value} | {', '.join(f.cwe[:2]) or '-'} | {title} | {where(f)} | "
                         f"{', '.join(f.tools or [f.tool])} | {f.priority:.1f} |")
        if len(rep) > show:
            lines.append(f"\n... and {len(rep) - show} more (all of them are in the SARIF upload).")
        lines.append("")
    lines += ["<sub>To accept today's findings as known debt: `vulnflow baseline create <target>` and commit "
              "`.vulnflow-baseline.json`. To accept one line: `# vulnflow: ignore[CWE-xx] reason`.</sub>"]
    return "\n".join(lines) + "\n"
