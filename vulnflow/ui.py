"""Terminal presentation (rich): theme, animated banner, live tool board, funnel, finding views.

Animations only run on an interactive terminal; ``--plain``, ``NO_COLOR``, ``CI`` or a pipe
switch to plain line output so logs and tests stay readable.
"""
from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.console import Console, Group
from rich.live import Live
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.spinner import Spinner
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from rich.theme import Theme
from rich.tree import Tree

from . import __version__, tools as toolreg
from .hunt import Events

THEME = Theme({
    "brand": "bold #7aa2f7", "accent": "#bb9af7", "ok": "bold #9ece6a", "warn": "#e0af68", "bad": "bold #f7768e",
    "dim": "#737aa2", "muted": "#565f89", "key": "bold #7dcfff", "cmd": "bold #7dcfff", "id": "#7dcfff",
    "v.known": "bold #f7768e", "v.variant": "bold #9ece6a", "v.related": "#e0af68",
    "sev.critical": "bold #ffffff on #c53b53", "sev.high": "bold #f7768e", "sev.medium": "#e0af68",
    "sev.low": "#7dcfff", "sev.info": "#737aa2",
    "cat.proof": "bold #ff9e64", "cat.guard": "yellow", "cat.sink": "bold #f7768e", "cat.source": "bold #9ece6a", "cat.entrypoint": "bold #7aa2f7",
    "cat.dependency": "#e0af68", "cat.secret": "#bb9af7", "cat.config": "#7dcfff", "cat.weakness": "#a9b1d6",
    "conf.high": "bold #f7768e", "conf.medium": "#e0af68", "conf.low": "#737aa2",
    "st.new": "#a9b1d6", "st.confirmed": "bold #e0af68", "st.verified": "bold #9ece6a",
    "st.false_positive": "#565f89", "st.known": "#565f89", "st.not_reproduced": "#f7768e",
})
console = Console(theme=THEME, highlight=False)
err = Console(theme=THEME, highlight=False, stderr=True)
_PLAIN = False

CAT_ICON = {"proof": "✔", "guard": "⛨", "sink": "✸", "source": "◆", "entrypoint": "⬢", "dependency": "▣", "secret": "⚿", "config": "⚙",
            "weakness": "•", "": "•"}
CATEGORIES = ["sink", "source", "entrypoint", "dependency", "secret", "config", "weakness"]


def configure(plain: bool = False) -> None:
    global console, err, _PLAIN
    _PLAIN = plain or bool(os.environ.get("NO_COLOR")) or bool(os.environ.get("CI"))
    if _PLAIN:
        console = Console(theme=THEME, highlight=False, no_color=True, emoji=False)
        err = Console(theme=THEME, highlight=False, no_color=True, stderr=True)


def animated() -> bool:
    return not _PLAIN and console.is_terminal and not os.environ.get("VULNFLOW_NO_ANIM")


# ------------------------------------------------------------------------------ banner
_FONT = {
    "V": ["█   █", "█   █", "█   █", " █ █ ", "  █  "], "U": ["█   █", "█   █", "█   █", "█   █", " ███ "],
    "L": ["█    ", "█    ", "█    ", "█    ", "█████"], "N": ["█   █", "██  █", "█ █ █", "█  ██", "█   █"],
    "F": ["█████", "█    ", "████ ", "█    ", "█    "], "O": [" ███ ", "█   █", "█   █", "█   █", " ███ "],
    "W": ["█   █", "█   █", "█ █ █", "██ ██", "█   █"],
}
_GRAD = [(0x7a, 0xa2, 0xf7), (0xbb, 0x9a, 0xf7), (0xf7, 0x76, 0x8e)]


def _colour(x: float) -> str:
    seg = min(int(x * (len(_GRAD) - 1)), len(_GRAD) - 2)
    t = x * (len(_GRAD) - 1) - seg
    a, b = _GRAD[seg], _GRAD[seg + 1]
    return "#" + "".join(f"{int(a[i] + (b[i] - a[i]) * t):02x}" for i in range(3))


def _logo(reveal: float = 1.0, phase: float = 0.0) -> Text:
    rows = [" ".join(_FONT[c][r] for c in "VULNFLOW") for r in range(5)]
    width = len(rows[0])
    shown = int(width * reveal)
    out = Text()
    for row in rows:
        for i, ch in enumerate(row):
            if i >= shown:
                out.append(" ")
            elif ch == " ":
                out.append(" ")
            else:
                out.append("█", style=_colour(((i / width) + phase) % 1.0))
        out.append("\n")
    return out


def banner(subtitle: str = "") -> None:
    tag = Text.assemble(("  responsible CVE discovery", "dim"), ("  ·  ", "muted"), (f"v{__version__}", "accent"))
    if subtitle:
        tag.append("  ·  ", "muted")
        tag.append(subtitle, "brand")
    if not animated():
        console.print(Text(f"VulnFlow v{__version__}" + (f" -- {subtitle}" if subtitle else ""), style="brand"))
        return
    with Live(console=console, refresh_per_second=40, transient=False) as live:
        steps = 18
        for i in range(steps + 1):
            live.update(Group(_logo(i / steps, 0.0), tag if i == steps else Text("")))
            time.sleep(0.018)
        for i in range(10):
            live.update(Group(_logo(1.0, i / 30), tag))
            time.sleep(0.02)


# ------------------------------------------------------------------------------ small pieces
def sev(s: str) -> Text:
    return Text(f" {s.upper()[:4]} " if s == "critical" else s, style=f"sev.{s}")


def cat(c: str) -> Text:
    return Text(f"{CAT_ICON.get(c, '•')} {c or '-'}", style=f"cat.{c}" if c else "dim")


def status(s: str) -> Text:
    return Text(s.replace("_", " "), style=f"st.{s}")


def flow_badge(flow: dict) -> Text:
    if not flow:
        return Text("—", style="muted")
    c = flow.get("confidence", "")
    src = flow.get("source", {}).get("kind", "?")
    t = Text(f"{c} ", style=f"conf.{c}")
    t.append(src, style="cat.source")
    if flow.get("entrypoint"):
        t.append(" ← ", style="muted")
        t.append(flow["entrypoint"].get("kind", ""), style="cat.entrypoint")
    return t


def bar(value: float, maximum: float, width: int = 28, style: str = "brand") -> Text:
    frac = 0 if maximum <= 0 else max(0.0, min(1.0, value / maximum))
    full = frac * width
    blocks = "▏▎▍▌▋▊▉█"
    n = int(full)
    rest = int((full - n) * 8)
    return Text("█" * n + (blocks[rest - 1] if rest else ""), style=style)


# ------------------------------------------------------------------------------ live tool board
class Board(Events):
    """Live table of analysers: spinner while running, then ✓ count/time, – skipped, ✗ failed."""

    def __init__(self, tool_names: list[str], target: str):
        self.target = target
        self.rows: dict[str, dict] = {n: {"state": "queued", "raw": 0, "t0": 0.0, "secs": 0.0, "detail": ""}
                                      for n in tool_names}
        self.rows["codemap"] = {"state": "queued", "raw": 0, "t0": 0.0, "secs": 0.0, "detail": ""}
        self.stage_text = "starting"
        self.t0 = time.perf_counter()
        self._lock = threading.Lock()
        self._spin = {n: Spinner("dots", style="accent") for n in self.rows}
        self._live: Live | None = None

    # Events -------------------------------------------------------------
    def tool_start(self, tool):
        with self._lock:
            r = self.rows.setdefault(tool, {"raw": 0, "secs": 0.0, "detail": ""})
            r.update(state="running", t0=time.perf_counter())
            self._spin.setdefault(tool, Spinner("dots", style="accent"))

    def tool_done(self, tool, result):
        with self._lock:
            r = self.rows.setdefault(tool, {"t0": time.perf_counter()})
            if result.skipped:
                r.update(state="skipped", detail=result.skipped)
            else:
                r.update(state="ok", raw=len(result.findings), secs=result.seconds)

    def tool_failed(self, tool, error):
        with self._lock:
            self.rows.setdefault(tool, {}).update(state="failed", detail=error, secs=0.0)

    def stage(self, name, detail=""):
        with self._lock:
            if name == "plan":
                cm = self.rows.pop("codemap")
                self.rows = {n: self.rows.get(n, {"state": "queued", "raw": 0, "t0": 0.0, "secs": 0.0, "detail": ""})
                             for n in detail.split(",") if n}
                self.rows["codemap"] = cm
                for n in self.rows:
                    self._spin.setdefault(n, Spinner("dots", style="accent"))
                return
            if name.startswith(("known", "recheck")):
                kr = self.rows.setdefault("published CVEs", {"state": "queued", "raw": 0, "t0": 0.0, "secs": 0.0,
                                                              "detail": ""})
                self._spin.setdefault("published CVEs", Spinner("dots", style="accent"))
                if name in ("known-start", "recheck"):
                    kr.update(state="running", t0=time.perf_counter(), detail=detail)
                elif name == "known-done":
                    n, aff = detail.split("|")
                    kr.update(state="ok", raw=int(n), secs=time.perf_counter() - kr["t0"],
                              detail=f"{aff} affect the analysed version")
                elif name == "recheck-done":
                    k, v, r = detail.split("|")
                    kr.update(state="ok", secs=time.perf_counter() - kr["t0"],
                              detail=f"{kr.get('detail', '')} · findings already known {k}, variants {v}, related {r}")
                elif name == "known-failed":
                    kr.update(state="failed", detail=detail)
                self.stage_text = {"recheck": "final check against published advisories"}.get(name, self.stage_text)
                return
            if name.startswith("prove"):
                pr = self.rows.setdefault("experiments", {"state": "queued", "raw": 0, "t0": 0.0, "secs": 0.0, "detail": ""})
                self._spin.setdefault("experiments", Spinner("dots", style="accent"))
                if name == "prove":
                    pr.update(state="running", t0=time.perf_counter(), detail=detail)
                else:
                    pr.update(state={"prove-done": "ok", "prove-failed": "failed"}.get(name, "skipped"), secs=time.perf_counter() - (pr["t0"] or time.perf_counter()),
                              detail=detail, raw=int(detail.split()[0]) if name == "prove-done" else 0)
                return
            if name.startswith("reach"):
                if name == "reach-done":
                    c, i, n = detail.split("|")
                    detail = f"dependencies: {c} call fixed code, {i} import only, {n} never imported"
                self.stage_text = detail
                return
            cm = self.rows["codemap"]
            if name == "codemap":
                cm.update(state="running", t0=time.perf_counter(), detail=detail)
            elif name == "codemap-findings":
                cm["raw"] = int(detail)
                return
            elif name == "codemap-done":
                cm.update(state="ok", secs=time.perf_counter() - cm["t0"], detail=detail)
            self.stage_text = {"merge": "categorising · deduplicating · ranking", "done": "done"}.get(name, detail or name)

    # rendering ------------------------------------------------------------
    def __rich__(self):
        t = Table(box=box.SIMPLE_HEAD, expand=False, pad_edge=False, header_style="dim")
        t.add_column("", width=2)
        t.add_column("analyser", style="bold")
        t.add_column("kind", style="dim")
        t.add_column("raw", justify="right")
        t.add_column("time", justify="right", style="dim")
        t.add_column("", overflow="ellipsis", max_width=64)
        with self._lock:
            for name, r in self.rows.items():
                spec = toolreg.TOOLS.get(name) or (toolreg.ToolSpec(name, "OSV + GitHub", "")
                                                   if name == "published CVEs" else None)
                st = r.get("state", "queued")
                if st == "running":
                    icon = self._spin[name]
                    secs = time.perf_counter() - r.get("t0", time.perf_counter())
                    raw = Text("…", style="dim")
                elif st == "ok":
                    icon, secs, raw = Text("✓", style="ok"), r.get("secs", 0), Text(str(r.get("raw", 0)), style="bold")
                elif st == "skipped":
                    icon, secs, raw = Text("–", style="warn"), None, Text("–", style="muted")
                elif st == "failed":
                    icon, secs, raw = Text("✗", style="bad"), None, Text("–", style="muted")
                else:
                    icon, secs, raw = Text("·", style="muted"), None, Text("", style="muted")
                detail = r.get("detail", "")
                t.add_row(icon, name, spec.category if spec else "", raw,
                          f"{secs:5.1f}s" if secs is not None else "",
                          Text(detail, style="bad" if st == "failed" else ("warn" if st == "skipped" else "dim")))
        head = Text.assemble(("hunting ", "dim"), (self.target, "brand"), ("  ·  ", "muted"),
                             (self.stage_text, "accent"), ("  ·  ", "muted"),
                             (f"{time.perf_counter() - self.t0:5.1f}s", "dim"))
        return Panel(Group(head, t), border_style="muted", box=box.ROUNDED, padding=(0, 1))


class PlainEvents(Events):
    def __init__(self, out=None):
        self.out = out or sys.stdout

    def tool_done(self, tool, result):
        if result.skipped:
            print(f"  {tool:12} skipped: {result.skipped}", file=self.out)
        else:
            print(f"  {result.tool:12} {len(result.findings):5} raw findings  {result.seconds:6.1f}s", file=self.out)

    def tool_failed(self, tool, error):
        print(f"  {tool:12} FAILED: {error}", file=self.out)

    def stage(self, name, detail=""):
        if name == "codemap-done":
            print(f"  {'codemap':12} {detail}", file=self.out)
        elif name == "known-done":
            n, aff = detail.split("|")
            print(f"  {'published':12} {n} advisories of the target ({aff} affect the analysed version)", file=self.out)
        elif name == "recheck-done":
            k, v, r = detail.split("|")
            print(f"  {'re-check':12} findings already known {k}, variants of a fixed CVE {v}, related {r}", file=self.out)
        elif name == "known-failed":
            print(f"  {'published':12} lookup failed: {detail}", file=self.out)
        elif name == "reach-done":
            c, i, n = detail.split("|")
            print(f"  {'reachability':12} dependency advisories: {c} called, {i} imported only, {n} never imported",
                  file=self.out)
        elif name == "reach-failed":
            print(f"  {'reachability':12} failed: {detail}", file=self.out)
        elif name in ("prove-done", "prove-failed", "prove-skipped"):
            print(f"  {'experiments':12} {'' if name == 'prove-done' else name[6:] + ': '}{detail}", file=self.out)


def live_board(board: Board):
    return Live(board, console=console, refresh_per_second=12, transient=False)


# ------------------------------------------------------------------------------ hunt summary
def funnel(res) -> Panel:
    f = res.funnel
    steps = [("raw tool results", f["raw"], "muted"), ("unique findings", f["unique"], "brand"),
             ("not already public", f["unique"] - f["known"], "accent"), ("sinks in the code", f["sinks"], "cat.sink"),
             ("with source → sink flow", f["with_flow"], "warn"), ("high-confidence flows", f["high_flows"], "bad"),
             ("confirmed by ≥2 tools", f["multi_tool"], "ok")]
    t = Table.grid(padding=(0, 2))
    t.add_column(style="dim")
    t.add_column(justify="right", style="bold")
    t.add_column()
    top = max(f["raw"], 1)
    for label, n, style in steps:
        t.add_row(label, f"{n:,}", bar(n, top, 30, style))
    cats: dict[str, int] = {}
    for x in res.findings:
        cats[x.category] = cats.get(x.category, 0) + 1
    chips = Text()
    for c in CATEGORIES:
        if cats.get(c):
            chips.append(f" {CAT_ICON[c]} {c} ", style=f"cat.{c}")
            chips.append(f"{cats[c]}  ", style="bold")
    cm = res.codemap
    surf = Text.assemble(("attack surface  ", "dim"), (f"{len(cm.entrypoints)}", "bold"), (" entry points · ", "cat.entrypoint"),
                         (f"{len(cm.sources)}", "bold"), (" sources · ", "cat.source"), (f"{len(cm.sinks)}", "bold"),
                         (" sinks · ", "cat.sink"), (f"{len(cm.flows)}", "bold"), (" flows", "warn"),
                         (f"   ({cm.kind}, {cm.files} files, {cm.functions} functions)", "muted")) if cm else Text("")
    pub = Text("")
    if res.known is not None:
        pub = Text.assemble(("published       ", "dim"), (f"{f.get('published', 0)}", "bold"),
                            (" advisories of the target · ", "dim"), (f"{f.get('published_affecting', 0)}", "bold"),
                            (" affect this version · findings matched: ", "dim"),
                            (f"{f.get('matched_known', 0)} already known", "warn"), (" · ", "muted"),
                            (f"{f.get('variants', 0)} variants of a fixed CVE", "ok"), (" · ", "muted"),
                            (f"{f.get('related', 0)} related", "dim"))
    return Panel(Group(t, Text(""), chips, surf, pub), title=f"[brand]{res.target}[/]  [dim]{res.seconds}s[/]",
                 title_align="left", border_style="muted", box=box.ROUNDED, padding=(1, 2))


def _fit(t: str | Text, n: int, left: bool = False) -> Text:
    t = t if isinstance(t, Text) else Text(t)
    if len(t.plain) <= n:
        return t
    if left:
        return Text("…") + t[len(t.plain) - n + 1:]
    return t[:max(n - 1, 0)] + Text("…")


def findings_table(findings, limit: int | None = None, title: str = "") -> Table:
    """Columns get explicit widths that fit the terminal; the title column takes what is left."""
    W = console.width
    cols = [("id", 10), ("prio", 5), ("sev", 6), ("cwe", 8), ("category", 12)]
    optional = [("flow", 26), ("location", 28), ("tools", 20), ("status", 14)]
    used = sum(w + 2 for _, w in cols)
    for name, w in optional:
        if W - used - (w + 2) >= 30:
            cols.append((name, w))
            used += w + 2
    title_w = max(W - used - 2, 16)
    order = ["id", "prio", "sev", "cwe", "category", "flow", "tools", "status", "location"]
    cols = sorted(cols, key=lambda c: order.index(c[0])) + [("title", title_w)]
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", title=title or None, title_justify="left",
              title_style="bold", pad_edge=False)
    styles = {"id": "id", "cwe": "accent", "tools": "dim", "location": "dim"}
    for name, w in cols:
        t.add_column(name, width=w, no_wrap=True, justify="right" if name == "prio" else "left", style=styles.get(name))
    for f in findings[:limit] if limit else findings:
        cell = {"id": Text(f.id[:10]), "prio": Text(f"{f.priority:.1f}"), "sev": sev(f.severity.value),
                "cwe": Text((f.cwe or ["-"])[0]), "category": cat(f.category), "flow": flow_badge(f.flow),
                "tools": Text(",".join(sorted(set(f.tools)))), "status": status(f.status.value),
                "location": Text(f"{f.location.path}:{f.location.start_line}"),
                "title": Text(f.title + (" 🔥" if f.hot else ""))}
        t.add_row(*[_fit(cell[n], w, left=n == "location") for n, w in cols])
    return t


def proof_table(results, total: int, held: int) -> Table:
    """Experiments that succeeded: what was shown, with which input."""
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title_justify="left", title_style="bold",
              title=f"{len(results)} experiments succeeded · {held} checks held · {total} run")
    W = console.width
    t.add_column("result", width=9, no_wrap=True)
    t.add_column("cwe", width=8, no_wrap=True, style="accent")
    t.add_column("function", width=max(min(36, W // 4), 14), no_wrap=True)
    t.add_column("what happened", width=max(W - 9 - 8 - max(min(36, W // 4), 14) - 8, 20), no_wrap=False)
    style = {"bypass": "bold red", "unguarded": "red", "reached": "yellow", "slow": "yellow", "weak": "dim"}
    for r in results:
        d = r.detail
        inp = d.get("input")
        if isinstance(inp, list):
            inp = f"{inp[0]!r}+{inp[1]!r}×{d.get('n', '?')}"
        what = d.get("how", "")
        if inp:
            what += f" · input {str(inp)[:80]!r}"
        t.add_row(Text(r.verdict, style=style.get(r.verdict, "")), Text(r.job.cwe), Text(f"{r.job.rel}:{r.job.line} {r.job.qualname}"[-60:]), Text(what))
    return t


def next_hint(*pairs: tuple[str, str]) -> Text:
    t = Text("next  ", style="dim")
    for i, (cmd, what) in enumerate(pairs):
        if i:
            t.append("   ")
        t.append(cmd, style="key")
        t.append(f"  {what}", style="dim")
    return t


# ------------------------------------------------------------------------------ finding detail
def flow_tree(flow: dict) -> Tree | Text:
    if not flow:
        return Text("no source-to-sink flow known for this location", style="muted")
    c = flow.get("confidence", "")
    root = Tree(Text.assemble(("data flow  ", "bold"), (f"{c} confidence", f"conf.{c}")), guide_style="muted")
    node = root
    ep = flow.get("entrypoint")
    if ep:
        node = node.add(Text.assemble(("⬢ entry point  ", "cat.entrypoint"), (ep.get("kind", ""), "bold"), "  ",
                                      (ep.get("detail") or ep.get("name", ""), ""), "  ",
                                      (f"{ep.get('file')}:{ep.get('line')}", "dim")))
    src = flow.get("source", {})
    node = node.add(Text.assemble(("◆ source  ", "cat.source"), (src.get("kind", ""), "bold"), "  ",
                                  (src.get("label", ""), ""), "  ", (f"{src.get('file')}:{src.get('line')}", "dim")))
    for p in flow.get("path", []):
        node = node.add(Text.assemble(("→ ", "muted"), (p.get("func", "").split(":")[-1] + "()", "accent"), "  ",
                                      (f"{p.get('file')}:{p.get('line')}", "dim")))
    sk = flow.get("sink", {})
    node.add(Text.assemble(("✸ sink  ", "cat.sink"), (sk.get("kind", ""), "bold"), (f" ({sk.get('cwe')})", "accent"), "  ",
                           (sk.get("call", ""), ""), "  ", (f"{sk.get('file')}:{sk.get('line')}", "dim")))
    for n in flow.get("notes", []):
        root.add(Text(f"note: {n}", style="warn"))
    return root


def code_view(root: Path | None, path: str, line: int, context: int = 7):
    if not root or not line:
        return Text("")
    p = Path(root) / path
    if not p.is_file():
        return Text(f"(source not available: {path})", style="muted")
    start = max(1, line - context)
    lexer = Syntax.guess_lexer(str(p))
    return Syntax(p.read_text(encoding="utf-8", errors="replace"), lexer, line_numbers=True, theme="ansi_dark",
                  line_range=(start, line + context), highlight_lines={line}, word_wrap=False, background_color="default")


def finding_detail(f, root: Path | None = None, why: list[tuple[float, str]] | None = None,
                   verifications: list[dict] | None = None, next_step: str = "") -> Group:
    head = Text.assemble((f.title, "bold"), "\n", (f.id, "id"), "  ", sev(f.severity.value), "  ",
                         ((f.cwe or ["-"])[0], "accent"), "  ", cat(f.category), "  ", status(f.status.value),
                         ("  prio ", "dim"), (f"{f.priority:.1f}", "bold"))
    meta = Table.grid(padding=(0, 2))
    meta.add_column(style="dim")
    meta.add_column()
    meta.add_row("location", f"{f.location.path}:{f.location.start_line}" + ("  🔥 hot file (past security fix)" if f.hot else ""))
    meta.add_row("tools", ", ".join(sorted(set(f.tools))))
    meta.add_row("rules", Text(", ".join(f.rule_ids)[:200], style="dim"))
    if f.package:
        meta.add_row("package", f.package)
    if f.known_ids:
        meta.add_row("known as", ", ".join(f.known_ids[:6]))
    if f.message:
        meta.add_row("message", Text(f.message[:400]))
    parts: list = [head, Text(""), meta, Text("")]
    if f.category != "dependency":
        parts += [flow_tree(f.flow), Text("")]
        if root:
            parts += [code_view(root, f.location.path, f.location.start_line), Text("")]
    if why:
        w = Table.grid(padding=(0, 1))
        w.add_column(justify="right")
        w.add_column(style="dim")
        for pts, reason in why:
            w.add_row(Text(f"{pts:+.1f}", style="ok" if pts > 0 else ("bad" if pts < 0 else "dim")), reason)
        parts += [Text("why this rank", style="bold"), w, Text("")]
    from .modules import knowledge
    asked = list(dict.fromkeys(q for r in (f.rule_ids or [f.rule_id]) for q in knowledge.questions(r.split(":", 1)[-1])))
    if asked:
        parts += [Text("check by hand", style="bold"), *[Text("  ? " + q) for q in asked[:8]], Text("")]
    for v in verifications or []:
        parts.append(Text(f"verification {v['at']}: {'REPRODUCED' if v['reproduced'] else 'not reproduced'} "
                          f"{v['successes']}/{v['runs']} on {v['image']}", style="ok" if v["reproduced"] else "warn"))
    for n in f.notes:
        parts.append(Text(f"✎ {n}", style="accent"))
    if next_step:
        parts += [Text(""), Text.assemble(("next ▸ ", "key"), (next_step, ""))]
    return Group(*parts)


# ------------------------------------------------------------------------------ discovery
def _eco(c) -> str:
    return " -e npm" if getattr(c, "ecosystem", "PyPI") == "npm" else ""


def discover_table(cands, profile: str) -> Table:
    W = console.width
    cols = [("#", 3), ("score", 5), ("", 12), ("package", 24), ("repository", 30), ("dl/month", 8), ("past adv", 8),
            ("PVR", 3)]
    if W < 140:
        cols = [c for c in cols if c[0] not in ("repository", "")]
    why_w = max(W - sum(w + 3 for _, w in cols) - 4, 12)
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False,
              title=f"shortlist · {profile} hunting", title_justify="left", title_style="bold")
    for name, w in cols + [("why (top reasons)", why_w)]:
        t.add_column(name, width=w, no_wrap=True, justify="right" if name in ("#", "score", "dl/month", "past adv") else
                     ("center" if name == "PVR" else "left"))
    top = max((c.score for c in cands), default=1)
    for i, c in enumerate(cands, 1):
        reasons = sorted((b for b in c.breakdown if b[0] > 0), key=lambda b: -b[0])[:2]
        why = Text(" · ".join(r.split(" -- ")[0].split(": ")[0] for _, r in reasons), style="dim")
        cell = {"#": Text(str(i), style="dim"), "score": Text(f"{c.score:.1f}"), "": bar(c.score, top, 12, "accent"),
                "package": Text(c.name, style="bold"), "repository": Text(c.repo or "—", style="id"),
                "dl/month": Text(_human(c.downloads), style="dim"),
                "past adv": Text(f"{len(c.matched)}/{len(c.advisories)}" if c.matched else str(len(c.advisories))),
                "PVR": Text("✓", style="ok") if c.pvr else Text("·", style="muted")}
        t.add_row(*[_fit(cell[n], w) for n, w in cols], _fit(why, why_w))
    return t


def _human(n: int) -> str:
    for unit, div in (("B", 1e9), ("M", 1e6), ("k", 1e3)):
        if n >= div:
            return f"{n / div:.1f}{unit}"
    return str(n)


def candidate_panel(c) -> Panel:
    w = Table.grid(padding=(0, 1))
    w.add_column(justify="right")
    w.add_column()
    for pts, reason in c.breakdown:
        w.add_row(Text(f"{pts:+.1f}", style="ok" if pts > 0 else ("bad" if pts < 0 else "dim")), Text(reason, style="dim"))
    recent = sorted(c.matched or c.advisories, key=lambda a: a["published"], reverse=True)[:3]
    adv = Text()
    for a in recent:
        adv.append(f"{a['published']}  ", style="dim")
        adv.append(f"{a['cve'] or a['id']}  ", style="accent")
        adv.append(f"{', '.join(a['cwes'][:2])}  ", style="warn")
        adv.append(a["summary"][:90] + "\n")
    bounty = Text()
    for label, url in c.bounty:
        bounty.append("$ ", style="ok")
        bounty.append(label, style="dim")
        bounty.append(f"  {url}\n", style="id")
    body = [Text(c.summary or "", style="italic"), Text(""), w]
    if recent:
        body += [Text(""), Text("recent advisories", style="bold"), adv]
    body += [Text("bounty / reward", style="bold"), bounty,
             next_hint((f"vulnflow brief {c.name}{_eco(c)}", "research brief"),
                       (f"vulnflow targets add {c.name}{_eco(c)}", "clone + scope"))]
    return Panel(Group(*body), title=f"[bold]{c.name}[/]  [accent]{c.score:.1f}[/]  [dim]github.com/{c.repo}[/]",
                 title_align="left", border_style="muted", box=box.ROUNDED)


def brief_view(d: dict, limit: int = 15) -> Group:
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False)
    t.add_column("published", style="dim")
    t.add_column("id", style="accent")
    t.add_column("cwe", style="warn")
    t.add_column("class")
    t.add_column("summary", no_wrap=True, overflow="ellipsis", max_width=max(console.width - 70, 30))
    for a in d["advisories"][:limit]:
        t.add_row(a["published"], a["cve"] or a["id"], ",".join(a["cwes"][:2]), ",".join(a["classes"]), a["summary"])
    hot = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False)
    hot.add_column("fixes", justify="right")
    hot.add_column("hot file (touched by security fixes)", style="id")
    for f in d["hot_files"][:12]:
        hot.add_row(str(d["hot_counts"][f]), f)
    chk = Text()
    for c in d["checklist"]:
        chk.append("☐ ", style="accent")
        chk.append(c + "\n")
    return Group(Rule(f"[bold]{d['package']}[/]  [dim]{d.get('repo') or ''}  latest {d.get('latest', '')}[/]", align="left"),
                 Text(d.get("summary") or "", style="italic"),
                 Text(f"{len(d['advisories'])} published advisories · classes: {', '.join(d['classes']) or 'none'}",
                      style="dim"),
                 t, hot if d["hot_files"] else Text("no fix commits with Python files found", style="muted"),
                 Text("checklist", style="bold"), chk)


def doctor_table(rows: list[tuple]) -> Table:
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False)
    for col in ("", "component", "kind", "mode", "detail"):
        t.add_column(col)
    for ok, name, kind, mode, detail in rows:
        t.add_row(Text("✓", style="ok") if ok is True else (Text("–", style="warn") if ok is None else Text("✗", style="bad")),
                  Text(name, style="bold"), Text(kind, style="dim"), Text(mode, style="accent"), Text(detail, style="dim"))
    return t


# ------------------------------------------------------------------------------ published CVEs
VERDICT_HELP = {
    "known": "already published: the advisory's fix changed this file/function and the bug class matches; "
             "marked KNOWN (not a new CVE)",
    "variant": "same class and place as a published CVE, but this version is fixed: incomplete fix or "
               "sibling call site? (ranked hot, worth a look)",
    "related": "this version is affected by a published CVE of the same class, location not confirmed: "
               "compare with the advisory before reporting",
}


def known_table(rep, limit: int | None = None) -> Table:
    W = console.width
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title_justify="left", title_style="bold",
              title=f"{len(rep.advisories)} published advisories · {len(rep.affecting)} affect the analysed version")
    cols = [("id", 19), ("published", 10), ("cwe", 9), ("affects", 7), ("fixed", 10)]
    if W > 120:
        cols.append(("sev", 9))
    if W > 140:
        cols.append(("source", 18))
    used = sum(w + 2 for _, w in cols)
    cols.append(("summary", max(W - used - 2, 20)))
    for name, w in cols:
        t.add_column(name, min_width=w, max_width=w + 1, no_wrap=True,
                     style={"id": "id", "cwe": "accent", "source": "dim"}.get(name))
    for a in rep.advisories[:limit] if limit else rep.advisories:
        aff = (Text("yes", style="bad") if a.affects else Text("no", style="ok") if a.affects is False
               else Text("?", style="dim"))
        cell = {"id": Text(a.cve or a.id), "published": Text(a.published or "-"), "cwe": Text(",".join(a.cwes) or "-"),
                "affects": aff, "fixed": Text(",".join(a.fixed) or "-"), "sev": Text(a.severity.lower() or "-"),
                "source": Text(",".join(s.replace("osv-", "osv:").replace("github-repo", "gh") for s in a.sources)),
                "summary": Text(a.summary or (a.details.split("\n")[0] if a.details else ""))}
        t.add_row(*[_fit(cell[n], w) for n, w in cols])
    return t


def matches_table(matches, by_id: dict) -> Group:
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title_justify="left", title_style="bold",
              title=f"re-check against published advisories: {len(matches)} findings match")
    for col, w in (("finding", 10), ("verdict", 8), ("advisory", 19), ("location", 30), ("why", None)):
        t.add_column(col, width=w, no_wrap=w is not None, style={"finding": "id", "advisory": "id",
                                                                    "location": "dim"}.get(col))
    for m in sorted(matches, key=lambda m: ("known", "variant", "related").index(m.verdict)):
        f = by_id.get(m.finding)
        loc = f"{f.location.path}:{f.location.start_line}" if f else ""
        t.add_row(m.finding[:10], Text(m.verdict, style=f"v.{m.verdict}"), m.advisory, _fit(loc, 30, left=True),
                  Text("; ".join(m.reasons), style="dim"))
    legend = Text()
    for v in ("known", "variant", "related"):
        if any(m.verdict == v for m in matches):
            legend.append(f"  {v:8}", style=f"v.{v}")
            legend.append(VERDICT_HELP[v] + "\n", style="dim")
    return Group(t, legend)


# ------------------------------------------------------------------------------ benchmark
def bench_summary(data: dict) -> Group:
    s = data["summary"]
    head = Text.assemble((f"{data['label']}", "bold"), (f"  {data['date']} · {s['cases']} cases"
                         f"{' · ' + str(s['errors']) + ' errors' if s['errors'] else ''} · {s['seconds'] // 60} min · "
                         f"median {s['median_findings']} code findings per case"
                         + (f" ({s['review_queue']['median']:g} in the review queue; the fixed function is in it for "
                            f"{s['review_queue']['function_in_queue']} % of cases)" if s.get("review_queue") else ""), "dim"))
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title="recall: bug found where the fix changed the code",
              title_justify="left", title_style="bold")
    for c in ("level", "same bug class", "any class"):
        t.add_column(c, justify="right" if c != "level" else "left")
    for lvl in ("line", "function", "file"):
        t.add_row(lvl, f"{s['recall'][lvl]}%", f"{s['recall_any_class'][lvl]}%")
    top = next((k for k in s if k.startswith("recall_function_top")), "")
    if top:
        if "top" not in s:
            t.add_row(f"function, in top {top.removeprefix('recall_function_top')}", f"{s[top]}%", "")
    for k, v in (s.get("top") or {}).items():
        extra = f"95% CI {s['ci_top10'][0]}-{s['ci_top10'][1]}%, random order {s['chance_top10']}%" if k == "10" else ""
        t.add_row(f"function, in top {k}", f"{v}%", f"[dim]{extra}[/]")
    for k, v in (s.get("class_top") or {}).items():
        t.add_row(f"function, top {k} of its class", f"{v}%", "")
    if s.get("median_findings_per_kloc"):
        t.add_row("code findings per 1,000 lines", f"{s['median_findings_per_kloc']}", "[dim]median over cases[/]")
    if s.get("paired"):
        pr = s["paired"]
        t.add_row("pair-correct: found, silent after the fix", f"{pr['pair_correct']}%",
                  f"[dim]95% CI {pr['ci_pair_correct'][0]}-{pr['ci_pair_correct'][1]}%, {pr['cases']} cases[/]")
        t.add_row("found, but still flagged after the fix", f"{pr['flagged_after_fix_of_found']}%",
                  "[dim]of the found cases: false positives on the fixed code[/]")
    if s.get("failed_tools"):
        t.add_row("[warn]analysers without a result[/]", ", ".join(f"{k} in {v}" for k, v in s["failed_tools"].items()), "")
    c = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title="by bug class", title_justify="left",
              title_style="bold")
    for col in ("class", "cases", "function", "file"):
        c.add_column(col, justify="left" if col == "class" else "right")
    for k, v in s["by_class"].items():
        c.add_row(k, str(v["cases"]), f"{v['function']}%", f"{v['file']}%")
    tt = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title="by analyser (same class)",
               title_justify="left", title_style="bold")
    for col in ("analyser", "function", "file"):
        tt.add_column(col, justify="left" if col == "analyser" else "right")
    for k, v in sorted(s["by_tool"].items(), key=lambda kv: -kv[1]["function"]):
        tt.add_row(k, f"{v['function']}%", f"{v['file']}%")
    return Group(head, t, Columns([c, tt], padding=(0, 6)))


def modules_table(dets) -> Table:
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False)
    for c in ("module", "kind", "CWE", *(("severity",) if console.width >= 110 else ()), "what it finds"):
        t.add_column(c, overflow="fold", no_wrap=c in ("module", "kind", "CWE"))
    t.add_column("record", justify="right")
    from .modules import knowledge
    for d in dets:
        rec = knowledge.record(d.name)
        t.add_row(Text(d.name, style="key"), d.kind, d.cwe, *((d.severity.value,) if console.width >= 110 else ()), d.title + ("" if d.default else "  [dim](opt-in)[/]"), f"{rec[2]}/{rec[1]}" if rec else "-")
    return t


def module_detail(d) -> Group:
    rows = [Text.assemble((d.name, "bold"), "  ", (d.title, "")),
            Text(f"{d.kind} · {d.cwe} · severity {d.severity.value} · confidence {d.confidence} · files {', '.join(d.suffixes[:4])} · {d.origin}", style="dim"),
            Text(d.description)]
    if d.refs:
        rows.append(Text("seen in: " + ", ".join(d.refs), style="dim"))
    from .modules import knowledge
    rec = knowledge.record(d.name)
    if rec:
        rows.append(Text(f"tuning cases: reported {rec[0]} lines in {rec[1]} projects, the CVE was among them in {rec[2]}", style="dim"))
    for q in knowledge.questions(d.name):
        rows.append(Text("  ? " + q))
    for label, codes, style in (("reported", d.bad, "bad"), ("not reported", d.good, "ok")):
        for c in codes[:2]:
            rows += [Text(label, style=style), Text("    " + c.strip().replace("\n", "\n    "))]
    return Group(*rows, Text(""))


def bench_compare(runs: list[dict]) -> Table:
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title="benchmark comparison (same-class recall)",
              title_justify="left", title_style="bold")
    t.add_column("metric")
    for r in runs:
        t.add_column(r["label"], justify="right")
    rows = [("line", lambda s: s["recall"]["line"]), ("function", lambda s: s["recall"]["function"]),
            ("file", lambda s: s["recall"]["file"]),
            ("function, top 5", lambda s: (s.get("top") or {}).get("5", 0)),
            ("function, top 10", lambda s: (s.get("top") or {}).get("10", s.get("recall_function_top10", 0))),
            ("function, top 25", lambda s: (s.get("top") or {}).get("25", 0)),
            ("random order, top 10", lambda s: s.get("chance_top10", 0)),
            ("median findings", lambda s: s["median_findings"]), ("minutes", lambda s: s["seconds"] // 60)]
    for name, fn in rows:
        vals = [fn(r["summary"]) for r in runs]
        t.add_row(name, *[f"{v}%" if name not in ("median findings", "minutes") else str(v) for v in vals])
    return t


__all__ = ["console", "err", "configure", "banner", "Board", "PlainEvents", "live_board", "funnel", "findings_table",
           "finding_detail", "discover_table", "candidate_panel", "brief_view", "doctor_table", "next_hint", "animated", "known_table", "matches_table",
           "Align", "Columns", "Padding", "Panel", "Text", "Rule"]
