"""Full-screen explorer (Textual): browse the attack surface and drive the workflow.

Tabs group the unified findings by taint-analysis role -- flows, sinks, sources, entry points,
dependencies, secrets, configuration -- and the Sources / Entry points tabs also list the code
map's own surface (every place untrusted data enters, every way in). Pick a row and act on it:

    c confirm   x false positive   u reset    p canary PoC   v verify in sandbox
    a advisory  n note             e editor   / filter       h hide known/FP    q quit
"""
from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path

from rich.syntax import Syntax
from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Footer, Header, Input, Label, Static, TabbedContent, TabPane

from . import triage, ui
from .models import Finding, TriageStatus
from .workflow import Workspace

TABS = [("flows", "Flows"), ("sink", "Sinks"), ("guard", "Checks"), ("source", "Sources"), ("entrypoint", "Entry points"),
        ("dependency", "Dependencies"), ("secret", "Secrets"), ("config", "Config"), ("weakness", "Other"),
        ("all", "All")]


class Prompt(ModalScreen[str]):
    DEFAULT_CSS = """
    Prompt { align: center middle; }
    #box { width: 72; height: auto; border: round $accent; padding: 1 2; background: $panel; }
    """
    BINDINGS = [Binding("escape", "cancel", "cancel")]

    def __init__(self, title: str, value: str = "", placeholder: str = ""):
        super().__init__()
        self.title_text, self.value, self.placeholder = title, value, placeholder

    def compose(self) -> ComposeResult:
        with Vertical(id="box"):
            yield Label(self.title_text)
            yield Input(value=self.value, placeholder=self.placeholder)

    @on(Input.Submitted)
    def done(self, event: Input.Submitted) -> None:
        self.dismiss(event.value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class Explorer(App):
    TITLE = "VulnFlow explorer"
    CSS = """
    Screen { layout: vertical; }
    #summary { height: auto; padding: 0 1; color: $text-muted; }
    #main { height: 1fr; }
    #left { width: 58%; }
    #right { width: 42%; border-left: tall $primary-background; padding: 0 1; }
    DataTable { height: 1fr; }
    #status { height: 1; padding: 0 1; background: $primary-background; }
    """
    BINDINGS = [
        Binding("c", "status('confirmed')", "confirm"), Binding("x", "status('false_positive')", "false pos."),
        Binding("u", "status('new')", "reset", show=False), Binding("p", "poc", "PoC"), Binding("v", "verify", "verify"),
        Binding("a", "advisory", "advisory"), Binding("n", "note", "note"), Binding("e", "editor", "editor"),
        Binding("slash", "filter", "filter"), Binding("h", "toggle_hidden", "hide known/FP"),
        Binding("r", "reload", "reload", show=False), Binding("q", "quit", "quit"),
    ]

    def __init__(self, ws: Workspace, target: str, run_external: bool = True):
        super().__init__()
        self.console.push_theme(ui.THEME)          # named styles (sev.high, cat.sink, ...) inside widgets
        self.ws, self.target = ws, target
        self.root = ws.root(target, "explore")
        self.findings: dict[str, Finding] = {}
        self.cmap: dict = {}
        self.query_text = ""
        self.hide = True
        self.current: str = ""
        self._refreshing = False
        self.run_external = run_external

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static(id="summary")
        with Horizontal(id="main"):
            with Vertical(id="left"):
                with TabbedContent(id="tabs"):
                    for key, title in TABS:
                        with TabPane(title, id=f"tab-{key}"):
                            yield DataTable(id=f"dt-{key}", cursor_type="row", zebra_stripes=True)
            with VerticalScroll(id="right"):
                yield Static(id="detail")
        yield Static(id="status")
        yield Footer()

    def on_mount(self) -> None:
        self.sub_title = self.target
        for key, _ in TABS:
            dt = self.query_one(f"#dt-{key}", DataTable)
            if key in ("source", "entrypoint"):
                dt.add_columns("flows", "role", "kind", "what", "location")
            elif key == "dependency":
                dt.add_columns("prio", "sev", "package", "advisory", "status", "title")
            else:
                dt.add_columns("prio", "sev", "cwe", "flow", "status", "where", "title")
        self.load()

    # ------------------------------------------------------------------ data
    def load(self) -> None:
        self.findings = {f.id: f for f in self.ws.store.findings(self.target)}
        self.cmap = self.ws.store.get_codemap(self.target) or {}
        self.refresh_tables()

    def visible(self, f: Finding) -> bool:
        if self.hide and (f.status == TriageStatus.FALSE_POSITIVE or
                          (f.status == TriageStatus.KNOWN and f.category != "dependency")):
            return False
        q = self.query_text.lower()
        return not q or q in f"{f.title} {f.location.path} {' '.join(f.cwe)} {f.package} {' '.join(f.tools)}".lower()

    def _flows_through(self, kind: str, item: dict) -> list[dict]:
        out = []
        for fl in self.cmap.get("flows", []):
            node = fl.get("source") if kind == "source" else fl.get("entrypoint")
            if node and node.get("file") == item.get("file") and node.get("line") == item.get("line"):
                out.append(fl)
        return out

    def refresh_tables(self) -> None:
        rows: dict[str, list] = {k: [] for k, _ in TABS}
        for f in self.findings.values():
            if not self.visible(f):
                continue
            rows["all"].append(f)
            if f.flow and f.category != "dependency":
                rows["flows"].append(f)
            rows.get(f.category if f.category in rows else "weakness", rows["weakness"]).append(f)
        tabs = self.query_one(TabbedContent)
        self._refreshing = True
        for key, title in TABS:
            dt = self.query_one(f"#dt-{key}", DataTable)
            dt.clear()
            n = 0
            if key in ("source", "entrypoint"):
                surface = self.cmap.get("sources" if key == "source" else "entrypoints", [])
                indexed = sorted(enumerate(surface), key=lambda p: -len(self._flows_through(key, p[1])))
                for i, s in indexed:
                    what = s.get("label") if key == "source" else (s.get("detail") or s.get("name") or s.get("func"))
                    if self.query_text and self.query_text.lower() not in f"{what} {s.get('file')}".lower():
                        continue
                    k = len(self._flows_through(key, s))
                    dt.add_row(Text(str(k), style="bold #f7768e" if k else "dim"), ui.cat(key), s.get("kind", ""),
                               str(what)[:60], f"{s.get('file')}:{s.get('line')}", key=f"{key}:{i}")
                    n += 1
            for f in sorted(rows[key], key=lambda f: -f.priority):
                if key == "dependency":
                    dt.add_row(f"{f.priority:.1f}", ui.sev(f.severity.value), f.package or "-",
                               (f.known_ids or [f.rule_id])[0], ui.status(f.status.value), f.title[:60], key=f.id)
                elif key in ("source", "entrypoint"):
                    dt.add_row("", ui.cat(f.category), f.tools[0] if f.tools else "", f.title[:60],
                               f"{f.location.path}:{f.location.start_line}", key=f.id)
                else:
                    where = "/".join(Path(f.location.path).parts[-2:]) + f":{f.location.start_line}"
                    dt.add_row(f"{f.priority:.1f}", ui.sev(f.severity.value), (f.cwe or ["-"])[0],
                               ui._fit(ui.flow_badge(f.flow), 26), ui.status(f.status.value),
                               ui._fit(where, 28, left=True), f.title[:70], key=f.id)
                n += 1
            tabs.get_tab(f"tab-{key}").label = f"{title} {n}"
            if self.current:
                try:                                   # keep the cursor on the selected row
                    dt.move_cursor(row=dt.get_row_index(self.current), animate=False)
                except Exception:  # noqa: S110 -- row not in this table (filtered out / other tab)
                    pass
        self.call_after_refresh(self._done_refreshing)
        fs = list(self.findings.values())
        code = [f for f in fs if f.category != "dependency"]
        self.query_one("#summary", Static).update(Text.assemble(
            (f"{len(fs)} findings  ", "bold"), (f"{sum(bool(f.flow) for f in code)} with flow  ", "#e0af68"),
            (f"{sum(f.status == TriageStatus.CONFIRMED for f in fs)} confirmed  ", "#e0af68"),
            (f"{sum(f.status == TriageStatus.VERIFIED for f in fs)} verified  ", "#9ece6a"),
            (f"{len(self.cmap.get('entrypoints', []))} entry points · {len(self.cmap.get('sources', []))} sources · "
             f"{len(self.cmap.get('sinks', []))} sinks", "dim"),
            ("   filter: " + self.query_text if self.query_text else "", "#7dcfff"),
            ("   (known/FP hidden: h)" if self.hide else "", "dim")))
        if self.current:
            self.show(self.current)

    @on(TabbedContent.TabActivated)
    def tab_changed(self, event: TabbedContent.TabActivated) -> None:
        dt = event.pane.query_one(DataTable)
        if dt.row_count:
            key = dt.coordinate_to_cell_key((dt.cursor_row, 0)).row_key.value
            if key:
                self.show(key)

    def _done_refreshing(self) -> None:
        self._refreshing = False

    # ------------------------------------------------------------------ detail
    @on(DataTable.RowHighlighted)
    def highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self._refreshing:
            return
        if event.row_key is not None and event.row_key.value:
            self.show(event.row_key.value)

    def show(self, key: str) -> None:
        self.current = key
        detail = self.query_one("#detail", Static)
        if key in self.findings:
            f = self.findings[key]
            detail.update(ui.finding_detail(f, self.root, triage.explain(f, self.root), self.ws.store.verifications(f.id),
                                            self.ws.next_step(f)))
            return
        kind, _, idx = key.partition(":")
        if kind not in ("source", "entrypoint"):
            return
        item = self.cmap.get("sources" if kind == "source" else "entrypoints", [])[int(idx)]
        flows = self._flows_through(kind, item)
        parts = [Text.assemble((f"{ui.CAT_ICON[kind]} {kind}  ", f"cat.{kind}"), (item.get("kind", ""), "bold"), "  ",
                               (str(item.get("label") or item.get("detail") or item.get("name") or ""), "")),
                 Text(f"{item.get('file')}:{item.get('line')}  in {item.get('func', '')}", style="dim"), Text("")]
        parts.append(ui.code_view(self.root, item.get("file", ""), item.get("line", 0), 5))
        parts.append(Text(f"\n{len(flows)} flow(s) from here reach a sink" if flows else
                          "\nno flow from here reaches a known sink", style="bold" if flows else "dim"))
        for fl in flows[:8]:
            parts.append(ui.flow_tree(fl))
        detail.update(ui.Group(*parts))

    def selected(self) -> Finding | None:
        f = self.findings.get(self.current)
        if not f:
            self.notify("select a finding first (sources/entry points are context only)", severity="warning")
        return f

    def say(self, msg: str, style: str = "") -> None:
        self.query_one("#status", Static).update(Text(msg, style=style))

    # ------------------------------------------------------------------ actions
    def action_status(self, status: str) -> None:
        f = self.selected()
        if not f:
            return
        if f.status in (TriageStatus.VERIFIED, TriageStatus.KNOWN) and status != "new":
            self.notify(f"{f.status.value} findings keep their status", severity="warning")
            return
        self.ws.set_status(f, status)
        self.say(f"{f.id} → {status}", "bold")
        self.refresh_tables()

    def action_poc(self) -> None:
        f = self.selected()
        if not f:
            return
        try:
            path = self.ws.poc(f)
        except LookupError as exc:
            self.notify(str(exc), severity="error", timeout=8)
            return
        if f.status == TriageStatus.NEW:
            self.ws.set_status(f, "confirmed")
        self.say(f"PoC written to {path} — review it before verifying (v)", "bold")
        self.query_one("#detail", Static).update(ui.Group(
            Text(f"canary PoC · {path}", style="bold"), Text("review it: it runs only inside the no-network sandbox\n", style="dim"),
            Syntax(path.read_text(), "python", line_numbers=True, theme="ansi_dark", background_color="default")))
        self.refresh_tables_keep_detail()

    def refresh_tables_keep_detail(self) -> None:
        cur, self.current = self.current, ""
        self.refresh_tables()
        self.current = cur

    def action_verify(self) -> None:
        f = self.selected()
        if not f:
            return
        if not self.ws.poc_path(f).is_file():
            self.notify("generate and review a PoC first (p)", severity="warning")
            return
        self.say(f"verifying {f.id} in the sandbox (no network, read-only, non-root) …", "#e0af68")
        self._verify(f)

    @work(thread=True, exclusive=True)
    def _verify(self, f: Finding) -> None:
        try:
            v, image = self.ws.verify(f)
        except Exception as exc:  # docker missing, build failure, ...
            self.call_from_thread(self.notify, f"verification failed: {exc}", severity="error", timeout=10)
            self.call_from_thread(self.say, "")
            return
        msg = f"{'REPRODUCED' if v.reproduced else 'not reproduced'} {v.successes}/{v.runs} on {image}"
        self.call_from_thread(self.say, msg, "bold #9ece6a" if v.reproduced else "bold #f7768e")
        self.call_from_thread(self.load)

    def action_advisory(self) -> None:
        f = self.selected()
        if not f:
            return
        if f.status != TriageStatus.VERIFIED:
            def answer(v: str | None) -> None:
                if v and v.strip().lower() in ("y", "yes"):
                    self._advisory(f, True)
            self.push_screen(Prompt("Not verified yet. Write an UNVERIFIED advisory draft? (yes/no)", "no"), answer)
            return
        self._advisory(f, False)

    def _advisory(self, f: Finding, unverified: bool) -> None:
        try:
            r = self.ws.advisory([f], unverified=unverified)
        except Exception as exc:
            self.notify(str(exc), severity="error", timeout=8)
            return
        self.say(f"{r['id']}: CVSS {r['cvss']['base_score']} {r['cvss']['severity']} → {r['md']}", "bold #9ece6a")
        for warn in r.get("warnings", []):
            self.notify(warn, severity="warning", timeout=12)
        self.query_one("#detail", Static).update(ui.Group(
            Text(f"{r['id']}  ·  next: vulnflow case open {r['id']}", style="bold"),
            Syntax(Path(r["md"]).read_text(), "markdown", theme="ansi_dark", background_color="default", word_wrap=True)))

    def action_note(self) -> None:
        f = self.selected()
        if not f:
            return

        def save(text: str | None) -> None:
            if text:
                self.ws.note(f, text)
                self.refresh_tables()
        self.push_screen(Prompt(f"note for {f.id}", placeholder="what did you find?"), save)

    def action_filter(self) -> None:
        def apply(text: str | None) -> None:
            if text is not None:
                self.query_text = text.strip()
                self.refresh_tables()
        self.push_screen(Prompt("filter (title, path, CWE, package, tool) — empty clears", self.query_text), apply)

    def action_toggle_hidden(self) -> None:
        self.hide = not self.hide
        self.refresh_tables()

    def action_reload(self) -> None:
        self.load()

    def action_editor(self) -> None:
        f = self.findings.get(self.current)
        if not f or not self.run_external:
            return
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
        with self.suspend():
            subprocess.run([*shlex.split(editor), f"+{f.location.start_line}", str(self.root / f.location.path)])


def run(ws: Workspace, target: str) -> None:
    Explorer(ws, target).run()
