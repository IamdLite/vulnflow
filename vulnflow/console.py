"""`vulnflow console`: one interactive prompt for the whole workflow.

Search and select detector modules, set a target, run them, work through the findings -- every other
vulnflow command is available too. The console only calls the same guarded functions as the CLI: a
target must be in the scope file, every action is written to the audit log, nothing is sent anywhere.

Resource scripts (`vulnflow console -r hunt.rc`, or `resource FILE`) replay a list of console commands.
"""
from __future__ import annotations

import cmd
import shlex
from pathlib import Path

from . import modules, normalize, triage, ui
from .discover import CLASSES
from .models import TriageStatus
from .scope import ScopeError
from .workflow import Workspace

OPTIONS = {"TARGET": "in-scope target to analyse", "CLASS": "only this bug class (e.g. ssrf); empty = all",
           "LIMIT": "findings to list", "CONFIDENCE": "lowest confidence to list: low | medium | high"}
CONF = {"low": 0, "medium": 1, "high": 2}


def run_modules(w: Workspace, target: str, patterns: list[str], root: Path | None = None) -> list:
    """Scan one in-scope target with selected modules; merge, rank and store the findings."""
    root = root or w.root(target, "modules")
    w.scope.audit("modules", target, patterns=",".join(patterns) or "all")
    found = modules.scan(target, root, patterns)
    normalize.categorise(found)
    merged = normalize.normalise(found)
    normalize.categorise(merged)
    ids = {f.id for f in merged}
    ranked = triage.rank(merged, root)
    w.store.upsert_findings(ranked)
    stored = {f.id: f for f in w.store.findings(target) if f.id in ids}
    return [stored[f.id] for f in ranked if f.id in stored]


class Console(cmd.Cmd):
    intro = None

    def __init__(self, w: Workspace, dispatch):
        super().__init__()
        self.w, self.dispatch = w, dispatch
        self.selected: list[str] = []
        self.opts = {"TARGET": "", "CLASS": "", "LIMIT": "15", "CONFIDENCE": "low"}
        self.code = 0
        self._prompt()

    def _prompt(self) -> None:
        mod = f" module({self.selected[0] if len(self.selected) == 1 else str(len(self.selected)) + ' modules'})" if self.selected else ""
        tgt = f" [{self.opts['TARGET']}]" if self.opts["TARGET"] else ""
        self.prompt = f"vulnflow{mod}{tgt} > "

    def banner(self) -> None:
        dets = modules.select()
        guards = sum(d.kind == "guard" for d in dets)
        ui.console.print(f"[bold]VulnFlow console[/]  {len(dets)} detector modules ({len(dets) - guards} sinks, {guards} security checks)")
        ui.console.print("[dim]search TERM · use MODULE · set TARGET name · run · hunt · findings · show ID · help · exit[/]")

    # -- modules -----------------------------------------------------------------------------------
    def do_search(self, arg):
        """search TERM -- find modules by name, title, CWE or reference (empty: all)"""
        ui.console.print(ui.modules_table(find(arg)))

    def do_use(self, arg):
        """use PATTERN -- select modules: a name, a glob (python/guard/*) or a word (ssrf)"""
        sel = modules.select([arg.strip()]) if arg.strip() else []
        if not sel:
            ui.console.print(f"[warn]no module matches[/] {arg}")
            return
        self.selected = [d.name for d in sel]
        self._prompt()

    def do_info(self, arg):
        """info [MODULE] -- what the selected (or named) module looks for"""
        for d in modules.select([arg.strip()] if arg.strip() else self.selected):
            ui.console.print(ui.module_detail(d))

    def do_back(self, arg):
        """back -- leave the selected module"""
        self.selected = []
        self._prompt()

    # -- options -----------------------------------------------------------------------------------
    def do_set(self, arg):
        """set OPTION VALUE -- TARGET, CLASS, LIMIT, CONFIDENCE"""
        k, _, v = arg.strip().partition(" ")
        k, v = k.upper(), v.strip()
        if k not in self.opts:
            ui.console.print(f"[warn]unknown option[/] {k} ({', '.join(self.opts)})")
            return
        if k == "TARGET" and v:
            self.w.reload_scope().require(v, "console")           # raises ScopeError when out of scope
        if k == "CLASS" and v and v not in CLASSES:
            ui.console.print(f"[warn]unknown class[/] {v} ({', '.join(CLASSES)})")
            return
        if k == "CONFIDENCE" and v not in CONF or k == "LIMIT" and not v.isdigit():
            ui.console.print(f"[warn]invalid value[/] {v}")
            return
        self.opts[k] = v
        self._prompt()

    def do_options(self, arg):
        """options -- current settings"""
        for k, v in self.opts.items():
            ui.console.print(f"  [key]{k:11}[/] {v or '-':20} [dim]{OPTIONS[k]}[/]")
        ui.console.print(f"  [key]{'modules':11}[/] {', '.join(self.selected[:4]) + (' ...' if len(self.selected) > 4 else '') or 'all'}")

    def _need_target(self) -> str:
        if not self.opts["TARGET"]:
            raise LookupError("no target: `set TARGET name` (see `targets`)")
        return self.opts["TARGET"]

    # -- actions -----------------------------------------------------------------------------------
    def do_run(self, arg):
        """run -- scan the target with the selected modules (all modules if none is selected)"""
        t = self._need_target()
        fs = run_modules(self.w, t, self.selected)
        rows = [f for f in fs if self._wanted(f)]
        ui.console.print(ui.findings_table(rows, int(self.opts["LIMIT"])))
        ui.console.print(f"[dim]{len(rows)} of {len(fs)} findings match the options; stored. `show ID` explains one[/]")

    do_check = do_run

    def _wanted(self, f) -> bool:
        c = self.opts["CLASS"]
        return f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE) and \
            CONF.get(f.confidence, 0) >= CONF[self.opts["CONFIDENCE"]] and (not c or bool(CLASSES[c] & set(f.cwe)))

    def do_hunt(self, arg):
        """hunt [TARGET] [options] -- every analyser, the code map and all modules"""
        words = shlex.split(arg)
        if not words or words[0].startswith("-"):
            words.insert(0, self._need_target())
        self.dispatch(["hunt", *words])

    def do_findings(self, arg):
        """findings [options] -- ranked findings of the target"""
        words = shlex.split(arg)
        if self.opts["TARGET"] and (not words or words[0].startswith("-")):
            words.insert(0, self.opts["TARGET"])
        if self.opts["CLASS"] and "--class" not in words:
            words += ["--class", self.opts["CLASS"]]
        if "-n" not in words and "--limit" not in words and "--ids" not in words:
            words += ["-n", self.opts["LIMIT"]]
        self.dispatch(["findings", *words])

    def do_resource(self, arg):
        """resource FILE -- run the console commands in a file"""
        for line in Path(arg.strip()).read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                ui.console.print(f"[dim]{self.prompt}[/]{line}", highlight=False)
                if self.onecmd(line):
                    return True
        return False

    def do_exit(self, arg):
        """exit -- leave the console"""
        return True

    do_quit = do_exit

    def do_EOF(self, arg):
        print()
        return True

    def emptyline(self):
        return False

    # -- everything else is a normal vulnflow command, with the same guards ---------------------------
    def default(self, line):
        words = shlex.split(line)
        if words and words[0] == "console":
            ui.console.print("[warn]already in the console[/]")
            return
        self.dispatch(words)

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except ScopeError as exc:
            self.code = 2
            ui.err.print(f"[bad]SCOPE[/] {exc}")
        except (LookupError, ValueError, OSError, RuntimeError) as exc:
            self.code = 1
            ui.err.print(f"[bad]error[/] {str(exc).strip(chr(39))}")
        except KeyboardInterrupt:
            ui.err.print("interrupted")
        return False

    # -- completion ----------------------------------------------------------------------------------
    def complete_use(self, text, line, *_):
        word = line.split(" ", 1)[1] if " " in line else ""
        cut = len(word) - len(text)
        return [n[cut:] for n in modules.load_all() if n.startswith(word)]

    complete_info = complete_use

    def complete_set(self, text, line, *_):
        if line.upper().startswith("SET TARGET "):
            return [t for t in self.w.scope.targets if t.startswith(text)]
        if line.upper().startswith("SET CLASS "):
            return [c for c in CLASSES if c.startswith(text)]
        return [o + " " for o in OPTIONS if o.startswith(text.upper())]


def find(term: str) -> list:
    t = term.strip().lower()
    return [d for d in modules.select() if not t or any(t in x.lower() for x in (d.name, d.title, d.cwe, d.description, *d.refs))]
