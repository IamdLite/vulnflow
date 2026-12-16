"""VulnFlow command-line interface.

    find a target      vulnflow discover · brief PKG · targets add PKG
    hunt               vulnflow hunt TARGET            (all analysers + code map, live board)
    investigate        vulnflow explore TARGET          (full-screen: flows, sinks, sources, entry points)
    prove              vulnflow poc ID · verify ID      (canary PoC in the no-network sandbox)
    disclose           vulnflow advisory ID · case open|move|draft|status
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from datetime import date
from pathlib import Path
from typing import List, Optional

import click
import jsonschema
import typer

from . import __version__, disclosure, hunt as hunt_engine, installer, normalize, plugins, triage, ui, verify
from . import known as kn
from . import tools as toolreg
from .models import Severity, TriageStatus
from .scope import ScopeError, scope_template
from .targets import rank_targets
from .workflow import Workspace

app = typer.Typer(name="vulnflow", rich_markup_mode="rich", no_args_is_help=True, add_completion=False,
                  context_settings={"help_option_names": ["-h", "--help"]},
                  help="[bold]VulnFlow[/] -- responsible CVE discovery: [cyan]find a target → hunt → investigate → "
                       "prove (sandboxed canary PoC) → disclose[/].  Read ETHICS.md first.")
targets_app = typer.Typer(help="List in-scope targets, or add a discovered one (clone + scope).", no_args_is_help=False)
tools_app = typer.Typer(help="Analyser management: list, install, track downloads, add your own tool.", no_args_is_help=True)
app.add_typer(targets_app, name="targets")
app.add_typer(tools_app, name="tools")


def ws(ctx: typer.Context) -> Workspace:
    return ctx.obj


def _version(value: bool):
    if value:
        ui.console.print(f"vulnflow {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(ctx: typer.Context,
                  scope: Path = typer.Option(Path("scope.yml"), "--scope", "-s", help="scope file"),
                  plain: bool = typer.Option(False, "--plain", help="no colour, no animation (CI, logs)"),
                  version: bool = typer.Option(False, "--version", callback=_version, is_eager=True)):
    ui.configure(plain)
    ctx.obj = Workspace(scope)
    plugins.load(ctx.obj.scope_path.parent)        # your own tools: see `vulnflow manual tools`


# =============================================================================== setup
@app.command()
def init(ctx: typer.Context, force: bool = typer.Option(False, "--force")):
    """Create a scope file (read ETHICS.md first)."""
    w = ws(ctx)
    if w.scope_path.exists() and not force:
        raise click.UsageError(f"{w.scope_path} exists (use --force)")
    w.scope_path.write_text(scope_template(w.scope_path.parent))  # vulnflow: ignore[CWE-22] the user's own scope file, at the path they chose
    ui.console.print(f"[ok]✓[/] wrote {w.scope_path} -- set [key]researcher[/], add targets, then read ETHICS.md")


def _doctor_rows() -> list[tuple]:
    from .adapters.sonarqube import config as sonar_config, server_up
    rows = []
    docker = shutil.which("docker") is not None
    rows.append((docker, "docker", "runtime", "local" if docker else "missing",
                 "analyser images + PoC sandbox" if docker else "needed for sandboxed verification"))
    for spec in toolreg.TOOLS.values():
        if spec.install == "builtin":
            ok = spec.name in ("codemap", "modules") or bool(toolreg.TOOLS["semgrep"].mode())
            rows.append((ok or None, spec.name, spec.category, "built in", spec.what + ("" if ok else f" -- {spec.needs}")))
            continue
        mode = spec.mode()
        detail = spec.what + ("" if spec.origin == "built-in" else f"  [plugin: {spec.origin}]")
        ok: bool | None = bool(mode)
        if spec.name == "sonarqube":
            cfg = sonar_config()
            up = server_up(cfg["url"])
            ok = bool(mode) and up and bool(cfg["token"])
            detail = (f"server {cfg['url']} {'UP' if up else 'down'}, token {'set' if cfg['token'] else 'missing'}"
                      + ("" if ok else f" -- {spec.needs}"))
            ok = ok or None
        elif not mode:
            detail = spec.needs or (f"docker pull {spec.image}" if spec.image else f"install {spec.binary}")
        rows.append((ok, spec.name, spec.category, mode or "missing", detail))
    from .discover import github_token
    tok = bool(github_token())
    rows.append((tok or None, "github", "discovery", "token" if tok else "anonymous",
                 "GraphQL enrichment (activity, PVR, policy)" if tok else "set GITHUB_TOKEN or `gh auth login`"))
    return rows


def _setup_table(items):
    from rich import box
    from rich.table import Table
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False, title="analysers", title_justify="left")
    for col, kw in (("#", {"justify": "right"}), ("tool", {}), ("kind", {}), ("download", {"justify": "right"}),
                    ("what the size covers", {}), ("installs via", {}), ("status", {})):
        t.add_column(col, **kw)
    for c in items:
        s = c.spec
        origin = "" if s.origin == "built-in" else " [dim](plugin)[/]"
        t.add_row(str(c.index), ui.Text.from_markup(f"[bold]{s.name}[/]{origin}"), s.category, c.size,
                  ui.Text(s.size_note, style="dim"), ui.Text(installer.method(s), style="dim"),
                  ui.Text("installed", style="ok") if c.installed else ui.Text("missing", style="warn"))
    return t


def _install_selected(selected, sonar_start: bool = True) -> int:
    """Install each chosen tool with a progress line; returns the number of failures."""
    from rich.progress import BarColumn, DownloadColumn, Progress, TimeRemainingColumn, TransferSpeedColumn
    failed = 0
    for c in selected:
        s = c.spec
        ui.console.rule(f"[bold]{s.name}[/] [dim]{c.size} · {installer.method(s)}[/]", align="left")
        try:
            if s.install == "codeql":
                with Progress("[progress.description]{task.description}", BarColumn(), DownloadColumn(),
                              TransferSpeedColumn(), TimeRemainingColumn(), console=ui.console,
                              disable=not ui.animated()) as prog:
                    task = prog.add_task("CodeQL bundle", total=installer.CODEQL_BYTES)
                    last = [0.0]

                    def progress(done, total):
                        prog.update(task, completed=done, total=total)
                        if not ui.animated() and time.time() - last[0] > 30:     # plain mode: a line every 30 s
                            last[0] = time.time()
                            print(f"  codeql {done / 1e6:,.0f}/{total / 1e6:,.0f} MB ({100 * done / total:.0f}%)",
                                  flush=True)
                    res = installer.install(s, prog.console.print, progress=progress)
            else:
                with ui.console.status(f"installing [bold]{s.name}[/]", spinner="dots") as st:
                    res = installer.install(s, lambda m: st.update(f"[bold]{s.name}[/]: {m}"), sonar_start=sonar_start)
            ui.console.print(f"[ok]✓[/] {s.name}: {res}")
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            failed += 1
            ui.console.print(f"[bad]✗[/] {s.name}: {exc}")
    return failed


@app.command()
def setup(ctx: typer.Context,
          tools: Optional[str] = typer.Option(None, "--tools", "-t",
                                              help="install these without asking: names or numbers, e.g. semgrep,3,5-6"),
          all_: bool = typer.Option(False, "--all", help="install every missing tool without asking"),
          yes: bool = typer.Option(False, "--yes", "-y", help="accept the defaults (missing default tools) without asking"),
          no_sonar_start: bool = typer.Option(False, help="only pull the SonarQube images, do not start the server")):
    """First-run wizard: scope file, Docker, then choose which analysers to download (sizes shown)."""
    w = ws(ctx)
    ui.banner("setup")
    interactive = sys.stdin.isatty() and not (tools or all_ or yes)
    # 1. scope file
    if not w.scope_path.exists():
        if not interactive or typer.confirm(f"No scope file at {w.scope_path}. Create one now?", default=True):
            w.scope_path.write_text(scope_template(w.scope_path.parent))  # vulnflow: ignore[CWE-22] the user's own scope file, at the path they chose
            ui.console.print(f"[ok]✓[/] wrote {w.scope_path}: set [key]researcher[/] and read ETHICS.md")
    else:
        ui.console.print(f"[ok]✓[/] scope file {w.scope_path}")
    # 2. runtimes
    docker = shutil.which("docker") is not None
    ui.console.print(("[ok]✓[/] docker found" if docker else
                      "[warn]![/] docker not found: Docker-image analysers and the PoC sandbox need it"))
    from .discover import github_token
    ui.console.print("[ok]✓[/] GitHub token found (used in memory only)" if github_token() else
                     "[warn]![/] no GitHub token: discovery and the published-CVE check work, but slower "
                     "(set GITHUB_TOKEN or `gh auth login`)")
    if plugins.ERRORS:
        for e in plugins.ERRORS:
            ui.console.print(f"[bad]✗[/] plugin: {e}")
    # 3. choose analysers
    items = installer.choices()
    ui.console.print(_setup_table(items))
    missing = [c for c in items if not c.installed]
    need = sum(c.spec.download_mb for c in missing)
    default_pick = [c for c in missing if c.spec.default]
    ui.console.print(f"[dim]{len(missing)} missing, {need:,} MB to download for all of them; "
                     f"the default set ({', '.join(c.spec.name for c in default_pick) or 'nothing'}) needs "
                     f"{sum(c.spec.download_mb for c in default_pick):,} MB. Free disk: "
                     f"{shutil.disk_usage(toolreg.CACHE.parent if toolreg.CACHE.parent.exists() else Path.home()).free / 1e9:,.0f} GB[/]")
    if tools:
        selected = installer.parse_selection(tools, items)
    elif all_:
        selected = missing
    elif yes or not interactive:
        selected = default_pick
    else:
        if not missing:
            ui.console.print("[ok]✓[/] everything is installed")
            selected = []
        else:
            default = ",".join(str(c.index) for c in default_pick) or "none"
            while True:
                ans = typer.prompt("Install which? numbers (1,3 or 2-4), names, 'all', 'missing' or 'none'",
                                   default=default)
                try:
                    selected = installer.parse_selection(ans, items)
                    break
                except ValueError as exc:
                    ui.console.print(f"[bad]{exc}[/]")
            total = sum(c.spec.download_mb for c in selected if not c.installed)
            if selected and not typer.confirm(f"Download about {total:,} MB for "
                                              f"{', '.join(c.spec.name for c in selected)}?", default=True):
                selected = []
    selected = [c for c in selected if not (c.installed and c.spec.install != "pip")]
    if not selected:
        ui.console.print("nothing to install. Run [cmd]vulnflow setup[/] again any time; [cmd]vulnflow doctor[/] "
                         "shows what is ready.")
        return
    failed = _install_selected(selected, sonar_start=not no_sonar_start)
    if w.scope_path.exists():
        try:
            w.scope.audit("setup", "*", installed=[c.spec.name for c in selected], failed=failed)
        except ScopeError:
            pass
    ui.console.print(ui.next_hint(("vulnflow doctor", "check"), ("vulnflow discover", "find a target"),
                                  ("vulnflow manual", "how it works, incl. adding your own tools")))
    if failed:
        raise typer.Exit(1)


@app.command()
def doctor():
    """Check which analysers, runtimes and data sources are ready."""
    ui.banner("doctor")
    ui.console.print(ui.doctor_table(_doctor_rows()))
    for e in plugins.ERRORS:
        ui.console.print(f"[bad]✗ plugin[/] {e}")


@tools_app.command("list")
def tools_list():
    """Every analyser VulnFlow knows: built-in ones and your plugins (with the file they come from)."""
    from rich import box
    from rich.table import Table
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False)
    for col in ("tool", "kind", "default", "download", "installed", "origin", "what"):
        t.add_column(col)
    for s in toolreg.TOOLS.values():
        ok = installer.installed(s)
        t.add_row(ui.Text(s.name, style="bold"), s.category, "yes" if s.default else "no",
                  f"{s.download_mb:,} MB" if s.download_mb else "—",
                  ui.Text("yes", style="ok") if ok else ui.Text("no", style="warn"),
                  ui.Text(s.origin, style="dim"), ui.Text(s.what, style="dim"))
    ui.console.print(t)
    ui.console.print(ui.Text("plugin folders (first wins): " + ", ".join(
        str(d) for d in plugins.search_dirs(Path.cwd())), style="dim"))
    for e in plugins.ERRORS:
        ui.console.print(f"[bad]✗[/] {e}")


@tools_app.command("add")
def tools_add(ctx: typer.Context, name: str,
              user: bool = typer.Option(False, "--user", help=f"create it in {plugins.USER_DIR} (all projects)")):
    """Create a tool file for another analyser (then edit it; see `vulnflow manual tools`)."""
    w = ws(ctx)
    if user:
        plugins.USER_DIR.mkdir(parents=True, exist_ok=True)
        path = plugins.USER_DIR / f"{name}.yml"
        if path.exists():
            raise click.UsageError(f"{path} exists")
        if not plugins.NAME.match(name):
            raise click.UsageError("name must be lower-case letters, digits, - or _")
        path.write_text(plugins.TEMPLATE.format(name=name, path=path))
    else:
        try:
            path = plugins.scaffold(name, w.scope_path.parent)
        except plugins.PluginError as exc:
            raise click.UsageError(str(exc)) from exc
    ui.console.print(f"[ok]✓[/] wrote {path}\n  1. edit command/output for your tool   "
                     f"2. [cmd]vulnflow tools validate {name}[/]   3. [cmd]vulnflow hunt TARGET -t {name},semgrep[/]\n"
                     "  format reference: [cmd]vulnflow manual tools[/]  (man page vulnflow-tools(5))")


@tools_app.command("validate")
def tools_validate(ctx: typer.Context, name: Optional[str] = typer.Argument(None),
                   target: Optional[str] = typer.Option(None, help="also run the tool on this in-scope target")):
    """Check plugin tool files (and optionally run one on a target and show what VulnFlow parsed)."""
    bad = 0
    for e in plugins.ERRORS:
        if not name or name in e:
            bad += 1
            ui.console.print(f"[bad]✗[/] {e}")
    for n, p in plugins.PLUGINS.items():
        if name and n != name:
            continue
        s = toolreg.TOOLS[n]
        ui.console.print(f"[ok]✓[/] {n}: {p.path}  [dim]runs via {s.mode() or 'nothing yet (not installed)'}, "
                         f"output {p.output.format} from {p.output.file}[/]")
    for n in plugins.ENTRY_POINTS:
        if not name or n == name:
            ui.console.print(f"[ok]✓[/] {n}: Python entry point ({toolreg.TOOLS[n].origin})")
    if name and name not in plugins.PLUGINS and name not in plugins.ENTRY_POINTS and not bad:
        raise click.UsageError(f"no plugin tool {name!r} (folders: {', '.join(map(str, plugins.search_dirs(Path.cwd())))})")
    if target and name:
        w = ws(ctx)
        root = w.root(target, f"validate-{name}")
        import tempfile
        try:
            with tempfile.TemporaryDirectory() as tmp, ui.console.status(f"running {name} on {target}", spinner="dots"):
                res = plugins.adapter(name).run(target, root, Path(tmp))
            err = res.skipped
        except Exception as exc:          # show the tool's own error message
            res, err = None, f"{type(exc).__name__}: {exc}"
        if err:
            ui.console.print(f"[bad]✗[/] run failed: {err}")
            bad += 1
        else:
            ui.console.print(f"[ok]✓[/] ran on {target}: {len(res.findings)} findings parsed")
            ui.console.print(ui.findings_table(res.findings, 10, title=f"first findings from {name}"))
    if bad:
        raise typer.Exit(1)


@tools_app.command("status")
def tools_status(watch: bool = typer.Option(False, "--watch", "-w", help="live progress bar until it finishes")):
    """Downloads in progress (e.g. the CodeQL bundle) and what is installed."""
    dls = installer.downloads()
    if not dls:
        ui.console.print("no download in progress or left over")
    for d in dls:
        state = (f"[ok]running[/] (pid {d.pid})" if d.running else
                 "[ok]complete[/]" if d.complete else "[warn]stopped[/]: resume with [cmd]vulnflow tools install codeql[/]")
        ui.console.print(f"{d.name}: {d.have / 1e6:,.1f} / {d.total / 1e6:,.1f} MB  ({d.percent:.1f}%)  {state}\n"
                         f"  [dim]{d.path}, last write {time.strftime('%H:%M:%S', time.localtime(d.modified))}[/]")
        if watch and d.running and not d.complete:
            from rich.progress import BarColumn, DownloadColumn, Progress, TimeRemainingColumn, TransferSpeedColumn
            with Progress("[progress.description]{task.description}", BarColumn(), DownloadColumn(),
                          TransferSpeedColumn(), TimeRemainingColumn(), console=ui.console) as prog:
                task = prog.add_task(d.name, total=d.total, completed=d.have)
                try:
                    while True:
                        cur = next((x for x in installer.downloads() if x.name == d.name), None)
                        if not cur:
                            break
                        prog.update(task, completed=cur.have)
                        if cur.complete or not cur.running:
                            break
                        time.sleep(1)
                except KeyboardInterrupt:
                    pass
    for s in toolreg.TOOLS.values():
        if s.install != "builtin":
            ok = installer.installed(s)
            ui.console.print(f"  {'[ok]✓[/]' if ok else '[dim]·[/]'} {s.name:12} "
                             f"{'installed (' + (s.mode() or 'images') + ')' if ok else 'not installed'}")


@tools_app.command("pull")
def tools_pull(names: Optional[List[str]] = typer.Argument(None, help="tools to pull (default: all with an image)")):
    """Pull the pinned Docker images of the analysers."""
    for spec in toolreg.TOOLS.values():
        if not spec.image or (names and spec.name not in names):
            continue
        with ui.console.status(f"pulling [bold]{spec.image}[/] (~{spec.download_mb} MB)", spinner="dots"):
            try:
                installer.docker_pull(spec.image)
                ui.console.print(f"[ok]✓[/] {spec.image}")
            except RuntimeError as exc:
                ui.console.print(f"[bad]✗[/] {spec.image}  {exc}")


@tools_app.command("install")
def tools_install(tool: str = typer.Argument(..., help="any tool name, e.g. codeql, semgrep, sonarqube"),
                  bundle: Optional[Path] = typer.Option(None, help="CodeQL: an already downloaded bundle (.tar.gz)")):
    """Install one analyser (CodeQL: resumable download to ~/.cache/vulnflow; track it with `tools status`)."""
    spec = toolreg.TOOLS.get(tool)
    if not spec:
        raise click.UsageError(f"unknown tool {tool!r}; see `vulnflow tools list`")
    if tool == "codeql" and bundle:
        ui.console.print(f"[ok]✓[/] {installer.install_codeql(bundle, log=ui.console.print)}")
        return
    if _install_selected([installer.Choice(1, spec, installer.installed(spec))]):
        raise typer.Exit(1)


@tools_app.command("setup")
def tools_setup(tool: str = typer.Argument(..., help="sonarqube"),
                url: str = typer.Option("http://127.0.0.1:9000")):
    """Secure a fresh local SonarQube (new admin password) and store a token (0600)."""
    if tool != "sonarqube":
        raise click.UsageError("only `sonarqube` needs setup")
    from .adapters import sonarqube
    with ui.console.status(f"waiting for SonarQube at {url}", spinner="dots"):
        sonarqube.setup(url)
    ui.console.print(f"[ok]✓[/] token stored in {sonarqube.CONFIG} (mode 0600; the admin password is there too)")


MANUALS = {"vulnflow": "vulnflow.1", "tools": "vulnflow-tools.5", "vulnflow-tools": "vulnflow-tools.5"}


def _man_dir() -> Path:
    here = Path(__file__).resolve().parent
    for d in (here / "man", here.parent / "docs" / "man", Path(sys.prefix) / "share" / "man"):
        if d.is_dir():
            return d
    return here / "man"


@app.command()
def manual(topic: str = typer.Argument("vulnflow", help="vulnflow | tools")):
    """Open the manual: `vulnflow manual` (commands), `vulnflow manual tools` (add your own analyser)."""
    page = MANUALS.get(topic)
    if not page:
        raise click.UsageError("topic must be vulnflow or tools")
    d = _man_dir()
    path = next((p for p in (d / page, d / f"man{page[-1]}" / page) if p.is_file()), None)
    if not path:
        raise click.UsageError(f"manual page {page} not found under {d}")
    if shutil.which("man") and sys.stdout.isatty():
        raise typer.Exit(subprocess.call(["man", "-l", str(path)]))
    if shutil.which("groff") or shutil.which("mandoc"):
        cmd = ["mandoc", "-T", "utf8", str(path)] if shutil.which("mandoc") else ["groff", "-man", "-T", "utf8", "-P", "-cbou", str(path)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            print(r.stdout)
            return
    print(path.read_text())


# =============================================================================== discovery
@app.command()
def discover(profile: str = typer.Option("variant", "--profile", "-p",
                                         help="variant: projects with past advisories of the class (bugs cluster); "
                                              "surface: popular input-handling projects with little audit history"),
             classes: Optional[List[str]] = typer.Option(None, "--class", "-c",
                                                         help="bug class (repeatable): " + ", ".join(
                                                             __import__("vulnflow.discover", fromlist=["CLASSES"]).CLASSES)),
             limit: int = typer.Option(12, "--limit", "-n"), pool: int = typer.Option(80, help="candidates to enrich"),
             min_downloads: int = typer.Option(50_000, help="minimum downloads/month"),
             details: int = typer.Option(3, help="show the full score breakdown of the top N"),
             refresh: bool = typer.Option(False, help="re-download the OSV and download-count datasets"),
             ecosystem: str = typer.Option("PyPI", "--ecosystem", "-e", help="PyPI or npm"),
             as_json: bool = typer.Option(False, "--json")):
    """Shortlist open-source projects worth hunting in -- with the reasons for every point."""
    from . import discover as disc
    if profile not in ("variant", "surface"):
        raise click.BadParameter("profile must be variant or surface")
    if not as_json:
        ui.banner("discover")
    eco = "npm" if ecosystem.lower() == "npm" else "PyPI"
    steps = {"osv": "OSV.dev advisories" if eco == "PyPI" else "GitHub advisories (npm)",
             "downloads": f"{eco} downloads", "prescore": "pre-scoring",
             "pypi": f"{eco} metadata", "depsdev": "deps.dev Scorecard", "github": "GitHub", "rank": "ranking"}
    if as_json or not ui.animated():
        cands = disc.discover(profile, classes, limit, pool, min_downloads=min_downloads, refresh=refresh,
                              ecosystem=eco)
    else:
        with ui.console.status("starting", spinner="dots12") as st:
            prev: list[tuple[str, str]] = []

            def progress(stage, detail=""):
                if prev:
                    ui.console.print(f"  [ok]✓[/] {steps.get(prev[0][0], prev[0][0])}  [dim]{prev[0][1]}[/]")
                    prev.clear()
                prev.append((stage, detail))
                st.update(f"[accent]{steps.get(stage, stage)}[/]  [dim]{detail}[/]")
            cands = disc.discover(profile, classes, limit, pool, min_downloads=min_downloads, refresh=refresh,
                                  progress=progress, ecosystem=eco)
    if as_json:
        print(json.dumps([c.to_dict() for c in cands], indent=2))
        return
    ui.console.print()
    ui.console.print(ui.discover_table(cands, profile))
    for c in cands[:details]:
        ui.console.print(ui.candidate_panel(c))
    ui.console.print(ui.Text("scores are heuristics over public metadata: read the reasons, check the project's "
                             "security policy and any bounty scope before you start. VulnFlow never contacts the project.",
                             style="dim"))


@app.command()
def brief(ctx: typer.Context, package: str, limit: int = typer.Option(15, "--limit", "-n", help="advisories to list"),
          ecosystem: str = typer.Option("PyPI", "--ecosystem", "-e", help="PyPI or npm")):
    """Research brief: past advisories, fix commits and the 'hot files' they touched."""
    from . import discover as disc
    npm = ecosystem.lower() == "npm"
    with ui.console.status(f"building brief for [bold]{package}[/]", spinner="dots"):
        d = disc.brief(package, ws(ctx).home, ecosystem="npm" if npm else "PyPI")
    ui.console.print(ui.brief_view(d, limit))
    tname = package.lstrip("@").replace("/", "-").lower() if npm else disc.norm(package)
    ui.console.print(ui.next_hint((f"vulnflow targets add {package}{' -e npm' if npm else ''}", "clone + add to scope"),
                                  (f"vulnflow hunt {tname}", "hunt (hot files rank higher)")))


@app.command("known")
def known_cmd(ctx: typer.Context,
              target: Optional[str] = typer.Argument(None, help="in-scope target (identified from its source) or a package name"),
              package: str = typer.Option("", "--package", "-p", help="package name, if it differs from the target"),
              ecosystem: str = typer.Option("PyPI", "--ecosystem", "-e", help="OSV ecosystem: PyPI, npm, Go, crates.io, Maven, ..."),
              version: str = typer.Option("", "--version", "-V", help="version to check (default: the analysed one)"),
              repo: str = typer.Option("", "--repo", help="GitHub owner/name, for its repository advisories"),
              check: Optional[str] = typer.Option(None, "--check", help="re-check one finding id against them"),
              fresh: bool = typer.Option(False, "--fresh", help="ignore the 6-hour cache"),
              limit: int = typer.Option(40, "--limit", "-n"),
              as_json: bool = typer.Option(False, "--json")):
    """Published CVEs/advisories of any target (OSV.dev + GitHub), and which findings they already cover."""
    w = ws(ctx)
    if installer.offline():
        raise click.UsageError("VULNFLOW_OFFLINE is set; the published-CVE lookup needs OSV.dev / GitHub")
    root = None
    fs = []
    if check:
        f = _get(w, check)
        target = f.target
        fs = [f]
    if not target and not package and not repo:
        raise click.UsageError("give a target, --package or --repo")
    in_scope = bool(target) and w.scope_path.exists() and target in w.scope.targets
    if in_scope:
        root = w.root(target, "known-lookup")
        if not check:
            fs = w.store.findings(target)
    elif target and not package:
        package = target                                  # not in scope: a public package name
    name = target or package or repo
    with ui.console.status(f"querying OSV.dev and GitHub for [bold]{name}[/]", spinner="dots"):
        rep = kn.lookup(name, root, package=package, ecosystem=ecosystem, version=version, repo=repo,
                        fresh=fresh or bool(check))
    matches = kn.match(fs, rep, root) if fs else []
    if in_scope:
        kn.save(rep, w.home)
        if matches:
            changed = kn.apply(fs, matches, rep)
            for f in fs:
                if any(m.finding == f.id for m in matches):
                    w.store.save(f)
            w.scope.audit("known-recheck", target, advisories=len(rep.advisories), **changed)
    if as_json:
        print(json.dumps(rep.to_dict() | {"matches": [m.__dict__ for m in matches]}, indent=2))
        return
    ident = ", ".join(f"{p.ecosystem}/{p.name}{' ' + p.version if p.version else ''}" for p in rep.packages) or "no package"
    ui.console.print(f"[bold]{name}[/]  [dim]{ident}"
                     f"{' · github.com/' + rep.repo if rep.repo else ''}{' · commit ' + rep.commit[:10] if rep.commit else ''}[/]")
    for p in rep.packages:
        if p.note:
            ui.console.print(f"[warn]![/] {p.note}")
    for e in rep.errors:
        ui.console.print(f"[warn]![/] {e}")
    if not rep.advisories:
        ui.console.print("[ok]no published advisory[/] for this project in OSV.dev or its GitHub repository: "
                         "anything you find and verify may be new.")
    else:
        ui.console.print(ui.known_table(rep, limit))
        if len(rep.advisories) > limit:
            ui.console.print(ui.Text(f"… {len(rep.advisories) - limit} more (--limit, --json)", style="dim"))
        hot = sorted({f for a in rep.advisories for f in a.files})
        if hot:
            ui.console.print(ui.Text("files changed by the fixes (variants hide nearby): " + ", ".join(hot[:12])
                                     + (" …" if len(hot) > 12 else ""), style="dim"))
    if in_scope:
        deps = [f for f in fs if f.category == "dependency"]
        if deps:
            pk = {f.package for f in deps if f.package}
            ui.console.print(ui.Text(f"dependencies: {len(deps)} known advisories in {len(pk)} packages it uses "
                                     f"(upgrade advice, not new CVEs; explorer → Dependencies)", style="dim"))
    if matches:
        ui.console.print(ui.matches_table(matches, {f.id: f for f in fs}))
    elif fs:
        ui.console.print(f"[ok]✓[/] none of the {len(fs) if not check else 1} findings matches a published advisory")
    elif in_scope:
        ui.console.print(ui.next_hint((f"vulnflow hunt {target}", "hunt; findings are re-checked against these")))


@targets_app.callback(invoke_without_command=True)
def targets_list(ctx: typer.Context):
    """Rank the in-scope targets by attack surface and disclosability."""
    if ctx.invoked_subcommand:
        return
    w = ws(ctx)
    entries = {n: e.source for n, e in w.scope.targets.items() if Path(e.source).is_dir()}
    w.scope.audit("rank-targets", ",".join(entries))
    from rich import box
    from rich.table import Table
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False)
    for col in ("score", "target", "LOC", "risky APIs", "reasons"):
        t.add_column(col)
    for r in rank_targets(entries):
        t.add_row(f"{r.score:.1f}", ui.Text(r.name, style="bold"), str(r.loc),
                  ", ".join(f"{k}={v}" for k, v in r.risky.items() if v) or "none", ui.Text("; ".join(r.reasons), style="dim"))
    ui.console.print(t)


@targets_app.command("add")
def targets_add(ctx: typer.Context, package: str, repo: str = typer.Option("", help="owner/name if PyPI lacks it"),
                dest: Path = typer.Option(Path("targets"), help="where to clone"),
                ref: str = typer.Option("", "--ref", help="tag or branch to analyse (e.g. an old release, v0.20.0)"),
                ecosystem: str = typer.Option("PyPI", "--ecosystem", "-e", help="PyPI or npm (where to find the repository)"),
                yes: bool = typer.Option(False, "--yes", "-y", help="do not ask for confirmation")):
    """Clone a project's public source and list it in the scope file."""
    from . import discover as disc
    w = ws(ctx)
    _ = w.scope  # the scope file must exist and accept the policy before anything is added
    if not yes:
        typer.confirm(f"Add {package} to {w.scope_path.name}? You confirm you will only analyse its source code, "
                      "verify in the sandbox, and disclose privately to its maintainers", abort=True)
    with ui.console.status(f"cloning {package}", spinner="dots"):
        path = disc.add_target(package, w.scope_path, (w.scope_path.parent / dest).resolve(), repo, ref=ref,
                               ecosystem="npm" if ecosystem.lower() == "npm" else "PyPI")
    name = path.name
    w.reload_scope().audit("target-added", name, source=str(path), ref=ref or "default branch")
    ui.console.print(f"[ok]✓[/] {name} → {path}")
    ui.console.print(ui.next_hint((f"vulnflow known {name}", "published CVEs"),
                                  (f"vulnflow brief {disc.norm(package)}", "hot files"),
                                  (f"vulnflow hunt {name}", "hunt")))


# =============================================================================== hunt
def _hunt(w: Workspace, target: str, tool_names: list[str], semgrep_config, sarif, known, show: int,
          known_check: bool = True, baseline_file: str = "auto", diff_base: str = "", fail_on: str = "none") -> None:
    from . import baseline as bl
    root = w.root(target, "hunt")
    published = json.loads(Path(known).read_text()) if known else None
    if fail_on != "none" and fail_on not in {s.value for s in Severity}:
        raise click.BadParameter(f"--fail-on must be none or one of {', '.join(s.value for s in Severity)}")
    base = None
    if baseline_file != "none":
        bpath = bl.default_path(root) if baseline_file == "auto" else Path(baseline_file)
        if bpath.is_file():
            base = bl.load(bpath)
        elif baseline_file != "auto":
            raise click.BadParameter(f"baseline file not found: {bpath}")
    changed = None
    if diff_base:
        try:
            changed = bl.changed_lines(root, diff_base)
        except RuntimeError as exc:
            raise click.UsageError(f"--diff-base {diff_base}: {exc}") from exc
    known_check = known_check and not installer.offline()
    if ui.animated():
        ui.banner(f"hunt {target}")
        board = ui.Board(tool_names, target)
        with ui.live_board(board):
            res = hunt_engine.run(target, root, w.home, w.store, tool_names, board, semgrep_config, sarif, published,
                                  known_check=known_check)
    else:
        print(f"hunting {target} with {', '.join(tool_names)}")
        res = hunt_engine.run(target, root, w.home, w.store, tool_names, ui.PlainEvents(), semgrep_config, sarif,
                              published, known_check=known_check)
    flt = bl.apply(res.findings, root, base, changed)
    w.store.upsert_findings(res.findings)                       # persist Finding.suppressed
    w.scope.audit("hunt-done", target, run=res.run_id, **res.funnel)
    ui.console.print(ui.funnel(res))
    if base is not None or changed is not None or flt.inline:
        scope_note = f" (changed since {diff_base})" if diff_base else ""
        ui.console.print(ui.Text(f"queue{scope_note}: {flt.summary()}"
                                 + (f" · baseline {base.path}" if base is not None else ""), style="dim"))
    for f in flt.no_reason[:5]:
        ui.console.print(ui.Text(f"  ! inline suppression without a reason: {f.location.path}:{f.location.start_line}",
                                 style="warn"))
    open_ = [f for f in res.findings if f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE)
             and f.category != "dependency" and not f.suppressed]
    queue = [f for f in open_ if triage.in_queue(f)]
    ui.console.print(ui.findings_table(queue, show, title=f"top {min(show, len(queue))} of {len(queue)} open code findings"))
    if len(queue) < len(open_):
        ui.console.print(ui.Text(f"{len(open_) - len(queue)} low-priority findings folded (priority < {triage.REVIEW_FLOOR}); "
                                 "`vulnflow findings --all` lists them", style="dim"))
    if res.matches:
        ui.console.print(ui.matches_table(res.matches, {f.id: f for f in res.findings}))
    elif res.known is not None:
        ui.console.print(ui.Text(f"re-check: no finding matches the {len(res.known.advisories)} published advisories "
                                 f"of {target} (OSV.dev + GitHub, checked just now)", style="dim"))
    ui.console.print(ui.next_hint((f"vulnflow explore {target}", "investigate interactively"),
                                  ("vulnflow show <id>", "one finding"), (f"vulnflow known {target}", "published CVEs")))
    if fail_on != "none":
        limit = Severity(fail_on).rank
        failing = [f for f in res.findings if not f.suppressed and f.severity.rank >= limit
                   and f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE)]
        if failing:
            ui.console.print(ui.Text(f"{len(failing)} reported finding(s) at or above {fail_on}: failing (--fail-on)",
                                     style="bad"))
            raise typer.Exit(1)


@app.command()
def hunt(ctx: typer.Context, target: str,
         tools: str = typer.Option("", "--tools", "-t", show_default=False,
                                   help="comma-separated analysers (default: " + ",".join(hunt_engine.DEFAULT_TOOLS)
                                        + " + plugins with default: true)"),
         semgrep_config: Optional[List[str]] = typer.Option(None, help="extra Semgrep configs, e.g. p/python"),
         sarif: Optional[List[str]] = typer.Option(None, help="import extra SARIF files"),
         known: Optional[str] = typer.Option(None, help="JSON list of published OSV records of the target"),
         offline: bool = typer.Option(False, help="skip analysers and checks that need the network"),
         no_known: bool = typer.Option(False, "--no-known", help="skip the published-CVE lookup and final re-check"),
         explore: bool = typer.Option(False, "--explore", "-e", help="open the explorer when done"),
         prove: bool = typer.Option(False, "--prove", help="then run experiments in the sandbox (Docker, a few minutes; see `vulnflow prove`)"),
         baseline_file: str = typer.Option("auto", "--baseline", help="accepted findings to leave out: a file, 'auto' "
                                           "(.vulnflow-baseline.json in the target, if present) or 'none'"),
         diff_base: str = typer.Option("", "--diff-base", help="git ref: report only findings in code changed since "
                                       "its merge base (e.g. origin/main in a pull request)"),
         fail_on: str = typer.Option("none", "--fail-on", help="exit 1 if a reported finding has this severity or "
                                     "higher: none | info | low | medium | high | critical"),
         show: int = typer.Option(15, help="findings to list")):
    """Run every analyser + the code map, merge into unique categorised findings, rank them."""
    w = ws(ctx)
    names = [t.strip() for t in tools.split(",") if t.strip()] or hunt_engine.default_tools()
    if prove and "prove" not in names:
        names.append("prove")
    if offline:
        names = [n for n in names if n not in ("osv-scanner", "sca", "sonarqube")]
    _hunt(w, target, names, semgrep_config or [], sarif or [], known, show, known_check=not (offline or no_known),
          baseline_file=baseline_file, diff_base=diff_base, fail_on=fail_on)
    if explore and ui.animated():
        from . import explore as ex
        ex.run(w, target)


@app.command(hidden=True)
def scan(ctx: typer.Context, target: str, tools: str = typer.Option("semgrep,bandit,sca", "--tools"),
         semgrep_config: Optional[List[str]] = typer.Option(None), sarif: Optional[List[str]] = typer.Option(None),
         known: Optional[str] = typer.Option(None), offline: bool = typer.Option(False)):
    """v0.1 compatibility: `hunt` with the original default tool set."""
    names = [t for t in tools.split(",") if t and not (offline and t in ("sca", "osv-scanner"))]
    _hunt(ws(ctx), target, names, semgrep_config or [], sarif or [], known, 15, known_check=not offline)


@app.command("ai-triage")
def ai_triage(ctx: typer.Context, target: str = typer.Argument(..., help="in-scope target (run `hunt` first)"),
              ids: Optional[List[str]] = typer.Option(None, "--id", help="finding id (repeatable); default: top open ones"),
              limit: int = typer.Option(5, "--limit", "-n", help="how many top open code findings"),
              effort: str = typer.Option("high", help="low | medium | high | xhigh | max"),
              dry_run: bool = typer.Option(False, "--dry-run", help="show what would be sent; send nothing"),
              show_payload: bool = typer.Option(False, "--show-payload", help="with --dry-run: print the code too"),
              yes: bool = typer.Option(False, "--yes", "-y", help="send without the confirmation prompt")):
    """OPT-IN: ask Claude for a second opinion on findings. Sends code snippets to Anthropic's API."""
    from rich import box
    from rich.table import Table
    from . import ai
    w = ws(ctx)
    root = w.root(target, "ai-triage")
    fs = w.store.findings(target)
    if ids:
        chosen = [f for f in fs if any(f.id.startswith(i) for i in ids)]
    else:
        chosen = [f for f in fs if f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE)
                  and f.category not in ("dependency", "secret", "config")][:limit]
    if not chosen:
        ui.console.print(f"no matching open findings for {target}")
        raise typer.Exit(0)
    reqs = [ai.build_request(f, root) for f in chosen]
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", title="what would be sent to Anthropic's API", title_justify="left")
    for c in ("finding", "location", "code sent", "size", "redacted"):
        t.add_column(c, overflow="fold")
    for f, r in zip(chosen, reqs):
        sent = "[dim]" + r.skipped + "[/]" if r.skipped else ", ".join(f"{s.file}:{s.start}-{s.end}" for s in r.snippets)
        t.add_row(f.id, f"{f.location.path}:{f.location.start_line}", sent, f"{r.chars / 1024:.1f} KB" if r.chars else "-",
                  str(r.redactions) if r.redactions else "-")
    ui.console.print(t)
    todo = [(f, r) for f, r in zip(chosen, reqs) if not r.skipped]
    kb = sum(r.chars for _, r in todo) / 1024
    ui.console.print(ui.Text(f"{len(todo)} request(s), {kb:.1f} KB of source code from {target}, model {ai.MODEL}. "
                             "Secret findings and secret-bearing files are never sent; credentials in snippets are "
                             "redacted. Nothing else from the workspace is included.", style="dim"))
    if dry_run:
        if show_payload:
            for f, r in todo:
                ui.console.rule(f"{f.id}")
                print(ai._prompt(f, r))
        ui.console.print("[ok]dry run[/]: nothing sent")
        return
    if not todo:
        raise typer.Exit(0)
    if installer.offline():
        raise typer.BadParameter("VULNFLOW_OFFLINE is set: AI triage needs the network")
    why = ai.available()
    if why:
        raise typer.BadParameter(why)
    if not yes:
        typer.confirm(f"Send these {len(todo)} snippet set(s) ({kb:.1f} KB of {target}'s code) to Anthropic's API? "
                      "The code leaves this machine", abort=True)
    import anthropic
    client = anthropic.Anthropic()
    w.scope.audit("ai-triage", target, findings=",".join(f.id for f, _ in todo), model=ai.MODEL,
                  kilobytes=round(kb, 1), redactions=sum(r.redactions for _, r in todo))
    out = []
    for f, r in todo:
        with ui.console.status(f"asking {ai.MODEL} about {f.id}", spinner="dots"):
            v = ai.triage_one(client, f, r, effort=effort)
        ai.apply(f, v)
        out.append((f, v))
    w.store.upsert_findings([f for f, _ in out])
    res = Table(box=box.SIMPLE_HEAD, header_style="dim", title="AI triage (advisory: you decide)", title_justify="left")
    for c in ("finding", "verdict", "conf", "summary"):
        res.add_column(c, overflow="fold")
    color = {"likely-true-positive": "bad", "likely-false-positive": "ok", "needs-review": "warn"}
    for f, v in out:
        if "error" in v:
            res.add_row(f.id, "[dim]error[/]", "", v["error"])
        else:
            res.add_row(f.id, f"[{color[v['verdict']]}]{v['verdict']}[/]", v["confidence"], v["summary"])
    ui.console.print(res)
    ui.console.print(ui.next_hint(("vulnflow show <id>", "full reasoning, preconditions, fix"),
                                  ("vulnflow triage <id> <status>", "record your own decision")))


@app.command()
def reach(ctx: typer.Context, target: str = typer.Argument(..., help="in-scope target (run `hunt` first)"),
          limit: int = typer.Option(60, "--limit", "-n", help="dependency advisories to assess, most severe first"),
          show_all: bool = typer.Option(False, "--all", help="also list advisories whose package is never imported"),
          as_json: bool = typer.Option(False, "--json")):
    """Dependency reachability: does the target call the functions each advisory's fix changed?"""
    from rich import box
    from rich.table import Table
    from . import reach as rc
    w = ws(ctx)
    root = w.root(target, "reach")
    if installer.offline():
        raise typer.BadParameter("reachability reads advisories and fix commits from OSV.dev / GitHub: unset "
                                 "VULNFLOW_OFFLINE")
    fs = w.store.findings(target)
    deps = [f for f in fs if f.category == "dependency" and f.package]
    if not deps:
        ui.console.print(f"no dependency findings stored for {target}: run `vulnflow hunt {target}` first")
        raise typer.Exit(0)
    with ui.console.status(f"reading fix commits of {min(limit, len(deps))} advisories", spinner="dots"):
        verdicts = rc.annotate(deps, root, limit=limit)
    w.store.upsert_findings(triage.rank(deps, root))
    w.scope.audit("reach", target, assessed=len(verdicts))
    rows = [(f, verdicts[f.id]) for f in deps if f.id in verdicts]
    if as_json:
        print(json.dumps([{"id": f.id, "package": f.package, "advisory": f.rule_id, **r.to_dict()} for f, r in rows],
                         indent=2))
        return
    order = {"called": 0, "imported": 1, "unknown": 2, "not-imported": 3}
    rows.sort(key=lambda fr: (order.get(fr[1].status, 9), -fr[0].severity.rank, fr[0].package))
    style = {"called": "bad", "imported": "warn", "not-imported": "dim", "unknown": "dim"}
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", title=f"dependency reachability · {target}", title_justify="left")
    for c in ("verdict", "package", "advisory", "sev", "evidence"):
        t.add_column(c, overflow="fold", max_width=None if c == "evidence" else 26)
    hidden = 0
    for f, r in rows:
        if r.status == "not-imported" and not show_all:
            hidden += 1
            continue
        ev = (", ".join(f"{s['file']}:{s['line']} {s['call']}" for s in r.sites[:3]) if r.sites else r.note)
        t.add_row(f"[{style[r.status]}]{r.status}[/]", f.package, f.rule_id, f.severity.value, ev[:160])
    ui.console.print(t)
    c = {k: sum(r.status == k for _, r in rows) for k in order}
    ui.console.print(ui.Text(f"{c['called']} called · {c['imported']} imported only · {c['not-imported']} never imported"
                             f"{' (hidden: --all)' if hidden else ''} · {c['unknown']} unknown.  Upgrade all of them; "
                             "start with 'called'. Matching is by name: dynamic calls and re-exports are not followed.",
                             style="dim"))


@app.command()
def variants(ctx: typer.Context, target: str = typer.Argument(..., help="in-scope target whose published fixes are mined"),
             on: Optional[List[str]] = typer.Option(None, "--on", help="also search these in-scope targets (repeatable)"),
             from_fix: Optional[List[str]] = typer.Option(None, "--from-fix",
                                                          help="mine this fix commit URL instead (any public project)"),
             cwe: Optional[List[str]] = typer.Option(None, "--cwe", help="CWE of --from-fix fixes"),
             advisory: Optional[str] = typer.Option(None, "--advisory", "-a", help="only this advisory's fixes"),
             rules_out: Optional[Path] = typer.Option(None, "--rules", help="where to write the Semgrep rules"),
             show: int = typer.Option(20, help="matches to list")):
    """Turn published security fixes into Semgrep rules and search for siblings / incomplete fixes."""
    from . import fixes, variants as vr
    w = ws(ctx)
    if installer.offline():
        raise click.UsageError("VULNFLOW_OFFLINE is set; mining fixes needs GitHub")
    root = w.root(target, "variants")
    with ui.console.status("reading the fix commits", spinner="dots"):
        if from_fix:
            rules = []
            for url in from_fix:
                c = fixes.commit_from_url(url)
                if not c:
                    raise click.UsageError(f"not a readable GitHub commit URL: {url}")
                rules += vr.mine(c, f"fix {c.repo}@{c.sha[:10]}", list(cwe or []), url)
        else:
            rep = kn.lookup(target, root)
            if advisory:
                rep.advisories = [a for a in rep.advisories if advisory in a.ids()]
            rules = vr.rules_for_report(rep)
    if not rules:
        ui.console.print("[warn]no rule[/]: the fixes change no Python call VulnFlow can generalise (or there are no "
                         "fix commits). Try --from-fix with a commit URL.")
        raise typer.Exit(1)
    path = vr.write_rules(rules, rules_out or (w.home / "variants" / f"{target}.yml"))
    ui.console.print(f"[ok]✓[/] {len(rules)} rules from {len({r.advisory for r in rules})} fixes → {path}")
    for r in rules:
        ui.console.print(f"  [id]{r.advisory:18}[/] [accent]{r.call}[/] [dim]not near {', '.join(g.split('(')[0].split('.')[-1] for g in r.guards) or '—'}"
                         f"  (from {r.origin})[/]")
    import tempfile
    for t in [target, *(on or [])]:
        troot = w.root(t, "variants-search")
        with tempfile.TemporaryDirectory() as tmp, ui.console.status(f"searching {t}", spinner="dots"):
            res = vr.VariantsAdapter(path).run(t, troot, Path(tmp))
        w.scope.audit("variants", t, rules=str(path), matches=len(res.findings))
        ui.console.print(ui.findings_table(res.findings, show, title=f"{t}: {len(res.findings)} call sites shaped like fixed code"))
    ui.console.print(ui.next_hint((f"vulnflow hunt {target}", "variants run inside hunt too, merged and ranked hot"),
                                  (f"semgrep --config {path} DIR", "reuse the rules anywhere")))


@app.command("certain")
def certain_cmd(ctx: typer.Context, target: str = typer.Argument(..., help="in-scope target"),
                replay: bool = typer.Option(True, "--replay/--no-replay", help="run every witness in the no-network sandbox"),
                budget: float = typer.Option(4.0, "--budget", help="seconds per function"),
                total: float = typer.Option(300.0, "--total", help="seconds for the whole project"),
                show: int = typer.Option(20, help="findings to list"),
                as_json: bool = typer.Option(False, "--json")):
    """Proven findings only: each comes with an input that passes every check and reaches the sink (Z3)."""
    from . import certain
    from .certain import replay as rp
    w = ws(ctx)
    if not certain.available():
        raise click.UsageError("certain mode needs z3-solver: pip install 'vulnflow[certain]'")
    root = w.root(target, "certain")
    stats: dict = {}
    with ui.console.status(f"symbolic execution of {target}", spinner="dots"):
        fs = certain.scan(target, root, budget_s=budget, stats=stats, total_s=total)
    counts = {}
    if replay and fs:
        with ui.console.status(f"replaying {len(fs)} witnesses in the sandbox", spinner="dots"):
            counts = rp.confirm(root, fs)
    for f in fs:
        w.store.save(f)
    w.scope.audit("certain", target, findings=len(fs), **counts)
    if as_json:
        print(json.dumps({"findings": [f.to_dict() for f in fs], "stats": {k: v for k, v in stats.items() if k != "stops"},
                          "replay": counts}, indent=2))
        return
    ui.console.print(ui.findings_table(fs, show, title=f"{target}: {len(fs)} proven findings"))
    ui.console.print(ui.Text(f"{stats.get('functions', 0)} functions, {stats.get('solver_calls', 0)} solver calls, "
                             f"{stats.get('stopped', 0)} paths stopped at unmodelled checks, {stats.get('seconds', 0)} s"
                             + (f" · replay: {counts['confirmed']} confirmed, {counts['held']} held, "
                                f"{counts['inconclusive']} inconclusive" if counts else ""), style="dim"))
    if fs:
        ui.console.print(ui.next_hint((f"vulnflow show {fs[0].id}", "witness, path conditions and assumptions"),
                                      (f"vulnflow hunt {target} -t certain", "merge with the other analysers, ranked")))


def _verdict_table(verdicts, title: str):
    from rich import box
    from rich.table import Table
    t = Table(box=box.SIMPLE_HEAD, title=title, title_justify="left", expand=True)
    for col, kw in (("advisory", {"style": "id", "no_wrap": True}), ("fix", {"no_wrap": True}), ("verdict", {"no_wrap": True}),
                    ("evidence", {"ratio": 1})):
        t.add_column(col, **kw)
    style = {"bypass": "bold red", "bypass-param": "yellow", "holds": "green", "unmodelled": "dim", "no-python": "dim",
             "unreadable": "warn"}
    for v in verdicts:
        ev = v.note
        if v.after:
            a = v.after[0]
            wit = ", ".join(f"{k.split(':', 1)[-1]}={val!r}" for k, val in a["witness"].items())
            ev += f" · {a['file']}:{a['line']} in {a['function']} with {wit}"
        if v.learned:
            ev += " · the fix adds " + ", ".join(v.learned[:3])
        t.add_row(v.advisory or "—", f"{v.repo}@{v.sha[:8]}", ui.Text(v.status, style=style.get(v.status, "")), ev)
    return t


@app.command()
def fixcheck(ctx: typer.Context, urls: List[str] = typer.Argument(..., help="GitHub fix commit URLs"),
             cwe: Optional[List[str]] = typer.Option(None, "--cwe", help="CWE the fix is for (limits the check to its class)"),
             total: float = typer.Option(120.0, "--total", help="seconds per fix"),
             as_json: bool = typer.Option(False, "--json")):
    """Is a security fix complete? Certain mode on the code before and after it: bypass witness, holds, or unmodelled."""
    from . import fixcheck as fx
    if installer.offline():
        raise click.UsageError("VULNFLOW_OFFLINE is set; the fix is read from GitHub")
    out = []
    for url in urls:
        with ui.console.status(f"checking {url}", spinner="dots"):
            out.append(fx.check(url, list(cwe or []), total_s=total))
    if as_json:
        print(json.dumps([v.to_dict() for v in out], indent=2))
        return
    ui.console.print(_verdict_table(out, "patch verification"))
    if any(v.status == "bypass" for v in out):
        ui.console.print(ui.Text("A bypass is a lead: check the witness by hand, then report privately through the "
                                 "project's security policy (vulnflow case open). Never open a public issue.", style="warn"))


@app.command()
def watch(ctx: typer.Context,
          feed: bool = typer.Option(False, "--feed", help="every new GitHub-reviewed PyPI advisory, not only in-scope targets"),
          days: int = typer.Option(14, "--days", help="advisories published in the last N days"),
          cls: Optional[List[str]] = typer.Option(None, "--class", "-c", help="bug classes (default: all)"),
          limit: int = typer.Option(25, "--limit", "-n", help="fixes to check per run"),
          every_fix: bool = typer.Option(False, "--all", help="re-check fixes already checked in earlier runs"),
          as_json: bool = typer.Option(False, "--json")):
    """New advisories → verify each fix: proven bypasses (incomplete fixes) first. Run it daily (cron)."""
    from datetime import timedelta
    from . import discover as dc
    from . import fixcheck as fx
    w = ws(ctx)
    if installer.offline():
        raise click.UsageError("VULNFLOW_OFFLINE is set; watch reads advisories from GitHub / OSV.dev")
    since = (date.today() - timedelta(days=days)).isoformat()
    wanted = set().union(*(dc.CLASSES[c] for c in cls)) if cls else None
    items: list[dict] = []
    with ui.console.status("reading new advisories", spinner="dots"):
        if feed:
            items = fx.feed(since, cwes=wanted)
        else:
            for t in (w.scope.targets if w.scope_path.exists() else []):
                rep = kn.lookup(t, w.root(t, "watch"))
                for a in rep.advisories:
                    if a.published >= since and (not wanted or set(a.cwes) & wanted):
                        items.append({"id": a.cve or a.id, "cwes": a.cwes, "fixes": a.fixes, "published": a.published,
                                      "packages": [t]})
    seen_path = w.home / "watch" / "checked.json"
    seen = set() if every_fix else fx.load_seen(seen_path)
    jobs = [(a, u) for a in items for u in a["fixes"][:3] if "/commit/" in u and u not in seen][:limit]
    verdicts = []
    for i, (a, url) in enumerate(jobs, 1):
        with ui.console.status(f"[{i}/{len(jobs)}] {a['id']}: verifying {url}", spinner="dots"):
            verdicts.append(fx.check(url, a["cwes"], a["id"]))
        seen.add(url)
        fx.save_seen(seen_path, seen | fx.load_seen(seen_path))
    order = {"bypass": 0, "bypass-param": 1, "holds": 2, "unmodelled": 3}
    verdicts.sort(key=lambda v: (order.get(v.status, 3), not v.before))
    report = w.home / "watch" / f"{date.today().isoformat()}.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps({"since": since, "feed": feed, "advisories": len(items),
                                  "verdicts": [v.to_dict() for v in verdicts]}, indent=1))
    try:
        if w.scope_path.exists():
            w.scope.audit("watch", "feed" if feed else "scope", advisories=len(items), fixes=len(verdicts),
                          bypass=sum(v.status == "bypass" for v in verdicts))
    except ScopeError:
        if not feed:
            raise
    if as_json:
        print(report.read_text())
        return
    ui.console.print(f"[bold]{len(items)}[/] advisories since {since}, {len(jobs)} new fixes checked → {report}")
    if verdicts:
        ui.console.print(_verdict_table(verdicts, "fix verification (bypass = witness against the fixed code)"))
    if any(v.status == "bypass" for v in verdicts):
        ui.console.print(ui.next_hint(("vulnflow targets add PKG", "bring the project into scope"),
                                      ("vulnflow certain PKG", "re-prove on the release and replay the witness in the sandbox")))



@app.command()
def explore(ctx: typer.Context, target: Optional[str] = typer.Argument(None)):
    """Full-screen explorer: flows, sinks, sources, entry points, dependencies, secrets -- act on a finding."""
    w = ws(ctx)
    if not target:
        known = w.store.targets()
        if len(known) != 1:
            raise click.UsageError(f"which target? hunted so far: {', '.join(known) or 'none'}")
        target = known[0]
    if not w.store.findings(target):
        raise click.UsageError(f"no findings for {target}; run `vulnflow hunt {target}` first")
    from . import explore as ex
    ex.run(w, target)


# =============================================================================== triage
def _class(name: str) -> set:
    from .discover import CLASSES
    if name not in CLASSES:
        raise click.UsageError(f"unknown class {name!r} (choose: {', '.join(CLASSES)})")
    return CLASSES[name]


@app.command()
def findings(ctx: typer.Context, target: Optional[str] = typer.Argument(None),
             all_: bool = typer.Option(False, "--all", help="include known, false positives, suppressed (baseline, inline, unchanged) "
                                       "and low-priority findings folded below the review floor"),
             category: Optional[str] = typer.Option(None, "--category", "-c", help="sink, source, entrypoint, ..."),
             flows: bool = typer.Option(False, "--flows", help="only findings with a source-to-sink flow"),
             cwe: Optional[str] = typer.Option(None, "--cwe", help="e.g. CWE-22"),
             bug_class: Optional[str] = typer.Option(None, "--class", help="bug class, e.g. ssrf (see `discover`)"),
             tool: Optional[str] = typer.Option(None, "--tool", help="only findings this analyser reported"),
             ids: bool = typer.Option(False, "--ids", help="print ids only (for scripts)"),
             as_json: bool = typer.Option(False, "--json", help="machine-readable, schema vulnflow-findings/1 "
                                          "(vulnflow/schemas/findings.schema.json)"),
             limit: int = typer.Option(0, "--limit", "-n")):
    """List the triage queue."""
    fs = ws(ctx).store.findings(target)
    rows = [f for f in fs if (all_ or (f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE) and not f.suppressed
                                        and (as_json or ids or triage.in_queue(f))))
            and (not category or f.category == category) and (not flows or f.flow)
            and (not cwe or cwe.upper() in f.cwe) and (not bug_class or bool(_class(bug_class) & set(f.cwe))) and (not tool or tool in f.tools)]
    if ids:
        print("\n".join(f.id for f in rows[:limit or None]))
        return
    if as_json:
        from . import __version__
        rows = sorted(rows, key=lambda f: -f.priority)[:limit or None]
        print(json.dumps({"schema": "vulnflow-findings/1", "tool": f"vulnflow {__version__}", "target": target,
                          "findings": [f.to_dict() for f in rows]}, indent=2))
        return
    ui.console.print(ui.findings_table(rows, limit or None))
    hidden = len(fs) - len(rows)
    if hidden:
        folded = sum(1 for f in fs if not triage.in_queue(f))
        ui.console.print(f"[dim]({hidden} hidden by filters, {folded} of them low-priority (priority < {triage.REVIEW_FLOOR}); "
                         "--all shows known, false-positive, suppressed and low-priority findings)[/]")


@app.command()
def show(ctx: typer.Context, id: str, as_json: bool = typer.Option(False, "--json")):
    """One finding: data flow, code, why it ranks where it does, and the next step."""
    w = ws(ctx)
    f = _get(w, id)
    if as_json:
        print(json.dumps(f.to_dict(), indent=2))
        return
    root = Path(w.scope.targets[f.target].source) if f.target in w.scope.targets else None
    ui.console.print(ui.Panel(ui.finding_detail(f, root, triage.explain(f, root) if root else None,
                                                w.store.verifications(f.id), w.next_step(f)),
                              border_style="muted", padding=(1, 2)))


def _get(w: Workspace, id: str):
    """Accept full ids or unique prefixes (tables show 10 characters)."""
    try:
        return w.store.get(id)
    except KeyError:
        hits = [f for f in w.store.findings() if f.id.startswith(id)]
        if len(hits) == 1:
            return hits[0]
        raise KeyError(f"unknown finding {id}" if not hits else f"ambiguous id prefix {id}") from None


@app.command("triage")
def triage_cmd(ctx: typer.Context, id: str, status: str = typer.Argument(..., help="confirmed | false_positive | new")):
    """Set the triage status of a finding."""
    w = ws(ctx)
    f = w.set_status(_get(w, id), status)
    ui.console.print(f"{f.id} → ", ui.status(f.status.value))


# =============================================================================== prove
@app.command()
def poc(ctx: typer.Context, id: str):
    """Generate a canary PoC skeleton for review."""
    w = ws(ctx)
    path = w.poc(_get(w, id))
    ui.console.print(f"[ok]✓[/] PoC written to {path}\n[dim]review it, then:[/] [key]vulnflow verify {id}[/]")


@app.command("verify")
def verify_cmd(ctx: typer.Context, id: str, poc: Optional[Path] = typer.Option(None), runs: int = typer.Option(3),
               against: str = typer.Option("", help="another in-scope target (e.g. the fixed release)")):
    """Run the PoC N times in the hardened sandbox (no network, read-only, non-root)."""
    w = ws(ctx)
    f = _get(w, id)
    with ui.console.status(f"sandbox: building image and running the PoC {runs}× ", spinner="dots"):
        v, image = w.verify(f, poc, runs, against)
    ui.console.print(ui.Text(v.evidence, style="dim"))
    ui.console.print(f"[{'ok' if v.reproduced else 'warn'}]{'REPRODUCED' if v.reproduced else 'NOT reproduced'}[/] "
                     f"{v.successes}/{v.runs} on {image}")


@app.command()
def fuzz(ctx: typer.Context, target: str,
         seconds: int = typer.Option(300, "--time", "-T", help="seconds per harness"),
         only: Optional[List[str]] = typer.Option(None, "--only", help="fuzz only these functions/classes"),
         limit: int = typer.Option(4, "--limit", "-n", help="number of harnesses"),
         list_: bool = typer.Option(False, "--list", help="only show what would be fuzzed"),
         reproduce_: Optional[str] = typer.Option(None, "--reproduce", help="replay one artifact and show its trace")):
    """Coverage-guided fuzzing (Atheris) of the library's parsers inside the no-network sandbox."""
    from . import fuzz as fz, triage
    w = ws(ctx)
    root = w.root(target, "fuzz")
    if list_:
        for t in fz.find_targets(root, limit=limit):
            ui.console.print(f"  [bold]{t.name}[/] [dim]{t.kind}, {t.arg} input"
                             f"{', methods ' + ', '.join(t.methods) if t.methods else ''}"
                             f"{', extract → ' + t.extract if t.extract else ''}  ({t.file}:{t.line})[/]")
        return
    from .sandbox import docker_available
    if not docker_available():
        raise click.UsageError("fuzzing runs in the Docker sandbox: Docker is required")
    if reproduce_:
        workdir = w.home / "fuzz" / target
        harness = next((h.name for h in (workdir / "harness").glob("fuzz_*.py")
                        if reproduce_.startswith(h.stem)), None)
        if not harness:
            raise click.UsageError(f"no harness for {reproduce_} in {workdir / 'harness'}")
        print(fz.reproduce(fz.fuzz_image(target, root), workdir, harness, reproduce_)[-6000:])
        return
    w.scope.audit("fuzz-start", target, seconds=seconds, limit=limit)
    rep = fz.fuzz(target, root, w.home, seconds, list(only or []), limit,
                  progress=lambda m: ui.console.print(f"  {m}"))
    merged = triage.rank(normalize.normalise(rep.findings), root) if rep.findings else []
    if merged:
        w.store.upsert_findings(merged)
    w.scope.audit("fuzz-done", target, findings=len(merged), runs=len(rep.runs),
                  execs=sum(r["execs"] for r in rep.runs))
    if merged:
        ui.console.print(ui.findings_table(merged, 20, title=f"{len(merged)} fuzzing findings (reproducers in {rep.workdir}/out)"))
    else:
        ui.console.print(f"[ok]no crash, hang, memory blow-up or path escape[/] in "
                         f"{sum(r['execs'] for r in rep.runs):,} inputs. Longer runs (--time) find more.")
    ui.console.print(ui.next_hint((f"vulnflow findings {target}", "the queue"),
                                  (f"{rep.workdir}/harness", "harnesses: edit and re-run")))


@app.command("prove")
def prove_cmd(ctx: typer.Context, target: str = typer.Argument(..., help="in-scope target (run `hunt` first)"),
              seconds: int = typer.Option(150, "--time", "-T", help="time budget for all experiments"),
              top: int = typer.Option(150, help="experiment on the functions of this many best-ranked findings"),
              only: Optional[List[str]] = typer.Option(None, "--only", help="oracles or sinks: path, redirect, ssrf, html, quote, eval, load, archive, slow, regex, "
                                                                                 "command, sql, net, template, code"),
              show: int = typer.Option(20, help="results to list")):
    """Experiments in the sandbox: does a check let a variant of a bad input through, does input reach a sink, is a parser super-linear?"""
    from .prove import evidence
    from .sandbox import docker_available
    w = ws(ctx)
    root = w.root(target, "prove")
    if not docker_available():
        raise click.UsageError("the experiments run the target's functions in the Docker sandbox: Docker is required")
    found = [f for f in w.store.findings(target) if f.tool != "prove"]
    if not found:
        ui.console.print(f"[warn]no findings for {target}[/]: experiments then cover only checks, regexes and parsers. Run `vulnflow hunt {target}` first for better aim.")
    w.scope.audit("prove-start", target, seconds=seconds, top=top, only=list(only or []))
    with ui.console.status("sandbox: experiments on the target's functions (no network, read-only, non-root)", spinner="dots"):
        results, ranked = evidence.prove_findings(target, root, found, seconds, top, set(only or []) or None)
    out = w.home / "prove" / f"{target}.json"
    evidence.save(results, out)
    w.store.upsert_findings(ranked)
    proven = sorted((r for r in results if r.proven), key=lambda r: -evidence.ORDER[r.verdict])
    w.scope.audit("prove-done", target, experiments=len(results), proven=len(proven))
    ui.console.print(ui.proof_table(proven[:show], len(results), sum(r.verdict == "held" for r in results)))
    ui.console.print(ui.next_hint((f"vulnflow findings {target}", "the queue, re-ranked with the evidence"), ("vulnflow show <id>", "the experiment and its input"),
                                  (str(out), "every result")))


@app.command()
def selftest(ctx: typer.Context, target: str):
    """Prove the sandbox isolation inside the target image."""
    w = ws(ctx)
    image = w.image(target, w.root(target, "sandbox-selftest"))
    r = verify.selftest(image)
    print(r.stdout.strip() or r.stderr)
    w.scope.audit("sandbox-selftest", target, ok=r.exit_code == 0)
    raise typer.Exit(r.exit_code)


# =============================================================================== disclose
@app.command("advisory")
def advisory_cmd(ctx: typer.Context, ids: List[str], vector: Optional[str] = typer.Option(None),
                 fixed: Optional[str] = typer.Option(None), unverified: bool = typer.Option(False)):
    """OSV JSON + Markdown advisory with CVSS 3.1 (verified findings only, unless --unverified)."""
    w = ws(ctx)
    with ui.console.status("re-checking OSV.dev and GitHub: is it already published?", spinner="dots"):
        r = w.advisory([_get(w, i) for i in ids], vector, fixed, unverified)
    for warn in r.get("warnings", []):
        ui.console.print(f"[warn]![/] {warn}")
    ui.console.print(f"[ok]✓[/] {r['id']}: CVSS {r['cvss']['base_score']} {r['cvss']['severity']} -- OSV schema valid\n"
                     f"  {r['json']}\n  {r['md']}")


@app.command()
def case(ctx: typer.Context, action: str = typer.Argument(..., help="open | move | status | draft"),
         ref: Optional[str] = typer.Argument(None), state: Optional[str] = typer.Argument(None),
         note: Optional[str] = typer.Option(None), cve: Optional[str] = typer.Option(None),
         on: Optional[str] = typer.Option(None, help="date override YYYY-MM-DD")):
    """Coordinated-disclosure tracker (90-day embargo, state machine, drafted -- never sent -- e-mail)."""
    w = ws(ctx)
    if action == "open":
        c = w.open_case(ref)
        ui.console.print(f"opened {c['id']}; contacts:")
        for x in c["contacts"]:
            ui.console.print(f"  [{x['rank']}] {x['kind']:5} {x['value']}  ({x['source']})")
    elif action == "move":
        c = w.move_case(ref, state, note or "", date.fromisoformat(on) if on else None, cve)
        ui.console.print(f"{c['id']}: {c['state']} (deadline {c['deadline']})")
    elif action == "draft":
        path, to = w.draft(ref)
        ui.console.print(f"draft written to {path} -- VulnFlow never sends it; send it yourself to {to}")
    elif action == "status":
        today = date.fromisoformat(on) if on else None
        for c in w.store.cases():
            s = disclosure.status(c, today)
            print(f"{s['id']:30} {s['state']:14} deadline={s['deadline']} days_left={s['days_left']} {s['reminder']}")
    else:
        raise click.BadParameter("action must be open, move, status or draft")


baseline_app = typer.Typer(help="Accepted findings: later hunts report only what is not in the baseline.",
                           no_args_is_help=True)
app.add_typer(baseline_app, name="baseline")


@baseline_app.command("create")
def baseline_create(ctx: typer.Context, target: str = typer.Argument(..., help="in-scope target (run `hunt` first)"),
                    output: Optional[str] = typer.Option(None, "-o", "--output",
                                                         help="default: .vulnflow-baseline.json in the target"),
                    reason: str = typer.Option("", "--reason", help="why these findings are accepted (kept per entry)"),
                    update: bool = typer.Option(False, "--update", help="add to an existing baseline, keep its reasons")):
    """Accept every open finding of the last hunt: commit the file, and CI reports only new findings."""
    from . import baseline as bl
    w = ws(ctx)
    root = w.root(target, "baseline")
    path = Path(output) if output else bl.default_path(root)
    if path.exists() and not update:
        raise click.UsageError(f"{path} exists: pass --update to add to it")
    fs = [f for f in w.store.findings(target) if f.status != TriageStatus.FALSE_POSITIVE and not f.suppressed.startswith("inline")]
    if not fs:
        raise click.UsageError(f"no findings for {target}: run `vulnflow hunt {target}` first")
    keep = bl.load(path) if path.exists() else None
    b = bl.write(path, fs, root, reason, keep)
    w.scope.audit("baseline", target, file=str(path), entries=len(b))
    added = len(b) - (len(keep) if keep else 0)
    ui.console.print(f"[ok]✓[/] {path}: {len(b)} accepted findings ({added} added). Commit it with the code; "
                     f"`vulnflow hunt {target}` now reports only findings that are not in it.")


@baseline_app.command("show")
def baseline_show(ctx: typer.Context, target: str = typer.Argument(..., help="in-scope target"),
                  file: Optional[str] = typer.Option(None, "--file", help="default: .vulnflow-baseline.json in the target")):
    """How many baseline entries the last hunt still produced, and which ones are stale (fixed or moved)."""
    from . import baseline as bl
    w = ws(ctx)
    root = w.root(target, "baseline")
    path = Path(file) if file else bl.default_path(root)
    if not path.is_file():
        raise click.UsageError(f"no baseline at {path}: create one with `vulnflow baseline create {target}`")
    b = bl.load(path)
    cache: dict = {}
    seen = {bl.stable_key(f, root, cache) for f in w.store.findings(target)}
    stale = [e for k, e in b.entries.items() if k not in seen]
    ui.console.print(f"{path}: {len(b)} entries, {len(b) - len(stale)} still reported by the last hunt, {len(stale)} stale")
    for e in stale[:20]:
        ui.console.print(f"  [dim]stale[/] {e['path']}:{e['line']} {e['cwe']} {e['title']}")
    if stale:
        ui.console.print("[dim]stale entries are harmless; `baseline create --update` does not remove them -- "
                         "delete them from the file when you want a tidy baseline[/]")


@app.command()
def export(ctx: typer.Context, format: str = typer.Argument(..., help="sarif | defectdojo | github"),
           target: Optional[str] = typer.Option(None), output: str = typer.Option("vulnflow.sarif", "-o", "--output"),
           url: str = typer.Option("http://localhost:8080"), product: str = typer.Option("VulnFlow"),
           engagement: str = typer.Option("research"), all_: bool = typer.Option(False, "--all"),
           per_tool: bool = typer.Option(False, help="also upload each analyser's raw report natively"),
           fail_on: str = typer.Option("none", "--fail-on", help="github: the gate the summary reports against"),
           path_prefix: str = typer.Option("", "--path-prefix", help="github: the target's directory in the repository"),
           omit_suppressed: str = typer.Option("", "--omit-suppressed", help="sarif: leave out results suppressed "
                                               "for these reasons (inline,baseline,guarded); GitHub code scanning ignores "
                                               "SARIF suppressions")):
    """Hand findings to other tools (SARIF file, DefectDojo import, GitHub Actions annotations + job summary)."""
    from .exporters import defectdojo, sarif
    w = ws(ctx)
    fs = w.store.findings(target)
    if format == "github":
        from .exporters import github
        for line in github.annotations(fs, path_prefix):
            print(line)
        md = github.summary(fs, target or "all targets", path_prefix, fail_on,
                            run=github.last_run(w.home, target) if target else {})
        dest = os.environ.get("GITHUB_STEP_SUMMARY") if output == "vulnflow.sarif" else output
        if dest:
            with open(dest, "a", encoding="utf-8") as fh:
                fh.write(md)
        else:
            print(md)
        return
    if format not in ("sarif", "defectdojo"):
        raise click.BadParameter(f"unknown format {format!r}: sarif | defectdojo | github")
    if not all_:
        fs = [f for f in fs if f.status != TriageStatus.FALSE_POSITIVE]
    doc = sarif.to_sarif(fs, tuple(x.strip() for x in omit_suppressed.split(",") if x.strip()))
    if format == "sarif":
        Path(output).write_text(json.dumps(doc, indent=2))
        ui.console.print(f"{len(fs)} findings → {output}")
        return
    token = os.environ.get("DD_API_TOKEN") or sys.exit("set DD_API_TOKEN")
    if per_tool:
        runs = sorted((w.home / "runs").glob(f"{target}-*"), key=lambda p: p.stat().st_mtime)
        if not runs:
            sys.exit("no run found for --per-tool; run `vulnflow hunt` first")
        for tool, scan_type in defectdojo.NATIVE_SCAN_TYPES.items():
            raw = next(iter(runs[-1].glob(f"**/{tool}.raw")), None)
            if raw:
                res = defectdojo.import_scan(url, token, raw.read_text(), product, engagement,
                                             scan_type=scan_type, filename=f"{tool}.json")
                ui.console.print(f"  {tool:10} → DefectDojo '{scan_type}': test={res.get('test')}")
    res = defectdojo.import_scan(url, token, doc, product, engagement)
    w.scope.audit("export-defectdojo", target or "*", url=url, test=res.get("test"))
    ui.console.print(f"  vulnflow   → DefectDojo 'SARIF' (triaged, deduplicated): test={res.get('test')} "
                     f"engagement={res.get('engagement')}")


# =============================================================================== modules and console
modules_app = typer.Typer(help="Detector modules: search, inspect, self-test, run one on a target.", no_args_is_help=True)
app.add_typer(modules_app, name="modules")


@modules_app.command("list")
def modules_list(term: Optional[str] = typer.Argument(None, help="word in the name, title, CWE or reference")):
    """List (or search) the detector modules."""
    from . import console as con, modules
    dets = con.find(term or "")
    ui.console.print(ui.modules_table(dets))
    ui.console.print(f"[dim]{len(dets)} modules; your own go into {modules.USER_DIR}[/]")
    for path, err in modules.LOAD_ERRORS.items():
        ui.err.print(f"[warn]not loaded[/] {path}: {err}")


modules_app.command("search", hidden=True)(modules_list)


@modules_app.command("info")
def modules_info(name: str):
    """What a module looks for, with examples it reports and does not report."""
    from . import modules
    dets = modules.select([name])
    if not dets:
        raise LookupError(f"no module matches {name!r}")
    for d in dets:
        ui.console.print(ui.module_detail(d))


@modules_app.command("test")
def modules_test(names: Optional[List[str]] = typer.Argument(None)):
    """Run modules on their own good and bad examples."""
    from . import modules
    dets = modules.select(names)
    problems = modules.selftest(dets)
    for n, p in problems:
        ui.console.print(f"  [bad]✗[/] {n}: {p}")
    ui.console.print(f"[{'bad' if problems else 'ok'}]{len(dets) - len({n for n, _ in problems})}/{len(dets)} modules pass[/]")
    if problems:
        raise typer.Exit(1)


@modules_app.command("run")
def modules_run(ctx: typer.Context, target: str, patterns: Optional[List[str]] = typer.Argument(None, help="names, globs or words (default: all)"),
                limit: int = typer.Option(15, "--limit", "-n")):
    """Scan one in-scope target with selected modules."""
    from . import console as con
    fs = [f for f in con.run_modules(ws(ctx), target, patterns or []) if f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE)]
    ui.console.print(ui.findings_table(fs, limit))


@app.command("sweep")
def sweep(ctx: typer.Context, targets: Optional[List[str]] = typer.Argument(None, help="in-scope targets (default: all in scope.yml)"),
          module: Optional[List[str]] = typer.Option(None, "--module", "-m", help="module names, globs or words (repeatable)"),
          precise: bool = typer.Option(False, "--precise", help="only modules that often pointed at the CVE in the tuning cases"),
          per_target: int = typer.Option(5, "--per-target", help="at most this many findings of one target"),
          limit: int = typer.Option(30, "--limit", "-n"), as_json: bool = typer.Option(False, "--json")):
    """Run modules over several in-scope targets and show one queue: look for one kind of bug everywhere."""
    from . import console as con, modules
    from .modules import knowledge
    w = ws(ctx)
    names = [d.name for d in modules.select(module) if not precise or knowledge.precise(d.name)] if (module or precise) else []
    if (module or precise) and not names:
        raise LookupError("no module matches")
    todo = list(targets or w.scope.targets)
    for t in todo:
        w.root(t, "sweep")                          # refuse before anything runs
    rows = []
    for t in todo:
        try:
            fs = [f for f in con.run_modules(w, t, names) if f.status not in (TriageStatus.KNOWN, TriageStatus.FALSE_POSITIVE)]
        except OSError as exc:
            ui.err.print(f"[warn]{t}[/]: {exc}")
            continue
        if not as_json:
            ui.console.print(f"  [key]{t:28}[/] {len(fs)} findings")
        rows += fs[:per_target]
    rows.sort(key=lambda f: -f.priority)
    if as_json:
        print(json.dumps([f.to_dict() for f in rows[:limit]], indent=2))
        return
    ui.console.print(ui.findings_table(rows, limit, title=f"{len(todo)} targets, {len(names) or 'all'} modules"))
    for f in rows[:limit]:
        ui.console.print(f"  [id]{f.id[:10]}[/] {f.target}  [dim]{f.location.path}:{f.location.start_line}[/]", highlight=False)


@app.command("console")
def console_cmd(ctx: typer.Context, resource: Optional[Path] = typer.Option(None, "--resource", "-r", help="run these console commands first"),
                execute: Optional[str] = typer.Option(None, "--execute", "-x", help="run commands separated by ';' and exit")):
    """Interactive console: search modules, set a target, run, investigate."""
    from .console import Console
    w = ws(ctx)
    base = ["--scope", str(w.scope_path)]
    c = Console(w, lambda words: main(base + list(words)))
    c.banner()
    if resource and c.do_resource(str(resource)):
        raise typer.Exit(c.code)
    if execute:
        for line in execute.split(";"):
            if c.onecmd(line.strip()):
                break
        raise typer.Exit(c.code)
    if sys.stdin.isatty() or not resource:
        c.cmdloop()


# =============================================================================== benchmark
bench_app = typer.Typer(help="Benchmark: re-find published CVEs in the code before their fix (recall).",
                        no_args_is_help=True)
app.add_typer(bench_app, name="bench")


@bench_app.command("build")
def bench_build(n: int = typer.Option(40, "-n", help="number of advisories"),
                classes: Optional[List[str]] = typer.Option(None, "--class", "-c", help="bug classes (repeatable)"),
                seed: int = typer.Option(7), since: str = typer.Option("2019-01-01"),
                output: Path = typer.Option(None, "-o", help="dataset file (default bench/cases.json)")):
    """Sample advisories with a single Python fix commit (OSV.dev + GitHub) as ground truth."""
    from . import bench
    cases = bench.build(n, classes, seed, since, progress=lambda m: ui.console.print(f"  {m}"))
    path = bench.save_dataset(cases, output or bench.DATASET)
    ui.console.print(f"[ok]✓[/] {len(cases)} cases → {path}")


@bench_app.command("list")
def bench_list(dataset: Path = typer.Option(None, "--dataset", "-d")):
    """Show the benchmark cases."""
    from rich import box
    from rich.table import Table
    from . import bench
    cases = bench.load_dataset(dataset or bench.DATASET)
    t = Table(box=box.SIMPLE_HEAD, header_style="dim", pad_edge=False)
    for col in ("id", "class", "repo", "fixed files", "functions"):
        t.add_column(col)
    for c in cases:
        t.add_row(c["cve"] or c["id"], c["class"], c["repo"], ", ".join(c["files"])[:60],
                  ", ".join(f[0] for v in c["functions"].values() for f in v)[:50])
    ui.console.print(t)


@bench_app.command("run")
def bench_run(tools: str = typer.Option("modules,semgrep,bandit", "--tools", "-t",
                                        help="analysers besides the code map (codeql adds ~1 min per case)"),
              label: str = typer.Option("", "--label", "-l", help="name of this run, e.g. 'codemap-v4'"),
              limit: int = typer.Option(0, "-n", help="only the first N cases"),
              case: Optional[List[str]] = typer.Option(None, "--case", help="only these case ids/CVEs"),
              dataset: Path = typer.Option(None, "--dataset", "-d"),
              which: str = typer.Option("", "--set", "-s", help="tuning | heldout4 (sealed) | heldout3 | heldout2 | heldout | cases | dev (default: cases)"),
              keep: bool = typer.Option(False, help="keep the checkouts (faster re-runs, more disk)"),
              legacy_codemap: bool = typer.Option(False, help="use the 0.3 code map (before/after comparison)"),
              paired: bool = typer.Option(False, "--paired", help="also hunt the fixed revision: false positives left in "
                                          "the fixed functions, pair-correct rate (twice the time)")):
    """Check out each case before its fix, hunt it, and score whether the fixed code is found."""
    from . import bench
    if which and which not in bench.SETS:
        raise click.UsageError(f"--set must be one of {', '.join(bench.SETS)}")
    cases = bench.load_set(which) if which else bench.load_dataset(dataset or bench.DATASET)
    if case:
        cases = [c for c in cases if c["id"] in case or c["cve"] in case]
    if limit:
        cases = cases[:limit]
    names = [t.strip() for t in tools.split(",") if t.strip()]
    if legacy_codemap:
        os.environ["VULNFLOW_CODEMAP_LEGACY"] = "1"
    ui.console.print(f"benchmark: {len(cases)} cases, code map{' (0.3)' if legacy_codemap else ''} + "
                     f"{', '.join(names) or 'nothing else'}")
    results = bench.run(cases, names, keep=keep, progress=lambda m: ui.console.print(f"  {m}"), paired=paired)
    path = bench.save_results(results, label or ("legacy-" if legacy_codemap else "") + "-".join(names or ["codemap"]),
                              names, {"legacy_codemap": legacy_codemap, "paired": paired,
                                      "threat_models": os.environ.get("VULNFLOW_CODEQL_THREAT_MODELS", "")})
    ui.console.print(ui.bench_summary(bench.load_results(path)))
    ui.console.print(f"[dim]{path}[/]")


@bench_app.command("report")
def bench_report(files: List[Path] = typer.Argument(None, help="result files (default: the latest); two or more = compare")):
    """Show (or compare) benchmark results."""
    from . import bench
    files = files or sorted(bench.RESULTS.glob("*.json"))[-1:]
    if not files:
        raise click.UsageError("no results yet: run `vulnflow bench run`")
    data = [bench.load_results(f) for f in files]
    if len(data) == 1:
        ui.console.print(ui.bench_summary(data[0]))
    else:
        ui.console.print(ui.bench_compare(data))


# =============================================================================== entry point
def main(argv=None) -> int:
    """Run the CLI and return an exit code (0 ok, 1 error, 2 scope refusal)."""
    try:
        rv = app(args=argv, prog_name="vulnflow", standalone_mode=False)
        return rv if isinstance(rv, int) else 0
    except ScopeError as exc:
        ui.err.print(f"[bad]SCOPE[/] {exc}")
        return 2
    except click.exceptions.Exit as exc:
        return exc.exit_code
    except click.exceptions.Abort:
        ui.err.print("aborted")
        return 130
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    except jsonschema.ValidationError as exc:
        ui.err.print(f"[bad]error[/] advisory does not validate against the OSV schema: {exc.message}")
        return 1
    except (KeyError, LookupError, ValueError, PermissionError, RuntimeError, disclosure.TransitionError) as exc:
        ui.err.print(f"[bad]error[/] {str(exc).strip(chr(39))}")
        return 1
    except SystemExit as exc:
        if isinstance(exc.code, str):
            ui.err.print(exc.code)
            return 1
        return exc.code or 0


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
