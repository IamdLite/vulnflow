"""Bring-your-own analyser: any tool becomes part of `vulnflow hunt` without changing VulnFlow.

Two ways (see ``man vulnflow-tools`` / docs/man/vulnflow-tools.5):

1. **A tool file** (YAML, no code): ``<scope dir>/vulnflow-tools/NAME.yml``,
   ``~/.config/vulnflow/tools/NAME.yml`` or a directory in ``$VULNFLOW_TOOLS_PATH``.
   It says how to run the tool (local binary and/or Docker image, argument list with
   ``{src}`` and ``{out}`` placeholders) and how to read its output (SARIF, Semgrep JSON,
   or any JSON with a field mapping).
2. **A Python adapter** published by any installed package under the entry-point group
   ``vulnflow.adapters`` (``name = "module:AdapterClass"``) -- for output formats that
   need real parsing code.

Plugin tools run with the same isolation as built-in ones: source mounted read-only,
no network unless the file asks for it, all capabilities dropped.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

import yaml

from . import tools
from .adapters.base import Adapter, norm_cwe, read_snippet
from .models import Finding, Location, Severity

USER_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "vulnflow" / "tools"
PROJECT_DIRNAME = "vulnflow-tools"
FORMATS = ("sarif", "semgrep", "json", "jsonl")
CATEGORIES = ("", "sink", "source", "entrypoint", "dependency", "secret", "config", "weakness")
NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "error": Severity.HIGH, "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM, "warning": Severity.MEDIUM, "low": Severity.LOW, "note": Severity.LOW,
        "info": Severity.INFO, "none": Severity.INFO}


class PluginError(ValueError):
    pass


@dataclass
class OutputSpec:
    format: str = "sarif"
    file: str = "stdout"                     # "stdout" or a path under {out}
    results: str = ""                        # json: dotted path to the list of results ("" = top level)
    fields: dict = field(default_factory=dict)
    severity_map: dict = field(default_factory=dict)


@dataclass
class PluginSpec:
    name: str
    command: list[str]
    output: OutputSpec
    path: Path
    network: bool = False
    ok_codes: tuple[int, ...] = (0, 1)
    timeout: int = 1800
    category_default: str = ""
    env: dict = field(default_factory=dict)


TEMPLATE = """# VulnFlow tool definition -- see `man vulnflow-tools` (docs/man/vulnflow-tools.5).
# Saved as {path}; `vulnflow tools validate {name}` checks it, `vulnflow hunt TARGET -t {name}` runs it.
name: {name}
category: SAST                       # free text shown by `vulnflow doctor` and the hunt board
what: one line describing what the tool finds
homepage: https://example.org
languages: python                    # informative
# how to run it: a local binary is preferred, the Docker image is the fallback (at least one is required)
binary: {name}
image: ""                            # e.g. registry/{name}:1.2.3 -- always pin a version
download_mb: 0                       # shown by `vulnflow setup`
install: docker                      # docker | pip | manual
pip: ""                              # requirement for install: pip
network: false                       # analysers should not need the network
timeout: 1800
ok_codes: [0, 1]                     # exit codes that mean "ran fine" (many tools exit 1 when they find something)
default: false                       # true: part of `vulnflow hunt` without -t
# arguments after the binary / image; {{src}} = source tree (read-only), {{out}} = writable output directory
command: ["--format", "sarif", "--output", "{{out}}/{name}.sarif", "{{src}}"]
output:
  file: "{{out}}/{name}.sarif"         # or: stdout
  format: sarif                      # sarif | semgrep | json | jsonl
  # for json / jsonl only:
  # results: results                 # dotted path to the list of findings
  # fields: {{file: path, line: line, rule: test_id, title: title, message: message, severity: severity, cwe: cwe}}
  # severity_map: {{ERROR: high, WARNING: medium}}
category_default: ""                 # sink | secret | dependency | config | weakness | "" (VulnFlow decides)
"""


def search_dirs(project_dir: Path | None = None) -> list[Path]:
    dirs = [Path(p) for p in os.environ.get("VULNFLOW_TOOLS_PATH", "").split(os.pathsep) if p]
    if project_dir:
        dirs.append(project_dir / PROJECT_DIRNAME)
    dirs.append(USER_DIR)
    return dirs


def parse_file(path: Path) -> tuple[tools.ToolSpec, PluginSpec]:
    """Validate a tool file; raise PluginError with a precise message."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise PluginError(f"{path}: not valid YAML: {exc}") from exc
    name = str(raw.get("name", ""))
    if not NAME.match(name):
        raise PluginError(f"{path}: `name` must be lower-case letters, digits, - or _ (got {name!r})")
    if not (raw.get("binary") or raw.get("image")):
        raise PluginError(f"{path}: give `binary`, `image` or both")
    image = str(raw.get("image") or "")
    if image and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):
        raise PluginError(f"{path}: pin the image version (`{image}` has no tag or uses latest)")
    cmd = raw.get("command")
    if not isinstance(cmd, list) or not all(isinstance(a, (str, int, float)) for a in cmd):
        raise PluginError(f"{path}: `command` must be a list of arguments (no shell string)")
    cmd = [str(a) for a in cmd]
    if not any("{src}" in a for a in cmd):
        raise PluginError(f"{path}: `command` must pass the source tree as {{src}}")
    out = raw.get("output") or {}
    fmt = out.get("format", "sarif")
    if fmt not in FORMATS:
        raise PluginError(f"{path}: output.format must be one of {', '.join(FORMATS)}")
    ofile = str(out.get("file", "stdout"))
    if ofile != "stdout" and not ofile.startswith("{out}/"):
        raise PluginError(f"{path}: output.file must be `stdout` or start with {{out}}/")
    fields = out.get("fields") or {}
    if fmt in ("json", "jsonl") and not {"file", "line"} <= set(fields):
        raise PluginError(f"{path}: json output needs output.fields with at least `file` and `line`")
    cat = str(raw.get("category_default", ""))
    if cat not in CATEGORIES:
        allowed = ", ".join(c or "''" for c in CATEGORIES)
        raise PluginError(f"{path}: category_default must be one of {allowed}")
    if name in tools.TOOLS and tools.TOOLS[name].origin == "built-in":
        raise PluginError(f"{path}: `{name}` is a built-in tool; choose another name")
    spec = tools.ToolSpec(
        name=name, category=str(raw.get("category", "plugin")), what=str(raw.get("what", "")),
        binary=str(raw.get("binary") or ""), image=image, homepage=str(raw.get("homepage", "")),
        languages=str(raw.get("languages", "many")), default=bool(raw.get("default", False)),
        download_mb=int(raw.get("download_mb", 0) or 0), size_note=str(raw.get("size_note", "")),
        install=str(raw.get("install", "docker" if image else "manual")), pip=str(raw.get("pip", "")),
        origin=str(path))
    plug = PluginSpec(name, cmd, OutputSpec(fmt, ofile, str(out.get("results", "")), dict(fields),
                                            {str(k).lower(): str(v).lower() for k, v in
                                             (out.get("severity_map") or {}).items()}),
                      path, bool(raw.get("network", False)), tuple(int(c) for c in raw.get("ok_codes", [0, 1])),
                      int(raw.get("timeout", 1800)), cat, {str(k): str(v) for k, v in (raw.get("env") or {}).items()})
    return spec, plug


PLUGINS: dict[str, PluginSpec] = {}
ENTRY_POINTS: dict[str, type] = {}
ERRORS: list[str] = []


def load(project_dir: Path | None = None) -> list[str]:
    """Register every tool file and entry-point adapter; returns the names loaded."""
    for name in list(PLUGINS) + list(ENTRY_POINTS):
        if tools.TOOLS.get(name) and tools.TOOLS[name].origin != "built-in":
            del tools.TOOLS[name]
    PLUGINS.clear()
    ENTRY_POINTS.clear()
    ERRORS.clear()
    for d in search_dirs(project_dir):
        for path in sorted(d.glob("*.y*ml")) if d.is_dir() else []:
            try:
                spec, plug = parse_file(path)
            except PluginError as exc:
                ERRORS.append(str(exc))
                continue
            if spec.name in PLUGINS:          # first directory wins (env, project, user)
                continue
            tools.TOOLS[spec.name] = spec
            PLUGINS[spec.name] = plug
    try:
        eps = metadata.entry_points(group="vulnflow.adapters")
    except TypeError:  # pragma: no cover - very old importlib.metadata
        eps = []
    for ep in eps:
        try:
            cls = ep.load()
            if not (isinstance(cls, type) and issubclass(cls, Adapter)):
                raise TypeError("not an Adapter subclass")
        except Exception as exc:  # a broken plugin must not break VulnFlow
            ERRORS.append(f"entry point {ep.name} ({ep.value}): {exc}")
            continue
        ENTRY_POINTS[ep.name] = cls
        tools.TOOLS.setdefault(ep.name, tools.ToolSpec(ep.name, getattr(cls, "category", "") or "plugin",
                                                       (cls.__doc__ or "").strip().split("\n")[0],
                                                       binary=getattr(cls, "binary", ""), origin=f"entry point {ep.value}",
                                                       install="manual"))
    return list(PLUGINS) + list(ENTRY_POINTS)


def adapter(name: str) -> Adapter | None:
    if name in PLUGINS:
        return GenericAdapter(PLUGINS[name])
    if name in ENTRY_POINTS:
        return ENTRY_POINTS[name]()
    return None


def scaffold(name: str, project_dir: Path) -> Path:
    if not NAME.match(name):
        raise PluginError("name must be lower-case letters, digits, - or _")
    path = project_dir / PROJECT_DIRNAME / f"{name}.yml"
    if path.exists():
        raise PluginError(f"{path} exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(TEMPLATE.format(name=name, path=path))
    return path


# ------------------------------------------------------------------------------------------ adapter
def _dig(obj, dotted: str):
    for part in [p for p in dotted.split(".") if p]:
        if isinstance(obj, dict):
            obj = obj.get(part)
        elif isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        else:
            return None
    return obj


class GenericAdapter(Adapter):
    """Runs a tool described by a tool file and parses SARIF, Semgrep JSON or mapped JSON."""

    def __init__(self, plug: PluginSpec):
        self.plug = plug
        self.name = plug.name
        self.category = plug.category_default

    def execute(self, root: Path, out_dir: Path) -> str:
        args = [a.replace("{src}", "/src").replace("{out}", "/out") for a in self.plug.command]
        inv = tools.Invocation(args, mounts=[tools.Mount(root, "/src"), tools.Mount(out_dir, "/out", False)],
                               network=self.plug.network, ok_codes=self.plug.ok_codes, timeout=self.plug.timeout,
                               env=self.plug.env)
        proc = tools.run(self.spec, inv)
        if self.plug.output.file == "stdout":
            return proc.stdout
        path = Path(self.plug.output.file.replace("{out}", str(out_dir)))
        if not path.is_file():
            raise RuntimeError(f"{self.name} did not write {self.plug.output.file}: {(proc.stderr or '')[-300:]}")
        return path.read_text(encoding="utf-8", errors="replace")

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        fmt = self.plug.output.format
        if fmt == "sarif":
            from .adapters.sarif_import import SarifImportAdapter
            found = SarifImportAdapter.parse(self, raw, target, root)
        elif fmt == "semgrep":
            from .adapters.semgrep import SemgrepAdapter
            found = SemgrepAdapter.parse(self, raw, target, root)
        else:
            found = self._parse_json(raw, target, root)
        for f in found:
            f.location.path = _relative(f.location.path, root)
            f.tool = self.name
            f.tools = [self.name]
            f.rule_ids = [f"{self.name}:{f.rule_id}"]
        return found

    def _parse_json(self, raw: str, target: str, root: Path) -> list[Finding]:
        out_spec = self.plug.output
        if out_spec.format == "jsonl":
            items = [json.loads(l) for l in raw.splitlines() if l.strip()]
        else:
            data = json.loads(raw or "null")
            items = _dig(data, out_spec.results) if out_spec.results else data
        if isinstance(items, dict):
            items = list(items.values())
        m = out_spec.fields
        found = []
        for it in items or []:
            if not isinstance(it, dict):
                continue
            get = lambda key, default=None: (_dig(it, m[key]) if key in m else default)   # noqa: E731
            path = str(get("file", "") or "")
            try:
                line = int(get("line", 0) or 0)
            except (TypeError, ValueError):
                line = 0
            sev_raw = str(get("severity", "medium") or "medium").lower()
            sev = _SEV.get(out_spec.severity_map.get(sev_raw, sev_raw), Severity.MEDIUM)
            rule = str(get("rule", "") or self.name)
            rel = _relative(path, root)
            found.append(Finding(
                target=target, rule_id=rule, tool=self.name, title=str(get("title", "") or get("message", "") or rule)[:120],
                cwe=norm_cwe(get("cwe")), severity=sev, confidence=str(get("confidence", "medium") or "medium").lower(),
                location=Location(rel, line, line, read_snippet(root, rel, line) if line else ""),
                message=str(get("message", "") or "")[:600], package=str(get("package", "") or "")))
        return found


def _relative(path: str, root: Path) -> str:
    path = path.removeprefix("file://")
    for prefix in ("/src/", str(root.resolve()) + "/", str(root) + "/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path
