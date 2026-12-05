"""What is already public about a target, and is a finding one of those known vulnerabilities?

Sources (read-only, public metadata; nothing about the findings is sent anywhere):

* OSV.dev ``/v1/query`` by package (PyPI, npm, Go, crates.io, Maven, Packagist, RubyGems, NuGet)
  -- all advisories of the package, and separately the ones affecting the analysed version;
* OSV.dev ``/v1/query`` by git commit (advisories whose affected ranges are git commits);
* GitHub repository security advisories (``/repos/{owner}/{repo}/security-advisories``),
  which include advisories that never reached the reviewed database;
* the fix commits of those advisories (GitHub API): the files they changed.

A finding is matched against each advisory with evidence, not just a CWE:

* **known**   -- same weakness class, the analysed version is affected (or unknown), and the
  finding sits in a file the advisory's fix changed or that the advisory text names;
* **variant** -- same class and same file, but the analysed version is *fixed*: maybe an
  incomplete fix or a sibling call site -- worth a look, not a duplicate;
* **related** -- same class, version affected, but no location evidence: compare before reporting.
"""
from __future__ import annotations

import json
import re
import subprocess
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

import requests

from . import tools
from .discover import CLASSES, REPO_RX, UA, github_token, repo_from_pypi

OSV_QUERY = "https://api.osv.dev/v1/query"
GH = "https://api.github.com"
CACHE = tools.CACHE / "known"


@dataclass
class Package:
    ecosystem: str
    name: str
    version: str = ""
    source: str = ""             # manifest it came from
    note: str = ""               # identity warnings (e.g. name collision with another project)


@dataclass
class Advisory:
    id: str
    aliases: list[str] = field(default_factory=list)
    summary: str = ""
    details: str = ""
    cwes: list[str] = field(default_factory=list)
    published: str = ""
    severity: str = ""
    affects: bool | None = None          # does it affect the analysed version/commit?
    fixed: list[str] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)       # fix commit / PR URLs
    files: list[str] = field(default_factory=list)       # files changed by the fix commits
    package: str = ""
    sources: list[str] = field(default_factory=list)     # osv-package, osv-commit, github-repo

    @property
    def cve(self) -> str:
        return next((a for a in [self.id, *self.aliases] if a.startswith("CVE-")), "")

    def ids(self) -> set[str]:
        return {self.id, *self.aliases}


@dataclass
class KnownReport:
    target: str
    packages: list[Package] = field(default_factory=list)
    repo: str = ""
    commit: str = ""
    advisories: list[Advisory] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    checked_at: float = 0.0

    @property
    def affecting(self) -> list[Advisory]:
        return [a for a in self.advisories if a.affects]

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "KnownReport":
        return cls(d["target"], [Package(**p) for p in d.get("packages", [])], d.get("repo", ""), d.get("commit", ""),
                   [Advisory(**a) for a in d.get("advisories", [])], d.get("errors", []), d.get("checked_at", 0.0))


@dataclass
class Match:
    finding: str
    advisory: str
    verdict: str                 # known | variant | related
    reasons: list[str]


# ------------------------------------------------------------------------------------------ identity
def _git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def identify(root: Path) -> tuple[list[Package], str, str]:
    """Packages the source tree publishes, its GitHub repository and the checked-out commit."""
    pkgs: list[Package] = []
    repo = ""
    py = root / "pyproject.toml"
    if py.is_file():
        try:
            data = tomllib.loads(py.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            data = {}
        proj = data.get("project") or data.get("tool", {}).get("poetry") or {}
        if proj.get("name"):
            pkgs.append(Package("PyPI", proj["name"], str(proj.get("version", "")) or _py_version(root, proj["name"]),
                                "pyproject.toml"))
        urls = {**(proj.get("urls") or {}), "repository": proj.get("repository", ""), "homepage": proj.get("homepage", "")}
        repo = repo or repo_from_pypi({"project_urls": urls})
    for name, rx_name, rx_ver in (("setup.cfg", r"^name\s*=\s*([\w.-]+)", r"^version\s*=\s*([\w.+-]+)"),
                                  ("setup.py", r"name\s*=\s*['\"]([\w.-]+)['\"]", r"version\s*=\s*['\"]([\w.+-]+)['\"]")):
        f = root / name
        if f.is_file() and not any(p.ecosystem == "PyPI" for p in pkgs):
            text = f.read_text(encoding="utf-8", errors="ignore")
            m = re.search(rx_name, text, re.M)
            if m:
                v = re.search(rx_ver, text, re.M)
                pkgs.append(Package("PyPI", m.group(1), v.group(1) if v else _py_version(root, m.group(1)), name))
    pj = root / "package.json"
    if pj.is_file():
        try:
            d = json.loads(pj.read_text(encoding="utf-8"))
            if d.get("name") and not d.get("private"):
                pkgs.append(Package("npm", d["name"], str(d.get("version", "")), "package.json"))
            r = d.get("repository")
            repo = repo or _repo_from_url(r.get("url", "") if isinstance(r, dict) else str(r or ""))
        except (ValueError, AttributeError):
            pass
    gomod = root / "go.mod"
    if gomod.is_file():
        m = re.search(r"^module\s+(\S+)", gomod.read_text(errors="ignore"), re.M)
        if m:
            tag = _git(root, "describe", "--tags", "--abbrev=0")
            pkgs.append(Package("Go", m.group(1), tag, "go.mod"))
    cargo = root / "Cargo.toml"
    if cargo.is_file():
        try:
            c = tomllib.loads(cargo.read_text()).get("package", {})
            if c.get("name"):
                pkgs.append(Package("crates.io", c["name"], str(c.get("version", "")), "Cargo.toml"))
        except tomllib.TOMLDecodeError:
            pass
    comp = root / "composer.json"
    if comp.is_file():
        try:
            d = json.loads(comp.read_text())
            if d.get("name"):
                pkgs.append(Package("Packagist", d["name"], str(d.get("version", "")), "composer.json"))
        except ValueError:
            pass
    pom = root / "pom.xml"
    if pom.is_file():
        text = re.sub(r"<parent>.*?</parent>", "", pom.read_text(errors="ignore"), flags=re.S)
        g, a, v = (re.search(rf"<{t}>([^<]+)</{t}>", text) for t in ("groupId", "artifactId", "version"))
        if g and a:
            pkgs.append(Package("Maven", f"{g.group(1)}:{a.group(1)}", v.group(1) if v else "", "pom.xml"))
    for spec in root.glob("*.gemspec"):
        text = spec.read_text(errors="ignore")
        m = re.search(r"\.name\s*=\s*['\"]([\w.-]+)", text)
        if m:
            v = re.search(r"\.version\s*=\s*['\"]([\w.]+)", text)
            pkgs.append(Package("RubyGems", m.group(1), v.group(1) if v else "", spec.name))
    for proj in list(root.glob("*.csproj"))[:1]:
        text = proj.read_text(errors="ignore")
        m = re.search(r"<PackageId>([^<]+)</PackageId>", text)
        if m:
            v = re.search(r"<Version>([^<]+)</Version>", text)
            pkgs.append(Package("NuGet", m.group(1), v.group(1) if v else "", proj.name))
    repo = repo or _repo_from_url(_git(root, "remote", "get-url", "origin"))
    commit = _git(root, "rev-parse", "HEAD") if (root / ".git").exists() else ""
    return pkgs, repo, commit


def _repo_from_url(url: str) -> str:
    url = re.sub(r"^git\+|^git@github\.com:", lambda m: "" if m.group(0) == "git+" else "https://github.com/", url or "")
    m = REPO_RX.match(url)
    return f"{m.group(1)}/{m.group(2)}" if m else ""


def _py_version(root: Path, name: str) -> str:
    """Dynamic versions: look for __version__ in the package (src layout too)."""
    mod = name.replace("-", "_").lower()
    for init in (root / mod / "__init__.py", root / "src" / mod / "__init__.py", root / mod / "_version.py",
                 root / "src" / mod / "_version.py", root / mod / "__version__.py"):
        if init.is_file():
            m = re.search(r"__version__\s*=\s*['\"]([^'\"]+)['\"]", init.read_text(errors="ignore"))
            if m:
                return m.group(1)
    tag = _git(root, "describe", "--tags", "--abbrev=0")
    return tag.lstrip("v") if tag else ""


# ------------------------------------------------------------------------------------------ lookup
def _cached(key: str, ttl: float, fn):
    path = CACHE / (re.sub(r"[^\w.-]+", "_", key)[:150] + ".json")
    if ttl and path.is_file() and time.time() - path.stat().st_mtime < ttl:
        return json.loads(path.read_text())
    data = fn()
    if data is None:                      # failed fetch: do not cache
        return []
    CACHE.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return data


def _osv(query: dict) -> list[dict]:
    vulns, token = [], None
    for _ in range(20):
        body = {**query, **({"page_token": token} if token else {})}
        r = requests.post(OSV_QUERY, json=body, timeout=30, headers=UA)
        r.raise_for_status()
        d = r.json()
        vulns += d.get("vulns", [])
        token = d.get("next_page_token")
        if not token:
            break
    return vulns


def _from_osv(v: dict, package: str, source: str) -> Advisory:
    dbs = v.get("database_specific") or {}
    fixed = sorted({e["fixed"] for a in v.get("affected", []) for rg in a.get("ranges", [])
                    for e in rg.get("events", []) if "fixed" in e and rg.get("type") != "GIT"})
    fixes = [r["url"] for r in v.get("references", []) if r.get("type") == "FIX"
             or re.search(r"github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40}", r.get("url", ""))]
    return Advisory(v["id"], sorted(set(v.get("aliases", []))), (v.get("summary") or "")[:200],
                    (v.get("details") or "")[:3000], list(dbs.get("cwe_ids") or []), (v.get("published") or "")[:10],
                    str(dbs.get("severity", "")), None, fixed, sorted(set(fixes))[:10], [], package, [source])


def _github_repo_advisories(repo: str, token: str) -> list[Advisory]:
    if not token:
        return []
    out, url = [], f"{GH}/repos/{repo}/security-advisories?state=published&per_page=100"
    r = requests.get(url, headers={**UA, "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
                     timeout=30)
    if not r.ok:
        return []
    for a in r.json():
        vulns = a.get("vulnerabilities") or []
        out.append(Advisory(
            a["ghsa_id"], [a["cve_id"]] if a.get("cve_id") else [], (a.get("summary") or "")[:200],
            (a.get("description") or "")[:3000], [c["cwe_id"] for c in a.get("cwes") or []],
            (a.get("published_at") or "")[:10], str(a.get("severity", "")), None,
            sorted({v.get("patched_versions") for v in vulns if v.get("patched_versions")}), [], [],
            ",".join(sorted({(v.get("package") or {}).get("name", "") for v in vulns} - {""})), ["github-repo"]))
        out[-1].ranges = [v.get("vulnerable_version_range", "") for v in vulns]     # type: ignore[attr-defined]
    return out


def _in_range(version: str, ranges: list[str]) -> bool | None:
    try:
        from packaging.specifiers import SpecifierSet
        from packaging.version import Version
        v = Version(version)
        return any(v in SpecifierSet(r.replace(" ", "")) for r in ranges if r)
    except Exception:  # unparsable versions or ranges
        return None


def _fix_files(url: str, token: str) -> list[str]:
    m = re.search(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})", url)
    if not m:
        return []

    def fetch():
        hdr = {**UA, **({"Authorization": f"Bearer {token}"} if token else {})}
        try:
            r = requests.get(f"{GH}/repos/{m.group(1)}/commits/{m.group(2)}", headers=hdr, timeout=30)
            return [f["filename"] for f in r.json().get("files", [])] if r.ok else None
        except (requests.RequestException, ValueError):
            return None
    return _cached(f"commit-{m.group(2)}", 90 * 86400, fetch)


def lookup(target: str, root: Path | None = None, package: str = "", ecosystem: str = "PyPI", version: str = "",
           repo: str = "", fresh: bool = False, with_files: bool = True) -> KnownReport:
    """Everything already published about the target. ``fresh`` bypasses the 6-hour cache."""
    rep = KnownReport(target, checked_at=time.time())
    if root is not None:
        rep.packages, rep.repo, rep.commit = identify(root)
    if package:
        rep.packages = [Package(ecosystem, package, version, "command line")]
    rep.repo = repo or rep.repo
    ttl = 0 if fresh else 6 * 3600
    token = github_token()
    by_id: dict[str, Advisory] = {}

    def add(a: Advisory) -> Advisory:
        for k in a.ids():
            if k in by_id:
                old = by_id[k]
                old.sources = sorted(set(old.sources) | set(a.sources))
                old.cwes = sorted(set(old.cwes) | set(a.cwes))
                old.fixes = sorted(set(old.fixes) | set(a.fixes))
                old.aliases = sorted((set(old.aliases) | a.ids()) - {old.id})
                if old.affects is None:
                    old.affects = a.affects
                return old
        for k in a.ids():
            by_id[k] = a
        return a

    for p in rep.packages:
        try:
            all_v = _cached(f"osv-{p.ecosystem}-{p.name}", ttl, lambda: _osv({"package": {"name": p.name, "ecosystem": p.ecosystem}}))
            hit = set()
            if p.version:
                hit = {v["id"] for v in _cached(f"osv-{p.ecosystem}-{p.name}-{p.version}", ttl, lambda: _osv(
                    {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}))}
        except (requests.RequestException, ValueError) as exc:
            rep.errors.append(f"OSV {p.ecosystem}/{p.name}: {type(exc).__name__}")
            continue
        if p.ecosystem == "PyPI" and rep.repo and all_v:
            pypi_repo = repo_from_pypi(_pypi_info(p.name))
            if pypi_repo and pypi_repo.lower() != rep.repo.lower():
                p.note = (f"PyPI '{p.name}' belongs to github.com/{pypi_repo}, not github.com/{rep.repo}: "
                          "its advisories are about a different project and are ignored")
                continue
        for v in all_v:
            a = _from_osv(v, p.name, "osv-package")
            a.affects = (a.id in hit) if p.version else None
            add(a)
    if rep.commit:
        try:
            for v in _cached(f"osv-commit-{rep.commit}", ttl, lambda: _osv({"commit": rep.commit})):
                a = _from_osv(v, "", "osv-commit")
                a.affects = True
                add(a)
        except (requests.RequestException, ValueError) as exc:
            rep.errors.append(f"OSV commit query: {type(exc).__name__}")
    if rep.repo:
        try:
            for a in _cached(f"gh-{rep.repo}", ttl, lambda: [asdict(x) | {"ranges": getattr(x, "ranges", [])}
                                                           for x in _github_repo_advisories(rep.repo, token)]):
                ranges = a.pop("ranges", [])
                adv = Advisory(**a)
                ver = next((p.version for p in rep.packages if p.version), "")
                adv.affects = _in_range(ver, ranges) if ver else None
                add(adv)
        except (requests.RequestException, ValueError) as exc:
            rep.errors.append(f"GitHub advisories: {type(exc).__name__}")
    rep.advisories = sorted({id(a): a for a in by_id.values()}.values(), key=lambda a: a.published, reverse=True)
    if with_files:
        with ThreadPoolExecutor(8) as pool:
            files = list(pool.map(lambda a: sorted({f for u in a.fixes[:6] for f in _fix_files(u, token)}), rep.advisories))
        for a, fs in zip(rep.advisories, files):
            a.files = fs
    return rep


def _pypi_info(name: str) -> dict:
    def fetch():
        try:
            r = requests.get(f"https://pypi.org/pypi/{name}/json", timeout=20, headers=UA)
            return r.json().get("info", {}) if r.ok else None
        except (requests.RequestException, ValueError):
            return None
    return _cached(f"pypi-{name}", 86400, fetch) or {}


def save(rep: KnownReport, home: Path) -> Path:
    path = home / "known" / f"{rep.target}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rep.to_dict(), indent=1))
    return path


def load(target: str, home: Path) -> KnownReport | None:
    path = home / "known" / f"{target}.json"
    return KnownReport.from_dict(json.loads(path.read_text())) if path.is_file() else None


# ------------------------------------------------------------------------------------------ matching
def _family(cwes) -> set[str]:
    """CWEs of the same bug class count as the same weakness (CWE-78 ~ CWE-77/88, CWE-22 ~ CWE-23, ...)."""
    out = set(cwes)
    for members in CLASSES.values():
        if members & out:
            out |= members
    return out


def match(findings, rep: KnownReport, root: Path | None = None) -> list[Match]:
    from .triage import enclosing_function
    out = []
    for f in findings:
        if f.package or f.category == "dependency" or not f.cwe:
            continue
        fam = _family(f.cwe)
        base = Path(f.location.path).name
        func = enclosing_function(root, f) if root and f.location.path.endswith(".py") else ""
        best: Match | None = None
        for a in rep.advisories:
            if not (fam & set(a.cwes)):
                continue
            reasons = [f"same weakness class ({', '.join(sorted(set(a.cwes) & fam))})"]
            text = f"{a.summary}\n{a.details}"
            located = False
            if any(fl == f.location.path or fl.endswith("/" + f.location.path) or f.location.path.endswith("/" + fl)
                   for fl in a.files):
                reasons.append(f"its fix changed {f.location.path}")
                located = True
            elif base and re.search(rf"\b{re.escape(base)}\b", text):
                reasons.append(f"the advisory names {base}")
                located = True
            if func and len(func) > 3 and re.search(rf"\b{re.escape(func)}\b", text):
                reasons.append(f"the advisory names {func}()")
                located = True
            if located and a.affects is False:
                verdict = "variant"
                reasons.append(f"but the analysed version is fixed ({', '.join(a.fixed) or 'patched'}): "
                               "incomplete fix or sibling call site?")
            elif located:
                verdict = "known"
                reasons.append("the analysed version is affected" if a.affects else "affected versions unknown")
            elif a.affects:
                verdict = "related"
                reasons.append("the analysed version is affected, location not confirmed: compare before reporting")
            else:
                continue
            m = Match(f.id, a.cve or a.id, verdict, reasons)
            rank = {"known": 0, "variant": 1, "related": 2}
            if best is None or rank[m.verdict] < rank[best.verdict]:
                best = m
        if best:
            out.append(best)
    return out


def apply(findings, matches: list[Match], rep: KnownReport) -> dict[str, int]:
    """Mark known findings KNOWN; annotate variants and related ones (they stay in the queue)."""
    from .models import TriageStatus
    by_f = {m.finding: m for m in matches}
    by_a = {k: a for a in rep.advisories for k in a.ids()}
    counts = {"known": 0, "variant": 0, "related": 0}
    for f in findings:
        m = by_f.get(f.id)
        if not m:
            continue
        counts[m.verdict] += 1
        a = by_a.get(m.advisory)
        note = f"{m.verdict} -- {m.advisory}: " + "; ".join(m.reasons)
        f.notes = [n for n in f.notes if not n.startswith(("known --", "variant --", "related --"))] + [note]
        if m.verdict == "known" and f.status != TriageStatus.FALSE_POSITIVE:
            f.status = TriageStatus.KNOWN
            f.known_ids = sorted(set(f.known_ids) | (a.ids() if a else {m.advisory}))
        elif m.verdict == "variant":
            f.hot = True
    return counts
