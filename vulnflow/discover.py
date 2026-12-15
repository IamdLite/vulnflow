"""Target discovery: shortlist open-source Python projects worth hunting in, with reasons.

Where do CVEs come from? Mostly from (1) code that already had a bug of the same class --
incomplete fixes and sibling call sites are the single richest source of new advisories, and
(2) popular packages whose job is to handle untrusted input (archives, templates, URLs,
uploads, markup) but that few people have audited yet. VulnFlow scores both with public data:

* OSV.dev PyPI database (``all.zip``)  -- every published advisory, its CWE class, dates, fix commits
* top-pypi-packages (30-day downloads) -- impact: how many people a fix protects
* PyPI JSON API                        -- source repository, summary, last release
* deps.dev                             -- OpenSSF Scorecard (maintained, SAST, fuzzing, ...)
* GitHub GraphQL / REST                -- archived?, last push, size, language, security policy,
                                          private vulnerability reporting (PVR) enabled?

Every point of the score is kept as a (points, reason) pair, so the ranking is explainable and
the user can disagree with it. Nothing here touches the projects themselves: it reads public
metadata only. Cloning a project into the scope file is a separate, explicit step.
"""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import requests
import yaml

from . import tools

DIR = tools.CACHE / "discover"
OSV_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
TOP_PYPI = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
PYPI = "https://pypi.org/pypi/{}/json"
DEPSDEV = "https://api.deps.dev/v3/projects/{}"
GH = "https://api.github.com"
UA = {"User-Agent": "vulnflow-discover (+https://github.com/IamdLite/vulnflow)"}

# Bug classes VulnFlow's code map and rules can follow from source to sink.
CLASSES: dict[str, set[str]] = {
    "path-traversal": {"CWE-22", "CWE-23", "CWE-24", "CWE-29", "CWE-36", "CWE-73", "CWE-59"},
    "command-injection": {"CWE-78", "CWE-77", "CWE-88"},
    "code-injection": {"CWE-94", "CWE-95", "CWE-1336", "CWE-917"},
    "deserialisation": {"CWE-502"},
    "sql-injection": {"CWE-89"},
    "ssrf": {"CWE-918"},
    "xxe": {"CWE-611", "CWE-776"},
    "xss": {"CWE-79", "CWE-80"},
    "open-redirect": {"CWE-601"},
    "prototype-pollution": {"CWE-1321", "CWE-915"},
    "redos": {"CWE-1333", "CWE-400"},
}
ECOSYSTEMS = ("PyPI", "npm")
# Words in a package's name/summary that mean "this code handles untrusted input of class X".
SURFACE = {
    "path-traversal": r"\b(archives?|archiver|zip(file)?|tar(ball|file)?|unpack\w*|unzip|extract(or|ion)?|uploads?|"
                      r"uploader|static ?files?|file ?server|installer|backup|downloader)\b",
    "command-injection": r"\b(shell|subprocess|commands?|ffmpeg|imagemagick|ghostscript|ssh|exec)\b",
    "code-injection": r"\b(templates?|templating|expressions?|formulas?|evaluat\w*|sandbox(ed|ing)?|jinja\w*|dsl|"
                      r"rules? engine|plugins? loader)\b",
    "deserialisation": r"\b(pickle|serializ\w+|serialis\w+|yaml|marshal\w*|checkpoints?|joblib)\b",
    "sql-injection": r"\b(sql|orm|query builder|sqlalchemy|database driver)\b",
    "ssrf": r"\b(fetch\w*|crawl\w*|scrap\w+|webhooks?|reverse proxy|oembed|feeds?|link previews?|url previews?|http client)\b",
    "xxe": r"\b(xml|svg|soap|docx|xlsx|odf|rss|saml|xslt)\b",
    "xss": r"\b(markdown|html|sanitiz\w+|wiki|rich ?text|wysiwyg|cms)\b",
    "open-redirect": r"\b(oauth\w*|oidc|sso|login|redirects?)\b",
    "prototype-pollution": r"\b(merge|deep ?merge|extend|deep|assign|defaults|set ?value|dot ?prop\w*|object ?path|"
                           r"query ?string|qs|querystring|unflatten|config|ini|dotenv|mixin|clone)\b",
    "redos": r"\b(parser|parse|validat\w+|user ?agent|semver|url|email|glob|minimatch|path ?to ?regexp|slug\w*)\b",
}
NPM_SEARCH = "https://registry.npmjs.org/-/v1/search"
NPM_LATEST = "https://registry.npmjs.org/{}/latest"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-month/{}"
NPM_NOT_SURFACE = re.compile(r"^(@types/|@babel/|@aws-sdk/|@azure/|@google-cloud/|@opentelemetry/|eslint-|"
                             r"@eslint/|@typescript-eslint/|prettier-|jest-|@jest/|babel-plugin-|webpack-|"
                             r"@angular/|@nestjs/|@storybook/)")
# Generated SDKs, type stubs and instrumentation shims: big download numbers, no attack surface of their own.
NOT_SURFACE = re.compile(r"^(types-|mypy-boto3|boto3-stubs|botocore-stubs|google-cloud-|google-api|googleapis-|"
                         r"azure-|opentelemetry-|aws-cdk|pulumi|cdktf|apache-airflow-providers-|"
                         r"jupyterlab-|sphinxcontrib-|pytest-|flake8-|mkdocs-)|-stubs$|-types$")
ML = re.compile(r"torch|tensorflow|keras|transformers|diffusers|mlflow|gradio|langchain|llama|onnx|"
                r"jupyter|notebook|ray\b|vllm|huggingface|openai|anthropic|model|llm|agent", re.I)
GOOGLE_ORGS = {"google", "googleapis", "googlecloudplatform", "tensorflow", "protocolbuffers",
               "google-deepmind", "googlefonts", "bazelbuild"}


# ----------------------------------------------------------------------------- data access
def _fresh(path: Path, ttl: float) -> bool:
    return path.is_file() and time.time() - path.stat().st_mtime < ttl


def fetch(url: str, name: str, ttl: float = 86400, timeout: int = 300) -> Path:
    """Download ``url`` into the discovery cache unless a fresh copy exists."""
    DIR.mkdir(parents=True, exist_ok=True)
    dest = DIR / name
    if _fresh(dest, ttl):
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    with requests.get(url, stream=True, timeout=timeout, headers=UA) as r:
        r.raise_for_status()
        with open(tmp, "wb") as fh:
            for chunk in r.iter_content(1 << 20):
                fh.write(chunk)
    tmp.replace(dest)
    return dest


def norm(name: str) -> str:
    """PEP 503 normalised package name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def classify(cwes: list[str]) -> list[str]:
    return sorted(c for c, members in CLASSES.items() if members & set(cwes))


def build_index(zip_path: Path) -> dict[str, list[dict]]:
    """package -> deduplicated advisories (GHSA preferred: it carries CWE ids). Malware reports skipped."""
    z = zipfile.ZipFile(zip_path)
    names = sorted((n for n in z.namelist() if n.endswith(".json") and not n.startswith("MAL-")),
                   key=lambda n: (not n.startswith("GHSA"), n))
    seen: set[str] = set()
    index: dict[str, list[dict]] = {}
    for n in names:
        d = json.loads(z.read(n))
        if d.get("withdrawn"):
            continue
        ids = {d["id"], *d.get("aliases", [])}
        if ids & seen:
            continue
        seen |= ids
        cwes = (d.get("database_specific") or {}).get("cwe_ids") or []
        fixes = [r["url"] for r in d.get("references", []) if r.get("type") == "FIX"
                 or re.search(r"github\.com/[^/]+/[^/]+/(commit|pull)/", r.get("url", ""))]
        fixed = sorted({e["fixed"] for a in d.get("affected", []) for rg in a.get("ranges", [])
                        for e in rg.get("events", []) if "fixed" in e})
        sev = (d.get("database_specific") or {}).get("severity", "")
        rec = {"id": d["id"], "cve": next((a for a in d.get("aliases", []) if a.startswith("CVE-")), ""),
               "published": d.get("published", "")[:10], "summary": (d.get("summary") or d.get("details", ""))[:160],
               "cwes": cwes, "classes": classify(cwes), "fixes": fixes[:6], "fixed": fixed[:4], "severity": sev}
        for name in {norm(a["package"]["name"]) for a in d.get("affected", [])
                     if a.get("package", {}).get("ecosystem") == "PyPI" and a["package"].get("name")}:
            index.setdefault(name, []).append(rec)       # once per package, however many ranges it lists
    return index


def advisory_index(refresh: bool = False) -> dict[str, list[dict]]:
    zp = fetch(OSV_ZIP, "osv-pypi-all.zip", ttl=0 if refresh else 86400)
    cached = DIR / "osv-pypi-index.json"
    if cached.is_file() and cached.stat().st_mtime >= zp.stat().st_mtime:
        return json.loads(cached.read_text())
    index = build_index(zp)
    cached.write_text(json.dumps(index))
    return index


def downloads(refresh: bool = False) -> dict[str, tuple[int, int]]:
    """package -> (rank, monthly downloads) for the 15 000 most downloaded PyPI packages."""
    rows = json.loads(fetch(TOP_PYPI, "top-pypi-30d.json", ttl=0 if refresh else 7 * 86400).read_text())["rows"]
    return {norm(r["project"]): (i + 1, r["download_count"]) for i, r in enumerate(rows)}


def github_token() -> str:
    """GITHUB_TOKEN, else the GitHub CLI's token; used in memory only, never printed or stored."""
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN", "")
    if not tok:
        try:
            tok = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            tok = ""
    return tok


def _json(url: str, cache: str | None = None, ttl: float = 86400, **kw) -> dict:
    path = DIR / "http" / cache if cache else None
    if path and _fresh(path, ttl):
        return json.loads(path.read_text())
    try:
        r = requests.get(url, timeout=20, headers={**UA, **kw.pop("headers", {})}, **kw)
        data = r.json() if r.ok else {}
    except (requests.RequestException, ValueError):
        return {}
    if path and data:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    return data


REPO_RX = re.compile(r"https?://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$", re.I)


def repo_from_pypi(info: dict) -> str:
    urls = list((info.get("project_urls") or {}).items()) + [("home", info.get("home_page") or "")]
    urls.sort(key=lambda kv: not re.search(r"source|repo|code|github", kv[0], re.I))
    for _, u in urls:
        m = REPO_RX.match(u or "")
        if m and m.group(1).lower() not in ("sponsors", "orgs"):
            return f"{m.group(1)}/{m.group(2)}"
    return ""


def github_meta(repos: list[str], token: str, ttl: float = 86400) -> dict[str, dict]:
    """Batch GraphQL lookup (25 repositories per request) + PVR status via REST; cached for a day."""
    out: dict[str, dict] = {}
    if not token or not repos:
        return out
    cache = DIR / "http" / "github"
    cache.mkdir(parents=True, exist_ok=True)
    key = lambda r: cache / (r.replace("/", "__").lower() + ".json")   # noqa: E731
    todo = []
    for r in repos:
        if _fresh(key(r), ttl):
            out[r] = json.loads(key(r).read_text())
        else:
            todo.append(r)
    hdr = {"Authorization": f"Bearer {token}"}
    fields = ("nameWithOwner stargazerCount pushedAt isArchived isFork diskUsage isSecurityPolicyEnabled "
              "securityPolicyUrl primaryLanguage{name} owner{login}")
    fetched: dict[str, dict] = {}
    for i in range(0, len(todo), 25):
        chunk = todo[i:i + 25]
        parts = [f'r{j}: repository(owner:{json.dumps(r.split("/")[0])}, name:{json.dumps(r.split("/")[1])}){{{fields}}}'
                 for j, r in enumerate(chunk)]
        try:
            resp = requests.post(f"{GH}/graphql", json={"query": "{" + " ".join(parts) + "}"},
                                 headers={**UA, **hdr}, timeout=30).json()
        except (requests.RequestException, ValueError):
            continue
        for j, r in enumerate(chunk):
            node = (resp.get("data") or {}).get(f"r{j}")
            if node:
                fetched[r] = node

    def pvr(repo: str) -> tuple[str, bool | None]:
        try:
            r = requests.get(f"{GH}/repos/{repo}/private-vulnerability-reporting", headers={**UA, **hdr}, timeout=20)
            return repo, r.json().get("enabled") if r.ok else None
        except (requests.RequestException, ValueError):
            return repo, None

    with ThreadPoolExecutor(16) as pool:
        for repo, enabled in pool.map(pvr, list(fetched)):
            fetched[repo]["pvr"] = enabled
            key(repo).write_text(json.dumps(fetched[repo]))
    out.update(fetched)
    return out


def _js_map() -> bool:
    try:
        from .jsmap import available
        return available()
    except ImportError:
        return False


def repo_from_url(url: str) -> str:
    url = re.sub(r"^git\+|^git://|^github:", lambda m: "https://" if m.group(0) == "git://" else
                 ("https://github.com/" if m.group(0) == "github:" else ""), (url or "").strip())
    if re.match(r"^[\w.-]+/[\w.-]+$", url):                     # npm shorthand "owner/repo"
        return url.removesuffix(".git")
    m = REPO_RX.match(url.replace("ssh://git@github.com", "https://github.com").replace("git@github.com:", "https://github.com/"))
    return f"{m.group(1)}/{m.group(2)}" if m else ""


def npm_info(name: str) -> dict:
    d = _json(NPM_LATEST.format(name.replace("/", "%2F")), f"npm-{name.replace('/', '__')}.json")
    r = d.get("repository")
    url = r.get("url", "") if isinstance(r, dict) else str(r or "")
    return {"summary": (d.get("description") or "")[:140], "repo": repo_from_url(url), "version": d.get("version", "")}


def npm_downloads(names: list[str]) -> dict[str, int]:
    """Monthly downloads; the bulk endpoint takes up to 128 unscoped names, scoped ones go one by one."""
    out: dict[str, int] = {}
    plain = [n for n in names if not n.startswith("@")]
    for i in range(0, len(plain), 128):
        chunk = plain[i:i + 128]
        d = _json(NPM_DOWNLOADS.format(",".join(chunk)), None) if len(chunk) > 1 else \
            {chunk[0]: _json(NPM_DOWNLOADS.format(chunk[0]), None)}
        for k, v in (d or {}).items():
            if isinstance(v, dict):
                out[k] = int(v.get("downloads") or 0)
    with ThreadPoolExecutor(8) as ex:
        scoped = [n for n in names if n.startswith("@")]
        for n, d in zip(scoped, ex.map(lambda n: _json(NPM_DOWNLOADS.format(n.replace("/", "%2F")), None), scoped)):
            out[n] = int((d or {}).get("downloads") or 0)
    return out


def _cwe_numbers(classes: list[str]) -> str:
    return ",".join(sorted({c.split("-")[1] for k in classes for c in CLASSES[k]}, key=int))


def npm_advisory_index(classes: list[str], pages: int = 10, refresh: bool = False,
                       package: str = "") -> dict[str, list[dict]]:
    """npm advisories (GitHub-reviewed) in the hunted classes, or every advisory of one package."""
    tag = package.replace("/", "__") if package else "-".join(sorted(classes))
    path = DIR / f"ghsa-npm-{tag}.json"
    if not refresh and _fresh(path, 86400):
        return json.loads(path.read_text())
    token = github_token()
    hdr = {**UA, "Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})}
    params = {"ecosystem": "npm", "type": "reviewed", "per_page": 100}
    if package:
        params["affects"] = package
    else:
        params["cwes"] = _cwe_numbers(classes)
    url, index = f"{GH}/advisories", {}
    for _ in range(pages):
        try:
            r = requests.get(url, params=params, headers=hdr, timeout=30)
        except requests.RequestException:
            break
        if not r.ok:
            break
        for a in r.json():
            cwes = [c["cwe_id"] for c in a.get("cwes") or []]
            rec = {"id": a["ghsa_id"], "cve": a.get("cve_id") or "", "published": (a.get("published_at") or "")[:10],
                   "summary": (a.get("summary") or "")[:160], "cwes": cwes, "classes": classify(cwes),
                   "fixes": [u for u in a.get("references") or [] if re.search(r"github\.com/[^/]+/[^/]+/(commit|pull)/", u)][:6],
                   "fixed": sorted({v.get("first_patched_version") or "" for v in a.get("vulnerabilities") or []} - {""})[:4],
                   "severity": a.get("severity", "")}
            for name in {v["package"]["name"] for v in a.get("vulnerabilities") or []
                         if (v.get("package") or {}).get("ecosystem") == "npm" and v["package"].get("name")}:
                index.setdefault(name, []).append(rec)
        nxt = re.search(r'<([^>]+)>;\s*rel="next"', r.headers.get("link", ""))
        if not nxt:
            break
        url, params = nxt.group(1), None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(index))
    return index


def npm_surface_names(classes: list[str], per_class: int = 120) -> dict[str, list[str]]:
    """Popular npm packages whose keywords say they handle untrusted input of a class."""
    words = {"path-traversal": ["archive", "unzip", "tar", "upload", "static"], "command-injection": ["shell", "exec", "ffmpeg"],
             "code-injection": ["template", "expression", "sandbox"], "deserialisation": ["serialize", "yaml"],
             "sql-injection": ["sql", "query-builder"], "ssrf": ["fetch", "proxy", "webhook", "scraper"],
             "xxe": ["xml", "svg"], "xss": ["markdown", "sanitize", "html"], "open-redirect": ["oauth", "redirect"],
             "prototype-pollution": ["merge", "deep-merge", "querystring", "dot-prop", "config"],
             "redos": ["parser", "validator", "user-agent"]}
    out: dict[str, list[str]] = {}
    for k in classes:
        for w in words.get(k, []):
            d = _json(f"{NPM_SEARCH}?text=keywords:{w}&size={min(250, per_class)}&popularity=1.0", f"npm-search-{w}.json")
            for o in d.get("objects", []):
                n = o.get("package", {}).get("name")
                if n and not NPM_NOT_SURFACE.match(n):
                    out.setdefault(n, [])
                    if k not in out[n]:
                        out[n].append(k)
    return out


# ----------------------------------------------------------------------------- scoring
@dataclass
class Candidate:
    name: str
    rank: int = 0
    downloads: int = 0
    repo: str = ""
    summary: str = ""
    advisories: list[dict] = field(default_factory=list)   # all advisories of the package
    matched: list[dict] = field(default_factory=list)      # advisories in the hunted classes
    stars: int = 0
    pushed_at: str = ""
    archived: bool = False
    language: str = ""
    size_kb: int = 0
    policy: bool | None = None
    ecosystem: str = "PyPI"
    pvr: bool | None = None
    scorecard: float | None = None
    checks: dict = field(default_factory=dict)
    surface: list[str] = field(default_factory=list)
    score: float = 0.0
    breakdown: list[tuple[float, str]] = field(default_factory=list)
    bounty: list[tuple[str, str]] = field(default_factory=list)
    excluded: str = ""

    def add(self, points: float, why: str) -> None:
        self.breakdown.append((round(points, 1), why))
        self.score = round(self.score + points, 1)

    def to_dict(self) -> dict:
        return asdict(self)


def _age_days(iso: str) -> float | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).total_seconds() / 86400


def prescore(c: Candidate, profile: str) -> None:
    """Cheap, offline part of the score (OSV history + downloads)."""
    if profile == "variant":
        n = len(c.matched)
        c.add(min(n, 5) * 1.5, f"{n} past advisor{'y' if n == 1 else 'ies'} in {', '.join(sorted({k for a in c.matched for k in a['classes']}))}"
              " -- bugs cluster: look for sibling call sites and incomplete fixes")
        newest = max((a["published"] for a in c.matched), default="")
        age = _age_days(newest)
        if age is not None and age < 730:
            c.add(2.0, f"latest one published {newest}: the code area is still live")
    else:
        if c.surface:
            c.add(1.5 * len(c.surface), f"handles untrusted input: {', '.join(c.surface)}")
        if not c.advisories:
            c.add(2.0, "no advisory ever published: little prior audit")
        elif len(c.advisories) <= 2:
            c.add(1.0, f"only {len(c.advisories)} advisory published")
    if c.downloads:
        pts = max(0.0, min(4.0, math.log10(c.downloads) - 4))
        c.add(pts, f"{c.downloads:,} downloads/month{f' (rank #{c.rank})' if c.rank else ''}: a fix protects many users")
    if c.rank and c.rank <= 150:
        c.add(-3.0, "top-150 package: heavily audited, competitive for newcomers")
    elif c.rank and c.rank <= 600:
        c.add(-1.0, "top-600 package: well audited")
    elif not c.rank and c.downloads > 200_000_000:          # npm has no rank list: use downloads instead
        c.add(-3.0, "200M+ downloads/month: heavily audited, competitive for newcomers")
    elif not c.rank and c.downloads > 40_000_000:
        c.add(-1.0, "40M+ downloads/month: well audited")
    if len(c.advisories) > 40:
        c.add(-1.0, f"{len(c.advisories)} advisories already: low-hanging fruit likely picked")


def enrich_score(c: Candidate) -> None:
    """Score the metadata fetched from PyPI, deps.dev and GitHub."""
    if c.archived:
        c.excluded = "archived repository: no one to fix it"
        return
    if not c.repo:
        c.add(-2.0, f"no GitHub repository found on {c.ecosystem}: harder to read and report")
    age = _age_days(c.pushed_at)
    if age is not None:
        if age <= 120:
            c.add(2.0, f"active: last push {int(age)} days ago (maintainers can ship a fix)")
        elif age > 730:
            c.add(-3.0, f"dormant: last push {int(age / 365)} years ago (fix and CVE are unlikely)")
    elif c.checks.get("Maintained") is not None:
        m = c.checks["Maintained"]
        c.add(2.0 if m >= 7 else (-2.0 if m <= 2 else 0.0), f"Scorecard 'Maintained' {m}/10")
    if c.pvr:
        c.add(2.0, "GitHub private vulnerability reporting is ON: report in-platform, GitHub CNA assigns the CVE")
    elif c.policy:
        c.add(1.0, "SECURITY.md present: disclosure channel documented")
    elif c.repo and c.policy is False:
        c.add(-1.0, "no security policy: you will need to find a private contact")
    if c.language:
        covered = {"Python"} | ({"JavaScript", "TypeScript"} if _js_map() else set())
        if c.language in covered:
            c.add(1.0, f"{c.language} code base: full VulnFlow code-map coverage")
        else:
            c.add(-1.5, f"mainly {c.language}: the code map covers only its {'/'.join(sorted(covered))} part")
    if c.size_kb > 300_000:
        c.add(-1.0, f"large repository ({c.size_kb // 1024} MB): slow to analyse")
    if c.scorecard is not None:
        if c.checks.get("SAST", 10) <= 0:
            c.add(0.5, "no SAST in CI (Scorecard): fewer bugs caught automatically")
        if c.checks.get("Fuzzing", 10) <= 0:
            c.add(0.5, "not fuzzed (Scorecard)")
    owner = c.repo.split("/")[0].lower() if c.repo else ""
    if owner in GOOGLE_ORGS:
        c.bounty.append(("Google Open Source VRP may reward this repository (check its scope list)",
                         "https://bughunters.google.com/open-source-security"))
    if ML.search(f"{c.name} {c.summary}"):
        c.bounty.append(("AI/ML project: check whether huntr lists it (bounties for AI/ML open source)",
                         "https://huntr.com"))
    if not c.bounty:
        c.bounty.append(("no bounty programme known: reward is the CVE and credit "
                         "(Internet Bug Bounty covers only selected core projects)", "https://hackerone.com/ibb"))


def candidates_for(profile: str, classes: list[str], index: dict, dl: dict, exclude: set[str]) -> list[Candidate]:
    out = []
    for name, (rank, count) in dl.items():
        if name in exclude:
            continue
        advs = index.get(name, [])
        matched = [a for a in advs if set(a["classes"]) & set(classes)]
        c = Candidate(name, rank, count, advisories=advs, matched=matched)
        if profile == "variant":
            if not matched:
                continue
        else:
            if NOT_SURFACE.search(name):
                continue
            hits = [k for k in classes if re.search(SURFACE[k], name.replace("-", " "), re.I)]
            if not hits:
                continue
            c.surface = hits
        prescore(c, profile)
        out.append(c)
    return sorted(out, key=lambda c: -c.score)


def _npm_candidates(profile: str, classes: list[str], pool: int, exclude: set[str], min_downloads: int,
                    refresh: bool, say) -> list[Candidate]:
    if profile == "variant":
        say("osv", "GitHub-reviewed npm advisories in the hunted classes")
        index = npm_advisory_index(classes, refresh=refresh)
        names = [n for n in index if n not in exclude]
        surface: dict[str, list[str]] = {}
    else:
        say("osv", "npm registry search (keywords of untrusted-input packages)")
        surface = npm_surface_names(classes)
        names = [n for n in surface if n not in exclude]
        index = {}
    say("downloads", f"npm downloads for {len(names)} packages")
    dl = npm_downloads(names)
    out = []
    for n in names:
        count = dl.get(n, 0)
        if count < max(min_downloads, 1000):
            continue
        advs = index.get(n, [])
        c = Candidate(n, 0, count, advisories=advs, matched=[a for a in advs if set(a["classes"]) & set(classes)],
                      ecosystem="npm", surface=surface.get(n, []))
        prescore(c, profile)
        out.append(c)
    say("prescore", f"{len(out):,} npm packages with at least 1,000 downloads/month")
    cands = sorted(out, key=lambda c: -c.score)[:pool]
    say("pypi", f"npm registry metadata for {len(cands)} candidates")
    with ThreadPoolExecutor(16) as ex:
        infos = list(ex.map(lambda c: npm_info(c.name), cands))
    for c, info in zip(cands, infos):
        c.summary, c.repo = info["summary"], info["repo"]
        if profile == "surface":
            confirmed = {k for k in classes if re.search(SURFACE[k], c.summary, re.I)}
            if not confirmed:
                c.add(-3.0, "keyword match but the npm description does not confirm untrusted input")
            c.surface = sorted(set(c.surface) | confirmed)
    return cands


def discover(profile: str = "variant", classes: list[str] | None = None, limit: int = 15, pool: int = 80,
             exclude: set[str] | None = None, min_downloads: int = 0, refresh: bool = False,
             progress: Callable[[str, str], None] | None = None, ecosystem: str = "PyPI") -> list[Candidate]:
    """Rank PyPI or npm projects for a hunting ``profile`` ("variant" or "surface")."""
    say = progress or (lambda stage, detail="": None)
    classes = classes or list(CLASSES)
    unknown = set(classes) - set(CLASSES)
    if unknown:
        raise ValueError(f"unknown class(es) {', '.join(sorted(unknown))}; choose from {', '.join(CLASSES)}")
    if ecosystem not in ECOSYSTEMS:
        raise ValueError(f"unsupported ecosystem {ecosystem!r}; choose from {', '.join(ECOSYSTEMS)}")
    if ecosystem == "npm":
        cands = _npm_candidates(profile, classes, pool, set(exclude or set()), min_downloads, refresh, say)
        return _finish(cands, profile, limit, say, "npm")
    say("osv", "OSV.dev PyPI advisory database")
    index = advisory_index(refresh)
    say("downloads", "top-pypi-packages (30-day downloads)")
    dl = {k: v for k, v in downloads(refresh).items() if v[1] >= min_downloads}
    say("prescore", f"{len(index):,} packages with advisories, {len(dl):,} popular packages")
    cands = candidates_for(profile, classes, index, dl, {norm(e) for e in exclude or set()})[:pool]
    say("pypi", f"PyPI metadata for {len(cands)} candidates")
    with ThreadPoolExecutor(16) as ex:
        infos = list(ex.map(lambda c: _json(PYPI.format(c.name), f"pypi-{c.name}.json").get("info", {}), cands))
    for c, info in zip(cands, infos):
        c.summary = (info.get("summary") or "")[:140]
        c.repo = repo_from_pypi(info)
        if profile == "surface":
            confirmed = {k for k in classes if re.search(SURFACE[k], c.summary, re.I)}
            if not confirmed & set(c.surface):
                c.add(-3.0, "name suggests untrusted input but the PyPI summary does not confirm it")
            c.surface = sorted(set(c.surface) | confirmed)
    return _finish(cands, profile, limit, say, "pypi")


def _finish(cands: list[Candidate], profile: str, limit: int, say, tag: str) -> list[Candidate]:
    """Scorecard, GitHub metadata, final ranking (both ecosystems)."""
    say("depsdev", "deps.dev OpenSSF Scorecard")
    with ThreadPoolExecutor(16) as ex:
        projects = list(ex.map(lambda c: _json(DEPSDEV.format(requests.utils.quote(f"github.com/{c.repo}", safe="")),
                                               f"depsdev-{c.repo.replace('/', '__')}.json") if c.repo else {}, cands))
    for c, p in zip(cands, projects):
        sc = p.get("scorecard") or {}
        c.scorecard = sc.get("overallScore")
        c.checks = {ch["name"]: ch.get("score", -1) for ch in sc.get("checks", [])}
        c.stars = p.get("starsCount", 0) or 0
    token = github_token()
    say("github", "GitHub activity, security policy, private vulnerability reporting"
        + ("" if token else " (skipped: no GITHUB_TOKEN / gh login)"))
    meta = github_meta(sorted({c.repo for c in cands if c.repo}), token)
    for c in cands:
        m = meta.get(c.repo)
        if m:
            c.repo = m.get("nameWithOwner", c.repo)
            c.stars = m.get("stargazerCount", c.stars)
            c.pushed_at = m.get("pushedAt") or ""
            c.archived = bool(m.get("isArchived"))
            c.language = (m.get("primaryLanguage") or {}).get("name", "")
            c.size_kb = m.get("diskUsage") or 0
            c.policy = bool(m.get("isSecurityPolicyEnabled"))
            c.pvr = m.get("pvr")
        enrich_score(c)
    say("rank", "")
    ranked, repos = [], set()
    for c in sorted((c for c in cands if not c.excluded), key=lambda c: -c.score):
        if c.repo and c.repo.lower() in repos:      # monorepos publish many packages: list the repo once
            continue
        repos.add(c.repo.lower())
        ranked.append(c)
    (DIR / f"last-{profile}{'' if tag == 'pypi' else '-' + tag}.json").write_text(
        json.dumps([c.to_dict() for c in ranked], indent=1))
    return ranked[:limit]


# ----------------------------------------------------------------------------- brief & add
def brief(package: str, home: Path, progress: Callable[[str, str], None] | None = None,
          ecosystem: str = "PyPI") -> dict:
    """Research brief for one package: its advisory history, the files its security fixes touched
    ("hot files" -- VulnFlow ranks findings there higher), and what to look for."""
    say = progress or (lambda stage, detail="": None)
    npm = ecosystem == "npm"
    name = package if npm else norm(package)
    say("osv", "advisory history")
    if npm:
        advs = sorted(npm_advisory_index([], package=name).get(name, []), key=lambda a: a["published"], reverse=True)
        ni = npm_info(name)
        info, repo = {"summary": ni["summary"], "version": ni["version"]}, ni["repo"]
    else:
        advs = sorted(advisory_index().get(name, []), key=lambda a: a["published"], reverse=True)
        info = _json(PYPI.format(name), f"pypi-{name}.json").get("info", {})
        repo = repo_from_pypi(info)
    code_ext = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx") if npm else (".py",)
    token = github_token()
    hot: dict[str, int] = {}
    commits = []
    say("fixes", f"files touched by {sum(len(a['fixes']) for a in advs)} fix references")
    hdr = {"Authorization": f"Bearer {token}"} if token else {}
    for a in advs[:25]:
        for url in a["fixes"]:
            m = re.search(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})", url)
            if not m:
                continue
            d = _json(f"{GH}/repos/{m.group(1)}/commits/{m.group(2)}", f"commit-{m.group(2)}.json", ttl=30 * 86400,
                      headers=hdr)
            files = [f["filename"] for f in d.get("files", [])
                     if f["filename"].endswith(code_ext) and not re.search(r"(^|/)(tests?|docs?|__tests__)/|test_|\.(test|spec)\.",
                                                                        f["filename"])]
            commits.append({"advisory": a["id"], "cve": a["cve"], "commit": url, "files": files})
            for f in files:
                hot[f] = hot.get(f, 0) + 1
    classes = sorted({k for a in advs for k in a["classes"]})
    data = {
        "package": name, "repo": repo, "summary": info.get("summary", ""), "latest": info.get("version", ""),
        "advisories": advs, "classes": classes, "fix_commits": commits,
        "hot_files": sorted(hot, key=lambda f: -hot[f]), "hot_counts": hot,
        "checklist": [
            *(f"{k}: re-check every call site of the sink that the {sum(k in a['classes'] for a in advs)} "
              f"past fix(es) patched -- siblings and bypasses of the guard" for k in classes),
            "diff the last security fix: does the guard cover encodings, symlinks, absolute paths, alternate APIs?",
            "run `vulnflow hunt` -- findings in the hot files are ranked higher",
        ],
    }
    data["ecosystem"] = ecosystem
    out = home / "briefs"
    out.mkdir(parents=True, exist_ok=True)
    fname = name.lstrip("@").replace("/", "-").lower() if npm else name      # = the target name `targets add` gives
    (out / f"{fname}.json").write_text(json.dumps(data, indent=2))
    return data


def add_target(name: str, scope_path: Path, dest: Path, repo: str = "", notes: str = "", ref: str = "",
               ecosystem: str = "PyPI") -> Path:
    """Shallow-clone a project's public repository (optionally at a tag/branch) and list it in the scope file."""
    if ecosystem == "npm":
        if not re.match(r"^(@[\w.-]+/)?[\w.-]+$", name):
            raise ValueError(f"not an npm package name: {name!r}")
        repo = repo or npm_info(name)["repo"]
        name = name.lstrip("@").replace("/", "-").lower()
    else:
        name = norm(name)
    if not repo:
        repo = repo_from_pypi(_json(PYPI.format(name), f"pypi-{name}.json").get("info", {}))
    if not repo:
        raise LookupError(f"no GitHub repository found for {name}; pass --repo owner/name")
    if ref and not re.match(r"^[\w.+/-]{1,100}$", ref):
        raise ValueError(f"unsafe ref {ref!r}")
    entry = f"{name}-{re.sub(r'[^A-Za-z0-9.]+', '-', ref).strip('-')}" if ref else name
    path = dest / entry
    if not path.exists():
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "--depth", "50", "--quiet", *(["--branch", ref] if ref else []), "--",
                        f"https://github.com/{repo}.git", str(path)], check=True, timeout=900)
    name = entry
    raw = yaml.safe_load(scope_path.read_text()) or {}
    if any(t.get("name") == name for t in raw.get("targets", [])):
        return path
    rel = os.path.relpath(path, scope_path.parent)
    block = (f"  - name: {name}\n    source: {rel}\n"
             f"    notes: {json.dumps(notes or f'github.com/{repo}, added by vulnflow discover')}\n")
    text = scope_path.read_text()
    new = text + ("" if text.endswith("\n") else "\n") + block
    parsed = yaml.safe_load(new)
    if not any(t.get("name") == name for t in parsed.get("targets", [])):   # targets: is not the last key
        raw.setdefault("targets", []).append({"name": name, "source": rel, "notes": notes or f"github.com/{repo}"})
        new = yaml.safe_dump(raw, sort_keys=False)
    scope_path.write_text(new)
    return path
