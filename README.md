# VulnFlow

**An open-source CLI for responsible CVE discovery: find a project worth auditing, run every
good analyser on it at once, investigate one finding from entry point to sink, prove it with a
harmless canary in a sandbox, and disclose it to the maintainers.**

VulnFlow does not reinvent analysers. It *orchestrates* mature ones and adds what an independent
researcher is missing: a target shortlist with reasons, one de-duplicated and categorised
finding list instead of seven reports, and a guarded workflow from finding to advisory.

![hunt](docs/img/hunt-board.png)

| Stage | Command | What happens | Built on |
|---|---|---|---|
| Find a target | `discover`, `brief`, `targets add` (`-e npm`) | ranks PyPI or npm projects by past advisories in a bug class, downloads, activity, disclosure channel; brief lists the files past security fixes touched | OSV.dev, top-pypi-packages, deps.dev (OpenSSF Scorecard), PyPI, GitHub GraphQL |
| Already public? | `known`, (inside `hunt` and `advisory`) | every CVE/advisory already published for the target, by package, version, commit and GitHub repository; at the end of a hunt and before an advisory every finding is re-checked: *known*, *variant of a fixed CVE*, or *related* | OSV.dev, GitHub security advisories, fix commits |
| Scope | (every command) | refuses targets not in `scope.yml`, rejects running services, audits everything | — |
| Hunt | `hunt`, `modules`, `console` | 60 detector modules (Python, JS/TS) + 8 analysers + **any tool you add** in parallel, plus the VulnFlow code map; live board | Semgrep (CVE-class + taint rules), CodeQL, SonarQube, Pysa, Bandit, osv-scanner, Trivy, Gitleaks, your tool files |
| Variants | `variants`, (inside `hunt`) | the target's published fix commits become Semgrep rules: the same dangerous call *without* the guard the fix added | GitHub commits, Semgrep |
| Prove statically | `certain`, `hunt -t certain` | symbolic execution with Z3: a finding only when an input passes every check on the path and reaches the sink; the witness is replayed in the sandbox | Z3, Docker |
| Verify a fix | `fixcheck`, `watch` | certain mode before and after a security fix: *bypass* (a witness still gets through), *holds*, *unmodelled*; `watch` checks the fixes of new advisories every day | GitHub, Z3 |
| Experiment | `prove`, `hunt --prove` | the functions behind the best-ranked findings are loaded alone in the sandbox and called with canary inputs: a check that refuses `../x` but accepts a variant, input that reaches a shell, SQL text, HTTP client, redirect, HTML, template, `eval`, deserialiser or file call unchanged, a parser or regex with measured super-linear time; the evidence re-ranks the list | Docker, the standard library |
| Fuzz | `fuzz` | coverage-guided fuzzing of the parsers and extractors, in the sandbox: path escapes, hangs, memory exhaustion, crashes | Atheris (libFuzzer), Docker |
| Reachability | `reach`, (inside `hunt`) | does the target call the functions a dependency advisory's fix changed? *called* / *imported* / *never imported* | OSV.dev, fix commits |
| Second opinion | `ai-triage` (**opt-in**) | Claude reviews a finding with its code; previewed, confirmed, redacted, advisory only | Anthropic API (claude-opus-5-5) |
| Measure | `bench` | recall on historical CVEs at the commit before their fix | OSV.dev, GitHub |
| Merge | (inside `hunt`) | CWE harmonisation, cross-tool de-duplication, known-CVE filter, category, explainable rank | OSV schema |
| Investigate | `explore`, `show`, `findings` | full-screen explorer: Flows, Sinks, Sources, Entry points, Dependencies, Secrets, Config | Textual, rich |
| Prove | `poc`, `verify`, `selftest` | canary PoC, 3 runs in a no-network, read-only, non-root sandbox; re-run on the fixed release | Docker |
| Disclose | `advisory`, `case` | CVSS 3.1 + OSV-schema advisory, contact discovery, 90-day embargo, drafted (never sent) e-mail | `cvss`, OSV schema, SARIF, DefectDojo |

Read **[ETHICS.md](ETHICS.md)** before use.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,js]"               # js: JavaScript/TypeScript code map; ai: opt-in AI triage
vulnflow setup                        # scope file, Docker, then pick the analysers to download (sizes shown)
vulnflow tools status --watch         # (other terminal) progress of a long download, e.g. CodeQL's 657 MB

vulnflow discover                     # shortlist of projects + why
vulnflow known onnx                   # CVEs already published for it (OSV.dev + GitHub)
vulnflow brief onnx                   # past advisories, fix commits, hot files
vulnflow targets add onnx             # shallow clone + scope.yml entry (asks first); --ref TAG for a release
vulnflow hunt onnx --explore          # all analysers + code map + re-check against published CVEs
vulnflow prove onnx                   # experiments in the sandbox on the top findings (~2-3 minutes)
vulnflow fuzz onnx --time 300         # fuzz its parsers in the sandbox
vulnflow reach onnx                   # which vulnerable dependencies does it actually call?
vulnflow discover -e npm -c prototype-pollution   # the same for npm
vulnflow manual                       # man page; `vulnflow manual tools` = how to add your own analyser
```

`vulnflow setup` lists every analyser with its download size and what the size covers
(CodeQL 627 MB download / 2.1 GB on disk, SonarQube 1.25 GB of images and ~2 GB RAM, Semgrep
60 MB, ...) and installs the ones you choose: numbers (`1,3`, `2-4`), names, `all`, `missing` or
`none`. Non-interactive: `vulnflow setup -t semgrep,codeql`, `--all`, `-y`.

**Tracking a download.** CodeQL is a single 657 MB file from GitHub releases. `vulnflow tools
status` prints bytes, percent, the installer's pid and the last write; `--watch` shows a live
bar with speed and time left. An interrupted download resumes where it stopped: run `vulnflow
tools install codeql` again.

## Finding a target

Choosing a random website does not work for CVE research: you need the source code, a
maintainer who can ship a fix, and a channel to report to. `vulnflow discover` builds a
shortlist from public data only (it never touches the projects):

* **variant profile** (default): projects that already had advisories of the class you hunt
  (`-c path-traversal -c command-injection ...`). Bugs cluster: incomplete fixes and sibling
  call sites are the richest source of new CVEs.
* **surface profile** (`-p surface`): popular projects whose job is to handle untrusted input
  (archives, templates, XML, URLs, markup) but that have little or no advisory history.

Each point of the score comes with a reason: past advisories and their recency, monthly
downloads (impact), a penalty for the top-150 packages (heavily audited, competitive), last
push (can they ship a fix?), GitHub private vulnerability reporting and SECURITY.md
(disclosure channel), primary language (the code map covers Python), Scorecard SAST/fuzzing.
Bounty hints are conservative: Google OSS VRP for Google-owned repositories, huntr for AI/ML
projects, otherwise "the reward is the CVE and the credit". Always check the programme's scope.

`vulnflow brief PKG` reads the package's advisory history, follows the fix commits on GitHub and
lists the files they touched. `hunt` ranks findings in those *hot files* higher.

## What is already published

`vulnflow known TARGET` works on any project: for an in-scope target it identifies the source
tree (package manifests for PyPI, npm, Go, crates.io, Packagist, Maven, RubyGems, NuGet; the
version; the git remote and HEAD commit), otherwise it takes a package name (`-e npm`, ...).
It queries OSV.dev by package, by version (which advisories *affect this version*) and by
commit, plus the GitHub repository's own security advisories, merges them by alias, and follows
the fix commits to the files they changed. A PyPI name that belongs to another GitHub project
is detected and ignored.

During `hunt` the lookup runs while the analysers do; at the end every finding is **re-checked**
against a fresh lookup, and `advisory` checks once more before writing anything:

| verdict | rule | effect |
|---|---|---|
| **known** | same CWE family, and the fix changed this file or the advisory names the file/function, and this version is affected | status KNOWN: upgrade advice, not a new CVE; `advisory` refuses |
| **variant** | same class and place, but this version is *fixed* | stays in the queue, ranked hot: incomplete fix or sibling call site |
| **related** | this version is affected by a same-class advisory, location not confirmed | listed with the advisory: compare before reporting |

Example: `vulnflow targets add py7zr --ref v0.20.0` then `hunt` reports 7 advisories (4 from
OSV, 3 GitHub-only advisories that have no CVE yet), all affecting 0.20.0, and flags the one
path finding as *related* to the published arbitrary-file-write advisory.

## One list of findings, in taint-analysis terms

The **code map** (`vulnflow/codemap.py`) parses the Python sources and records:

* **entry points**: web routes (Flask, FastAPI, Django URLconf), CLI commands, `__main__`,
  console scripts and, for libraries, the public API;
* **sources**: HTTP request data, command-line arguments, stdin, environment, network input,
  archive member names, entry-point parameters;
* **sinks** by CWE: command execution (78/88), eval/exec (95), deserialisation (502), path
  operations (22), SQL (89), outbound requests (918), templates (1336), XSS (79), redirects
  (601), XML parsers (611), temp files (377);
* **flows** source → sink through inter-procedural function summaries, with a confidence that
  drops when a guard or sanitiser for that CWE is on the path.

Every analyser's result is mapped to a CWE, merged with the other tools' results at the same
location, and given a **category**: sink, source, entry point, dependency, secret, config or
security check under review (guard) or other weakness. The rank is a sum of explained points, shown by `vulnflow show ID`.

## Detector modules and the console

60 detector modules (56 Python, 4 JavaScript / TypeScript) in two kinds: **sinks** (outside data reaches a dangerous operation) and
**guards** (a security check exists: can it be bypassed?). Each carries the CVEs that inspired it and
code it must and must not report.

```
$ vulnflow console
vulnflow > search redos
vulnflow > use python/guard/*
vulnflow module(12 modules) > set TARGET onnx
vulnflow module(12 modules) [onnx] > run
vulnflow module(12 modules) [onnx] > show 9a095a1503
```

`vulnflow modules list | info | test | run` do the same from the shell, resource scripts replay console
sessions (`console -r docs/examples/console/audit.rc`), and `hunt` runs all modules by default. Adding a
module is one Python function: [docs/MODULES.md](docs/MODULES.md), example
[docs/examples/modules/flask_debug.py](docs/examples/modules/flask_debug.py). The scope guard and the
audit log apply to every console command; modules contain no payloads and never run the code they read.

`vulnflow sweep -m python/xxe/*` runs modules over every project in the scope file and shows one queue;
`--precise` keeps the modules that often pointed at the CVE. `modules list` shows that record for each
module, and `show ID` lists what to check by hand.

The order of the findings comes from an additive model fitted on historical CVEs; `vulnflow show ID`
prints every feature with its points.

## Experiments: from suspicion to evidence

A finding says "this looks dangerous". `vulnflow prove TARGET` (or `hunt --prove`) tries it. For the
functions behind the 150 best-ranked findings, plus every function that looks like a security check, a
regular expression or a parser, VulnFlow loads the single function inside the sandbox (other project files
on demand, missing libraries as stubs or mocks) and calls it:

| result | meaning | example |
|---|---|---|
| **bypass** | the check refuses a plainly bad input and accepts a variant of it | `safe_join(base, "../x")` raises, `safe_join(base, "../base-other/x")` returns a path outside `base` |
| **unguarded** | a bad input has its effect and nothing stops it | an extractor writes `../vf_out.txt` outside its directory; a pickle canary runs |
| **reached** | with everything else mocked, the input arrives unchanged at a sink | `vf; canary` recorded as a shell command; `vf' canary` closes a quoted SQL string; `http://127.0.0.1:81/vf` handed to `requests` |
| **slow** | measured super-linear time, with the input | `'' + ' ' x 8704 + '\0'`: 2.6 s, growth exponent 2.1 |
| **held** | every variant was refused | the check did its job for these inputs |

Every input is a canary (a marker file, a marker string, a pickle that creates an empty directory in the
container's `/tmp`), shells, processes, databases and sockets are recorders, and the container has no
network and a read-only copy of the source. The evidence is attached to the findings of the same function
and class (`show ID` prints the experiment and its input), proofs no analyser predicted become findings of
category *proof*.

**What it does for the ranking: little.** On the 294 tuning cases the experiments ran on 136 functions
per project (median 112 s) and gave evidence in 259 projects, mostly in code the fix did not touch. Of
1,261 proofs that no analyser had predicted, 5 were in the fixed function. With one ranking feature per
kind of evidence, the cross-validated top 10 did not improve (44.2% vs 44.6%). The ranking therefore keeps
two features: a function that was tested loses a little (−0.21), and attacker text that reached an SQL,
command, code, template, loader or redirect sink gains (+0.84). 27% of the SQL hits were in the fixed
function, against a base rate of 0.8%. Findings that only an experiment produced lose 0.83. The
cross-validated top 10 is 44.9%, the same within noise. The value of an experiment is the input it
gives you to check by hand, not a better order. 58% of the experiments end *inconclusive*: a third run out of the
150 s budget, a quarter crash in the function or its stand-ins, a quarter cannot call the function with
the input, and a tenth need a library that is not in the image (`vulnflow prove --time` raises the budget).

A result is evidence about one function, not a vulnerability: whether an attacker can call it with that
input is for you to decide. See [ETHICS.md](ETHICS.md).

## Proofs: certain mode, patch verification, watch

`vulnflow certain TARGET` (or `hunt -t certain`; needs `pip install 'vulnflow[certain]'`) reports only what it can
prove. It executes the target's Python code symbolically, without importing or running it. Attacker inputs are Z3
strings, and every check on the path (regular expressions, `replace()` sanitisers, `startswith` and `commonpath`
containment, `realpath`) becomes a constraint. A finding is reported only when the solver finds a **witness**: values
that pass every check and reach the sink in a dangerous form. Examples are `....//etc/passwd` past
`replace("../", "")`, or `' or 1=1-- ` closing a quoted SQL literal. Code it cannot model ends the path, so it stays
silent instead of guessing. Every assumption it makes ("line 418: the config flag is true") is printed with the
witness. By default each witness is then replayed against the real function in the no-network sandbox. A witness that
works there gets `witness confirmed`; one that does not gets `witness held`.

On the 293 tuning cases certain mode reports 585 findings (2.0 per project, against a median of 65 for the full
hunt). It proves the CVE in the fixed function for 25 of them: SQL 5/13, deserialisation 5/19, path traversal 9/66,
open redirect 3/23, code injection 2/27, command injection 1/19, and none yet for SSRF, XSS or XXE. It is a precision
tool, not a recall tool: adding its findings to the full hunt left the cross-validated top 10 at 44.6 % (measured with
the version that proved 21).

**Patch verification.** `vulnflow fixcheck COMMIT_URL` rebuilds the code just before and just after a security fix:
the changed files and the project modules they import, read from GitHub. It then runs certain mode on the functions
the fix changed:

| verdict | meaning |
|---|---|
| **bypass** | a witness from request, archive or network data still reaches the sink in the fixed code |
| **bypass-param** | the same, but the witness enters as a function parameter: real only if some caller passes attacker data unchanged |
| **holds** | the bug is proven before the fix and no witness exists after it (within the model) |
| **unmodelled** | no witness on either side |

On the 66 path-traversal fixes of the tuning set, 8 hold with the original bug proven, 56 are unmodelled, none is a
bypass, and 2 are *bypass-param*. In both of those, the callers validate the value (a URL split on `/`, a sanitised
name), which is why parameter witnesses get their own verdict.

**`vulnflow watch`** runs patch verification on the fixes of every new advisory: of the in-scope targets, or with
`--feed` of every GitHub-reviewed PyPI advisory. Bypasses are listed first, and one JSON report is written per day
(meant for cron). It reads public data only and never runs the code. A bypass is a lead for private disclosure
through the project's security policy, never for a public issue.

**Guards learned from fixes.** `scripts/mine_guards.py` compares the fixed functions of the tuning cases before and
after the patch, and keeps the checks that the fixes of at least two projects added (`data/fix_guards.json`: 43
checks, 28 of them for path traversal). Findings whose function already contains one get the note *learned guard
present*. Measured leave-one-repository-out, the signal does not improve the ranking (cross-validated top 10: 44.6 %
with and without it), so it explains findings but does not reorder them.

## More analysers: Pysa and JavaScript modules

**Pysa** (`vulnflow tools install pysa`, then `-t pysa`) is Meta's interprocedural taint analyser. It runs in its own
virtual environment, pinned to pyre-check 0.9.25, the last release built on Pyre's own type checker. The framework
models it ships describe Flask and werkzeug versions that no longer exist, so VulnFlow passes its own instead: small
Flask and Django stubs whose request attributes are sources, and model queries for route handlers and views. Only the
target's code is type-checked, about 650 MB of memory for a small project. It is opt-in.

**JavaScript / TypeScript modules** (tree-sitter) cover the npm bug classes that have no dangerous call to find:
- recursive merges and path setters that never compare the key with `__proto__`;
- `resolved.startsWith(root)` without a separator;
- ReDoS regex literals;
- `child_process.exec` with a command built from values.

They are measured on 160 GitHub-reviewed npm fixes (`bench/npm-modules.json`, `scripts/js_modules_eval.py`). Only the
changed files at both commits are read, so nothing is cloned.

| | recall in the fixed function | pair-correct (silent after the fix) | findings |
|---|---|---|---|
| written before the set was drawn | 30/160 | 20 | 92 |
| after tuning on the even-numbered half | dev 22/80, **test 16/80** (13 before) | 25 | 111 |

## The explorer

`vulnflow explore TARGET` (or `hunt --explore`). Tabs: Flows, Sinks, Sources, Entry points,
Dependencies, Secrets, Config, Other, All. The Sources and Entry points tabs list the whole
attack surface and the flows starting there. Keys: `c` confirm, `x` false positive, `p` canary
PoC, `v` verify in the sandbox, `a` advisory, `n` note, `e` open in `$EDITOR`, `/` filter,
`h` show/hide known and false-positive findings, `q` quit. The explorer calls the same guarded
functions as the CLI, so the scope check and the audit log apply.

![explorer](docs/img/explore-flows.png)
![sources](docs/img/explore-sources.png)

## Demo

Video: [docs/demo/vulnflow-demo.mp4](docs/demo/vulnflow-demo.mp4) (60 s). Recording:
[docs/demo/vulnflow-demo.cast](docs/demo/vulnflow-demo.cast) (`asciinema play`, or open
[docs/demo/index.html](docs/demo/index.html)). Transcript: [docs/demo/demo-transcript.txt](docs/demo/demo-transcript.txt).
Script: `scripts/demo.sh` (render with `scripts/cast2mp4.py`). Final report: [docs/report/report.pdf](docs/report/report.pdf).

`--plain` (or `NO_COLOR`, `CI`, a pipe) turns off colours and animation for logs and CI.

## Repository layout

```
vulnflow/            cli (Typer), ui (rich), explore (Textual), workflow, hunt, codemap, discover,
                     known (published CVEs + re-check), plugins (tool files), installer (setup),
                     adapters/ (semgrep, codeql, sonarqube, bandit, osv-scanner, trivy, gitleaks, sarif),
                     tools (registry + sandboxed runner), normalize, triage, scope, store,
                     sandbox, verify, advisory, disclosure, exporters/
                     modules/ (detector modules), ranker (learned order), console,
                     jsmap (JS/TS code map), fixes (fix commits), variants, fuzz, reach, bench, ai
rules/               Semgrep rules: CVE-class patterns and taint-mode rules; codeql/python-library (library-API pack)
bench/               benchmark sets (tuning, sealed heldout3) and results
poc_templates/       canary PoC templates + sandbox self-test
labs/tinyarchive/    intentionally vulnerable library v1.0 and fixed v1.1 (our own target)
tests/               pytest suite: scope guard, code map, adapters, merge, discovery, CLI, explorer
docs/                proposal, report, demo, screenshots, man/ (vulnflow.1, vulnflow-tools.5),
                     examples/tools/ (tool files)
```

## Adding your own tool

Any analyser that writes SARIF, Semgrep JSON, JSON or JSON Lines joins the workflow with a YAML
file and no code; it then appears in `setup` (with its size), `doctor`, `tools list`, runs in
`hunt`, and its results are merged, categorised, ranked and re-checked like the built-in ones.

```bash
vulnflow tools add mytool                         # ./vulnflow-tools/mytool.yml (template), --user for all projects
$EDITOR vulnflow-tools/mytool.yml                 # binary/pinned image, command with {src} {out}, output format
vulnflow tools validate mytool --target TARGET    # run it once and show what VulnFlow parsed
vulnflow hunt TARGET -t mytool,semgrep,codeql
```

Working examples: [docs/examples/tools/ruff-security.yml](docs/examples/tools/ruff-security.yml)
(SARIF on stdout) and [docs/examples/tools/bandit-json.yml](docs/examples/tools/bandit-json.yml)
(JSON field mapping). Tools that need code (an API, a server) register a Python `Adapter`
through the `vulnflow.adapters` entry point. The complete reference is the man page
[vulnflow-tools(5)](docs/man/vulnflow-tools.5) (`vulnflow manual tools`); all commands are in
[vulnflow(1)](docs/man/vulnflow.1). A one-off SARIF report can still be imported with
`vulnflow hunt TARGET --sarif report.sarif`.

## In a team and in CI

A hunt ranks everything it finds. To adopt the tool on a codebase, keep the queue to what a reviewer must
look at (all three filters run after ranking; filtered findings stay visible with `findings --all`):

```bash
vulnflow hunt TARGET                              # first run: review, mark false positives
vulnflow baseline create TARGET --reason "accepted at adoption"   # writes .vulnflow-baseline.json: commit it
vulnflow hunt TARGET                              # now only findings that are not in the baseline
vulnflow hunt TARGET --diff-base origin/main --fail-on high       # a pull request: changed code only, exit 1
```

* **Baseline**: entries are keyed on the file, the weakness class and the text of the flagged line, so they
  survive edits elsewhere in the file. `vulnflow baseline show TARGET` lists stale entries.
* **Inline**: `# vulnflow: ignore[CWE-22] archive names are checked by the caller` on the flagged line or
  the line above (`//` in JS/TS). A suppression without a reason is reported.
* **Changed code**: with `--diff-base REF`, only findings on lines changed since the merge base, or in a
  function with a changed line (a removed check makes an unchanged sink line new).

Suppressed results are exported to SARIF as suppressions, so GitHub code scanning and DefectDojo show them as
dismissed. `vulnflow findings --json` follows the versioned schema
[findings.schema.json](vulnflow/schemas/findings.schema.json).

**Guarded findings**: a code finding whose sink values were all validated before it, in the same function or by
every caller in the file, by a check that leaves on failure (an allow-list, `realpath` + `commonpath` containment,
`is_relative_to`, `startswith(base + os.sep)`, or `--` before every variable argument of a process) drops to `info`
with the reason, below the review floor and out of any `--fail-on` gate. Incomplete checks are not accepted.

**GitHub Action**: runs several analysers, merges their results (one finding per file, line and weakness class),
reports only changed code in pull requests, and writes annotations, a job summary with a per-analyser table (raw
results, merged, found only by it, duplicates removed), an optional pull-request comment updated on every push, and
SARIF for code scanning. When the gate fails, the run's open findings are uploaded as a ready-to-commit
`.vulnflow-baseline.json` (artifact `vulnflow-baseline`).

```yaml
permissions: {contents: read, security-events: write, pull-requests: write}
steps:
  - uses: actions/checkout@v5
    with: {fetch-depth: 0}
  - uses: IamdLite/vulnflow@v0        # latest 0.x release; or pin @v0.8.0
    with:
      fail-on: high
      tools: modules,semgrep,bandit,codeql,osv-scanner,trivy,gitleaks   # default: modules,semgrep,bandit
      comment: true
```

Live example: [IamdLite/pygoat pull request #2](https://github.com/IamdLite/pygoat/pull/2).

**pre-commit** (detector modules only, about a second per thousand lines; nothing is written to the repository):

```yaml
- repo: https://github.com/IamdLite/vulnflow
  rev: v0.8.0
  hooks: [{id: vulnflow}]
```

**Security of the tool itself**: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) (untrusted repositories, the sandbox, optional gVisor with `VULNFLOW_DOCKER_RUNTIME=runsc`).

**Development**: `uv sync --extra dev` installs the pinned versions from `uv.lock`; CI runs `ruff check`,
`mypy` (core modules), the tests on Python 3.11 to 3.13 with coverage, a wheel build and a self-scan.

## Results

* Lab target: the 3 seeded weaknesses (CWE-22, CWE-78, CWE-502) are found as sinks with flows
  (zip slip: high confidence); on the fixed v1.1 every flow is downgraded to low and no flow
  finding is emitted; each PoC reproduces 3/3 on v1.0 and 0/1 on v1.1.
* PyGoat (deliberately vulnerable Django/Flask app): 1,100 raw results from 5 analysers →
  746 unique; 360 known dependency advisories separated; 56 sinks, 18 with a source-to-sink
  flow (17 high), 51 code findings confirmed by two or more tools. The top 8 are the labs'
  intended bugs (deserialisation, eval, SQL injection, path traversal, SSRF, XXE).
* CodeQL 2.20.1 (security-extended) on PyGoat: 83 results in 32 s; 55 sinks, 54 with a
  high-confidence flow, 8 confirmed by both CodeQL and the code map.
* **Benchmark**: see [Measured recall](#measured-recall) below.
* **Fuzzing** py7zr 0.20.0 found within 5 minutes a 203-byte archive that makes `extractall` loop
  forever (CWE-835). The bug was fixed upstream in 1.1.4 ("raise Bad7zFile when decompression makes
  no progress"), so it is a validation, not a new CVE.
* **JavaScript map**: the prototype-pollution CVEs of mixin-deep 1.3.1 (including its incomplete
  `__proto__`-only guard), set-value 2.0.0, deep-extend 0.5.0 and dot-prop 4.2.0 are flagged.
  The fixed releases and Express 4.18.2 produce no finding. Hunting set-value 2.0.0 matches the
  finding to CVE-2021-23440 as already known.
* **Reachability** on PyGoat: out of 30 dependency advisories, 3 critical ones are *called*: two
  Pillow advisories on `ImageMath.eval` (one is CVE-2022-22817) and PyYAML `yaml.load` (CVE-2020-1747) and 18 are never
  imported by the code.
* 199 automated tests (offline: network lookups and the AI client are stubbed); every module is tested on
  its own examples, and every oracle on toy code in the sandbox (skipped without Docker).

## Measured recall

Each case is a published PyPI CVE with a single fix commit. VulnFlow hunts the project at the commit
*before* the fix, without the published-CVE check. A case counts as found at function level when a
finding of the same weakness class lies in a function the fix changed. v0.5 and v0.6 = modules + code
map + Semgrep + Bandit; v0.4 = code map + Semgrep + Bandit.

| sealed set | version | function | file | in the top 10 | top 10 by chance* | first | median findings |
|---|---|---|---|---|---|---|---|
| **4** (66 projects) | **v0.8** | **62.1%** (50-73) | **71.2%** | **30.3%** (21-42) | 6.4% | 3.0% | 240 |
| **3** (68 projects) | v0.4 as shipped | 29.4% | 35.3% | 17.6% | 8.5% | 7.4% | 124 |
| | v0.4 with its bugs fixed | 30.9% | 38.2% | 20.6% | 8.8% | 8.8% | 124 |
| | v0.5 | 63.2% (51-74) | 70.6% | 30.9% (21-43) | 12.7% | 7.4% | 212 |
| | **v0.6** | **64.7%** (53-75) | **75.0%** | **36.8%** (26-49) | 12.8% | 10.3% | 218 |
| 2 (94 projects) | v0.4 as shipped | 11.7% | 23.4% | 10.6% | 8.3% | 6.4% | 28 |
| | v0.4 with its bugs fixed | 11.7% | 23.4% | 10.6% | 8.3% | 6.4% | 28 |
| | v0.5 | 37.2% (28-47) | 60.6% | 26.6% (19-36) | 18.5% | 7.4% | 53 |
| 1 (82 projects) | v0.4 as shipped | 30.5% | 31.7% | 23.2% | 14.1% | 15.9% | 34 |
| | v0.4 with its bugs fixed | 31.7% | 32.9% | 25.6% | 15.4% | 17.1% | 34 |
| | v0.5, first build | 50.0% (39-61) | 61.0% | 37.8% (28-49) | 20.3% | 23.2% | 50 |

*How often the top 10 would contain the bug if the same findings were put in random order. Brackets:
95% confidence interval.

How to read this:

* **Every set was measured once, with the code frozen before, on repositories that occur in no other
  set.** Only afterwards were its misses studied and added to the tuning data. Set 3 is the newest and
  has never been used for tuning. The tuning data behind v0.6 are 293 cases; figures on them (65% at
  function level) are optimistic.
* **The step that counts is v0.4 → v0.5/0.6.** On set 3, v0.6 finds 24 bugs v0.4 missed and loses none
  (exact McNemar test, p < 0.0001). From v0.5 to v0.6 the gain is small: one more bug found, five more
  and one fewer in the top 10 (p = 0.22, not significant).
* **The sets differ a lot.** Set 2 is mostly path traversal and denial of service and the hardest; set 3
  allows larger repositories (longer lists) and caps every class. Expect something between 37% and 65%.
* **By class on set 3:** deserialisation 86% (7 cases), SSRF 80% (5), path 75% (16), XSS 62% (8), command
  60% (5), code 45% (11), denial of service 33% (9). Small numbers.
* **Set 4 (v0.8, measured once)** holds the same function recall as set 3 on a harder draw — more
  code injection (16 cases, 50%) and XSS (8, 50%) — but ranks worse: top 10 30.3%, the right finding
  first in only 2 of 66. By class: deserialisation 100% (6), open redirect 75% (4), path 69% (16),
  command 57% (7), code / redos / SSRF / XSS 50%. The review queue (priority ≥ 3.0) shows a median of
  160 of the 240 findings and folds none that were found. Adding certain mode changes nothing material
  (function recall unchanged at 62.1%, top 10 30.3% → 31.8%, one more bug ranked first).
* **Ranking is the weak point.** The first finding is right in one project out of ten. Sixteen more
  features, gradient boosting, extremely randomised trees and ranking whole functions were tried: none
  moved the cross-validated top 10 by more than 1.5 points. What is left needs reading the code.
* **CodeQL adds no recall here.** On 24 random tuning cases it found 2 bugs on its own, both already
  found by v0.5, but with few findings (median 3); one case ran out of memory.
* Many of the misses are out of reach: logic errors, version bumps, missing limits, or an advisory filed
  under another weakness class.
* This measures re-finding known bugs. **VulnFlow has not produced a new CVE yet.** A 2026-12-05 hunt of
  six high-traffic PyPI projects (`docs/hunt-2026-12-05.md`) found no exploitable bug: the mature targets
  were already hardened where the scanner pointed.

**Correction to the v0.4 figures.** From the moment the CodeQL pack was added under `rules/`, Semgrep
rejected the whole rule folder and every benchmark and hunt ran without it; VulnFlow did not show the
failure. The published "code map + Semgrep + Bandit" figures (function 27.5% → 35.0%, file
42.5% → 52.5%) are therefore code map + Bandit, on the 40 cases that were also used for development.
The cause is fixed, has a regression test, and `bench` now lists tools that failed.

```bash
vulnflow bench run --set heldout3        # the sealed set; ~15 minutes plus the checkouts
vulnflow bench report bench/results/*heldout3*
python scripts/tune.py --dump            # tuning cases only: writes features.pkl (analysers cached, ~3 min)
python scripts/train_ranker.py features.pkl 0.016   # how the ranking weights were fitted
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [ETHICS.md](ETHICS.md).
