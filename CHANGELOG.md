# Changelog

## 0.8.1 (2026-12-16)

* Published on PyPI: `pip install "vulnflow[analysers]"`. Releases are uploaded by `.github/workflows/release.yml`
  through PyPI trusted publishing (no stored token).
* `vulnflow init` / `setup` no longer list the lab target outside a checkout of this repository: after a pip install it
  made every command fail with a scope error. The scope file then starts with no target and a commented example.
* README rewritten: short, CI first, current screenshots; the complete manual moved to `docs/GUIDE.md`. The v0.2 demo
  video, its asciinema recording and the scripts that made them were removed.

## 0.8.0 (2026-12-16)

Making the output usable by a team; scanning and ranking are unchanged, so benchmark results stay comparable.

* `vulnflow baseline create|show` and `.vulnflow-baseline.json`: later hunts report only findings that are not in the
  baseline. Entries are keyed on file, weakness class and line text, not on the line number.
* Inline suppressions: `# vulnflow: ignore[CWE-22] reason` (or `//` in JS/TS); a missing reason is reported.
* `hunt --diff-base REF`: only findings in code changed since the merge base (changed lines and changed functions).
* `hunt --fail-on SEVERITY`: exit code 1 for CI.
* SARIF output marks suppressed results (`inSource` / `external`); `findings --json` with the versioned schema
  `vulnflow-findings/1`.
* GitHub Action (`action.yml`) and pre-commit hook (`vulnflow-precommit`).
* `vulnflow export github`: workflow annotations on the flagged lines and a Markdown job summary (reported
  findings only; what was left out and why). The action writes both and installs VulnFlow from its own checkout.
* SARIF: the rule id carries the severity (`CWE-78/B602/high`), because GitHub code scanning reads
  `security-severity` per rule while VulnFlow rates each finding; `export sarif --omit-suppressed inline` leaves out
  lines reviewed in the code, since GitHub ignores SARIF suppressions (the action uses it).
* Fix: a hunt reported (and `--fail-on` failed on) findings of earlier hunts in the same workspace whose code had
  since been fixed; it now reports this run's findings (earlier ones stay in the store for history). The benchmark
  uses a fresh store per hunt and is unaffected.
* Fix: VulnFlow's Semgrep rules and CodeQL library pack were not in the wheel (a pip-installed VulnFlow ran Semgrep
  without them); they now live in `vulnflow/data/rules` (`rules/` is a symlink).
* `bench run --paired`: hunts the fixed revision too; reports the pair-correct rate (found before the fix, silent in
  the fixed functions after it) and findings per 1,000 lines.
* Hardening: paths reported by analysers and plugins, and symlinks in the target, can no longer make VulnFlow read
  files outside the target (`adapters.base.inside`); opt-in gVisor runtime (`VULNFLOW_DOCKER_RUNTIME=runsc`);
  docs/THREAT_MODEL.md.
* Engineering: `uv.lock`, ruff (pyflakes, bugbear, security rules) and mypy on the core modules in CI, a
  Python 3.11-3.13 test matrix with coverage, a wheel build check.
* Dogfooding: VulnFlow's own findings (160, reviewed) are accepted in its `.vulnflow-baseline.json`; the CI self-scan
  fails on any new high-severity finding.

One answer from many analysers in CI:

* The action runs any of VulnFlow's modules, Semgrep, Bandit, CodeQL (from the runner's toolcache), OSV-Scanner,
  Trivy and Gitleaks (pinned Docker images) in one hunt (`tools:` input) and merges their results into one finding per
  file, line and weakness class.
* The job summary and an optional pull-request comment (`comment: true`, updated in place) show, per analyser, its raw
  results, the merged findings it appears in, what it found alone and what another analyser confirmed, and its time;
  then why each left-out finding is not reported (baseline, unchanged code, guarded).
* **Guarded findings** (`vulnflow/validated.py`): a sink whose every variable input passed a complete check before it,
  in the same function or in every caller in the file, is marked guarded (severity info, ranked down, no annotation,
  left out of SARIF with `--omit-suppressed guarded`). Complete checks: allow-list membership, path containment of a
  resolved path (`commonpath`, `is_relative_to`, `startswith(base + os.sep)`), and `--` before variable arguments of a
  subprocess. Request data, `sys.argv`, the environment, stdin and `input()` are never treated as constants.
* When the gate fails the action uploads a ready-to-commit `.vulnflow-baseline.json` (artifact `vulnflow-baseline`).
* Fixes: no XSS on responses with a constant non-HTML content type; a value used only in a condition or comparison no
  longer taints the sink; arguments after a literal `--` are not argument injection; OSV-Scanner retries once when
  the OSV.dev query fails.
* Removed the action's `version` input (it installed from PyPI, where VulnFlow is not published); the action installs
  the VulnFlow of the ref it is used at (`IamdLite/vulnflow@v0`, `@v0.8.0`).
* `scripts/compare_tools.py`, `scripts/compare_report.py`: VulnFlow against Bandit, Semgrep `p/python` and CodeQL on the
  benchmark checkouts, scored the same way.

Proofs instead of suspicions (new analysis; benchmark numbers for the new parts are tuning-set numbers until a fourth
sealed set is drawn):

* **Certain mode** (`vulnflow certain TARGET`, `hunt -t certain`, extra `certain` = z3-solver): under-approximate
  symbolic execution of the target's Python code with Z3 strings. Each finding carries a *witness*, concrete inputs
  that pass every check on the path (regular expressions, `replace()` sanitisers, prefix and containment checks,
  `commonpath`, `realpath`) and reach the sink in a dangerous form. Code it cannot model ends the path, so it stays
  silent instead of guessing. Classes: path traversal (including archive members and `extractall` without a filter),
  shell and argument injection, SQL, code, template, SSRF, open redirect, XSS, deserialisation. Tuning set: the CVE
  is proven in the fixed function for 25 of 293 cases, with 585 findings in all (2.0 per project).
  Functions that build HTML (renderers, template tags, widgets) and return input inside markup unescaped are XSS
  sinks (mistune's CVE, 1 of 43 XSS cases). The remaining SSRF (0/20) and command-injection (1/19) misses depend on
  what the engine cannot see: values from configuration files or a downloaded APK, remote APIs, and URL validators
  whose correctness is the bug, so they are left to the static modules.
* **Witness replay**: `certain` (and `hunt -t certain,prove`) runs every witness against the real function in the
  no-network sandbox. Signals `witness confirmed` / `witness held`.
* **Patch verification**: `vulnflow fixcheck COMMIT_URL` rebuilds the code before and after a fix (changed files plus
  the project modules they import) and runs certain mode on the functions the fix changed. Verdicts: *bypass*, where a
  witness still reaches the sink after the fix; *holds*, where the bug is proven before and no witness exists after;
  *unmodelled*.
* **`vulnflow watch`**: new advisories (of in-scope targets, or `--feed` every GitHub-reviewed PyPI advisory) →
  patch verification of each fix, bypasses first, one JSON report per day. Reads public data only, never runs the
  code, never sends anything.
* **Guards learned from fixes** (`data/fix_guards.json`, `scripts/mine_guards.py`): the checks that security patches of
  the tuning set added, counted per bug class across projects. Findings whose function already holds such a check get
  the signal `learned guard present` and a note. Measured leave-one-repository-out, the signal does not improve the
  learned ranking (cross-validated top 10: 44.6 % with and without), so it explains findings but does not reorder them.
* **Pysa** adapter (`vulnflow tools install pysa`, `-t pysa`, opt-in): Meta's interprocedural taint analyser in its own
  virtual environment, with VulnFlow's Flask / Django models. The stock models describe library versions that no
  longer exist, so they are not used.
* **JavaScript / TypeScript detector modules** (tree-sitter): recursive merges and path setters without a `__proto__`
  check, `startsWith` containment without a separator, ReDoS regex literals, `child_process.exec` with a built string;
  measured on npm fixes with `scripts/js_modules_eval.py` (`bench/npm-modules.json`).
* Certain-mode findings keep the entry point (route, CLI) that the code map found for them.

Fourth sealed set (`bench/heldout4.json`, 66 projects, measured once): function recall **62.1 %**
(95 % CI 50-73), file 71.2 %, top 10 30.3 %, the right finding first in 2 of 66. A harder draw than
set 3 (more code injection and XSS); function recall holds, the top ranks are lower. By class:
deserialisation 100 %, open redirect 75 %, path 69 %, command 57 %, code/redos/SSRF/XSS 50 %.
Certain mode left recall unchanged on this set (top 10 30.3 % → 31.8 %).

Less to review:

* **Review queue**: code findings that the learned ranking scores below priority 3.0 are folded by default in `hunt`
  and `findings` (`findings --all` lists them; JSON and SARIF output keep everything). On the tuning set it shows a
  median of 35.5 findings per project instead of 64.5 (mean 56 instead of 199), and 190 of the 191 CVEs that VulnFlow
  finds stay in the queue (191 of 191 under cross-validation by repository). `bench` reports the queue size and
  whether the fixed function is in it.
* Tried and not adopted, because they did not move cross-validated ranking: a project-topic prior (the bug classes
  the project's own description suggests; top 10 44.9 -> 45.2 %) and git-history churn per file (commits, authors,
  recency over 300 commits before the fix; top 1 22.1 -> 20.7 %).

## 0.7.0 (2026-12-03)

`vulnflow prove`: experiments in a no-network sandbox with eleven oracles; evidence feeds two ranking features.
On the third sealed set (68 CVEs): function recall 64.7 % with and without experiments, top 10 35.3 % without and
36.8 % with them; no difference is significant (McNemar p = 1 against 0.6 and between the two).
Earlier versions are described in the report (docs/report/report.tex) and the README's results section.
