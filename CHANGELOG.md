# Changelog

## 0.8.0 (unreleased)

Making the output usable by a team; scanning and ranking are unchanged, so benchmark results stay comparable.

* `vulnflow baseline create|show` and `.vulnflow-baseline.json`: later hunts report only findings that are not in the
  baseline. Entries are keyed on file, weakness class and line text, not on the line number.
* Inline suppressions: `# vulnflow: ignore[CWE-22] reason` (or `//` in JS/TS); a missing reason is reported.
* `hunt --diff-base REF`: only findings in code changed since the merge base (changed lines and changed functions).
* `hunt --fail-on SEVERITY`: exit code 1 for CI.
* SARIF output marks suppressed results (`inSource` / `external`); `findings --json` with the versioned schema
  `vulnflow-findings/1`.
* GitHub Action (`action.yml`) and pre-commit hook (`vulnflow-precommit`).
* `bench run --paired`: hunts the fixed revision too; reports the pair-correct rate (found before the fix, silent in
  the fixed functions after it) and findings per 1,000 lines.
* Hardening: paths reported by analysers and plugins, and symlinks in the target, can no longer make VulnFlow read
  files outside the target (`adapters.base.inside`); opt-in gVisor runtime (`VULNFLOW_DOCKER_RUNTIME=runsc`);
  docs/THREAT_MODEL.md.
* Engineering: `uv.lock`, ruff (pyflakes, bugbear, security rules) and mypy on the core modules in CI, a
  Python 3.11-3.13 test matrix with coverage, a wheel build check.
* Dogfooding: VulnFlow's own findings (160, reviewed) are accepted in its `.vulnflow-baseline.json`; the CI self-scan
  fails on any new high-severity finding.

## 0.7.0 (2026-12-03)

`vulnflow prove`: experiments in a no-network sandbox with eleven oracles; evidence feeds two ranking features.
On the third sealed set (68 CVEs): function recall 64.7 % with and without experiments, top 10 35.3 % without and
36.8 % with them; no difference is significant (McNemar p = 1 against 0.6 and between the two).
Earlier versions are described in the report (docs/report/report.tex) and the README's results section.
