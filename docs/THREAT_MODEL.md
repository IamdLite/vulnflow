# VulnFlow threat model

VulnFlow analyses code written by other people and, with `prove`, `verify` and `fuzz`, runs it. This page says
what is trusted, what is not, and what protects each boundary. Report a weakness in VulnFlow itself as described
in [ETHICS.md](../ETHICS.md).

## Assets

* the researcher's machine: files, credentials (`~/.ssh`, tokens such as `GITHUB_TOKEN`, `SONAR_TOKEN`), network;
* undisclosed findings and advisory drafts in `.vulnflow/` (a vulnerability before its fix is sensitive);
* the integrity of results: a wrong "verified" or a hidden finding misleads a maintainer or a team.

## Untrusted inputs

| Input | Threat | Control |
|---|---|---|
| The target's source tree | symlinks or `../` paths that make VulnFlow read files outside the target and copy them into findings, SARIF or advisories | every read of a reported path goes through `adapters.base.inside()` (resolved path must stay in the target); the code map, JS map and modules skip symlinks that leave it; `tests/test_hostile_repo.py` |
| | parser bombs: huge files, deep nesting | size limits (JS map `MAX_FILE`), `RecursionError`/`SyntaxError` caught per file, per-analyser timeouts |
| | plugins or modules shipped inside the target | modules and YAML tools are never loaded from a target (only from the scope directory and the user's config); tested |
| Target code executed by `prove`, `verify`, `fuzz` | escape, exfiltration, damage to the host | Docker: `--network none`, `--read-only`, tmpfs `/tmp` with `nosuid,nodev`, user 65534, `--cap-drop ALL`, `no-new-privileges`, pids and memory limits, wall-clock timeout; source mounted read-only; canary inputs only. Optional gVisor: `VULNFLOW_DOCKER_RUNTIME=runsc`. `vulnflow selftest` checks the isolation in the target's own image |
| Analyser output (Semgrep, Bandit, CodeQL, SARIF from plugins) | malformed or hostile paths, huge reports | parsed as data; paths contained as above; failures reported per analyser and never abort a hunt |
| OSV.dev / GitHub API answers | wrong or hostile advisory data | parsed as JSON data with timeouts and a cache; used only to label findings (known CVE), never executed |

## Trusted

The scope file and `ETHICS.md` policy acceptance (the researcher writes them), VulnFlow's own code and pinned
dependencies (`uv.lock`), the Docker daemon and kernel (or gVisor), and the analysers the researcher installs.

## Outbound data

Nothing leaves the machine except: the OSV.dev/GitHub lookups (package names, versions, commit ids), `git clone`
of in-scope targets, and, only with the opt-in `ai-triage` and a confirmation, code snippets sent to Anthropic's
API. `--offline` and `VULNFLOW_OFFLINE=1` disable every network call. Disclosure e-mails are drafted, never sent.

## Known limits

* Docker shares the host kernel; a kernel exploit in analysed code is in scope for Docker's isolation only. Use
  gVisor (`runsc`) or a disposable VM for code you have reason to distrust.
* Static analysers run on the host (not in the sandbox); they parse, but do not execute, the target.
* A baseline or an inline suppression hides findings by design; both are visible with `findings --all` and in
  SARIF as suppressions, and suppressions without a reason are reported.
