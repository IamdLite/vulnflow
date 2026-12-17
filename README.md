# VulnFlow

[![CI](https://github.com/IamdLite/vulnflow/actions/workflows/ci.yml/badge.svg)](https://github.com/IamdLite/vulnflow/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/vulnflow)](https://pypi.org/project/vulnflow/)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-VulnFlow-purple?logo=github)](https://github.com/marketplace/actions/vulnflow)

**Several security analysers, one answer.** VulnFlow runs Semgrep, Bandit, CodeQL, OSV-Scanner, Trivy, Gitleaks and
60 detector modules of its own, and merges what they report into one ranked list: one finding per file, line and
weakness class. In a pull request it reports only what the change introduces, and it recognises a complete fix
instead of flagging it.

![VulnFlow pull-request comment](https://raw.githubusercontent.com/IamdLite/vulnflow/main/docs/img/ci-pr-comment.png)

*A pull request on a fork of OWASP PyGoat: 8 analysers, 1,665 raw results, 777 findings; on the fix, 2 low notices
in the changed code and nothing to suppress. [Live example](https://github.com/IamdLite/pygoat/pull/2).*

## GitHub Action

```yaml
permissions: {contents: read, security-events: write, pull-requests: write}
steps:
  - uses: actions/checkout@v5
    with: {fetch-depth: 0}
  - uses: IamdLite/vulnflow@v0
    with:
      tools: modules,semgrep,bandit,codeql,osv-scanner,trivy,gitleaks   # default: modules,semgrep,bandit
      fail-on: high
      comment: true
```

- **One list.** Results of every analyser are merged; the summary shows, per analyser, its raw results, what it found
  alone and what another analyser confirmed.
- **Only what the change adds.** In a pull request only changed code is reported. Existing debt goes into
  `.vulnflow-baseline.json`: when the gate first fails, the run uploads a ready-to-commit baseline.
- **Quiet on correct fixes.** A sink behind a complete check (allow-list, path containment on a resolved path, `--`
  before process arguments) is marked *guarded* and not reported. Incomplete checks are not accepted.
- **Where you look.** Annotations on the lines, a job summary, a pull-request comment updated on every push, and SARIF
  for GitHub code scanning.

| Input | Default | |
|---|---|---|
| `tools` | `modules,semgrep,bandit` | analysers to run and merge; CodeQL comes from the runner, the others from pinned images |
| `fail-on` | `high` | fail when a reported finding has this severity or higher |
| `comment` | `false` | post the summary as a pull-request comment |
| `path`, `diff-base` | `.`, base branch | what to scan and compare with |
| `upload-sarif`, `baseline-artifact` | `true` | code-scanning upload; baseline artifact when the gate fails |

## Command line

```bash
pip install "vulnflow[analysers]"     # with Semgrep and Bandit; `vulnflow setup` adds CodeQL, Trivy, ...
vulnflow init                         # scope.yml: VulnFlow analyses only the code listed there
#   targets:
#     - {name: myapp, source: ./myapp}
vulnflow hunt myapp                   # every installed analyser + taint map, merged and ranked
vulnflow show <id>                    # data flow, code, why it ranks where it does
vulnflow hunt myapp --diff-base origin/main --fail-on high    # gate a change locally
```

![vulnflow hunt](https://raw.githubusercontent.com/IamdLite/vulnflow/main/docs/img/hunt.png)

`show` explains each finding, including why a guarded one is not reported:

![vulnflow show](https://raw.githubusercontent.com/IamdLite/vulnflow/main/docs/img/show-guarded.png)

## How it compares

Each tool alone on the two commits of the [demo pull request](https://github.com/IamdLite/pygoat/pull/2):

| | Bandit | Semgrep `p/python` | CodeQL | VulnFlow |
|---|---|---|---|---|
| Command injection (CWE-78) | found | found, 3 alerts | found, 2 alerts | found, 1 finding from 5 analysers |
| Path traversal (CWE-22) | missed | missed | found | found |
| Correct fix | 3 low | clean | high alert (false positive) | clean (3 guarded) |

On 66 published CVEs in projects it was never tuned on (a sealed set, measured once), VulnFlow 0.8 flags the
vulnerable function in 62.1 % of them. `scripts/compare_tools.py` runs Bandit, Semgrep and CodeQL on the same cases.

## For security research

VulnFlow started as a tool for responsible CVE discovery, and keeps that workflow. Read [ETHICS.md](https://github.com/IamdLite/vulnflow/blob/main/ETHICS.md) first:
it analyses only code listed in the scope file, never running services, and never sends anything.

| Command | What it does |
|---|---|
| `discover`, `brief`, `known` | projects worth auditing; their past advisories, fix commits and already-published CVEs |
| `prove`, `verify` | canary experiments and PoCs in a sandbox without network |
| `certain`, `fixcheck`, `watch` | Z3 witnesses; is a security fix complete? |
| `advisory`, `case` | CVSS 3.1 and OSV advisory; a disclosure tracker that only writes drafts |

![vulnflow prove](https://raw.githubusercontent.com/IamdLite/vulnflow/main/docs/img/prove.png)

## Documentation

[Full guide](https://github.com/IamdLite/vulnflow/blob/main/docs/GUIDE.md) · [detector modules](https://github.com/IamdLite/vulnflow/blob/main/docs/MODULES.md) · [threat model](https://github.com/IamdLite/vulnflow/blob/main/docs/THREAT_MODEL.md) ·
[changelog](https://github.com/IamdLite/vulnflow/blob/main/CHANGELOG.md) · [final project report (PDF)](https://github.com/IamdLite/vulnflow/blob/main/docs/final-report/Esdras_Final_Project_Report.pdf) · `vulnflow manual`

Development: `uv sync --extra dev`, then `pytest`, `ruff check`, `mypy`. CI runs them on Python 3.11 to 3.13, builds
the wheel and scans VulnFlow with itself.

## License

Apache-2.0. See [LICENSE](https://github.com/IamdLite/vulnflow/blob/main/LICENSE) and [ETHICS.md](https://github.com/IamdLite/vulnflow/blob/main/ETHICS.md).
