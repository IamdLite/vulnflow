"""``vulnflow-precommit``: fail a commit that adds a finding (pre-commit hook, see .pre-commit-hooks.yaml).

Scans the repository with the fast analysers only (the code map and detector modules, about a second per thousand
lines), keeps findings in code changed since HEAD, honours the repository's baseline and inline suppressions, and
exits 1 when one is at or above the severity limit. The scope file and the store live in a temporary directory,
so the hook leaves nothing behind in the repository.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vulnflow-precommit", description=__doc__.splitlines()[0])
    ap.add_argument("--fail-on", default="high", help="severity limit (default: high)")
    ap.add_argument("--tools", default="modules", help="analysers (default: modules; add semgrep,bandit for more)")
    ap.add_argument("--base", default="HEAD", help="compare with this ref (default: HEAD = staged and unstaged changes)")
    a = ap.parse_args(argv)
    top = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    if top.returncode:
        print("vulnflow-precommit: not inside a git repository", file=sys.stderr)
        return 2
    root = Path(top.stdout.strip())
    from .cli import main as cli
    with tempfile.TemporaryDirectory(prefix="vulnflow-precommit-") as d:
        scope = Path(d) / "scope.yml"
        scope.write_text("researcher: pre-commit <noreply@example.org>\npolicy_accepted: vulnflow-cvd-1.0\n"
                         f"targets:\n  - {{name: repo, source: {str(root)!r}}}\n")
        return cli(["--plain", "--scope", str(scope), "hunt", "repo", "--tools", a.tools, "--offline", "--show", "10",
                    "--diff-base", a.base, "--fail-on", a.fail_on])


if __name__ == "__main__":
    sys.exit(main())
