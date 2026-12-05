"""CLI (plain mode) and the Textual explorer driven by its test pilot."""
import asyncio

import pytest

from conftest import needs
from vulnflow.cli import main
from vulnflow.models import TriageStatus
from vulnflow.workflow import Workspace


def run(ws, *argv):
    return main(["--plain", "--scope", str(ws / "scope.yml"), *argv])


@needs("semgrep")
@needs("bandit")
def test_hunt_show_findings_and_explorer(workspace, capsys):
    assert run(workspace, "hunt", "tinyarchive", "--tools", "semgrep,bandit") == 0
    out = capsys.readouterr().out
    assert "unique findings" in out and "sinks in the code" in out and "vulnflow explore tinyarchive" in out
    w = Workspace(workspace / "scope.yml")
    fs = w.store.findings("tinyarchive")
    slip = next(f for f in fs if f.cwe == ["CWE-22"] and f.flow)
    assert slip.category == "sink" and slip.flow["confidence"] == "high"

    assert run(workspace, "show", slip.id[:8]) == 0          # id prefixes work
    shown = capsys.readouterr().out
    assert "data flow" in shown and "why this rank" in shown and "archive member names" in shown
    assert run(workspace, "findings", "tinyarchive", "--flows") == 0

    from vulnflow.explore import Explorer

    async def drive():
        app = Explorer(w, "tinyarchive", run_external=False)
        async with app.run_test(size=(180, 50)) as pilot:
            await pilot.pause()
            app.show(slip.id)
            await pilot.press("c")
            await pilot.pause()
            assert w.store.get(slip.id).status == TriageStatus.CONFIRMED
            await pilot.press("p")                            # canary PoC from the template
            await pilot.pause()
            assert w.poc_path(slip).is_file()
            await pilot.press("h")                            # toggle hidden
            await pilot.press("q")
    asyncio.run(drive())


def test_out_of_scope_hunt_is_refused(workspace, capsys):
    assert run(workspace, "hunt", "django") == 2
    assert "not listed" in capsys.readouterr().err


def test_doctor_and_help_render(workspace, capsys):
    assert run(workspace, "doctor") == 0
    assert "codemap" in capsys.readouterr().out
    assert run(workspace, "--help") == 0
