import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "labs" / "tinyarchive"


@pytest.fixture
def workspace(tmp_path):
    """A scope file with the two lab versions, in a temporary directory."""
    shutil.copytree(LAB, tmp_path / "labs" / "tinyarchive")
    (tmp_path / "scope.yml").write_text(
        "researcher: Test Researcher <t@example.org>\npolicy_accepted: vulnflow-cvd-1.0\n"
        "sandbox: {network: false}\ntargets:\n"
        "  - {name: tinyarchive, source: labs/tinyarchive/v1.0}\n"
        "  - {name: tinyarchive-fixed, source: labs/tinyarchive/v1.1}\n")
    return tmp_path


def needs(binary):
    return pytest.mark.skipif(shutil.which(binary) is None, reason=f"{binary} not installed")


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """Tests never reach OSV.dev/GitHub unless a test patches the lookup itself."""
    monkeypatch.setenv("VULNFLOW_OFFLINE", "1")
