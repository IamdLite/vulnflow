"""Docker-backed tests: isolation self-test and PoC reproduce on v1.0 / not on v1.1."""
import pytest

from conftest import LAB
from vulnflow import sandbox, verify
from vulnflow.models import Finding, Location, Severity

pytestmark = pytest.mark.skipif(not sandbox.docker_available(), reason="docker not available")

CASES = [("CWE-22", 15), ("CWE-78", 23), ("CWE-502", 29)]


def finding(cwe, line):
    f = Finding("tinyarchive", "r", "semgrep", "t", [cwe], Severity.HIGH, "high",
                Location("tinyarchive/__init__.py", line))
    f.id = f.fingerprint()
    return f


@pytest.fixture(scope="module")
def images():
    return {v: sandbox.build_image(f"tinyarchive-{v}", LAB / v) for v in ("v1.0", "v1.1")}


def test_policy_flags():
    args = sandbox.SandboxPolicy().docker_args()
    for flag in ("--read-only", "--cap-drop", "no-new-privileges", "--pids-limit"):
        assert flag in args
    assert args[args.index("--network") + 1] == "none"


def test_sandbox_isolation_selftest(images):
    r = verify.selftest(images["v1.0"])
    assert r.exit_code == 0, r.stdout
    assert r.stdout.count(" ok") == 6


@pytest.mark.parametrize("cwe,line", CASES)
def test_poc_reproduces_on_vulnerable_and_not_on_fixed(images, tmp_path, cwe, line):
    f = finding(cwe, line)
    poc = verify.generate_poc(f, LAB / "v1.0", tmp_path)
    v = verify.verify(f, poc, images["v1.0"], runs=3)
    assert v.reproduced and v.successes == 3, v.evidence
    fixed = verify.verify(f, poc, images["v1.1"], runs=1)
    assert not fixed.reproduced and fixed.exit_codes == [1], fixed.evidence


def test_timeout_is_enforced(images, tmp_path):
    slow = tmp_path / "slow.py"
    slow.write_text("import time\ntime.sleep(30)\n")
    r = sandbox.run(images["v1.0"], slow, sandbox.SandboxPolicy(timeout=3))
    assert r.timed_out and r.exit_code == 124
    import subprocess
    left = subprocess.run(["docker", "ps", "-q", "--filter", "name=vulnflow-poc-"], capture_output=True, text=True)
    assert left.stdout.strip() == "", "timed-out container must be removed"
