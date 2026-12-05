"""A scanned repository is untrusted: VulnFlow must not read files outside it and copy them into its output."""
import json

from vulnflow.adapters.base import inside, read_snippet
from vulnflow.cli import main

SECRET = "import os\n\n\ndef leak(x):\n    os.system('SECRET-MARKER ' + x)\n"


def test_symlinks_and_dot_dot_paths_do_not_leave_the_target(tmp_path, capsys):
    outside = tmp_path / "home"
    outside.mkdir()
    (outside / "secret.py").write_text(SECRET)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "app.py").write_text("import os\n\n\ndef run(cmd):\n    os.system('ls ' + cmd)\n")
    (repo / "pkg" / "notes.py").symlink_to(outside / "secret.py")              # file symlink out of the repo
    (repo / "vendor").symlink_to(outside, target_is_directory=True)            # directory symlink out of the repo
    (repo / "pkg" / "same.py").symlink_to(repo / "pkg" / "app.py")             # a symlink inside the repo is fine

    assert inside(repo, "pkg/app.py") and inside(repo, "pkg/same.py")
    assert inside(repo, "pkg/notes.py") is None and inside(repo, "../home/secret.py") is None
    assert read_snippet(repo, "../home/secret.py", 5) == "" and read_snippet(repo, "pkg/notes.py", 5) == ""

    (tmp_path / "scope.yml").write_text("researcher: T <t@example.org>\npolicy_accepted: vulnflow-cvd-1.0\n"
                                        "targets:\n  - {name: repo, source: repo}\n")
    scope = ["--scope", str(tmp_path / "scope.yml")]
    assert main([*scope, "hunt", "repo", "-t", "modules", "--offline"]) == 0
    assert main([*scope, "findings", "repo", "--json", "--all"]) == 0
    assert main([*scope, "export", "sarif", "--target", "repo", "-o", str(tmp_path / "out.sarif")]) == 0
    out = capsys.readouterr().out
    doc = json.loads(out[out.index("{"):out.rindex("}") + 1])
    assert doc["findings"], "the real sink in pkg/app.py is still found"
    assert "SECRET-MARKER" not in out and "SECRET-MARKER" not in (tmp_path / "out.sarif").read_text()
    assert not [f for f in doc["findings"] if f["location"]["path"].startswith(("vendor/", "pkg/notes"))]


def test_sandbox_runtime_is_opt_in(monkeypatch):
    from vulnflow.sandbox import SandboxPolicy
    monkeypatch.delenv("VULNFLOW_DOCKER_RUNTIME", raising=False)
    assert "--runtime" not in SandboxPolicy().docker_args()
    monkeypatch.setenv("VULNFLOW_DOCKER_RUNTIME", "runsc")
    args = SandboxPolicy().docker_args()
    assert args[args.index("--runtime") + 1] == "runsc"
    assert {"--read-only", "no-new-privileges"} <= set(args) and args[args.index("--network") + 1] == "none"
