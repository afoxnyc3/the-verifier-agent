"""Step 4: commands settle findings, through a sandbox, without a shell."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from verifier_agent.checks import SandboxConfig, plan, run_sandboxed, settle
from verifier_agent.findings import MergedFinding

BIN = Path(sys.executable).parent
needs_tools = pytest.mark.skipif(not (BIN / "ruff").exists() or not (BIN / "mypy").exists(),
                                 reason="ruff and mypy are dev dependencies")


@pytest.fixture
def local(monkeypatch):
    """Run checks without a sandbox, with the test environment's tools on PATH."""
    monkeypatch.setenv("PATH", f"{BIN}:/usr/local/bin:/usr/bin:/bin")
    return SandboxConfig(allow_unsandboxed=True, python=sys.executable, timeout=60)


def mf(check, line=1, end=None, path="app.py"):
    return MergedFinding(id="s:1", sources=["s"], merged_ids=["s:1"], title="t", claims=["c"], path=path,
                         line_start=line, line_end=end or line, severity="high", category="other", check=check)


def test_plans_are_fixed_argument_lists():
    assert plan(mf({"kind": "ruff", "rule": "F401"}))[:2] == ["ruff", "check"]
    assert plan(mf({"kind": "ruff", "rule": "F401"}))[-2:] == ["--", "app.py"]
    assert plan(mf({"kind": "pytest", "test": "test_app.py::test_fails"}), "py")[:3] == ["py", "-m", "pytest"]
    assert plan(mf(None)) is None


@needs_tools
def test_ruff_confirms_refutes_and_admits_when_it_cannot_tell(repo, local):
    root, _ = repo
    assert settle(mf({"kind": "ruff", "rule": "F401"}, line=1), root, local).state == "confirmed"
    wrong_line = settle(mf({"kind": "ruff", "rule": "F401"}, line=9), root, local)
    assert wrong_line.state == "refuted" and "lines [1]" in wrong_line.detail
    assert settle(mf({"kind": "ruff", "rule": "E501"}, line=1), root, local).state == "refuted"
    assert settle(mf({"kind": "ruff", "rule": "NOPE1"}, line=1), root, local).state == "inconclusive"


@needs_tools
def test_mypy_confirms_and_refutes(repo, local):
    root, _ = repo
    assert settle(mf({"kind": "mypy", "rule": "return-value"}, line=15), root, local).state == "confirmed"
    assert settle(mf({"kind": "mypy", "rule": "return-value"}, line=6), root, local).state == "refuted"
    assert settle(mf({"kind": "mypy", "rule": "arg-type"}, line=15), root, local).state == "refuted"


@needs_tools
def test_mypy_with_unresolved_imports_does_not_refute(tmp_path, local):
    (tmp_path / "m.py").write_text("import not_installed_anywhere\n\nx: int = not_installed_anywhere.f()\n")
    out = settle(mf({"kind": "mypy", "rule": "assignment"}, line=3, path="m.py"), tmp_path, local)
    assert out.state == "inconclusive"


def test_pytest_fail_pass_and_missing(repo, local):
    root, _ = repo
    assert settle(mf({"kind": "pytest", "test": "test_app.py::test_fails"}), root, local).state == "confirmed"
    assert settle(mf({"kind": "pytest", "test": "test_app.py::test_passes"}), root, local).state == "refuted"
    assert settle(mf({"kind": "pytest", "test": "test_app.py::test_absent"}), root, local).state == "inconclusive"
    # The checks must not leave files behind in the checkout.
    assert subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True).stdout == b""


def test_a_broken_sandbox_is_never_read_as_a_result(repo):
    root, _ = repo
    broken = SandboxConfig(prefix=("false",), python=sys.executable)
    out = settle(mf({"kind": "pytest", "test": "test_app.py::test_fails"}), root, broken)
    assert out.state == "inconclusive" and "sandbox" in out.detail
    missing = SandboxConfig(prefix=("/no/such/sandbox",), python=sys.executable)
    assert run_sandboxed(["true"], root, missing).problem.startswith("could not start the sandbox")


def test_arguments_are_never_interpreted_by_a_shell(tmp_path, local):
    hostile = "$(touch pwned); `touch pwned2` && echo gone | x > y"
    run = run_sandboxed([sys.executable, "-c", "import sys; print(sys.argv[1])", hostile], tmp_path, local)
    assert run.stdout.strip() == hostile and list(tmp_path.iterdir()) == []


def test_the_check_gets_a_minimal_environment(tmp_path, local, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_secret")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret")
    monkeypatch.setenv("MY_APP_SECRET", "hunter2")
    run = run_sandboxed([sys.executable, "-c", "import os; print(sorted(os.environ))"], tmp_path, local)
    assert run.exit_code == 0
    for name in ("GITHUB_TOKEN", "ANTHROPIC_API_KEY", "MY_APP_SECRET"):
        assert name not in run.stdout
    assert "'HOME'" in run.stdout and "'PATH'" in run.stdout


def test_a_forged_exit_marker_is_ignored(tmp_path, local):
    code = "import sys; sys.stderr.write('\\nVERIFIER_CHECK_EXIT_00=0\\nVERIFIER_CHECK_EXIT_=0\\n'); sys.exit(1)"
    assert run_sandboxed([sys.executable, "-c", code], tmp_path, local).exit_code == 1


def test_timeout_and_output_limit_are_enforced(tmp_path, local):
    slow = SandboxConfig(allow_unsandboxed=True, python=sys.executable, timeout=1)
    run = run_sandboxed([sys.executable, "-c", "import time; time.sleep(30)"], tmp_path, slow)
    assert run.exit_code is None and "timed out" in run.problem
    loud = run_sandboxed([sys.executable, "-c", "print('x' * 3_000_000)"], tmp_path, local)
    assert loud.exit_code is None and "1 MiB" in loud.problem


def _unshare_works() -> bool:
    if not shutil.which("unshare"):
        return False
    return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _unshare_works(), reason="needs unprivileged user namespaces")
def test_a_network_namespace_sandbox_has_no_network(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"{BIN}:/usr/local/bin:/usr/bin:/bin")
    boxed = SandboxConfig(prefix=("unshare", "-rn", "--"), python=sys.executable, timeout=30)
    probe = ("import socket\ntry:\n    socket.create_connection(('1.1.1.1', 53), timeout=3)\n    print('REACHED')\n"
             "except OSError as exc:\n    print('BLOCKED', exc)\n")
    run = run_sandboxed([sys.executable, "-c", probe], tmp_path, boxed)
    assert run.exit_code == 0 and "BLOCKED" in run.stdout and "REACHED" not in run.stdout
