import json
import subprocess
import sys
from pathlib import Path

import pytest

HOOKS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HOOKS))

import guard_tool  # noqa: E402
import verify_stop  # noqa: E402


def ev(tool, cwd="/repo", **tool_input):
    return {"tool_name": tool, "tool_input": tool_input, "cwd": cwd}


BLOCKED = [
    ev("Edit", file_path="/repo/.claude/settings.json"),
    ev("Write", file_path="scripts/agent-hooks/guard_tool.py"),
    ev("Write", file_path="/repo/src/../.github/CODEOWNERS"),
    ev("write", path=".pi/extensions/guard.ts"),
    # Fix 1: paths resolve from the repository root, whatever the session cwd.
    ev("Edit", cwd="/repo/apps/verifier-sdk", file_path="/repo/.claude/settings.json"),
    ev("Edit", cwd="/repo/apps/verifier-sdk", file_path="/repo/scripts/agent-hooks/guard_tool.py"),
    ev("Edit", cwd="/repo/apps/verifier-sdk", file_path="../../.claude/settings.json"),
    ev("Write", cwd="/repo/.claude", file_path="settings.json"),
    ev("apply_patch", cwd="/repo/apps", patch="*** Update File: ../scripts/agent-hooks/checks.json\n"),
    # Fix 2: force pushes of the default branch, in any argument order.
    ev("Bash", command="git push origin main --force"),
    ev("Bash", command="git push -f origin HEAD:main"),
    ev("Bash", command="git push origin +master"),
    ev("Bash", command="git fetch && git push --force-with-lease origin main"),
    ev("Bash", command="git push --force origin HEAD:refs/heads/main"),
    ev("Bash", command="git push --force origin refs/heads/main"),
    ev("Bash", command="git push --force origin HEAD:heads/main"),
    ev("Bash", command="git push origin +HEAD:main"),
    ev("Bash", command="git push -uf origin main"),
    ev("Bash", command="git reset --hard origin/main && git push"),
    # Fix 3: searches aimed at secrets files.
    ev("Grep", pattern="KEY", path="/repo/.env"),
    ev("Grep", pattern="KEY", glob=".env*"),
    ev("Grep", pattern="KEY", glob="**/.env.production"),
    # Fix 4: a secrets file followed by a shell operator.
    ev("Bash", command="cat .env; ls"),
    ev("Bash", command="cat .env|base64"),
    ev("Bash", command="(cat .env)"),
    ev("Bash", command="cat .env&& ls"),
    ev("Bash", command="sort <.env"),
    ev("Write", file_path="/repo/.env"),
    ev("Read", file_path="/repo/.env.production"),
    ev("apply_patch", patch="*** Begin Patch\n*** Update File: .claude/settings.json\n"),
    ev("Bash", command="rm -rf /"),
    ev("Bash", command="rm -fr ~"),
    ev("Bash", command="rm -rf ."),
    ev("Bash", command="git push --force origin main"),
    ev("Bash", command="git commit --no-verify -m x"),
    ev("Bash", command="cat .env"),
    ev("Bash", command="echo '{}' > .claude/settings.json"),
    ev("Bash", command="sed -i s/2/0/ scripts/agent-hooks/verify_stop.py"),
    ev("bash", command="rm scripts/agent-hooks/checks.json"),
]

ALLOWED = [
    ev("Edit", file_path="/repo/apps/verifier-sdk/verifier_agent/cli.py"),
    ev("Write", file_path="/repo/.env.sample"),
    ev("Read", file_path="/repo/.claude/settings.json"),
    ev("Read", file_path="/repo/README.md"),
    ev("Bash", command="cat .claude/settings.json"),
    ev("Bash", command="rm -rf build/"),
    ev("Bash", command="git push -u origin feature-branch"),
    ev("Bash", command="git push --force-with-lease origin feature-branch"),
    ev("Bash", command="ls scripts/agent-hooks"),
    ev("Bash", command="python -m pytest -q"),
    ev("Glob", pattern="**/*.py"),
    ev("Edit", cwd="/repo/apps/verifier-sdk", file_path="verifier_agent/cli.py"),
    ev("Edit", cwd="/repo/apps/verifier-sdk", file_path="/repo/apps/verifier-sdk/README.md"),
    ev("Write", file_path="/elsewhere/.claude/settings.json"),
    ev("Bash", command="git push --force-with-lease origin feature && gh pr create --base main"),
    ev("Bash", command="git push --force origin claude/main-menu"),
    ev("Bash", command="git push origin main"),
    ev("Bash", command="git push origin +feature"),
    ev("Bash", command="git push --force origin HEAD:refs/heads/claude/main-menu"),
    ev("Grep", pattern="KEY", path="/repo/apps"),
    ev("Grep", pattern="KEY", glob=".env.sample"),
    ev("Grep", pattern="environment", glob="*.py"),
    ev("Bash", command="cat .env.sample; ls"),
]


@pytest.mark.parametrize("event", BLOCKED, ids=lambda e: json.dumps(e["tool_input"])[:60])
def test_guard_blocks(event):
    assert guard_tool.check(event, root="/repo")


@pytest.mark.parametrize("event", ALLOWED, ids=lambda e: json.dumps(e["tool_input"])[:60])
def test_guard_allows(event):
    assert guard_tool.check(event, root="/repo") is None


def test_guard_fails_closed_on_bad_input():
    result = subprocess.run([sys.executable, str(HOOKS / "guard_tool.py")], input="not json", text=True, capture_output=True)
    assert result.returncode == 2


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    run = lambda *a: subprocess.run(["git", *a], cwd=root, check=True, capture_output=True)  # noqa: E731
    run("init", "-q")
    (root / "a.txt").write_text("one\n")
    run("add", ".")
    run("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init")
    monkeypatch.setenv("VERIFIER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VERIFIER_BIN", str(tmp_path / "no-verifier"))
    return root


def stop(root, monkeypatch, checks, *argv):
    monkeypatch.setattr(verify_stop, "load_checks", lambda _root: checks)
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(json.dumps({"cwd": str(root), "session_id": "s"})))
    return verify_stop.main(list(argv))


FAIL = [{"name": "always fails", "cmd": [sys.executable, "-c", "import sys; print('boom'); sys.exit(1)"]}]
PASS = [{"name": "always passes", "cmd": [sys.executable, "-c", "pass"]}]


def test_unchanged_tree_skips_checks(repo, monkeypatch):
    assert stop(repo, monkeypatch, FAIL, "--baseline") == 0
    assert stop(repo, monkeypatch, FAIL) == 0


def test_changed_tree_runs_checks_and_blocks(repo, monkeypatch, capsys):
    stop(repo, monkeypatch, FAIL, "--baseline")
    (repo / "a.txt").write_text("two\n")
    assert stop(repo, monkeypatch, FAIL) == 2
    assert "boom" in capsys.readouterr().err


def test_untracked_file_edits_are_detected(repo, monkeypatch):
    (repo / "new.txt").write_text("v1")
    stop(repo, monkeypatch, FAIL, "--baseline")
    (repo / "new.txt").write_text("v2")
    assert stop(repo, monkeypatch, FAIL) == 2


def test_pass_records_baseline_so_next_stop_is_free(repo, monkeypatch):
    stop(repo, monkeypatch, PASS, "--baseline")
    (repo / "a.txt").write_text("two\n")
    assert stop(repo, monkeypatch, PASS) == 0
    assert stop(repo, monkeypatch, FAIL) == 0  # unchanged since the pass


def test_missing_tools_never_block(repo, monkeypatch):
    checks = [
        {"name": "needs venv", "cmd": ["x"], "if_exists": "nope/.venv"},
        {"name": "missing binary", "cmd": ["definitely-not-a-command-xyz"]},
    ]
    (repo / "a.txt").write_text("two\n")
    assert stop(repo, monkeypatch, checks) == 0


def test_verifier_block_is_relayed_and_not_baselined(repo, monkeypatch, tmp_path, capsys):
    fake = tmp_path / "verifier"
    fake.write_text("#!/bin/sh\ncat >/dev/null\necho '{\"decision\": \"block\", \"reason\": \"fix it\"}'\n")
    fake.chmod(0o755)
    monkeypatch.setenv("VERIFIER_BIN", str(fake))
    (repo / "a.txt").write_text("two\n")
    assert stop(repo, monkeypatch, PASS) == 2
    captured = capsys.readouterr()
    assert "fix it" in captured.err and captured.out == ""
    # Still unverified, so the next stop runs again rather than skipping.
    assert stop(repo, monkeypatch, FAIL) == 2
