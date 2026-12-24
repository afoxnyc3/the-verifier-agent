#!/usr/bin/env python3
"""Stop gate for the builder agent: cheap checks first, the verifier second.

  verify_stop.py --baseline   record the working tree at session start
  verify_stop.py              run at Stop (hook JSON on stdin)

At Stop:
  1. If the working tree is unchanged since the last baseline or the last
     pass, do nothing. Question-and-answer turns cost nothing.
  2. Run the fast checks in checks.json. A failure blocks the stop (exit 2)
     and the failing output goes back to the builder.
  3. If the checks pass and the verifier is installed, hand the same hook
     event to `verifier stop-hook`. If it blocks, its feedback goes back to
     the builder the same way (exit 2, reason on stderr).

Contract for any harness: exit 0 lets the agent stop; exit 2 blocks it and
stderr holds the reason.

Standard library only. Missing tools are skipped with a note, never an error,
so a fresh container without the virtualenv still lets the agent stop.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK_TIMEOUT = 300
VERIFIER_TIMEOUT = 540
MAX_OUTPUT = 4000


def note(message: str) -> None:
    print(f"verify_stop: {message}", file=sys.stderr)


def git(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, check=False).stdout


def repo_root(cwd: str) -> Path | None:
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], cwd=cwd or None, capture_output=True, text=True, check=False
    )
    return Path(out.stdout.strip()) if out.returncode == 0 and out.stdout.strip() else None


def fingerprint(root: Path) -> str:
    """Hash of everything a builder could have changed: HEAD, tracked edits, untracked files."""
    digest = hashlib.sha256()
    digest.update(git(root, "rev-parse", "HEAD"))
    digest.update(git(root, "status", "--porcelain"))
    digest.update(git(root, "diff", "HEAD"))
    for name in git(root, "ls-files", "-o", "--exclude-standard", "-z").split(b"\0"):
        if name:
            digest.update(name)
            try:
                digest.update((root / os.fsdecode(name)).read_bytes())
            except OSError:
                pass
    return digest.hexdigest()


def state_file(root: Path) -> Path:
    base = os.environ.get("VERIFIER_STATE_DIR") or os.path.join(
        os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")), "verifier-agent"
    )
    directory = Path(base) / "baseline"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / hashlib.sha256(str(root).encode()).hexdigest()[:16]


def load_checks(root: Path) -> list[dict]:
    path = HERE / "checks.json"
    try:
        checks = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        note(f"could not read {path.name}: {exc}; skipping checks")
        return []
    return [c for c in checks if isinstance(c, dict) and c.get("cmd")]


def run_checks(root: Path) -> str | None:
    """Run each check. Return the failure text for the builder, or None if all passed."""
    for check in load_checks(root):
        name = check.get("name", " ".join(check["cmd"]))
        required = check.get("if_exists")
        if required and not (root / required).exists():
            note(f"skipping '{name}': {required} not found")
            continue
        try:
            result = subprocess.run(
                check["cmd"], cwd=root / check.get("cwd", "."), capture_output=True, text=True,
                timeout=CHECK_TIMEOUT, check=False,
            )
        except FileNotFoundError:
            note(f"skipping '{name}': command not found")
            continue
        except subprocess.TimeoutExpired:
            return f"Check '{name}' timed out after {CHECK_TIMEOUT}s."
        if result.returncode != 0:
            output = (result.stdout + result.stderr).strip()[-MAX_OUTPUT:]
            return f"Check '{name}' failed (exit {result.returncode}). Fix it before stopping.\n\n{output}"
        note(f"'{name}' passed")
    return None


def find_verifier(root: Path) -> str | None:
    override = os.environ.get("VERIFIER_BIN")
    if override:
        return override if Path(override).exists() else None
    candidate = root / "apps" / "verifier-sdk" / ".venv" / "bin" / "verifier"
    return str(candidate) if candidate.exists() else None


def run_verifier(root: Path, raw_event: str) -> str | None:
    """Run the verifier. Return its feedback if it blocked the stop, else None."""
    binary = find_verifier(root)
    if not binary:
        note("verifier not installed; skipping the independent check")
        return None
    try:
        result = subprocess.run(
            [binary, "stop-hook"], input=raw_event, capture_output=True, text=True,
            timeout=VERIFIER_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        note(f"verifier did not complete ({exc}); allowing stop")
        return None
    if result.stderr.strip():
        print(result.stderr.strip(), file=sys.stderr)
    try:
        decision = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    if isinstance(decision, dict) and decision.get("decision") == "block":
        return str(decision.get("reason") or "The verifier blocked the stop without giving a reason.")
    return None


def main(argv: list[str]) -> int:
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    try:
        event = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        event = {}
    root = repo_root(str(event.get("cwd", "")) if isinstance(event, dict) else "")
    if root is None:
        note("not in a git repository; nothing to check")
        return 0
    state = state_file(root)

    if "--baseline" in argv:
        state.write_text(fingerprint(root))
        return 0

    current = fingerprint(root)
    if state.exists() and state.read_text() == current:
        return 0

    failure = run_checks(root)
    if failure:
        print(failure, file=sys.stderr)
        return 2

    feedback = run_verifier(root, raw)
    if feedback:
        print(feedback, file=sys.stderr)
        return 2

    state.write_text(current)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
