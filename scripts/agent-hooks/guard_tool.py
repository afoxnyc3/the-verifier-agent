#!/usr/bin/env python3
"""PreToolUse guard for the builder agent.

Reads a tool-call event as JSON on stdin ({"tool_name": ..., "tool_input": ...})
and exits 2 with a reason on stderr to block it, or 0 to let it through.
Standard library only, so any harness that can spawn a process can use it
(Claude Code hooks today; a Pi extension can call it the same way).

It blocks the builder from:
  - editing its own guardrails (hook scripts, agent settings, CODEOWNERS)
  - reading or writing secrets files (.env)
  - a short list of destructive shell commands

The shell checks are pattern matches and can be worked around by a determined
agent. They stop accidents. Branch protection with required code-owner review
is what stops a deliberate change to the protected paths.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

# Paths the builder may not modify, relative to the repository root.
PROTECTED_DIRS = (".claude", ".codex", ".pi/extensions", "scripts/agent-hooks", ".github")
SECRET_FILE = re.compile(r"(^|/)\.env(\.(?!sample$|example$)[\w.-]+)?$")

FILE_TOOLS = {"edit", "write", "multiedit", "notebookedit", "apply_patch"}
READ_TOOLS = {"read"}
SEARCH_TOOLS = {"grep"}
SHELL_TOOLS = {"bash", "shell"}
SECRET_GLOB = re.compile(r"\.env(?!\.(sample|example)\b)")

DESTRUCTIVE = (
    (re.compile(r"\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\s+(-[a-zA-Z]*\s+)*(/|~|\$HOME|\.|\.\.|\*)(\s|$)"),
     "recursive delete of the root, home or working directory"),
    (re.compile(r"\bgit\s+reset\s+--hard\s+origin/(main|master)\b.*&&.*\bgit\s+push\b"),
     "reset and push of the default branch"),
    (re.compile(r"--no-verify\b"), "skipping git hooks with --no-verify"),
)

SEGMENT_SPLIT = re.compile(r"[;&|\n]+")
FORCE_FLAG = re.compile(r"(^|\s)(--force(-with-lease)?(=\S*)?|-[a-zA-Z]*f[a-zA-Z]*|\+\S+)(\s|$)")
DEFAULT_BRANCH = re.compile(r"(?<![\w/.-])\+?(\S+:)?((refs/)?heads/)?(main|master)(?![\w/.-])")


def force_pushes_default_branch(command: str) -> bool:
    """True if a single `git push` in the command forces the default branch."""
    for segment in SEGMENT_SPLIT.split(command):
        if re.search(r"\bgit\s+push\b", segment) and FORCE_FLAG.search(segment) and DEFAULT_BRANCH.search(segment):
            return True
    return False


# A shell command that both names a protected path and looks like a write.
WRITE_HINT = re.compile(r">|\b(rm|mv|cp|tee|sed\s+-i|chmod|chown|truncate|ln|touch|install|patch|dd)\b")


def repo_root() -> str:
    """The repository these hooks protect, independent of the session's cwd."""
    return os.environ.get("CLAUDE_PROJECT_DIR") or str(Path(__file__).resolve().parents[2])


def _normalise(path: str, cwd: str, root: str) -> str:
    """Resolve path (relative to cwd) and express it relative to the repo root."""
    p = PurePosixPath(path.replace("\\", "/"))
    if not p.is_absolute():
        p = PurePosixPath(cwd or root) / p
    parts: list[str] = []
    for part in p.parts:
        if part == "..":
            if len(parts) > 1:
                parts.pop()
        elif part != ".":
            parts.append(part)
    resolved = PurePosixPath(*parts) if parts else PurePosixPath("/")
    try:
        return str(resolved.relative_to(PurePosixPath(root)))
    except ValueError:
        return str(resolved)  # outside the repository: not a guardrail path


def is_protected(path: str, cwd: str = "", root: str | None = None) -> bool:
    rel = _normalise(path, cwd, root or repo_root())
    return any(rel == d or rel.startswith(d + "/") for d in PROTECTED_DIRS)


def is_secret(path: str) -> bool:
    return bool(SECRET_FILE.search(path.replace("\\", "/")))


def check(event: dict, root: str | None = None) -> str | None:
    """Return a reason to block, or None to allow."""
    root = root or repo_root()
    tool = str(event.get("tool_name", "")).lower()
    tool_input = event.get("tool_input") or {}
    cwd = str(event.get("cwd", ""))
    if not isinstance(tool_input, dict):
        return None

    if tool in FILE_TOOLS or tool in READ_TOOLS:
        path = str(tool_input.get("file_path") or tool_input.get("path") or tool_input.get("notebook_path") or "")
        if path and is_secret(path):
            return f"{path} is a secrets file; agents may not read or write it"
        if tool in FILE_TOOLS and path and is_protected(path, cwd, root):
            return f"{path} is a protected guardrail path; ask the human to make this change"
        if tool == "apply_patch":
            patch = str(tool_input.get("patch") or tool_input.get("input") or "")
            for match in re.finditer(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", patch, re.M):
                target = match.group(1).strip()
                if is_secret(target) or is_protected(target, cwd, root):
                    return f"{target} is protected; ask the human to make this change"
        return None

    if tool in SEARCH_TOOLS:
        path = str(tool_input.get("path") or "")
        glob = str(tool_input.get("glob") or "")
        if (path and is_secret(path)) or SECRET_GLOB.search(glob):
            return "the search targets a .env secrets file; agents may not read it"
        return None

    if tool in SHELL_TOOLS:
        command = str(tool_input.get("command", ""))
        if force_pushes_default_branch(command):
            return "blocked: force push to the default branch"
        for pattern, label in DESTRUCTIVE:
            if pattern.search(command):
                return f"blocked: {label}"
        if re.search(r"(^|[\s/'\"=<>(;|&])\.env(\.(?!sample\b|example\b)[\w-]+)?(\s|$|['\";|&)<>])", command):
            return "the command touches a .env secrets file"
        if WRITE_HINT.search(command):
            for d in PROTECTED_DIRS:
                if re.search(rf"(^|[\s'\"=/]){re.escape(d)}(/|\s|$|['\"])", command):
                    return f"the command appears to modify {d}/, a protected guardrail path; ask the human"
    return None


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        # Fail closed: a guard that cannot read its input must not wave things through.
        print(f"guard_tool: unreadable hook input ({exc})", file=sys.stderr)
        return 2
    reason = check(event if isinstance(event, dict) else {})
    if reason:
        print(f"guard_tool: {reason}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
