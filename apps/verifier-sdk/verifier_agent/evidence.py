"""Check a verdict's evidence in code.

A verdict counts only if every quote it cites is really in the cited file at
the reviewed commit, and the agent actually opened that file. A matching quote
proves the model looked at the code. It does not prove the model is right.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .findings import clean_path

MIN_QUOTE_CHARS = 8
MAX_QUOTE_CHARS = 2000
MAX_BLOB_BYTES = 2 * 1024 * 1024
LINE_TOLERANCE = 3
GIT_TIMEOUT = 30

_WS = re.compile(r"\s+")


@dataclass
class EvidenceCheck:
    ok: bool
    reason: str
    found_line: int | None = None


def _norm(line: str) -> str:
    return _WS.sub(" ", line).strip()


def git_run(root: Path, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    """Run one read-only git command in the checkout. None means git itself could not run."""
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "GIT_OPTIONAL_LOCKS": "0",
           "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                              timeout=GIT_TIMEOUT, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None


def blob_at(root: Path, sha: str, path: str) -> str | None:
    """The file's content at the commit, or None if it is not a readable file there."""
    done = git_run(root, "cat-file", "blob", f"{sha}:{path}")
    if done is None or done.returncode != 0 or len(done.stdout) > MAX_BLOB_BYTES:
        return None
    return done.stdout.decode("utf-8", errors="replace")


def locate(quote: str, text: str) -> list[int]:
    """1-based line numbers where the quote starts in the text.

    Whitespace runs are treated as one space. A one-line quote may be part of a
    line. A longer quote must cover whole lines in between, and may start and
    end partway through its first and last lines.
    """
    wanted = [_norm(line) for line in quote.splitlines()]
    while wanted and not wanted[0]:
        wanted.pop(0)
    while wanted and not wanted[-1]:
        wanted.pop()
    if not wanted:
        return []
    lines = [_norm(line) for line in text.splitlines()]
    if len(wanted) == 1:
        return [i + 1 for i, line in enumerate(lines) if wanted[0] in line]
    found = []
    for i in range(len(lines) - len(wanted) + 1):
        if not lines[i].endswith(wanted[0]):
            continue
        if lines[i + 1:i + len(wanted) - 1] != wanted[1:-1]:
            continue
        if lines[i + len(wanted) - 1].startswith(wanted[-1]):
            found.append(i + 1)
    return found


class EvidenceChecker:
    """Checks evidence items for one run against one commit and one log of opened files."""

    def __init__(self, root: Path, sha: str, opened: set[str]):
        self.root, self.sha, self.opened = root, sha, opened
        self._blobs: dict[str, str | None] = {}

    def check(self, path: str, line: int, quote: str) -> EvidenceCheck:
        try:
            path = clean_path(path)
        except ValueError as exc:
            return EvidenceCheck(False, f"bad path: {exc}")
        if path not in self.opened:
            return EvidenceCheck(False, f"{path} was quoted but never opened with Read")
        if len(_WS.sub("", quote)) < MIN_QUOTE_CHARS:
            return EvidenceCheck(False, "the quote is too short to identify any code")
        if len(quote) > MAX_QUOTE_CHARS:
            return EvidenceCheck(False, "the quote is too long")
        if path not in self._blobs:
            self._blobs[path] = blob_at(self.root, self.sha, path)
        text = self._blobs[path]
        if text is None:
            return EvidenceCheck(False, f"{path} is not a file at the reviewed commit")
        starts = locate(quote, text)
        if not starts:
            return EvidenceCheck(False, f"the quote does not appear in {path} at the reviewed commit")
        nearest = min(starts, key=lambda s: abs(s - line))
        if abs(nearest - line) > LINE_TOLERANCE:
            return EvidenceCheck(False, f"the quote is at line {nearest} of {path}, not line {line}", nearest)
        return EvidenceCheck(True, "quote matches the file at the reviewed commit", nearest)
