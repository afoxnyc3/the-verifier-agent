"""Shared helpers: a throwaway git repository at a known commit."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

GIT_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
}

APP = '''import os
import sqlite3


def find_user(conn: sqlite3.Connection, name: str):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return conn.execute(query).fetchall()


def get_user(conn: sqlite3.Connection, user_id: int):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def label(count: int) -> str:
    return count
'''

TESTS = '''def test_passes():
    assert 1 + 1 == 2


def test_fails():
    assert 1 + 1 == 3
'''


def git(root: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=GIT_ENV, check=True)
    return done.stdout.strip()


def make_repo(root: Path, files: dict[str, str]) -> str:
    root.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "init")
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, str]:
    root = tmp_path / "checkout"
    sha = make_repo(root, {"app.py": APP, "test_app.py": TESTS, ".gitignore": "__pycache__/\n"})
    return root, sha


def finding(fid: str = "F1", **over) -> dict:
    base = {"id": fid, "title": "SQL injection in find_user",
            "description": "name is interpolated into the SQL string.", "path": "app.py",
            "line_start": 6, "severity": "high", "category": "security"}
    base.update(over)
    return base


def write_findings(path: Path, sha: str, findings: list[dict], **over) -> Path:
    data = {"schema_version": 1, "source": "pr-agent", "reviewed_sha": sha,
            "review_complete": True, "findings": findings}
    data.update(over)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path
