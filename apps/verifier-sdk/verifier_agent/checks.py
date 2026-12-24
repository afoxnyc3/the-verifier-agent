"""Settle findings by running a tool, not by asking a model.

A finding may name one check from a fixed list (ruff, mypy, pytest). The
wrapper builds the command itself from validated values, runs it through the
configured sandbox, and reads the result. These commands execute or analyse
code from the pull request, so nothing runs unless a sandbox prefix is
configured (or the caller explicitly accepts running without one).

The command is always an argument list. No shell is involved.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .findings import MergedFinding

log = logging.getLogger("verifier_agent.checks")

OUTPUT_LIMIT = 1024 * 1024
DEFAULT_TIMEOUT = 120
POLL_SECONDS = 0.05

# Runs inside the sandbox. It rebuilds a minimal environment for the tool and
# reports the tool's exit code under a one-time marker read from stdin, so a
# sandbox that failed to start is never mistaken for a tool result.
SUPERVISOR = r"""
import os, subprocess, sys
nonce = sys.stdin.readline().strip()
env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "TZ") if k in os.environ}
env.update(HOME="/tmp", PYTHONDONTWRITEBYTECODE="1", NO_COLOR="1")
try:
    done = subprocess.run(sys.argv[1:], env=env, stdin=subprocess.DEVNULL)
except OSError as exc:
    sys.exit("launch failed: " + str(exc))
sys.stdout.flush()
sys.stderr.write("\nVERIFIER_CHECK_EXIT_" + nonce + "=" + str(done.returncode) + "\n")
"""

_OUTER_ENV = ("PATH", "LANG", "LC_ALL", "TZ", "HOME", "DOCKER_HOST")


@dataclass
class SandboxConfig:
    """How checks are run. `prefix` is the sandbox command placed before each check."""

    prefix: tuple[str, ...] | None = None
    allow_unsandboxed: bool = False
    python: str = "python3"
    timeout: int = DEFAULT_TIMEOUT

    @property
    def enabled(self) -> bool:
        return self.prefix is not None or self.allow_unsandboxed


@dataclass
class RawRun:
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    problem: str | None = None


@dataclass
class CheckOutcome:
    kind: str
    argv: list[str]
    state: Literal["confirmed", "refuted", "inconclusive"]
    detail: str
    exit_code: int | None = None
    excerpt: str = ""
    seconds: float = 0.0
    sandboxed: bool = True
    extra: dict[str, str] = field(default_factory=dict)


def plan(finding: MergedFinding, python: str = "python3") -> list[str] | None:
    """The command for a finding's check. Values were validated when the finding loaded."""
    check = finding.check
    if check is None:
        return None
    if check.kind == "ruff":
        return ["ruff", "check", "--output-format=json", "--no-cache", "--no-fix",
                "--select", str(check.rule), "--", finding.path]
    if check.kind == "mypy":
        return ["mypy", "--no-incremental", "--cache-dir=/dev/null", "--show-error-codes",
                "--no-error-summary", "--no-color-output", "--no-pretty", "--", finding.path]
    return [python, "-m", "pytest", "-p", "no:cacheprovider", "-q", "-x", "--", str(check.test)]


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _drain(stream, sink: bytearray, overflow: threading.Event) -> None:
    try:
        while chunk := stream.read(65536):
            room = OUTPUT_LIMIT - len(sink)
            sink += chunk[:room]
            if len(chunk) > room:
                overflow.set()
                return
    except (OSError, ValueError):
        return


def run_sandboxed(argv: list[str], cwd: Path, config: SandboxConfig) -> RawRun:
    """Run one command through the sandbox with a timeout, output caps and a minimal environment."""
    nonce = secrets.token_hex(16)
    command = [*(config.prefix or ()), config.python, "-I", "-B", "-c", SUPERVISOR, *argv]
    env = {k: os.environ[k] for k in _OUTER_ENV if k in os.environ}
    try:
        proc = subprocess.Popen(
            command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, start_new_session=True,
        )
    except OSError as exc:
        return RawRun(problem=f"could not start the sandbox: {exc}")

    out, err, overflow = bytearray(), bytearray(), threading.Event()
    readers = [
        threading.Thread(target=_drain, args=(proc.stdout, out, overflow), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, err, overflow), daemon=True),
    ]
    for reader in readers:
        reader.start()
    problem = None
    try:
        try:
            proc.stdin.write(nonce.encode() + b"\n")
            proc.stdin.close()
        except OSError:
            pass
        deadline = time.monotonic() + config.timeout
        while proc.poll() is None:
            if overflow.is_set():
                problem = "check output reached the 1 MiB limit"
                break
            if time.monotonic() >= deadline:
                problem = f"check timed out after {config.timeout} seconds"
                break
            time.sleep(POLL_SECONDS)
    finally:
        _kill_group(proc)  # also retires anything the check left running
        proc.wait()
        for reader in readers:
            reader.join(timeout=1)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
    if problem is None and overflow.is_set():
        problem = "check output reached the 1 MiB limit"
    if problem:
        return RawRun(problem=problem)

    stderr = err.decode(errors="replace")
    marker = re.findall(rf"\nVERIFIER_CHECK_EXIT_{nonce}=(-?\d+)\n", stderr)
    if proc.returncode != 0 or not marker:
        tail = stderr.strip()[-500:] or f"exit {proc.returncode}"
        return RawRun(problem=f"the sandbox or check supervisor failed: {tail}")
    code = int(marker[-1])
    stderr = stderr.rsplit(f"\nVERIFIER_CHECK_EXIT_{nonce}=", 1)[0]
    if code < 0:
        return RawRun(problem=f"the check was terminated by signal {-code}")
    return RawRun(exit_code=code, stdout=out.decode(errors="replace"), stderr=stderr)


def _in_range(line: int, finding: MergedFinding) -> bool:
    return finding.line_start <= line <= finding.line_end


def _read_ruff(run: RawRun, finding: MergedFinding) -> tuple[str, str]:
    rule = str(finding.check.rule)  # type: ignore[union-attr]
    if run.exit_code not in (0, 1):
        return "inconclusive", f"ruff exited {run.exit_code}: {run.stderr.strip()[-300:]}"
    try:
        hits = json.loads(run.stdout or "[]")
        rows = [int(h["location"]["row"]) for h in hits if h.get("code") == rule]
    except (ValueError, KeyError, TypeError):
        return "inconclusive", "ruff output was not the expected JSON"
    here = sorted(r for r in rows if _in_range(r, finding))
    if here:
        return "confirmed", f"ruff reports {rule} at line {here[0]}"
    elsewhere = f" (it reports {rule} on lines {sorted(rows)[:5]})" if rows else ""
    return "refuted", f"ruff does not report {rule} on lines {finding.line_start}-{finding.line_end}{elsewhere}"


_MYPY_LINE = re.compile(r"^(?P<path>[^:\n]+):(?P<line>\d+)(?::\d+)?: error: .*\[(?P<code>[\w-]+)\]\s*$", re.M)
_MYPY_MISSING_IMPORTS = ("import-not-found", "import-untyped", "import")


def _read_mypy(run: RawRun, finding: MergedFinding) -> tuple[str, str]:
    rule = str(finding.check.rule)  # type: ignore[union-attr]
    if run.exit_code not in (0, 1):
        return "inconclusive", f"mypy exited {run.exit_code}: {(run.stderr or run.stdout).strip()[-300:]}"
    errors = [(m["path"], int(m["line"]), m["code"]) for m in _MYPY_LINE.finditer(run.stdout)]
    for path, line, code in errors:
        if path == finding.path and code == rule and _in_range(line, finding):
            return "confirmed", f"mypy reports [{rule}] at line {line}"
    # Unresolved imports turn types into Any, which can hide a real error.
    if any(code in _MYPY_MISSING_IMPORTS for _, _, code in errors):
        return "inconclusive", "mypy could not resolve some imports, so a missing error proves nothing"
    return "refuted", f"mypy does not report [{rule}] on lines {finding.line_start}-{finding.line_end}"


def _read_pytest(run: RawRun, finding: MergedFinding) -> tuple[str, str]:
    test = str(finding.check.test)  # type: ignore[union-attr]
    if run.exit_code == 1:
        return "confirmed", f"{test} fails"
    if run.exit_code == 0:
        return "refuted", f"{test} passes"
    return "inconclusive", f"pytest exited {run.exit_code} (not a plain pass or fail)"


_READERS = {"ruff": _read_ruff, "mypy": _read_mypy, "pytest": _read_pytest}


def settle(finding: MergedFinding, cwd: Path, config: SandboxConfig) -> CheckOutcome:
    """Run the finding's check and say whether it confirms or refutes the finding."""
    argv = plan(finding, config.python)
    assert argv is not None and finding.check is not None
    kind = finding.check.kind
    sandboxed = config.prefix is not None
    started = time.monotonic()
    run = run_sandboxed(argv, cwd, config)
    seconds = round(time.monotonic() - started, 3)
    if run.problem:
        log.warning("check %s for %s did not run: %s", kind, finding.id, run.problem)
        return CheckOutcome(kind, argv, "inconclusive", run.problem, seconds=seconds, sandboxed=sandboxed)
    state, detail = _READERS[kind](run, finding)
    excerpt = (run.stdout.strip() or run.stderr.strip())[-1500:]
    log.info("check %s for %s: %s (%s)", kind, finding.id, state, detail)
    return CheckOutcome(kind, argv, state, detail, run.exit_code, excerpt, seconds, sandboxed)  # type: ignore[arg-type]
