"""Command line for the Verifier agent.

  verifier run --task "..." --claim "..."   one verification, prints a report
  verifier stop-hook                        Claude Code Stop hook (JSON on stdin)

Exit codes for `run`: 0 verified, 1 failed, 2 unsure, 3 verifier error.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

from .agent import Report, VerifierConfig, VerifierError, verify
from .policy import parse_allow_cmds

log = logging.getLogger("verifier_agent")

EXIT_CODES = {"verified": 0, "failed": 1, "unsure": 2}
EXIT_ERROR = 3
DEFAULT_MAX_LOOPS = 3


def state_dir() -> Path:
    base = os.environ.get("VERIFIER_STATE_DIR") or os.path.join(
        os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")), "verifier-agent"
    )
    path = Path(base)
    path.mkdir(parents=True, exist_ok=True)
    return path


def save_report(report: Report, label: str) -> Path:
    """Keep every report as an audit record, outside the repository."""
    reports = state_dir() / "reports"
    reports.mkdir(exist_ok=True)
    path = reports / f"{time.strftime('%Y%m%dT%H%M%S')}-{label}.json"
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def render(report: Report) -> str:
    lines = [f"VERIFIER: {report.status} ({report.confidence})", ""]
    for title, items, detail in (
        ("Verified", report.verified, "evidence"),
        ("Failed", report.failed, "evidence"),
        ("Could not verify", report.unverified, "why"),
    ):
        if items:
            lines.append(f"{title}:")
            lines += [f"  - {i.get('claim', '')}: {i.get(detail, '')}" for i in items]
    if report.feedback:
        lines += ["", "Feedback for the builder:", f"  {report.feedback}"]
    if report.needs:
        lines += ["", "Needed to verify next time:", f"  {report.needs}"]
    if report.denied_commands:
        lines += ["", f"Commands blocked by the read-only policy: {len(report.denied_commands)}"]
    return "\n".join(lines)


def _config(args: argparse.Namespace, cwd: Path) -> VerifierConfig:
    config = VerifierConfig(cwd=cwd, allow_cmds=parse_allow_cmds(args.allow_cmd or []))
    if args.model:
        config.model = args.model
    if args.max_budget_usd is not None:
        config.max_budget_usd = args.max_budget_usd
    return config


def cmd_run(args: argparse.Namespace) -> int:
    cwd = Path(args.cwd).resolve()
    if not cwd.is_dir():
        print(f"verifier: not a directory: {cwd}", file=sys.stderr)
        return EXIT_ERROR
    claim = sys.stdin.read() if args.claim == "-" else args.claim
    try:
        report = asyncio.run(verify(args.task, claim, _config(args, cwd)))
    except VerifierError as exc:
        print(f"verifier: {exc}", file=sys.stderr)
        return EXIT_ERROR
    save_report(report, "run")
    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))
    return EXIT_CODES[report.status]


# --- Claude Code Stop hook -------------------------------------------------


def last_user_prompt(transcript_path: str) -> str:
    """Best-effort: the most recent human prompt in a Claude Code transcript.

    The transcript format is not a stable interface, so any surprise returns
    an empty string and the verifier infers intent from the claim instead.
    """
    try:
        lines = Path(transcript_path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    for line in reversed(lines):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict) or entry.get("type") != "user" or entry.get("isMeta"):
            continue
        message = entry.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, str) and content.strip():
            return content
        if isinstance(content, list):
            texts = [
                b.get("text", "")
                for b in content
                if isinstance(b, dict) and b.get("type") == "text"
            ]
            if any(t.strip() for t in texts):
                return "\n".join(texts)
    return ""


def _loop_file(session_id: str) -> Path:
    safe = "".join(c for c in session_id if c.isalnum() or c in "-_") or "unknown"
    loops = state_dir() / "loops"
    loops.mkdir(exist_ok=True)
    return loops / safe


def _read_loops(path: Path) -> int:
    try:
        return int(path.read_text())
    except (OSError, ValueError):
        return 0


def cmd_stop_hook(args: argparse.Namespace) -> int:
    """Block the builder's stop with corrective feedback when verification fails.

    Fails open: a verifier error never traps the builder. After max loops the
    stop is allowed and the human is told to take over.
    """
    try:
        event: dict[str, Any] = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        print(f"verifier: could not read hook input: {exc}", file=sys.stderr)
        return 0

    session_id = str(event.get("session_id", ""))
    cwd = Path(str(event.get("cwd") or os.getcwd())).resolve()
    claim = str(event.get("last_assistant_message") or "")
    task = last_user_prompt(str(event.get("transcript_path") or ""))
    loop_path = _loop_file(session_id)

    # A fresh human turn (not a continuation we caused) resets the loop count.
    loops = _read_loops(loop_path) if event.get("stop_hook_active") else 0

    if loops >= args.max_loops:
        print(
            f"verifier: still failing after {loops} corrections; escalating to the human",
            file=sys.stderr,
        )
        loop_path.unlink(missing_ok=True)
        return 0

    try:
        report = asyncio.run(verify(task, claim, _config(args, cwd)))
    except VerifierError as exc:
        print(f"verifier: {exc} (allowing stop)", file=sys.stderr)
        return 0
    except Exception:  # noqa: BLE001 - a hook must never crash the builder's session
        log.exception("verifier crashed (allowing stop)")
        return 0

    report_path = save_report(report, session_id[:8] or "hook")

    if report.status == "failed" and report.feedback:
        loop_path.write_text(str(loops + 1))
        reason = (
            f"An independent verifier checked your work and it did not pass "
            f"(correction {loops + 1} of {args.max_loops}).\n\n{report.feedback}"
        )
        print(json.dumps({"decision": "block", "reason": reason}))
        return 0

    loop_path.unlink(missing_ok=True)
    print(f"verifier: {report.status} ({report.confidence}); report at {report_path}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verifier", description=__doc__.splitlines()[0])
    parser.add_argument("-v", "--verbose", action="store_true", help="log tool decisions to stderr")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--model", help="model id (default: VERIFIER_MODEL or claude-opus-5-6)")
        p.add_argument("--max-budget-usd", type=float, help="stop the run past this spend")
        p.add_argument(
            "--allow-cmd",
            action="append",
            metavar="CMD",
            help='extra command prefix the verifier may run, e.g. "pytest" or "npm test" '
            "(runs project code; repeatable)",
        )

    run = sub.add_parser("run", help="verify one task/claim pair")
    run.add_argument("--task", required=True, help="what the builder was asked to do")
    run.add_argument("--claim", default="", help='what the builder says it did ("-" reads stdin)')
    run.add_argument("--cwd", default=".", help="repository to verify (default: current directory)")
    run.add_argument("--json", action="store_true", help="print the report as JSON")
    common(run)
    run.set_defaults(func=cmd_run)

    hook = sub.add_parser("stop-hook", help="run as a Claude Code Stop hook")
    hook.add_argument("--max-loops", type=int, default=DEFAULT_MAX_LOOPS)
    common(hook)
    hook.set_defaults(func=cmd_stop_hook)

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
