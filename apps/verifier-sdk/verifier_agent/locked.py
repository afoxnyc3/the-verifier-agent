"""One locked-down agent run.

The agent gets Read, Grep and Glob inside the checkout and nothing else: no
shell, no writes, no web, no settings or hooks from the repository it is
looking at. Every lock here has a test in tests/test_locks.py.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from claude_agent_sdk import ClaudeAgentOptions, HookMatcher, ResultMessage, query
from pydantic import BaseModel

from . import __version__
from .agent import AGENT_NAME, DEFAULT_MODEL, _verifier_env

log = logging.getLogger("verifier_agent.locked")

TOOLS = ["Read", "Grep", "Glob"]
ALWAYS_BLANK = ("GH_TOKEN", "GITHUB_TOKEN")


class AgentRunError(RuntimeError):
    """The agent run failed. Callers treat this as blocked, never as a pass."""


@dataclass
class LockedConfig:
    model: str = field(default_factory=lambda: os.environ.get("VERIFIER_MODEL", DEFAULT_MODEL))
    effort: str = "high"
    max_turns: int = 40
    max_budget_usd: float = 2.0
    timeout: int = 600
    # Extra environment variables to blank for the agent process.
    blank_env: tuple[str, ...] = field(
        default_factory=lambda: tuple(v for v in os.environ.get("VERIFIER_BLANK_ENV", "").split(",") if v)
    )


@dataclass
class AgentRun:
    output: Any
    opened: set[str]  # files read with Read, relative to the checkout
    touched: list[tuple[str, str]]  # every successful tool call: (tool, path)
    session_id: str = ""
    cost_usd: float | None = None
    turns: int = 0
    seconds: float = 0.0


def _deny(reason: str) -> dict[str, Any]:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}


def tool_target(root: Path, tool_input: dict[str, Any]) -> Path:
    """The path a tool call would touch, with symlinks resolved."""
    raw = str(tool_input.get("file_path") or tool_input.get("path") or ".")
    if raw.startswith("~"):
        raise ValueError("home-relative path")
    return (root / raw).resolve()


def _pattern_escapes(pattern: Any) -> bool:
    text = str(pattern or "")
    return text.startswith(("/", "~")) or ".." in text.replace("\\", "/").split("/")


def guard_decision(root: Path, tool_name: str, tool_input: dict[str, Any]) -> str | None:
    """Why this call must be denied, or None to allow it. Raises on malformed input."""
    path = tool_target(root, tool_input)
    if not path.is_relative_to(root):
        return "Outside the checkout"
    parts = path.relative_to(root).parts
    if ".git" in parts:
        return "Git internals are not part of the review"
    if any(part.startswith(".env") for part in parts):
        return "Secret file"
    escaping = tool_input.get("pattern") if tool_name == "Glob" else tool_input.get("glob")
    if _pattern_escapes(escaping):
        return "File pattern leaves the checkout"
    return None


def build_locked_options(
    rules: str, checkout: Path, output_model: type[BaseModel], config: LockedConfig
) -> tuple[ClaudeAgentOptions, list[tuple[str, str]]]:
    """The options for one run, and the list that its tool log fills in."""
    root = checkout.resolve()
    touched: list[tuple[str, str]] = []

    async def guard(data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        # Errors propagate on purpose: on_failure="block" turns them into a denial.
        reason = guard_decision(root, str(data["tool_name"]), data["tool_input"])
        if reason is None:
            return {}
        log.warning("denied %s: %s", data["tool_name"], reason)
        return _deny(reason)

    async def record(data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        target = tool_target(root, data["tool_input"])
        touched.append((str(data["tool_name"]), target.relative_to(root).as_posix()))
        return {}

    matcher = "|".join(TOOLS)
    blanks = {name: "" for name in (*ALWAYS_BLANK, *config.blank_env)}
    options = ClaudeAgentOptions(
        cwd=root,
        model=config.model,
        effort=config.effort,  # type: ignore[arg-type]
        system_prompt=rules,  # our rules, never anything from the pull request
        verbatim_prompts=True,  # "@path" text in a finding must not load a file
        setting_sources=[],  # the checkout's own hooks, settings and CLAUDE.md do not load
        strict_mcp_config=True,
        tools=list(TOOLS),
        # allowed_tools stays unset: pre-approving Read or Grep would also
        # approve reads outside the checkout. Reads inside it need no approval.
        permission_mode="dontAsk",
        output_format={"type": "json_schema", "schema": output_model.model_json_schema()},
        max_turns=config.max_turns,
        max_budget_usd=config.max_budget_usd,
        # env is merged over the parent environment, so secrets are blanked by name.
        env={**blanks, "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1", **_verifier_env()},
        client_app=f"{AGENT_NAME}-agent/{__version__}",
        hooks={
            "PreToolUse": [HookMatcher(matcher=matcher, hooks=[guard], on_failure="block")],
            "PostToolUse": [HookMatcher(matcher=matcher, hooks=[record])],
        },
    )
    return options, touched


async def run_locked_agent(
    prompt: str,
    rules: str,
    checkout: Path,
    output_model: type[BaseModel],
    config: LockedConfig,
    on_message: Callable[[Any], None] | None = None,
) -> AgentRun:
    """Run one fresh top-level query and return its validated output and the files it opened.

    Any failure (timeout, turn or budget limit, process error, bad output)
    raises AgentRunError.
    """
    options, touched = build_locked_options(rules, checkout, output_model, config)
    result: ResultMessage | None = None
    started = time.monotonic()
    try:
        async with asyncio.timeout(config.timeout):
            async for message in query(prompt=prompt, options=options):
                if on_message is not None:
                    on_message(message)
                if isinstance(message, ResultMessage):
                    result = message
        if result is None:
            raise AgentRunError("the agent ended without a result")
        if result.is_error or result.structured_output is None:
            raise AgentRunError(f"the agent returned no usable output (subtype={result.subtype})")
        output = output_model.model_validate(result.structured_output)
    except AgentRunError:
        raise
    except Exception as exc:  # noqa: BLE001 - every failure mode must end up blocked
        raise AgentRunError(f"{type(exc).__name__}: {str(exc)[:500]}") from exc
    run = AgentRun(
        output=output,
        opened={path for tool, path in touched if tool == "Read"},
        touched=touched,
        session_id=result.session_id,
        cost_usd=result.total_cost_usd,
        turns=result.num_turns,
        seconds=round(time.monotonic() - started, 1),
    )
    log.info("agent run: turns=%s cost_usd=%s seconds=%s opened=%d",
             run.turns, run.cost_usd, run.seconds, len(run.opened))
    return run
