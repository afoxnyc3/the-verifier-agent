"""Read-only Bash policy for the verifier.

The verifier's read-only guarantee is enforced here, in code, not in the
prompt. Every Bash command is parsed and allowed only if every pipeline
segment starts with an allowlisted read-only program. Anything the parser
does not positively recognise is denied.

This is defence in depth, not a sandbox: for untrusted repositories, also run
the verifier in a container or against a read-only mount.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass

# Programs that only read, given the per-program flag checks below.
READ_ONLY_PROGRAMS = frozenset(
    {
        "cat", "head", "tail", "wc", "ls", "grep", "rg", "find", "diff",
        "jq", "stat", "file", "sort", "uniq", "cut", "tr", "echo", "pwd",
        "which", "true", "test", "git",
    }
)

GIT_READ_ONLY_SUBCOMMANDS = frozenset(
    {
        "status", "diff", "log", "show", "blame", "ls-files", "ls-tree",
        "rev-parse", "cat-file", "grep",
    }
)

# Flags that turn an otherwise read-only program into one that writes or
# executes other programs.
FORBIDDEN_FLAGS: dict[str, tuple[str, ...]] = {
    "find": ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"),
    "sort": ("-o", "--output"),
    "git": ("--output", "--ext-diff", "--textconv", "-O", "--open-files-in-pager"),
    "rg": ("--pre", "--pre-glob"),
    "jq": ("-i", "--in-place"),
}

# Characters and sequences that allow redirection, substitution or
# backgrounding. Checked on the raw string before tokenising.
FORBIDDEN_SEQUENCES = (">", "<", "`", "$(", "${", "\n", "\r")

SEPARATORS = frozenset({"|", "&&", "||", ";"})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def _split_segments(command: str) -> list[list[str]]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    segments: list[list[str]] = [[]]
    for token in lexer:
        if token in SEPARATORS:
            segments.append([])
        elif token and all(ch in "|&;()" for ch in token):
            raise ValueError(f"unsupported shell operator {token!r}")
        else:
            segments[-1].append(token)
    return segments


def _flag_matches(token: str, flag: str) -> bool:
    return token == flag or token.startswith(flag + "=")


def _check_segment(tokens: list[str], extra_allowed: tuple[tuple[str, ...], ...]) -> Decision:
    if not tokens:
        return Decision(False, "empty command segment")

    for prefix in extra_allowed:
        if tuple(tokens[: len(prefix)]) == prefix:
            return Decision(True, "operator-allowlisted command")

    program = tokens[0]
    if "=" in program:
        return Decision(False, "environment assignments are not allowed")
    if "/" in program:
        return Decision(False, "programs must be called by bare name, not by path")
    if program not in READ_ONLY_PROGRAMS:
        return Decision(False, f"{program!r} is not on the read-only allowlist")

    if program == "git":
        if len(tokens) < 2 or tokens[1] not in GIT_READ_ONLY_SUBCOMMANDS:
            sub = tokens[1] if len(tokens) > 1 else "(none)"
            return Decision(False, f"git subcommand {sub!r} is not read-only")

    for token in tokens[1:]:
        for flag in FORBIDDEN_FLAGS.get(program, ()):
            if _flag_matches(token, flag):
                return Decision(False, f"{program} flag {flag!r} can write or execute")

    return Decision(True, "read-only command")


def check_bash(command: str, extra_allowed: tuple[tuple[str, ...], ...] = ()) -> Decision:
    """Decide whether a Bash command is read-only.

    extra_allowed holds operator-approved command prefixes (for example
    ("pytest",) or ("npm", "test")). These run project code, so they are
    opt-in and are not read-only in the strict sense.
    """
    if not command or not command.strip():
        return Decision(False, "empty command")

    for seq in FORBIDDEN_SEQUENCES:
        if seq in command:
            return Decision(False, f"shell construct {seq!r} is not allowed")

    try:
        segments = _split_segments(command)
    except ValueError as exc:
        return Decision(False, f"could not parse command: {exc}")

    for tokens in segments:
        decision = _check_segment(tokens, extra_allowed)
        if not decision.allowed:
            return decision

    return Decision(True, "all segments are read-only")


def parse_allow_cmds(values: list[str]) -> tuple[tuple[str, ...], ...]:
    """Turn ["pytest -q", "npm test"] into token-prefix tuples."""
    return tuple(tuple(shlex.split(v)) for v in values if v.strip())
