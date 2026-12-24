# Agent hooks

Deterministic guardrails for the builder agent. Standard library Python, no install step.

| Script | When | What it does |
|---|---|---|
| `guard_tool.py` | Before each tool call | Blocks edits to guardrail paths (`.claude/`, `.codex/`, `.pi/extensions/`, `scripts/agent-hooks/`, `.github/`), any access to `.env` files, and a short list of destructive shell commands. Fails closed. |
| `verify_stop.py --baseline` | Session start | Records the state of the working tree. |
| `verify_stop.py` | When the builder tries to stop | Skips if nothing changed. Otherwise runs the checks in `checks.json`; a failure sends the builder back. If they pass, runs the independent verifier (`apps/verifier-sdk`) and relays its decision. |

Both scripts read the hook event as JSON on stdin and block with exit code 2 and a reason on stderr. Claude Code is wired in `.claude/settings.json`. Any other harness that can spawn a process before a tool call and at the end of a turn can call the same two scripts.

## Roles

- **Claude Code** is the builder. These hooks apply to it.
- **The verifier** (`apps/verifier-sdk`) is the independent per-turn check, with its own identity.
- **Codex** is the adversarial reviewer at pull request time, through its GitHub integration. It does not build, so it needs no hooks here.

## Configure

- `checks.json`: the fast checks to run before stopping. Each entry has `name`, `cmd`, optional `cwd` and `if_exists` (skip when that path is missing).
- `VERIFIER_BIN`: path to the `verifier` executable when it is not at `apps/verifier-sdk/.venv/bin/verifier`.
- `VERIFIER_STATE_DIR`: where baselines and reports are kept.

Missing tools are skipped with a note. A container without the virtualenv still lets the agent stop.

## Limits

- The shell checks in `guard_tool.py` are pattern matches. They stop accidents, not a determined agent. `.github/CODEOWNERS` plus branch protection is the control for deliberate changes.
- Once these hooks are active, the agent cannot edit them. A person makes those changes.

## Tests

```bash
apps/verifier-sdk/.venv/bin/python -m pytest -q scripts/agent-hooks/tests
```
