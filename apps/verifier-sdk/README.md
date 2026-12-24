# Verifier agent (Claude Agent SDK)

An independent, read-only agent that checks a coding agent's "done" claim against the real state of the repository, and sends back concrete corrective feedback when the claim does not hold.

It replaces the Pi + tmux implementation in `apps/verifier/` with a headless agent that works from a terminal, CI, or as a Claude Code Stop hook. The persona is ported from `.pi/verifier/agents/verifier.md`.

## Its own identity

| Layer | How |
|---|---|
| Persona | Its own system prompt (`verifier_agent/persona.md`), not the Claude Code preset. |
| Isolation | Loads no user, project or local settings, no `CLAUDE.md`, no MCP servers. It shares only the working tree with the builder. |
| Credential | Set `VERIFIER_ANTHROPIC_API_KEY` to a key from a dedicated workspace. The verifier then runs, bills and is audited separately from the builder. Without it, it warns and uses the ambient credential. |
| Attribution | Requests carry the client id `verifier-agent/<version>`. Every report is saved with model, session id, turn count, cost and blocked commands. |

## Read-only, enforced in code

- The only tools that exist for it are `Read`, `Grep`, `Glob` and `Bash`. No `Write`, `Edit`, subagents or web.
- Permission mode is `dontAsk`, so nothing runs unless pre-approved. `Bash` is not pre-approved: each command goes through `verifier_agent/policy.py`, which allows only allowlisted read-only programs and denies redirection, substitution, backgrounding, paths to executables, and write-capable flags. If the gate errors, the call is blocked.
- `--allow-cmd "pytest"` opts in a test runner. That runs project code, so it is no longer strictly read-only. Use it deliberately.

This is defence in depth, not a sandbox. For repositories you do not trust, also run it in a container or on a read-only mount.

## Install

```bash
cd apps/verifier-sdk
uv venv && uv pip install -e ".[dev]"
export VERIFIER_ANTHROPIC_API_KEY=...   # dedicated key for the verifier
```

## Use

```bash
# One-off or CI. Exit code: 0 verified, 1 failed, 2 unsure, 3 verifier error.
verifier run --task "Add a /health endpoint" --claim "Added /health in app.py" --cwd /path/to/repo
verifier run --task "..." --claim - --json < builder_summary.txt
```

As a Claude Code Stop hook, in the builder project's `.claude/settings.json`:

```json
{
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/absolute/path/to/apps/verifier-sdk/.venv/bin/verifier stop-hook --max-loops 3",
            "timeout": 600
          }
        ]
      }
    ]
  }
}
```

When the builder tries to stop, the verifier checks the last message against the last human prompt. On failure it blocks the stop and hands the builder the feedback. After `--max-loops` corrections in a row it lets the stop through and tells the human to take over. A verifier error never traps the builder (it fails open).

## Settings

| Setting | Default | Purpose |
|---|---|---|
| `VERIFIER_ANTHROPIC_API_KEY` | unset | The verifier's own credential. |
| `VERIFIER_MODEL` / `--model` | `claude-opus-5-6` | Model. Use a different one from the builder for an independent second opinion. |
| `--max-budget-usd` | none | Hard spend cap per run. |
| `--allow-cmd` | none | Extra command prefixes (test runners). Repeatable. |
| `VERIFIER_STATE_DIR` | `~/.local/state/verifier-agent` | Reports (`reports/`) and loop counters. |
| `-v` | off | Log every allowed and denied command to stderr. |

## Tests

```bash
.venv/bin/python -m pytest -q
```

## Known limits

- The Stop hook reads the last human prompt from the Claude Code transcript, whose format is not a stable interface. If it cannot be read, the verifier infers intent from the claim.
- `Read` can read any file the process can, inside or outside the repository.
- Each run costs model tokens (a trivial check was about $0.08). Set `--max-budget-usd`.
