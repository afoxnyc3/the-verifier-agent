# Verifier agent (Claude Agent SDK)

An independent, read-only agent with two jobs:

| Mode | Command | Checks | Runs |
|---|---|---|---|
| Claim check | `verifier run`, `verifier stop-hook` | A coding agent's "done" claim against the repository | Locally, as a Claude Code Stop hook |
| Findings check | `verifier findings` | Review findings from other agents and tools, before they can block a pull request | In CI |

The first half of this page covers the claim check. The findings check is described under [Findings check](#findings-check-ci).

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
uv sync --frozen --extra dev          # installs exactly what uv.lock pins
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
| `--max-budget-usd` | 3.00 (claim check), 2.00 per agent run (findings check) | Hard spend cap. |
| `--allow-cmd` | none | Extra command prefixes (test runners). Repeatable. |
| `VERIFIER_STATE_DIR` | `~/.local/state/verifier-agent` | Reports (`reports/`) and loop counters. |
| `-v` | off | Log every allowed and denied command to stderr. |

## Findings check (CI)

Takes findings from a review agent, Semgrep or any other tool, and decides whether each one is real before it is allowed to block a pull request.

```bash
verifier findings --findings findings.json --sha "$HEAD_SHA" --cwd ./pr \
  --sandbox-prefix docker run --rm -i --network none --read-only -v "$PWD/pr:/work:ro" -w /work verifier-sandbox
```

| Exit | Status | Meaning |
|---|---|---|
| 0 | `verified` | No finding stands. |
| 1 | `changes_requested` | At least one finding is confirmed. |
| 2 | `blocked` | The result could not be established. Any error ends here, never as a pass. |

### What it does, in order

| Step | What happens | Where |
|---|---|---|
| Load | Reads each findings file with Pydantic. Blocks on a wrong schema, an incomplete review, a checkout that is not at the reviewed commit, or a checkout with uncommitted files. | `findings.py`, `pipeline.py` |
| Combine | Puts every source into one format and merges duplicates (same file, overlapping lines, same rule or category). | `findings.py` |
| Run code first | A finding may name a check: `ruff`, `mypy` or `pytest`. The wrapper builds the command from validated values and runs it in the sandbox with an argument list, a timeout, an output cap and a minimal environment. No shell. | `checks.py` |
| Ask the model | The rest go to a fresh, locked-down agent run with Read, Grep and Glob only. It returns `confirmed`, `refuted` or `unclear` per finding. | `locked.py`, `review.py` |
| Check the evidence | Every quote must match the file at the reviewed commit, and the file must be one the agent opened. Otherwise the verdict is discarded, asked for once more in a fresh run, and then recorded as `unclear`. | `evidence.py` |
| Decide | Code decides, not the model. `unclear` on a high or critical finding blocks. Blocked outranks changes requested. The checkout is compared again at the end and any change blocks. | `pipeline.py` |

The verifier never sees a finding's severity, confidence, suggested fix or source name, so they cannot sway it. Its rules are in `verifier_agent/findings_rules.md`.

### Findings file

```json
{
  "schema_version": 1,
  "source": "pr-agent",
  "reviewed_sha": "<40-character commit id>",
  "review_complete": true,
  "findings": [
    {
      "id": "F1",
      "title": "SQL injection in order search",
      "description": "customer_name is concatenated into the SQL string.",
      "path": "shop/db.py",
      "line_start": 9,
      "severity": "critical",
      "category": "security",
      "check": {"kind": "ruff", "rule": "S608"}
    }
  ]
}
```

- `severity`: `critical`, `high`, `medium`, `low`, `info`. `category`: `security`, `correctness`, `performance`, `types`, `tests`, `style`, `other`.
- Optional: `line_end`, `rule`, `confidence`, `suggested_fix`, `check`.
- `check` is `{"kind": "ruff" | "mypy", "rule": "<code>"}` or `{"kind": "pytest", "test": "<node id>"}`. A ruff or mypy check confirms the finding when the tool reports that rule on those lines. A pytest check confirms it when the test fails.
- Unknown fields are rejected. Pass Semgrep's JSON with `--semgrep semgrep.json` (needs `--sha`).

### The sandbox

Checks execute pull request code, so they only run when `--sandbox-prefix` is given. Without it, checks are skipped and those findings go to the model. `--unsafe-no-sandbox` runs them directly and is for local use only.

The prefix is any command that runs its arguments in isolation, and it must be the last option on the command line. `ci/sandbox.Dockerfile` builds an image for the Docker form shown above. When a finding was merged from several sources, a check can confirm it but cannot refute it, because the check speaks for only one of the claims; the model is asked instead. A check only settles a finding when the tool itself reports a clean result: a sandbox that fails to start, a timeout or a crash is "inconclusive" and falls through to the model.

### Install in CI

`ci/verify-findings.yml` is a workflow template. Copy it into the repository's workflows folder and follow the steps at the top of the file. It runs after the review workflow, installs the verifier from the default branch using `uv.lock`, and sets the `verifier/findings` status on the reviewed commit. Make that status required in branch protection.

To override a block, a person with write access runs the same workflow by hand with the commit id and a reason. `verifier override` records who and why in the run log.

### Settings for the findings check

| Setting | Default | Purpose |
|---|---|---|
| `--serious` | `high` | An unclear finding at or above this severity blocks. |
| `--fail-on` | `low` | A confirmed finding at or above this severity requests changes. |
| `--agent-timeout` | 600 | Seconds allowed per agent run. |
| `--check-timeout` | 120 | Seconds allowed per check. |
| `--summary-out`, `--report-out`, `--log-file` | none, none, state dir | Markdown summary, full JSON report, and the JSON-lines run log (run id, model, prompt version, commit, verdicts, estimated cost, duration). |
| `VERIFIER_BLANK_ENV` | unset | Comma-separated names of extra environment variables to blank for the agent. `GH_TOKEN` and `GITHUB_TOKEN` always are. |

## Tests

```bash
.venv/bin/python -m pytest -q                              # offline, no model calls
VERIFIER_LIVE=1 .venv/bin/python -m pytest tests/test_live.py   # real agent runs against a hostile checkout
.venv/bin/python evals/run_eval.py --out evals/results/latest.json   # 12 labelled findings, real model
```

Run the live tests and the evaluation after any change to the rules, the model, the effort level or the SDK version. The evaluation counts real defects wrongly refuted separately from false alarms confirmed, because the first lets a bug through.

## Known limits

- The Stop hook reads the last human prompt from the Claude Code transcript, whose format is not a stable interface. If it cannot be read, the verifier infers intent from the claim.
- Claim check: `Read` can read any file the process can, inside or outside the repository. The findings check confines reads to the checkout.
- Each run costs model tokens. Reported costs are the SDK's estimate, not a bill.
- Findings check: a matching quote proves the model read the code, not that its conclusion is right. Prefer a `check` for serious findings.
- Findings check: the guard on Grep and Glob looks at the folder being searched, not each file in it. Keep real secrets out of the checkout.
- Findings check: a file that is changed and restored between the start and end comparison is not detected.
- Findings check: ruff and mypy run with the repository's own configuration, so a pull request that silences a rule also silences that check.
- The CI workflow and sandbox image are templates that have not been run in GitHub Actions.
- The evaluation set is small (12 cases) and hand-written. It catches regressions; it does not measure a production error rate.
