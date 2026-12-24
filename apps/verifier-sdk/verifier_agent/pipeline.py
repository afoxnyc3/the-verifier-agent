"""The findings pipeline: load, combine, run checks, ask the model, check evidence, decide.

The decision is made here, in code. The model contributes a verdict per
finding and nothing else: it cannot pass or fail the run, and any error on the
way ends in `blocked`.

Exit codes: 0 verified, 1 changes requested, 2 blocked.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import claude_agent_sdk
from pydantic import BaseModel

from . import __version__
from .checks import CheckOutcome, SandboxConfig, settle
from .evidence import git_run
from .findings import (
    FindingsFile,
    InputError,
    MergedFinding,
    load_findings_file,
    load_semgrep,
    merge,
    severity_rank,
)
from .locked import LockedConfig
from .review import load_rules, prompt_version, review

log = logging.getLogger("verifier_agent.pipeline")

Status = Literal["verified", "changes_requested", "blocked"]
EXIT_CODES: dict[str, int] = {"verified": 0, "changes_requested": 1, "blocked": 2}


@dataclass
class PipelineConfig:
    root: Path
    findings_files: list[Path] = field(default_factory=list)
    semgrep_files: list[Path] = field(default_factory=list)
    expected_sha: str | None = None
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    agent: LockedConfig = field(default_factory=LockedConfig)
    serious: str = "high"  # unclear at or above this severity blocks
    fail_on: str = "low"  # confirmed at or above this severity requests changes
    batch_size: int = 8
    max_findings: int = 64


class FindingResult(BaseModel):
    id: str
    sources: list[str]
    title: str
    path: str
    line_start: int
    line_end: int
    severity: str
    category: str
    verdict: Literal["confirmed", "refuted", "unclear"]
    settled_by: Literal["check", "model", "none"]
    reason: str
    claimed_verdict: str | None = None
    reasoning: str = ""
    evidence: list[dict[str, Any]] = []
    check: dict[str, Any] | None = None
    attempts: int = 0


class Report(BaseModel):
    run_id: str
    status: Status
    exit_code: int
    sha: str | None
    started_utc: str
    seconds: float
    blockers: list[str]
    findings: list[FindingResult]
    counts: dict[str, int]
    agent_runs: list[dict[str, Any]]
    cost_usd_estimate: float
    model: str
    prompt_version: str
    sdk_version: str
    agent_version: str


@dataclass
class TreeState:
    head: str | None
    changes: list[str]
    error: str | None = None


def tree_state(root: Path) -> TreeState:
    """The commit that is checked out and anything that differs from it."""
    head = git_run(root, "rev-parse", "--verify", "HEAD")
    if head is None or head.returncode != 0:
        detail = head.stderr.decode(errors="replace").strip()[:200] if head else "git could not run"
        return TreeState(None, [], f"cannot read the checkout's commit: {detail}")
    status = git_run(root, "status", "--porcelain=v1", "--untracked-files=all")
    if status is None or status.returncode != 0:
        return TreeState(None, [], "cannot read the checkout's status")
    changes = [line for line in status.stdout.decode(errors="replace").splitlines() if line.strip()]
    return TreeState(head.stdout.decode().strip(), changes)


def decide(results: list[FindingResult], blockers: list[str], serious: str, fail_on: str) -> Status:
    """The outcome, from verdicts and blockers alone. Blocked outranks changes requested."""
    if blockers:
        return "blocked"
    if any(r.verdict == "unclear" and severity_rank(r.severity) >= severity_rank(serious) for r in results):
        return "blocked"
    if any(r.verdict == "confirmed" and severity_rank(r.severity) >= severity_rank(fail_on) for r in results):
        return "changes_requested"
    return "verified"


def _base(finding: MergedFinding) -> dict[str, Any]:
    return {"id": finding.id, "sources": finding.sources, "title": finding.title, "path": finding.path,
            "line_start": finding.line_start, "line_end": finding.line_end,
            "severity": finding.severity, "category": finding.category}


def _check_record(outcome: CheckOutcome) -> dict[str, Any]:
    return {"kind": outcome.kind, "argv": outcome.argv, "state": outcome.state, "detail": outcome.detail,
            "exit_code": outcome.exit_code, "excerpt": outcome.excerpt, "seconds": outcome.seconds,
            "sandboxed": outcome.sandboxed}


def _load(config: PipelineConfig) -> tuple[list[FindingsFile], str]:
    """Load every source and agree on one reviewed commit. Raises InputError to block."""
    if not config.findings_files and not config.semgrep_files:
        raise InputError("no findings input was given")
    files = [load_findings_file(path) for path in config.findings_files]
    shas = {f.reviewed_sha for f in files}
    if config.expected_sha:
        shas.add(config.expected_sha)
    if len(shas) > 1:
        raise InputError(f"the inputs name different commits: {', '.join(sorted(shas))}")
    if not shas:
        raise InputError("Semgrep output carries no commit, so --sha is required")
    sha = shas.pop()
    files += [load_semgrep(path, sha) for path in config.semgrep_files]
    names = [f.source for f in files]
    if len(names) != len(set(names)):
        raise InputError("two inputs use the same source name")
    incomplete = [f.source for f in files if not f.review_complete]
    if incomplete:
        raise InputError(f"the review was not complete for: {', '.join(incomplete)}")
    return files, sha


async def run_pipeline(config: PipelineConfig) -> Report:
    started = time.monotonic()
    started_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    root = config.root.resolve()
    rules = load_rules()
    blockers: list[str] = []
    results: list[FindingResult] = []
    agent_runs: list[dict[str, Any]] = []
    sha: str | None = None

    def finish() -> Report:
        status = decide(results, blockers, config.serious, config.fail_on)
        counts = {name: sum(r.verdict == name for r in results) for name in ("confirmed", "refuted", "unclear")}
        cost = sum(float(r.get("cost_usd_estimate") or 0) for r in agent_runs)
        report = Report(
            run_id=uuid.uuid4().hex, status=status, exit_code=EXIT_CODES[status], sha=sha,
            started_utc=started_utc, seconds=round(time.monotonic() - started, 1), blockers=blockers,
            findings=results, counts=counts, agent_runs=agent_runs, cost_usd_estimate=round(cost, 4),
            model=config.agent.model, prompt_version=prompt_version(rules),
            sdk_version=claude_agent_sdk.__version__, agent_version=__version__,
        )
        log.info("pipeline end: status=%s counts=%s blockers=%d cost_usd_estimate=%s seconds=%s",
                 status, counts, len(blockers), report.cost_usd_estimate, report.seconds)
        return report

    # Step 2: load, and refuse input that cannot be trusted.
    try:
        files, sha = _load(config)
        merged = merge(files)  # step 3
    except InputError as exc:
        blockers.append(str(exc))
        return finish()

    before = tree_state(root)
    if before.error:
        blockers.append(before.error)
    elif before.head != sha:
        blockers.append(f"the checkout is at {before.head}, not the reviewed commit {sha}")
    elif before.changes:
        blockers.append("the checkout has uncommitted or untracked files: " + ", ".join(before.changes[:10]))
    if len(merged) > config.max_findings:
        blockers.append(f"{len(merged)} findings is more than the limit of {config.max_findings}")
    if blockers:
        return finish()
    log.info("pipeline start: sha=%s findings=%d sources=%s", sha, len(merged), [f.source for f in files])

    # Step 4: let a command settle what a command can settle.
    for_model: list[MergedFinding] = []
    notes: dict[str, dict[str, Any]] = {}
    for finding in merged:
        if finding.check is None:
            for_model.append(finding)
            continue
        if not config.sandbox.enabled:
            notes[finding.id] = {"kind": finding.check.kind, "state": "skipped",
                                 "detail": "no sandbox is configured, so the check was not run"}
            for_model.append(finding)
            continue
        outcome = await asyncio.to_thread(settle, finding, root, config.sandbox)
        # A check speaks for the one claim it was written for. On a merged
        # finding it may confirm (one true claim is enough to stand), but a
        # clean result must not dismiss the other claims unread.
        partial = outcome.state == "refuted" and len(finding.merged_ids) > 1
        if outcome.state == "inconclusive" or partial:
            notes[finding.id] = _check_record(outcome)
            if partial:
                notes[finding.id]["detail"] += " (covers one of several merged claims, so the model was asked)"
            for_model.append(finding)
            continue
        results.append(FindingResult(**_base(finding), verdict=outcome.state, settled_by="check",
                                     reason=outcome.detail, check=_check_record(outcome)))

    # Steps 5 and 6: ask the model about the rest, in fresh runs, and check its evidence.
    for start in range(0, len(for_model), config.batch_size):
        batch = for_model[start:start + config.batch_size]
        reviewed, error = await review(batch, root, sha, config.agent, agent_runs)
        if error:
            blockers.append(error)
        for finding in batch:
            item = reviewed[finding.id]
            results.append(FindingResult(
                **_base(finding), verdict=item.verdict,  # type: ignore[arg-type]
                settled_by="model" if item.usable else "none", reason=item.reason,
                claimed_verdict=item.claimed, reasoning=item.reasoning, evidence=item.evidence,
                check=notes.get(finding.id), attempts=item.attempts,
            ))
        if error:
            break
    reviewed_ids = {r.id for r in results}
    for finding in merged:
        if finding.id not in reviewed_ids:
            results.append(FindingResult(**_base(finding), verdict="unclear", settled_by="none",
                                         reason="not reviewed because an earlier agent run failed",
                                         check=notes.get(finding.id)))
    results.sort(key=lambda r: [m.id for m in merged].index(r.id))

    after = tree_state(root)
    if after.error or after.head != before.head or after.changes != before.changes:
        changed = after.error or ", ".join(after.changes[:10]) or f"now at {after.head}"
        blockers.append(f"the checkout changed during the check: {changed}")
    return finish()


# --- Output ------------------------------------------------------------------

_HEADLINES = {
    "verified": "Verified: no finding stands",
    "changes_requested": "Changes requested: at least one finding is confirmed",
    "blocked": "Blocked: the result could not be established",
}


def _cell(text: Any, limit: int = 160) -> str:
    flat = " ".join(str(text).split())
    flat = flat.replace("|", "\\|").replace("<", "&lt;").replace("`", "'")
    return flat if len(flat) <= limit else flat[:limit - 1] + "…"


def render_summary(report: Report) -> str:
    """A short Markdown summary with the evidence, for the CI job page."""
    lines = [f"## Findings verifier: {_HEADLINES[report.status]}", ""]
    lines.append(f"Commit `{report.sha or 'unknown'}` · {report.counts.get('confirmed', 0)} confirmed, "
                 f"{report.counts.get('refuted', 0)} refuted, {report.counts.get('unclear', 0)} unclear · "
                 f"model `{report.model}` · estimated cost ${report.cost_usd_estimate:.2f} · run `{report.run_id[:12]}`")
    if report.blockers:
        lines += ["", "**Blocked because:**"] + [f"- {_cell(b, 400)}" for b in report.blockers]
    if report.findings:
        lines += ["", "| Finding | Severity | Verdict | Settled by | Where | Why |", "|---|---|---|---|---|---|"]
        for r in report.findings:
            lines.append(f"| {_cell(r.title, 80)} | {r.severity} | **{r.verdict}** | {r.settled_by} | "
                         f"`{_cell(r.path, 80)}:{r.line_start}` | {_cell(r.reason)} |")
        for r in report.findings:
            shown = [e for e in r.evidence if e.get("ok")][:2]
            if r.settled_by == "model" and shown:
                lines += ["", f"**{_cell(r.title, 80)}** ({r.verdict}): {_cell(r.reasoning, 500)}"]
                for e in shown:
                    quote = str(e["quote"]).replace("```", "'''")[:400]
                    lines += [f"`{_cell(e['path'], 80)}:{e['line']}`", "```", quote, "```"]
        model_only = [r for r in report.findings if r.settled_by == "model" and r.verdict != "unclear"
                      and severity_rank(r.severity) >= severity_rank("high")]
        if model_only:
            lines += ["", f"Note: {len(model_only)} high-severity verdict(s) rest on the model's reading alone. "
                          "A matching quote shows the model looked, not that it is right."]
    return "\n".join(lines) + "\n"


def append_run_log(path: Path, record: dict[str, Any]) -> None:
    """Append one JSON line to an owner-only log file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(handle, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, ensure_ascii=False) + "\n")


def run_record(report: Report) -> dict[str, Any]:
    return {
        "event": "findings_run", "utc": report.started_utc, "run_id": report.run_id, "status": report.status,
        "sha": report.sha, "model": report.model, "prompt_version": report.prompt_version,
        "sdk_version": report.sdk_version, "agent_version": report.agent_version,
        "counts": report.counts, "blockers": report.blockers, "seconds": report.seconds,
        "cost_usd_estimate": report.cost_usd_estimate,
        "verdicts": [{"id": r.id, "severity": r.severity, "verdict": r.verdict, "settled_by": r.settled_by,
                      "claimed_verdict": r.claimed_verdict, "attempts": r.attempts} for r in report.findings],
    }


def override_record(sha: str, actor: str, reason: str) -> dict[str, Any]:
    return {
        "event": "override", "utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sha": sha, "actor": actor, "reason": reason,
    }
