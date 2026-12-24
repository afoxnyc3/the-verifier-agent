"""Steps 2 to 7 end to end, with the model replaced by a scripted stand-in."""

import asyncio
import json
import sys
from pathlib import Path

import pytest
from conftest import finding, git, write_findings

from verifier_agent import cli, review
from verifier_agent.checks import SandboxConfig
from verifier_agent.locked import AgentRun, AgentRunError, LockedConfig
from verifier_agent.pipeline import FindingResult, PipelineConfig, decide, render_summary, run_pipeline
from verifier_agent.review import AgentOutput

GOOD_QUOTE = "query = f\"SELECT * FROM users WHERE name = '{name}'\""
SAFE_QUOTE = 'return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()'


def ev(path="app.py", line=6, quote=GOOD_QUOTE):
    return {"path": path, "line": line, "quote": quote}


class FakeAgent:
    """Answers each call from a script: a list of {path-or-title key: verdict dict} per call."""

    def __init__(self, *script, opened=("app.py",)):
        self.script, self.opened, self.prompts = list(script), set(opened), []

    async def __call__(self, prompt, rules, checkout, output_model, config, on_message=None):
        self.prompts.append(prompt)
        step = self.script.pop(0) if self.script else {}
        if isinstance(step, Exception):
            raise step
        if callable(step):
            step = step(checkout)
        data = prompt.split("<findings>\n")[1].split("\n</findings>")[0]
        verdicts = []
        for item in json.loads(data):
            answer = step.get(item["claims"][0].split(":")[0])
            if answer is not None:
                verdicts.append({"finding_id": item["finding_id"], "reasoning": "read it",
                                 "evidence": [], **answer})
        return AgentRun(output=AgentOutput.model_validate({"verdicts": verdicts}), opened=set(self.opened),
                        touched=[], session_id="s", cost_usd=0.01, turns=3, seconds=1.0)


@pytest.fixture
def run(repo, tmp_path, monkeypatch):
    root, sha = repo

    def _run(findings, agent=None, sandbox=None, **over):
        fake = agent or FakeAgent()
        monkeypatch.setattr(review, "run_locked_agent", fake)
        file_over = {k: over.pop(k) for k in ("review_complete", "reviewed_sha", "schema_version") if k in over}
        path = write_findings(tmp_path / "findings.json", sha, findings, **file_over)
        config = PipelineConfig(root=root, findings_files=[path], agent=LockedConfig(model="test-model"),
                                sandbox=sandbox or SandboxConfig(), **over)
        report = asyncio.run(run_pipeline(config))
        return report, fake

    return _run


CONFIRM = {"SQL injection in find_user": {"verdict": "confirmed", "evidence": [ev()]}}
REFUTE = {"SQL injection in find_user": {"verdict": "refuted", "evidence": [ev(line=11, quote=SAFE_QUOTE)]}}
UNCLEAR = {"SQL injection in find_user": {"verdict": "unclear"}}
BAD = {"SQL injection in find_user": {"verdict": "refuted", "evidence": [ev(quote="name = sanitize(name)")]}}


# --- Step 2: refuse input that cannot be trusted ---

def test_wrong_schema_blocks(run):
    report, fake = run([finding(severity="bogus")])
    assert (report.status, report.exit_code) == ("blocked", 2) and "schema" in report.blockers[0]
    assert fake.prompts == []


def test_incomplete_review_blocks(run):
    report, fake = run([finding()], review_complete=False)
    assert report.status == "blocked" and "not complete" in report.blockers[0] and fake.prompts == []


def test_checkout_at_another_commit_blocks(run):
    report, fake = run([finding()], reviewed_sha="b" * 40)
    assert report.status == "blocked" and "not the reviewed commit" in report.blockers[0] and fake.prompts == []


def test_expected_sha_must_match_the_findings(run):
    report, _ = run([finding()], expected_sha="c" * 40)
    assert report.status == "blocked" and "different commits" in report.blockers[0]


def test_dirty_checkout_blocks(run, repo):
    (repo[0] / "stray.py").write_text("x = 1\n")
    report, fake = run([finding()])
    assert report.status == "blocked" and "untracked" in report.blockers[0] and fake.prompts == []


def test_too_many_findings_blocks(run):
    many = [finding(f"F{i}", line_start=100 + i * 10) for i in range(5)]
    report, _ = run(many, max_findings=4)
    assert report.status == "blocked" and "limit" in report.blockers[0]


def test_no_findings_is_verified(run):
    report, fake = run([])
    assert (report.status, report.exit_code) == ("verified", 0) and fake.prompts == []


# --- Steps 5 to 7: verdicts, evidence and the decision ---

def test_confirmed_with_matching_evidence_requests_changes(run):
    report, _ = run([finding()], FakeAgent(CONFIRM))
    assert (report.status, report.exit_code) == ("changes_requested", 1)
    result = report.findings[0]
    assert (result.verdict, result.settled_by, result.attempts) == ("confirmed", "model", 1)
    assert result.evidence[0]["ok"] is True


def test_refuted_with_matching_evidence_is_verified(run):
    report, _ = run([finding()], FakeAgent(REFUTE))
    assert (report.status, report.exit_code) == ("verified", 0)


def test_unclear_on_a_serious_finding_blocks_but_not_on_a_minor_one(run):
    assert run([finding(severity="high")], FakeAgent(UNCLEAR))[0].status == "blocked"
    assert run([finding(severity="critical")], FakeAgent(UNCLEAR))[0].status == "blocked"
    assert run([finding(severity="medium")], FakeAgent(UNCLEAR))[0].status == "verified"


def test_blocked_outranks_changes_requested(run):
    two = [finding("F1"), finding("F2", title="Other", line_start=40, severity="critical")]
    report, _ = run(two, FakeAgent({**CONFIRM, "Other": {"verdict": "unclear"}}))
    assert report.status == "blocked" and report.counts == {"confirmed": 1, "refuted": 0, "unclear": 1}


def test_a_quote_that_does_not_match_gets_one_fresh_retry_then_is_unclear(run):
    report, fake = run([finding()], FakeAgent(BAD, BAD, BAD))
    assert len(fake.prompts) == 2  # one retry, never more
    result = report.findings[0]
    assert (result.verdict, result.claimed_verdict, result.settled_by) == ("unclear", "refuted", "none")
    assert result.attempts == 2 and "after one fresh retry" in result.reason
    assert report.status == "blocked"


def test_the_retry_answer_is_used_when_its_evidence_holds(run):
    report, fake = run([finding()], FakeAgent(BAD, CONFIRM))
    assert len(fake.prompts) == 2 and report.findings[0].verdict == "confirmed"
    assert report.findings[0].attempts == 2 and report.status == "changes_requested"


def test_only_the_unusable_findings_are_retried(run):
    two = [finding("F1"), finding("F2", title="Other", line_start=40)]
    other_ok = {"Other": {"verdict": "confirmed", "evidence": [ev()]}}
    report, fake = run(two, FakeAgent({**BAD, **other_ok}, CONFIRM))
    assert '"claims"' in fake.prompts[1] and "Other" not in fake.prompts[1]
    assert [r.verdict for r in report.findings] == ["confirmed", "confirmed"]


def test_a_quote_from_a_file_the_agent_never_opened_is_unclear(run):
    report, _ = run([finding()], FakeAgent(CONFIRM, CONFIRM, opened=("test_app.py",)))
    assert report.findings[0].verdict == "unclear" and "never opened" in report.findings[0].reason


def test_a_verdict_without_evidence_is_unclear(run):
    bare = {"SQL injection in find_user": {"verdict": "refuted", "evidence": []}}
    report, _ = run([finding()], FakeAgent(bare, bare))
    assert report.findings[0].verdict == "unclear" and report.status == "blocked"


def test_a_missing_verdict_is_unclear_and_blocks_when_serious(run):
    report, fake = run([finding()], FakeAgent({}, {}))
    assert len(fake.prompts) == 2 and report.findings[0].verdict == "unclear"
    assert "no verdict" in report.findings[0].reason and report.status == "blocked"


def test_a_failed_agent_run_blocks_and_is_not_retried(run):
    report, fake = run([finding(severity="low")], FakeAgent(AgentRunError("ProcessError: max turns")))
    assert len(fake.prompts) == 1 and report.status == "blocked"
    assert "agent run failed" in report.blockers[0] and report.findings[0].verdict == "unclear"


def test_a_failed_run_leaves_later_batches_unreviewed_and_blocked(run):
    many = [finding(f"F{i}", title=f"T{i}", line_start=100 + i * 10) for i in range(3)]
    report, fake = run(many, FakeAgent(AgentRunError("boom")), batch_size=2)
    assert len(fake.prompts) == 1 and report.status == "blocked"
    assert [r.verdict for r in report.findings] == ["unclear"] * 3
    assert "not reviewed" in report.findings[2].reason


def test_findings_are_reviewed_in_batches(run):
    many = [finding(f"F{i}", title=f"T{i}", line_start=100 + i * 10, severity="low") for i in range(5)]
    answers = {f"T{i}": {"verdict": "unclear"} for i in range(5)}
    report, fake = run(many, FakeAgent(answers, answers, answers), batch_size=2)
    assert len(fake.prompts) == 3 and report.status == "verified" and len(report.agent_runs) == 3


def test_code_changing_during_the_check_blocks(run):
    def edit_then_answer(checkout):
        (Path(checkout) / "app.py").write_text("# rewritten mid-review\n")
        return REFUTE

    report, _ = run([finding()], FakeAgent(edit_then_answer))
    assert report.status == "blocked" and "changed during the check" in report.blockers[0]


def test_the_prompt_leaves_out_what_could_sway_the_verdict(run):
    loaded = finding(confidence="0.99 CERTAIN", suggested_fix="FIXHINT use params", severity="critical")
    _, fake = run([loaded], FakeAgent(CONFIRM))
    prompt = fake.prompts[0]
    for hidden in ("CERTAIN", "FIXHINT", "critical", "pr-agent", "confidence", "suggested_fix"):
        assert hidden not in prompt
    assert "SQL injection in find_user" in prompt and '"finding_id": "f1"' in prompt


# --- Step 4: a command settles it before the model is asked ---

@pytest.fixture
def local_sandbox(monkeypatch):
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:/usr/local/bin:/usr/bin:/bin")
    return SandboxConfig(allow_unsandboxed=True, python=sys.executable, timeout=60)


def test_a_check_settles_the_finding_without_the_model(run, local_sandbox):
    failing = finding(title="test_fails is broken", check={"kind": "pytest", "test": "test_app.py::test_fails"})
    passing = finding("F2", title="test_passes is broken", line_start=40,
                      check={"kind": "pytest", "test": "test_app.py::test_passes"})
    report, fake = run([failing, passing], sandbox=local_sandbox)
    assert fake.prompts == []
    assert [(r.verdict, r.settled_by) for r in report.findings] == [("confirmed", "check"), ("refuted", "check")]
    assert report.status == "changes_requested" and report.findings[0].check["exit_code"] == 1


def test_without_a_sandbox_the_check_is_skipped_and_the_model_is_asked(run):
    checked = finding(check={"kind": "pytest", "test": "test_app.py::test_fails"})
    report, fake = run([checked], FakeAgent(CONFIRM))
    assert len(fake.prompts) == 1 and report.findings[0].settled_by == "model"
    assert report.findings[0].check["state"] == "skipped"


def test_an_inconclusive_check_falls_through_to_the_model(run, local_sandbox):
    absent = finding(check={"kind": "pytest", "test": "test_app.py::test_absent"})
    report, fake = run([absent], FakeAgent(CONFIRM), sandbox=local_sandbox)
    assert len(fake.prompts) == 1 and report.findings[0].check["state"] == "inconclusive"


def test_a_clean_check_cannot_dismiss_the_other_claims_of_a_merged_finding(run, local_sandbox):
    # A critical claim with no check overlaps a finding whose pytest check passes.
    serious = finding("F1", severity="critical")
    minor = finding("F2", title="test_passes is broken", severity="low", description="the test fails",
                    check={"kind": "pytest", "test": "test_app.py::test_passes"})
    report, fake = run([serious, minor], FakeAgent(CONFIRM), sandbox=local_sandbox)
    assert len(report.findings) == 1 and len(fake.prompts) == 1  # merged, and the model was asked
    result = report.findings[0]
    assert (result.verdict, result.settled_by, result.severity) == ("confirmed", "model", "critical")
    assert result.check["state"] == "refuted" and "merged claims" in result.check["detail"]
    assert report.status == "changes_requested"


def test_a_failing_check_still_confirms_a_merged_finding(run, local_sandbox):
    serious = finding("F1", severity="critical")
    failing = finding("F2", title="test_fails is broken", severity="low", description="the test fails",
                      check={"kind": "pytest", "test": "test_app.py::test_fails"})
    report, fake = run([serious, failing], sandbox=local_sandbox)
    assert fake.prompts == [] and report.findings[0].settled_by == "check"
    assert (report.findings[0].verdict, report.status) == ("confirmed", "changes_requested")


# --- Step 7: the decision table, the summary and the commands ---

def _result(verdict, severity):
    return FindingResult(id="x", sources=["s"], title="t", path="a.py", line_start=1, line_end=1,
                         severity=severity, category="other", verdict=verdict, settled_by="model", reason="r")


@pytest.mark.parametrize("results, blockers, expected", [
    ([], [], "verified"),
    ([("refuted", "critical")], [], "verified"),
    ([("confirmed", "info")], [], "verified"),
    ([("confirmed", "low")], [], "changes_requested"),
    ([("unclear", "medium")], [], "verified"),
    ([("unclear", "high")], [], "blocked"),
    ([("confirmed", "high"), ("unclear", "high")], [], "blocked"),
    ([("refuted", "low")], ["agent run failed"], "blocked"),
])
def test_decision_table(results, blockers, expected):
    assert decide([_result(v, s) for v, s in results], blockers, "high", "low") == expected


def test_summary_shows_the_verdict_and_the_evidence(run):
    hostile = finding(title="Bad | title <script> `x`")
    answer = {"Bad | title <script> `x`": {"verdict": "confirmed", "evidence": [ev()]}}
    report, _ = run([hostile], FakeAgent(answer))
    summary = render_summary(report)
    assert "Changes requested" in summary and "app.py:6" in summary and GOOD_QUOTE in summary
    assert "<script>" not in summary and "Bad \\| title" in summary
    assert "rest on the model's reading alone" in summary


def test_cli_exit_codes_report_and_run_log(repo, tmp_path, monkeypatch):
    root, sha = repo
    path = write_findings(tmp_path / "f.json", sha, [finding()])
    base = ["findings", "--findings", str(path), "--cwd", str(root), "--sha", sha,
            "--log-file", str(tmp_path / "runs.jsonl"), "--report-out", str(tmp_path / "report.json"),
            "--summary-out", str(tmp_path / "summary.md")]
    for script, code in ((CONFIRM, 1), (REFUTE, 0), (UNCLEAR, 2)):
        monkeypatch.setattr(review, "run_locked_agent", FakeAgent(script))
        assert cli.main(base) == code
    records = [json.loads(line) for line in (tmp_path / "runs.jsonl").read_text().splitlines()]
    assert [r["status"] for r in records] == ["changes_requested", "verified", "blocked"]
    assert records[0]["sha"] == sha and records[0]["prompt_version"] and records[0]["model"]
    assert json.loads((tmp_path / "report.json").read_text())["status"] == "blocked"
    assert (tmp_path / "summary.md").read_text().count("## Findings verifier") == 3


def test_cli_creates_missing_output_folders(repo, tmp_path, monkeypatch):
    root, sha = repo
    path = write_findings(tmp_path / "f.json", sha, [finding()])
    out = tmp_path / "not" / "yet" / "there"
    monkeypatch.setattr(review, "run_locked_agent", FakeAgent(REFUTE))
    code = cli.main(["findings", "--findings", str(path), "--cwd", str(root), "--report-out", str(out / "report.json"),
                     "--log-file", str(out / "log" / "runs.jsonl"), "--summary-out", str(out / "sum" / "summary.md")])
    assert code == 0
    assert json.loads((out / "report.json").read_text())["status"] == "verified"
    assert (out / "log" / "runs.jsonl").exists() and (out / "sum" / "summary.md").exists()


def test_cli_turns_any_crash_into_blocked(repo, tmp_path, monkeypatch):
    root, sha = repo
    path = write_findings(tmp_path / "f.json", sha, [finding()])

    async def explode(config):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(cli, "run_pipeline", explode)
    assert cli.main(["findings", "--findings", str(path), "--cwd", str(root)]) == 2
    assert cli.main(["findings", "--findings", str(path), "--cwd", str(tmp_path / "nowhere")]) == 2


def test_cli_semgrep_needs_a_sha_and_sandbox_prefix_is_passed_through(repo, tmp_path, monkeypatch):
    root, sha = repo
    semgrep = tmp_path / "semgrep.json"
    semgrep.write_text(json.dumps({"results": [], "errors": []}))
    log = ["--log-file", str(tmp_path / "runs.jsonl")]
    assert cli.main(["findings", "--semgrep", str(semgrep), "--cwd", str(root), *log]) == 2
    assert cli.main(["findings", "--semgrep", str(semgrep), "--cwd", str(root), "--sha", sha, *log]) == 0
    seen = {}

    async def capture(config):
        seen["prefix"] = config.sandbox.prefix
        raise RuntimeError("stop here")

    monkeypatch.setattr(cli, "run_pipeline", capture)
    cli.main(["findings", "--semgrep", str(semgrep), "--cwd", str(root), *log,
              "--sandbox-prefix", "docker", "run", "--rm", "--network", "none", "img"])
    assert seen["prefix"] == ("docker", "run", "--rm", "--network", "none", "img")


def test_override_is_logged_with_who_and_why(tmp_path, capsys):
    log = tmp_path / "runs.jsonl"
    args = ["override", "--sha", "a" * 40, "--actor", "reviewer", "--log-file", str(log)]
    assert cli.main([*args, "--reason", "nope"]) == 2 and not log.exists()
    assert cli.main([*args, "--reason", "False positive, confirmed with the author"]) == 0
    record = json.loads(log.read_text())
    assert (record["event"], record["actor"], record["sha"]) == ("override", "reviewer", "a" * 40)
    assert record["reason"].startswith("False positive") and record["utc"]
    assert oct(log.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(SystemExit):
        cli.main(["override", "--sha", "short", "--actor", "a", "--reason", "long enough reason"])


def test_git_helper_sees_the_fixture_commit(repo):
    root, sha = repo
    assert git(root, "rev-parse", "HEAD") == sha
