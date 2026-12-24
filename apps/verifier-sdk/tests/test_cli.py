import io
import json

import pytest

from verifier_agent import cli
from verifier_agent.agent import REPORT_SCHEMA, Report, VerifierConfig, VerifierError, build_options


def make_report(status="verified", feedback=""):
    return Report(
        status=status,
        confidence="FEEDBACK" if status == "failed" else "PERFECT",
        verified=[],
        failed=[{"claim": "c", "evidence": "e"}] if status == "failed" else [],
        unverified=[],
        feedback=feedback,
        needs="",
    )


@pytest.fixture
def hook(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("VERIFIER_STATE_DIR", str(tmp_path / "state"))
    calls = []

    def run(event, outcome, max_loops="3"):
        async def fake_verify(task, claim, config):
            calls.append((task, claim))
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        monkeypatch.setattr(cli, "verify", fake_verify)
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
        code = cli.main(["stop-hook", "--max-loops", max_loops])
        return code, capsys.readouterr().out

    run.calls = calls
    return run


def event(tmp_path, active=False):
    transcript = tmp_path / "t.jsonl"
    transcript.write_text(
        "\n".join(
            json.dumps(e)
            for e in [
                {"type": "user", "message": {"content": "add a health endpoint"}},
                {"type": "assistant", "message": {"content": [{"type": "text", "text": "ok"}]}},
                {"type": "user", "message": {"content": [{"type": "tool_result", "content": "x"}]}},
            ]
        )
    )
    return {
        "session_id": "abc123",
        "cwd": str(tmp_path),
        "transcript_path": str(transcript),
        "last_assistant_message": "Done, added /health.",
        "stop_hook_active": active,
    }


def test_verified_allows_stop(hook, tmp_path):
    code, out = hook(event(tmp_path), make_report())
    assert code == 0 and out == ""
    # Task comes from the last human prompt, skipping tool results.
    assert hook.calls == [("add a health endpoint", "Done, added /health.")]


def test_failure_blocks_with_feedback(hook, tmp_path):
    code, out = hook(event(tmp_path), make_report("failed", "Add the route in app.py"))
    assert code == 0
    decision = json.loads(out)
    assert decision["decision"] == "block"
    assert "Add the route in app.py" in decision["reason"]


def test_escalates_after_max_loops(hook, tmp_path):
    failing = make_report("failed", "fix it")
    assert json.loads(hook(event(tmp_path), failing, "2")[1])["decision"] == "block"
    assert json.loads(hook(event(tmp_path, active=True), failing, "2")[1])["decision"] == "block"
    code, out = hook(event(tmp_path, active=True), failing, "2")
    assert code == 0 and out == ""
    assert len(hook.calls) == 2  # third stop is allowed without another run


def test_new_human_turn_resets_loop_count(hook, tmp_path):
    failing = make_report("failed", "fix it")
    hook(event(tmp_path), failing, "1")
    _, out = hook(event(tmp_path, active=False), failing, "1")
    assert json.loads(out)["decision"] == "block"


def test_verifier_error_fails_open(hook, tmp_path):
    code, out = hook(event(tmp_path), VerifierError("boom"))
    assert code == 0 and out == ""


def test_options_enforce_identity_and_read_only(tmp_path, monkeypatch):
    monkeypatch.setenv("VERIFIER_ANTHROPIC_API_KEY", "test-key-not-real")
    options = build_options(VerifierConfig(cwd=tmp_path), [])
    assert options.tools == ["Read", "Grep", "Glob", "Bash"]
    assert "Bash" not in options.allowed_tools
    assert options.permission_mode == "dontAsk"
    assert options.setting_sources == []
    assert options.strict_mcp_config is True
    assert options.env == {"ANTHROPIC_API_KEY": "test-key-not-real"}
    assert isinstance(options.system_prompt, str) and "Verifier" in options.system_prompt
    assert options.hooks["PreToolUse"][0].on_failure == "block"
    assert options.output_format == {"type": "json_schema", "schema": REPORT_SCHEMA}
