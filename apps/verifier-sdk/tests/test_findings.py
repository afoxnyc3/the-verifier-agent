"""Step 2 and 3: the input schema, and merging duplicates across sources."""

import json

import pytest
from conftest import finding, write_findings

from verifier_agent.findings import InputError, clean_path, load_findings_file, load_semgrep, merge

SHA = "a" * 40


def load(tmp_path, findings, **over):
    return load_findings_file(write_findings(tmp_path / "f.json", SHA, findings, **over))


def test_valid_file_loads(tmp_path):
    file = load(tmp_path, [finding(confidence=0.9, suggested_fix="use a parameter")])
    assert file.findings[0].path == "app.py" and file.review_complete


@pytest.mark.parametrize("over", [
    {"schema_version": 2},
    {"reviewed_sha": "abc123"},
    {"reviewed_sha": "A" * 40},
    {"review_complete": "yes please"},
    {"source": "../evil"},
    {"unexpected": 1},
])
def test_bad_envelope_is_rejected(tmp_path, over):
    with pytest.raises(InputError):
        load(tmp_path, [finding()], **over)


@pytest.mark.parametrize("over", [
    {"severity": "catastrophic"},
    {"category": "vibes"},
    {"path": "/etc/passwd"},
    {"path": "../outside.py"},
    {"path": "a/../../b.py"},
    {"path": "--config=evil.py"},
    {"path": "dir/-rf"},
    {"path": "a\nb.py"},
    {"line_start": 0},
    {"line_start": 9, "line_end": 3},
    {"id": "has space"},
    {"made_up_field": True},
    {"check": {"kind": "bash", "rule": "x"}},
    {"check": {"kind": "ruff"}},
    {"check": {"kind": "ruff", "rule": "F401; rm -rf /"}},
    {"check": {"kind": "ruff", "rule": "--fix"}},
    {"check": {"kind": "pytest", "test": "../x.py::test_a"}},
    {"check": {"kind": "pytest", "test": "-p evil"}},
    {"check": {"kind": "pytest", "test": "t.py::a b"}},
    {"check": {"kind": "pytest", "rule": "F401"}},
])
def test_bad_finding_is_rejected(tmp_path, over):
    with pytest.raises(InputError):
        load(tmp_path, [finding(**over)])


def test_duplicate_ids_and_bad_json_are_rejected(tmp_path):
    with pytest.raises(InputError):
        load(tmp_path, [finding("A"), finding("A")])
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(InputError):
        load_findings_file(bad)
    with pytest.raises(InputError):
        load_findings_file(tmp_path / "missing.json")


def test_clean_path_normalises_dot_slash():
    assert clean_path("./src/a.py") == "src/a.py"


def test_semgrep_output_is_converted(tmp_path):
    out = tmp_path / "semgrep.json"
    out.write_text(json.dumps({"version": "1.0", "errors": [], "results": [{
        "check_id": "python.lang.security.sqli.formatted-sql", "path": "app.py",
        "start": {"line": 6, "col": 5}, "end": {"line": 7, "col": 30},
        "extra": {"message": "SQL built with an f-string", "severity": "ERROR",
                  "metadata": {"category": "security"}},
    }]}))
    file = load_semgrep(out, SHA)
    f = file.findings[0]
    assert (file.source, f.severity, f.line_start, f.line_end, f.category) == ("semgrep", "high", 6, 7, "security")
    assert file.review_complete


def test_semgrep_scan_errors_mean_incomplete(tmp_path):
    out = tmp_path / "semgrep.json"
    out.write_text(json.dumps({"results": [], "errors": [{"level": "error", "message": "timeout"}]}))
    assert load_semgrep(out, SHA).review_complete is False
    out.write_text(json.dumps({"nothing": "here"}))
    with pytest.raises(InputError):
        load_semgrep(out, SHA)


def _file(source, findings):
    from verifier_agent.findings import FindingsFile
    return FindingsFile.model_validate({"schema_version": 1, "source": source, "reviewed_sha": SHA,
                                        "review_complete": True, "findings": findings})


def test_same_issue_from_two_sources_is_merged():
    agent = _file("pr-agent", [finding("F1", severity="medium")])
    semgrep = _file("semgrep", [finding("r1", line_start=5, line_end=7, severity="critical",
                                        description="f-string SQL", rule="sqli")])
    merged = merge([agent, semgrep])
    assert len(merged) == 1
    m = merged[0]
    assert m.sources == ["pr-agent", "semgrep"] and m.merged_ids == ["pr-agent:F1", "semgrep:r1"]
    assert m.severity == "critical" and (m.line_start, m.line_end) == (5, 7) and len(m.claims) == 2


def test_different_issues_stay_separate():
    a = _file("pr-agent", [
        finding("F1"),
        finding("F2", path="other.py"),
        finding("F3", line_start=40),
        finding("F4", category="types"),
        finding("F5", rule="A1"),
    ])
    b = _file("tool", [finding("T1", rule="B2")])
    ids = [m.id for m in merge([a, b])]
    # F5 (rule A1) folds into F1 (no rule, same category and line); T1 has a different rule from F5.
    assert ids == ["pr-agent:F1", "pr-agent:F2", "pr-agent:F3", "pr-agent:F4", "tool:T1"]
