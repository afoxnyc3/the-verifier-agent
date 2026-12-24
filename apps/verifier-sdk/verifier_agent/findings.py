"""Findings: the input format, loading, and merging duplicates.

Everything here is untrusted input from a reviewer agent or a tool. The models
forbid unknown fields and fix every enumerated value, so a file that does not
match is rejected whole rather than partly understood.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
Category = Literal["security", "correctness", "performance", "types", "tests", "style", "other"]
CheckKind = Literal["ruff", "mypy", "pytest"]

Sha = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Ident = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
RuleCode = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")]

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FINDINGS_PER_FILE = 500
_TEST_NAME = re.compile(r"^[\w.\[\]-]{1,200}$")


class InputError(ValueError):
    """The findings input cannot be trusted or understood. The run is blocked."""


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity)


def clean_path(value: str) -> str:
    """Return a safe repository-relative POSIX path, or raise ValueError.

    Rejects anything that could leave the checkout or be read as an option
    by a command: absolute paths, parent segments, a leading dash, control
    characters and backslashes.
    """
    if not value or len(value) > 400:
        raise ValueError("path is empty or too long")
    if any(ord(c) < 32 or c == "\\" for c in value):
        raise ValueError("path contains a control character or backslash")
    while value.startswith("./"):
        value = value[2:]
    parts = value.split("/")
    if value.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise ValueError("path must be relative, without empty, '.' or '..' segments")
    if any(p.startswith("-") for p in parts):
        raise ValueError("path segments must not start with '-'")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Check(_Strict):
    """A command from a fixed list that can settle the finding without a model."""

    kind: CheckKind
    rule: RuleCode | None = None
    test: str | None = None

    @model_validator(mode="after")
    def _shape(self) -> Check:
        if self.kind == "pytest":
            if not self.test or self.rule:
                raise ValueError("a pytest check needs 'test' (a node id) and no 'rule'")
            file_part, *names = self.test.split("::")
            clean_path(file_part)
            if any(not _TEST_NAME.match(n) for n in names):
                raise ValueError("pytest node id has an unsupported character")
        elif not self.rule or self.test:
            raise ValueError(f"a {self.kind} check needs 'rule' and no 'test'")
        return self


class Finding(_Strict):
    id: Ident
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    path: str
    line_start: int = Field(ge=1)
    line_end: int | None = Field(default=None, ge=1)
    severity: Severity
    category: Category = "other"
    rule: str | None = Field(default=None, max_length=200)
    # Accepted so producers need not strip them, but never shown to the verifier.
    confidence: float | str | None = None
    suggested_fix: str | None = Field(default=None, max_length=20000)
    check: Check | None = None

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return clean_path(value)

    @model_validator(mode="after")
    def _lines(self) -> Finding:
        if self.line_end is not None and self.line_end < self.line_start:
            raise ValueError("line_end is before line_start")
        return self


class FindingsFile(_Strict):
    schema_version: Literal[1]
    source: Ident
    reviewed_sha: Sha
    review_complete: bool
    findings: list[Finding] = Field(max_length=MAX_FINDINGS_PER_FILE)

    @model_validator(mode="after")
    def _unique(self) -> FindingsFile:
        ids = [f.id for f in self.findings]
        if len(ids) != len(set(ids)):
            raise ValueError("finding ids must be unique within a file")
        return self


class MergedFinding(BaseModel):
    """One finding after combining sources. This is what gets verified."""

    id: str
    sources: list[str]
    merged_ids: list[str]
    title: str
    claims: list[str]
    path: str
    line_start: int
    line_end: int
    severity: Severity
    category: Category
    rule: str | None = None
    check: Check | None = None


def _read_json(path: Path) -> Any:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise InputError(f"{path.name}: file is larger than {MAX_FILE_BYTES} bytes")
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"{path.name}: cannot read file: {exc.strerror or exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise InputError(f"{path.name}: not valid JSON: {exc}") from exc


def _validation_message(name: str, exc: ValidationError) -> str:
    first = exc.errors()[:5]
    detail = "; ".join(f"{'.'.join(str(p) for p in e['loc']) or '(file)'}: {e['msg']}" for e in first)
    more = f" (+{exc.error_count() - len(first)} more)" if exc.error_count() > len(first) else ""
    return f"{name}: does not match the findings schema: {detail}{more}"


def load_findings_file(path: Path) -> FindingsFile:
    data = _read_json(path)
    try:
        return FindingsFile.model_validate(data)
    except ValidationError as exc:
        raise InputError(_validation_message(path.name, exc)) from exc


_SEMGREP_SEVERITY = {
    "CRITICAL": "critical", "ERROR": "high", "HIGH": "high",
    "WARNING": "medium", "MEDIUM": "medium", "LOW": "low", "INFO": "low",
}


def load_semgrep(path: Path, sha: str) -> FindingsFile:
    """Convert `semgrep scan --json` output. Semgrep does not record a commit, so the caller supplies it."""
    data = _read_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise InputError(f"{path.name}: not Semgrep JSON output (no 'results' list)")
    errors = data.get("errors") or []
    complete = not any(isinstance(e, dict) and str(e.get("level", "error")).lower() == "error" for e in errors)
    findings: list[dict[str, Any]] = []
    try:
        for index, result in enumerate(data["results"]):
            extra = result.get("extra") or {}
            metadata = extra.get("metadata") or {}
            check_id = str(result["check_id"])
            findings.append({
                "id": f"r{index + 1}",
                "title": check_id.rsplit(".", 1)[-1][:200] or "semgrep finding",
                "description": str(extra.get("message") or check_id)[:4000],
                "path": str(result["path"]),
                "line_start": int(result["start"]["line"]),
                "line_end": int(result["end"]["line"]),
                "severity": _SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "medium"),
                "category": metadata.get("category") if metadata.get("category") in ("security", "correctness", "performance") else "security",
                "rule": check_id[:200],
            })
        return FindingsFile.model_validate({
            "schema_version": 1, "source": "semgrep", "reviewed_sha": sha,
            "review_complete": complete, "findings": findings,
        })
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, ValidationError):
            raise InputError(_validation_message(path.name, exc)) from exc
        raise InputError(f"{path.name}: unexpected Semgrep result shape: {exc!r}") from exc


def _same_issue(a: MergedFinding, b: Finding) -> bool:
    if a.path != b.path:
        return False
    b_end = b.line_end or b.line_start
    if b.line_start > a.line_end or b_end < a.line_start:
        return False
    if a.rule and b.rule:
        return a.rule == b.rule
    return a.category == b.category


def merge(files: list[FindingsFile]) -> list[MergedFinding]:
    """Combine all sources into one list, folding duplicates together.

    Two findings are the same issue when they name the same file, their line
    ranges overlap, and they share a rule (or, when either has no rule, a
    category). The merged finding keeps the highest severity and every claim.
    """
    merged: list[MergedFinding] = []
    for file in files:
        for finding in file.findings:
            full_id = f"{file.source}:{finding.id}"
            claim = f"{finding.title}: {finding.description}"
            end = finding.line_end or finding.line_start
            match = next((m for m in merged if _same_issue(m, finding)), None)
            if match is None:
                merged.append(MergedFinding(
                    id=full_id, sources=[file.source], merged_ids=[full_id], title=finding.title,
                    claims=[claim], path=finding.path, line_start=finding.line_start, line_end=end,
                    severity=finding.severity, category=finding.category, rule=finding.rule,
                    check=finding.check,
                ))
                continue
            match.merged_ids.append(full_id)
            if file.source not in match.sources:
                match.sources.append(file.source)
            if claim not in match.claims:
                match.claims.append(claim)
            match.line_start = min(match.line_start, finding.line_start)
            match.line_end = max(match.line_end, end)
            if severity_rank(finding.severity) > severity_rank(match.severity):
                match.severity = finding.severity
            match.rule = match.rule or finding.rule
            match.check = match.check or finding.check
    ids = [m.id for m in merged]
    if len(ids) != len(set(ids)):
        raise InputError("two findings files use the same source name and finding id")
    return merged
