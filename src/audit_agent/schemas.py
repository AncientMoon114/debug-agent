"""Shared contracts: all three teammates review changes to this file."""

from pathlib import PurePosixPath, PureWindowsPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Location(Contract):
    file: str
    line: int = Field(ge=1, strict=True)
    cwe: str = Field(pattern=r"^CWE-[1-9][0-9]*$")

    @field_validator("file")
    @classmethod
    def relative_file(cls, value: str) -> str:
        if not value or "\\" in value or PureWindowsPath(value).drive:
            raise ValueError("file must be a repository-relative POSIX path")
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts or str(path) == ".":
            raise ValueError("file must stay within the repository")
        return path.as_posix()


class Candidate(Location):
    candidate_id: str
    source: str
    message: str


class PocSpec(Contract):
    # A real sandbox must supply independent assertions, not trust printed success.
    code: str = Field(min_length=1)
    expected_effect: str = Field(min_length=1)
    timeout_seconds: int = Field(default=20, ge=1, le=60)


class VerificationResult(Contract):
    status: Literal["passed", "failed", "inconclusive", "unavailable"]
    detail: str
    artifact_path: str | None = None
    verified_poc: str | None = None


class ReviewDecision(Contract):
    candidate_id: str
    verdict: Literal["rejected", "inconclusive", "needs_verification"]
    rationale: str
    evidence: str = ""
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    poc: PocSpec | None = None


class Finding(Location):
    severity: Literal["low", "medium", "high", "critical"]
    evidence: str = Field(min_length=1)
    poc: str = Field(min_length=1)


class AuditConfig(Contract):
    output_dir: str = "artifacts/runs"
    rules_path: str = "rules/python-security.yml"
    max_tool_calls: int = Field(default=25, ge=1, le=1000)
    max_seconds: float = Field(default=600, gt=0)
    max_tokens: int = Field(default=200_000, ge=1)
    max_file_bytes: int = Field(default=200_000, ge=1)
    max_files: int = Field(default=500, ge=1)


class Metrics(Contract):
    tool_calls: int = 0
    total_tokens: int = 0
    duration_seconds: float = 0


class AuditResult(Contract):
    run_id: str
    repo_path: str
    mode: Literal["audit", "demo"]
    status: Literal["completed", "incomplete", "failed", "demo"]
    findings: list[Finding] = Field(default_factory=list)
    candidates: list[Candidate] = Field(default_factory=list)
    reviews: list[ReviewDecision] = Field(default_factory=list)
    verifications: dict[str, VerificationResult] = Field(default_factory=dict)
    metrics: Metrics = Field(default_factory=Metrics)
    limitations: list[str] = Field(default_factory=list)
    trace_path: str
