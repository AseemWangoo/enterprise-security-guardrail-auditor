"""Pydantic request and response models."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from guardrail_auditor.rules import Rule
from guardrail_auditor.services import ScanDetailView, ScanSummaryView


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    title: str
    severity: str
    resource_type: str
    resource_name: str
    source_file: str
    line: int | None
    message: str
    remediation: str
    frameworks: list[str]
    source: str = Field(
        default="deterministic",
        description='Which parser extracted the resource: "deterministic" or "llm"',
    )


class FileSummary(BaseModel):
    filename: str
    format: str | None
    resource_count: int
    error: str | None = None
    # Which parser handled the file and why (older stored scans default to deterministic).
    route: str = "deterministic"
    route_reason: str | None = None
    # False when the LLM extracted this file's resources (older stored scans default to verified).
    verified: bool = True
    # LLM resources dropped because their snippet was missing or not found in the input.
    dropped_resources: int = 0


def file_summary(data: dict[str, object]) -> FileSummary:
    summary = FileSummary.model_validate(data)
    if "verified" not in data and summary.route == "llm":
        summary = summary.model_copy(update={"verified": False})
    return summary


class ScanSummary(BaseModel):
    id: int
    name: str
    created_at: datetime
    risk_score: int = Field(ge=0, le=100, description="0 = no risk found, 100 = maximum risk")
    grade: str
    resource_count: int
    finding_count: int
    severity_counts: dict[str, int]


class ScanDetail(ScanSummary):
    risk_points: int
    files: list[FileSummary]
    errors: list[str]
    findings: list[FindingOut]
    unverified_files: int = Field(
        default=0, description="Files whose resources came from the LLM (unverified)"
    )
    llm_resource_count: int = Field(
        default=0,
        description="Resources extracted by the LLM (provenance only; scoring is unchanged)",
    )
    provisional: bool = Field(
        default=False,
        description=(
            "True when any file was routed to the LLM: the score and grade only reflect the "
            "resources the LLM reported and must not be read as a verified pass"
        ),
    )


class RuleOut(BaseModel):
    id: str
    title: str
    severity: str
    resource_types: list[str]
    description: str
    remediation: str
    frameworks: list[str]


class ScanFileIn(BaseModel):
    filename: str = Field(min_length=1, max_length=255, examples=["main.tf"])
    content: str = Field(description="Raw Terraform or CloudFormation source")


class ScanRequestIn(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    files: list[ScanFileIn] = Field(min_length=1)


class ExplanationOut(BaseModel):
    finding_id: int
    provider: str
    explanation: str


def to_summary(record: ScanSummaryView) -> ScanSummary:
    return ScanSummary(
        id=record.id,
        name=record.name,
        created_at=record.created_at,
        risk_score=record.risk_score,
        grade=record.grade,
        resource_count=record.resource_count,
        finding_count=record.finding_count,
        severity_counts=record.severity_counts,
    )


def to_detail(record: ScanDetailView) -> ScanDetail:
    return ScanDetail(
        **to_summary(record).model_dump(),
        risk_points=record.risk_points,
        files=[file_summary(f) for f in record.files],
        unverified_files=record.unverified_files,
        llm_resource_count=record.llm_resource_count,
        provisional=record.provisional,
        errors=record.errors,
        findings=[FindingOut.model_validate(f) for f in record.findings],
    )


def rule_out(rule: Rule) -> RuleOut:
    return RuleOut(
        id=rule.id,
        title=rule.title,
        severity=rule.severity.value,
        resource_types=list(rule.resource_types),
        description=rule.description,
        remediation=rule.remediation,
        frameworks=list(rule.frameworks),
    )
