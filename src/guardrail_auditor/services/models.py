"""Data passed between entry points, services and repositories.

Plain dataclasses: no ORM objects and no HTTP types cross the service boundary.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from guardrail_auditor.parsers.models import ExtractedBy, Resource
from guardrail_auditor.rules import Finding
from guardrail_auditor.scoring import RiskScore


@dataclass(frozen=True)
class UploadedFile:
    filename: str
    content: str


class ScanInputError(ValueError):
    """No uploaded file could be parsed."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass(frozen=True)
class Analysis:
    """Result of parsing, evaluating and scoring a set of files (nothing persisted)."""

    resources: list[Resource]
    findings: list[Finding]
    risk: RiskScore
    files: list[dict[str, Any]]
    errors: list[str]
    unverified_files: int = 0
    llm_resource_count: int = 0

    @property
    def provisional(self) -> bool:
        """True when any file was routed to the LLM, so the score is not fully verified."""
        return self.unverified_files > 0


def count_unverified(files: list[dict[str, Any]]) -> int:
    """Files in a stored scan summary list that the LLM handled (older scans: none)."""
    return sum(1 for f in files if not f.get("verified", f.get("route", "deterministic") != "llm"))


@dataclass(frozen=True)
class NewScan:
    """A scan ready to be stored by a repository."""

    name: str
    analysis: Analysis


@dataclass(frozen=True)
class FindingView:
    id: int
    scan_id: int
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
    source: ExtractedBy = "deterministic"


@dataclass(frozen=True)
class ScanSummaryView:
    id: int
    name: str
    created_at: datetime
    risk_score: int
    grade: str
    resource_count: int
    finding_count: int
    severity_counts: dict[str, int]


@dataclass(frozen=True)
class ScanDetailView(ScanSummaryView):
    risk_points: int
    files: list[dict[str, Any]]
    errors: list[str]
    findings: list[FindingView]
    unverified_files: int = 0
    llm_resource_count: int = 0

    @property
    def provisional(self) -> bool:
        """True when any file was routed to the LLM, so the score is not fully verified."""
        return self.unverified_files > 0


@dataclass(frozen=True)
class Explanation:
    finding_id: int
    provider: str
    explanation: str
