"""Scan orchestration shared by the API, the dashboard and demo seeding."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from guardrail_auditor.db.models import FindingRecord, ScanRecord
from guardrail_auditor.parsers import SUPPORTED_EXTENSIONS, ParseError, Resource, parse_file
from guardrail_auditor.rules import evaluate
from guardrail_auditor.scoring import score_findings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class UploadedFile:
    filename: str
    content: str


class ScanInputError(ValueError):
    """No uploaded file could be parsed."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


def run_scan(
    session: Session,
    name: str | None,
    files: list[UploadedFile],
    required_tags: tuple[str, ...],
) -> ScanRecord:
    resources: list[Resource] = []
    summaries: list[dict[str, Any]] = []
    errors: list[str] = []
    for upload in files:
        try:
            fmt, parsed = parse_file(upload.filename, upload.content)
        except ParseError as exc:
            errors.append(str(exc))
            summaries.append(
                {
                    "filename": upload.filename,
                    "format": None,
                    "resource_count": 0,
                    "error": str(exc),
                }
            )
            continue
        resources.extend(parsed)
        summaries.append(
            {
                "filename": upload.filename,
                "format": fmt,
                "resource_count": len(parsed),
                "error": None,
            }
        )
    if files and len(errors) == len(files):
        raise ScanInputError(errors)

    findings = evaluate(resources, required_tags)
    risk = score_findings(findings)
    record = ScanRecord(
        name=(name or ", ".join(f.filename for f in files))[:200],
        risk_score=risk.score,
        grade=risk.grade,
        risk_points=risk.points,
        resource_count=len(resources),
        finding_count=len(findings),
        severity_counts=risk.counts,
        files=summaries,
        errors=errors,
        findings=[
            FindingRecord(
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity.value,
                resource_type=f.resource_type,
                resource_name=f.resource_name,
                source_file=f.source_file,
                line=f.line,
                message=f.message,
                remediation=f.remediation,
                frameworks=list(f.frameworks),
            )
            for f in findings
        ],
    )
    session.add(record)
    session.commit()
    session.refresh(record)
    logger.info(
        "scan completed",
        extra={
            "scan_id": record.id,
            "risk_score": risk.score,
            "grade": risk.grade,
            "findings": len(findings),
            "resources": len(resources),
        },
    )
    return record


def sample_files(samples_dir: Path) -> list[Path]:
    if not samples_dir.is_dir():
        return []
    return sorted(p for p in samples_dir.iterdir() if p.suffix.lower() in SUPPORTED_EXTENSIONS)


def seed_demo(
    factory: sessionmaker[Session], samples_dir: Path, required_tags: tuple[str, ...]
) -> int:
    """Scan every sample file once when the database is empty. Returns scans created."""
    with factory() as session:
        if session.scalar(select(func.count()).select_from(ScanRecord)):
            return 0
        created = 0
        for path in sample_files(samples_dir):
            upload = UploadedFile(path.name, path.read_text(encoding="utf-8"))
            run_scan(session, f"Demo: {path.name}", [upload], required_tags)
            created += 1
        return created
