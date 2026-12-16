"""SQLAlchemy implementation of the ScanRepository port.

The only code outside guardrail_auditor.db that touches SQLAlchemy sessions and ORM models.
ORM records are converted to plain service views before they leave this module.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from guardrail_auditor.db.models import FindingRecord, ScanRecord
from guardrail_auditor.db.session import create_db_engine, make_session_factory
from guardrail_auditor.services.models import (
    FindingView,
    NewScan,
    ScanDetailView,
    ScanSummaryView,
    count_unverified,
)


def _finding_view(record: FindingRecord) -> FindingView:
    return FindingView(
        id=record.id,
        scan_id=record.scan_id,
        rule_id=record.rule_id,
        title=record.title,
        severity=record.severity,
        resource_type=record.resource_type,
        resource_name=record.resource_name,
        source_file=record.source_file,
        line=record.line,
        message=record.message,
        remediation=record.remediation,
        frameworks=list(record.frameworks),
        source="llm" if record.source == "llm" else "deterministic",
    )


def _summary_view(record: ScanRecord) -> ScanSummaryView:
    return ScanSummaryView(
        id=record.id,
        name=record.name,
        created_at=record.created_at,
        risk_score=record.risk_score,
        grade=record.grade,
        resource_count=record.resource_count,
        finding_count=record.finding_count,
        severity_counts=record.severity_counts,
    )


def _detail_view(record: ScanRecord) -> ScanDetailView:
    return ScanDetailView(
        id=record.id,
        name=record.name,
        created_at=record.created_at,
        risk_score=record.risk_score,
        grade=record.grade,
        resource_count=record.resource_count,
        finding_count=record.finding_count,
        severity_counts=record.severity_counts,
        risk_points=record.risk_points,
        files=record.files,
        errors=record.errors,
        findings=[_finding_view(f) for f in record.findings],
        unverified_files=count_unverified(record.files),
        llm_resource_count=record.llm_resource_count or 0,
    )


class SqlScanRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, scan: NewScan) -> ScanDetailView:
        analysis = scan.analysis
        record = ScanRecord(
            name=scan.name,
            risk_score=analysis.risk.score,
            grade=analysis.risk.grade,
            risk_points=analysis.risk.points,
            resource_count=len(analysis.resources),
            finding_count=len(analysis.findings),
            severity_counts=analysis.risk.counts,
            files=analysis.files,
            errors=analysis.errors,
            llm_resource_count=analysis.llm_resource_count,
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
                    source=f.source,
                )
                for f in analysis.findings
            ],
        )
        self._session.add(record)
        self._session.commit()
        self._session.refresh(record)
        return _detail_view(record)

    def get(self, scan_id: int) -> ScanDetailView | None:
        record = self._session.get(ScanRecord, scan_id)
        return None if record is None else _detail_view(record)

    def latest(self) -> ScanDetailView | None:
        stmt = select(ScanRecord).order_by(ScanRecord.id.desc()).limit(1)
        record = self._session.scalars(stmt).first()
        return None if record is None else _detail_view(record)

    def list_recent(self, limit: int, offset: int = 0) -> list[ScanSummaryView]:
        stmt = select(ScanRecord).order_by(ScanRecord.id.desc()).limit(limit).offset(offset)
        return [_summary_view(r) for r in self._session.scalars(stmt)]

    def get_finding(self, finding_id: int) -> FindingView | None:
        record = self._session.get(FindingRecord, finding_id)
        return None if record is None else _finding_view(record)

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(ScanRecord)) or 0

    def ping(self) -> None:
        self._session.execute(text("SELECT 1"))


class Database:
    """Engine plus session factory; hands out one repository per unit of work."""

    def __init__(self, url: str) -> None:
        self._engine = create_db_engine(url)
        self._factory = make_session_factory(self._engine)

    @contextmanager
    def scan_repository(self) -> Iterator[SqlScanRepository]:
        with self._factory() as session:
            yield SqlScanRepository(session)

    def dispose(self) -> None:
        self._engine.dispose()
