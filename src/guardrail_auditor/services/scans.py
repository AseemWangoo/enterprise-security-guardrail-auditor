"""Scan use cases shared by the API, the dashboard, the CLI and demo seeding.

Services orchestrate the domain (parsers -> rules -> scoring) and persist through the
ScanRepository port. They know nothing about HTTP or SQLAlchemy.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from guardrail_auditor.config import DEFAULT_REQUIRED_TAGS
from guardrail_auditor.explain import ExplainProvider, redact
from guardrail_auditor.parsers import SUPPORTED_EXTENSIONS, ParseError, Resource, parse_file
from guardrail_auditor.rules import evaluate
from guardrail_auditor.scoring import score_findings
from guardrail_auditor.services.models import (
    Analysis,
    Explanation,
    FindingView,
    NewScan,
    ScanDetailView,
    ScanInputError,
    ScanSummaryView,
    UploadedFile,
    count_unverified,
)
from guardrail_auditor.services.ports import ScanRepository
from guardrail_auditor.services.router import ScanRouter

logger = logging.getLogger("guardrail_auditor.services")

FALLBACK_PROVIDER = "fallback"


def fallback_explanation(finding: FindingView) -> str:
    """Plain explanation built only from the finding itself, used when the provider fails."""
    text = (
        f"{finding.severity} risk on {finding.resource_type}.{finding.resource_name}: "
        f"{finding.title}. What we saw: {finding.message}. How to fix: {finding.remediation}"
    )
    return redact(text)


def analyse_uploads(
    files: Sequence[UploadedFile],
    required_tags: tuple[str, ...],
    router: ScanRouter | None = None,
) -> Analysis:
    """Route, parse, evaluate and score uploads. Raises ScanInputError when no file parses.

    Without an LLM-enabled router every file takes the deterministic path, exactly as before.
    """
    router = router or ScanRouter()
    resources: list[Resource] = []
    summaries: list[dict[str, Any]] = []
    errors: list[str] = []
    for upload in files:
        routed = router.route(upload.filename, upload.content)
        if routed.error is not None:
            errors.append(routed.error)
        resources.extend(routed.resources)
        summaries.append(
            {
                "filename": upload.filename,
                "format": routed.format,
                "resource_count": len(routed.resources),
                "error": routed.error,
                "route": routed.route,
                "route_reason": routed.reason,
                "verified": routed.verified,
                "dropped_resources": routed.dropped_resources,
            }
        )
    if files and len(errors) == len(files):
        raise ScanInputError(errors)
    findings = evaluate(resources, required_tags)
    unverified = count_unverified(summaries)
    llm_resources = sum(1 for r in resources if r.extracted_by == "llm")
    return Analysis(
        resources,
        findings,
        score_findings(findings),
        summaries,
        errors,
        unverified,
        llm_resources,
    )


def analyse_paths(
    paths: Sequence[Path], required_tags: tuple[str, ...] = DEFAULT_REQUIRED_TAGS
) -> Analysis:
    """Parse, evaluate and score files on disk (CLI). Unreadable or invalid files are errors."""
    resources: list[Resource] = []
    errors: list[str] = []
    for path in paths:
        try:
            # Parse with the bare name so parse errors keep naming the file as before, then
            # report the full path by building new resources instead of mutating parsed ones.
            _, parsed = parse_file(path.name, path.read_text(encoding="utf-8"))
            resources.extend(replace(resource, source_file=str(path)) for resource in parsed)
        except (ParseError, OSError) as exc:
            errors.append(str(exc))
    findings = evaluate(resources, required_tags)
    return Analysis(resources, findings, score_findings(findings), [], errors)


def sample_files(samples_dir: Path) -> list[Path]:
    if not samples_dir.is_dir():
        return []
    return sorted(p for p in samples_dir.iterdir() if p.suffix.lower() in SUPPORTED_EXTENSIONS)


class ScanService:
    def __init__(
        self,
        repository: ScanRepository,
        required_tags: tuple[str, ...],
        explainer: ExplainProvider,
        router: ScanRouter | None = None,
    ) -> None:
        self._router = router or ScanRouter()
        self._repository = repository
        self._required_tags = required_tags
        self._explainer = explainer

    def run_scan(self, name: str | None, files: Sequence[UploadedFile]) -> ScanDetailView:
        analysis = analyse_uploads(files, self._required_tags, self._router)
        scan_name = (name or ", ".join(f.filename for f in files))[:200]
        stored = self._repository.add(NewScan(name=scan_name, analysis=analysis))
        logger.info(
            "scan completed",
            extra={
                "scan_id": stored.id,
                "risk_score": analysis.risk.score,
                "grade": analysis.risk.grade,
                "findings": len(analysis.findings),
                "resources": len(analysis.resources),
            },
        )
        return stored

    def get_scan(self, scan_id: int) -> ScanDetailView | None:
        return self._repository.get(scan_id)

    def latest_scan(self) -> ScanDetailView | None:
        return self._repository.latest()

    def list_scans(self, limit: int, offset: int = 0) -> list[ScanSummaryView]:
        return self._repository.list_recent(limit, offset)

    def explain_finding(self, scan_id: int, finding_id: int) -> Explanation | None:
        finding = self._repository.get_finding(finding_id)
        if finding is None or finding.scan_id != scan_id:
            return None
        try:
            return Explanation(finding.id, self._explainer.name, self._explainer.explain(finding))
        except Exception:  # a failing provider must not turn into a 500
            logger.exception(
                "explanation provider failed",
                extra={"finding_id": finding.id, "rule_id": finding.rule_id},
            )
            return Explanation(finding.id, FALLBACK_PROVIDER, fallback_explanation(finding))

    def seed_demo(self, samples_dir: Path) -> int:
        """Scan every sample file once when nothing is stored yet. Returns scans created."""
        if self._repository.count():
            return 0
        created = 0
        for path in sample_files(samples_dir):
            upload = UploadedFile(path.name, path.read_text(encoding="utf-8"))
            self.run_scan(f"Demo: {path.name}", [upload])
            created += 1
        return created

    def check_storage(self) -> None:
        """Raise if the storage backend is unreachable."""
        self._repository.ping()
