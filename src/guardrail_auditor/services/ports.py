"""The persistence port the services depend on. Repositories implement it."""

from __future__ import annotations

from typing import Protocol

from guardrail_auditor.services.models import FindingView, NewScan, ScanDetailView, ScanSummaryView

# Ids are positive signed 64-bit integers (the SQLite INTEGER range). Entry points validate
# path ids against this so out-of-range values are rejected before they reach storage.
MAX_ID = 2**63 - 1


class ScanRepository(Protocol):
    def add(self, scan: NewScan) -> ScanDetailView: ...

    def get(self, scan_id: int) -> ScanDetailView | None: ...

    def latest(self) -> ScanDetailView | None: ...

    def list_recent(self, limit: int, offset: int = 0) -> list[ScanSummaryView]: ...

    def get_finding(self, finding_id: int) -> FindingView | None: ...

    def count(self) -> int: ...

    def ping(self) -> None: ...
