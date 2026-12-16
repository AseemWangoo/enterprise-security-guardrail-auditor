"""Ports the services depend on: persistence (repositories) and the optional LLM parser."""

from __future__ import annotations

from typing import Protocol

from guardrail_auditor.parsers.llm_output import LLMResource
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


class LLMParser(Protocol):
    """Turns a file the deterministic parser cannot handle into resources.

    Implementations live in guardrail_auditor.adapters and are injected from main.py. They
    receive redacted content and must raise on any failure or invalid output.
    """

    name: str

    def parse(self, filename: str, content: str) -> list[LLMResource]: ...
