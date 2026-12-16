"""Per-file router: deterministic parser first, LLM parser only when that path cannot cope.

The router itself is deterministic and rule-based, so every decision is predictable and testable:

- the deterministic parser handles the file          -> route "deterministic", reason "parsed"
- unsupported file type and an LLM is configured     -> route "llm", reason "unsupported_file_type"
- parse error and an LLM is configured               -> route "llm", reason "parse_error"
- optional (route_unresolved): parsed Terraform with module calls or var/local/data/module
  references                                         -> route "llm", reason "unresolved_references"

If the LLM is unavailable, too slow, fails, or returns invalid output, the deterministic result
is kept (including today's parse error), so a scan never fails because of the LLM.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Literal

from guardrail_auditor.explain import redact
from guardrail_auditor.parsers import ParseError, Resource, SourceFormat, detect_format, parse_file
from guardrail_auditor.services.ports import LLMParser

logger = logging.getLogger("guardrail_auditor.services.router")

Route = Literal["deterministic", "llm"]
_UNRESOLVED = re.compile(r'^[ \t]*module[ \t]+"|\$\{\s*(var|local|data|module)\.', re.MULTILINE)


@dataclass(frozen=True)
class RoutedFile:
    route: Route
    reason: str
    format: SourceFormat | None
    resources: list[Resource] = field(default_factory=list)
    error: str | None = None


class ScanRouter:
    def __init__(
        self,
        llm: LLMParser | None = None,
        *,
        route_unresolved: bool = False,
        max_llm_input_bytes: int = 100_000,
    ) -> None:
        self._llm = llm
        self._route_unresolved = route_unresolved
        self._max_llm_input_bytes = max_llm_input_bytes

    @property
    def llm_enabled(self) -> bool:
        return self._llm is not None

    def route(self, filename: str, content: str) -> RoutedFile:
        try:
            fmt, parsed = parse_file(filename, content)
        except ParseError as exc:
            if self._llm is None:
                return RoutedFile("deterministic", "parse_error", None, error=str(exc))
            reason = "unsupported_file_type" if _unsupported(filename) else "parse_error"
            llm_result = self._try_llm(filename, content, reason)
            if llm_result is not None:
                return llm_result
            return RoutedFile("deterministic", f"{reason}; llm_failed", None, error=str(exc))
        if self._llm is not None and self._route_unresolved and _has_unresolved(fmt, content):
            llm_result = self._try_llm(filename, content, "unresolved_references")
            if llm_result is not None:
                return llm_result
            return RoutedFile("deterministic", "unresolved_references; llm_failed", fmt, parsed)
        return RoutedFile("deterministic", "parsed", fmt, parsed)

    def _try_llm(self, filename: str, content: str, reason: str) -> RoutedFile | None:
        assert self._llm is not None  # noqa: S101 - only called when an LLM is configured
        if len(content.encode()) > self._max_llm_input_bytes:
            logger.warning("file too large for the LLM path", extra={"file": filename})
            return None
        try:
            resources = self._llm.parse(filename, redact(content))
        except Exception as exc:  # any LLM failure falls back to the deterministic result
            logger.warning(
                "LLM parse failed; using the deterministic result",
                extra={"file": filename, "error": type(exc).__name__},
            )
            return None
        formats = {r.source_format for r in resources}
        fmt: SourceFormat | None = formats.pop() if len(formats) == 1 else None
        return RoutedFile("llm", reason, fmt, resources)


def _unsupported(filename: str) -> bool:
    try:
        detect_format(filename)
    except ParseError:
        return True
    return False


def _has_unresolved(fmt: SourceFormat, content: str) -> bool:
    return fmt == "terraform" and _UNRESOLVED.search(content) is not None
