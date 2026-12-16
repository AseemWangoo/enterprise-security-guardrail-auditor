"""Per-file router: deterministic parser first, LLM parser only when that path cannot cope.

The router itself is deterministic and rule-based, so every decision is predictable and testable:

- the deterministic parser handles the file          -> route "deterministic", reason "parsed"
- unsupported file type and an LLM is configured     -> route "llm", reason "unsupported_file_type"
- parse error and an LLM is configured               -> route "llm", reason "parse_error"
- optional (route_unresolved): parsed Terraform with module calls or var/local/data/module
  references                                         -> route "llm", reason "unresolved_references"

If the LLM is unavailable, too slow, fails, or returns invalid output, the deterministic result
is kept (including today's parse error), so a scan never fails because of the LLM.

Guardrails on LLM answers:

- Evidence: every LLM resource must quote a snippet that appears verbatim in the text sent to
  the model (see parsers.llm_output.verify_evidence). Resources without one are dropped, and the
  count and reasons are appended to route_reason, for example
  "parse_error; dropped 2 unverified llm resources (1 snippet not in input, 1 missing snippet)".
- Empty result: when the deterministic parser could not read the file (parse_error or
  unsupported_file_type) and no LLM resource survives the evidence check, the answer is not
  trusted as "no resources". The file is an error: route "llm", reason
  "<reason>; llm_empty_result", and an error message, reported like any other parse error.
  For unresolved_references the deterministic parse succeeded, so an empty LLM result falls back
  to that deterministic result instead, exactly like any other unusable LLM answer (reason
  "unresolved_references; llm_failed").
- Every file routed to the LLM is unverified (verified=False).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Literal

from guardrail_auditor.explain import redact
from guardrail_auditor.parsers import ParseError, Resource, SourceFormat, detect_format, parse_file
from guardrail_auditor.parsers.llm_output import EvidenceCheck, verify_evidence
from guardrail_auditor.services.ports import LLMParser

logger = logging.getLogger("guardrail_auditor.services.router")

Route = Literal["deterministic", "llm"]
_UNRESOLVED = re.compile(r'^[ \t]*module[ \t]+"|\$\{\s*(var|local|data|module)\.', re.MULTILINE)
# Routes where the deterministic parser produced nothing, so an empty LLM answer is an error.
_NO_DETERMINISTIC_RESULT = frozenset({"parse_error", "unsupported_file_type"})


@dataclass(frozen=True)
class RoutedFile:
    route: Route
    reason: str
    format: SourceFormat | None
    resources: list[Resource] = field(default_factory=list)
    error: str | None = None
    dropped_resources: int = 0

    @property
    def verified(self) -> bool:
        """Only files handled by the deterministic parser are verified."""
        return self.route == "deterministic"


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
            suffix = "llm_failed"
            return RoutedFile("deterministic", f"unresolved_references; {suffix}", fmt, parsed)
        return RoutedFile("deterministic", "parsed", fmt, parsed)

    def _try_llm(self, filename: str, content: str, reason: str) -> RoutedFile | None:
        assert self._llm is not None  # noqa: S101 - only called when an LLM is configured
        if len(content.encode()) > self._max_llm_input_bytes:
            logger.warning("file too large for the LLM path", extra={"file": filename})
            return None
        sent = redact(content)
        try:
            answer = self._llm.parse(filename, sent)
            check = verify_evidence(answer, sent, content)
        except Exception as exc:  # any LLM failure falls back to the deterministic result
            logger.warning(
                "LLM parse failed; using the deterministic result",
                extra={"file": filename, "error": type(exc).__name__},
            )
            return None
        resources = check.kept
        if check.dropped:
            reason = f"{reason}; {_dropped_note(check)}"
            logger.info(
                "dropped LLM resources without verbatim evidence",
                extra={"file": filename, "dropped": check.dropped},
            )
        if not resources:
            return self._empty_result(filename, reason, check.dropped)
        formats = {r.source_format for r in resources}
        fmt: SourceFormat | None = formats.pop() if len(formats) == 1 else None
        return RoutedFile("llm", reason, fmt, resources, dropped_resources=check.dropped)

    def _empty_result(self, filename: str, reason: str, dropped: int) -> RoutedFile | None:
        base = reason.split(";", 1)[0]
        if base not in _NO_DETERMINISTIC_RESULT:
            # The deterministic parser read this file: keep its result (signal: return None).
            return None
        detail = " after dropping resources without verbatim evidence" if dropped else ""
        error = f"{filename}: llm_empty_result (the LLM extracted no verifiable resources{detail})"
        return RoutedFile(
            "llm", f"{reason}; llm_empty_result", None, error=error, dropped_resources=dropped
        )


def _dropped_note(check: EvidenceCheck) -> str:
    parts = []
    if check.dropped_not_in_input:
        parts.append(f"{check.dropped_not_in_input} snippet not in input")
    if check.dropped_missing_snippet:
        parts.append(f"{check.dropped_missing_snippet} missing snippet")
    noun = "resource" if check.dropped == 1 else "resources"
    return f"dropped {check.dropped} unverified llm {noun} ({', '.join(parts)})"


def _unsupported(filename: str) -> bool:
    try:
        detect_format(filename)
    except ParseError:
        return True
    return False


def _has_unresolved(fmt: SourceFormat, content: str) -> bool:
    return fmt == "terraform" and _UNRESOLVED.search(content) is not None
