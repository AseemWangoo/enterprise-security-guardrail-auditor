"""Validate an LLM's JSON answer into Resource objects (pure domain code, no I/O).

The model must answer with
{"resources": [{"type", "name", "format", "properties", "snippet"}, ...]}.
Anything else is rejected with ParseError, so a bad answer can never become a finding.

Every resource must quote a "snippet": text copied from the file. A resource without a
usable snippet is structurally valid but has no evidence, so it is kept here with
``evidence=None`` and dropped later by the evidence check (verify_evidence), which needs
the file text.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Any

from guardrail_auditor.parsers.models import ParseError, Resource, SourceFormat

MAX_LLM_RESOURCES = 500
_FORMATS: dict[str, SourceFormat] = {"terraform": "terraform", "cloudformation": "cloudformation"}


@dataclass(frozen=True)
class LLMResource:
    """A validated LLM resource plus the snippet it quoted (None when missing or blank)."""

    resource: Resource
    evidence: str | None


def _strip_fences(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[1] if "\n" in stripped else ""
        if stripped.rstrip().endswith("```"):
            stripped = stripped.rstrip()[:-3]
    return stripped.strip()


def resources_from_llm_json(text: str, filename: str) -> list[LLMResource]:
    """Turn the model's JSON text into LLM resources, or raise ParseError."""
    try:
        data: Any = json.loads(_strip_fences(text))
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ParseError(f"{filename}: LLM output is not valid JSON") from exc
    items = data.get("resources") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ParseError(f"{filename}: LLM output has no 'resources' list")
    if len(items) > MAX_LLM_RESOURCES:
        raise ParseError(f"{filename}: LLM output has more than {MAX_LLM_RESOURCES} resources")
    resources: list[LLMResource] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ParseError(f"{filename}: LLM resource {index} is not an object")
        rtype, name = item.get("type"), item.get("name")
        fmt = _FORMATS.get(str(item.get("format", "")).strip().lower())
        props = item.get("properties", {})
        snippet = item.get("snippet")
        if not isinstance(rtype, str) or not rtype.strip():
            raise ParseError(f"{filename}: LLM resource {index} has no 'type'")
        if not isinstance(name, str) or not name.strip():
            raise ParseError(f"{filename}: LLM resource {index} has no 'name'")
        if fmt is None:
            raise ParseError(
                f"{filename}: LLM resource {index} 'format' must be terraform or cloudformation"
            )
        if not isinstance(props, dict):
            raise ParseError(f"{filename}: LLM resource {index} 'properties' is not an object")
        evidence = snippet if isinstance(snippet, str) and snippet.strip() else None
        resources.append(
            LLMResource(
                Resource(
                    type=rtype.strip(),
                    name=name.strip(),
                    source_file=filename,
                    source_format=fmt,
                    properties=props,
                    extracted_by="llm",
                ),
                evidence,
            )
        )
    return resources


# --- evidence check ---------------------------------------------------------------------------
#
# Normalisation: only line endings (CRLF and CR become LF) and the whitespace around the whole
# snippet are ignored. Everything else, including inner spacing, indentation, letter case and
# quotes, must match exactly. The snippet must appear verbatim in the text that was sent to the
# model (the redacted file). It is also looked up in the original file; a match there is not
# required (a snippet may quote a redacted value such as [REDACTED]), but when found it gives
# the line number in the original file.


def _normalise(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _locate(snippet: str, text: str) -> int | None:
    """1-based line where the normalised snippet starts in text, or None."""
    haystack = _normalise(text)
    index = haystack.find(snippet)
    if index < 0:
        return None
    return haystack.count("\n", 0, index) + 1


@dataclass(frozen=True)
class EvidenceCheck:
    """Resources whose snippet was found, and how many were dropped and why."""

    kept: list[Resource]
    dropped_missing_snippet: int = 0
    dropped_not_in_input: int = 0

    @property
    def dropped(self) -> int:
        return self.dropped_missing_snippet + self.dropped_not_in_input


def verify_evidence(
    items: list[LLMResource], sent: str, original: str | None = None
) -> EvidenceCheck:
    """Keep only resources whose snippet appears verbatim in the text sent to the model."""
    kept: list[Resource] = []
    missing = 0
    not_found = 0
    for item in items:
        if item.evidence is None:
            missing += 1
            continue
        snippet = _normalise(item.evidence).strip()
        sent_line = _locate(snippet, sent) if snippet else None
        if sent_line is None:
            not_found += 1
            continue
        original_line = _locate(snippet, original) if original is not None else None
        kept.append(replace(item.resource, line=original_line or sent_line))
    return EvidenceCheck(kept, missing, not_found)
