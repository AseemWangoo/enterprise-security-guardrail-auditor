"""Explanation layer for findings.

The default provider is deterministic and offline. An LLM provider (Ollama or an API model)
can implement the same protocol later; it would only add wording and never change scores.
Text is always passed through redact() first so secrets never leave the process.
"""

from __future__ import annotations

import re
from typing import Protocol

_REDACTIONS = (
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"(?i)(password|secret|token|api[_-]?key)(\s*[=:]\s*)(\"[^\"]*\"|\S+)"),
        r"\1\2[REDACTED]",
    ),
)


def redact(text: str) -> str:
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class FindingLike(Protocol):
    @property
    def rule_id(self) -> str: ...

    @property
    def title(self) -> str: ...

    @property
    def severity(self) -> str: ...

    @property
    def resource_type(self) -> str: ...

    @property
    def resource_name(self) -> str: ...

    @property
    def message(self) -> str: ...

    @property
    def remediation(self) -> str: ...


class ExplainProvider(Protocol):
    name: str

    def explain(self, finding: FindingLike) -> str: ...


class TemplateExplainProvider:
    """Deterministic, offline explanations built from rule metadata."""

    name = "template"

    def explain(self, finding: FindingLike) -> str:
        text = (
            f"{finding.severity} risk on {finding.resource_type}.{finding.resource_name}: "
            f"{finding.title}. What we saw: {finding.message}. "
            f"Why it matters: misconfigurations like this are a leading cause of cloud "
            f"breaches and audit findings. How to fix: {finding.remediation}"
        )
        return redact(text)
