"""Normalised resource model shared by every IaC parser."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

SourceFormat = Literal["terraform", "cloudformation"]


class ParseError(ValueError):
    """Raised when an input file cannot be parsed into resources."""


@dataclass(frozen=True)
class Resource:
    """One infrastructure resource, independent of the IaC language it came from."""

    type: str
    name: str
    source_file: str
    source_format: SourceFormat
    properties: dict[str, Any] = field(default_factory=dict)
    line: int | None = None

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"
