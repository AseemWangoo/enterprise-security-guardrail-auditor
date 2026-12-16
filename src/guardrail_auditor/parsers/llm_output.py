"""Validate an LLM's JSON answer into Resource objects (pure domain code, no I/O).

The model must answer with {"resources": [{"type", "name", "format", "properties"}, ...]}.
Anything else is rejected with ParseError, so a bad answer can never become a finding.
"""

from __future__ import annotations

import json
from typing import Any

from guardrail_auditor.parsers.models import ParseError, Resource, SourceFormat

MAX_LLM_RESOURCES = 500
_FORMATS: dict[str, SourceFormat] = {"terraform": "terraform", "cloudformation": "cloudformation"}


def _strip_fences(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[1] if "\n" in stripped else ""
        if stripped.rstrip().endswith("```"):
            stripped = stripped.rstrip()[:-3]
    return stripped.strip()


def resources_from_llm_json(text: str, filename: str) -> list[Resource]:
    """Turn the model's JSON text into resources, or raise ParseError."""
    try:
        data: Any = json.loads(_strip_fences(text))
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ParseError(f"{filename}: LLM output is not valid JSON") from exc
    items = data.get("resources") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ParseError(f"{filename}: LLM output has no 'resources' list")
    if len(items) > MAX_LLM_RESOURCES:
        raise ParseError(f"{filename}: LLM output has more than {MAX_LLM_RESOURCES} resources")
    resources: list[Resource] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ParseError(f"{filename}: LLM resource {index} is not an object")
        rtype, name = item.get("type"), item.get("name")
        fmt = _FORMATS.get(str(item.get("format", "")).strip().lower())
        props = item.get("properties", {})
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
        resources.append(
            Resource(
                type=rtype.strip(),
                name=name.strip(),
                source_file=filename,
                source_format=fmt,
                properties=props,
            )
        )
    return resources
