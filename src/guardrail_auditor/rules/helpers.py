"""Small helpers shared by rule implementations."""

from __future__ import annotations

import json
import re
from typing import Any

from guardrail_auditor.parsers.models import Resource

OPEN_CIDRS = frozenset({"0.0.0.0/0", "::/0"})


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def first_block(value: Any) -> dict[str, Any]:
    """Terraform nested blocks arrive as a list of dicts; return the first one (or {})."""
    for item in as_list(value):
        if isinstance(item, dict):
            return item
    return {}


def is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def is_false(value: Any) -> bool:
    return value is False or (isinstance(value, str) and value.strip().lower() == "false")


def is_reference(value: Any) -> bool:
    """True when a value is computed at deploy time (Terraform expression or CFN intrinsic)."""
    if isinstance(value, dict):
        return any(k == "Ref" or k.startswith("Fn::") for k in value)
    if isinstance(value, str):
        stripped = value.strip()
        return (
            "$" + "{" in stripped
            or stripped.startswith(("var.", "local.", "data.", "module."))
            or stripped.startswith("{{resolve:")
        )
    return False


def _cfn_refers(value: Any, logical_id: str) -> bool:
    if isinstance(value, dict):
        if value.get("Ref") == logical_id:
            return True
        get_att = value.get("Fn::GetAtt")
        if isinstance(get_att, list) and get_att and get_att[0] == logical_id:
            return True
        return any(_cfn_refers(v, logical_id) for v in value.values())
    if isinstance(value, list):
        return any(_cfn_refers(v, logical_id) for v in value)
    if isinstance(value, str):
        return ("$" + "{" + logical_id + "}") in value
    return False


def references(value: Any, target: Resource) -> bool:
    """Does value (an attribute of another resource) point at the target resource?"""
    if value is None:
        return False
    if target.source_format == "cloudformation":
        return _cfn_refers(value, target.name)
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    if re.search(re.escape(target.address) + r"\b", text):
        return True
    literal = target.properties.get("bucket")
    return isinstance(literal, str) and not is_reference(literal) and text == literal


def related(
    ctx_resources: list[Resource], target: Resource, types: tuple[str, ...], attr: str
) -> list[Resource]:
    """Resources of the given types whose attr references the target resource."""
    return [
        r
        for r in ctx_resources
        if r.type in types
        # Terraform modules span files; CloudFormation logical IDs are per template.
        and (target.source_format == "terraform" or r.source_file == target.source_file)
        and references(r.properties.get(attr), target)
    ]
