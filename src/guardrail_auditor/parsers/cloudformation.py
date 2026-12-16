"""CloudFormation parser for YAML (including short-form intrinsics like !Ref) and JSON."""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from guardrail_auditor.parsers.models import ParseError, Resource


class _CfnLoader(yaml.SafeLoader):
    """A SafeLoader that understands CloudFormation short-form intrinsic function tags."""


def _construct_intrinsic(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node) -> Any:
    value: Any
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    elif isinstance(node, yaml.MappingNode):
        value = loader.construct_mapping(node, deep=True)
    else:  # pragma: no cover - PyYAML only produces the three node kinds above
        value = None
    if tag_suffix == "Ref":
        return {"Ref": value}
    if tag_suffix == "Condition":
        return {"Condition": value}
    if tag_suffix == "GetAtt" and isinstance(value, str):
        value = value.split(".", 1)
    return {f"Fn::{tag_suffix}": value}


_CfnLoader.add_multi_constructor("!", _construct_intrinsic)


def load_template(content: str, filename: str) -> dict[str, Any]:
    text = content.strip()
    try:
        data = (
            json.loads(text) if text.startswith("{") else yaml.load(text, Loader=_CfnLoader)  # noqa: S506 - SafeLoader subclass
        )
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
        raise ParseError(f"{filename}: invalid CloudFormation YAML/JSON ({first[:200]})") from exc
    if not isinstance(data, dict) or not isinstance(data.get("Resources"), dict):
        raise ParseError(f"{filename}: not a CloudFormation template (missing 'Resources' map)")
    return data


def _find_line(content: str, logical_id: str) -> int | None:
    pattern = re.compile(r'^[ \t]*"?' + re.escape(logical_id) + r'"?[ \t]*:', re.MULTILINE)
    match = pattern.search(content)
    if match is None:
        return None
    return content.count("\n", 0, match.start()) + 1


def parse_cloudformation(content: str, filename: str = "template.yaml") -> list[Resource]:
    """Parse a CloudFormation template into normalised resources. Empty input yields none."""
    if not content.strip():
        return []
    template = load_template(content, filename)
    resources: list[Resource] = []
    for logical_id, body in template["Resources"].items():
        if not isinstance(body, dict) or not isinstance(body.get("Type"), str):
            continue
        props = body.get("Properties") or {}
        resources.append(
            Resource(
                type=body["Type"],
                name=str(logical_id),
                source_file=filename,
                source_format="cloudformation",
                properties=props if isinstance(props, dict) else {},
                line=_find_line(content, str(logical_id)),
            )
        )
    return resources
