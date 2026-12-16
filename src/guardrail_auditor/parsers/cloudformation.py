"""CloudFormation parser for YAML (including short-form intrinsics like !Ref) and JSON.

Untrusted templates are bounded before any rule sees them: YAML alias expansion is limited by
MAX_YAML_NODES (stops "billion laughs" alias bombs), recursive aliases are rejected, and nesting
deeper than MAX_NESTING_DEPTH is rejected with a ParseError instead of a crash.
"""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from guardrail_auditor.parsers.models import ParseError, Resource

MAX_YAML_NODES = 100_000
MAX_NESTING_DEPTH = 50


class TemplateTooComplexError(yaml.YAMLError):
    """Raised while composing YAML that is too large after alias expansion or too deep."""


def _expanded_size(root: yaml.Node) -> int:
    """Node count after alias expansion, computed without expanding (shared nodes memoised)."""
    memo: dict[int, int] = {}
    visiting: set[int] = set()

    def size(node: yaml.Node, depth: int) -> int:
        if depth > MAX_NESTING_DEPTH:
            raise TemplateTooComplexError(f"nesting deeper than {MAX_NESTING_DEPTH} levels")
        key = id(node)
        if key in memo:
            return memo[key]
        if key in visiting:
            raise TemplateTooComplexError("recursive YAML alias")
        visiting.add(key)
        total = 1
        if isinstance(node, yaml.SequenceNode):
            total += sum(size(child, depth + 1) for child in node.value)
        elif isinstance(node, yaml.MappingNode):
            total += sum(size(k, depth + 1) + size(v, depth + 1) for k, v in node.value)
        visiting.discard(key)
        if total > MAX_YAML_NODES:
            raise TemplateTooComplexError(
                f"more than {MAX_YAML_NODES} YAML nodes after alias expansion"
            )
        memo[key] = total
        return total

    return size(root, 1)


class _CfnLoader(yaml.SafeLoader):
    """A SafeLoader that understands CloudFormation short-form intrinsic function tags."""

    def compose_document(self) -> yaml.Node | None:
        node = super().compose_document()
        if node is not None:
            _expanded_size(node)
        return node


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


def _check_depth(data: Any, filename: str) -> None:
    """Iterative depth check on the loaded data (covers JSON and alias chains)."""
    stack: list[tuple[Any, int]] = [(data, 1)]
    while stack:
        value, depth = stack.pop()
        if depth > MAX_NESTING_DEPTH:
            raise ParseError(
                f"{filename}: template nesting is deeper than {MAX_NESTING_DEPTH} levels"
            )
        if isinstance(value, dict):
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)


def load_template(content: str, filename: str) -> dict[str, Any]:
    text = content.strip()
    try:
        data = (
            json.loads(text) if text.startswith("{") else yaml.load(text, Loader=_CfnLoader)  # noqa: S506 - SafeLoader subclass
        )
    except TemplateTooComplexError as exc:
        raise ParseError(f"{filename}: template rejected ({exc})") from exc
    except RecursionError as exc:
        raise ParseError(f"{filename}: template nesting is too deep to parse") from exc
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
        raise ParseError(f"{filename}: invalid CloudFormation YAML/JSON ({first[:200]})") from exc
    _check_depth(data, filename)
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
