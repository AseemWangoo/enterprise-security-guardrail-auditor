"""Terraform parser for HCL2 (built on python-hcl2) and Terraform JSON syntax (.tf.json)."""

from __future__ import annotations

import functools
import json
import re
from pathlib import Path
from typing import Any

import hcl2
from hcl2.api import serialize, transform
from hcl2.postlexer import PostLexer
from lark import Lark

from guardrail_auditor.parsers.models import ParseError, Resource


def _unquote(value: str) -> str:
    """python-hcl2 >= 7 keeps the quotes of string literals; strip them."""
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _clean(value: Any) -> Any:
    """Recursively unquote strings and drop python-hcl2 metadata keys like __is_block__."""
    if isinstance(value, str):
        return _unquote(value)
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {
            _unquote(str(key)): _clean(item)
            for key, item in value.items()
            if not (str(key).startswith("__") and str(key).endswith("__"))
        }
    return value


# --- dynamic blocks ---------------------------------------------------------------------------
_SYMBOL_REF = re.compile(r"^\$\{(local|var)\.([A-Za-z_][\w-]*)\}$")
_ITER_REF = re.compile(
    r"^\$\{(?P<name>[A-Za-z_][\w-]*)\.(?P<kind>value|key)(?P<path>(?:\.[A-Za-z_][\w-]*)*)\}$"
)


def _blocks(value: Any) -> list[dict[str, Any]]:
    items = value if isinstance(value, list) else [value]
    return [item for item in items if isinstance(item, dict)]


def _collect_symbols(data: dict[str, Any]) -> dict[str, Any]:
    """Literal locals and variable defaults, used only to expand dynamic-block for_each."""
    symbols: dict[str, Any] = {}
    for block in _blocks(data.get("locals")):
        for key, value in _clean(block).items():
            symbols[f"local.{key}"] = value
    for block in _blocks(data.get("variable")):
        for name, body in block.items():
            if isinstance(body, dict) and "default" in body:
                symbols[f"var.{_unquote(str(name))}"] = _clean(body["default"])
    return symbols


def _for_each_items(value: Any, symbols: dict[str, Any]) -> list[tuple[Any, Any]] | None:
    """(key, value) pairs a for_each iterates over, or None when not statically known."""
    if isinstance(value, str):
        match = _SYMBOL_REF.match(value.strip())
        if match is None or f"{match[1]}.{match[2]}" not in symbols:
            return None
        value = symbols[f"{match[1]}.{match[2]}"]
    if isinstance(value, list):
        return list(enumerate(value))
    if isinstance(value, dict):
        return list(value.items())
    return None


def _substitute(value: Any, iterator: str, key: Any, item: Any, known: bool) -> Any:
    if isinstance(value, str):
        match = _ITER_REF.match(value.strip())
        if match is None or match["name"] != iterator or not known:
            return value
        target = key if match["kind"] == "key" else item
        for part in [p for p in match["path"].split(".") if p]:
            if not isinstance(target, dict) or part not in target:
                return value
            target = target[part]
        return target
    if isinstance(value, list):
        return [_substitute(v, iterator, key, item, known) for v in value]
    if isinstance(value, dict):
        return {k: _substitute(v, iterator, key, item, known) for k, v in value.items()}
    return value


def _expand_value(value: Any, symbols: dict[str, Any]) -> Any:
    if isinstance(value, dict):
        return _expand_dynamic(value, symbols)
    if isinstance(value, list):
        return [_expand_value(v, symbols) for v in value]
    return value


def _expand_dynamic(props: dict[str, Any], symbols: dict[str, Any]) -> dict[str, Any]:
    """Turn `dynamic "x" { for_each, content {...} }` into ordinary `x` blocks.

    When for_each is statically visible (a literal, or a literal local / variable default) one
    block per item is produced with iterator references substituted. Otherwise a single block
    with unresolved iterator references is kept, so rules still see the other attributes.
    """
    out = {k: _expand_value(v, symbols) for k, v in props.items() if k != "dynamic"}
    for dynamic in _blocks(props.get("dynamic")):
        for label, body in dynamic.items():
            if not isinstance(body, dict):
                continue
            iterator = body.get("iterator")
            iterator = iterator if isinstance(iterator, str) and iterator else label
            contents = _blocks(body.get("content"))
            content = contents[0] if contents else {}
            pairs = _for_each_items(body.get("for_each"), symbols)
            if pairs is None:
                generated = [_substitute(content, iterator, None, None, known=False)]
            else:
                generated = [_substitute(content, iterator, k, v, known=True) for k, v in pairs]
            existing = out.get(label)
            existing_list = (
                existing
                if isinstance(existing, list)
                else ([existing] if existing is not None else [])
            )
            out[label] = existing_list + [_expand_value(g, symbols) for g in generated]
    return out


@functools.lru_cache(maxsize=1)
def _hcl_parser() -> Lark:
    """python-hcl2's LALR parser without position tracking.

    Positions are only used by python-hcl2 for source-map features this app does not use, and
    tracking them costs about a third of the parse time on large files. Resource line numbers
    come from `_resource_lines` instead.
    """
    return Lark.open(
        "hcl2.lark",
        parser="lalr",
        rel_to=str(Path(hcl2.__file__).parent / "parser.py"),
        propagate_positions=False,
        postlex=PostLexer(),
    )


def _loads_hcl(content: str) -> Any:
    # Same pipeline as hcl2.loads (parse, transform, serialize). The trailing newline works
    # around Lark's missing end-of-file token, as hcl2.loads does.
    return serialize(transform(_hcl_parser().parse(content + "\n")))


def _loads_json(content: str, filename: str) -> Any:
    try:
        data = json.loads(content)
    except RecursionError as exc:
        raise ParseError(f"{filename}: Terraform JSON nesting is too deep to parse") from exc
    except json.JSONDecodeError as exc:
        raise ParseError(
            f"{filename}: invalid Terraform JSON ({exc.msg} at line {exc.lineno})"
        ) from exc
    if not isinstance(data, dict):
        raise ParseError(f"{filename}: not a Terraform JSON file (top level must be an object)")
    return data


_RESOURCE_HEADER = re.compile(r'^[ \t]*resource[ \t]+"([^"\n]+)"[ \t]+"([^"\n]+)"', re.M)
_JSON_KEY = re.compile(r'"((?:[^"\\]|\\.)*)"\s*:')


def _resource_lines(content: str) -> dict[tuple[str, str], int]:
    """Line of each `resource "type" "name"` header, found in one pass over the file."""
    lines: dict[tuple[str, str], int] = {}
    line, pos = 1, 0
    for match in _RESOURCE_HEADER.finditer(content):
        line += content.count("\n", pos, match.start())
        pos = match.start()
        lines.setdefault((match[1], match[2]), line)
    return lines


def _json_resource_lines(content: str, wanted: set[tuple[str, str]]) -> dict[tuple[str, str], int]:
    """Best-effort line of each resource in Terraform JSON: the name key after its type key."""
    lines: dict[tuple[str, str], int] = {}
    types = {t for t, _ in wanted}
    names = {n for _, n in wanted}
    current: str | None = None
    for match in _JSON_KEY.finditer(content):
        key = match[1]
        if key in types:
            current = key
        elif current is not None and key in names and (current, key) in wanted:
            lines.setdefault((current, key), content.count("\n", 0, match.start()) + 1)
    return lines


def parse_terraform(content: str, filename: str = "main.tf") -> list[Resource]:
    """Parse Terraform source into normalised resources. Empty input yields no resources."""
    if not content.strip():
        return []
    is_json = filename.lower().endswith(".tf.json") or content.lstrip().startswith("{")
    if is_json:
        data = _loads_json(content, filename)
    else:
        try:
            data = _loads_hcl(content)
        except RecursionError as exc:
            raise ParseError(f"{filename}: Terraform nesting is too deep to parse") from exc
        except Exception as exc:  # python-hcl2 raises lark errors of several types
            message = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
            raise ParseError(f"{filename}: invalid Terraform/HCL ({message[:200]})") from exc

    entries: list[tuple[str, str, dict[str, Any]]] = []
    symbols = _collect_symbols(data) if isinstance(data, dict) else {}
    blocks = data.get("resource", []) if isinstance(data, dict) else []
    if isinstance(blocks, dict):
        blocks = [blocks]
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for rtype_raw, named in block.items():
            if not isinstance(named, dict):
                continue
            rtype = _unquote(str(rtype_raw))
            for rname_raw, attrs in named.items():
                rname = _unquote(str(rname_raw))
                props = _expand_dynamic(_clean(attrs), symbols) if isinstance(attrs, dict) else {}
                entries.append((rtype, rname, props))
    wanted = {(rtype, rname) for rtype, rname, _ in entries}
    line_of = _json_resource_lines(content, wanted) if is_json else _resource_lines(content)
    return [
        Resource(
            type=rtype,
            name=rname,
            source_file=filename,
            source_format="terraform",
            properties=props,
            line=line_of.get((rtype, rname)),
        )
        for rtype, rname, props in entries
    ]
