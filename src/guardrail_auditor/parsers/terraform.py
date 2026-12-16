"""Terraform (HCL2) parser built on python-hcl2."""

from __future__ import annotations

import re
from typing import Any

import hcl2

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


def _find_line(content: str, rtype: str, rname: str) -> int | None:
    pattern = re.compile(
        r'^[ \t]*resource[ \t]+"' + re.escape(rtype) + r'"[ \t]+"' + re.escape(rname) + r'"',
        re.MULTILINE,
    )
    match = pattern.search(content)
    if match is None:
        return None
    return content.count("\n", 0, match.start()) + 1


def parse_terraform(content: str, filename: str = "main.tf") -> list[Resource]:
    """Parse Terraform source into normalised resources. Empty input yields no resources."""
    if not content.strip():
        return []
    try:
        data = hcl2.loads(content)
    except Exception as exc:  # python-hcl2 raises lark errors of several types
        message = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
        raise ParseError(f"{filename}: invalid Terraform/HCL ({message[:200]})") from exc

    resources: list[Resource] = []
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
                resources.append(
                    Resource(
                        type=rtype,
                        name=rname,
                        source_file=filename,
                        source_format="terraform",
                        properties=props,
                        line=_find_line(content, rtype, rname),
                    )
                )
    return resources
