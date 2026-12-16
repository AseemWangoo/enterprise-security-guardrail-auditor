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
                props = _clean(attrs) if isinstance(attrs, dict) else {}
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
