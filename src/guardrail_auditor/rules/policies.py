"""Helpers for IAM / bucket policy documents (dicts, JSON strings or Terraform jsonencode)."""

from __future__ import annotations

import json
import re
from typing import Any

from guardrail_auditor.rules.helpers import as_list

_ACTION_STAR = re.compile(r'Action"?\s*[=:]\s*\[?\s*"\*"')
_RESOURCE_STAR = re.compile(r'Resource"?\s*[=:]\s*\[?\s*"\*"')
_PRINCIPAL_STAR = re.compile(r'Principal"?\s*[=:]\s*(\{\s*"?AWS"?\s*[=:]\s*)?\[?\s*"\*"')


def _unescape(text: str) -> str:
    """HCL string literals keep escaped quotes (\\"); turn them back into plain quotes."""
    return text.replace('\\"', '"')


def statements(document: Any) -> list[dict[str, Any]] | None:
    """Return policy statements, or None when the document is an unparsed expression string."""
    if isinstance(document, str):
        try:
            document = json.loads(_unescape(document))
        except ValueError:
            return None
    if not isinstance(document, dict):
        return []
    return [s for s in as_list(document.get("Statement")) if isinstance(s, dict)]


def _allows(stmt: dict[str, Any]) -> bool:
    return str(stmt.get("Effect", "Allow")).lower() == "allow"


def grants_admin(document: Any) -> bool:
    stmts = statements(document)
    if stmts is None:
        text = _unescape(str(document))
        return bool(_ACTION_STAR.search(text) and _RESOURCE_STAR.search(text))
    return any(
        _allows(s) and "*" in as_list(s.get("Action")) and "*" in as_list(s.get("Resource"))
        for s in stmts
    )


def _principal_is_public(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in as_list(principal.get("AWS"))
    return False


def is_public_policy(document: Any) -> bool:
    stmts = statements(document)
    if stmts is None:
        text = _unescape(str(document))
        return bool(_PRINCIPAL_STAR.search(text)) and "Condition" not in text
    return any(
        _allows(s) and _principal_is_public(s.get("Principal")) and not s.get("Condition")
        for s in stmts
    )
