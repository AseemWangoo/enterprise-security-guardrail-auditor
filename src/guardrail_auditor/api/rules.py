"""Rule catalogue endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from guardrail_auditor.api.schemas import RuleOut, rule_out
from guardrail_auditor.auth import require_api_key
from guardrail_auditor.rules import all_rules, get_rule

router = APIRouter(prefix="/api/v1", tags=["rules"], dependencies=[Depends(require_api_key)])


@router.get("/rules", response_model=list[RuleOut], summary="List all guardrail rules")
def list_rules() -> list[RuleOut]:
    return [rule_out(r) for r in all_rules()]


@router.get("/rules/{rule_id}", response_model=RuleOut, summary="One guardrail rule")
def read_rule(rule_id: str) -> RuleOut:
    rule = get_rule(rule_id.upper())
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Rule {rule_id} not found")
    return rule_out(rule)
