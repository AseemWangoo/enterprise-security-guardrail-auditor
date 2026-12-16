"""IAM rules: wildcard administrator policies."""

from __future__ import annotations

from typing import Any

from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.rules.helpers import as_list
from guardrail_auditor.rules.policies import grants_admin
from guardrail_auditor.rules.registry import ScanContext, Severity, register

_TF_POLICY_TYPES = (
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
)
_CFN_DOC_TYPES = ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy")
_CFN_INLINE_TYPES = ("AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group")


def _documents(resource: Resource) -> list[tuple[str, Any]]:
    props = resource.properties
    if resource.type in _TF_POLICY_TYPES:
        return [("policy", props.get("policy"))]
    if resource.type == "aws_iam_role":
        return [
            (f"inline_policy[{i}]", blk.get("policy"))
            for i, blk in enumerate(as_list(props.get("inline_policy")))
            if isinstance(blk, dict)
        ]
    if resource.type in _CFN_DOC_TYPES:
        return [("PolicyDocument", props.get("PolicyDocument"))]
    return [
        (f"Policies[{p.get('PolicyName', i)}]", p.get("PolicyDocument"))
        for i, p in enumerate(as_list(props.get("Policies")))
        if isinstance(p, dict)
    ]


@register(
    id="GA-IAM-001",
    title="IAM policy grants Action '*' on Resource '*'",
    severity=Severity.CRITICAL,
    resource_types=_TF_POLICY_TYPES + ("aws_iam_role",) + _CFN_DOC_TYPES + _CFN_INLINE_TYPES,
    description="A policy statement allows every action on every resource (full admin).",
    remediation="Apply least privilege: list the specific actions and resource ARNs needed, "
    "and use IAM Access Analyzer to generate a policy from real usage.",
    frameworks=("CIS AWS 1.16", "SOC2 CC6.3", "NIST AC-6"),
)
def check_admin_policy(resource: Resource, ctx: ScanContext) -> list[str]:
    return [
        f"{where} allows Action '*' on Resource '*'"
        for where, doc in _documents(resource)
        if doc is not None and grants_admin(doc)
    ]
