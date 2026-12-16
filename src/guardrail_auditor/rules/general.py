"""Cross-cutting rules: hardcoded secrets, CloudTrail coverage and required tags."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.rules.helpers import as_list, is_false, is_reference, is_true
from guardrail_auditor.rules.registry import ANY_RESOURCE, ScanContext, Severity, register

_SECRET_KEY = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)", re.IGNORECASE
)
_SAFE_KEY_SUFFIXES = ("arn", "id", "name", "length", "version", "type", "enabled", "policy")
_AWS_ACCESS_KEY = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")


def _walk(value: Any, path: str) -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        if any(k == "Ref" or str(k).startswith("Fn::") for k in value):
            return
        for key, item in value.items():
            yield from _walk(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, f"{path}[{index}]")
    else:
        yield path, value


def _leaf_key(path: str) -> str:
    return re.split(r"[.\[]", path)[-1].rstrip("]") if path else path


@register(
    id="GA-SEC-001",
    title="Possible hardcoded secret",
    severity=Severity.HIGH,
    resource_types=(ANY_RESOURCE,),
    description="A password, token or key appears as a literal in the template (heuristic: "
    "secret-like attribute names with literal values, and AWS access key ID patterns).",
    remediation="Move the value to AWS Secrets Manager or SSM Parameter Store and reference it "
    "(Terraform sensitive variable / manage_master_user_password, CFN {{resolve:...}}). Rotate "
    "any secret that was committed.",
    frameworks=("CIS AWS 1.x", "SOC2 CC6.1", "OWASP A07"),
)
def check_hardcoded_secrets(resource: Resource, ctx: ScanContext) -> list[str]:
    messages: list[str] = []
    for path, value in _walk(resource.properties, ""):
        if not isinstance(value, str) or is_reference(value):
            continue
        key = _leaf_key(path)
        if _AWS_ACCESS_KEY.search(value):
            messages.append(f"AWS access key ID literal in '{path}' (value redacted)")
            continue
        if (
            _SECRET_KEY.search(key)
            and not key.lower().endswith(_SAFE_KEY_SUFFIXES)
            and len(value.strip()) >= 4
        ):
            messages.append(f"Literal value in secret-like attribute '{path}' (value redacted)")
    return messages


@register(
    id="GA-LOG-001",
    title="CloudTrail is not multi-region or logging is disabled",
    severity=Severity.MEDIUM,
    resource_types=("aws_cloudtrail", "AWS::CloudTrail::Trail"),
    description="A trail that only covers one region, or has logging turned off, leaves API "
    "activity unaudited.",
    remediation="Set is_multi_region_trail / IsMultiRegionTrail to true, keep logging enabled, "
    "and enable log file validation.",
    frameworks=("CIS AWS 3.1", "SOC2 CC7.2", "NIST AU-2"),
)
def check_cloudtrail(resource: Resource, ctx: ScanContext) -> list[str]:
    props = resource.properties
    if resource.source_format == "terraform":
        multi, logging_flag = props.get("is_multi_region_trail"), props.get("enable_logging")
        multi_key, logging_key = "is_multi_region_trail", "enable_logging"
    else:
        multi, logging_flag = props.get("IsMultiRegionTrail"), props.get("IsLogging")
        multi_key, logging_key = "IsMultiRegionTrail", "IsLogging"
    messages: list[str] = []
    if not is_true(multi):
        messages.append(f"'{multi_key}' is not true")
    if is_false(logging_flag):
        messages.append(f"'{logging_key}' is false")
    return messages


TAGGABLE_TYPES = (
    "aws_s3_bucket",
    "aws_security_group",
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_ebs_volume",
    "aws_instance",
    "aws_vpc",
    "AWS::S3::Bucket",
    "AWS::EC2::SecurityGroup",
    "AWS::RDS::DBInstance",
    "AWS::RDS::DBCluster",
    "AWS::EC2::Volume",
    "AWS::EC2::Instance",
    "AWS::EC2::VPC",
)


def _tag_keys(resource: Resource) -> set[str] | None:
    """Lower-cased tag keys, or None when tags are computed (cannot be evaluated statically)."""
    if resource.source_format == "terraform":
        tags = resource.properties.get("tags")
        if tags is None:
            return set()
        if not isinstance(tags, dict):
            return None
        return {str(k).lower() for k in tags}
    tags_list = resource.properties.get("Tags")
    if tags_list is None:
        return set()
    if not isinstance(tags_list, list):
        return None
    return {str(t.get("Key", "")).lower() for t in as_list(tags_list) if isinstance(t, dict)}


@register(
    id="GA-TAG-001",
    title="Required tags are missing",
    severity=Severity.LOW,
    resource_types=TAGGABLE_TYPES,
    description="Ownership and environment tags are needed for accountability, cost allocation "
    "and incident response. Required tags are configurable via GA_REQUIRED_TAGS.",
    remediation="Add the required tags (default: Owner, Environment), e.g. via Terraform "
    "provider default_tags or a CloudFormation stack-level tag policy.",
    frameworks=("AWS Well-Architected COST-2", "SOC2 CC1.3"),
)
def check_required_tags(resource: Resource, ctx: ScanContext) -> list[str]:
    keys = _tag_keys(resource)
    if keys is None:
        return []
    missing = [t for t in ctx.required_tags if t.lower() not in keys]
    return [f"Missing required tag(s): {', '.join(missing)}"] if missing else []
