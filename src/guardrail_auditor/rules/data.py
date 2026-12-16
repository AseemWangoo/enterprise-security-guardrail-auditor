"""Data-store rules: encryption at rest and public RDS endpoints."""

from __future__ import annotations

from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.rules.helpers import is_true, possible_values
from guardrail_auditor.rules.registry import ScanContext, Severity, register

# resource type -> (encryption attribute, attribute that delegates encryption to a cluster)
_ENCRYPTION_ATTRS: dict[str, tuple[str, str | None]] = {
    "aws_ebs_volume": ("encrypted", None),
    "aws_db_instance": ("storage_encrypted", "cluster_identifier"),
    "aws_rds_cluster": ("storage_encrypted", None),
    "AWS::EC2::Volume": ("Encrypted", None),
    "AWS::RDS::DBInstance": ("StorageEncrypted", "DBClusterIdentifier"),
    "AWS::RDS::DBCluster": ("StorageEncrypted", None),
}


@register(
    id="GA-DATA-001",
    title="EBS volume or RDS storage is not encrypted",
    severity=Severity.HIGH,
    resource_types=tuple(_ENCRYPTION_ATTRS),
    description="Block or database storage is created without encryption at rest.",
    remediation="Set encrypted / storage_encrypted (Encrypted / StorageEncrypted) to true and "
    "use a customer managed KMS key. Existing unencrypted RDS needs a snapshot-copy migration.",
    frameworks=("CIS AWS 2.2.1", "CIS AWS 2.3.1", "SOC2 CC6.7", "HIPAA 164.312(a)(2)(iv)"),
)
def check_storage_encryption(resource: Resource, ctx: ScanContext) -> list[str]:
    attr, cluster_attr = _ENCRYPTION_ATTRS[resource.type]
    if cluster_attr and resource.properties.get(cluster_attr):
        return []  # encryption is governed by the parent cluster
    value = resource.properties.get(attr)
    if is_true(value):
        return []
    state = "missing (defaults to false)" if value is None else f"set to {value!r}"
    return [f"'{attr}' is {state}"]


@register(
    id="GA-DATA-002",
    title="RDS instance is publicly accessible",
    severity=Severity.CRITICAL,
    resource_types=("aws_db_instance", "AWS::RDS::DBInstance"),
    description="The database gets a public endpoint reachable from the internet.",
    remediation="Set publicly_accessible / PubliclyAccessible to false, place the instance in "
    "private subnets, and connect through the application tier or a VPN.",
    frameworks=("CIS AWS 2.3.3", "SOC2 CC6.6", "PCI-DSS 1.3"),
)
def check_rds_public(resource: Resource, ctx: ScanContext) -> list[str]:
    key = "publicly_accessible" if resource.source_format == "terraform" else "PubliclyAccessible"
    value = resource.properties.get(key)
    if is_true(value) or any(is_true(v) for v in possible_values(value)):
        return [f"'{key}' is true"]
    return []
