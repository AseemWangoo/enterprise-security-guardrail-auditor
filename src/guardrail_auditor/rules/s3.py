"""S3 bucket rules: public exposure, encryption, versioning and access logging."""

from __future__ import annotations

from typing import Any

from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.rules.helpers import (
    as_list,
    first_block,
    is_true,
    possible_values,
    references,
    related,
)
from guardrail_auditor.rules.policies import is_public_policy
from guardrail_auditor.rules.registry import ScanContext, Severity, register

BUCKET_TYPES = ("aws_s3_bucket", "AWS::S3::Bucket")
TF_PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
CFN_PUBLIC_ACLS = {"PublicRead", "PublicReadWrite", "AuthenticatedRead"}
CFN_PUBLIC_ACLS_LOWER = {acl.lower() for acl in CFN_PUBLIC_ACLS}
PAB_FLAGS_TF = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)
PAB_FLAGS_CFN = (
    "BlockPublicAcls",
    "BlockPublicPolicy",
    "IgnorePublicAcls",
    "RestrictPublicBuckets",
)

PUBLIC_GRANTEE_GROUPS = ("/global/AllUsers", "/global/AuthenticatedUsers")


def _public_grants(props: dict[str, Any]) -> list[str]:
    """Grants to the AllUsers / AuthenticatedUsers groups (any permission)."""
    grants: list[Any] = []
    for acp in as_list(props.get("access_control_policy")):
        if isinstance(acp, dict):
            grants.extend(as_list(acp.get("grant")))
    grants.extend(as_list(props.get("grant")))  # legacy inline grant blocks on aws_s3_bucket
    issues: list[str] = []
    for grant in grants:
        if not isinstance(grant, dict):
            continue
        uris = [grant.get("uri")] + [
            g.get("uri") for g in as_list(grant.get("grantee")) if isinstance(g, dict)
        ]
        perms = [
            str(p) for p in as_list(grant.get("permission")) + as_list(grant.get("permissions"))
        ]
        for uri in uris:
            if isinstance(uri, str) and uri.rstrip("/").endswith(PUBLIC_GRANTEE_GROUPS):
                group = uri.rstrip("/").rsplit("/", 1)[-1]
                issues.append(f"ACL grants {', '.join(perms) or 'access'} to the {group} group")
    return issues


def _all_true(value: Any) -> bool:
    values = possible_values(value)
    return bool(values) and all(is_true(v) for v in values)


@register(
    id="GA-S3-001",
    title="S3 bucket is publicly accessible",
    severity=Severity.CRITICAL,
    resource_types=BUCKET_TYPES,
    description="Bucket grants public access through a public ACL, a bucket policy with a "
    "wildcard principal, or a Public Access Block that is not fully enabled.",
    remediation="Remove public ACLs, enable all four S3 Block Public Access settings, and grant "
    "access to named principals only (serve public content through CloudFront with OAC).",
    frameworks=("CIS AWS 2.1.5", "SOC2 CC6.1", "NIST AC-3"),
)
def check_public_bucket(resource: Resource, ctx: ScanContext) -> list[str]:
    issues: list[str] = []
    props = resource.properties
    if resource.source_format == "terraform":
        acl_resources = related(ctx.resources, resource, ("aws_s3_bucket_acl",), "bucket")
        acls = [props.get("acl")] + [r.properties.get("acl") for r in acl_resources]
        for acl in acls:
            if isinstance(acl, str) and acl.strip().lower() in TF_PUBLIC_ACLS:
                issues.append(f"Bucket ACL is '{acl}'")
        issues.extend(_public_grants(props))
        for acl_resource in acl_resources:
            issues.extend(_public_grants(acl_resource.properties))
        for pab in related(
            ctx.resources, resource, ("aws_s3_bucket_public_access_block",), "bucket"
        ):
            off = [flag for flag in PAB_FLAGS_TF if not is_true(pab.properties.get(flag))]
            if off:
                issues.append(f"Public Access Block not fully enabled ({', '.join(off)})")
        for pol in related(ctx.resources, resource, ("aws_s3_bucket_policy",), "bucket"):
            if is_public_policy(pol.properties.get("policy")):
                issues.append(f"Bucket policy {pol.name} allows Principal '*'")
    else:
        for acl in possible_values(props.get("AccessControl")):
            if isinstance(acl, str) and acl.strip().lower() in CFN_PUBLIC_ACLS_LOWER:
                issues.append(f"Bucket AccessControl is '{acl}'")
        for pab_config in possible_values(props.get("PublicAccessBlockConfiguration")):
            if not isinstance(pab_config, dict):
                continue
            off = [flag for flag in PAB_FLAGS_CFN if not _all_true(pab_config.get(flag))]
            if off:
                issues.append(
                    f"PublicAccessBlockConfiguration not fully enabled ({', '.join(off)})"
                )
        for pol in related(ctx.resources, resource, ("AWS::S3::BucketPolicy",), "Bucket"):
            if is_public_policy(pol.properties.get("PolicyDocument")):
                issues.append(f"Bucket policy {pol.name} allows Principal '*'")
    return issues


@register(
    id="GA-S3-002",
    title="S3 bucket has no explicit server-side encryption",
    severity=Severity.MEDIUM,
    resource_types=BUCKET_TYPES,
    description="No server-side encryption configuration is declared. AWS applies SSE-S3 by "
    "default, but regulated workloads should declare encryption (ideally SSE-KMS) explicitly.",
    remediation="Add a server-side encryption configuration (aws_s3_bucket_server_side_"
    "encryption_configuration / BucketEncryption) using SSE-KMS with a customer managed key.",
    frameworks=("CIS AWS 2.1.1", "SOC2 CC6.7", "PCI-DSS 3.5"),
)
def check_bucket_encryption(resource: Resource, ctx: ScanContext) -> list[str]:
    props = resource.properties
    if resource.source_format == "terraform":
        if as_list(props.get("server_side_encryption_configuration")):
            return []
        sse_types = ("aws_s3_bucket_server_side_encryption_configuration",)
        if related(ctx.resources, resource, sse_types, "bucket"):
            return []
    elif props.get("BucketEncryption"):
        return []
    return ["No server-side encryption configuration declared"]


@register(
    id="GA-S3-003",
    title="S3 bucket versioning is not enabled",
    severity=Severity.LOW,
    resource_types=BUCKET_TYPES,
    description="Without versioning, overwritten or deleted objects cannot be recovered "
    "(ransomware and accidental deletion risk).",
    remediation='Enable versioning (aws_s3_bucket_versioning with status = "Enabled" / '
    "VersioningConfiguration.Status: Enabled), and consider MFA delete for critical data.",
    frameworks=("CIS AWS 2.1.3", "SOC2 A1.2"),
)
def check_bucket_versioning(resource: Resource, ctx: ScanContext) -> list[str]:
    props = resource.properties
    if resource.source_format == "terraform":
        if is_true(first_block(props.get("versioning")).get("enabled")):
            return []
        for ver in related(ctx.resources, resource, ("aws_s3_bucket_versioning",), "bucket"):
            status = first_block(ver.properties.get("versioning_configuration")).get("status")
            if status == "Enabled":
                return []
    else:
        config = props.get("VersioningConfiguration")
        if isinstance(config, dict) and config.get("Status") == "Enabled":
            return []
    return ["Versioning is not enabled"]


def _is_log_target(resource: Resource, ctx: ScanContext) -> bool:
    """A bucket that receives other buckets' access logs is exempt from the logging rule."""
    if resource.source_format == "terraform":
        return any(
            references(r.properties.get("target_bucket"), resource)
            for r in ctx.of_type("aws_s3_bucket_logging")
        ) or any(
            references(first_block(r.properties.get("logging")).get("target_bucket"), resource)
            for r in ctx.of_type("aws_s3_bucket")
            if r is not resource
        )
    return any(
        references(
            (r.properties.get("LoggingConfiguration") or {}).get("DestinationBucketName"),
            resource,
        )
        for r in ctx.of_type("AWS::S3::Bucket")
        if r is not resource and isinstance(r.properties.get("LoggingConfiguration"), dict)
    )


@register(
    id="GA-S3-004",
    title="S3 bucket access logging is not enabled",
    severity=Severity.LOW,
    resource_types=BUCKET_TYPES,
    description="Server access logging is missing, which weakens incident investigation and "
    "audit evidence. Buckets that receive other buckets' logs are exempt.",
    remediation="Enable server access logging (aws_s3_bucket_logging / LoggingConfiguration) "
    "to a dedicated, locked-down log bucket.",
    frameworks=("CIS AWS 3.6", "SOC2 CC7.2"),
)
def check_bucket_logging(resource: Resource, ctx: ScanContext) -> list[str]:
    props = resource.properties
    if resource.source_format == "terraform":
        if as_list(props.get("logging")):
            return []
        if related(ctx.resources, resource, ("aws_s3_bucket_logging",), "bucket"):
            return []
    elif isinstance(props.get("LoggingConfiguration"), dict):
        return []
    if _is_log_target(resource, ctx):
        return []
    return ["Server access logging is not enabled"]
