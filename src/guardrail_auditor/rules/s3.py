"""S3 bucket rules: public exposure, encryption, versioning and access logging."""

from __future__ import annotations

from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.rules.helpers import as_list, first_block, is_true, references, related
from guardrail_auditor.rules.policies import is_public_policy
from guardrail_auditor.rules.registry import ScanContext, Severity, register

BUCKET_TYPES = ("aws_s3_bucket", "AWS::S3::Bucket")
TF_PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
CFN_PUBLIC_ACLS = {"PublicRead", "PublicReadWrite", "AuthenticatedRead"}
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
        acls = [props.get("acl")] + [
            r.properties.get("acl")
            for r in related(ctx.resources, resource, ("aws_s3_bucket_acl",), "bucket")
        ]
        for acl in acls:
            if acl in TF_PUBLIC_ACLS:
                issues.append(f"Bucket ACL is '{acl}'")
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
        acl = props.get("AccessControl")
        if acl in CFN_PUBLIC_ACLS:
            issues.append(f"Bucket AccessControl is '{acl}'")
        pab_config = props.get("PublicAccessBlockConfiguration")
        if isinstance(pab_config, dict):
            off = [flag for flag in PAB_FLAGS_CFN if not is_true(pab_config.get(flag))]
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
