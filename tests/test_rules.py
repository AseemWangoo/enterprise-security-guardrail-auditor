"""Rule engine tests: every rule has a failing and a passing fixture."""

from __future__ import annotations

import pytest

from guardrail_auditor.parsers import parse_file
from guardrail_auditor.rules import all_rules, evaluate, get_rule
from guardrail_auditor.rules.registry import Finding
from tests.conftest import SAMPLES

EXPECTED_RULES = {
    "GA-S3-001",
    "GA-S3-002",
    "GA-S3-003",
    "GA-S3-004",
    "GA-NET-001",
    "GA-NET-002",
    "GA-NET-003",
    "GA-DATA-001",
    "GA-DATA-002",
    "GA-IAM-001",
    "GA-SEC-001",
    "GA-LOG-001",
    "GA-TAG-001",
}

TAGS_TF = '  tags = {\n    Owner = "a"\n    Environment = "b"\n  }\n'
TAGS_CFN = "      Tags:\n        - {Key: Owner, Value: a}\n        - {Key: Environment, Value: b}\n"


def scan(filename: str, content: str) -> list[Finding]:
    _, resources = parse_file(filename, content)
    return evaluate(resources)


def ids(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings}


def tf_sg(cidr: str, from_port: int, to_port: int, protocol: str = "tcp") -> str:
    return (
        'resource "aws_security_group" "sg" {\n  ingress {\n'
        f"    from_port = {from_port}\n    to_port = {to_port}\n"
        f'    protocol = "{protocol}"\n    cidr_blocks = ["{cidr}"]\n  }}\n{TAGS_TF}}}\n'
    )


def cfn(resource_type: str, props: str, name: str = "Res") -> str:
    return f"Resources:\n  {name}:\n    Type: {resource_type}\n    Properties:\n{props}"


# (rule id, filename, failing content, passing content)
CASES: list[tuple[str, str, str, str]] = [
    ("GA-NET-001", "sg.tf", tf_sg("0.0.0.0/0", 22, 22), tf_sg("10.0.0.0/8", 22, 22)),
    ("GA-NET-001", "range.tf", tf_sg("::/0", 20, 30), tf_sg("0.0.0.0/0", 443, 443)),
    ("GA-NET-002", "rdp.tf", tf_sg("0.0.0.0/0", 3389, 3389), tf_sg("10.0.0.0/8", 3389, 3389)),
    ("GA-NET-002", "all.tf", tf_sg("0.0.0.0/0", 0, 0, "-1"), tf_sg("0.0.0.0/0", 443, 443)),
    ("GA-NET-003", "db.tf", tf_sg("0.0.0.0/0", 5432, 5432), tf_sg("10.0.0.0/8", 5432, 5432)),
    (
        "GA-NET-001",
        "rule.tf",
        'resource "aws_security_group_rule" "r" {\n  type = "ingress"\n  from_port = 22\n'
        '  to_port = 22\n  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n',
        'resource "aws_security_group_rule" "r" {\n  type = "egress"\n  from_port = 22\n'
        '  to_port = 22\n  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n',
    ),
    (
        "GA-NET-001",
        "vpc_rule.tf",
        'resource "aws_vpc_security_group_ingress_rule" "r" {\n  from_port = 22\n  to_port = 22\n'
        '  ip_protocol = "tcp"\n  cidr_ipv4 = "0.0.0.0/0"\n}\n',
        'resource "aws_vpc_security_group_ingress_rule" "r" {\n  from_port = 22\n  to_port = 22\n'
        '  ip_protocol = "tcp"\n  cidr_ipv4 = "192.168.0.0/16"\n}\n',
    ),
    (
        "GA-NET-001",
        "sg.yaml",
        cfn(
            "AWS::EC2::SecurityGroupIngress",
            "      IpProtocol: tcp\n      FromPort: 22\n      ToPort: 22\n      CidrIp: 0.0.0.0/0\n",
        ),
        cfn(
            "AWS::EC2::SecurityGroupIngress",
            "      IpProtocol: icmp\n      FromPort: -1\n      ToPort: -1\n      CidrIp: 0.0.0.0/0\n",
        ),
    ),
    (
        "GA-S3-001",
        "acl.tf",
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
        'resource "aws_s3_bucket_acl" "a" {\n  bucket = aws_s3_bucket.b.id\n  acl = "public-read-write"\n}\n',
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
        'resource "aws_s3_bucket_acl" "a" {\n  bucket = aws_s3_bucket.b.id\n  acl = "private"\n}\n',
    ),
    (
        "GA-S3-001",
        "policy.yaml",
        cfn("AWS::S3::Bucket", "      BucketName: x\n", "B")
        + "  Pol:\n    Type: AWS::S3::BucketPolicy\n    Properties:\n      Bucket: !Ref B\n"
        "      PolicyDocument:\n        Statement:\n          - Effect: Allow\n"
        "            Principal: '*'\n            Action: s3:GetObject\n            Resource: '*'\n",
        cfn("AWS::S3::Bucket", "      BucketName: x\n", "B")
        + "  Pol:\n    Type: AWS::S3::BucketPolicy\n    Properties:\n      Bucket: !Ref B\n"
        "      PolicyDocument:\n        Statement:\n          - Effect: Allow\n"
        "            Principal: {AWS: arn:aws:iam::123456789012:root}\n"
        "            Action: s3:GetObject\n            Resource: '*'\n",
    ),
    (
        "GA-S3-001",
        "tfpolicy.tf",
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
        'resource "aws_s3_bucket_policy" "p" {\n  bucket = aws_s3_bucket.b.id\n'
        '  policy = jsonencode({\n    Statement = [{ Effect = "Allow", Principal = "*", '
        'Action = "s3:GetObject", Resource = "*" }]\n  })\n}\n',
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n',
    ),
    (
        "GA-S3-002",
        "enc.yaml",
        cfn("AWS::S3::Bucket", "      BucketName: x\n"),
        cfn(
            "AWS::S3::Bucket",
            "      BucketEncryption:\n        ServerSideEncryptionConfiguration: []\n"
            "      BucketName: x\n",
        ),
    ),
    (
        "GA-S3-002",
        "enc_inline.tf",
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n',
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  server_side_encryption_configuration {\n'
        "    rule {\n      apply_server_side_encryption_by_default {\n"
        '        sse_algorithm = "AES256"\n      }\n    }\n  }\n}\n',
    ),
    (
        "GA-S3-003",
        "ver.tf",
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  versioning {\n    enabled = false\n  }\n}\n',
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  versioning {\n    enabled = true\n  }\n}\n',
    ),
    (
        "GA-S3-004",
        "log.yaml",
        cfn("AWS::S3::Bucket", "      BucketName: x\n"),
        cfn(
            "AWS::S3::Bucket", "      LoggingConfiguration:\n        DestinationBucketName: logs\n"
        ),
    ),
    (
        "GA-DATA-001",
        "ebs.tf",
        'resource "aws_ebs_volume" "v" {\n  size = 10\n' + TAGS_TF + "}\n",
        'resource "aws_ebs_volume" "v" {\n  size = 10\n  encrypted = true\n' + TAGS_TF + "}\n",
    ),
    (
        "GA-DATA-001",
        "cluster.tf",
        'resource "aws_rds_cluster" "c" {\n  engine = "aurora-postgresql"\n}\n',
        'resource "aws_rds_cluster" "c" {\n  engine = "aurora-postgresql"\n  storage_encrypted = true\n}\n'
        'resource "aws_db_instance" "member" {\n  cluster_identifier = aws_rds_cluster.c.id\n'
        + TAGS_TF
        + "}\n",
    ),
    (
        "GA-DATA-002",
        "rds.yaml",
        cfn(
            "AWS::RDS::DBInstance",
            "      PubliclyAccessible: 'true'\n      StorageEncrypted: true\n",
        ),
        cfn(
            "AWS::RDS::DBInstance",
            "      PubliclyAccessible: false\n      StorageEncrypted: true\n",
        ),
    ),
    (
        "GA-IAM-001",
        "role.yaml",
        cfn(
            "AWS::IAM::Role",
            "      Policies:\n        - PolicyName: admin\n          PolicyDocument:\n"
            "            Statement:\n              - {Effect: Allow, Action: ['*'], Resource: '*'}\n",
        ),
        cfn(
            "AWS::IAM::Role",
            "      Policies:\n        - PolicyName: admin\n          PolicyDocument:\n"
            "            Statement:\n              - {Effect: Deny, Action: '*', Resource: '*'}\n",
        ),
    ),
    (
        "GA-IAM-001",
        "inline.tf",
        'resource "aws_iam_role" "r" {\n  name = "r"\n  inline_policy {\n    name = "p"\n'
        '    policy = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"*\\",'
        '\\"Resource\\":\\"*\\"}]}"\n  }\n}\n',
        'resource "aws_iam_role" "r" {\n  name = "r"\n  inline_policy {\n    name = "p"\n'
        '    policy = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:List*\\",'
        '\\"Resource\\":\\"*\\"}]}"\n  }\n}\n',
    ),
    (
        "GA-SEC-001",
        "key.tf",
        'resource "aws_lambda_function" "f" {\n  environment {\n    variables = {\n'
        '      KEY = "AKIA' + 'ABCDEFGHIJKLMNOP"\n    }\n  }\n}\n',
        'resource "aws_lambda_function" "f" {\n  environment {\n    variables = {\n'
        "      KEY = var.key\n    }\n  }\n}\n",
    ),
    (
        "GA-SEC-001",
        "token.yaml",
        cfn("AWS::CodeBuild::SourceCredential", "      Token: ghp_notreal_example\n"),
        cfn(
            "AWS::CodeBuild::SourceCredential",
            "      Token: '{{resolve:secretsmanager:gh:SecretString:token}}'\n",
        ),
    ),
    (
        "GA-LOG-001",
        "trail.tf",
        'resource "aws_cloudtrail" "t" {\n  name = "t"\n}\n',
        'resource "aws_cloudtrail" "t" {\n  name = "t"\n  is_multi_region_trail = true\n}\n',
    ),
    (
        "GA-TAG-001",
        "tags.yaml",
        cfn(
            "AWS::EC2::VPC",
            "      CidrBlock: 10.0.0.0/16\n      Tags:\n        - {Key: Owner, Value: a}\n",
        ),
        cfn("AWS::EC2::VPC", "      CidrBlock: 10.0.0.0/16\n" + TAGS_CFN),
    ),
    (
        "GA-TAG-001",
        "tags.tf",
        'resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n',
        'resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n  tags = local.common_tags\n}\n',
    ),
]


def test_registry_contents() -> None:
    rules = all_rules()
    assert {r.id for r in rules} == EXPECTED_RULES
    assert len(rules) == len(EXPECTED_RULES)
    for rule in rules:
        assert rule.remediation and rule.description and rule.frameworks
    assert get_rule("GA-NET-001") is not None
    assert get_rule("nope") is None


@pytest.mark.parametrize(
    "rule_id, filename, failing, passing", CASES, ids=[f"{c[0]}-{c[1]}" for c in CASES]
)
def test_rule_fail_and_pass(rule_id: str, filename: str, failing: str, passing: str) -> None:
    assert rule_id in ids(scan(filename, failing)), "failing fixture should trigger the rule"
    assert rule_id not in ids(scan(filename, passing)), "passing fixture should not trigger it"


def test_every_rule_has_a_case() -> None:
    assert {c[0] for c in CASES} == EXPECTED_RULES


def _sample_findings(*names: str) -> list[Finding]:
    findings: list[Finding] = []
    for name in names:
        findings.extend(scan(name, (SAMPLES / name).read_text(encoding="utf-8")))
    return findings


@pytest.mark.parametrize("name", ["insecure.tf", "insecure_cfn.yaml"])
def test_insecure_samples_flag_public_s3_and_open_ssh(name: str) -> None:
    findings = _sample_findings(name)
    assert {"GA-S3-001", "GA-NET-001", "GA-DATA-002", "GA-IAM-001"} <= ids(findings)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_insecure_samples_fire_every_rule() -> None:
    assert ids(_sample_findings("insecure.tf", "insecure_cfn.yaml")) == EXPECTED_RULES


@pytest.mark.parametrize("name", ["secure.tf", "secure_cfn.yaml"])
def test_secure_samples_are_clean(name: str) -> None:
    assert _sample_findings(name) == []


def test_secret_messages_are_redacted() -> None:
    findings = _sample_findings("insecure.tf")
    secrets = [f for f in findings if f.rule_id == "GA-SEC-001"]
    assert secrets
    assert all("HardcodedPassword123" not in f.message for f in secrets)


def test_findings_sorted_by_severity() -> None:
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings = _sample_findings("insecure.tf")
    ranks = [order[f.severity] for f in findings]
    assert ranks == sorted(ranks)
