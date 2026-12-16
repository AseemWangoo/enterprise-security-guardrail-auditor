"""Parser unit tests."""

from __future__ import annotations

import pytest

from guardrail_auditor.parsers import (
    ParseError,
    detect_format,
    parse_cloudformation,
    parse_file,
    parse_terraform,
)
from tests.conftest import SAMPLES


def test_detect_format() -> None:
    assert detect_format("main.tf") == "terraform"
    assert detect_format("stack.yaml") == "cloudformation"
    assert detect_format("stack.JSON") == "cloudformation"
    with pytest.raises(ParseError, match="unsupported file type"):
        detect_format("notes.txt")


def test_terraform_empty_input() -> None:
    assert parse_terraform("") == []
    assert parse_terraform("  \n") == []


def test_terraform_malformed() -> None:
    with pytest.raises(ParseError, match="invalid Terraform"):
        parse_terraform('resource "aws_s3_bucket" {', "bad.tf")


def test_terraform_sample_normalised() -> None:
    content = (SAMPLES / "insecure.tf").read_text(encoding="utf-8")
    resources = {r.address: r for r in parse_terraform(content, "insecure.tf")}
    bucket = resources["aws_s3_bucket.public_logs"]
    assert bucket.properties["acl"] == "public-read"  # quotes stripped
    assert "__is_block__" not in bucket.properties  # hcl2 metadata dropped
    assert bucket.line == 4
    assert bucket.source_format == "terraform"
    sg = resources["aws_security_group.bastion"]
    assert sg.properties["ingress"][0]["from_port"] == 22
    assert sg.properties["ingress"][0]["cidr_blocks"] == ["0.0.0.0/0"]


def test_terraform_interpolation_kept_as_reference() -> None:
    src = 'resource "aws_s3_bucket_acl" "a" {\n  bucket = aws_s3_bucket.b.id\n}\n'
    (resource,) = parse_terraform(src)
    assert "aws_s3_bucket.b.id" in resource.properties["bucket"]


def test_cloudformation_yaml_intrinsics() -> None:
    template = (
        "Resources:\n"
        "  Trail:\n"
        "    Type: AWS::CloudTrail::Trail\n"
        "    Properties:\n"
        "      S3BucketName: !Ref Logs\n"
        "      KmsKeyId: !GetAtt Key.Arn\n"
        "      TrailName: !Sub 'trail-${AWS::Region}'\n"
        "      Tags: !If [IsProd, [], []]\n"
    )
    (trail,) = parse_cloudformation(template, "t.yaml")
    assert trail.properties["S3BucketName"] == {"Ref": "Logs"}
    assert trail.properties["KmsKeyId"] == {"Fn::GetAtt": ["Key", "Arn"]}
    assert trail.properties["TrailName"] == {"Fn::Sub": "trail-${AWS::Region}"}
    assert "Fn::If" in trail.properties["Tags"]
    assert trail.line == 2


def test_cloudformation_json() -> None:
    template = (
        '{"Resources": {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "d"}}}}'
    )
    (bucket,) = parse_cloudformation(template, "stack.json")
    assert bucket.type == "AWS::S3::Bucket"
    assert bucket.properties == {"BucketName": "d"}


def test_cloudformation_skips_entries_without_type() -> None:
    template = "Resources:\n  Odd: {}\n  Ok:\n    Type: AWS::EC2::VPC\n"
    resources = parse_cloudformation(template)
    assert [r.name for r in resources] == ["Ok"]
    assert resources[0].properties == {}


@pytest.mark.parametrize(
    "template, message",
    [
        ("Description: no resources\n", "missing 'Resources'"),
        ("Resources: [unclosed\n", "invalid CloudFormation"),
        ('{"Resources": ', "invalid CloudFormation"),
    ],
)
def test_cloudformation_errors(template: str, message: str) -> None:
    with pytest.raises(ParseError, match=message):
        parse_cloudformation(template, "bad.yaml")


def test_cloudformation_empty_input() -> None:
    assert parse_cloudformation("") == []


def test_parse_file_dispatch() -> None:
    fmt, resources = parse_file(
        "x.tf", 'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'
    )
    assert fmt == "terraform"
    assert resources[0].type == "aws_vpc"
    fmt, _ = parse_file("x.yml", "Resources: {}\n")
    assert fmt == "cloudformation"
