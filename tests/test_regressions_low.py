"""Regression tests for the low bugs fixed in prompts.md Entry 7 (M25, M08, T08, T09)."""

from __future__ import annotations

import time

import hcl2
import pytest
from fastapi.testclient import TestClient

from guardrail_auditor.parsers import ParseError, detect_format, parse_file
from guardrail_auditor.parsers import terraform as tf_parser
from guardrail_auditor.rules import evaluate

SG_BLOCK = (
    'resource "aws_security_group" "sg{i}" {{\n  ingress {{\n    from_port = 22\n'
    '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }}\n}}\n'
)


def _rule_ids(filename: str, content: str) -> set[str]:
    _, resources = parse_file(filename, content)
    return {f.rule_id for f in evaluate(resources)}


# --- M25: large Terraform files ------------------------------------------------------------------
def _many_groups(count: int) -> str:
    return "".join(SG_BLOCK.format(i=i) for i in range(count))


def test_fast_hcl_loader_matches_python_hcl2() -> None:
    for path in ("samples/insecure.tf", "samples/secure.tf"):
        source = open(path).read()  # noqa: SIM115
        assert tf_parser._loads_hcl(source) == hcl2.loads(source)


def test_resource_line_index_matches_headers() -> None:
    source = '# c\n\nresource "aws_s3_bucket" "a" {\n}\n\n  resource "aws_s3_bucket" "b" {}\n'
    _, resources = parse_file("m.tf", source)
    assert [(r.name, r.line) for r in resources] == [("a", 3), ("b", 6)]


def test_large_terraform_file_parses_quickly() -> None:
    source = _many_groups(3000)
    start = time.perf_counter()
    _, resources = parse_file("big.tf", source)
    findings = evaluate(resources)
    elapsed = time.perf_counter() - start
    assert len(resources) == 3000
    assert resources[-1].line == source[: source.rindex('resource "aws')].count("\n") + 1
    assert sum(f.rule_id == "GA-NET-001" for f in findings) == 3000
    # Was quadratic before (one full-file regex search per resource): ~35 s for ~6400 groups.
    assert elapsed < 15, elapsed


def test_api_large_terraform_scan(client: TestClient, auth_headers: dict[str, str]) -> None:
    payload = {"files": [{"filename": "big.tf", "content": _many_groups(1500)}]}
    response = client.post("/api/v1/scans", headers=auth_headers, json=payload)
    assert response.status_code == 201
    assert response.json()["resource_count"] == 1500


# --- M08: Terraform JSON (.tf.json) -------------------------------------------------------------
TF_JSON = """{
  "resource": {
    "aws_s3_bucket": {"b": {"acl": "public-read"}},
    "aws_security_group": {
      "sg": {
        "ingress": [
          {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
        ]
      }
    }
  }
}
"""


def test_tf_json_detected_as_terraform() -> None:
    assert detect_format("main.tf.json") == "terraform"
    assert detect_format("MAIN.TF.JSON") == "terraform"
    assert detect_format("stack.json") == "cloudformation"


def test_tf_json_parsed_and_flagged() -> None:
    fmt, resources = parse_file("main.tf.json", TF_JSON)
    assert fmt == "terraform"
    assert [(r.type, r.name) for r in resources] == [
        ("aws_s3_bucket", "b"),
        ("aws_security_group", "sg"),
    ]
    assert resources[0].line == 3
    ids = {f.rule_id for f in evaluate(resources)}
    assert {"GA-S3-001", "GA-NET-001"} <= ids


def test_tf_json_matches_hcl_results() -> None:
    hcl = (
        'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
        'resource "aws_security_group" "sg" {\n  ingress {\n    from_port = 22\n'
        '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    )
    assert _rule_ids("main.tf.json", TF_JSON) == _rule_ids("main.tf", hcl)


def test_tf_json_dynamic_block_and_object_nested_block() -> None:
    content = r"""{
  "locals": {"open_ports": [22]},
  "resource": {
    "aws_security_group": {
      "dyn": {
        "dynamic": {
          "ingress": {
            "for_each": "${local.open_ports}",
            "content": {"from_port": "${ingress.value}", "to_port": "${ingress.value}",
                        "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
          }
        }
      }
    }
  }
}"""
    assert "GA-NET-001" in _rule_ids("dyn.tf.json", content)


@pytest.mark.parametrize("content", ["{not json", "[1, 2]", '{"resource": ' + "[" * 5000])
def test_tf_json_invalid_is_parse_error(content: str) -> None:
    with pytest.raises(ParseError):
        parse_file("bad.tf.json", content)


def test_api_tf_json_scan(client: TestClient, auth_headers: dict[str, str]) -> None:
    files = [("files", ("terraform_json.tf.json", TF_JSON.encode(), "application/json"))]
    response = client.post("/api/v1/scans", headers=auth_headers, files=files)
    assert response.status_code == 201
    assert "GA-S3-001" in {f["rule_id"] for f in response.json()["findings"]}


# --- T08: ACL case ------------------------------------------------------------------------------
@pytest.mark.parametrize("acl", ["Public-Read", "PUBLIC-READ-WRITE", "Authenticated-Read"])
def test_tf_acl_case_insensitive(acl: str) -> None:
    assert "GA-S3-001" in _rule_ids(
        "m.tf", f'resource "aws_s3_bucket" "b" {{\n  acl = "{acl}"\n}}\n'
    )


def test_tf_acl_case_insensitive_on_separate_acl_resource() -> None:
    content = (
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
        'resource "aws_s3_bucket_acl" "b" {\n  bucket = aws_s3_bucket.b.id\n'
        '  acl    = "Public-Read"\n}\n'
    )
    assert "GA-S3-001" in _rule_ids("m.tf", content)


def test_cfn_access_control_case_insensitive() -> None:
    content = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      AccessControl: publicread\n"
    assert "GA-S3-001" in _rule_ids("t.yaml", content)


def test_private_acl_still_not_flagged() -> None:
    assert "GA-S3-001" not in _rule_ids(
        "m.tf", 'resource "aws_s3_bucket" "b" {\n  acl = "Private"\n}\n'
    )


# --- T09: CIDR whitespace -----------------------------------------------------------------------
@pytest.mark.parametrize("cidr", [" 0.0.0.0/0 ", "0.0.0.0/0\t", " ::/0"])
def test_cidr_whitespace_trimmed(cidr: str) -> None:
    content = (
        'resource "aws_security_group" "sg" {\n  ingress {\n    from_port   = "22"\n'
        f'    to_port     = "22"\n    protocol    = "TCP"\n    cidr_blocks = ["{cidr}"]\n'
        "  }\n}\n"
    )
    assert "GA-NET-001" in _rule_ids("m.tf", content)


def test_cfn_cidr_whitespace_trimmed() -> None:
    content = (
        "Resources:\n  Sg:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n"
        "      GroupDescription: x\n      SecurityGroupIngress:\n"
        "        - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: ' 0.0.0.0/0 '}\n"
    )
    assert "GA-NET-001" in _rule_ids("t.yaml", content)


def test_private_cidr_with_whitespace_not_flagged() -> None:
    content = (
        'resource "aws_security_group" "sg" {\n  ingress {\n    from_port = 22\n'
        '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = [" 10.0.0.0/8 "]\n  }\n}\n'
    )
    assert "GA-NET-001" not in _rule_ids("m.tf", content)
