"""Regression tests for the bugs found by tests/breaking (fixed in prompts.md Entry 6)."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from guardrail_auditor.parsers import ParseError, parse_file
from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.rules import evaluate
from guardrail_auditor.rules.helpers import possible_items, possible_values
from guardrail_auditor.rules.registry import _REGISTRY, Rule, Severity


def _rule_ids(filename: str, content: str) -> set[str]:
    _, resources = parse_file(filename, content)
    return {f.rule_id for f in evaluate(resources)}


# --- High 1: CloudFormation intrinsics in AccessControl / ingress -----------------------------
CFN_REF_ACL = """
Parameters:
  Acl: {Type: String, Default: Private}
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: !Ref Acl
"""

CFN_IF_ACL = """
Conditions:
  IsProd: !Equals [prod, prod]
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: !If [IsProd, Private, PublicRead]
"""

CFN_IF_LONG_JSON = (
    '{"Resources": {"B": {"Type": "AWS::S3::Bucket", "Properties": '
    '{"AccessControl": {"Fn::If": ["C", "PublicReadWrite", {"Ref": "AWS::NoValue"}]}}}}}'
)

CFN_IF_INGRESS = """
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: x
      SecurityGroupIngress:
        - !If
          - Open
          - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}
          - !Ref AWS::NoValue
"""


def test_cfn_ref_access_control_does_not_crash() -> None:
    assert "GA-S3-001" not in _rule_ids("t.yaml", CFN_REF_ACL)


def test_cfn_fn_if_access_control_worst_case_flagged() -> None:
    assert "GA-S3-001" in _rule_ids("t.yaml", CFN_IF_ACL)
    assert "GA-S3-001" in _rule_ids("t.json", CFN_IF_LONG_JSON)


def test_cfn_fn_if_ingress_flagged() -> None:
    assert "GA-NET-001" in _rule_ids("t.yaml", CFN_IF_INGRESS)


def test_possible_values() -> None:
    assert possible_values("x") == ["x"]
    assert possible_values({"Ref": "P"}) == []
    assert possible_values({"Fn::Sub": "a"}) == []
    assert possible_values({"Fn::If": ["C", "a", {"Fn::If": ["D", "b", "c"]}]}) == ["a", "b", "c"]
    assert possible_values({"Fn::If": ["bad"]}) == []
    assert possible_values({"Key": "v"}) == [{"Key": "v"}]
    assert possible_items({"Fn::If": ["C", ["a", "b"], "c"]}) == ["a", "b", "c"]


def test_api_scan_with_intrinsics_is_not_500(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    payload = {"files": [{"filename": "t.yaml", "content": CFN_REF_ACL}]}
    assert client.post("/api/v1/scans", headers=auth_headers, json=payload).status_code == 201


def test_failing_rule_does_not_fail_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(resource: Resource, ctx: object) -> list[str]:
        raise TypeError("boom")

    rule = Rule(
        id="GA-TEST-999",
        title="t",
        severity=Severity.LOW,
        resource_types=("AWS::S3::Bucket",),
        description="d",
        remediation="r",
        frameworks=(),
        check=boom,
    )
    monkeypatch.setitem(_REGISTRY, rule.id, rule)
    ids = _rule_ids("t.yaml", CFN_IF_ACL)
    assert "GA-S3-001" in ids
    assert "GA-TEST-999" not in ids


# --- High 2: Terraform dynamic blocks ---------------------------------------------------------
TF_DYNAMIC_LOCAL = """
locals {
  open_ports = [22, 3389]
}
resource "aws_security_group" "dyn" {
  dynamic "ingress" {
    for_each = local.open_ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
"""

TF_DYNAMIC_MAP_ITERATOR = """
variable "rules" {
  default = {
    ssh = { port = 22, cidr = "0.0.0.0/0" }
    web = { port = 443, cidr = "10.0.0.0/8" }
  }
}
resource "aws_security_group" "dyn" {
  dynamic "ingress" {
    for_each = var.rules
    iterator = rule
    content {
      from_port   = rule.value.port
      to_port     = rule.value.port
      protocol    = "tcp"
      cidr_blocks = [rule.value.cidr]
    }
  }
}
"""

TF_DYNAMIC_UNKNOWN = """
resource "aws_security_group" "dyn" {
  dynamic "ingress" {
    for_each = data.external.ports.result
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
"""


def test_dynamic_ingress_from_locals() -> None:
    _, resources = parse_file("m.tf", TF_DYNAMIC_LOCAL)
    ports = [b["from_port"] for b in resources[0].properties["ingress"]]
    assert ports == [22, 3389]
    ids = _rule_ids("m.tf", TF_DYNAMIC_LOCAL)
    assert {"GA-NET-001", "GA-NET-002"} <= ids


def test_dynamic_ingress_map_with_iterator() -> None:
    _, resources = parse_file("m.tf", TF_DYNAMIC_MAP_ITERATOR)
    blocks = resources[0].properties["ingress"]
    assert [b["from_port"] for b in blocks] == [22, 443]
    assert blocks[0]["cidr_blocks"] == ["0.0.0.0/0"]
    assert "GA-NET-001" in _rule_ids("m.tf", TF_DYNAMIC_MAP_ITERATOR)


def test_dynamic_ingress_unknown_for_each_keeps_one_block() -> None:
    _, resources = parse_file("m.tf", TF_DYNAMIC_UNKNOWN)
    blocks = resources[0].properties["ingress"]
    assert len(blocks) == 1
    assert "dynamic" not in resources[0].properties


# --- High 3: aws_s3_bucket_acl grants to AllUsers / AuthenticatedUsers -------------------------
TF_GRANT = """
resource "aws_s3_bucket" "b" {
  bucket = "x"
}
resource "aws_s3_bucket_acl" "b" {
  bucket = aws_s3_bucket.b.id
  access_control_policy {
    grant {
      grantee {
        type = "Group"
        uri  = "http://acs.amazonaws.com/groups/global/%s"
      }
      permission = "%s"
    }
    owner {
      id = "owner"
    }
  }
}
"""

TF_LEGACY_GRANT = """
resource "aws_s3_bucket" "b" {
  bucket = "x"
  grant {
    type        = "Group"
    uri         = "http://acs.amazonaws.com/groups/global/AllUsers"
    permissions = ["READ"]
  }
}
"""


@pytest.mark.parametrize(
    ("group", "permission"),
    [("AllUsers", "READ"), ("AllUsers", "WRITE"), ("AuthenticatedUsers", "FULL_CONTROL")],
)
def test_acl_grant_to_public_group_flagged(group: str, permission: str) -> None:
    _, resources = parse_file("m.tf", TF_GRANT % (group, permission))
    messages = [f.message for f in evaluate(resources) if f.rule_id == "GA-S3-001"]
    assert messages == [f"ACL grants {permission} to the {group} group"]


def test_acl_grant_to_canonical_user_not_flagged() -> None:
    content = TF_GRANT.replace(
        'type = "Group"\n        uri  = "http://acs.amazonaws.com/groups/global/%s"',
        'type = "CanonicalUser"\n        id   = "abc%s"',
    )
    assert "GA-S3-001" not in _rule_ids("m.tf", content % ("", "READ"))


def test_legacy_inline_grant_flagged() -> None:
    assert "GA-S3-001" in _rule_ids("m.tf", TF_LEGACY_GRANT)


# --- Medium 4 and 5: alias bombs and deep nesting ---------------------------------------------
def _alias_bomb(levels: int = 8, width: int = 9) -> str:
    lines = ['a0: &a0 ["x"]']
    for i in range(1, levels):
        refs = ", ".join([f"*a{i - 1}"] * width)
        lines.append(f"a{i}: &a{i} [{refs}]")
    lines.append(
        f"Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      X: *a{levels - 1}"
    )
    return "\n".join(lines) + "\n"


def test_alias_bomb_rejected_fast() -> None:
    start = time.perf_counter()
    with pytest.raises(ParseError, match="alias expansion"):
        parse_file("bomb.yaml", _alias_bomb())
    assert time.perf_counter() - start < 2


def test_recursive_alias_rejected() -> None:
    with pytest.raises(ParseError, match="recursive"):
        parse_file("r.yaml", "a: &a [*a]\nResources: {}\n")


def test_small_aliases_still_work() -> None:
    content = "x: &tags [{Key: Owner, Value: a}]\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"
    _, resources = parse_file("ok.yaml", content)
    assert len(resources) == 1


@pytest.mark.parametrize("depth", [60, 3000])
def test_deep_yaml_nesting_rejected(depth: int) -> None:
    content = "Resources: {}\nX: " + "[" * depth + "]" * depth + "\n"
    with pytest.raises(ParseError, match="nesting"):
        parse_file("deep.yaml", content)


def test_deep_json_nesting_rejected() -> None:
    content = '{"Resources": {}, "X": ' + "[" * 100_000 + "]" * 100_000 + "}"
    with pytest.raises(ParseError, match="nesting"):
        parse_file("deep.json", content)


def test_api_alias_bomb_and_deep_nesting_are_422(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    deep = "Resources: {}\nX: " + "[" * 3000 + "]" * 3000 + "\n"
    for filename, content in (("bomb.yaml", _alias_bomb()), ("deep.yaml", deep)):
        payload = {"files": [{"filename": filename, "content": content}]}
        response = client.post("/api/v1/scans", headers=auth_headers, json=payload)
        assert response.status_code == 422, response.text


# --- Medium 6: oversized ids ------------------------------------------------------------------
@pytest.mark.parametrize("scan_id", ["99999999999999999999999", "0", "-1"])
def test_oversized_or_invalid_scan_id(
    client: TestClient, auth_headers: dict[str, str], scan_id: str
) -> None:
    assert client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers).status_code == 422
    big = f"/api/v1/scans/1/findings/{scan_id}/explain"
    assert client.get(big, headers=auth_headers).status_code == 422
    assert client.get(f"/dashboard/scans/{scan_id}").status_code == 422


def test_max_sqlite_id_is_404(client: TestClient, auth_headers: dict[str, str]) -> None:
    max_id = str(2**63 - 1)
    assert client.get(f"/api/v1/scans/{max_id}", headers=auth_headers).status_code == 404
    assert client.get(f"/dashboard/scans/{max_id}").status_code == 404


# --- Medium 7: file-count limit ---------------------------------------------------------------
def _files(count: int) -> list[tuple[str, tuple[str, bytes, str]]]:
    body = b'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
    return [("files", (f"f{i}.tf", body, "text/plain")) for i in range(count)]


@pytest.mark.parametrize("count", [21, 25, 100])
def test_too_many_files_is_422(
    client: TestClient, auth_headers: dict[str, str], count: int
) -> None:
    response = client.post("/api/v1/scans", headers=auth_headers, files=_files(count))
    assert response.status_code == 422
    assert response.json()["detail"] == "At most 20 files per scan"


def test_twenty_files_accepted(client: TestClient, auth_headers: dict[str, str]) -> None:
    response = client.post("/api/v1/scans", headers=auth_headers, files=_files(20))
    assert response.status_code == 201


def test_dashboard_too_many_files_shows_error(client: TestClient) -> None:
    response = client.post("/dashboard/upload", data={"api_key": "test-key"}, files=_files(25))
    assert response.status_code == 400
    assert "At most 20 files per scan" in response.text
