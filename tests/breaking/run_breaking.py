"""Adversarial ("breaking") checks for the Guardrail Auditor.

Run from the repo root:

    .venv/bin/python tests/breaking/run_breaking.py

Each case states what a robust system should do. A case is recorded as:
  PASS     - behaved as expected
  FAIL     - bug found (wrong result, crash, hang, leak...)
  NOTE     - known limitation or design choice worth knowing, not counted as a bug
Every scan runs through the FastAPI TestClient against its own temporary SQLite file in a temp
directory, so a developer's local server and database are never touched. Slow / memory-heavy
inputs run in a subprocess with a timeout.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INPUTS = HERE / "inputs"
sys.path.insert(0, str(ROOT / "src"))

RESULTS: list[dict[str, Any]] = []


def record(
    cid: str, area: str, desc: str, expected: str, observed: str, status: str, severity: str = ""
) -> None:
    RESULTS.append(
        {
            "id": cid,
            "area": area,
            "test": desc,
            "expected": expected,
            "observed": observed,
            "status": status,
            "severity": severity,
        }
    )
    print(f"[{status:4}] {cid} {desc} -> {observed}")


_DB_DIR = tempfile.mkdtemp(prefix="ga-breaking-db-")
_DB_COUNTER = [0]


def make_client(api_key: str | None = "k", rate: int = 100000):
    from fastapi.testclient import TestClient

    from guardrail_auditor.config import Settings
    from guardrail_auditor.main import create_app

    _DB_COUNTER[0] += 1
    db_url = f"sqlite:///{_DB_DIR}/db{_DB_COUNTER[0]}.db"
    settings = Settings(
        database_url=db_url, api_key=api_key, rate_limit_per_minute=rate, seed_demo=False
    )
    return TestClient(create_app(settings), raise_server_exceptions=False)


H = {"X-API-Key": "k"}


def scan_text(client, filename: str, content: str | bytes):
    if isinstance(content, str):
        content = content.encode("utf-8")
    return client.post(
        "/api/v1/scans",
        headers=H,
        files=[("files", (filename, content, "application/octet-stream"))],
    )


def read(name: str) -> str:
    return (INPUTS / name).read_text(encoding="utf-8")


def rules_of(resp) -> set[str]:
    try:
        return {f["rule_id"] for f in resp.json().get("findings", [])}
    except Exception:
        return set()


def summarise(resp) -> str:
    try:
        body = resp.json()
    except Exception:
        return f"HTTP {resp.status_code}, non-JSON body: {resp.text[:120]!r}"
    if resp.status_code != 201:
        return f"HTTP {resp.status_code}: {json.dumps(body)[:220]}"
    ids = sorted(rules_of(resp))
    return (
        f"HTTP 201, resources={body['resource_count']}, findings={body['finding_count']}, "
        f"score={body['risk_score']}/{body['grade']}, rules={ids}, errors={body['errors']}"
    )


def expect_rule(cid, area, desc, filename, content, rule, severity):
    client = make_client()
    resp = scan_text(client, filename, content)
    ok = resp.status_code == 201 and rule in rules_of(resp)
    record(
        cid,
        area,
        desc,
        f"{rule} is reported",
        summarise(resp),
        "PASS" if ok else "FAIL",
        "" if ok else severity,
    )


def expect_status(cid, area, desc, resp, allowed, severity="Medium"):
    ok = resp.status_code in allowed
    ctype = resp.headers.get("content-type", "")
    observed = (
        summarise(resp)
        if ctype.startswith("application/json")
        else f"HTTP {resp.status_code}, content-type={ctype}"
    )
    record(
        cid,
        area,
        desc,
        f"HTTP in {sorted(allowed)}",
        observed,
        "PASS" if ok else "FAIL",
        "" if ok else severity,
    )


def worker(path: str, filename: str) -> None:
    """Scan one file in-process and print a JSON summary (used with a timeout)."""
    import resource as res

    client = make_client()
    start = time.perf_counter()
    resp = scan_text(client, filename, Path(path).read_bytes())
    rss = res.getrusage(res.RUSAGE_SELF).ru_maxrss
    rss_mb = rss / (1024 * 1024) if sys.platform == "darwin" else rss / 1024
    print(
        json.dumps(
            {
                "summary": summarise(resp),
                "status": resp.status_code,
                "seconds": round(time.perf_counter() - start, 2),
                "max_rss_mb": round(rss_mb),
            }
        )
    )


def run_with_timeout(path: Path, filename: str, timeout: float) -> dict[str, Any]:
    try:
        proc = subprocess.run(  # noqa: S603
            [sys.executable, __file__, "--worker", str(path), filename],
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=ROOT,
        )
    except subprocess.TimeoutExpired:
        return {"timeout": True}
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("{")]
    if not lines:
        return {"crash": True, "stderr": proc.stderr[-400:], "code": proc.returncode}
    return json.loads(lines[-1])


def wsum(w: dict[str, Any]) -> str:
    return "timed out" if w.get("timeout") else json.dumps(w)[:300]


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="ga-breaking-")
    os.chdir(tmp)
    client = make_client()
    insecure = (ROOT / "samples/insecure.tf").read_text()

    expect_status(
        "M01",
        "input",
        "empty .tf file",
        scan_text(client, "empty.tf", read("empty.tf")),
        {201, 422},
    )
    r = scan_text(client, "comments_only.tf", read("comments_only.tf"))
    record(
        "M02",
        "input",
        "comments-only .tf",
        "201 with 0 resources",
        summarise(r),
        "PASS" if r.status_code == 201 and r.json().get("resource_count") == 0 else "FAIL",
    )
    expect_status(
        "M03",
        "input",
        "truncated Terraform (unclosed block)",
        scan_text(client, "truncated.tf", read("truncated.tf")),
        {422},
    )
    expect_status(
        "M04",
        "input",
        "malformed CloudFormation YAML",
        scan_text(client, "malformed_cfn.yaml", read("malformed_cfn.yaml")),
        {422},
    )
    expect_status(
        "M05",
        "input",
        "truncated CloudFormation JSON",
        scan_text(client, "truncated_cfn.json", read("truncated_cfn.json")),
        {422},
    )
    expect_status(
        "M06",
        "input",
        "wrong extension (.txt) holding Terraform",
        scan_text(client, "wrong_extension.txt", read("wrong_extension.txt")),
        {422},
    )
    expect_status(
        "M07",
        "input",
        "file without extension",
        scan_text(client, "no_extension", read("no_extension")),
        {422},
    )
    r = scan_text(client, "terraform_json.tf.json", read("terraform_json.tf.json"))
    record(
        "M08",
        "input",
        "Terraform JSON syntax (main.tf.json) with public-read bucket",
        "parsed as Terraform, GA-S3-001 reported",
        summarise(r),
        "PASS" if "GA-S3-001" in rules_of(r) else "FAIL",
        "Low",
    )
    r = scan_text(client, "INSECURE.TF", insecure)
    record(
        "M09",
        "input",
        "uppercase extension .TF",
        "accepted like .tf",
        summarise(r),
        "PASS" if r.status_code == 201 else "FAIL",
        "Low",
    )
    r = scan_text(client, "binary.tf", b"\x00\x01\x02\xff\xfe\x89PNG\r\n\x1a\n" * 20)
    expect_status("M10", "input", "binary content named .tf", r, {422})
    latin = 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n  # caf\xe9\n}\n'
    expect_status(
        "M11",
        "input",
        "non-UTF-8 (latin-1) bytes in a .tf file",
        scan_text(client, "latin1.tf", latin.encode("latin-1")),
        {422},
    )
    r = client.post(
        "/api/v1/scans",
        headers=H,
        files=[
            ("files", ("empty.tf", b"", "text/plain")),
            ("files", ("truncated.tf", read("truncated.tf"), "text/plain")),
        ],
    )
    expect_status("M12", "input", "batch where every file is empty or unparseable", r, {201, 422})
    r = client.post(
        "/api/v1/scans", headers=H, json={"files": [{"filename": "a.tf", "content": 123}]}
    )
    expect_status("M13", "input", "JSON body with non-string content", r, {422})
    r = client.post(
        "/api/v1/scans",
        headers=H,
        json={
            "files": [{"filename": "../../etc/passwd.tf", "content": read("wrong_extension.txt")}]
        },
    )
    stored = r.json().get("files", [{}])[0].get("filename") if r.status_code == 201 else None
    created = [p.name for p in Path(tmp).rglob("*") if p.is_file()]
    record(
        "M14",
        "input",
        "path traversal in uploaded filename",
        "treated as a label only; nothing written to disk",
        f"{summarise(r)}; stored filename={stored!r}; files created in temp cwd={created}",
        "PASS" if r.status_code == 201 and not any("passwd" in n for n in created) else "FAIL",
    )
    r = client.post(
        "/api/v1/scans",
        headers=H,
        files=[
            ("files", ("<script>alert(1)</script>.tf", read("wrong_extension.txt"), "text/plain"))
        ],
    )
    sid = r.json().get("id") if r.status_code == 201 else None
    page = client.get(f"/dashboard/scans/{sid}").text if sid else ""
    leaked = "<script>alert(1)</script>" in page
    record(
        "M15",
        "dashboard",
        "XSS payload in uploaded filename rendered on dashboard",
        "escaped in HTML",
        f"HTTP {r.status_code}; raw script tag present: {leaked}",
        "FAIL" if leaked else "PASS",
        "Medium",
    )
    expect_status(
        "M16",
        "api",
        "unsupported Content-Type (application/xml)",
        client.post(
            "/api/v1/scans", headers={**H, "Content-Type": "application/xml"}, content=b"<x/>"
        ),
        {415},
    )
    expect_status(
        "M17",
        "api",
        "POST with no Content-Type and empty body",
        client.post("/api/v1/scans", headers=H, content=b""),
        {415, 422},
    )
    expect_status(
        "M18",
        "api",
        "JSON body is an array",
        client.post("/api/v1/scans", headers=H, json=["not", "an", "object"]),
        {422},
    )
    expect_status(
        "M19",
        "api",
        "file just over the 1 MB limit (multipart)",
        scan_text(client, "big.tf", "# " + "a" * 1_000_001),
        {413},
    )
    many = [
        ("files", (f"f{i}.tf", b'resource "aws_vpc" "v" {}\n', "text/plain")) for i in range(25)
    ]
    expect_status(
        "M20",
        "api",
        "25 files in one upload (limit 20)",
        client.post("/api/v1/scans", headers=H, files=many),
        {422, 413},
    )
    expect_status(
        "M21",
        "api",
        "NUL byte in filename",
        client.post(
            "/api/v1/scans", headers=H, files=[("files", ("nul\x00.tf", b"", "text/plain"))]
        ),
        {201, 400, 422},
    )

    w = run_with_timeout(INPUTS / "cfn_deep_nesting.yaml", "cfn_deep_nesting.yaml", 20)
    ok = not w.get("timeout") and not w.get("crash") and w.get("status") in (201, 422, 500)
    if w.get("status") == 500:
        ok = False
    record(
        "M22",
        "input",
        "CloudFormation YAML nested 3000 levels deep",
        "clean 4xx (or 201), no 500, crash or hang",
        wsum(w),
        "PASS" if ok else "FAIL",
        "" if ok else "Medium",
    )
    bomb = INPUTS / "cfn_alias_bomb.yaml"
    w = run_with_timeout(bomb, "cfn_alias_bomb.yaml", 20)
    ok = (
        not w.get("timeout")
        and not w.get("crash")
        and w.get("seconds", 99) < 5
        and w.get("max_rss_mb", 0) < 1000
        and w.get("status") != 500
    )
    record(
        "M23",
        "input",
        f"YAML alias expansion bomb ({bomb.stat().st_size} bytes, 7 levels x 9)",
        "handled quickly with bounded memory",
        wsum(w),
        "PASS" if ok else "FAIL",
        "" if ok else "Medium",
    )
    huge = Path(tmp) / "huge.tf"
    with huge.open("w") as fh:
        fh.write('resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n')
        fh.write("# padding\n" * 120_000)
    w = run_with_timeout(huge, "huge.tf", 30)
    ok = not w.get("timeout") and w.get("status") == 413
    record(
        "M24",
        "input",
        "1.2 MB .tf file (over 1 MB limit)",
        "413 without heavy work",
        wsum(w),
        "PASS" if ok else "FAIL",
        "" if ok else "Low",
    )
    near = Path(tmp) / "near.tf"
    block = (
        'resource "aws_security_group" "sg%d" {\n  ingress {\n    from_port = 22\n'
        '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    )
    i = 0
    with near.open("w") as fh:
        while near.stat().st_size < 950_000:
            fh.write(block % i)
            i += 1
    w = run_with_timeout(near, "near.tf", 60)
    ok = not w.get("timeout") and w.get("status") == 201 and w.get("seconds", 99) < 10
    record(
        "M25",
        "input",
        f"~950 KB .tf with {i} open-SSH security groups (just under limit)",
        "201 within a few seconds",
        wsum(w),
        "PASS" if ok else "FAIL",
        "" if ok else "Medium",
    )

    expect_status(
        "C01",
        "cloudformation",
        "Parameters-only template (no Resources)",
        scan_text(client, "cfn_parameters_only.yaml", read("cfn_parameters_only.yaml")),
        {422},
    )
    expect_status(
        "C02",
        "cloudformation",
        "Resources is a list, not a map",
        scan_text(client, "cfn_resources_not_map.yaml", read("cfn_resources_not_map.yaml")),
        {422},
    )
    expect_rule(
        "C03",
        "cloudformation",
        "YAML anchors/aliases reuse an open SSH ingress",
        "cfn_yaml_anchors_aliases.yaml",
        read("cfn_yaml_anchors_aliases.yaml"),
        "GA-NET-001",
        "Medium",
    )
    r = scan_text(client, "cfn_shorthand_getatt_sub.yaml", read("cfn_shorthand_getatt_sub.yaml"))
    record(
        "C04",
        "cloudformation",
        "SSH/public ACL hidden behind !Ref and !Sub parameters",
        "cannot be resolved statically; ideally reported as unknown, not silently clean",
        summarise(r),
        "NOTE",
        "Low",
    )
    r = scan_text(client, "cfn_fn_if_condition.yaml", read("cfn_fn_if_condition.yaml"))
    record(
        "C05",
        "cloudformation",
        "open SSH / public ACL inside Fn::If branches",
        "worst-case branch evaluated or reported as unknown",
        summarise(r),
        "NOTE" if "GA-NET-001" not in rules_of(r) else "PASS",
        "Medium",
    )
    r = scan_text(client, "cfn_long_form_intrinsics.json", read("cfn_long_form_intrinsics.json"))
    record(
        "C06",
        "cloudformation",
        "JSON template with long-form Fn::If / Fn::Sub",
        "worst-case branch evaluated or reported as unknown",
        summarise(r),
        "NOTE" if not ({"GA-NET-001", "GA-S3-001"} & rules_of(r)) else "PASS",
        "Medium",
    )
    cfn_json = json.dumps(
        {
            "Resources": {
                "SG": {
                    "Type": "AWS::EC2::SecurityGroup",
                    "Properties": {
                        "SecurityGroupIngress": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "CidrIp": "0.0.0.0/0",
                            }
                        ]
                    },
                }
            }
        }
    )
    expect_rule(
        "C07",
        "cloudformation",
        "CloudFormation JSON saved as .template",
        "stack.template",
        cfn_json,
        "GA-NET-001",
        "Low",
    )
    expect_rule(
        "C08",
        "cloudformation",
        "CloudFormation YAML saved as .yml",
        "stack.yml",
        read("bypass_cfn_separate_ingress.yaml"),
        "GA-NET-001",
        "Low",
    )

    r = scan_text(client, "tf_variable_hidden_values.tf", read("tf_variable_hidden_values.tf"))
    record(
        "T01",
        "terraform",
        "open SSH CIDR, public ACL, public RDS hidden behind variables",
        "values from variables cannot be resolved statically; ideally flagged as unknown",
        summarise(r),
        "NOTE",
        "Medium",
    )
    r = scan_text(client, "tf_dynamic_ingress_block.tf", read("tf_dynamic_ingress_block.tf"))
    record(
        "T02",
        "terraform",
        'dynamic "ingress" block opening 22 and 3389 to 0.0.0.0/0',
        "GA-NET-001 reported",
        summarise(r),
        "PASS" if "GA-NET-001" in rules_of(r) else "FAIL",
        "High",
    )
    r = scan_text(client, "tf_module_call.tf", read("tf_module_call.tf"))
    record(
        "T03",
        "terraform",
        "resources created through module blocks",
        "module contents live in other files; a directory scan should include them",
        summarise(r),
        "NOTE",
        "Low",
    )
    expect_rule(
        "T04",
        "terraform",
        "for_each security groups with open SSH",
        "tf_count_foreach.tf",
        read("tf_count_foreach.tf"),
        "GA-NET-001",
        "Medium",
    )
    expect_rule(
        "T05",
        "terraform",
        "count resource with public-read ACL",
        "tf_count_foreach.tf",
        read("tf_count_foreach.tf"),
        "GA-S3-001",
        "Medium",
    )
    expect_rule(
        "T06",
        "terraform",
        "heredoc IAM policy with Action/Resource * and comments",
        "tf_heredoc_and_comments.tf",
        read("tf_heredoc_and_comments.tf"),
        "GA-IAM-001",
        "High",
    )
    expect_rule(
        "T07",
        "terraform",
        "public-read bucket after comments",
        "tf_heredoc_and_comments.tf",
        read("tf_heredoc_and_comments.tf"),
        "GA-S3-001",
        "Medium",
    )
    up = read("tf_uppercase_whitespace.tf")
    expect_rule(
        "T08",
        "terraform",
        'ACL "Public-Read" (wrong case)',
        "tf_uppercase_whitespace.tf",
        up,
        "GA-S3-001",
        "Low",
    )
    expect_rule(
        "T09",
        "terraform",
        'SSH open with string ports "22" and CIDR " 0.0.0.0/0 "',
        "tf_uppercase_whitespace.tf",
        up,
        "GA-NET-001",
        "Medium",
    )
    expect_rule(
        "T10",
        "terraform",
        'publicly_accessible = "TRUE" (string)',
        "tf_uppercase_whitespace.tf",
        up,
        "GA-DATA-002",
        "Low",
    )

    expect_rule(
        "B01",
        "bypass",
        'S3 bucket policy Principal = "*"',
        "bypass_s3_policy_principal_star.tf",
        read("bypass_s3_policy_principal_star.tf"),
        "GA-S3-001",
        "Critical",
    )
    expect_rule(
        "B02",
        "bypass",
        'CloudFormation bucket policy Principal: {AWS: "*"}',
        "bypass_s3_policy_inline_principal_star.yaml",
        read("bypass_s3_policy_inline_principal_star.yaml"),
        "GA-S3-001",
        "Critical",
    )
    expect_rule(
        "B03",
        "bypass",
        "Public Access Block partially disabled (policy flags false)",
        "bypass_s3_pab_partial.tf",
        read("bypass_s3_pab_partial.tf"),
        "GA-S3-001",
        "High",
    )
    expect_rule(
        "B04",
        "bypass",
        "aws_s3_bucket_acl granting READ to the AllUsers group",
        "bypass_s3_acl_grant_public.tf",
        read("bypass_s3_acl_grant_public.tf"),
        "GA-S3-001",
        "High",
    )
    expect_rule(
        "B05",
        "bypass",
        "CloudFormation AccessControl: PublicReadWrite",
        "bypass_s3_cfn_access_control_public_read_write.yaml",
        read("bypass_s3_cfn_access_control_public_read_write.yaml"),
        "GA-S3-001",
        "High",
    )
    expect_rule(
        "B06",
        "bypass",
        "SSH open to IPv6 ::/0",
        "bypass_sg_ipv6_ssh.tf",
        read("bypass_sg_ipv6_ssh.tf"),
        "GA-NET-001",
        "Critical",
    )
    pr = read("bypass_sg_port_range_includes_22.tf")
    expect_rule(
        "B07",
        "bypass",
        "port ranges 0-65535 and 20-25 open to 0.0.0.0/0 include SSH",
        "bypass_sg_port_range_includes_22.tf",
        pr,
        "GA-NET-001",
        "High",
    )
    r = scan_text(client, "bypass_sg_port_range_includes_22.tf", pr)
    record(
        "B08",
        "bypass",
        "TCP 0-65535 open to 0.0.0.0/0 (all ports, protocol tcp not -1)",
        "GA-NET-002 'all ports open' reported",
        summarise(r),
        "PASS" if "GA-NET-002" in rules_of(r) else "FAIL",
        "High",
    )
    pa = read("bypass_sg_protocol_all.tf")
    expect_rule(
        "B09",
        "bypass",
        'protocol "-1" (all traffic) from 0.0.0.0/0 includes SSH',
        "bypass_sg_protocol_all.tf",
        pa,
        "GA-NET-001",
        "High",
    )
    r = scan_text(client, "bypass_sg_protocol_all.tf", pa)
    record(
        "B10",
        "bypass",
        'protocol "-1" from 0.0.0.0/0 reported as all ports open',
        "GA-NET-002 reported",
        summarise(r),
        "PASS" if "GA-NET-002" in rules_of(r) else "FAIL",
        "High",
    )
    expect_rule(
        "B11",
        "bypass",
        "open SSH in aws_security_group_rule and ingress_rule (::/0)",
        "bypass_sg_separate_rule_resources.tf",
        read("bypass_sg_separate_rule_resources.tf"),
        "GA-NET-001",
        "Critical",
    )
    expect_rule(
        "B12",
        "bypass",
        "CloudFormation AWS::EC2::SecurityGroupIngress with CidrIpv6 ::/0 on 22",
        "bypass_cfn_separate_ingress.yaml",
        read("bypass_cfn_separate_ingress.yaml"),
        "GA-NET-001",
        "Critical",
    )
    r = scan_text(
        client,
        "bypass_sg_prefix_list_or_missing_cidr.tf",
        read("bypass_sg_prefix_list_or_missing_cidr.tf"),
    )
    record(
        "B13",
        "bypass",
        "SSH ingress that only references a prefix list",
        "prefix list contents unknown; no crash",
        summarise(r),
        "PASS" if r.status_code == 201 else "FAIL",
    )
    r = scan_text(
        client, "bypass_secret_base64_or_indirect.tf", read("bypass_secret_base64_or_indirect.tf")
    )
    record(
        "B14",
        "bypass",
        "secret hidden via base64decode() and inside user_data heredoc",
        "GA-SEC-001 reported (heuristic)",
        summarise(r),
        "PASS" if "GA-SEC-001" in rules_of(r) else "NOTE",
        "Low",
    )

    def xss_case(cid, desc, filename, content, needle):
        resp = scan_text(client, filename, content)
        scan_id = resp.json().get("id") if resp.status_code == 201 else None
        html = client.get(f"/dashboard/scans/{scan_id}").text if scan_id else ""
        found = needle in html
        record(
            cid,
            "dashboard",
            desc,
            "escaped in HTML",
            f"{summarise(resp)}; raw payload in page: {found}",
            "FAIL" if found else "PASS",
            "Medium",
        )

    xss_case(
        "B15",
        "XSS payload in a resource attribute shown in findings",
        "xss.tf",
        'resource "aws_s3_bucket" "b" {\n  acl = "public-read<img src=x onerror=alert(1)>"\n}\n',
        "<img src=x onerror=alert(1)>",
    )
    xss_case(
        "B16",
        "XSS payload in a resource name",
        "xss2.tf",
        'resource "aws_s3_bucket" "<svg/onload=alert(2)>" {\n  acl = "public-read"\n}\n',
        "<svg/onload=alert(2)>",
    )

    keyed = make_client(api_key="secret")
    expect_status(
        "A01",
        "api",
        "GET /api/v1/scans without key (key configured)",
        keyed.get("/api/v1/scans"),
        {401},
    )
    expect_status(
        "A02",
        "api",
        "GET /api/v1/rules with wrong key",
        keyed.get("/api/v1/rules", headers={"X-API-Key": "nope"}),
        {401},
    )
    expect_status(
        "A03",
        "api",
        "key passed as query parameter instead of header",
        keyed.get("/api/v1/rules?api_key=secret"),
        {401},
    )
    expect_status(
        "A04",
        "api",
        "dashboard upload with wrong key while key configured",
        keyed.post(
            "/dashboard/upload",
            data={"api_key": "nope"},
            files=[("files", ("a.tf", b"", "text/plain"))],
        ),
        {400},
    )
    r = keyed.get("/dashboard")
    record(
        "A05",
        "api",
        "GET /dashboard without key while key configured",
        "design choice: dashboard is a local read-only UI (documented in README)",
        f"HTTP {r.status_code}",
        "NOTE",
    )
    for cid, bad in [
        ("A06", "abc"),
        ("A07", "-1"),
        ("A08", "1%20OR%201=1"),
        ("A09", "1;DROP%20TABLE%20scans"),
        ("A10", "99999999999999999999999"),
        ("A11", "1.5"),
    ]:
        expect_status(
            cid,
            "api",
            f"GET /api/v1/scans/{bad}",
            client.get(f"/api/v1/scans/{bad}", headers=H),
            {404, 422},
        )
    expect_status(
        "A12", "api", "GET /api/v1/scans/0", client.get("/api/v1/scans/0", headers=H), {404, 422}
    )
    expect_status(
        "A13",
        "api",
        "GET /api/v1/scans?limit=-5",
        client.get("/api/v1/scans?limit=-5", headers=H),
        {422},
    )
    expect_status(
        "A14",
        "api",
        "GET /api/v1/scans?limit=100000",
        client.get("/api/v1/scans?limit=100000", headers=H),
        {422},
    )
    expect_status(
        "A15",
        "api",
        "GET /api/v1/scans?offset=abc",
        client.get("/api/v1/scans?offset=abc", headers=H),
        {422},
    )
    expect_status(
        "A16",
        "api",
        "GET /api/v1/scans after injection-ish ids (table intact)",
        client.get("/api/v1/scans", headers=H),
        {200},
    )
    expect_status(
        "A17",
        "api",
        "PUT /api/v1/scans (wrong method)",
        client.put("/api/v1/scans", headers=H),
        {405},
    )
    expect_status(
        "A18",
        "api",
        "DELETE /api/v1/scans/1 (wrong method)",
        client.delete("/api/v1/scans/1", headers=H),
        {405},
    )
    expect_status("A19", "api", "POST /health (wrong method)", client.post("/health"), {405})
    expect_status(
        "A20",
        "api",
        "GET explain for missing scan/finding",
        client.get("/api/v1/scans/1/findings/1/explain", headers=H),
        {404},
    )
    limited = make_client(rate=3)
    codes = [
        scan_text(limited, "a.tf", 'resource "aws_vpc" "v" {}\n').status_code for _ in range(5)
    ]
    record(
        "A21",
        "api",
        "5 scans with rate limit 3/min",
        "[201, 201, 201, 429, 429]",
        str(codes),
        "PASS" if codes == [201, 201, 201, 429, 429] else "FAIL",
        "Low",
    )
    spoof = [
        limited.post(
            "/api/v1/scans",
            headers={**H, "X-Forwarded-For": f"10.0.0.{i}"},
            files=[("files", ("a.tf", b"", "text/plain"))],
        ).status_code
        for i in range(3)
    ]
    record(
        "A22",
        "api",
        "rate limit after rotating X-Forwarded-For",
        "still limited (header not trusted)",
        str(spoof),
        "PASS" if all(c == 429 for c in spoof) else "NOTE",
        "Low",
    )
    r = client.get("/api/v1/scans/%2e%2e/%2e%2e/health", headers=H)
    record(
        "A23",
        "api",
        "path traversal segments in URL",
        "404",
        f"HTTP {r.status_code}",
        "PASS" if r.status_code in (404, 422) else "FAIL",
        "Low",
    )

    expect_status(
        "D01",
        "dashboard",
        "GET /dashboard/scans/999999",
        client.get("/dashboard/scans/999999"),
        {404},
    )
    expect_status(
        "D02",
        "dashboard",
        "GET /dashboard/scans/abc",
        client.get("/dashboard/scans/abc"),
        {404, 422},
    )
    expect_status(
        "D03", "dashboard", "GET /dashboard/scans/-1", client.get("/dashboard/scans/-1"), {404, 422}
    )
    expect_status(
        "D04",
        "dashboard",
        "dashboard upload with no file",
        client.post("/dashboard/upload", data={"api_key": ""}),
        {400, 422},
    )
    expect_status(
        "D05",
        "dashboard",
        "GET on the POST-only upload route",
        client.get("/dashboard/upload"),
        {405},
    )
    r = client.get("/", follow_redirects=False)
    record(
        "D06",
        "dashboard",
        "GET / redirects to dashboard",
        "redirect",
        f"HTTP {r.status_code} -> {r.headers.get('location')}",
        "PASS" if r.status_code in (302, 307) else "FAIL",
    )

    from guardrail_auditor.rules import Severity
    from guardrail_auditor.rules.registry import Finding
    from guardrail_auditor.scoring import score_findings, score_from_points

    def finding(sev):
        return Finding("R", "t", sev, "x", "y", "z", 1, "m", "r", ())

    seq = [score_from_points(p) for p in range(0, 500)]
    mono = seq == sorted(seq)
    record(
        "S01",
        "scoring",
        "score bounded 0..100 and monotonic for 0..499 points",
        "monotonic, within bounds",
        f"min={min(seq)} max={max(seq)} monotonic={mono}",
        "PASS" if min(seq) == 0 and max(seq) == 100 and mono else "FAIL",
    )
    rs = score_findings([finding(Severity.CRITICAL)])
    record(
        "S02",
        "scoring",
        "single CRITICAL finding",
        "grade D or worse",
        f"score={rs.score} grade={rs.grade}",
        "PASS" if rs.grade in ("D", "F") else "FAIL",
        "Medium",
    )
    rs = score_findings([finding(Severity.LOW)] * 11)
    record(
        "S03",
        "scoring",
        "11 LOW findings (11 points)",
        "grade B",
        f"score={rs.score} grade={rs.grade}",
        "PASS" if rs.grade == "B" else "NOTE",
    )
    rs = score_findings([finding(Severity.CRITICAL)] * 500)
    record(
        "S04",
        "scoring",
        "500 CRITICAL findings",
        "score 100, grade F",
        f"score={rs.score} grade={rs.grade}",
        "PASS" if rs.score == 100 and rs.grade == "F" else "FAIL",
    )
    r = scan_text(client, "secure.tf", (ROOT / "samples/secure.tf").read_text())
    record(
        "S05",
        "scoring",
        "secure sample end to end",
        "0 / A",
        f"{r.json().get('risk_score')} / {r.json().get('grade')}",
        "PASS" if r.json().get("risk_score") == 0 else "FAIL",
    )

    os.chdir(ROOT)
    write_results()


def write_results() -> None:
    counts = {s: sum(1 for r in RESULTS if r["status"] == s) for s in ("PASS", "FAIL", "NOTE")}
    out = [
        "# Breaking-test results",
        "",
        "Generated by "
        + chr(96)
        + "tests/breaking/run_breaking.py"
        + chr(96)
        + ". PASS = behaved as expected, FAIL = bug found, NOTE = limitation / design choice.",
        "",
        f"Totals: {len(RESULTS)} checks, {counts['PASS']} PASS, {counts['FAIL']} FAIL, "
        f"{counts['NOTE']} NOTE.",
        "",
        "| ID | Area | Test | Expected | Observed | Result | Severity |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in RESULTS:
        cells = [
            r["id"],
            r["area"],
            r["test"],
            r["expected"],
            r["observed"],
            r["status"],
            r["severity"],
        ]
        out.append(
            "| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in cells) + " |"
        )
    (HERE / "RESULTS.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    (HERE / "results.json").write_text(json.dumps(RESULTS, indent=2), encoding="utf-8")
    print(f"\nTotals: {counts}")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        worker(sys.argv[2], sys.argv[3])
    else:
        main()
