"""ScanService uses the injected ExplainProvider (wired in main.py)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from guardrail_auditor.explain import FindingLike
from guardrail_auditor.repositories import Database
from guardrail_auditor.services import ScanService, UploadedFile


class FakeProvider:
    name = "fake"

    def explain(self, finding: FindingLike) -> str:
        return f"fake explanation for {finding.rule_id}"


def test_service_uses_injected_provider(tmp_path: Path) -> None:
    database = Database(f"sqlite:///{tmp_path / 'inject.db'}")
    try:
        with database.scan_repository() as repository:
            service = ScanService(repository, ("Owner",), FakeProvider())
            source = 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
            scan = service.run_scan(None, [UploadedFile("b.tf", source)])
            explanation = service.explain_finding(scan.id, scan.findings[0].id)
            assert explanation is not None
            assert explanation.provider == "fake"
            assert explanation.explanation.startswith("fake explanation for ")
            assert service.explain_finding(scan.id, 999999) is None
    finally:
        database.dispose()


def test_api_default_provider_is_template(client: TestClient, auth_headers: dict[str, str]) -> None:
    files = [("files", ("b.tf", b'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'))]
    created = client.post("/api/v1/scans", headers=auth_headers, files=files).json()
    finding = created["findings"][0]
    response = client.get(
        f"/api/v1/scans/{created['id']}/findings/{finding['id']}/explain", headers=auth_headers
    )
    assert response.status_code == 200
    assert response.json()["provider"] == "template"
