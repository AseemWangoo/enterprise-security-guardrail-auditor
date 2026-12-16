"""Regression tests for Entry 16: no mutation of parsed resources, explainer error boundary."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from guardrail_auditor.cli import main
from guardrail_auditor.explain import FindingLike
from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.repositories import Database
from guardrail_auditor.services import ScanService, UploadedFile, analyse_paths
from guardrail_auditor.web.deps import get_scan_service
from tests.conftest import SAMPLES

TF = 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'


# --- 1. analyse_paths -------------------------------------------------------------------------
def test_analyse_paths_reports_full_path(tmp_path: Path) -> None:
    sub = tmp_path / "nested"
    sub.mkdir()
    target = sub / "b.tf"
    target.write_text(TF, encoding="utf-8")
    analysis = analyse_paths([target])
    assert [r.source_file for r in analysis.resources] == [str(target)]
    assert analysis.findings
    assert {f.source_file for f in analysis.findings} == {str(target)}


def test_analyse_paths_does_not_mutate_parser_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "b.tf"
    target.write_text(TF, encoding="utf-8")
    handed_out: list[Resource] = []
    import guardrail_auditor.services.scans as scans_module

    real_parse = scans_module.parse_file

    def spy(filename: str, content: str) -> tuple[str, list[Resource]]:
        fmt, parsed = real_parse(filename, content)
        handed_out.extend(parsed)
        return fmt, parsed

    monkeypatch.setattr(scans_module, "parse_file", spy)
    analyse_paths([target])
    assert handed_out and all(r.source_file == "b.tf" for r in handed_out)


def test_resource_is_frozen() -> None:
    resource = Resource("aws_s3_bucket", "b", "b.tf", "terraform")
    with pytest.raises(AttributeError):
        resource.source_file = "other.tf"  # type: ignore[misc]


def test_cli_output_still_shows_paths(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(SAMPLES), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert {f["source_file"] for f in report["findings"]} == {
        str(SAMPLES / "insecure.tf"),
        str(SAMPLES / "insecure_cfn.yaml"),
    }


def test_cli_parse_error_still_names_bare_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "broken.tf"
    bad.write_text("resource {\n", encoding="utf-8")
    assert main(["scan", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "broken.tf: invalid Terraform" in err
    assert str(tmp_path) not in err


# --- 2. explainer error boundary --------------------------------------------------------------
class BrokenProvider:
    name = "broken"

    def explain(self, finding: FindingLike) -> str:
        raise RuntimeError("provider down")


def test_failing_provider_returns_fallback(tmp_path: Path) -> None:
    database = Database(f"sqlite:///{tmp_path / 'fallback.db'}")
    try:
        with database.scan_repository() as repository:
            service = ScanService(repository, ("Owner",), BrokenProvider())
            scan = service.run_scan(None, [UploadedFile("b.tf", TF)])
            finding = next(f for f in scan.findings if f.rule_id == "GA-S3-001")
            explanation = service.explain_finding(scan.id, finding.id)
            assert explanation is not None
            assert explanation.provider == "fallback"
            assert explanation.explanation == (
                f"CRITICAL risk on aws_s3_bucket.b: {finding.title}. "
                f"What we saw: {finding.message}. How to fix: {finding.remediation}"
            )
            assert service.explain_finding(scan.id, 999999) is None
    finally:
        database.dispose()


def test_api_failing_provider_is_200_fallback(db_url: str) -> None:
    from guardrail_auditor.config import Settings
    from guardrail_auditor.main import create_app

    settings = Settings(
        database_url=db_url,
        api_key="test-key",
        rate_limit_per_minute=1000,
        seed_demo=False,
        samples_dir=SAMPLES,
    )
    app = create_app(settings)
    original = app.state.scan_services

    import contextlib
    from collections.abc import Iterator

    @contextlib.contextmanager
    def broken_services() -> Iterator[ScanService]:
        with original() as service:
            service._explainer = BrokenProvider()
            yield service

    # Override the real dependency (web/deps.py) instead of patching app.state by hand.
    app.dependency_overrides[get_scan_service] = broken_services
    with TestClient(app) as client:
        headers = {"X-API-Key": "test-key"}
        created = client.post(
            "/api/v1/scans", headers=headers, files=[("files", ("b.tf", TF))]
        ).json()
        url = f"/api/v1/scans/{created['id']}/findings/{created['findings'][0]['id']}/explain"
        response = client.get(url, headers=headers)
        assert response.status_code == 200
        assert response.json()["provider"] == "fallback"
        assert "How to fix:" in response.json()["explanation"]
        missing = f"/api/v1/scans/{created['id']}/findings/999999/explain"
        assert client.get(missing, headers=headers).status_code == 404
    app.dependency_overrides.clear()
    assert app.dependency_overrides == {}


def test_working_provider_unchanged(client: TestClient, auth_headers: dict[str, str]) -> None:
    created = client.post(
        "/api/v1/scans", headers=auth_headers, files=[("files", ("b.tf", TF))]
    ).json()
    url = f"/api/v1/scans/{created['id']}/findings/{created['findings'][0]['id']}/explain"
    body = client.get(url, headers=auth_headers).json()
    assert body["provider"] == "template"
    assert body["explanation"].startswith("CRITICAL risk on aws_s3_bucket.b")
