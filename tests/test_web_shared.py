"""Shared web layer: dashboard and API use the same upload handling and rate-limit budget."""

from __future__ import annotations

import ast
from pathlib import Path

from fastapi.testclient import TestClient

from guardrail_auditor import dashboard
from tests.conftest import SAMPLES
from tests.test_architecture import PACKAGE, _files, imported_modules

TF = b'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'


def _dash_upload(client: TestClient, key: str = "test-key", body: bytes = TF) -> int:
    response = client.post(
        "/dashboard/upload",
        data={"api_key": key},
        files=[("files", ("b.tf", body, "text/plain"))],
        follow_redirects=False,
    )
    return response.status_code


def _api_scan(client: TestClient) -> int:
    return client.post(
        "/api/v1/scans", headers={"X-API-Key": "test-key"}, files=[("files", ("b.tf", TF))]
    ).status_code


def test_dashboard_does_not_import_api_package() -> None:
    offenders = [
        str(path)
        for path in _files(("dashboard",))
        for module in imported_modules(path.read_text(encoding="utf-8"))
        if module == "guardrail_auditor.api" or module.startswith("guardrail_auditor.api.")
    ]
    assert offenders == []
    assert Path(dashboard.__file__ or "").parent == PACKAGE / "dashboard"


def test_dashboard_upload_is_rate_limited(client: TestClient) -> None:
    client.app.state.rate_limiter.limit = 2  # type: ignore[attr-defined]
    codes = [_dash_upload(client) for _ in range(3)]
    assert codes == [303, 303, 429]
    response = client.post(
        "/dashboard/upload",
        data={"api_key": "test-key"},
        files=[("files", ("b.tf", TF))],
        follow_redirects=False,
    )
    assert response.status_code == 429
    assert "Rate limit exceeded" in response.text
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["retry-after"] == "60"


def test_api_and_dashboard_share_one_rate_limit_budget(client: TestClient) -> None:
    client.app.state.rate_limiter.limit = 2  # type: ignore[attr-defined]
    assert _api_scan(client) == 201
    assert _dash_upload(client) == 303
    # the budget is used up by one API scan and one dashboard upload
    assert _dash_upload(client) == 429
    assert _api_scan(client) == 429


def test_dashboard_uploads_do_not_bypass_api_limit(client: TestClient) -> None:
    client.app.state.rate_limiter.limit = 2  # type: ignore[attr-defined]
    assert [_dash_upload(client) for _ in range(2)] == [303, 303]
    assert _api_scan(client) == 429


def test_rate_limited_dashboard_upload_is_not_stored(client: TestClient) -> None:
    client.app.state.rate_limiter.limit = 1  # type: ignore[attr-defined]
    assert _dash_upload(client) == 303
    assert _dash_upload(client) == 429
    client.app.state.rate_limiter.limit = 0  # type: ignore[attr-defined]
    scans = client.get("/api/v1/scans", headers={"X-API-Key": "test-key"}).json()
    assert len(scans) == 1


def test_shared_upload_rules_keep_each_entry_points_behaviour(client: TestClient) -> None:
    # too many files: API 422, dashboard 400 page, same message
    many = [("files", (f"f{i}.tf", TF, "text/plain")) for i in range(25)]
    api = client.post("/api/v1/scans", headers={"X-API-Key": "test-key"}, files=many)
    assert api.status_code == 422 and api.json()["detail"] == "At most 20 files per scan"
    dash = client.post("/dashboard/upload", data={"api_key": "test-key"}, files=many)
    assert dash.status_code == 400 and "At most 20 files per scan" in dash.text

    # oversized file: API 413, dashboard 400 page
    big = b"#" * 1_000_001
    api = client.post(
        "/api/v1/scans", headers={"X-API-Key": "test-key"}, files=[("files", ("big.tf", big))]
    )
    assert api.status_code == 413
    dash = client.post(
        "/dashboard/upload", data={"api_key": "test-key"}, files=[("files", ("big.tf", big))]
    )
    assert dash.status_code == 400 and "big.tf is too large" in dash.text

    # invalid UTF-8: API rejects with 422, dashboard replaces the bytes and scans
    bad = b'resource "aws_s3_bucket" "b" {\n  # \xff\n}\n'
    api = client.post(
        "/api/v1/scans", headers={"X-API-Key": "test-key"}, files=[("files", ("bad.tf", bad))]
    )
    assert api.status_code == 422 and "bad.tf is not UTF-8 text" in api.json()["detail"]
    assert _dash_upload(client, body=bad) == 303


def test_shared_key_check_on_dashboard(client: TestClient, open_client: TestClient) -> None:
    assert _dash_upload(client, key="wrong") == 400
    assert _dash_upload(client, key="test-key") == 303
    # without GA_API_KEY the check is open, as for the API
    assert _dash_upload(open_client, key="") == 303
    assert SAMPLES.is_dir()


def test_ast_helper_sees_imports() -> None:
    assert "guardrail_auditor.api.deps" in imported_modules(
        "from guardrail_auditor.api import deps\n"
    )
    assert ast.parse("") is not None
