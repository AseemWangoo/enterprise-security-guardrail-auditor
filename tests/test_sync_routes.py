"""Upload routes are synchronous, so blocking scans run in FastAPI's thread pool."""

from __future__ import annotations

import inspect

from fastapi.testclient import TestClient

from guardrail_auditor.api import scans
from guardrail_auditor.dashboard import routes as dashboard

TF = b'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'


def test_upload_routes_are_not_coroutines() -> None:
    assert not inspect.iscoroutinefunction(scans.create_scan)
    assert not inspect.iscoroutinefunction(dashboard.dashboard_upload)


def test_body_errors_still_come_after_auth_and_rate_limit(client: TestClient) -> None:
    bad_json = {"content": "{not json", "headers": {"content-type": "application/json"}}
    # missing key -> 401 before the body is looked at
    assert client.post("/api/v1/scans", **bad_json).status_code == 401
    headers = {"X-API-Key": "test-key", "content-type": "application/json"}
    assert client.post("/api/v1/scans", content="{not json", headers=headers).status_code == 422
    ok = client.post(
        "/api/v1/scans", headers={"X-API-Key": "test-key"}, files=[("files", ("b.tf", TF))]
    )
    assert ok.status_code == 201
    client.app.state.rate_limiter.limit = 2  # type: ignore[attr-defined]
    # over the limit -> 429 even though the body is invalid JSON
    assert client.post("/api/v1/scans", content="{not json", headers=headers).status_code == 429


def test_dashboard_rate_limit_still_comes_before_form_errors(client: TestClient) -> None:
    client.app.state.rate_limiter.limit = 1  # type: ignore[attr-defined]
    files = [("files", (f"f{i}.tf", TF)) for i in range(25)]
    first = client.post("/dashboard/upload", data={"api_key": "test-key"}, files=files)
    assert first.status_code == 400  # too many files, counted against the limit
    second = client.post("/dashboard/upload", data={"api_key": "test-key"}, files=files)
    assert second.status_code == 429
