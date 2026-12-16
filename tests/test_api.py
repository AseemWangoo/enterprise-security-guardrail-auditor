"""API tests (FastAPI TestClient, temp SQLite)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import SAMPLES


def _sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert "X-Request-ID" in response.headers


def test_openapi_docs(client: TestClient) -> None:
    schema = client.get("/openapi.json").json()
    assert "/api/v1/scans" in schema["paths"]


def test_api_requires_key(client: TestClient) -> None:
    assert client.get("/api/v1/rules").status_code == 401
    assert client.get("/api/v1/scans", headers={"X-API-Key": "wrong"}).status_code == 401


def test_open_mode_without_key(open_client: TestClient) -> None:
    assert open_client.get("/api/v1/rules").status_code == 200


def test_rules(client: TestClient, auth_headers: dict[str, str]) -> None:
    body = client.get("/api/v1/rules", headers=auth_headers).json()
    assert len(body) == 13
    assert body[0]["severity"] == "CRITICAL"
    one = client.get("/api/v1/rules/ga-net-001", headers=auth_headers)
    assert one.status_code == 200 and one.json()["id"] == "GA-NET-001"
    assert client.get("/api/v1/rules/GA-NOPE", headers=auth_headers).status_code == 404


def test_multipart_scan_of_insecure_terraform(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    response = client.post(
        "/api/v1/scans",
        headers=auth_headers,
        files=[("files", ("insecure.tf", _sample("insecure.tf"), "text/plain"))],
        data={"name": "tf demo"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["name"] == "tf demo"
    assert body["risk_score"] >= 90 and body["grade"] == "F"
    rule_ids = {f["rule_id"] for f in body["findings"]}
    assert {"GA-S3-001", "GA-NET-001"} <= rule_ids
    assert body["files"][0]["format"] == "terraform"


def test_json_scan_and_retrieval(client: TestClient, auth_headers: dict[str, str]) -> None:
    payload = {"files": [{"filename": "secure_cfn.yaml", "content": _sample("secure_cfn.yaml")}]}
    created = client.post("/api/v1/scans", headers=auth_headers, json=payload)
    assert created.status_code == 201
    scan = created.json()
    assert scan["risk_score"] == 0 and scan["grade"] == "A" and scan["findings"] == []

    listed = client.get("/api/v1/scans", headers=auth_headers).json()
    assert listed[0]["id"] == scan["id"]
    detail = client.get(f"/api/v1/scans/{scan['id']}", headers=auth_headers)
    assert detail.status_code == 200 and detail.json()["resource_count"] == 7
    assert client.get("/api/v1/scans/9999", headers=auth_headers).status_code == 404


def test_partial_parse_errors_are_reported(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    payload = {
        "files": [
            {"filename": "insecure.tf", "content": _sample("insecure.tf")},
            {"filename": "broken.tf", "content": "resource {"},
        ]
    }
    body = client.post("/api/v1/scans", headers=auth_headers, json=payload).json()
    assert len(body["errors"]) == 1 and "broken.tf" in body["errors"][0]
    assert body["finding_count"] > 0


def test_validation_errors(client: TestClient, auth_headers: dict[str, str]) -> None:
    post = client.post
    assert post("/api/v1/scans", headers=auth_headers, json={"files": []}).status_code == 422
    bad = {"files": [{"filename": "bad.tf", "content": "resource {"}]}
    response = post("/api/v1/scans", headers=auth_headers, json=bad)
    assert response.status_code == 422
    assert "No file could be parsed" in response.text
    txt = {"files": [{"filename": "notes.txt", "content": "hi"}]}
    assert post("/api/v1/scans", headers=auth_headers, json=txt).status_code == 422
    raw = post(
        "/api/v1/scans",
        headers={**auth_headers, "Content-Type": "application/json"},
        content=b"{not json",
    )
    assert raw.status_code == 422
    plain = post(
        "/api/v1/scans", headers={**auth_headers, "Content-Type": "text/plain"}, content=b"x"
    )
    assert plain.status_code == 415
    empty_multipart = post(
        "/api/v1/scans",
        headers=auth_headers,
        data={"name": "x"},
        files=[("other", ("a.tf", "", "text/plain"))],
    )
    assert empty_multipart.status_code == 422


def test_upload_size_limit(client: TestClient, auth_headers: dict[str, str]) -> None:
    big = "#" * 1_000_001
    response = client.post(
        "/api/v1/scans",
        headers=auth_headers,
        json={"files": [{"filename": "big.tf", "content": big}]},
    )
    assert response.status_code == 413
    response = client.post(
        "/api/v1/scans", headers=auth_headers, files=[("files", ("big.tf", big, "text/plain"))]
    )
    assert response.status_code == 413


def test_non_utf8_upload(client: TestClient, auth_headers: dict[str, str]) -> None:
    response = client.post(
        "/api/v1/scans",
        headers=auth_headers,
        files=[("files", ("bin.tf", b"\xff\xfe\x00", "application/octet-stream"))],
    )
    assert response.status_code == 422


def test_rate_limit(client: TestClient, auth_headers: dict[str, str]) -> None:
    client.app.state.rate_limiter.limit = 2  # type: ignore[attr-defined]
    payload = {"files": [{"filename": "secure.tf", "content": _sample("secure.tf")}]}
    codes = [
        client.post("/api/v1/scans", headers=auth_headers, json=payload).status_code
        for _ in range(3)
    ]
    assert codes == [201, 201, 429]


def test_explain_finding(client: TestClient, auth_headers: dict[str, str]) -> None:
    payload = {"files": [{"filename": "insecure.tf", "content": _sample("insecure.tf")}]}
    scan = client.post("/api/v1/scans", headers=auth_headers, json=payload).json()
    finding = scan["findings"][0]
    url = f"/api/v1/scans/{scan['id']}/findings/{finding['id']}/explain"
    body = client.get(url, headers=auth_headers).json()
    assert body["provider"] == "template" and "How to fix" in body["explanation"]
    missing = client.get(
        f"/api/v1/scans/{scan['id']}/findings/999999/explain", headers=auth_headers
    )
    assert missing.status_code == 404
