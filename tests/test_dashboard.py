"""Dashboard smoke tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import SAMPLES


def test_empty_dashboard(client: TestClient) -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "No scans yet" in response.text


def test_root_redirects_to_dashboard(client: TestClient) -> None:
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/dashboard"


def test_seeded_dashboard_shows_risk_score(seeded_client: TestClient) -> None:
    response = seeded_client.get("/dashboard")
    assert response.status_code == 200
    html = response.text
    assert "Risk Score" in html and 'id="gauge"' in html and 'id="severity"' in html
    assert "Recent scans" in html and "Demo: insecure.tf" in html


def test_scan_page_lists_findings(seeded_client: TestClient) -> None:
    scans = seeded_client.get("/api/v1/scans", headers={"X-API-Key": "test-key"}).json()
    insecure = next(s for s in scans if s["name"] == "Demo: insecure.tf")
    html = seeded_client.get(f"/dashboard/scans/{insecure['id']}").text
    assert "GA-S3-001" in html and "GA-NET-001" in html and "Grade" in html
    assert seeded_client.get("/dashboard/scans/9999").status_code == 404


def test_dashboard_upload(client: TestClient) -> None:
    content = (SAMPLES / "insecure_cfn.yaml").read_text(encoding="utf-8")
    response = client.post(
        "/dashboard/upload",
        data={"api_key": "test-key"},
        files=[("files", ("insecure_cfn.yaml", content, "text/yaml"))],
        follow_redirects=False,
    )
    assert response.status_code == 303
    page = client.get(response.headers["location"])
    assert "GA-NET-001" in page.text


def test_dashboard_upload_errors(client: TestClient) -> None:
    files = [("files", ("a.tf", 'resource "aws_vpc" "v" {}\n', "text/plain"))]
    assert client.post("/dashboard/upload", data={"api_key": "bad"}, files=files).status_code == 400
    bad = [("files", ("a.tf", "resource {", "text/plain"))]
    response = client.post("/dashboard/upload", data={"api_key": "test-key"}, files=bad)
    assert response.status_code == 400 and "invalid Terraform" in response.text
