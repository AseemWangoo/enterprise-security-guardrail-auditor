"""Provenance: which parser extracted each resource, and the findings that came from it."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import inspect

from guardrail_auditor.config import Settings
from guardrail_auditor.db.session import create_db_engine
from guardrail_auditor.main import create_app
from guardrail_auditor.parsers import parse_file
from guardrail_auditor.parsers.llm_output import LLMResource, resources_from_llm_json
from guardrail_auditor.rules import evaluate
from guardrail_auditor.scoring import score_findings
from guardrail_auditor.services.models import UploadedFile
from guardrail_auditor.services.router import ScanRouter
from guardrail_auditor.services.scans import analyse_uploads

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
HEADERS = {"X-API-Key": "test-key"}
SAMPLE_NAMES = ("insecure.tf", "insecure_cfn.yaml", "secure.tf", "secure_cfn.yaml")
LLM_BUCKET = "a public logs bucket"


def _sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


class BucketLLM:
    """Fake LLM: reports one public S3 bucket, quoting the input as evidence."""

    name = "fake"

    def parse(self, filename: str, content: str) -> list[LLMResource]:
        answer = {
            "resources": [
                {
                    "type": "aws_s3_bucket",
                    "name": "logs",
                    "format": "terraform",
                    "properties": {"acl": "public-read"},
                    "snippet": content,
                }
            ]
        }
        return resources_from_llm_json(json.dumps(answer), filename)


def _app(db_path: Path, llm: Any = None) -> TestClient:
    settings = Settings(
        database_url=f"sqlite:///{db_path}",
        api_key="test-key",
        rate_limit_per_minute=1000,
        seed_demo=False,
        samples_dir=SAMPLES,
    )
    return TestClient(create_app(settings, llm_parser=llm))


# --- resources and findings carry provenance --------------------------------------------------


def test_deterministic_parsers_mark_resources_deterministic() -> None:
    for name in SAMPLE_NAMES:
        _, resources = parse_file(name, _sample(name))
        assert resources
        assert {r.extracted_by for r in resources} == {"deterministic"}


def test_llm_output_marks_resources_llm() -> None:
    items = resources_from_llm_json(
        json.dumps([{"type": "aws_s3_bucket", "name": "b", "format": "terraform"}]), "b.txt"
    )
    assert items[0].resource.extracted_by == "llm"


def test_evaluate_copies_extracted_by_to_finding_source() -> None:
    _, resources = parse_file("insecure.tf", _sample("insecure.tf"))
    deterministic = evaluate(resources, ("Owner",))
    llm = evaluate([replace(r, extracted_by="llm") for r in resources], ("Owner",))
    assert deterministic and {f.source for f in deterministic} == {"deterministic"}
    assert {f.source for f in llm} == {"llm"}


# --- 6. provenance never changes the score or grade --------------------------------------------


def test_score_and_grade_do_not_depend_on_provenance() -> None:
    for name in SAMPLE_NAMES:
        _, resources = parse_file(name, _sample(name))
        base = score_findings(evaluate(resources, ("Owner", "Environment")))
        for variant in (
            [replace(r, extracted_by="llm") for r in resources],
            [
                replace(r, extracted_by="llm" if i % 2 else "deterministic")
                for i, r in enumerate(resources)
            ],
        ):
            other = score_findings(evaluate(variant, ("Owner", "Environment")))
            assert (other.score, other.grade, other.points, other.counts) == (
                base.score,
                base.grade,
                base.points,
                base.counts,
            )
    _, insecure = parse_file("insecure.tf", _sample("insecure.tf"))
    assert score_findings(evaluate(insecure)).score == 99


def test_llm_routed_scan_scores_like_the_same_resources_parsed_deterministically() -> None:
    llm_scan = analyse_uploads(
        [UploadedFile("bucket.txt", LLM_BUCKET)], (), ScanRouter(BucketLLM())
    )
    llm_resources = llm_scan.resources
    assert {r.extracted_by for r in llm_resources} == {"llm"}
    same_but_deterministic = [replace(r, extracted_by="deterministic") for r in llm_resources]
    expected = score_findings(evaluate(same_but_deterministic, ()))
    assert (llm_scan.risk.score, llm_scan.risk.grade) == (expected.score, expected.grade)
    assert llm_scan.risk.score > 0


# --- 7. deterministic scans unchanged apart from source; LLM findings carry source=llm ----------


def test_deterministic_scan_reports_source_deterministic_and_no_llm_resources(
    tmp_path: Path,
) -> None:
    with _app(tmp_path / "det.db") as client:
        body = {"files": [{"filename": "insecure.tf", "content": _sample("insecure.tf")}]}
        detail = client.post("/api/v1/scans", json=body, headers=HEADERS).json()
        assert (detail["risk_score"], detail["grade"]) == (99, "F")
        assert detail["findings"] and {f["source"] for f in detail["findings"]} == {"deterministic"}
        assert detail["llm_resource_count"] == 0
        analysis = analyse_uploads([UploadedFile("secure.tf", _sample("secure.tf"))], ())
        assert analysis.llm_resource_count == 0
        page = client.get(f"/dashboard/scans/{detail['id']}").text
        assert "LLM-extracted</span>" not in page
        assert "LLM-extracted resources: <b>0</b>" in page


def test_llm_routed_findings_carry_source_llm(tmp_path: Path) -> None:
    with _app(tmp_path / "llm.db", BucketLLM()) as client:
        body = {
            "files": [
                {"filename": "secure.tf", "content": _sample("secure.tf")},
                {"filename": "bucket.txt", "content": LLM_BUCKET},
            ]
        }
        detail = client.post("/api/v1/scans", json=body, headers=HEADERS).json()
        by_file: dict[str, set[str]] = {}
        for f in detail["findings"]:
            by_file.setdefault(f["source_file"], set()).add(f["source"])
        assert by_file["bucket.txt"] == {"llm"}
        assert by_file.get("secure.tf", {"deterministic"}) == {"deterministic"}
        assert detail["llm_resource_count"] == 1
        again = client.get(f"/api/v1/scans/{detail['id']}", headers=HEADERS).json()
        assert again["llm_resource_count"] == 1
        assert {f["source"] for f in again["findings"] if f["source_file"] == "bucket.txt"} == {
            "llm"
        }
        page = client.get(f"/dashboard/scans/{detail['id']}").text
        llm_findings = sum(1 for f in detail["findings"] if f["source"] == "llm")
        assert page.count("LLM-extracted</span>") == llm_findings > 0
        assert "LLM-extracted resources: <b>1</b>" in page
        assert page.index("llm-resource-summary") < page.index("<table>")


def test_analysis_counts_llm_resources() -> None:
    files = [UploadedFile("secure.tf", _sample("secure.tf")), UploadedFile("b.txt", LLM_BUCKET)]
    analysis = analyse_uploads(files, (), ScanRouter(BucketLLM()))
    assert analysis.llm_resource_count == 1


# --- fresh database ---------------------------------------------------------------------------


def test_schema_change_works_on_a_fresh_database(tmp_path: Path) -> None:
    db_path = tmp_path / "fresh" / "guardrail.db"
    assert not db_path.exists()
    engine = create_db_engine(f"sqlite:///{db_path}")  # creates the tables
    inspector = inspect(engine)
    assert "source" in {c["name"] for c in inspector.get_columns("findings")}
    assert "llm_resource_count" in {c["name"] for c in inspector.get_columns("scans")}
    engine.dispose()

    with _app(db_path, BucketLLM()) as client:
        body = {"files": [{"filename": "bucket.txt", "content": LLM_BUCKET}]}
        created = client.post("/api/v1/scans", json=body, headers=HEADERS)
        assert created.status_code == 201
        scan_id = created.json()["id"]
        detail = client.get(f"/api/v1/scans/{scan_id}", headers=HEADERS).json()
        assert detail["findings"] and all(f["source"] == "llm" for f in detail["findings"])

    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT source FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        assert rows and {row[0] for row in rows} == {"llm"}
        count = conn.execute(
            "SELECT llm_resource_count FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        assert count == (1,)
