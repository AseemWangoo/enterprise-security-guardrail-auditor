"""Guardrails on the LLM path: verbatim evidence, unverified marking, empty LLM results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from guardrail_auditor.config import Settings
from guardrail_auditor.main import create_app
from guardrail_auditor.parsers.llm_output import LLMResource, resources_from_llm_json
from guardrail_auditor.services.models import ScanInputError, UploadedFile
from guardrail_auditor.services.router import ScanRouter
from guardrail_auditor.services.scans import analyse_uploads

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
HEADERS = {"X-API-Key": "test-key"}

PUBLIC_TF = 'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n'
BROKEN_TF = 'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n'  # missing closing brace


def answer(*items: dict[str, Any]) -> str:
    return json.dumps({"resources": list(items)})


def bucket(
    name: str = "logs", snippet: Any = None, acl: str = "public-read", rtype: str = "aws_s3_bucket"
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "type": rtype,
        "name": name,
        "format": "terraform",
        "properties": {"acl": acl},
    }
    if snippet is not None:
        item["snippet"] = snippet
    return item


class ScriptedLLM:
    """Returns a fixed JSON answer, validated exactly like a real model answer."""

    name = "scripted"

    def __init__(self, text: str) -> None:
        self.text = text
        self.calls: list[str] = []

    def parse(self, filename: str, content: str) -> list[LLMResource]:
        self.calls.append(content)
        return resources_from_llm_json(self.text, filename)


def _sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


# --- 1. verbatim evidence -------------------------------------------------------------------


def test_verbatim_snippet_is_kept_and_sets_the_line_number() -> None:
    content = '# header\n\nresource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n'
    llm = ScriptedLLM(answer(bucket(snippet='resource "aws_s3_bucket" "logs" {')))
    routed = ScanRouter(llm).route("broken.tf", content)
    assert (routed.route, routed.error, routed.dropped_resources) == ("llm", None, 0)
    assert routed.resources[0].line == 3


def test_hallucinated_snippet_drops_the_resource() -> None:
    llm = ScriptedLLM(
        answer(
            bucket(snippet='resource "aws_s3_bucket" "logs" {'),
            bucket("ghost", snippet='resource "aws_db_instance" "ghost" {'),
        )
    )
    routed = ScanRouter(llm).route("broken.tf", BROKEN_TF)
    assert [r.name for r in routed.resources] == ["logs"]
    assert routed.dropped_resources == 1
    assert routed.reason == (
        "parse_error; dropped 1 unverified llm resource (1 snippet not in input)"
    )


def test_partial_match_with_changed_text_is_dropped() -> None:
    # Same start, but the name differs: not verbatim.
    llm = ScriptedLLM(
        answer(
            bucket(snippet='resource "aws_s3_bucket" "logs" {'),
            bucket("other", snippet='resource "aws_s3_bucket" "log" {'),
            bucket("spaced", snippet='resource  "aws_s3_bucket" "logs" {'),
            bucket("case", snippet='Resource "aws_s3_bucket" "logs" {'),
        )
    )
    routed = ScanRouter(llm).route("broken.tf", BROKEN_TF)
    assert [r.name for r in routed.resources] == ["logs"]
    assert routed.dropped_resources == 3


def test_missing_or_blank_snippet_drops_the_resource() -> None:
    llm = ScriptedLLM(
        answer(bucket(snippet='acl = "public-read"'), bucket("a"), bucket("b", snippet="  "))
    )
    routed = ScanRouter(llm).route("broken.tf", BROKEN_TF)
    assert len(routed.resources) == 1
    assert routed.reason == "parse_error; dropped 2 unverified llm resources (2 missing snippet)"


def test_only_line_endings_and_outer_whitespace_are_tolerated() -> None:
    crlf = BROKEN_TF.replace("\n", "\r\n")
    llm = ScriptedLLM(
        answer(bucket(snippet='\n  resource "aws_s3_bucket" "logs" {\n  acl = "public-read"  \n'))
    )
    routed = ScanRouter(llm).route("broken.tf", crlf)
    assert routed.route == "llm" and len(routed.resources) == 1
    assert routed.resources[0].line == 1


def test_snippet_that_only_matches_after_redaction_is_kept() -> None:
    content = 'resource "aws_iam_user" "svc" {\n  password = "hunter2"\n'
    snippet = "password = [REDACTED]"
    llm = ScriptedLLM(answer(bucket("svc", snippet=snippet)))
    routed = ScanRouter(llm).route("creds.txt", content)
    assert llm.calls == ['resource "aws_iam_user" "svc" {\n  password = [REDACTED]\n']
    assert routed.route == "llm" and len(routed.resources) == 1
    assert routed.resources[0].line == 2  # line from the redacted text, same line layout


def test_snippet_quoting_the_unredacted_secret_is_dropped() -> None:
    content = 'resource "aws_iam_user" "svc" {\n  password = "hunter2"\n'
    llm = ScriptedLLM(answer(bucket("svc", snippet='password = "hunter2"')))
    routed = ScanRouter(llm).route("creds.txt", content)
    assert (
        routed.reason == "unsupported_file_type; dropped 1 unverified llm resource "
        "(1 snippet not in input); llm_empty_result"
    )


# --- 3. empty LLM result ---------------------------------------------------------------------


EMPTY = answer()


ALL_DROPPED = answer(bucket(snippet="nowhere in the file"))


@pytest.mark.parametrize(
    ("filename", "content", "text", "reason"),
    [
        ("broken.tf", BROKEN_TF, EMPTY, "parse_error; llm_empty_result"),
        ("notes.txt", "just some notes", EMPTY, "unsupported_file_type; llm_empty_result"),
        (
            "broken.tf",
            BROKEN_TF,
            ALL_DROPPED,
            "parse_error; dropped 1 unverified llm resource (1 snippet not in input); "
            "llm_empty_result",
        ),
        (
            "notes.txt",
            "just some notes",
            answer(bucket()),
            "unsupported_file_type; dropped 1 unverified llm resource (1 missing snippet); "
            "llm_empty_result",
        ),
    ],
)
def test_empty_llm_result_is_an_error(filename: str, content: str, text: str, reason: str) -> None:
    routed = ScanRouter(ScriptedLLM(text)).route(filename, content)
    assert (routed.route, routed.reason) == ("llm", reason)
    assert routed.error is not None and "llm_empty_result" in routed.error
    assert routed.resources == []
    with pytest.raises(ScanInputError) as exc:
        analyse_uploads([UploadedFile(filename, content)], (), ScanRouter(ScriptedLLM(text)))
    assert "llm_empty_result" in exc.value.errors[0]


def test_empty_llm_result_next_to_a_parsed_file_is_reported_as_an_error() -> None:
    files = [UploadedFile("secure.tf", _sample("secure.tf")), UploadedFile("broken.tf", BROKEN_TF)]
    analysis = analyse_uploads(files, (), ScanRouter(ScriptedLLM(EMPTY)))
    assert len(analysis.errors) == 1 and "llm_empty_result" in analysis.errors[0]
    assert analysis.files[1]["error"] == analysis.errors[0]
    assert analysis.files[1]["route_reason"] == "parse_error; llm_empty_result"


def test_empty_llm_result_for_unresolved_references_falls_back_to_deterministic() -> None:
    content = 'resource "aws_s3_bucket" "b" {\n  bucket = "${var.name}"\n}\n'
    routed = ScanRouter(ScriptedLLM(EMPTY), route_unresolved=True).route("b.tf", content)
    assert routed.route == "deterministic"
    assert routed.reason == "unresolved_references; llm_failed"
    assert routed.resources and routed.error is None and routed.verified


# --- 2. unverified marking ------------------------------------------------------------------


def test_llm_routed_file_with_no_findings_is_unverified_and_provisional() -> None:
    clean = answer(bucket(snippet="a private logs bucket", rtype="aws_iam_role", acl="private"))
    analysis = analyse_uploads(
        [UploadedFile("bucket.txt", "a private logs bucket")], (), ScanRouter(ScriptedLLM(clean))
    )
    assert analysis.findings == [] and analysis.risk.grade == "A"
    assert analysis.files[0]["verified"] is False
    assert (analysis.unverified_files, analysis.provisional) == (1, True)


def test_deterministic_files_stay_verified() -> None:
    analysis = analyse_uploads([UploadedFile("secure.tf", _sample("secure.tf"))], ())
    assert analysis.files[0]["verified"] is True
    assert analysis.files[0]["dropped_resources"] == 0
    assert (analysis.unverified_files, analysis.provisional) == (0, False)


def test_mix_of_verified_and_unverified_files_in_one_scan() -> None:
    llm = ScriptedLLM(answer(bucket(snippet="a public logs bucket")))
    files = [
        UploadedFile("secure.tf", _sample("secure.tf")),
        UploadedFile("b.txt", "a public logs bucket"),
    ]
    analysis = analyse_uploads(files, (), ScanRouter(llm))
    assert [f["verified"] for f in analysis.files] == [True, False]
    assert analysis.unverified_files == 1 and analysis.provisional


def _app(tmp_path: Path, llm: ScriptedLLM | None) -> TestClient:
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'guard.db'}",
        api_key="test-key",
        rate_limit_per_minute=1000,
        seed_demo=False,
        samples_dir=SAMPLES,
    )
    return TestClient(create_app(settings, llm_parser=llm))


def test_api_reports_verified_and_provisional_fields(tmp_path: Path) -> None:
    clean = answer(bucket(snippet="a private logs bucket", rtype="aws_iam_role", acl="private"))
    with _app(tmp_path, ScriptedLLM(clean)) as client:
        body = {
            "files": [
                {"filename": "secure.tf", "content": _sample("secure.tf")},
                {"filename": "bucket.txt", "content": "a private logs bucket"},
            ]
        }
        detail = client.post("/api/v1/scans", json=body, headers=HEADERS).json()
        assert detail["grade"] == "A"
        assert detail["unverified_files"] == 1 and detail["provisional"] is True
        assert [f["verified"] for f in detail["files"]] == [True, False]
        assert detail["files"][1]["dropped_resources"] == 0
        again = client.get(f"/api/v1/scans/{detail['id']}", headers=HEADERS).json()
        assert again["provisional"] is True and again["files"][1]["verified"] is False


def test_api_without_llm_is_verified(tmp_path: Path) -> None:
    with _app(tmp_path, None) as client:
        body = {"files": [{"filename": "secure.tf", "content": _sample("secure.tf")}]}
        detail = client.post("/api/v1/scans", json=body, headers=HEADERS).json()
        assert (detail["grade"], detail["provisional"], detail["unverified_files"]) == (
            "A",
            False,
            0,
        )
        assert detail["files"][0]["verified"] is True
        page = client.get("/dashboard").text
        assert "Unverified (LLM)" not in page and "provisional-warning" not in page
        assert "No findings. This configuration passes every guardrail." in page


def test_api_empty_llm_result_returns_422_like_a_parse_error(tmp_path: Path) -> None:
    with _app(tmp_path, ScriptedLLM(EMPTY)) as client:
        body = {"files": [{"filename": "broken.tf", "content": BROKEN_TF}]}
        response = client.post("/api/v1/scans", json=body, headers=HEADERS)
        assert response.status_code == 422
        assert "llm_empty_result" in response.text


def test_dashboard_renders_unverified_badge_and_provisional_warning(tmp_path: Path) -> None:
    clean = answer(bucket(snippet="a private logs bucket", rtype="aws_iam_role", acl="private"))
    with _app(tmp_path, ScriptedLLM(clean)) as client:
        body = {
            "files": [
                {"filename": "secure.tf", "content": _sample("secure.tf")},
                {"filename": "bucket.txt", "content": "a private logs bucket"},
            ]
        }
        detail = client.post("/api/v1/scans", json=body, headers=HEADERS).json()
        page = client.get(f"/dashboard/scans/{detail['id']}").text
        assert page.count("Unverified (LLM)</span>") == 1
        assert 'id="provisional-warning"' in page

        only_llm = {"files": [{"filename": "bucket.txt", "content": "a private logs bucket"}]}
        detail = client.post("/api/v1/scans", json=only_llm, headers=HEADERS).json()
        assert detail["finding_count"] == 0 and detail["grade"] == "A"
        page = client.get(f"/dashboard/scans/{detail['id']}").text
        assert 'id="provisional-warning"' in page
        assert 'id="grade-provisional"' in page
        assert "No findings were reported" in page
        assert "passes every guardrail" not in page


def test_older_stored_llm_file_without_verified_key_reads_as_unverified() -> None:
    from guardrail_auditor.api.schemas import file_summary
    from guardrail_auditor.services.models import count_unverified

    old_llm = {"filename": "a.txt", "format": None, "resource_count": 1, "route": "llm"}
    old_det = {"filename": "a.tf", "format": "terraform", "resource_count": 1}
    assert file_summary(old_llm).verified is False
    assert file_summary(old_det).verified is True
    assert count_unverified([old_llm, old_det]) == 1
