"""LLM audit path: router decisions, LLM output validation, fallback and wiring (no real model)."""

from __future__ import annotations

import io
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from guardrail_auditor.adapters.llm_openai import LLMClientError, OpenAICompatibleParser
from guardrail_auditor.config import Settings
from guardrail_auditor.main import build_llm_parser, create_app
from guardrail_auditor.parsers import ParseError, parse_file
from guardrail_auditor.parsers.llm_output import (
    MAX_LLM_RESOURCES,
    LLMResource,
    resources_from_llm_json,
)
from guardrail_auditor.services.models import ScanInputError, UploadedFile
from guardrail_auditor.services.router import ScanRouter
from guardrail_auditor.services.scans import analyse_uploads

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
HEADERS = {"X-API-Key": "test-key"}
PUBLIC_BUCKET = json.dumps(
    {
        "resources": [
            {
                "type": "aws_s3_bucket",
                "name": "logs",
                "format": "terraform",
                "properties": {"bucket": "logs", "acl": "public-read"},
            }
        ]
    }
)
BROKEN_TF = 'resource "aws_s3_bucket" "x" {\n  acl = \n'


class FakeLLM:
    """Offline LLMParser: returns canned JSON (validated like a real answer) or raises."""

    name = "fake"

    def __init__(
        self,
        answer: str = PUBLIC_BUCKET,
        error: Exception | None = None,
        *,
        quote_input: bool = True,
    ) -> None:
        self.answer = answer
        self.error = error
        self.quote_input = quote_input
        self.calls: list[tuple[str, str]] = []

    def parse(self, filename: str, content: str) -> list[LLMResource]:
        self.calls.append((filename, content))
        if self.error is not None:
            raise self.error
        items = resources_from_llm_json(self.answer, filename)
        if self.quote_input:
            # Behave like a faithful model: quote the input it was given as evidence.
            items = [replace(i, evidence=i.evidence or content) for i in items]
        return items


def _sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


# --- router decisions -------------------------------------------------------------------------


def test_llm_disabled_unsupported_file_keeps_todays_error() -> None:
    with pytest.raises(ParseError) as expected:
        parse_file("notes.txt", "hello")
    routed = ScanRouter().route("notes.txt", "hello")
    assert (routed.route, routed.reason, routed.error) == (
        "deterministic",
        "parse_error",
        str(expected.value),
    )
    with pytest.raises(ScanInputError) as exc:
        analyse_uploads([UploadedFile("notes.txt", "hello")], ("Owner",))
    assert exc.value.errors == [str(expected.value)]


def test_supported_file_stays_deterministic_and_llm_is_not_called() -> None:
    fake = FakeLLM()
    routed = ScanRouter(fake).route("insecure.tf", _sample("insecure.tf"))
    assert (routed.route, routed.reason, routed.format) == ("deterministic", "parsed", "terraform")
    assert routed.resources
    assert fake.calls == []


def test_unsupported_file_goes_to_llm_when_enabled_and_is_audited() -> None:
    files = [UploadedFile("bucket.txt", "a public logs bucket")]
    analysis = analyse_uploads(files, (), ScanRouter(FakeLLM()))
    assert analysis.files[0]["route"] == "llm"
    assert analysis.files[0]["route_reason"] == "unsupported_file_type"
    assert analysis.files[0]["format"] == "terraform"
    assert analysis.errors == []
    assert any(f.rule_id == "GA-S3-001" for f in analysis.findings)
    assert analysis.resources[0].source_file == "bucket.txt"


def test_parse_error_goes_to_llm_when_enabled() -> None:
    routed = ScanRouter(FakeLLM()).route("broken.tf", BROKEN_TF)
    assert (routed.route, routed.reason, routed.error) == ("llm", "parse_error", None)


@pytest.mark.parametrize(
    "fake",
    [
        FakeLLM(error=TimeoutError("timed out")),
        FakeLLM(error=LLMClientError("down")),
        FakeLLM(answer="not json"),
        FakeLLM(answer='{"resources": [{"type": "x", "name": "y", "format": "pulumi"}]}'),
    ],
)
def test_llm_failure_falls_back_to_deterministic_error(fake: FakeLLM) -> None:
    with pytest.raises(ParseError) as expected:
        parse_file("broken.tf", BROKEN_TF)
    routed = ScanRouter(fake).route("broken.tf", BROKEN_TF)
    assert routed.route == "deterministic"
    assert routed.reason == "parse_error; llm_failed"
    assert routed.error == str(expected.value)
    assert fake.calls


def test_scan_does_not_fail_because_llm_failed() -> None:
    files = [UploadedFile("secure.tf", _sample("secure.tf")), UploadedFile("x.txt", "junk")]
    analysis = analyse_uploads(files, ("Owner",), ScanRouter(FakeLLM(error=RuntimeError("x"))))
    assert analysis.files[1]["route_reason"] == "unsupported_file_type; llm_failed"
    assert len(analysis.errors) == 1
    with pytest.raises(ScanInputError):
        analyse_uploads(files[1:], (), ScanRouter(FakeLLM(error=RuntimeError("x"))))


def test_content_over_size_limit_skips_llm() -> None:
    fake = FakeLLM()
    routed = ScanRouter(fake, max_llm_input_bytes=10).route("big.txt", "x" * 11)
    assert routed.route == "deterministic"
    assert routed.error
    assert fake.calls == []


def test_content_is_redacted_before_it_reaches_the_llm() -> None:
    fake = FakeLLM()
    ScanRouter(fake).route("creds.txt", "key AKIAABCDEFGHIJKLMNOP here")
    assert "AKIAABCDEFGHIJKLMNOP" not in fake.calls[0][1]


def test_unresolved_references_route_only_when_opted_in() -> None:
    content = 'resource "aws_s3_bucket" "b" {\n  bucket = "${var.name}"\n}\n'
    assert ScanRouter(FakeLLM()).route("b.tf", content).reason == "parsed"
    routed = ScanRouter(FakeLLM(), route_unresolved=True).route("b.tf", content)
    assert (routed.route, routed.reason) == ("llm", "unresolved_references")
    failed = ScanRouter(FakeLLM(answer="[]x"), route_unresolved=True).route("b.tf", content)
    assert failed.route == "deterministic"
    assert failed.resources
    assert failed.reason == "unresolved_references; llm_failed"
    plain = ScanRouter(FakeLLM(), route_unresolved=True).route("s.tf", _sample("secure.tf"))
    assert plain.reason == "parsed"


def test_mixed_formats_from_llm_report_no_single_format() -> None:
    answer = json.dumps(
        [
            {"type": "aws_s3_bucket", "name": "a", "format": "terraform"},
            {"type": "AWS::S3::Bucket", "name": "B", "format": "CloudFormation"},
        ]
    )
    routed = ScanRouter(FakeLLM(answer=answer)).route("mix.txt", "...")
    assert routed.route == "llm"
    assert routed.format is None
    assert len(routed.resources) == 2


# --- LLM output validation --------------------------------------------------------------------


def test_llm_output_accepts_code_fences() -> None:
    fenced = ("~~~json\n" + PUBLIC_BUCKET + "\n~~~").replace("~", "\x60")
    assert resources_from_llm_json(fenced, "f")[0].resource.properties["acl"] == "public-read"
    assert resources_from_llm_json('{"resources": []}', "f") == []


TOO_MANY = [
    {"type": "t", "name": str(i), "format": "terraform"} for i in range(MAX_LLM_RESOURCES + 1)
]


@pytest.mark.parametrize(
    "text",
    [
        "{",
        '{"items": []}',
        "[1]",
        '[{"name": "a", "format": "terraform"}]',
        '[{"type": "t", "format": "terraform"}]',
        '[{"type": "t", "name": "a"}]',
        '[{"type": "t", "name": "a", "format": "terraform", "properties": []}]',
        json.dumps(TOO_MANY),
    ],
)
def test_invalid_llm_output_is_rejected(text: str) -> None:
    with pytest.raises(ParseError):
        resources_from_llm_json(text, "f")


# --- OpenAI-compatible adapter (fake transport, never the network) ----------------------------


class _Response(io.BytesIO):
    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _opener(payload: Any, seen: list[Any]) -> Any:
    def open_(request: Any, timeout: float) -> _Response:
        seen.append((request, timeout))
        return _Response(json.dumps(payload).encode())

    return open_


def test_openai_adapter_builds_request_and_validates_answer() -> None:
    seen: list[Any] = []
    payload = {"choices": [{"message": {"content": PUBLIC_BUCKET}}]}
    client = OpenAICompatibleParser(
        api_key="sk-test",
        model="m",
        base_url="http://localhost:1/v1/",
        timeout_seconds=3,
        opener=_opener(payload, seen),
    )
    resources = client.parse("a.txt", "content")
    request, timeout = seen[0]
    assert request.full_url == "http://localhost:1/v1/chat/completions"
    assert timeout == 3
    assert request.get_header("Authorization") == "Bearer sk-test"
    assert json.loads(request.data)["model"] == "m"
    assert resources[0].resource.type == "aws_s3_bucket"
    assert "sk-test" not in repr(client)


@pytest.mark.parametrize("payload", [{"choices": []}, {"choices": [{"message": {"content": 5}}]}])
def test_openai_adapter_rejects_bad_responses(payload: Any) -> None:
    client = OpenAICompatibleParser(api_key="k", model="m", opener=_opener(payload, []))
    with pytest.raises(LLMClientError):
        client.parse("a.txt", "c")


def test_openai_adapter_requires_http_url() -> None:
    with pytest.raises(ValueError):
        OpenAICompatibleParser(api_key="k", model="m", base_url="file:///etc/passwd")


# --- configuration and wiring -----------------------------------------------------------------


def test_settings_read_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("GA_LLM_API_KEY", "OPENAI_API_KEY", "GA_LLM_ENABLED"):
        monkeypatch.delenv(name, raising=False)
    off = Settings.from_env()
    assert (off.llm_enabled, off.llm_api_key, off.llm_route_unresolved) == (False, None, False)
    monkeypatch.setenv("GA_LLM_ENABLED", "true")
    monkeypatch.setenv("GA_LLM_API_KEY", "sk-secret")
    monkeypatch.setenv("GA_LLM_MODEL", "local-model")
    monkeypatch.setenv("GA_LLM_TIMEOUT_SECONDS", "5")
    monkeypatch.setenv("GA_LLM_ROUTE_UNRESOLVED", "1")
    on = Settings.from_env()
    assert (on.llm_enabled, on.llm_api_key, on.llm_model) == (True, "sk-secret", "local-model")
    assert on.llm_timeout_seconds == 5.0
    assert on.llm_route_unresolved
    assert "sk-secret" not in repr(on)


def test_build_llm_parser_only_when_fully_configured() -> None:
    assert build_llm_parser(Settings()) is None
    assert build_llm_parser(Settings(llm_enabled=True)) is None
    assert build_llm_parser(Settings(llm_enabled=True, llm_api_key="k", llm_provider="x")) is None
    built = build_llm_parser(Settings(llm_enabled=True, llm_api_key="k"))
    assert isinstance(built, OpenAICompatibleParser)


def _app(tmp_path: Path, llm: FakeLLM | None) -> TestClient:
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'llm.db'}",
        api_key="test-key",
        rate_limit_per_minute=1000,
        seed_demo=False,
        samples_dir=SAMPLES,
    )
    return TestClient(create_app(settings, llm_parser=llm))


def test_api_without_llm_rejects_unsupported_file_as_before(tmp_path: Path) -> None:
    with _app(tmp_path, None) as client:
        body = {"files": [{"filename": "notes.txt", "content": "hello"}]}
        assert client.post("/api/v1/scans", json=body, headers=HEADERS).status_code == 422
        ok = {"files": [{"filename": "secure.tf", "content": _sample("secure.tf")}]}
        files = client.post("/api/v1/scans", json=ok, headers=HEADERS).json()["files"]
        assert files[0]["route"] == "deterministic"
        assert files[0]["route_reason"] == "parsed"
        page = client.get("/dashboard").text
        assert "route: deterministic / parsed" in page
        assert 'accept=".tf,' in page


def test_api_and_dashboard_show_llm_route(tmp_path: Path) -> None:
    with _app(tmp_path, FakeLLM()) as client:
        body = {"files": [{"filename": "bucket.txt", "content": "public bucket"}]}
        response = client.post("/api/v1/scans", json=body, headers=HEADERS)
        assert response.status_code == 201
        detail = response.json()
        assert detail["files"][0]["route"] == "llm"
        assert detail["files"][0]["route_reason"] == "unsupported_file_type"
        assert detail["risk_score"] > 0
        page = client.get(f"/dashboard/scans/{detail['id']}").text
        assert "route: llm / unsupported_file_type" in page
        assert 'accept=".tf,' not in page
