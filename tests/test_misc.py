"""Config, auth, logging and explain-layer unit tests."""

from __future__ import annotations

import json
import logging

import pytest

from guardrail_auditor.auth import RateLimiter, key_is_valid
from guardrail_auditor.config import Settings
from guardrail_auditor.explain import TemplateExplainProvider, redact
from guardrail_auditor.logging_config import JsonFormatter


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GA_API_KEY", "abc")
    monkeypatch.setenv("GA_RATE_LIMIT_PER_MINUTE", "5")
    monkeypatch.setenv("GA_SEED_DEMO", "false")
    monkeypatch.setenv("GA_REQUIRED_TAGS", "Owner, CostCenter")
    settings = Settings.from_env()
    assert settings.api_key == "abc"
    assert settings.rate_limit_per_minute == 5
    assert settings.seed_demo is False
    assert settings.required_tags == ("Owner", "CostCenter")


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("GA_API_KEY", "GA_REQUIRED_TAGS", "GA_SEED_DEMO", "GA_RATE_LIMIT_PER_MINUTE"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_env()
    assert settings.api_key is None
    assert settings.required_tags == ("Owner", "Environment")


def test_key_validation() -> None:
    assert key_is_valid(None, None)
    assert key_is_valid("k", "k")
    assert not key_is_valid("k", None)
    assert not key_is_valid("k", "x")


def test_rate_limiter_window() -> None:
    limiter = RateLimiter(limit=1, window_seconds=0.0)
    assert limiter.allow("a") and limiter.allow("a")  # zero window always expires
    strict = RateLimiter(limit=1)
    assert strict.allow("a") and not strict.allow("a") and strict.allow("b")
    assert RateLimiter(limit=0).allow("a")


def test_redact() -> None:
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    text = redact(f"password = hunter2 and key {key}")
    assert "hunter2" not in text and key not in text


def test_template_explainer() -> None:
    class F:
        rule_id = "GA-X"
        title = "Title"
        severity = "HIGH"
        resource_type = "aws_s3_bucket"
        resource_name = "b"
        message = "token=abc123"
        remediation = "Fix it"

    text = TemplateExplainProvider().explain(F())
    assert "Fix it" in text and "abc123" not in text


def test_json_formatter_includes_extra() -> None:
    record = logging.makeLogRecord({"msg": "hello", "levelname": "INFO", "name": "t", "scan_id": 7})
    payload = json.loads(JsonFormatter().format(record))
    assert payload["message"] == "hello" and payload["scan_id"] == 7
