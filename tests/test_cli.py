"""CLI tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import uvicorn

from guardrail_auditor.cli import main
from tests.conftest import SAMPLES


def test_insecure_sample_fails_build() -> None:
    assert main(["scan", str(SAMPLES / "insecure.tf")]) == 1


def test_secure_sample_passes_even_on_low() -> None:
    assert main(["scan", str(SAMPLES / "secure.tf"), "--fail-on", "LOW"]) == 0


def test_fail_on_none_never_fails() -> None:
    assert main(["scan", str(SAMPLES), "--fail-on", "NONE"]) == 0


def test_json_report(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(SAMPLES / "insecure_cfn.yaml"), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["grade"] == "F"
    assert any(f["rule_id"] == "GA-NET-001" for f in report["findings"])


def test_unparseable_only_returns_2(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tf"
    bad.write_text("resource {", encoding="utf-8")
    assert main(["scan", str(bad)]) == 2


def test_serve_defaults_call_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: calls.append((a, kw)))
    assert main(["serve"]) == 0
    assert calls == [
        (
            ("guardrail_auditor.main:create_app",),
            {"factory": True, "host": "127.0.0.1", "port": 8000, "reload": False},
        )
    ]


def test_no_arguments_means_serve(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: calls.append(kw))
    monkeypatch.setattr(sys, "argv", ["guardrail-auditor"])
    assert main() == 0
    assert calls and calls[0]["port"] == 8000


def test_serve_options(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: calls.append(kw))
    assert main(["serve", "--host", "127.0.0.2", "--port", "9000", "--reload"]) == 0
    assert calls == [{"factory": True, "host": "127.0.0.2", "port": 9000, "reload": True}]


def test_python_m_guardrail_auditor_module_is_importable() -> None:
    import importlib.util

    assert importlib.util.find_spec("guardrail_auditor.__main__") is not None
