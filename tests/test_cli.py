"""CLI tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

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
