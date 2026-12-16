"""Shared fixtures."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from guardrail_auditor.config import Settings
from guardrail_auditor.db.session import create_db_engine, make_session_factory
from guardrail_auditor.main import create_app


@pytest.fixture(autouse=True)
def _ignore_developer_dotenv(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Tests never read a developer's .env from the project directory."""
    from guardrail_auditor import config

    monkeypatch.setattr(config, "ENV_FILE", tmp_path_factory.getbasetemp() / "no-such.env")


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


@pytest.fixture()
def db_url(tmp_path: Path) -> str:
    return f"sqlite:///{tmp_path / 'test.db'}"


@pytest.fixture()
def session_factory(db_url: str) -> sessionmaker[Session]:
    return make_session_factory(create_db_engine(db_url))


def _settings(db_url: str, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_url": db_url,
        "api_key": "test-key",
        "rate_limit_per_minute": 1000,
        "seed_demo": False,
        "samples_dir": SAMPLES,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


@pytest.fixture()
def client(db_url: str) -> Iterator[TestClient]:
    with TestClient(create_app(_settings(db_url))) as test_client:
        yield test_client


@pytest.fixture()
def seeded_client(db_url: str) -> Iterator[TestClient]:
    with TestClient(create_app(_settings(db_url, seed_demo=True))) as test_client:
        yield test_client


@pytest.fixture()
def open_client(db_url: str) -> Iterator[TestClient]:
    """App with authentication disabled (no GA_API_KEY)."""
    with TestClient(create_app(_settings(db_url, api_key=None))) as test_client:
        yield test_client


@pytest.fixture()
def auth_headers() -> dict[str, str]:
    return {"X-API-Key": "test-key"}
