"""Settings read from a .env file (pydantic-settings), with environment variables taking priority."""

from __future__ import annotations

from pathlib import Path

import pytest

from guardrail_auditor.config import Settings

ALL_VARS = (
    "GA_DATABASE_URL",
    "GA_API_KEY",
    "GA_RATE_LIMIT_PER_MINUTE",
    "GA_MAX_UPLOAD_BYTES",
    "GA_MAX_FILES",
    "GA_SEED_DEMO",
    "GA_SAMPLES_DIR",
    "GA_REQUIRED_TAGS",
    "GA_LOG_LEVEL",
    "GA_LLM_ENABLED",
    "GA_LLM_PROVIDER",
    "GA_LLM_MODEL",
    "GA_LLM_BASE_URL",
    "GA_LLM_API_KEY",
    "OPENAI_API_KEY",
    "GA_LLM_TIMEOUT_SECONDS",
    "GA_LLM_MAX_INPUT_BYTES",
    "GA_LLM_ROUTE_UNRESOLVED",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ALL_VARS:
        monkeypatch.delenv(name, raising=False)


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ".env"
    path.write_text(text, encoding="utf-8")
    return path


def test_values_are_read_from_dotenv(tmp_path: Path) -> None:
    env_file = _write(
        tmp_path,
        "GA_API_KEY=from-dotenv\n"
        "GA_RATE_LIMIT_PER_MINUTE=7\n"
        "GA_SEED_DEMO=no\n"
        "GA_REQUIRED_TAGS=Owner, CostCenter\n"
        "GA_LOG_LEVEL=debug\n"
        "GA_LLM_ENABLED=yes\n"
        "GA_LLM_MODEL=local-model\n"
        "GA_LLM_TIMEOUT_SECONDS=5\n",
    )
    settings = Settings.from_env(env_file)
    assert settings.api_key == "from-dotenv"
    assert settings.rate_limit_per_minute == 7
    assert settings.seed_demo is False
    assert settings.required_tags == ("Owner", "CostCenter")
    assert settings.log_level == "DEBUG"
    assert settings.llm_enabled is True
    assert settings.llm_model == "local-model"
    assert settings.llm_timeout_seconds == 5.0


def test_environment_overrides_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = _write(tmp_path, "GA_API_KEY=from-dotenv\nGA_RATE_LIMIT_PER_MINUTE=7\n")
    monkeypatch.setenv("GA_API_KEY", "from-environment")
    monkeypatch.setenv("GA_RATE_LIMIT_PER_MINUTE", "9")
    settings = Settings.from_env(env_file)
    assert settings.api_key == "from-environment"
    assert settings.rate_limit_per_minute == 9


def test_empty_environment_value_still_overrides_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = _write(tmp_path, "GA_API_KEY=from-dotenv\nGA_MAX_FILES=3\n")
    monkeypatch.setenv("GA_API_KEY", "")
    monkeypatch.setenv("GA_MAX_FILES", "")
    settings = Settings.from_env(env_file)
    assert settings.api_key is None  # empty means no key, as before
    assert settings.max_files == 20  # blank integer falls back to the default, as before


def test_llm_key_fallback_via_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = _write(tmp_path, "OPENAI_API_KEY=openai-from-dotenv\n")
    assert Settings.from_env(env_file).llm_api_key == "openai-from-dotenv"

    env_file = _write(
        tmp_path, "GA_LLM_API_KEY=ga-from-dotenv\nOPENAI_API_KEY=openai-from-dotenv\n"
    )
    assert Settings.from_env(env_file).llm_api_key == "ga-from-dotenv"

    # The same name: an environment OPENAI_API_KEY beats a .env OPENAI_API_KEY.
    monkeypatch.setenv("OPENAI_API_KEY", "openai-from-environment")
    env_file = _write(tmp_path, "OPENAI_API_KEY=openai-from-dotenv\n")
    assert Settings.from_env(env_file).llm_api_key == "openai-from-environment"

    # Across names: GA_LLM_API_KEY is looked up first, so a .env GA_LLM_API_KEY wins over an
    # environment OPENAI_API_KEY, exactly as before .env support was added.
    env_file = _write(tmp_path, "GA_LLM_API_KEY=ga-from-dotenv\n")
    assert Settings.from_env(env_file).llm_api_key == "ga-from-dotenv"


def test_no_dotenv_file_uses_defaults_and_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing.env"
    assert Settings.from_env(missing) == Settings()
    monkeypatch.setenv("GA_MAX_FILES", "4")
    assert Settings.from_env(missing).max_files == 4


def test_default_env_file_is_dot_env_in_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from guardrail_auditor import config

    monkeypatch.setattr(config, "ENV_FILE", Path(".env"))
    monkeypatch.chdir(tmp_path)
    assert Settings.from_env().api_key is None
    _write(tmp_path, "GA_API_KEY=cwd-dotenv\n")
    assert Settings.from_env().api_key == "cwd-dotenv"


def test_tests_do_not_read_the_project_dotenv() -> None:
    from guardrail_auditor import config

    assert Path(".env") != config.ENV_FILE
    assert not config.ENV_FILE.exists()
