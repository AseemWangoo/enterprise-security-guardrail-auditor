"""Runtime configuration, read from environment variables (prefix GA_) and an optional .env.

Precedence: real environment variables > ``.env`` in the working directory > defaults. The
``.env`` file is read with pydantic-settings; the parsing of each value is unchanged.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

DEFAULT_REQUIRED_TAGS: tuple[str, ...] = ("Owner", "Environment")
ENV_FILE = Path(".env")


class _DotEnvFile(BaseSettings):
    """Reads only the .env file (never the process environment) through pydantic-settings."""

    model_config = SettingsConfigDict(extra="allow", case_sensitive=True)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (dotenv_settings,)


def _dotenv_values(env_file: Path) -> dict[str, str]:
    if not env_file.is_file():
        return {}

    class _File(_DotEnvFile):
        model_config = SettingsConfigDict(env_file=env_file, extra="allow", case_sensitive=True)

    values: dict[str, Any] = _File().model_dump()
    return {key: str(value) for key, value in values.items() if value is not None}


class _Env:
    """Variable lookup: the process environment first, then the .env file."""

    def __init__(self, file_values: Mapping[str, str]) -> None:
        self._file = file_values

    def get(self, name: str, default: str | None = None) -> str | None:
        if name in os.environ:
            return os.environ[name]
        return self._file.get(name, default)


def _env_bool(env: _Env, name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(env: _Env, name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    return int(raw)


def _or_default(value: str | None, default: str) -> str:
    """os.getenv returns None only when unset; keep that behaviour (an empty value stays empty)."""
    return default if value is None else value


@dataclass(frozen=True)
class Settings:
    """Application settings. Secrets (the API key) only ever come from the environment."""

    database_url: str = "sqlite:///./data/guardrail.db"
    api_key: str | None = None
    rate_limit_per_minute: int = 30
    max_upload_bytes: int = 1_000_000
    max_files: int = 20
    seed_demo: bool = True
    samples_dir: Path = Path("samples")
    required_tags: tuple[str, ...] = DEFAULT_REQUIRED_TAGS
    log_level: str = "INFO"
    # Optional LLM parsing path (off by default; the deterministic path is always used first).
    llm_enabled: bool = False
    llm_provider: str = "openai-compatible"
    llm_model: str = "gpt-4o-mini"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str | None = field(default=None, repr=False)
    llm_timeout_seconds: float = 20.0
    llm_max_input_bytes: int = 100_000
    llm_route_unresolved: bool = False

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> Settings:
        env = _Env(_dotenv_values(ENV_FILE if env_file is None else env_file))
        tags_raw = env.get("GA_REQUIRED_TAGS")
        tags = (
            tuple(t.strip() for t in tags_raw.split(",") if t.strip())
            if tags_raw is not None
            else DEFAULT_REQUIRED_TAGS
        )
        return cls(
            database_url=_or_default(
                env.get("GA_DATABASE_URL", "sqlite:///./data/guardrail.db"),
                "sqlite:///./data/guardrail.db",
            ),
            api_key=env.get("GA_API_KEY") or None,
            rate_limit_per_minute=_env_int(env, "GA_RATE_LIMIT_PER_MINUTE", 30),
            max_upload_bytes=_env_int(env, "GA_MAX_UPLOAD_BYTES", 1_000_000),
            max_files=_env_int(env, "GA_MAX_FILES", 20),
            seed_demo=_env_bool(env, "GA_SEED_DEMO", True),
            samples_dir=Path(_or_default(env.get("GA_SAMPLES_DIR", "samples"), "samples")),
            required_tags=tags,
            log_level=_or_default(env.get("GA_LOG_LEVEL", "INFO"), "INFO").upper(),
            llm_enabled=_env_bool(env, "GA_LLM_ENABLED", False),
            llm_provider=_or_default(
                env.get("GA_LLM_PROVIDER", "openai-compatible"), "openai-compatible"
            )
            .strip()
            .lower(),
            llm_model=_or_default(env.get("GA_LLM_MODEL", "gpt-4o-mini"), "gpt-4o-mini"),
            llm_base_url=_or_default(
                env.get("GA_LLM_BASE_URL", "https://api.openai.com/v1"), "https://api.openai.com/v1"
            ),
            llm_api_key=env.get("GA_LLM_API_KEY") or env.get("OPENAI_API_KEY") or None,
            llm_timeout_seconds=float(env.get("GA_LLM_TIMEOUT_SECONDS") or 20.0),
            llm_max_input_bytes=_env_int(env, "GA_LLM_MAX_INPUT_BYTES", 100_000),
            llm_route_unresolved=_env_bool(env, "GA_LLM_ROUTE_UNRESOLVED", False),
        )
