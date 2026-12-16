"""Runtime configuration, read from environment variables (prefix GA_)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_REQUIRED_TAGS: tuple[str, ...] = ("Owner", "Environment")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return int(raw)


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
    def from_env(cls) -> Settings:
        tags_raw = os.getenv("GA_REQUIRED_TAGS")
        tags = (
            tuple(t.strip() for t in tags_raw.split(",") if t.strip())
            if tags_raw is not None
            else DEFAULT_REQUIRED_TAGS
        )
        return cls(
            database_url=os.getenv("GA_DATABASE_URL", "sqlite:///./data/guardrail.db"),
            api_key=os.getenv("GA_API_KEY") or None,
            rate_limit_per_minute=_env_int("GA_RATE_LIMIT_PER_MINUTE", 30),
            max_upload_bytes=_env_int("GA_MAX_UPLOAD_BYTES", 1_000_000),
            max_files=_env_int("GA_MAX_FILES", 20),
            seed_demo=_env_bool("GA_SEED_DEMO", True),
            samples_dir=Path(os.getenv("GA_SAMPLES_DIR", "samples")),
            required_tags=tags,
            log_level=os.getenv("GA_LOG_LEVEL", "INFO").upper(),
            llm_enabled=_env_bool("GA_LLM_ENABLED", False),
            llm_provider=os.getenv("GA_LLM_PROVIDER", "openai-compatible").strip().lower(),
            llm_model=os.getenv("GA_LLM_MODEL", "gpt-4o-mini"),
            llm_base_url=os.getenv("GA_LLM_BASE_URL", "https://api.openai.com/v1"),
            llm_api_key=os.getenv("GA_LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or None,
            llm_timeout_seconds=float(os.getenv("GA_LLM_TIMEOUT_SECONDS") or 20.0),
            llm_max_input_bytes=_env_int("GA_LLM_MAX_INPUT_BYTES", 100_000),
            llm_route_unresolved=_env_bool("GA_LLM_ROUTE_UNRESOLVED", False),
        )
