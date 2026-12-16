"""Runtime configuration, read from environment variables (prefix GA_)."""

from __future__ import annotations

import os
from dataclasses import dataclass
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
        )
