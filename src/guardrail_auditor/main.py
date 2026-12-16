"""FastAPI application factory and composition root.

The only module that wires the layers together: it builds the SQLAlchemy-backed repository
and hands the entry points a factory of ScanService objects. It also chooses the
ExplainProvider implementation (the offline TemplateExplainProvider) and, when GA_LLM_ENABLED
is set, the LLMParser adapter used by the scan router.

Run with:  guardrail-auditor serve   (or: python -m guardrail_auditor)
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager

from fastapi import FastAPI, Request, Response

from guardrail_auditor import __version__
from guardrail_auditor.adapters.llm_openai import OpenAICompatibleParser
from guardrail_auditor.api import health, rules, scans
from guardrail_auditor.auth import RateLimiter
from guardrail_auditor.config import Settings
from guardrail_auditor.dashboard import routes as dashboard
from guardrail_auditor.explain import TemplateExplainProvider
from guardrail_auditor.logging_config import configure_logging
from guardrail_auditor.repositories import Database, SchemaMismatchError
from guardrail_auditor.services import ScanService
from guardrail_auditor.services.ports import LLMParser
from guardrail_auditor.services.router import ScanRouter

logger = logging.getLogger("guardrail_auditor.app")

DESCRIPTION = (
    "Scans Terraform and CloudFormation for high-risk misconfigurations (public S3 buckets, "
    "open SSH, unencrypted storage, wildcard IAM and more), stores results in SQLite and "
    "presents a Risk Score dashboard at /dashboard. Send the API key in the X-API-Key header."
)


def build_llm_parser(settings: Settings) -> LLMParser | None:
    """The LLM adapter for the router, or None (deterministic only) when not configured."""
    if not settings.llm_enabled:
        return None
    if settings.llm_provider != "openai-compatible":
        logger.warning("unknown GA_LLM_PROVIDER; LLM path disabled")
        return None
    if not settings.llm_api_key:
        logger.warning("GA_LLM_ENABLED is set but no API key is configured; LLM path disabled")
        return None
    return OpenAICompatibleParser(
        api_key=settings.llm_api_key,
        model=settings.llm_model,
        base_url=settings.llm_base_url,
        timeout_seconds=settings.llm_timeout_seconds,
    )


__all__ = ["SchemaMismatchError", "build_llm_parser", "check_database", "create_app"]


def check_database(settings: Settings) -> None:
    """Open the database (creating or upgrading its schema) and fail on a schema mismatch."""
    database = Database(settings.database_url)
    database.dispose()


def create_app(settings: Settings | None = None, llm_parser: LLMParser | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    configure_logging(settings.log_level)
    database = Database(settings.database_url)
    required_tags = settings.required_tags
    explainer = TemplateExplainProvider()
    llm = llm_parser if llm_parser is not None else build_llm_parser(settings)
    router = ScanRouter(
        llm,
        route_unresolved=settings.llm_route_unresolved,
        max_llm_input_bytes=settings.llm_max_input_bytes,
    )

    @contextmanager
    def scan_services() -> Iterator[ScanService]:
        with database.scan_repository() as repository:
            yield ScanService(repository, required_tags, explainer, router)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not settings.api_key:
            logger.warning("GA_API_KEY is not set: API authentication is DISABLED (dev mode)")
        if settings.seed_demo:
            with scan_services() as service:
                created = service.seed_demo(settings.samples_dir)
            if created:
                logger.info("seeded demo scans", extra={"count": created})
        yield
        database.dispose()

    app = FastAPI(
        title="Enterprise Security Guardrail Auditor",
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.scan_services = scan_services
    app.state.llm_enabled = router.llm_enabled
    app.state.rate_limiter = RateLimiter(settings.rate_limit_per_minute)

    @app.middleware("http")
    async def request_logging(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        start = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": round((time.perf_counter() - start) * 1000, 2),
            },
        )
        return response

    app.include_router(health.router)
    app.include_router(scans.router)
    app.include_router(rules.router)
    app.include_router(dashboard.router)
    return app
