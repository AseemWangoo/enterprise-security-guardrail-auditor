"""FastAPI application factory and composition root.

The only module that wires the layers together: it builds the SQLAlchemy-backed repository
and hands the entry points a factory of ScanService objects. It also chooses the
ExplainProvider implementation (the offline TemplateExplainProvider).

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
from guardrail_auditor.api import health, rules, scans
from guardrail_auditor.auth import RateLimiter
from guardrail_auditor.config import Settings
from guardrail_auditor.dashboard import routes as dashboard
from guardrail_auditor.explain import TemplateExplainProvider
from guardrail_auditor.logging_config import configure_logging
from guardrail_auditor.repositories import Database
from guardrail_auditor.services import ScanService

logger = logging.getLogger("guardrail_auditor.app")

DESCRIPTION = (
    "Scans Terraform and CloudFormation for high-risk misconfigurations (public S3 buckets, "
    "open SSH, unencrypted storage, wildcard IAM and more), stores results in SQLite and "
    "presents a Risk Score dashboard at /dashboard. Send the API key in the X-API-Key header."
)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    configure_logging(settings.log_level)
    database = Database(settings.database_url)
    required_tags = settings.required_tags
    explainer = TemplateExplainProvider()

    @contextmanager
    def scan_services() -> Iterator[ScanService]:
        with database.scan_repository() as repository:
            yield ScanService(repository, required_tags, explainer)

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
