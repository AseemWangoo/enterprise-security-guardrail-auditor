"""FastAPI application factory.

Run with:  uvicorn guardrail_auditor.main:create_app --factory --reload
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

from guardrail_auditor import __version__
from guardrail_auditor.api import health, rules, scans
from guardrail_auditor.auth import RateLimiter
from guardrail_auditor.config import Settings
from guardrail_auditor.dashboard import routes as dashboard
from guardrail_auditor.db.session import create_db_engine, make_session_factory
from guardrail_auditor.logging_config import configure_logging
from guardrail_auditor.services import seed_demo

logger = logging.getLogger("guardrail_auditor.app")

DESCRIPTION = (
    "Scans Terraform and CloudFormation for high-risk misconfigurations (public S3 buckets, "
    "open SSH, unencrypted storage, wildcard IAM and more), stores results in SQLite and "
    "presents a Risk Score dashboard at /dashboard. Send the API key in the X-API-Key header."
)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    configure_logging(settings.log_level)
    engine = create_db_engine(settings.database_url)
    session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not settings.api_key:
            logger.warning("GA_API_KEY is not set: API authentication is DISABLED (dev mode)")
        if settings.seed_demo:
            created = seed_demo(session_factory, settings.samples_dir, settings.required_tags)
            if created:
                logger.info("seeded demo scans", extra={"count": created})
        yield
        engine.dispose()

    app = FastAPI(
        title="Enterprise Security Guardrail Auditor",
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.session_factory = session_factory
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
