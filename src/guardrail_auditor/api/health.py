"""Health check."""

from __future__ import annotations

from fastapi import APIRouter

from guardrail_auditor import __version__
from guardrail_auditor.web.deps import ScanServiceDep

router = APIRouter(tags=["health"])


@router.get("/health", summary="Liveness and database check")
def health(service: ScanServiceDep) -> dict[str, str]:
    service.check_storage()
    return {"status": "ok", "version": __version__, "database": "ok"}
