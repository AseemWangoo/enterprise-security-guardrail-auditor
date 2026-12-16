"""Health check."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from guardrail_auditor import __version__
from guardrail_auditor.db.session import get_session

router = APIRouter(tags=["health"])


@router.get("/health", summary="Liveness and database check")
def health(session: Annotated[Session, Depends(get_session)]) -> dict[str, str]:
    session.execute(text("SELECT 1"))
    return {"status": "ok", "version": __version__, "database": "ok"}
