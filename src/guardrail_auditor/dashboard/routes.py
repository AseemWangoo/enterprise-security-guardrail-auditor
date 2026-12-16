"""Dashboard pages."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, status
from fastapi import Path as PathParam
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile

from guardrail_auditor.auth import key_is_valid
from guardrail_auditor.config import Settings
from guardrail_auditor.db.models import ScanRecord
from guardrail_auditor.db.session import get_session
from guardrail_auditor.rules import Severity, all_rules
from guardrail_auditor.services import ScanInputError, UploadedFile, run_scan
from guardrail_auditor.uploads import MAX_DB_ID, TooManyFilesError, read_form

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
router = APIRouter(include_in_schema=False)
SessionDep = Annotated[Session, Depends(get_session)]
SEVERITIES = [s.value for s in Severity]
GRADE_COLORS = {"A": "#16a34a", "B": "#65a30d", "C": "#ca8a04", "D": "#ea580c", "F": "#dc2626"}


def _context(
    request: Request, session: Session, selected: ScanRecord | None, error: str | None = None
) -> dict[str, Any]:
    recent = list(session.scalars(select(ScanRecord).order_by(ScanRecord.id.desc()).limit(25)))
    history = list(reversed(recent))
    chart: dict[str, Any] = {
        "score": selected.risk_score if selected else 0,
        "color": GRADE_COLORS.get(selected.grade, "#64748b") if selected else "#64748b",
        "severities": SEVERITIES,
        "counts": [selected.severity_counts.get(s, 0) for s in SEVERITIES] if selected else [],
        "history_labels": [f"#{s.id}" for s in history],
        "history_scores": [s.risk_score for s in history],
    }
    return {
        "scan": selected,
        "recent": recent,
        "chart": chart,
        "grade_colors": GRADE_COLORS,
        "rule_count": len(all_rules()),
        "auth_enabled": bool(request.app.state.settings.api_key),
        "error": error,
    }


@router.get("/")
def root() -> RedirectResponse:
    return RedirectResponse("/dashboard")


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, session: SessionDep) -> Response:
    latest = session.scalars(select(ScanRecord).order_by(ScanRecord.id.desc()).limit(1)).first()
    return templates.TemplateResponse(request, "dashboard.html", _context(request, session, latest))


@router.get("/dashboard/scans/{scan_id}", response_class=HTMLResponse)
def dashboard_scan(
    scan_id: Annotated[int, PathParam(ge=1, le=MAX_DB_ID)], request: Request, session: SessionDep
) -> Response:
    record = session.get(ScanRecord, scan_id)
    if record is None:
        ctx = _context(request, session, None, error=f"Scan {scan_id} not found")
        return templates.TemplateResponse(request, "dashboard.html", ctx, status_code=404)
    return templates.TemplateResponse(request, "dashboard.html", _context(request, session, record))


@router.post("/dashboard/upload", response_model=None)
async def dashboard_upload(request: Request, session: SessionDep) -> Response:
    settings: Settings = request.app.state.settings
    try:
        form = await read_form(request, settings.max_files)
    except TooManyFilesError as exc:
        ctx = _context(request, session, None, error=str(exc))
        return templates.TemplateResponse(request, "dashboard.html", ctx, status_code=400)
    provided = form.get("api_key")
    error: str | None = None
    uploads: list[UploadedFile] = []
    if not key_is_valid(settings.api_key, provided if isinstance(provided, str) else None):
        error = "Invalid or missing API key"
    else:
        for value in form.getlist("files"):
            if isinstance(value, UploadFile) and value.filename:
                data = await value.read(settings.max_upload_bytes + 1)
                if len(data) > settings.max_upload_bytes:
                    error = f"{value.filename} is too large"
                    break
                uploads.append(UploadedFile(value.filename, data.decode("utf-8", "replace")))
        if not error and not uploads:
            error = "Choose at least one file to scan"
    if not error:
        try:
            record = run_scan(session, None, uploads, settings.required_tags)
        except ScanInputError as exc:
            error = "; ".join(exc.errors)
        else:
            return RedirectResponse(
                f"/dashboard/scans/{record.id}", status_code=status.HTTP_303_SEE_OTHER
            )
    ctx = _context(request, session, None, error=error)
    return templates.TemplateResponse(request, "dashboard.html", ctx, status_code=400)
