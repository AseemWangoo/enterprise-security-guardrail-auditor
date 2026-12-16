"""Dashboard pages."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from guardrail_auditor.auth import key_is_valid, rate_limit_exceeded
from guardrail_auditor.config import Settings
from guardrail_auditor.rules import Severity, all_rules
from guardrail_auditor.services import (
    ScanDetailView,
    ScanInputError,
    ScanService,
    UploadedFile,
)
from guardrail_auditor.web.deps import IdParam, ScanServiceDep
from guardrail_auditor.web.uploads import (
    TooManyFilesError,
    collect_uploads,
    read_form,
)

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
router = APIRouter(include_in_schema=False)
SEVERITIES = [s.value for s in Severity]
GRADE_COLORS = {"A": "#16a34a", "B": "#65a30d", "C": "#ca8a04", "D": "#ea580c", "F": "#dc2626"}


def _context(
    request: Request,
    service: ScanService,
    selected: ScanDetailView | None,
    error: str | None = None,
) -> dict[str, Any]:
    recent = service.list_scans(25)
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
def dashboard(request: Request, service: ScanServiceDep) -> Response:
    latest = service.latest_scan()
    return templates.TemplateResponse(request, "dashboard.html", _context(request, service, latest))


@router.get("/dashboard/scans/{scan_id}", response_class=HTMLResponse)
def dashboard_scan(scan_id: IdParam, request: Request, service: ScanServiceDep) -> Response:
    record = service.get_scan(scan_id)
    if record is None:
        ctx = _context(request, service, None, error=f"Scan {scan_id} not found")
        return templates.TemplateResponse(request, "dashboard.html", ctx, status_code=404)
    return templates.TemplateResponse(request, "dashboard.html", _context(request, service, record))


@router.post("/dashboard/upload", response_model=None)
async def dashboard_upload(request: Request, service: ScanServiceDep) -> Response:
    settings: Settings = request.app.state.settings
    limited = rate_limit_exceeded(request)
    if limited is not None:
        ctx = _context(request, service, None, error="Rate limit exceeded, try again later")
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            ctx,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(int(limited.window))},
        )
    try:
        form = await read_form(request, settings.max_files)
    except TooManyFilesError as exc:
        ctx = _context(request, service, None, error=str(exc))
        return templates.TemplateResponse(request, "dashboard.html", ctx, status_code=400)
    provided = form.get("api_key")
    error: str | None = None
    uploads: list[UploadedFile] = []
    if not key_is_valid(settings.api_key, provided if isinstance(provided, str) else None):
        error = "Invalid or missing API key"
    else:
        collected = await collect_uploads(
            form, settings, skip_unnamed=True, replace_invalid_utf8=True
        )
        uploads = collected.files
        if collected.too_large is not None:
            error = f"{collected.too_large} is too large"
        if not error and not uploads:
            error = "Choose at least one file to scan"
    if not error:
        try:
            record = service.run_scan(None, uploads)
        except ScanInputError as exc:
            error = "; ".join(exc.errors)
        else:
            return RedirectResponse(
                f"/dashboard/scans/{record.id}", status_code=status.HTTP_303_SEE_OTHER
            )
    ctx = _context(request, service, None, error=error)
    return templates.TemplateResponse(request, "dashboard.html", ctx, status_code=400)
