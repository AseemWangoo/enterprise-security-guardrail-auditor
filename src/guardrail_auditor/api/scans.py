"""Scan endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from guardrail_auditor.api.schemas import (
    ExplanationOut,
    ScanDetail,
    ScanRequestIn,
    ScanSummary,
    to_detail,
    to_summary,
)
from guardrail_auditor.auth import rate_limit, require_api_key
from guardrail_auditor.config import Settings
from guardrail_auditor.services import ScanInputError, UploadedFile
from guardrail_auditor.web.deps import IdParam, ScanServiceDep
from guardrail_auditor.web.uploads import TooManyFilesError, collect_uploads, read_form

router = APIRouter(prefix="/api/v1", tags=["scans"], dependencies=[Depends(require_api_key)])

_REQUEST_BODY_DOC: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["files"],
                    "properties": {
                        "files": {"type": "array", "items": {"type": "string", "format": "binary"}},
                        "name": {"type": "string"},
                    },
                }
            },
            "application/json": {"schema": ScanRequestIn.model_json_schema()},
        },
    }
}


def _too_large(filename: str, limit: int) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        detail=f"{filename} exceeds the {limit} byte upload limit",
    )


async def _read_upload(
    request: Request, settings: Settings
) -> tuple[str | None, list[UploadedFile]]:
    content_type = request.headers.get("content-type", "")
    files: list[UploadedFile] = []
    if content_type.startswith("application/json"):
        try:
            payload = ScanRequestIn.model_validate(await request.json())
        except ValidationError as exc:
            raise RequestValidationError(exc.errors()) from exc
        except ValueError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "Body is not valid JSON"
            ) from exc
        for item in payload.files:
            if len(item.content.encode()) > settings.max_upload_bytes:
                raise _too_large(item.filename, settings.max_upload_bytes)
            files.append(UploadedFile(item.filename, item.content))
        return payload.name, files
    if content_type.startswith("multipart/form-data"):
        try:
            form = await read_form(request, settings.max_files)
        except TooManyFilesError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        name = form.get("name")
        collected = await collect_uploads(
            form, settings, skip_unnamed=False, replace_invalid_utf8=False
        )
        if collected.too_large is not None:
            raise _too_large(collected.too_large, settings.max_upload_bytes)
        if collected.not_utf8 is not None:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, f"{collected.not_utf8} is not UTF-8 text"
            )
        files.extend(collected.files)
        return (name if isinstance(name, str) and name else None), files
    raise HTTPException(
        status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        "Use multipart/form-data (field 'files') or application/json",
    )


async def read_scan_upload(request: Request) -> tuple[str | None, list[UploadedFile]]:
    """Async dependency: read the request body on the event loop for the synchronous route.

    Route dependencies run in order, so the rate limit (listed first) is still checked before
    the body is read.
    """
    settings: Settings = request.app.state.settings
    return await _read_upload(request, settings)


UploadDep = Annotated[tuple[str | None, list[UploadedFile]], Depends(read_scan_upload)]


@router.post(
    "/scans",
    status_code=status.HTTP_201_CREATED,
    response_model=ScanDetail,
    dependencies=[Depends(rate_limit)],
    openapi_extra=_REQUEST_BODY_DOC,
    summary="Scan Terraform / CloudFormation files",
)
def create_scan(request: Request, upload: UploadDep, service: ScanServiceDep) -> ScanDetail:
    """Upload one or more .tf / .yaml / .yml / .json / .template files and get a Risk Score."""
    # A plain def, so FastAPI runs the blocking scan (parsing, rules, SQLite) in its thread pool
    # instead of on the event loop.
    settings: Settings = request.app.state.settings
    name, files = upload
    if not files:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "No files were provided")
    if len(files) > settings.max_files:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"At most {settings.max_files} files per scan"
        )
    try:
        record = service.run_scan(name, files)
    except ScanInputError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"message": "No file could be parsed", "errors": exc.errors},
        ) from exc
    return to_detail(record)


@router.get("/scans", response_model=list[ScanSummary], summary="List scans (newest first)")
def list_scans(
    service: ScanServiceDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ScanSummary]:
    return [to_summary(r) for r in service.list_scans(limit, offset)]


@router.get("/scans/{scan_id}", response_model=ScanDetail, summary="Scan detail with findings")
def get_scan(scan_id: IdParam, service: ScanServiceDep) -> ScanDetail:
    record = service.get_scan(scan_id)
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Scan {scan_id} not found")
    return to_detail(record)


@router.get(
    "/scans/{scan_id}/findings/{finding_id}/explain",
    response_model=ExplanationOut,
    summary="Plain-English explanation of one finding (offline template provider)",
)
def explain_finding(
    scan_id: IdParam, finding_id: IdParam, service: ScanServiceDep
) -> ExplanationOut:
    explanation = service.explain_finding(scan_id, finding_id)
    if explanation is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Finding {finding_id} not found")
    return ExplanationOut(
        finding_id=explanation.finding_id,
        provider=explanation.provider,
        explanation=explanation.explanation,
    )
