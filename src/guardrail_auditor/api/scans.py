"""Scan endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile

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
from guardrail_auditor.db.models import FindingRecord, ScanRecord
from guardrail_auditor.db.session import get_session
from guardrail_auditor.explain import TemplateExplainProvider
from guardrail_auditor.services import ScanInputError, UploadedFile, run_scan
from guardrail_auditor.uploads import MAX_DB_ID, TooManyFilesError, read_form

IdParam = Annotated[int, Path(ge=1, le=MAX_DB_ID)]

router = APIRouter(prefix="/api/v1", tags=["scans"], dependencies=[Depends(require_api_key)])
SessionDep = Annotated[Session, Depends(get_session)]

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
        for value in form.getlist("files"):
            if not isinstance(value, UploadFile):
                continue
            filename = value.filename or "upload"
            data = await value.read(settings.max_upload_bytes + 1)
            if len(data) > settings.max_upload_bytes:
                raise _too_large(filename, settings.max_upload_bytes)
            try:
                files.append(UploadedFile(filename, data.decode("utf-8")))
            except UnicodeDecodeError as exc:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, f"{filename} is not UTF-8 text"
                ) from exc
        return (name if isinstance(name, str) and name else None), files
    raise HTTPException(
        status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        "Use multipart/form-data (field 'files') or application/json",
    )


@router.post(
    "/scans",
    status_code=status.HTTP_201_CREATED,
    response_model=ScanDetail,
    dependencies=[Depends(rate_limit)],
    openapi_extra=_REQUEST_BODY_DOC,
    summary="Scan Terraform / CloudFormation files",
)
async def create_scan(request: Request, session: SessionDep) -> ScanDetail:
    """Upload one or more .tf / .yaml / .yml / .json / .template files and get a Risk Score."""
    settings: Settings = request.app.state.settings
    name, files = await _read_upload(request, settings)
    if not files:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "No files were provided")
    if len(files) > settings.max_files:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"At most {settings.max_files} files per scan"
        )
    try:
        record = run_scan(session, name, files, settings.required_tags)
    except ScanInputError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"message": "No file could be parsed", "errors": exc.errors},
        ) from exc
    return to_detail(record)


@router.get("/scans", response_model=list[ScanSummary], summary="List scans (newest first)")
def list_scans(
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ScanSummary]:
    stmt = select(ScanRecord).order_by(ScanRecord.id.desc()).limit(limit).offset(offset)
    return [to_summary(r) for r in session.scalars(stmt)]


def _get_scan(session: Session, scan_id: int) -> ScanRecord:
    record = session.get(ScanRecord, scan_id)
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Scan {scan_id} not found")
    return record


@router.get("/scans/{scan_id}", response_model=ScanDetail, summary="Scan detail with findings")
def get_scan(scan_id: IdParam, session: SessionDep) -> ScanDetail:
    return to_detail(_get_scan(session, scan_id))


@router.get(
    "/scans/{scan_id}/findings/{finding_id}/explain",
    response_model=ExplanationOut,
    summary="Plain-English explanation of one finding (offline template provider)",
)
def explain_finding(scan_id: IdParam, finding_id: IdParam, session: SessionDep) -> ExplanationOut:
    finding = session.get(FindingRecord, finding_id)
    if finding is None or finding.scan_id != scan_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Finding {finding_id} not found")
    provider = TemplateExplainProvider()
    return ExplanationOut(
        finding_id=finding.id, provider=provider.name, explanation=provider.explain(finding)
    )
