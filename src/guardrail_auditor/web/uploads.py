"""Shared multipart form reading and upload collection (API and dashboard)."""

from __future__ import annotations

from dataclasses import dataclass, field

from fastapi import Request
from starlette.datastructures import FormData, UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartException

from guardrail_auditor.config import Settings
from guardrail_auditor.services import UploadedFile


class TooManyFilesError(Exception):
    """The upload carried more files than settings.max_files."""

    def __init__(self, max_files: int) -> None:
        super().__init__(f"At most {max_files} files per scan")
        self.max_files = max_files


async def read_form(request: Request, max_files: int) -> FormData:
    """Read a multipart form, turning Starlette's file-count error into TooManyFilesError."""
    try:
        return await request.form(max_files=max_files)
    except (StarletteHTTPException, MultiPartException) as exc:
        detail = getattr(exc, "detail", None) or getattr(exc, "message", "")
        if "Too many files" in str(detail):
            raise TooManyFilesError(max_files) from exc
        raise


@dataclass
class MultipartUploads:
    """Files read from a multipart form, plus the first problem found (if any)."""

    files: list[UploadedFile] = field(default_factory=list)
    too_large: str | None = None
    not_utf8: str | None = None


async def collect_uploads(
    form: FormData, settings: Settings, *, skip_unnamed: bool, replace_invalid_utf8: bool
) -> MultipartUploads:
    """Read the ``files`` parts of a form, stopping at the first file over the size limit.

    ``skip_unnamed`` ignores parts without a filename (browser forms send an empty part when no
    file is chosen). Invalid UTF-8 is replaced when ``replace_invalid_utf8`` is set, otherwise
    the filename is reported in ``not_utf8``.
    """
    result = MultipartUploads()
    for value in form.getlist("files"):
        if not isinstance(value, UploadFile) or (skip_unnamed and not value.filename):
            continue
        filename = value.filename or "upload"
        data = await value.read(settings.max_upload_bytes + 1)
        if len(data) > settings.max_upload_bytes:
            result.too_large = filename
            break
        if replace_invalid_utf8:
            result.files.append(UploadedFile(filename, data.decode("utf-8", "replace")))
            continue
        try:
            result.files.append(UploadedFile(filename, data.decode("utf-8")))
        except UnicodeDecodeError:
            result.not_utf8 = filename
            break
    return result
