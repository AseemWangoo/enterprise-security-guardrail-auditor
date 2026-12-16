"""Shared multipart form reading with the app's own file-count limit."""

from __future__ import annotations

from fastapi import Request
from starlette.datastructures import FormData
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartException

# Largest id SQLite can store; bigger path ids would overflow the driver (a 500) before lookup.
MAX_DB_ID = 2**63 - 1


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
