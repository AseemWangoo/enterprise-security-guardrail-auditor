"""FastAPI dependencies: hand each request a ScanService built by the composition root."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from typing import Annotated

from fastapi import Depends, Path, Request

from guardrail_auditor.services import MAX_ID, ScanService

ScanServiceFactory = Callable[[], AbstractContextManager[ScanService]]


def get_scan_service(request: Request) -> Iterator[ScanService]:
    factory: ScanServiceFactory = request.app.state.scan_services
    with factory() as service:
        yield service


ScanServiceDep = Annotated[ScanService, Depends(get_scan_service)]
IdParam = Annotated[int, Path(ge=1, le=MAX_ID)]
