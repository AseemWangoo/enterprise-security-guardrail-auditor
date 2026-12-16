"""API-key authentication and a small in-memory rate limiter."""

from __future__ import annotations

import hmac
import threading
import time
from collections import defaultdict, deque
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import APIKeyHeader

API_KEY_HEADER = "X-API-Key"
_api_key_header = APIKeyHeader(name=API_KEY_HEADER, auto_error=False)


def key_is_valid(expected: str | None, provided: str | None) -> bool:
    if not expected:
        return True  # auth disabled (local dev mode); a warning is logged at startup
    return provided is not None and hmac.compare_digest(provided.encode(), expected.encode())


def require_api_key(
    request: Request, api_key: Annotated[str | None, Depends(_api_key_header)]
) -> None:
    if not key_is_valid(request.app.state.settings.api_key, api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )


class RateLimiter:
    """Sliding-window limiter keyed by client address. limit <= 0 disables it."""

    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True


def rate_limit_exceeded(request: Request) -> RateLimiter | None:
    """Count this request against the app-wide limiter; return the limiter if it is over.

    Every limited route (API and dashboard) calls this, so they share one budget per client.
    """
    limiter: RateLimiter = request.app.state.rate_limiter
    client = request.client.host if request.client else "unknown"
    return None if limiter.allow(client) else limiter


def rate_limit(request: Request) -> None:
    limiter = rate_limit_exceeded(request)
    if limiter is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded, try again later",
            headers={"Retry-After": str(int(limiter.window))},
        )
