"""Neutral web layer shared by the API and the dashboard entry points.

Neither entry point depends on the other; both import from here:
- ``guardrail_auditor.auth``: API-key check (``key_is_valid``, ``require_api_key``) and the
  sliding-window rate limiter (``RateLimiter``, ``rate_limit``, ``rate_limit_exceeded``).
- ``web.uploads``: multipart form reading and upload collection.
- ``web.deps``: the ScanService request dependency and the scan id path parameter.
"""
