"""Shared HTTP client. Honors HTTPS_PROXY and the system CA bundle."""

from __future__ import annotations

import time
from typing import Any

import httpx


def make_client(defaults: dict[str, Any], transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(
        headers={"User-Agent": defaults.get("user_agent", "newscarver/0.1")},
        timeout=defaults.get("timeout_seconds", 30),
        follow_redirects=True,
        transport=transport,
    )


def get_with_retry(
    client: httpx.Client,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    attempts: int = 3,
    backoff_seconds: float = 6.0,
) -> httpx.Response:
    """GET with retries on 429, 5xx and network errors. Raises on final failure."""
    last_exc: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            resp = client.get(url, params=params, headers=headers)
            if resp.status_code == 429 or resp.status_code >= 500:
                raise httpx.HTTPStatusError(
                    f"HTTP {resp.status_code}", request=resp.request, response=resp
                )
            return resp
        except (httpx.TransportError, httpx.HTTPStatusError) as exc:
            last_exc = exc
            if attempt < attempts:
                time.sleep(backoff_seconds * attempt)
    assert last_exc is not None
    raise last_exc
