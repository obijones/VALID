"""Collector registry. Add a new source type by registering its function here
and adding the type name to VALID_SOURCE_TYPES in config.py."""

from __future__ import annotations

import logging
import sqlite3
from typing import Any, Callable

import httpx

from .kev import collect_kev
from .msrc import collect_msrc
from .rss import collect_rss

log = logging.getLogger(__name__)

Collector = Callable[[dict[str, Any], sqlite3.Connection, httpx.Client, dict[str, Any]], dict[str, int]]

COLLECTORS: dict[str, Collector] = {
    "rss": collect_rss,
    "kev": collect_kev,
    "msrc": collect_msrc,
}


def run_collectors(
    sources: list[dict[str, Any]],
    conn: sqlite3.Connection,
    client: httpx.Client,
    defaults: dict[str, Any],
) -> dict[str, Any]:
    """Run each source. One failing source does not stop the others."""
    results: dict[str, Any] = {}
    for src in sources:
        collector = COLLECTORS[src["type"]]
        try:
            results[src["id"]] = collector(src, conn, client, defaults)
            log.info("Collected %s: %s", src["id"], results[src["id"]])
        except Exception as exc:  # noqa: BLE001 - report and continue
            conn.rollback()
            results[src["id"]] = {"error": f"{type(exc).__name__}: {exc}"}
            log.warning("Source %s failed: %s", src["id"], exc)
    return results


def failed_sources(results: dict[str, Any]) -> list[str]:
    """Source ids that raised during collection. The pipeline continues on the
    sources that worked, but the caller reports these and exits non-zero."""
    return [sid for sid, r in results.items() if isinstance(r, dict) and "error" in r]
