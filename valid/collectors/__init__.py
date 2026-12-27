"""Collector registry. Add a new source type by registering its function here
and adding the type name to VALID_SOURCE_TYPES in config.py."""

from __future__ import annotations

import json
import logging
import sqlite3
from typing import Any, Callable

import httpx

from .. import db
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


def _http_code(exc: BaseException) -> int | None:
    resp = getattr(exc, "response", None)
    code = getattr(resp, "status_code", None)
    return int(code) if isinstance(code, int) else None


def _record_fetch(
    conn: sqlite3.Connection, src_id: str, started_at: str, result: dict[str, Any],
    run_id: int | None,
) -> None:
    """Best-effort: a failure to record a fetch outcome must never fail collection
    or roll back the collected rows (it also tolerates a database that predates the
    source_fetch table)."""
    try:
        if not db.has_table(conn, "source_fetch"):
            return
        err = result.get("error")
        # Collector result keys vary by type (rss: seen/new; kev: new_items;
        # msrc: cves_seen). Map the common ones; stats_json keeps the full dict
        # either way, so the Sources tab can read whatever a type reports.
        seen = result.get("seen", result.get("cves_seen"))
        new = result.get("new", result.get("new_items"))
        db.record_source_fetch(
            conn, run_id=run_id, source_id=src_id, started_at=started_at,
            finished_at=db.utcnow(precise=True),
            status="error" if err else "ok",
            http_code=result.get("http_code"),
            items_seen=seen,
            items_new=new,
            error=err,
            stats_json=json.dumps(result, default=str),
        )
    except Exception as exc:  # noqa: BLE001 - never let bookkeeping break collection
        log.warning("source_fetch record for %s failed: %s", src_id, exc)


def run_collectors(
    sources: list[dict[str, Any]],
    conn: sqlite3.Connection,
    client: httpx.Client,
    defaults: dict[str, Any],
    run_id: int | None = None,
) -> dict[str, Any]:
    """Run each source. One failing source does not stop the others. Each attempt's
    outcome is also recorded to source_fetch for the dashboard's Sources tab."""
    results: dict[str, Any] = {}
    for src in sources:
        collector = COLLECTORS[src["type"]]
        started_at = db.utcnow(precise=True)
        try:
            results[src["id"]] = collector(src, conn, client, defaults)
            log.info("Collected %s: %s", src["id"], results[src["id"]])
        except Exception as exc:  # noqa: BLE001 - report and continue
            conn.rollback()
            results[src["id"]] = {
                "error": f"{type(exc).__name__}: {exc}", "http_code": _http_code(exc)}
            log.warning("Source %s failed: %s", src["id"], exc)
        _record_fetch(conn, src["id"], started_at, results[src["id"]], run_id)
    return results


def failed_sources(results: dict[str, Any]) -> list[str]:
    """Source ids that raised during collection. The pipeline continues on the
    sources that worked, but the caller reports these and exits non-zero."""
    return [sid for sid, r in results.items() if isinstance(r, dict) and "error" in r]
