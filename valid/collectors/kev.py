"""CISA Known Exploited Vulnerabilities (KEV) catalog collector."""

from __future__ import annotations

import sqlite3
from datetime import date, timedelta
from typing import Any

import httpx

from .. import db
from ..http import get_with_retry


def collect_kev(
    source: dict[str, Any],
    conn: sqlite3.Connection,
    client: httpx.Client,
    defaults: dict[str, Any],
    today: date | None = None,
) -> dict[str, int]:
    opts = source.get("options") or {}
    lookback = int(opts.get("lookback_days", 30))
    today = today or date.today()
    cutoff = today - timedelta(days=lookback)

    resp = get_with_retry(client, source["url"])
    resp.raise_for_status()
    catalog = resp.json()
    entries = catalog.get("vulnerabilities", [])

    stats = {"catalog_entries": len(entries), "new_items": 0}
    for entry in entries:
        if not entry.get("cveID"):
            continue
        # Store every entry so news CVEs can be checked against KEV.
        changed = db.upsert_kev(conn, entry)
        try:
            added = date.fromisoformat(entry.get("dateAdded", ""))
        except ValueError:
            continue
        if added >= cutoff:
            cve = entry["cveID"].upper()
            existed = conn.execute("SELECT 1 FROM items WHERE cve_id = ?", (cve,)).fetchone()
            db.upsert_item(conn, cve, source["id"])
            if not existed:
                # A new item already gets last_activity from upsert_item.
                stats["new_items"] += 1
            elif changed:
                # Existing item, but the catalog content changed (for example a
                # new ransomware flag): count it as activity. Unchanged re-upserts
                # of the lookback window do not bump, so items do not stay active
                # forever.
                db.bump_item_activity(conn, cve)

    conn.commit()
    return stats
