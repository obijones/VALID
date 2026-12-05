"""FIRST Exploit Prediction Scoring System (EPSS) enrichment."""

from __future__ import annotations

import logging
import sqlite3

import httpx

from .. import db
from ..http import get_with_retry

log = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
BATCH = 100


def enrich_epss(conn: sqlite3.Connection, client: httpx.Client, cve_ids: list[str]) -> dict[str, int]:
    """EPSS scores change daily, so this refreshes every CVE on each run.
    A CVE with no EPSS score yet is stored with null values."""
    stats = {"scored": 0, "no_score": 0, "errors": 0}
    for i in range(0, len(cve_ids), BATCH):
        chunk = cve_ids[i : i + BATCH]
        try:
            resp = get_with_retry(client, EPSS_URL, params={"cve": ",".join(chunk)})
            resp.raise_for_status()
            data = resp.json().get("data") or []
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("EPSS lookup failed for %d CVEs: %s", len(chunk), exc)
            stats["errors"] += len(chunk)
            continue
        by_cve = {d["cve"].upper(): d for d in data if d.get("cve")}
        for cve in chunk:
            d = by_cve.get(cve)
            if d:
                db.save_epss(conn, cve, float(d["epss"]), float(d["percentile"]), d.get("date"))
                stats["scored"] += 1
            else:
                db.save_epss(conn, cve, None, None, None)
                stats["no_score"] += 1
        conn.commit()
    return stats
