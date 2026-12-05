"""CISA Vulnrichment enrichment: a fallback CVSS source for CVEs the National
Vulnerability Database (NVD) has not finished analyzing (HANDOFF defect 6).

CISA publishes enrichment for a prioritized subset of CVEs in the GitHub
repository cisagov/vulnrichment, as CVE JSON 5.0 records. A record can carry a
CVSS vector in two places: the CVE Numbering Authority (CNA) container, and an
Authorized Data Publisher (ADP) container, including CISA's own "CISA-ADP". NVD
often lags days behind on a fresh CVE, so this fills the gap while recording
that the vector came from Vulnrichment rather than NVD.

The repository is large but we fetch only the CVEs that still have no NVD CVSS,
one small JSON file each, so the volume is low. Coverage is partial: many CVEs
are not in the repository at all, in which case the item keeps the scoring
defaults, exactly as before this source existed.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from .. import db
from ..cvss import Cvss, parse_vector
from ..http import get_with_retry

log = logging.getLogger(__name__)

# The default branch of cisagov/vulnrichment, confirmed live before coding.
VULNRICHMENT_RAW = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
DELAY = 0.5  # polite spacing between file fetches

_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")

# CVSS keys in a CVE JSON 5.0 metric object, in the version order NVD prefers.
_CVSS_KEYS = ("cvssV3_1", "cvssV4_0", "cvssV3_0")


def cve_path(cve_id: str) -> str | None:
    """Map a CVE id to its path in the repository. The directory bucket is the
    numeric id integer-divided by 1000, so CVE-2024-3400 lives at
    2024/3xxx/CVE-2024-3400.json and CVE-2024-0014 at 2024/0xxx/CVE-2024-0014.json.
    Returns None for a malformed id."""
    m = _CVE_RE.match(cve_id)
    if not m:
        return None
    year, num = m.group(1), int(m.group(2))
    return f"{year}/{num // 1000}xxx/{cve_id}.json"


def _cvss_from_metrics(metrics: list[dict[str, Any]] | None, source: str) -> Cvss | None:
    """First usable CVSS vector in a container's metrics list, preferring v3.1,
    then v4.0, then v3.0 (matching the NVD enricher's order)."""
    for key in _CVSS_KEYS:
        for metric in metrics or []:
            data = metric.get(key)
            if not isinstance(data, dict):
                continue
            vector = data.get("vectorString")
            if not vector:
                continue
            try:
                return parse_vector(vector, data.get("baseScore"), source, origin="vulnrichment")
            except ValueError:
                continue
    return None


def parse_vulnrichment_cvss(raw: dict[str, Any] | None) -> Cvss | None:
    """Pull one CVSS vector out of a CVE JSON 5.0 record. Preference order:
    CISA-ADP (CISA's own adjudicated metric, the authority this tool already
    trusts for KEV and criticality), then the CNA (the vendor's own score),
    then any other ADP. Returns None when no container carries a CVSS vector."""
    if not raw:
        return None
    containers = raw.get("containers") or {}
    adp = containers.get("adp") or []

    cisa = [a for a in adp if (a.get("providerMetadata") or {}).get("shortName") == "CISA-ADP"]
    for a in cisa:
        cvss = _cvss_from_metrics(a.get("metrics"), "CISA-ADP")
        if cvss:
            return cvss

    cna = containers.get("cna") or {}
    cna_name = (cna.get("providerMetadata") or {}).get("shortName") or "CNA"
    cvss = _cvss_from_metrics(cna.get("metrics"), cna_name)
    if cvss:
        return cvss

    for a in adp:
        if a in cisa:
            continue
        name = (a.get("providerMetadata") or {}).get("shortName") or "ADP"
        cvss = _cvss_from_metrics(a.get("metrics"), name)
        if cvss:
            return cvss
    return None


def fetch_vulnrichment(client: httpx.Client, cve_id: str) -> dict[str, Any] | None:
    """Fetch one CVE's record. Returns None when the id is malformed or the
    repository has no file for it (HTTP 404). Raises on other HTTP failures,
    which the caller turns into a counted error, never a crash."""
    path = cve_path(cve_id)
    if path is None:
        return None
    resp = get_with_retry(client, f"{VULNRICHMENT_RAW}/{path}")
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


def _is_fresh(fetched_at: str, max_age_hours: float) -> bool:
    try:
        ts = datetime.fromisoformat(fetched_at)
    except ValueError:
        return False
    return datetime.now(timezone.utc) - ts < timedelta(hours=max_age_hours)


def enrich_vulnrichment(
    conn: sqlite3.Connection,
    client: httpx.Client,
    cve_ids: list[str],
    max_age_hours: float = 24,
    sleep: bool = True,
) -> dict[str, int]:
    """Fetch and store Vulnrichment records for `cve_ids` (the caller passes only
    CVEs that still lack an NVD CVSS). A 404 is cached as 'not found' with the
    same freshness window, so a record CISA adds later is picked up on a run a
    day on. Failures are logged and counted, never raised."""
    stats = {"fetched": 0, "cached": 0, "not_found": 0, "errors": 0}
    first = True
    for cve in cve_ids:
        row = db.get_vulnrichment(conn, cve)
        if row and _is_fresh(row["fetched_at"], max_age_hours):
            stats["cached"] += 1
            continue
        if sleep and not first:
            time.sleep(DELAY)
        first = False
        try:
            raw = fetch_vulnrichment(client, cve)
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("Vulnrichment lookup failed for %s: %s", cve, exc)
            stats["errors"] += 1
            continue
        db.save_vulnrichment(conn, cve, raw)
        conn.commit()
        stats["fetched" if raw else "not_found"] += 1
    return stats


def load_vulnrichment_cvss(conn: sqlite3.Connection, cve_id: str) -> Cvss | None:
    """The CVSS vector stored for `cve_id`, or None if we have no record or the
    record carries no vector."""
    row = db.get_vulnrichment(conn, cve_id)
    if not row or not row["found"]:
        return None
    return parse_vulnrichment_cvss(json.loads(row["raw_json"]))
