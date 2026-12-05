"""National Vulnerability Database (NVD) API 2.0 enrichment.

Without an API key NVD allows about 5 requests per 30 seconds; with a free key
(set NVD_API_KEY) about 50. The client spaces calls to stay under those limits.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from .. import db
from ..cvss import Cvss, parse_vector
from ..http import get_with_retry

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DELAY_NO_KEY = 6.5
DELAY_WITH_KEY = 0.7

# Statuses where NVD has not finished analysis: CVSS, CPE and reference tags
# may be missing or come only from the CVE Numbering Authority (CNA).
UNANALYZED = {"Received", "Awaiting Analysis", "Undergoing Analysis", "Deferred"}
# Statuses where the CVE has been withdrawn and should not be scored as real.
REJECTED = {"Rejected"}


@dataclass
class NvdInfo:
    cve_id: str
    description: str | None
    published: str | None
    status: str | None
    cvss: Cvss | None
    references: list[dict[str, Any]] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)

    @property
    def analyzed(self) -> bool:
        return self.status not in UNANALYZED and self.status not in REJECTED

    @property
    def rejected(self) -> bool:
        return self.status in REJECTED

    def refs_with_tag(self, tag: str) -> list[str]:
        return [r["url"] for r in self.references if tag in (r.get("tags") or [])]

    def cpe_vendor_products(self) -> list[str]:
        """'cpe:2.3:a:fortinet:fortios:...' -> 'fortinet fortios'."""
        out = []
        for cpe in self.cpes:
            parts = cpe.split(":")
            if len(parts) > 4:
                text = f"{parts[3]} {parts[4]}".replace("_", " ")
                text = re.sub(r"\\(.)", r"\1", text)  # unescape CPE escapes
                if text not in out:
                    out.append(text)
        return out


def _pick_metric(metrics: dict[str, Any]) -> Cvss | None:
    """Prefer CVSS v3.1, then v4.0, then v3.0. Within a version prefer NVD's
    own 'Primary' score over a 'Secondary' (CNA) score."""
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda e: 0 if e.get("type") == "Primary" else 1)
        for e in entries:
            data = e.get("cvssData") or {}
            vector = data.get("vectorString")
            if not vector:
                continue
            try:
                return parse_vector(vector, data.get("baseScore"), e.get("source"), origin="nvd")
            except ValueError:
                continue
    return None


def _collect_cpes(configurations: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []

    def walk(node: dict[str, Any]) -> None:
        for match in node.get("cpeMatch", []) or []:
            crit = match.get("criteria")
            if crit and match.get("vulnerable", True) and crit not in out:
                out.append(crit)
        for child in node.get("nodes", []) or []:
            walk(child)

    for conf in configurations or []:
        for node in conf.get("nodes", []) or []:
            walk(node)
    return out


def parse_nvd(cve_id: str, raw: dict[str, Any] | None) -> NvdInfo | None:
    if not raw:
        return None
    desc = next(
        (d.get("value") for d in raw.get("descriptions", []) if d.get("lang") == "en"), None
    )
    return NvdInfo(
        cve_id=cve_id,
        description=desc,
        published=raw.get("published"),
        status=raw.get("vulnStatus"),
        cvss=_pick_metric(raw.get("metrics") or {}),
        references=[
            {"url": r.get("url"), "tags": r.get("tags") or []} for r in raw.get("references", [])
        ],
        cpes=_collect_cpes(raw.get("configurations") or []),
    )


def fetch_nvd(client: httpx.Client, cve_id: str, api_key: str | None) -> dict[str, Any] | None:
    headers = {"apiKey": api_key} if api_key else None
    resp = get_with_retry(client, NVD_URL, params={"cveId": cve_id}, headers=headers)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities") or []
    return vulns[0].get("cve") if vulns else None


def _is_fresh(fetched_at: str, max_age_hours: float) -> bool:
    try:
        ts = datetime.fromisoformat(fetched_at)
    except ValueError:
        return False
    return datetime.now(timezone.utc) - ts < timedelta(hours=max_age_hours)


def enrich_nvd(
    conn: sqlite3.Connection,
    client: httpx.Client,
    cve_ids: list[str],
    api_key: str | None,
    max_age_hours: float = 24,
    sleep: bool = True,
) -> dict[str, int]:
    stats = {"fetched": 0, "cached": 0, "not_found": 0, "errors": 0}
    delay = DELAY_WITH_KEY if api_key else DELAY_NO_KEY
    first = True
    for cve in cve_ids:
        row = db.get_nvd(conn, cve)
        if row and _is_fresh(row["fetched_at"], max_age_hours):
            stats["cached"] += 1
            continue
        if sleep and not first:
            time.sleep(delay)
        first = False
        try:
            raw = fetch_nvd(client, cve, api_key)
        except (httpx.HTTPError, ValueError) as exc:
            # ValueError covers a 200 response with a non-JSON body (a maintenance
            # or proxy page), which .json() raises as json.JSONDecodeError.
            log.warning("NVD lookup failed for %s: %s", cve, exc)
            stats["errors"] += 1
            continue
        db.save_nvd(conn, cve, raw)
        conn.commit()
        stats["fetched" if raw else "not_found"] += 1
    return stats


def load_nvd(conn: sqlite3.Connection, cve_id: str) -> NvdInfo | None:
    row = db.get_nvd(conn, cve_id)
    if not row or not row["found"]:
        return None
    return parse_nvd(cve_id, json.loads(row["raw_json"]))
