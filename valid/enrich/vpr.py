"""Tenable Vulnerability Priority Rating (VPR) enrichment, for the CVE Matrix
proof of concept only.

VPR is published on Tenable's public plugin pages, not its CVE pages, and it is a
per-plugin value. The per-CVE plugin list page embeds everything needed in a single
Next.js ``__NEXT_DATA__`` JSON blob, so one GET per CVE is enough: for each plugin it
carries ``vpr_score`` and a ``references`` list from which the plugin's CVE set is read.

A plugin that covers exactly one CVE gives that CVE a clean VPR ('found'). A plugin that
covers several CVEs reports the highest VPR among them, so for any single member it is
treated as an upper bound ('approx'). This is display only: VPR never feeds CARVER,
tiering, alerts or EEI.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time

import httpx

from .. import db
from ..http import get_with_retry

log = logging.getLogger(__name__)

# One request per CVE: the list page carries each plugin's VPR and CVE set.
PLUGINS_URL = "https://www.tenable.com/cve/{cve}/plugins"
# A generic, non-browser User-Agent: do not send the project description to a third
# party. (The configured client UA names the project; override it here.)
USER_AGENT = "valid/0.1"

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
# The __NEXT_DATA__ script tag carries a per-response nonce attribute, so match on the
# id and allow any other attributes rather than a fixed attribute string.
_NEXT_DATA_RE = re.compile(
    r'<script[^>]*id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S
)


def _next_data(body: str) -> dict | None:
    m = _NEXT_DATA_RE.search(body)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except ValueError:
        return None


def _cve_set(source: dict) -> set[str]:
    """The set of CVE ids a plugin references, read from its ``references`` list."""
    out: set[str] = set()
    for ref in source.get("references") or []:
        if not isinstance(ref, dict):
            continue
        rid = str(ref.get("id") or "")
        if (ref.get("id_type") or "").upper() == "CVE" and _CVE_RE.fullmatch(rid):
            out.add(rid.upper())
        elif _CVE_RE.fullmatch(rid):
            out.add(rid.upper())
    return out


def _to_float(value) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def classify(data: dict | None, cve_id: str) -> dict:
    """Decide this CVE's VPR from the parsed list-page JSON. Returns a dict with
    status in {'found','approx','none'} plus the score fields. Never raises."""
    cve = cve_id.upper()
    plugins = []
    if isinstance(data, dict):
        pp = (data.get("props") or {}).get("pageProps") or {}
        plugins = pp.get("plugins") or []
    single: list[tuple[float, str]] = []      # (vpr, plugin_id) for single-CVE plugins
    rollup: list[tuple[float, str, int]] = []  # (vpr, plugin_id, cve_count) for rollups
    for hit in plugins:
        if not isinstance(hit, dict):
            continue
        src = hit.get("_source") or {}
        vpr = _to_float(src.get("vpr_score"))
        if vpr is None:
            continue
        cset = _cve_set(src)
        if cve not in cset:
            continue
        pid = str(hit.get("_id") or src.get("script_id") or "")
        if cset == {cve}:
            single.append((vpr, pid))
        else:
            rollup.append((vpr, pid, len(cset)))
    if single:
        # Single-CVE plugins should agree; take the max defensively.
        vpr, pid = max(single, key=lambda t: t[0])
        sev, pct = _severity_percentile(plugins, pid)
        return {"status": "found", "vpr_score": vpr, "vpr_severity": sev,
                "vpr_percentile": pct, "plugin_id": pid, "cve_count": 1}
    if rollup:
        # Only rollup plugins: the lowest is the tightest upper bound for this CVE.
        vpr, pid, count = min(rollup, key=lambda t: t[0])
        sev, pct = _severity_percentile(plugins, pid)
        return {"status": "approx", "vpr_score": vpr, "vpr_severity": sev,
                "vpr_percentile": pct, "plugin_id": pid, "cve_count": count}
    return {"status": "none", "vpr_score": None, "vpr_severity": None,
            "vpr_percentile": None, "plugin_id": None, "cve_count": None}


def _severity_percentile(plugins: list, plugin_id: str) -> tuple[str | None, float | None]:
    for hit in plugins:
        if isinstance(hit, dict) and str(hit.get("_id") or "") == plugin_id:
            src = hit.get("_source") or {}
            return src.get("vpr_severity"), _to_float(src.get("vpr_percentile"))
    return None, None


# Statuses that count as a completed check (skipped unless refresh=True).
_DONE = ("found", "approx", "none")


def _worklist(conn, cve_ids: list[str], refresh: bool) -> list[str]:
    """CVEs still needing a lookup, never-checked and errored first (oldest first),
    so repeated capped runs make steady progress and resume cleanly."""
    pending: list[tuple[int, str, str]] = []  # (order_bucket, checked_at, cve)
    for cve in cve_ids:
        row = db.get_vpr(conn, cve)
        if row is None:
            pending.append((0, "", cve))
        elif row["status"] == "error":
            pending.append((1, row["checked_at"] or "", cve))
        elif refresh:
            pending.append((2, row["checked_at"] or "", cve))
        # else: a completed check and not refreshing -> skip
    pending.sort(key=lambda t: (t[0], t[1]))
    return [cve for _, _, cve in pending]


# Stop a run after this many errors in a row: a soft block can arrive as a 200
# without the expected JSON, which would otherwise burn through the whole cohort.
_MAX_CONSEC_ERRORS = 5


def _fetch_classify(client: httpx.Client, cve: str, headers: dict) -> tuple[str, dict | None]:
    """Fetch and classify one CVE. Returns ('found'|'approx'|'none', result) on a
    completed lookup, ('error', None) on a retriable failure, or ('stop', None) on a
    403/429 that should halt the run. Only a genuine 200 page with no error and no
    plugins is 'none'; any other failure is 'error' so it is retried, not cached."""
    url = PLUGINS_URL.format(cve=cve)
    try:
        resp = get_with_retry(client, url, headers=headers, attempts=1)
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code if exc.response is not None else None
        return ("stop", None) if code in (403, 429) else ("error", None)
    except httpx.HTTPError as exc:
        log.warning("VPR lookup failed for %s: %s", cve, exc)
        return ("error", None)
    if resp.status_code in (403, 429):
        return ("stop", None)
    if resp.status_code != 200:
        return ("error", None)
    data = _next_data(resp.text)
    if data is None:
        return ("error", None)
    page = (data.get("props") or {}).get("pageProps") or {}
    if page.get("errorStatus"):
        return ("error", None)
    result = classify(data, cve)
    return result["status"], result


def enrich_vpr(
    conn: sqlite3.Connection,
    client: httpx.Client,
    cve_ids: list[str],
    *,
    cap: int = 400,
    delay: float = 2.0,
    refresh: bool = False,
) -> dict[str, int]:
    """Look up VPR for up to ``cap`` CVEs this run (resumable). Paced by ``delay``
    seconds between CVEs. Stops the whole run on the first 403 or 429, or after
    several errors in a row (back off Tenable). Best effort: a failure is recorded as
    'error' and retried later, never overwriting a completed row. Each CVE is
    committed as it is processed, so an interrupted run resumes cleanly."""
    full = _worklist(conn, cve_ids, refresh)
    work = full[:cap]
    stats = {"found": 0, "approx": 0, "none": 0, "error": 0,
             "capped": max(0, len(full) - cap), "stopped": 0}
    headers = {"User-Agent": USER_AGENT}
    consec_err = 0
    for i, cve in enumerate(work):
        outcome, result = _fetch_classify(client, cve, headers)
        if outcome == "stop":
            db.save_vpr(conn, cve, status="error")
            stats["error"] += 1
            stats["stopped"] = 1
            log.warning("VPR run stopping (blocked) at %s", cve)
            break
        if outcome == "error":
            db.save_vpr(conn, cve, status="error")
            stats["error"] += 1
            consec_err += 1
            if consec_err >= _MAX_CONSEC_ERRORS:
                stats["stopped"] = 1
                log.warning("VPR run stopping after %d errors in a row", consec_err)
                conn.commit()
                break
        else:
            db.save_vpr(conn, cve, **result)
            stats[outcome] += 1
            consec_err = 0
        conn.commit()
        if i < len(work) - 1:
            time.sleep(delay)
    conn.commit()
    return stats
