"""Microsoft Security Response Center (MSRC) collector, over the Common
Vulnerability Reporting Framework (CVRF) API.

MSRC is a structured-signal and enrichment source, not a news feed and not a
relationship source. For every CVE Microsoft publishes in the window it stores
Microsoft's own exploited and publicly-disclosed flags, severity, impact, CVSS,
and whether the CVE was published outside the monthly Patch Tuesday release
(out-of-band). The report surfaces these as a vendor-attributed line on any CVE
already in the corpus. Separately, a gate brings genuinely new, Microsoft-
confirmed-exploited CVEs into the corpus as scoreable items, each with one
minimal advisory article so it has a source link and grounded text; only the
primary CVE is linked, never CVEs merely named in the FAQ.

The monthly document carries thousands of entries (Mariner, Chromium, and so
on), so re-fetching it every run is wasteful. Each document's last-seen
CurrentReleaseDate is cached and the ~20 MB body is fetched only when it moves,
which is also when an exploited flag can flip to Yes.
"""

from __future__ import annotations

import logging
import sqlite3
from datetime import date
from typing import Any

import httpx

from .. import db
from ..extract import content_hash, html_to_text
from ..http import get_with_retry

log = logging.getLogger(__name__)

UPDATE_GUIDE = "https://msrc.microsoft.com/update-guide/vulnerability/"
_JSON = {"Accept": "application/json"}


def _iso(raw: str | None) -> str | None:
    """A CVRF timestamp (already ISO 8601, e.g. 2026-12-03T08:00:00Z) normalized to
    the project's '+00:00' convention (what to_iso_utc and utcnow write), or None.
    Microsoft's unset dates (year 0001) become None."""
    if not raw or raw.startswith("0001"):
        return None
    return raw[:-1] + "+00:00" if raw.endswith("Z") else raw


def _is_second_tuesday(iso: str | None) -> bool:
    """True when an ISO date is the second Tuesday of its month (Patch Tuesday).
    A document released on any other day in the window is non-monthly."""
    if not iso:
        return False
    try:
        d = date.fromisoformat(iso[:10])
    except ValueError:
        return False
    return d.weekday() == 1 and 8 <= d.day <= 14


def _parse_threats(vuln: dict[str, Any]) -> dict[str, Any]:
    """Read the Threats block as key:value pairs. Type 1 carries exploitation;
    there can be one Type-1 entry per product, so the flags are OR'd across all of
    them and an exact 'Exploitation Detected' is not confused with 'More Likely'.
    Type 0 is impact (for example Remote Code Execution), Type 3 is severity."""
    exploited = disclosed = False
    status = None
    severity = impact = None
    for t in vuln.get("Threats") or []:
        value = (t.get("Description") or {}).get("Value") or ""
        ttype = t.get("Type")
        if ttype == 1:
            kv = dict(p.split(":", 1) for p in value.split(";") if ":" in p)
            if kv.get("Exploited", "").strip() == "Yes":
                exploited = True
            if kv.get("Publicly Disclosed", "").strip() == "Yes":
                disclosed = True
            s = kv.get("Latest Software Release", "").strip()
            if s and s != "N/A":
                status = s
        elif ttype == 3 and severity is None:
            severity = value or None
        elif ttype == 0 and impact is None:
            impact = value or None
    return {
        "exploited": exploited,
        "publicly_disclosed": disclosed,
        "exploitation_status": status,
        "severity": severity,
        "impact": impact,
    }


def _cvss(vuln: dict[str, Any]) -> dict[str, Any]:
    sets = vuln.get("CVSSScoreSets") or []
    if not sets:
        return {"cvss_base": None, "cvss_vector": None}
    c = sets[0]
    return {"cvss_base": c.get("BaseScore"), "cvss_vector": c.get("Vector")}


def _advisory_body(vuln: dict[str, Any]) -> str:
    """The Description note plus any FAQ notes, as plain text, for a gated CVE's
    source article. Grounded vendor text for the briefing stage; the CVE links are
    set from the primary CVE alone, so FAQ-mentioned CVEs never leak in."""
    parts: list[str] = []
    for n in vuln.get("Notes") or []:
        if n.get("Type") in (2, 4):  # 2 = Description, 4 = FAQ
            text = html_to_text(n.get("Value"))
            if text:
                parts.append(text)
    return "\n\n".join(parts)


def _vuln_facts(vuln: dict[str, Any], doc_id: str, doc_title: str,
                out_of_band: bool) -> dict[str, Any] | None:
    cve = vuln.get("CVE")
    if not cve:
        return None
    facts = {
        "cve_id": cve.upper(),
        "doc_id": doc_id,
        "doc_title": doc_title,
        "out_of_band": out_of_band,
        "update_guide_url": UPDATE_GUIDE + cve.upper(),
    }
    facts.update(_parse_threats(vuln))
    facts.update(_cvss(vuln))
    return facts


def collect_msrc(
    source: dict[str, Any],
    conn: sqlite3.Connection,
    client: httpx.Client,
    defaults: dict[str, Any],
    today: date | None = None,
) -> dict[str, int]:
    opts = source.get("options") or {}
    months_back = int(opts.get("months_back", 2))
    gate = str(opts.get("gate", "exploited"))
    today = today or date.today()
    # Window by initial release: a month boundary count, not calendar-exact.
    cutoff_ord = today.toordinal() - months_back * 31

    base = source["url"].rstrip("/")
    resp = get_with_retry(client, f"{base}/updates", headers=_JSON)
    resp.raise_for_status()
    # Process oldest to newest so the newest document's severity, CVSS and URL win,
    # first_doc_id is the chronologically first, and an escalate-only flag set by a
    # later revision is never reset by an older document re-fetched afterwards.
    docs = sorted(resp.json().get("value", []),
                  key=lambda d: d.get("InitialReleaseDate") or "")

    stats = {
        "docs_in_window": 0, "docs_fetched": 0, "docs_unchanged": 0,
        "cves_seen": 0, "exploited": 0, "publicly_disclosed": 0,
        "out_of_band": 0, "new_items": 0,
    }

    for d in docs:
        initial = d.get("InitialReleaseDate")
        try:
            if date.fromisoformat((initial or "")[:10]).toordinal() < cutoff_ord:
                continue
        except ValueError:
            continue
        stats["docs_in_window"] += 1

        doc_id = d.get("ID")
        current = d.get("CurrentReleaseDate")
        if db.msrc_doc_current_release(conn, doc_id) == current:
            stats["docs_unchanged"] += 1
            continue  # not revised since last run; the 20 MB body is unchanged

        is_monthly = _is_second_tuesday(initial)
        doc_resp = get_with_retry(client, d.get("CvrfUrl") or f"{base}/cvrf/{doc_id}",
                                  headers=_JSON)
        doc_resp.raise_for_status()
        doc = doc_resp.json()
        doc_title = (doc.get("DocumentTitle") or {}).get("Value") or doc_id
        stats["docs_fetched"] += 1

        for vuln in doc.get("Vulnerability") or []:
            facts = _vuln_facts(vuln, doc_id, doc_title, out_of_band=not is_monthly)
            if facts is None:
                continue
            db.upsert_msrc(conn, facts)
            stats["cves_seen"] += 1
            if facts["exploited"]:
                stats["exploited"] += 1
            if facts["publicly_disclosed"]:
                stats["publicly_disclosed"] += 1
            if not is_monthly:
                stats["out_of_band"] += 1

            # Gate: bring a Microsoft-confirmed-exploited CVE into the corpus if no
            # source has surfaced it yet. One advisory article, primary CVE only.
            if gate == "exploited" and facts["exploited"]:
                if _ensure_gated_item(conn, source["id"], vuln, facts, _iso(initial)):
                    stats["new_items"] += 1

        db.record_msrc_doc(conn, doc_id, initial, current, is_monthly)

    conn.commit()
    return stats


def _ensure_gated_item(
    conn: sqlite3.Connection, source_id: str, vuln: dict[str, Any],
    facts: dict[str, Any], published: str | None,
) -> bool:
    """Create a scoreable item for a gated CVE that no source has surfaced yet,
    anchored by one minimal MSRC advisory article. Returns True when a new item was
    created. No-op (returns False) when the CVE is already an item: the msrc table
    enriches it at report time instead."""
    cve = facts["cve_id"]
    if conn.execute("SELECT 1 FROM items WHERE cve_id = ?", (cve,)).fetchone():
        return False

    url = facts["update_guide_url"]
    if db.article_exists(conn, url):
        # Advisory article already present (e.g. item was deleted); relink only.
        row = conn.execute("SELECT id FROM articles WHERE url = ?", (url,)).fetchone()
        article_id = int(row["id"])
    else:
        title = (vuln.get("Title") or {}).get("Value") or cve
        body = _advisory_body(vuln)
        article_id = db.insert_article(
            conn,
            source_id=source_id,
            url=url,
            title=f"{title} ({cve})",
            published=published,
            published_iso=published,  # already ISO; keeps source reporting sortable
            summary=title,
            full_text=body,
            content_hash=content_hash(f"{title}\n{body}"),
            kind="feed",
        )
    db.set_article_cves(conn, article_id, [cve])
    db.upsert_item(conn, cve, source_id)
    db.bump_item_activity(conn, cve)
    return True
