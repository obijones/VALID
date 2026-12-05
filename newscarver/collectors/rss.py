"""RSS and Atom feed collector."""

from __future__ import annotations

import logging
import sqlite3
import time
from typing import Any

import feedparser
import httpx

from .. import db
from ..extract import canonicalize_url, content_hash, extract_cves, html_to_text, to_iso_utc
from ..http import get_with_retry

log = logging.getLogger(__name__)

try:  # optional: better article text than the RSS summary
    import trafilatura
except ImportError:  # pragma: no cover
    trafilatura = None


def _fetch_full_text(client: httpx.Client, url: str) -> str | None:
    if trafilatura is None:
        return None
    try:
        resp = client.get(url)
        if resp.status_code != 200:
            log.info("Full text fetch %s returned HTTP %s", url, resp.status_code)
            return None
        return trafilatura.extract(resp.text, include_comments=False, include_tables=True)
    except httpx.HTTPError as exc:
        log.info("Full text fetch failed for %s: %s", url, exc)
        return None


def collect_rss(
    source: dict[str, Any],
    conn: sqlite3.Connection,
    client: httpx.Client,
    defaults: dict[str, Any],
) -> dict[str, int]:
    opts = source.get("options") or {}
    max_items = int(opts.get("max_items", 40))
    fetch_full = bool(opts.get("fetch_full_text", False))
    delay = float(defaults.get("polite_delay_seconds", 2))

    resp = get_with_retry(client, source["url"])
    resp.raise_for_status()
    feed = feedparser.parse(resp.content)
    if feed.bozo and not feed.entries:
        raise ValueError(f"Could not parse feed {source['url']}: {feed.bozo_exception}")

    stats = {"seen": 0, "new": 0, "duplicates": 0, "with_cves": 0}
    for entry in feed.entries[:max_items]:
        link = entry.get("link")
        if not link:
            continue
        stats["seen"] += 1
        url = canonicalize_url(link)
        if db.article_exists(conn, url):
            stats["duplicates"] += 1
            continue

        title = html_to_text(entry.get("title"))
        summary = html_to_text(entry.get("summary") or entry.get("description"))
        published = entry.get("published") or entry.get("updated")
        published_iso = to_iso_utc(
            entry.get("published_parsed") or entry.get("updated_parsed"), raw=published
        )

        full_text = None
        if fetch_full:
            full_text = _fetch_full_text(client, link)
            time.sleep(delay)

        body = full_text or summary
        digest = content_hash(f"{title}\n{body}")
        if db.content_hash_exists(conn, digest):
            stats["duplicates"] += 1
            continue

        article_id = db.insert_article(
            conn,
            source_id=source["id"],
            url=url,
            title=title,
            published=published,
            published_iso=published_iso,
            summary=summary,
            full_text=full_text,
            content_hash=digest,
        )
        cves = extract_cves(title, summary, full_text)
        if cves:
            stats["with_cves"] += 1
            db.link_article_cves(conn, article_id, cves)
            now = db.utcnow()
            for cve in cves:
                # A new article that cleared dedup is real activity, whether or
                # not this source has covered the CVE before.
                db.upsert_item(conn, cve, source["id"])
                db.bump_item_activity(conn, cve, now)
        stats["new"] += 1

    conn.commit()
    return stats
