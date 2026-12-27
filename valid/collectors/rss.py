"""RSS and Atom feed collector."""

from __future__ import annotations

import logging
import re
import sqlite3
import time
from typing import Any

import feedparser
import httpx

from .. import db
from ..extract import (
    canonicalize_url,
    content_hash,
    extract_cves,
    extract_links,
    html_to_text,
    to_iso_utc,
)
from ..http import get_with_retry

log = logging.getLogger(__name__)

try:  # optional: better article text than the RSS summary
    import trafilatura
except ImportError:  # pragma: no cover
    trafilatura = None

# URLs are stripped before keyword matching so a link's host or path (for example
# "infosec.exchange" in a quoted post, or "cyberplace.social" in a title) never
# counts as topical. html_to_text leaves spaces inside Mastodon links
# ("https:// infosec.exchange/..."), so the pattern tolerates a space after the
# scheme and after "www.". The real text after the link still matches normally.
_URL_RE = re.compile(r"https?://\s*(?:www\.\s*)?\S+", re.IGNORECASE)


def _compile_keywords(words: list[str]) -> re.Pattern[str]:
    """Build one case-insensitive regex from a keyword list. A word ending in '*'
    matches as a prefix ('backdoor*' matches 'backdoored'); any other word matches
    whole-word only ('apt' does not match 'laptop'). Phrases with spaces are
    supported. Caller is responsible for a non-empty list."""
    parts = []
    for w in words:
        w = w.strip()
        if not w:
            continue
        if w.endswith("*"):
            parts.append(rf"\b{re.escape(w[:-1])}")
        else:
            parts.append(rf"\b{re.escape(w)}\b")
    return re.compile("|".join(parts), re.IGNORECASE)


def _is_relevant(
    pattern: re.Pattern[str], title: str, summary: str, full_text: str | None
) -> bool:
    """True if the post's real text (not a URL-derived fallback title) matches a
    keyword. URLs are stripped first so link hosts do not count."""
    hay = _URL_RE.sub(" ", f"{title}\n{summary}\n{full_text or ''}")
    return pattern.search(hay) is not None


def _fetch_full_text(
    client: httpx.Client, url: str
) -> tuple[str | None, list[tuple[str, str]]]:
    """Return the extracted article text and the outbound links in the page HTML.
    The text comes from the same trafilatura.extract call as before, so the
    content hash is unchanged; links are a separate read of the same response."""
    if trafilatura is None:
        return None, []
    try:
        resp = client.get(url)
        if resp.status_code != 200:
            log.info("Full text fetch %s returned HTTP %s", url, resp.status_code)
            return None, []
        text = trafilatura.extract(resp.text, include_comments=False, include_tables=True)
        return text, extract_links(resp.text, url)
    except httpx.HTTPError as exc:
        log.info("Full text fetch failed for %s: %s", url, exc)
        return None, []


def collect_rss(
    source: dict[str, Any],
    conn: sqlite3.Connection,
    client: httpx.Client,
    defaults: dict[str, Any],
) -> dict[str, int]:
    opts = source.get("options") or {}
    max_items = int(opts.get("max_items", 40))
    fetch_full = bool(opts.get("fetch_full_text", False))
    # cve_only: store only entries that name a CVE. For high-volume personal
    # feeds (e.g. a researcher's Mastodon account) where most posts are not about
    # a vulnerability, this keeps the chatter out of the store entirely, so it
    # never reaches the paid triage stage or the non-CVE report.
    cve_only = bool(opts.get("cve_only", False))
    # relevance_keywords: store an entry only if it names a CVE or its text matches
    # one of these topical keywords. For a high-volume personal feed whose author
    # posts freely about non-cyber topics (for example a researcher's Mastodon
    # account), this keeps the off-topic chatter out of the store, and therefore out
    # of the paid triage stage, while still admitting cyber posts that carry no CVE.
    keyword_list = opts.get("relevance_keywords") or []
    keyword_re = _compile_keywords(keyword_list) if keyword_list else None
    delay = float(defaults.get("polite_delay_seconds", 2))

    resp = get_with_retry(client, source["url"])
    resp.raise_for_status()
    feed = feedparser.parse(resp.content)
    if feed.bozo and not feed.entries:
        raise ValueError(f"Could not parse feed {source['url']}: {feed.bozo_exception}")

    stats = {"seen": 0, "new": 0, "updated": 0, "duplicates": 0,
             "with_cves": 0, "filtered_no_cve": 0, "filtered_not_relevant": 0}

    def link_cves(article_id: int, title: str, summary: str, full_text: str | None) -> None:
        # A new or changed article that cleared dedup is real activity, whether or
        # not this source has covered the CVE before. Bumping drives re-assessment.
        cves = extract_cves(title, summary, full_text)
        # Reconcile first, before the early return, so a revision that dropped
        # every CVE still clears its stale links (defect: section 4).
        db.set_article_cves(conn, article_id, cves)
        if not cves:
            return
        stats["with_cves"] += 1
        now = db.utcnow()
        for cve in cves:
            db.upsert_item(conn, cve, source["id"])
            db.bump_item_activity(conn, cve, now)

    def fetch_body(link: str) -> tuple[str | None, list[tuple[str, str]]]:
        if not fetch_full:
            return None, []
        text, links = _fetch_full_text(client, link)
        time.sleep(delay)
        return text, links

    def capture_links(
        article_id: int, link: str, summary_raw: str | None,
        page_links: list[tuple[str, str]],
    ) -> None:
        # Outbound links from the fetched page plus the feed summary HTML. The
        # summary is the only source for a summary-only feed (for example one
        # that blocks full-text fetches), so it is always read.
        combined = dict(page_links)
        for u, h in extract_links(summary_raw, link):
            combined.setdefault(u, h)
        db.set_article_links(conn, article_id, combined.items())

    for entry in feed.entries[:max_items]:
        link = entry.get("link")
        if not link:
            continue
        stats["seen"] += 1
        url = canonicalize_url(link)

        summary_raw = entry.get("summary") or entry.get("description")
        summary = html_to_text(summary_raw)
        feed_title = html_to_text(entry.get("title"))  # real title only, for relevance
        title = feed_title
        if not title:
            # Title-less feeds (Mastodon items carry no <title>): use the start of
            # the post text so item pages and the claim brief are not blank. This
            # fallback (which can be the URL for a blank post) is NOT used for the
            # relevance match, so a URL host never counts as topical.
            title = summary[:80].strip() or url
        published = entry.get("published") or entry.get("updated")
        published_iso = to_iso_utc(
            entry.get("published_parsed") or entry.get("updated_parsed"), raw=published
        )
        # Hash of the feed-visible fields only, computed before any page fetch, so
        # a known article can be judged unchanged without re-fetching its page.
        feed_digest = content_hash(f"{title}\n{summary}\n{published or ''}")

        existing = db.get_article_by_url(conn, url)
        if existing is not None:
            if existing["feed_hash"] == feed_digest:
                stats["duplicates"] += 1   # unchanged per the feed: no fetch, not re-assessed
                continue
            # The feed entry moved. Fetch the page to see if the content really changed.
            full_text, page_links = fetch_body(link)
            if fetch_full and full_text is None and existing["full_text"] is not None:
                # Transient fetch failure: keep the stored content, record no
                # revision, and leave feed_hash so the next run retries.
                log.info("Keeping stored content for %s: page fetch failed this run", url)
                stats["duplicates"] += 1
                continue
            body = full_text or summary
            digest = content_hash(f"{title}\n{body}")
            if digest == existing["content_hash"]:
                # Only the feed metadata moved; content is unchanged. Refresh the
                # feed hash so the next run does not re-fetch, but record no revision.
                db.set_article_feed_hash(conn, existing["id"], feed_digest)
                if existing["kind"] != "feed":  # a feed now carries a stored primary source
                    db.claim_article_for_feed(conn, existing["id"], source["id"])
                stats["duplicates"] += 1
                continue
            # Genuine content change: archive the old version and update (defect 2).
            # source_id and kind are set so that if this URL was stored as a primary
            # source, the feed now takes ownership of it.
            db.revise_article(
                conn, existing, title=title, summary=summary, full_text=full_text,
                published=published, published_iso=published_iso,
                content_hash=digest, feed_hash=feed_digest,
                source_id=source["id"], kind="feed",
            )
            link_cves(existing["id"], title, summary, full_text)
            capture_links(existing["id"], link, summary_raw, page_links)
            stats["updated"] += 1
            continue

        # New URL. A different URL carrying identical content is syndication: dedupe it.
        full_text, page_links = fetch_body(link)
        names_cve = bool(extract_cves(title, summary, full_text))
        if cve_only and not names_cve:
            stats["filtered_no_cve"] += 1
            continue
        if keyword_re is not None and not names_cve and not _is_relevant(
                keyword_re, feed_title, summary, full_text):
            stats["filtered_not_relevant"] += 1
            continue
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
            feed_hash=feed_digest,
        )
        link_cves(article_id, title, summary, full_text)
        capture_links(article_id, link, summary_raw, page_links)
        stats["new"] += 1

    conn.commit()
    return stats
