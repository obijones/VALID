"""Phase 0 defect 2: store article revisions.

A re-published article at a known URL with changed content is captured as a new
revision and re-assessed; an unchanged re-fetch is a duplicate and is left alone.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx

from newscarver import db
from newscarver.collectors.rss import collect_rss

from .conftest import EDGE_CVE

SOURCE = {"id": "testfeed", "name": "Test Feed", "type": "rss", "enabled": True,
          "reliability": None, "url": "https://feeds.example/rss",
          "options": {"fetch_full_text": False, "max_items": 10}}
DEFAULTS = {"user_agent": "test", "timeout_seconds": 5, "polite_delay_seconds": 0}

FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>t</title>
<item>
  <title>Fortinet FortiOS flaw ({cve})</title>
  <link>https://news.example/fortinet-flaw</link>
  <pubDate>Wed, 02 Dec 2026 14:00:00 +0000</pubDate>
  <description>{desc}</description>
</item>
</channel></rss>"""


PAGE = """<html><head><title>Fortinet FortiOS flaw</title></head><body><article>
<h1>Fortinet FortiOS flaw</h1>
<p>{text}</p>
</article></body></html>"""


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def _client(state):
    def handler(request):
        body = FEED.format(cve=EDGE_CVE, desc=state["desc"]).encode("utf-8")
        return httpx.Response(200, content=body, headers={"content-type": "application/rss+xml"})
    return httpx.Client(transport=httpx.MockTransport(handler))


def _fetch_counting_client(state):
    """Serves the feed and the article page, counting page fetches so a test can
    assert that known-unchanged articles are not re-fetched."""
    def handler(request):
        url = str(request.url)
        if url.startswith("https://feeds.example/"):
            body = FEED.format(cve=EDGE_CVE, desc=state["desc"]).encode("utf-8")
            return httpx.Response(200, content=body, headers={"content-type": "application/rss+xml"})
        # Otherwise it is the article page.
        state["page_hits"] += 1
        if state.get("page_status", 200) != 200:
            return httpx.Response(state["page_status"])
        return httpx.Response(200, content=PAGE.format(text=state["page_text"]).encode("utf-8"),
                              headers={"content-type": "text/html"})
    return httpx.Client(transport=httpx.MockTransport(handler))


FETCH_SOURCE = dict(SOURCE, options={"fetch_full_text": True, "max_items": 10})


def _url(conn):
    return conn.execute("SELECT id, content_hash FROM articles").fetchone()


def test_updated_article_is_revised_and_reassessed(conn):
    state = {"desc": "Fortinet patched the flaw."}
    with _client(state) as client:
        s1 = collect_rss(SOURCE, conn, client, DEFAULTS)
        assert s1["new"] == 1 and s1["updated"] == 0
        art = _url(conn)
        first_hash = art["content_hash"]
        # Make the item look dormant so a genuine bump is unambiguous.
        stale = _iso_days_ago(30)
        conn.execute("UPDATE items SET last_activity = ? WHERE cve_id = ?", (stale, EDGE_CVE))
        conn.commit()

        # The article is re-published with new facts at the same URL.
        state["desc"] = "Fortinet now says the flaw is being actively exploited."
        s2 = collect_rss(SOURCE, conn, client, DEFAULTS)

    assert s2["updated"] == 1 and s2["new"] == 0 and s2["duplicates"] == 0
    art2 = _url(conn)
    assert art2["content_hash"] != first_hash          # current row holds the new version
    assert db.revision_count(conn, art2["id"]) == 1     # the old version is archived
    row = conn.execute(
        "SELECT content_hash FROM article_revisions WHERE article_id = ?", (art2["id"],)
    ).fetchone()
    assert row["content_hash"] == first_hash            # archived version is the original
    # The change re-activated the CVE for scoring.
    assert conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (EDGE_CVE,)
    ).fetchone()["last_activity"] > stale


def test_unchanged_article_is_a_duplicate_and_not_revised(conn):
    state = {"desc": "Fortinet patched the flaw."}
    with _client(state) as client:
        collect_rss(SOURCE, conn, client, DEFAULTS)
        art = _url(conn)
        stale = _iso_days_ago(30)
        conn.execute("UPDATE items SET last_activity = ? WHERE cve_id = ?", (stale, EDGE_CVE))
        conn.commit()

        # Identical feed again: same URL, same content.
        s2 = collect_rss(SOURCE, conn, client, DEFAULTS)

    assert s2["duplicates"] == 1 and s2["updated"] == 0 and s2["new"] == 0
    assert db.revision_count(conn, art["id"]) == 0      # nothing archived
    assert conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (EDGE_CVE,)
    ).fetchone()["last_activity"] == stale              # not re-assessed


def test_known_unchanged_article_is_not_refetched(conn):
    state = {"desc": "Fortinet patched the flaw.", "page_hits": 0,
             "page_text": "Fortinet has released a patch for the FortiOS flaw and urges upgrades."}
    with _fetch_counting_client(state) as client:
        collect_rss(FETCH_SOURCE, conn, client, DEFAULTS)
        assert state["page_hits"] == 1          # fetched once when new
        # Identical feed on the next run: the page must not be fetched again.
        collect_rss(FETCH_SOURCE, conn, client, DEFAULTS)
        assert state["page_hits"] == 1


def test_failed_refetch_keeps_content_and_records_no_revision(conn):
    state = {"desc": "Fortinet patched the flaw.", "page_hits": 0,
             "page_text": "Fortinet has released a patch for the FortiOS flaw and urges upgrades."}
    with _fetch_counting_client(state) as client:
        collect_rss(FETCH_SOURCE, conn, client, DEFAULTS)
        art = conn.execute("SELECT id, full_text FROM articles").fetchone()
        stored = art["full_text"]
        assert stored and "patch" in stored.lower()     # full text was captured
        # The feed entry changes, but the page now fails.
        state["desc"] = "Fortinet says the flaw is now actively exploited."
        state["page_status"] = 500
        collect_rss(FETCH_SOURCE, conn, client, DEFAULTS)
    art2 = conn.execute("SELECT full_text FROM articles").fetchone()
    assert art2["full_text"] == stored               # content preserved
    assert db.revision_count(conn, art["id"]) == 0   # no spurious revision
