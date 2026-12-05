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


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def _client(state):
    def handler(request):
        body = FEED.format(cve=EDGE_CVE, desc=state["desc"]).encode("utf-8")
        return httpx.Response(200, content=body, headers={"content-type": "application/rss+xml"})
    return httpx.Client(transport=httpx.MockTransport(handler))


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
