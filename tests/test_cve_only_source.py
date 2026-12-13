"""The cve_only source option (for high-volume personal feeds like a
researcher's Mastodon account) and the title fallback for title-less feeds.
"""
from __future__ import annotations

import httpx
import pytest

from valid import db
from valid.collectors.rss import collect_rss

FEED_URL = "https://masto.example/feed.rss"
# Two Mastodon-style items: neither has a <title>; the first names a CVE, the
# second is ordinary chatter.
FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>A Researcher</title>
<item>
  <description>Heads up: CVE-2026-11111 is being exploited in the wild, patch today.</description>
  <link>https://masto.example/@r/1</link>
  <pubDate>Mon, 08 Dec 2026 10:00:00 +0000</pubDate>
</item>
<item>
  <description>Great coffee at the conference today. No laptops in sight.</description>
  <link>https://masto.example/@r/2</link>
  <pubDate>Mon, 08 Dec 2026 11:00:00 +0000</pubDate>
</item>
</channel></rss>"""


@pytest.fixture
def client():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith(FEED_URL):
            return httpx.Response(200, content=FEED.encode(),
                                  headers={"content-type": "application/rss+xml"})
        return httpx.Response(404)
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        yield c


def _source(cve_only: bool):
    return {"id": "masto", "name": "A Researcher", "type": "rss", "url": FEED_URL,
            "enabled": True, "reliability": "C",
            "options": {"cve_only": cve_only, "fetch_full_text": False, "max_items": 10}}


def _articles(conn):
    return conn.execute("SELECT url, title FROM articles ORDER BY url").fetchall()


def test_cve_only_keeps_only_cve_posts_and_spares_triage(conn, client):
    stats = collect_rss(_source(cve_only=True), conn, client, {"polite_delay_seconds": 0})
    assert stats["new"] == 1 and stats["filtered_no_cve"] == 1

    rows = _articles(conn)
    assert len(rows) == 1                                   # the chatter post is not stored
    assert rows[0]["url"] == "https://masto.example/@r/1"
    # The non-CVE post never reaches the paid triage stage.
    assert db.articles_needing_triage(conn, None, 50) == []


def test_title_fallback_for_titleless_items(conn, client):
    collect_rss(_source(cve_only=True), conn, client, {"polite_delay_seconds": 0})
    title = _articles(conn)[0]["title"]
    assert title                                            # not blank
    assert "CVE-2026-11111" in title                        # taken from the post text


def test_without_cve_only_the_chatter_is_stored_and_triaged(conn, client):
    collect_rss(_source(cve_only=False), conn, client, {"polite_delay_seconds": 0})
    rows = _articles(conn)
    assert len(rows) == 2                                   # both posts stored
    # The chatter post (no CVE) is a triage candidate when cve_only is off.
    triage_urls = {r["url"] for r in db.articles_needing_triage(conn, None, 50)}
    assert "https://masto.example/@r/2" in triage_urls
