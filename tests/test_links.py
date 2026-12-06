"""Phase 2b: capture outbound links from article HTML (the fetched page and the
feed summary), for later primary-source following and corroboration counting."""

from __future__ import annotations

import httpx

from valid import db
from valid.collectors.rss import collect_rss
from valid.extract import extract_links

from .conftest import EDGE_CVE

DEFAULTS = {"user_agent": "test", "timeout_seconds": 5, "polite_delay_seconds": 0}


def _source(**opts):
    return {"id": "f", "name": "F", "type": "rss", "enabled": True, "reliability": None,
            "url": "https://feeds.example/rss", "options": {"max_items": 10, **opts}}


def test_extract_links_outbound_only_resolved_and_deduped():
    html = """
      <a href="https://vendor.example/psirt/acme">Advisory</a>
      <a href="/internal/page">relative, resolves to the article host</a>
      <a href="https://news.example/related">same host</a>
      <a href="mailto:x@y.z">mail</a>
      <a href="https://vendor.example/psirt/acme?utm_source=rss">same, with tracking</a>
    """
    links = dict(extract_links(html, "https://news.example/story"))
    assert links == {"https://vendor.example/psirt/acme": "vendor.example"}


def test_extract_links_empty():
    assert extract_links(None, "https://x") == []
    assert extract_links("<p>no anchors here</p>", "https://x") == []


SUMMARY_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>t</title>
<item>
  <title>Flaw in Acme ({cve})</title>
  <link>https://news.example/acme-flaw</link>
  <pubDate>Wed, 02 Dec 2026 14:00:00 +0000</pubDate>
  <description>&lt;p&gt;Details in the &lt;a href="https://vendor.example/psirt/acme"&gt;vendor advisory&lt;/a&gt;.&lt;/p&gt;</description>
</item>
</channel></rss>"""

PAGE_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>t</title>
<item>
  <title>Flaw in Acme ({cve})</title>
  <link>https://news.example/acme-flaw</link>
  <pubDate>Wed, 02 Dec 2026 14:00:00 +0000</pubDate>
  <description>A short summary with no links.</description>
</item>
</channel></rss>"""

PAGE = """<html><body><article><h1>Acme flaw</h1>
<p>Acme has disclosed a serious vulnerability affecting its products this week.
See the <a href="https://vendor.example/psirt/acme">vendor advisory</a> and also
<a href="https://news.example/related">our related coverage</a> for more detail.</p>
</article></body></html>"""


def test_capture_links_from_feed_summary(conn):
    # A summary-only feed (fetch_full_text off, as Dark Reading is) still yields
    # its cited link from the summary HTML.
    def handler(request):
        return httpx.Response(200, content=SUMMARY_FEED.format(cve=EDGE_CVE).encode("utf-8"),
                              headers={"content-type": "application/rss+xml"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        collect_rss(_source(fetch_full_text=False), conn, client, DEFAULTS)
    aid = conn.execute("SELECT id FROM articles").fetchone()["id"]
    links = {r["url"]: r["host"] for r in db.links_for_article(conn, aid)}
    assert links == {"https://vendor.example/psirt/acme": "vendor.example"}


def test_capture_links_from_fetched_page_excludes_same_host(conn):
    def handler(request):
        u = str(request.url)
        if u.startswith("https://feeds.example/"):
            return httpx.Response(200, content=PAGE_FEED.format(cve=EDGE_CVE).encode("utf-8"),
                                  headers={"content-type": "application/rss+xml"})
        return httpx.Response(200, content=PAGE.encode("utf-8"),
                              headers={"content-type": "text/html"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        collect_rss(_source(fetch_full_text=True), conn, client, DEFAULTS)
    aid = conn.execute("SELECT id FROM articles").fetchone()["id"]
    links = {r["url"] for r in db.links_for_article(conn, aid)}
    assert "https://vendor.example/psirt/acme" in links       # outbound citation kept
    assert "https://news.example/related" not in links        # same host as the article dropped
