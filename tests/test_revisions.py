"""Phase 0 defect 2: store article revisions.

A re-published article at a known URL with changed content is captured as a new
revision and re-assessed; an unchanged re-fetch is a duplicate and is left alone.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx

from valid import db
from valid.collectors.rss import collect_rss
from valid.extract import canonicalize_url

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


NO_CVE_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>t</title>
<item>
  <title>Fortinet publishes general hardening guidance</title>
  <link>https://news.example/fortinet-flaw</link>
  <pubDate>Thu, 03 Dec 2026 14:00:00 +0000</pubDate>
  <description>{desc}</description>
</item>
</channel></rss>"""


def _seed_extraction(conn, article_id: int) -> None:
    """A stored kept claim and extraction record, as a real run would leave them."""
    conn.execute(
        "INSERT INTO claims (article_id, field, value, supporting_sentence, label, "
        "attributed_to, status, drop_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (article_id, "impact", "remote code execution", "The flaw allows remote code execution.",
         "fact_unattributed", None, "kept", None, db.utcnow()),
    )
    db.record_extraction(conn, article_id, content_hash="seed", model="m",
                         status="ok", kept_count=1, dropped_count=0)


def test_set_article_cves_reconciles_add_and_remove(conn):
    db.insert_article(conn, source_id="s", url="https://x/a", title="t", published=None,
                      published_iso=None, summary="s", full_text=None,
                      content_hash="h", feed_hash="f")
    aid = conn.execute("SELECT id FROM articles").fetchone()["id"]
    db.set_article_cves(conn, aid, ["CVE-2026-1", "CVE-2026-2"])
    assert {r["cve_id"] for r in conn.execute(
        "SELECT cve_id FROM article_cves WHERE article_id=?", (aid,))} == {"CVE-2026-1", "CVE-2026-2"}
    # A later reconcile drops CVE-2026-1 and adds CVE-2026-3.
    db.set_article_cves(conn, aid, ["CVE-2026-2", "CVE-2026-3"])
    assert {r["cve_id"] for r in conn.execute(
        "SELECT cve_id FROM article_cves WHERE article_id=?", (aid,))} == {"CVE-2026-2", "CVE-2026-3"}


def test_revision_dropping_a_cve_removes_link_and_clears_claims(conn):
    state = {"desc": "Fortinet patched the flaw.", "drop_cve": False}

    def handler(request):
        if state["drop_cve"]:
            body = NO_CVE_FEED.format(desc=state["desc"]).encode("utf-8")
        else:
            body = FEED.format(cve=EDGE_CVE, desc=state["desc"]).encode("utf-8")
        return httpx.Response(200, content=body, headers={"content-type": "application/rss+xml"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        collect_rss(SOURCE, conn, client, DEFAULTS)
        aid = conn.execute("SELECT id FROM articles").fetchone()["id"]
        assert conn.execute(
            "SELECT COUNT(*) c FROM article_cves WHERE cve_id=?", (EDGE_CVE,)).fetchone()["c"] == 1
        _seed_extraction(conn, aid)

        # Re-published at the same URL with the CVE removed and new content.
        state["drop_cve"] = True
        state["desc"] = "Fortinet publishes general hardening advice with no specific vulnerability."
        s2 = collect_rss(SOURCE, conn, client, DEFAULTS)

    assert s2["updated"] == 1
    assert conn.execute(                                   # stale link dropped
        "SELECT COUNT(*) c FROM article_cves WHERE article_id=?", (aid,)).fetchone()["c"] == 0
    assert conn.execute(                                   # claims from superseded text cleared
        "SELECT COUNT(*) c FROM claims WHERE article_id=?", (aid,)).fetchone()["c"] == 0
    assert db.get_extraction(conn, aid) is None            # extraction record cleared, re-selected next run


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


def test_feed_claims_ownership_of_a_stored_primary_source(conn):
    # The follow stage stored a URL as a primary source; a feed now covers the
    # same URL with different content. The feed takes ownership: the row becomes
    # kind='feed' under the real source id, so it counts as an outlet again.
    url = canonicalize_url("https://news.example/fortinet-flaw")
    db.add_primary_source(conn, url, [], title=None, full_text="an old advisory body",
                          content_hash="oldhash")
    conn.commit()

    state = {"desc": f"Fortinet FortiOS flaw ({EDGE_CVE}) now has a patch available."}
    with _client(state) as client:
        s = collect_rss(SOURCE, conn, client, DEFAULTS)

    assert s["updated"] == 1 and s["new"] == 0
    row = conn.execute("SELECT kind, source_id FROM articles WHERE url = ?", (url,)).fetchone()
    assert row["kind"] == "feed" and row["source_id"] == "testfeed"
