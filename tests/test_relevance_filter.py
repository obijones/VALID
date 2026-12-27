"""The relevance_keywords source option: a high-volume personal feed (for example a
researcher's Mastodon account) stores a post only if it names a CVE or matches a
cyber keyword, so off-topic chatter never reaches the paid triage stage.

Post text here is invented, not copied from a real feed.
"""
from __future__ import annotations

import httpx
import pytest

from valid import db
from valid.collectors.rss import _compile_keywords, _is_relevant, collect_rss
from valid.config import ConfigError, validate_sources

FEED_URL = "https://masto.example/feed.rss"

# Title-less Mastodon-style items covering every decision the gate must make.
ITEMS = [
    # 0: cyber, no CVE, prefix keyword in a word form ("backdoored").
    "A popular build tool was backdoored over the weekend by an unknown committer.",
    # 1: off-topic chatter that contains "laptops" (must NOT match whole-word "apt").
    "Great coffee at the conference, no laptops in sight, just good company.",
    # 2: blank post (image only): its fallback title is the URL, which must not count.
    "",
    # 3: off-topic, but links to a host containing a keyword ("apt.example"). The URL
    #    must be stripped (with the space html_to_text leaves) before matching.
    "RE: https:// apt.example/@someone/123 what a wild take, lol.",
    # 4: names a CVE but no keyword: admitted because a CVE is always topical.
    "Interesting writeup on CVE-2026-55555, worth a read later.",
    # 5: cyber via a two-word phrase.
    "This looks like a nation state operation given the tradecraft involved.",
]


def _feed() -> bytes:
    items = "".join(
        f"<item><description>{d}</description>"
        f"<link>https://masto.example/@r/{i}</link>"
        f"<pubDate>Mon, 08 Dec 2026 1{i}:00:00 +0000</pubDate></item>"
        for i, d in enumerate(ITEMS)
    )
    return (f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
            f'<title>A Researcher</title>{items}</channel></rss>').encode()


@pytest.fixture
def client():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith(FEED_URL):
            return httpx.Response(200, content=_feed(),
                                  headers={"content-type": "application/rss+xml"})
        return httpx.Response(404)
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        yield c


def _source():
    return {"id": "masto", "name": "A Researcher", "type": "rss", "url": FEED_URL,
            "enabled": True, "reliability": "C",
            "options": {"fetch_full_text": False, "max_items": 10,
                        "relevance_keywords": ["backdoor*", "apt", "nation state"]}}


def _urls(conn):
    return {r["url"] for r in conn.execute("SELECT url FROM articles")}


def test_gate_admits_cyber_and_cve_posts_only(conn, client):
    stats = collect_rss(_source(), conn, client, {"polite_delay_seconds": 0})
    urls = _urls(conn)
    # Admitted: backdoored (#0), CVE (#4), nation state (#5).
    assert urls == {"https://masto.example/@r/0", "https://masto.example/@r/4",
                    "https://masto.example/@r/5"}
    assert stats["new"] == 3
    assert stats["filtered_not_relevant"] == 3   # #1 laptops, #2 blank, #3 apt.example URL


def test_rejected_posts_never_reach_triage(conn, client):
    collect_rss(_source(), conn, client, {"polite_delay_seconds": 0})
    triage_urls = {r["url"] for r in db.articles_needing_triage(conn, None, 50)}
    assert "https://masto.example/@r/0" in triage_urls      # admitted cyber post IS triaged
    assert "https://masto.example/@r/1" not in triage_urls  # the laptops chatter
    assert "https://masto.example/@r/3" not in triage_urls  # the apt.example link


def test_keyword_matcher_rules():
    rx = _compile_keywords(
        ["backdoor*", "apt", "apt2*", "nation state", "cyber", "vuln*"])
    assert _is_relevant(rx, "", "the server was backdoored", None)   # prefix form
    assert _is_relevant(rx, "", "classic APT activity", None)        # whole-word, any case
    assert _is_relevant(rx, "", "attributed to APT29 operators", None)  # apt2* prefix (no boundary before digit)
    assert _is_relevant(rx, "", "a major cyber incident today", None)   # "cyber" as a word
    assert _is_relevant(rx, "", "two fresh vulns disclosed", None)   # vuln* prefix
    assert _is_relevant(rx, "", "a nation state actor", None)        # phrase
    assert not _is_relevant(rx, "", "left my laptop at home", None)  # not a substring of "apt"
    assert not _is_relevant(rx, "", "cyberpunk 2077 is great", None)  # "cyber" is whole-word only
    # A link host must not count as topical (stripped, even with the Mastodon space).
    assert not _is_relevant(rx, "", "see https://apt.example/x for details", None)
    assert not _is_relevant(rx, "", "see https://www. apt.example/x now", None)
    # The fallback (URL-ish) title is not passed in, so a blank post's URL cannot match.
    assert not _is_relevant(rx, "", "", None)


def test_config_rejects_both_options():
    data = {"sources": [{"id": "x", "name": "X", "type": "rss", "url": "https://e/f",
                         "options": {"cve_only": True, "relevance_keywords": ["malware"]}}]}
    with pytest.raises(ConfigError, match="both cve_only and relevance_keywords"):
        validate_sources(data)


def test_config_rejects_bad_keyword_list():
    for bad in ([], "malware", [""], [123]):
        data = {"sources": [{"id": "x", "name": "X", "type": "rss", "url": "https://e/f",
                             "options": {"relevance_keywords": bad}}]}
        with pytest.raises(ConfigError, match="non-empty list"):
            validate_sources(data)
