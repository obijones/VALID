"""Phase 2b: corroboration counted by distinct cited source, not article count."""

from __future__ import annotations

from valid import db
from valid.report import _render_corroboration

CVE = "CVE-2026-55000"


def _article(conn, url, source_id, cve, hosts):
    aid = db.insert_article(conn, source_id=source_id, url=url, title="t", published=None,
                            published_iso=None, summary="s", full_text=None,
                            content_hash=url, feed_hash="f")
    db.set_article_cves(conn, aid, [cve])
    db.set_article_links(conn, aid, [(f"https://{h}/advisory", h) for h in hosts])
    return aid


def test_two_outlets_one_cited_source_is_one_source_with_hint(conn):
    _article(conn, "https://news1/x", "news1", CVE, ["vendor.example"])
    _article(conn, "https://news2/x", "news2", CVE, ["vendor.example"])
    corr = db.corroboration_for_cve(conn, CVE)
    assert corr["cited_sources"] == ["vendor.example"]   # deduped to one source
    assert corr["outlets"] == 2 and corr["articles"] == 2
    assert corr["circular_hint"] is True                 # more outlets than sources


def test_two_distinct_cited_sources_no_hint(conn):
    _article(conn, "https://news1/x", "news1", CVE, ["vendor.example"])
    _article(conn, "https://news2/x", "news2", CVE, ["cisa.gov"])
    corr = db.corroboration_for_cve(conn, CVE)
    assert corr["cited_sources"] == ["cisa.gov", "vendor.example"]  # host-sorted
    assert corr["outlets"] == 2 and corr["circular_hint"] is False


def test_single_article_no_links(conn):
    _article(conn, "https://news1/x", "news1", CVE, [])
    corr = db.corroboration_for_cve(conn, CVE)
    assert corr["cited_sources"] == [] and corr["circular_hint"] is False


def test_followed_primary_source_is_not_counted_as_an_outlet(conn):
    _article(conn, "https://news1/x", "news1", CVE, ["vendor.example"])
    # A primary source followed for this CVE must not inflate the outlet count,
    # which is what distinguishes genuine corroboration from one outlet.
    db.add_primary_source(conn, "https://vendor.example/advisory", [CVE],
                          title=None, full_text="x", content_hash="x")
    conn.commit()
    corr = db.corroboration_for_cve(conn, CVE)
    assert corr["outlets"] == 1 and corr["articles"] == 1
    assert corr["circular_hint"] is False


def test_render_corroboration_line_and_hint():
    lines = _render_corroboration(
        {"cited_sources": ["vendor.example"], "outlets": 2, "articles": 2, "circular_hint": True}
    )
    body = "\n".join(lines)
    assert "2 article(s) from 2 outlet(s)" in body
    assert "1 distinct external source(s): vendor.example" in body
    assert "possible circular reporting" in body


def test_render_corroboration_no_sources_and_empty():
    body = "\n".join(_render_corroboration(
        {"cited_sources": [], "outlets": 1, "articles": 1, "circular_hint": False}))
    assert "citing no captured external sources" in body
    assert "circular" not in body
    assert _render_corroboration({"articles": 0}) == []
