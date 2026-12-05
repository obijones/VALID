"""Phase 0 step 2: defect 1 (sortable dates) and defect 4 (activity windows)."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from valid import db
from valid.collectors import run_collectors
from valid.extract import to_iso_utc
from valid.pipeline import item_ids, run_enrichment, run_scoring, since_iso

from .conftest import EDGE_CVE, PENDING_CVE


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


# ---- defect 1: sortable publication dates ----

def test_to_iso_utc_from_struct_time_and_raw():
    import time

    st = time.struct_time((2026, 12, 2, 14, 0, 0, 0, 0, 0))
    assert to_iso_utc(st) == "2026-12-02T14:00:00+00:00"
    assert to_iso_utc(raw="Wed, 02 Dec 2026 14:00:00 +0000") == "2026-12-02T14:00:00+00:00"
    assert to_iso_utc(raw="not a date") is None
    assert to_iso_utc() is None


def test_articles_sort_newest_first_by_iso(conn):
    for url, iso in [
        ("https://x/early", "2026-12-02T10:00:00+00:00"),
        ("https://x/late", "2026-12-06T10:00:00+00:00"),  # a Saturday; would sort first as text
    ]:
        aid = db.insert_article(
            conn, source_id="s", url=url, title="t", published="raw",
            published_iso=iso, summary="", full_text=None, content_hash=url,
        )
        db.link_article_cves(conn, aid, ["CVE-2026-0001"])
    rows = db.articles_for_cve(conn, "CVE-2026-0001")
    assert [r["url"] for r in rows] == ["https://x/late", "https://x/early"]


# ---- defect 4: activity-based windows ----

def test_item_ids_follows_last_activity_not_first_seen(conn):
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        ("CVE-2026-9999", _iso_days_ago(90), '["kev"]', _iso_days_ago(1)),
    )
    conn.commit()
    assert "CVE-2026-9999" in item_ids(conn, 7)   # recent activity pulls it in
    # bump never moves the stamp backward.
    db.bump_item_activity(conn, "CVE-2026-9999", _iso_days_ago(60))
    assert "CVE-2026-9999" in item_ids(conn, 7)


def test_new_article_reactivates_dormant_item_through_collector(cfg, conn, client):
    # A dormant, previously-seen CVE from the same source: first_seen and
    # last_activity both 90 days old, origin already "testfeed".
    old = _iso_days_ago(90)
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (EDGE_CVE, old, '["testfeed"]', old),
    )
    conn.commit()
    # Drive the real RSS collector only (so KEV's change-bump can't mask the result).
    # The fixture feed carries a fresh article mentioning EDGE_CVE from "testfeed".
    rss_only = [s for s in cfg.enabled_sources() if s["type"] == "rss"]
    run_collectors(rss_only, conn, client, cfg.defaults)

    assert EDGE_CVE in item_ids(conn, 7)   # defect 4: back in the enrich/score window

    # And the report-window query reflects it once scored.
    run_enrichment(conn, client, item_ids(conn, None), nvd_api_key=None, sleep=False)
    run_scoring(conn, cfg, item_ids(conn, None))
    reported = {a["cve_id"] for a in db.latest_assessments(conn, since_iso(7))}
    assert EDGE_CVE in reported


def test_unchanged_kev_reupsert_does_not_bump_activity(conn, cfg, client):
    today = date.today()
    src = next(s for s in cfg.enabled_sources() if s["type"] == "kev")
    from valid.collectors.kev import collect_kev

    collect_kev(src, conn, client, cfg.defaults, today=today)
    before = conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (EDGE_CVE,)
    ).fetchone()["last_activity"]
    # Second run with the identical catalog: content unchanged, no bump.
    collect_kev(src, conn, client, cfg.defaults, today=today)
    after = conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (EDGE_CVE,)
    ).fetchone()["last_activity"]
    assert after == before


def test_changed_kev_entry_bumps_activity(conn, cfg):
    import httpx
    from valid.collectors.kev import collect_kev

    today = date.today()
    added = (today - timedelta(days=2)).isoformat()
    state = {"ransomware": "Unknown"}

    def handler(request):
        catalog = {"vulnerabilities": [{
            "cveID": EDGE_CVE, "vendorProject": "Fortinet", "product": "FortiOS",
            "vulnerabilityName": "n", "dateAdded": added, "shortDescription": "d",
            "requiredAction": "a", "dueDate": added,
            "knownRansomwareCampaignUse": state["ransomware"],
        }]}
        return httpx.Response(200, json=catalog)

    src = next(s for s in cfg.enabled_sources() if s["type"] == "kev")
    with httpx.Client(transport=httpx.MockTransport(handler)) as kev_client:
        collect_kev(src, conn, kev_client, cfg.defaults, today=today)
        # Age the stamp so a real bump (to "now") is unambiguously later than the
        # per-second timestamps the two runs would otherwise share.
        stale = _iso_days_ago(10)
        conn.execute("UPDATE items SET last_activity = ? WHERE cve_id = ?", (stale, EDGE_CVE))
        conn.commit()
        # The catalog now flags known ransomware use: a genuine content change.
        state["ransomware"] = "Known"
        collect_kev(src, conn, kev_client, cfg.defaults, today=today)
        after = conn.execute(
            "SELECT last_activity FROM items WHERE cve_id = ?", (EDGE_CVE,)
        ).fetchone()["last_activity"]
    assert after > stale  # the change bumped it forward
    assert db.get_kev(conn, EDGE_CVE)["known_ransomware_use"] == "Known"


def test_scored_cve_is_not_rescored_so_activity_is_not_bumped(cfg, conn, client):
    # Owner decision: a CVE is scored once. A later run does not re-score it, so
    # even an override that would flip its tier cannot bump its activity stamp.
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    run_scoring(conn, cfg, ids)
    before = conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (PENDING_CVE,)
    ).fetchone()["last_activity"]
    cfg.criticality["overrides"] = {PENDING_CVE: "Edge and perimeter"}
    run_scoring(conn, cfg, item_ids(conn, None))
    after = conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (PENDING_CVE,)
    ).fetchone()["last_activity"]
    assert after == before
