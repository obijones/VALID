"""Phase 3 clustering: the cluster key and the deterministic assign step.

Offline. The key must err toward singletons (a wrong merge hides a story), so
the tests pin both that a real duplicate merges and that lookalikes do not.
"""

from __future__ import annotations

from valid import db
from valid.cluster import assign_non_cve_items
from valid.report import build_non_cve_items, render_non_cve
from valid.triage import FactKind, ItemType, StoryFact, Triage, cluster_key, process_triage

NAMES = {"testfeed": "Test Feed"}
RELIABILITY = {"testfeed": "B"}


def _f(kind, value):
    return {"kind": kind, "value": value}


# ---- the pure key ----


def test_cluster_key_vendor_breach_is_normalized_target():
    assert cluster_key(ItemType.VENDOR_BREACH, "Woolworths", []) == "woolworths"
    assert cluster_key("vendor_breach", "  GL.iNet  ", []) == "gl.inet"
    assert cluster_key("vendor_breach", "", []) is None
    # An unverified target is not a trustworthy identity: singleton.
    assert cluster_key("vendor_breach", "Woolworths", [], target_grounded=False) is None


def test_cluster_key_malware_uses_named_family_only():
    mf = FactKind.MALWARE_FAMILY.value
    assert cluster_key("malware_campaign", "PyPI", [_f(mf, "Lunex")]) == "lunex"
    assert cluster_key("malware_campaign", "PyPI", [_f(mf, "TZRat")]) == "tzrat"  # 'rat' is a token elsewhere, not here
    # Generic descriptions are not an identity:
    assert cluster_key("malware_campaign", "PyPI", [_f(mf, "remote access trojan (RAT)")]) is None
    assert cluster_key("malware_campaign", "PyPI", [_f(mf, "clipboard hijacker")]) is None
    assert cluster_key("malware_campaign", "PyPI", []) is None  # no family at all


def test_cluster_key_social_and_vuln_are_singletons():
    assert cluster_key("social_engineering", "Google Play", [_f(FactKind.LURE.value, "x")]) is None
    assert cluster_key("vulnerability", "Alibaba Cloud", []) is None


# ---- the assign step ----


def _triage(conn, url, typ, target, facts, *, published_iso, ch="h", text=None):
    text = text if text is not None else (" ".join(s for _, _, s in facts) or "body")
    aid = db.insert_article(
        conn, source_id="testfeed", url=url, title="t", published="raw",
        published_iso=published_iso, summary="s", full_text=text, content_hash=ch, kind="feed",
    )
    sf = [StoryFact(kind=k, value=v, supporting_sentence=s) for k, v, s in facts]
    db.save_triage(conn, aid, process_triage(Triage(type=typ, target=target, category="", data_sensitivity="", category_rationale="", facts=sf), f"t\n{text}"),
                   content_hash=ch, source="model")
    return aid


def _item_ids(conn):
    return {r["item_id"] for r in db.triaged_non_cve_items(conn, None) if r["status"] == "ok"}


def test_same_org_two_sources_within_window_merge(conn):
    _triage(conn, "https://x/1", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Acme leaked names.")], published_iso="2026-12-03T00:00:00+00:00")
    _triage(conn, "https://x/2", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "emails", "Acme leaked emails.")], published_iso="2026-12-05T00:00:00+00:00", ch="h2")
    stats = assign_non_cve_items(conn)
    assert (stats.assigned, stats.new_items, stats.joined) == (2, 1, 1)
    assert len(_item_ids(conn)) == 1  # one item, two member articles


def test_unrelated_campaigns_do_not_merge(conn):
    mf = FactKind.MALWARE_FAMILY
    # Same platform, different named families: two distinct campaigns.
    _triage(conn, "https://x/a", ItemType.MALWARE_CAMPAIGN, "Python Package Index",
            [(mf, "Zwhisper", "The Zwhisper family hit PyPI.")], published_iso="2026-12-03T00:00:00+00:00")
    _triage(conn, "https://x/b", ItemType.MALWARE_CAMPAIGN, "Python Package Index",
            [(mf, "Qmark", "The Qmark family hit PyPI.")], published_iso="2026-12-04T00:00:00+00:00", ch="h2")
    # Two generic "remote access trojan" campaigns: no key, so both singletons.
    _triage(conn, "https://x/c", ItemType.MALWARE_CAMPAIGN, "GitHub",
            [(mf, "remote access trojan", "A remote access trojan spread on GitHub.")],
            published_iso="2026-12-03T00:00:00+00:00", ch="h3")
    _triage(conn, "https://x/d", ItemType.MALWARE_CAMPAIGN, "GitHub",
            [(mf, "remote access trojan", "A remote access trojan spread on GitHub.")],
            published_iso="2026-12-04T00:00:00+00:00", ch="h4")
    assign_non_cve_items(conn)
    assert len(_item_ids(conn)) == 4  # none merged


def test_same_org_outside_window_does_not_merge(conn):
    _triage(conn, "https://x/1", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Acme leaked names.")], published_iso="2026-11-01T00:00:00+00:00")
    _triage(conn, "https://x/2", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "emails", "Acme leaked emails.")], published_iso="2026-12-05T00:00:00+00:00", ch="h2")
    assign_non_cve_items(conn)
    assert len(_item_ids(conn)) == 2  # 34 days apart, beyond the 14-day window


def test_assign_is_idempotent_and_prunes_orphans(conn):
    _triage(conn, "https://x/1", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Acme leaked names.")], published_iso="2026-12-03T00:00:00+00:00")
    first = assign_non_cve_items(conn)
    assert first.assigned == 1
    second = assign_non_cve_items(conn)
    assert second.assigned == 0 and second.new_items == 0  # already assigned
    # Re-triage to a different type: the article (item_id reset by the replace)
    # now maps to a new item, leaving the old vendor_breach item with no articles.
    db.save_triage(conn, 1, process_triage(Triage(type=ItemType.MALWARE_CAMPAIGN, target="GitHub", category="", data_sensitivity="", category_rationale="", facts=[]), "t\nGitHub"),
                   content_hash="h", source="model")
    third = assign_non_cve_items(conn)
    assert third.assigned == 1 and third.new_items == 1 and third.orphans_removed == 1


def test_merged_item_renders_one_card_with_both_sources(conn):
    _triage(conn, "https://x/1", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Acme leaked names.")], published_iso="2026-12-03T00:00:00+00:00")
    _triage(conn, "https://x/2", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "emails", "Acme leaked emails.")], published_iso="2026-12-05T00:00:00+00:00", ch="h2")
    assign_non_cve_items(conn)
    items = build_non_cve_items(db.triaged_non_cve_items(conn, None), NAMES, RELIABILITY)
    cards = [i for i in items if i["bucket"] == "item"]
    assert len(cards) == 1 and len(cards[0]["sources"]) == 2
    page = render_non_cve(items)
    assert "(2 sources)" in page
    assert "https://x/1" in page and "https://x/2" in page
    assert "from the most recent source" in page  # provenance stated on a multi-source card


def test_single_source_card_has_no_provenance_caveat(conn):
    _triage(conn, "https://x/1", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Acme leaked names.")], published_iso="2026-12-03T00:00:00+00:00")
    assign_non_cve_items(conn)
    page = render_non_cve(build_non_cve_items(db.triaged_non_cve_items(conn, None), NAMES, RELIABILITY))
    assert "(1 source)" in page
    assert "from the most recent source" not in page


def test_window_keeps_every_source_of_an_item_active_in_window(conn):
    # One event, two sources three days apart; the window floor falls between them.
    # The older source must still appear because its item is active in the window.
    _triage(conn, "https://x/old", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Acme leaked names.")], published_iso="2026-12-01T00:00:00+00:00")
    _triage(conn, "https://x/new", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "emails", "Acme leaked emails.")], published_iso="2026-12-04T00:00:00+00:00", ch="h2")
    assign_non_cve_items(conn)  # within 14 days: one item, two members
    since = "2026-12-03T00:00:00+00:00"  # after the old source, before the new
    items = build_non_cve_items(db.triaged_non_cve_items(conn, since), NAMES, RELIABILITY)
    cards = [i for i in items if i["bucket"] == "item"]
    assert len(cards) == 1 and len(cards[0]["sources"]) == 2
    page = render_non_cve(items)
    assert "https://x/old" in page and "https://x/new" in page


def test_ungrounded_target_does_not_merge(conn):
    # "Acme" never appears in either article, so the target is ungrounded and
    # cannot key a cluster: the two stay separate.
    _triage(conn, "https://x/1", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Someone leaked names.")],
            published_iso="2026-12-03T00:00:00+00:00", text="Someone leaked names.")
    _triage(conn, "https://x/2", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "emails", "Someone leaked emails.")],
            published_iso="2026-12-04T00:00:00+00:00", ch="h2", text="Someone leaked emails.")
    assign_non_cve_items(conn)
    assert len(_item_ids(conn)) == 2


def test_undated_article_is_a_singleton(conn):
    # No date to window on: the undated article starts its own item and a later
    # dated article with the same key does not join it.
    _triage(conn, "https://x/1", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "names", "Acme leaked names.")], published_iso=None)
    _triage(conn, "https://x/2", ItemType.VENDOR_BREACH, "Acme",
            [(FactKind.DATA_EXPOSED, "emails", "Acme leaked emails.")], published_iso="2026-12-04T00:00:00+00:00", ch="h2")
    assign_non_cve_items(conn)
    assert len(_item_ids(conn)) == 2
