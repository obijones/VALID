"""Phase 5 PR2 analyst overrides, non-CVE side: the read overlay applied when
build_non_cve_items assembles the day. The overlay is recomputed every assembly,
so it never fights re-triage or re-clustering.
"""
from __future__ import annotations

from valid import db
from valid.config import load_config, load_item_rubrics
from valid.report import build_non_cve_items, _card_id
from valid.triage import FactKind, ItemType, StoryFact, Triage, process_triage

from .conftest import ROOT


def _cfg():
    return load_config(ROOT / "config")


def _breach(conn, url, *, target="Acme", category="", text="Acme exposed names."):
    aid = db.insert_article(
        conn, source_id="testfeed", url=url, title="Breach report", published="raw",
        published_iso=db.utcnow(), summary="s", full_text="body",
        content_hash="h" + url, kind="feed",
    )
    t = Triage(type=ItemType.VENDOR_BREACH, target=target, category=category,
               data_sensitivity="", category_rationale="",
               facts=[StoryFact(kind=FactKind.DATA_EXPOSED, value="names",
                                supporting_sentence=text)])
    db.save_triage(conn, aid, process_triage(t, text), content_hash="h" + url, source="model")
    conn.commit()
    return aid


def _items(conn, cfg, overrides=None):
    srcs = cfg.sources.get("sources", [])
    names = {s["id"]: s.get("name", s["id"]) for s in srcs}
    rel = {s["id"]: s.get("reliability") for s in srcs}
    rubrics = load_item_rubrics(ROOT / "config", cfg.criticality)
    return build_non_cve_items(
        db.triaged_non_cve_items(conn, None), names, rel,
        rubrics=rubrics, criticality=cfg.criticality, overrides=overrides or [])


def _cards(items):
    return {i.get("card_id"): i for i in items if i.get("bucket") in ("item", "threat_landscape")}


def test_no_overrides_yields_one_card_per_article(conn):
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme")
    b = _breach(conn, "u/b", target="Globex")
    cards = _cards(_items(conn, cfg))
    assert set(cards) == {f"article:{a}", f"article:{b}"}


def test_mark_not_relevant_moves_card_to_audit(conn):
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme")
    b = _breach(conn, "u/b", target="Globex")
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{a}",
                     field="not_relevant", reason="duplicate of yesterday")
    items = _items(conn, cfg, db.all_overrides(conn, "non_cve"))
    cards = _cards(items)
    assert f"article:{a}" not in cards and f"article:{b}" in cards
    audit = [i for i in items if i["bucket"] == "not_relevant"]
    assert len(audit) == 1
    assert audit[0]["by_analyst"] and "duplicate" in audit[0]["review_reason"]


def test_category_override_sets_display_and_flag(conn):
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme", category="")
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{a}",
                     field="category", value="healthcare", reason="named a hospital")
    card = _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve")))[f"article:{a}"]
    assert card["category_by_analyst"] is True
    from valid.report import _display_category
    assert card["category"] == _display_category("healthcare")


def test_merge_combines_two_cards_into_one(conn):
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme")
    b = _breach(conn, "u/b", target="Globex")
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{b}",
                     field="merge_into", value=f"article:{a}", reason="same incident")
    cards = _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve")))
    assert set(cards) == {f"article:{a}"}
    assert len(cards[f"article:{a}"]["sources"]) == 2


def test_ack_attaches_to_card(conn):
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme")
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{a}",
                     field="ack", value="reviewed, looks right")
    card = _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve")))[f"article:{a}"]
    assert card["ack"]["note"] == "reviewed, looks right"
    assert card["ack"]["actor"] == "analyst"


def test_detach_splits_one_article_out_of_its_item(conn):
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme")
    b = _breach(conn, "u/b", target="Acme")
    item_id = db.create_non_cve_item(conn, "vendor_breach", "acme-breach", db.utcnow())
    db.attach_to_non_cve_item(conn, a, item_id, db.utcnow())
    db.attach_to_non_cve_item(conn, b, item_id, db.utcnow())
    conn.commit()
    # Without a detach, both articles are one item card.
    assert set(_cards(_items(conn, cfg))) == {f"item:{item_id}"}

    db.save_override(conn, target_kind="non_cve", target_id=f"article:{b}",
                     field="detach", reason="unrelated to the others")
    cards = _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve")))
    assert set(cards) == {f"item:{item_id}", f"article:{b}"}
    assert len(cards[f"item:{item_id}"]["sources"]) == 1


def test_overlay_survives_a_retriage_that_rewrites_the_triage_row(conn):
    # Re-triage deletes and reinserts the triage row (and resets item_id). The
    # overlay lives in a separate table keyed on the stable article id, so a merge
    # still holds after the triage row is rewritten.
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme")
    b = _breach(conn, "u/b", target="Globex")
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{b}",
                     field="merge_into", value=f"article:{a}", reason="same incident")
    # Re-triage b in place (new content hash on the same article), which rewrites
    # its triage row; the override table is untouched.
    conn.execute("UPDATE articles SET content_hash = ? WHERE id = ?", ("h2", b))
    t = Triage(type=ItemType.VENDOR_BREACH, target="Globex", category="",
               data_sensitivity="", category_rationale="",
               facts=[StoryFact(kind=FactKind.DATA_EXPOSED, value="names",
                                supporting_sentence="again")])
    db.save_triage(conn, b, process_triage(t, "again"), content_hash="h2", source="model")
    conn.commit()
    cards = _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve")))
    assert set(cards) == {f"article:{a}"}


def test_card_id_roundtrip():
    assert _card_id(("item", 7)) == "item:7"
    assert _card_id(("article", 42)) == "article:42"
