"""Phase 5 PR2 analyst overrides, non-CVE side: the read overlay applied when
build_non_cve_items assembles the day. The overlay is recomputed every assembly,
so it never fights re-triage or re-clustering.
"""
from __future__ import annotations

from valid import db
from valid.cluster import assign_non_cve_items
from valid.config import load_config, load_item_rubrics
from valid.report import build_non_cve_items, _article_id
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
    assert len(cards) == 1  # one merged card, keyed on its newest member
    assert len(next(iter(cards.values()))["sources"]) == 2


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
    # Without a detach, both articles are one card (keyed on the newest member).
    assert len(_cards(_items(conn, cfg))) == 1

    db.save_override(conn, target_kind="non_cve", target_id=f"article:{b}",
                     field="detach", reason="unrelated to the others")
    cards = _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve")))
    assert set(cards) == {f"article:{a}", f"article:{b}"}
    assert len(cards[f"article:{a}"]["sources"]) == 1
    assert len(cards[f"article:{b}"]["sources"]) == 1


def test_overlay_on_a_clustered_item_survives_recluster(conn):
    # The production case: a card is a non_cve_item (item:M), and re-triage +
    # re-cluster reset item_id (and can renumber the item). An override keyed on a
    # member article id must still hide the card afterward.
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme", text="Acme breach one.")
    b = _breach(conn, "u/b", target="Acme", text="Acme breach two.")
    assign_non_cve_items(conn)  # a and b cluster into one item:M
    conn.commit()
    assert len(_cards(_items(conn, cfg))) == 1
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{a}",
                     field="not_relevant", reason="already tracked")
    assert _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve"))) == {}

    # Re-triage b in place (new hash) and re-cluster: item_id churns.
    conn.execute("UPDATE articles SET content_hash = ? WHERE id = ?", ("hb2", b))
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="", data_sensitivity="",
               category_rationale="", facts=[StoryFact(kind=FactKind.DATA_EXPOSED,
               value="names", supporting_sentence="Acme breach two again.")])
    db.save_triage(conn, b, process_triage(t, "Acme breach two again."),
                   content_hash="hb2", source="model")
    db.delete_orphan_non_cve_items(conn)
    assign_non_cve_items(conn)
    conn.commit()
    # The card is still hidden: the override is keyed on article a, which never
    # changed id.
    assert _cards(_items(conn, cfg, db.all_overrides(conn, "non_cve"))) == {}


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
    assert len(cards) == 1 and len(next(iter(cards.values()))["sources"]) == 2


def test_not_relevant_multisource_surfaces_every_member_in_audit(conn):
    # A model audit row has one source; an analyst not_relevant on a multi-article
    # card carries all its members, and the audit renderer must list each one so
    # no article is silently dropped.
    from valid.report import _render_non_cve_audit
    cfg = _cfg()
    a = _breach(conn, "u/a", target="Acme")
    b = _breach(conn, "u/b", target="Acme")
    item_id = db.create_non_cve_item(conn, "vendor_breach", "acme", db.utcnow())
    db.attach_to_non_cve_item(conn, a, item_id, db.utcnow())
    db.attach_to_non_cve_item(conn, b, item_id, db.utcnow())
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{a}",
                     field="not_relevant", reason="already tracked")
    conn.commit()
    audit = [i for i in _items(conn, cfg, db.all_overrides(conn, "non_cve"))
             if i["bucket"] == "not_relevant"]
    assert len(audit) == 1 and len(audit[0]["sources"]) == 2
    md = "\n".join(_render_non_cve_audit("Not relevant", "blurb", audit, reason=True))
    assert md.count("- [") == 2  # both member articles appear


def test_article_id_parse():
    assert _article_id("article:42") == 42
    assert _article_id("item:7") is None
    assert _article_id("garbage") is None


def test_category_vocabulary_per_item_type():
    from valid.config import load_item_rubrics
    from valid.item_score import category_names, is_valid_category
    cfg = _cfg()
    r = load_item_rubrics(ROOT / "config", cfg.criticality)
    # vendor_breach roles include the Criticality categories (matched tolerantly).
    crit0 = cfg.criticality["categories"][0]["name"]
    assert is_valid_category("vendor_breach", crit0, r, cfg.criticality)
    assert is_valid_category("vendor_breach", crit0.upper(), r, cfg.criticality)  # case
    assert not is_valid_category("vendor_breach", "nonsense role", r, cfg.criticality)
    # malware_campaign has its own targets, distinct from vendor roles.
    assert category_names("malware_campaign", r, cfg.criticality)
    # types with no category table return an empty vocabulary.
    assert category_names("vulnerability", r, cfg.criticality) == []
    assert category_names("not_relevant", r, cfg.criticality) == []
